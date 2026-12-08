"""Clean-room Wireless & IoT Microcontroller ISA Lifters (Pass 22: CPU ISAs #28, #29, #30)
and Zigbee / LoRaWAN / NFC / Cellular Baseband / Wi-Fi-BLE Coex Hardening Suite for JANUS-AOT:

  - CPU ISA #28: Tensilica Xtensa LX6/LX7 (`arch="xtensa"`, format `ESP32_BIN`)
  - CPU ISA #29: Atmel / Microchip AVR (`arch="avr"`, format `AVR_FW_BIN`)
  - CPU ISA #30: Microchip PIC18 (`arch="pic18"`, format `PIC18_FW_BIN`)

Each ISA includes:
  1. Stack-allocated SMP-safe portable C runtime (`XTENSA_RUNTIME_C`, `AVR_RUNTIME_C`,
     `PIC18_RUNTIME_C`) guarded by `#ifndef JANUS_*_RUNTIME_DEFINED` and emitted
     right after `RUNTIME_HEADER` so `runtime_h.py` remains untouched.
  2. Authentic instruction decoder, recursive-descent basic-block discovery, and strict
     fail-closed basic-block-to-C lifter (`UnsupportedInstructionError` on unknown opcodes)
     emitting `{UPFX}_IMAGE_BASE`, `{UPFX}_IMAGE_SIZE`, `{UPFX}_ENTRY_VA`, and
     `static const uint8_t {pfx}_image_bytes[]` for cross-OS shims.
  3. Clean-room two-pass assembler (`XtensaAsm`, `AvrAsm`, `Pic18Asm`), independent
     pure-Python reference CPU (`XtensaRefCPU`, `AvrRefCPU`, `Pic18RefCPU`), and
     8-case differential/semantic certifier with assertion-guarded mutation control.
  4. Authentic firmware binary format parser with strict magic/bounds/integrity validation,
     live DP8390/NE2000 sample firmware (present, absent `-19`, mutated `0` TX), and
     direct native AArch64 -> target ISA machine-code recompiler with live ARM64 roundtrip.
  5. Five live Apple Silicon ARM64 `-O2 -Wall -Wextra -Werror` wireless/radio hardening
     harnesses (`verify_wireless_radio_harnesses`).

Clean-room Apache-2.0 implementation with zero external cross-toolchains and zero Rosetta.

Evidence boundary:
  Clean-room AOT lifting, differential certification, and wireless hardening harnesses verify
  host-side and lifted firmware behavior on Apple Silicon ARM64. Deploying flashed images onto
  OEM-locked silicon with hardware Secure Boot / eFuse / flash-readout lock bits (e.g. ESP32
  Secure Boot v2 eFuses, AVR/PIC18 lock bits, or locked baseband/radio mask ROMs) requires
  OEM signing keys or unlocked flash, and does not substitute for regulatory radio compliance
  testing (FCC/CE/ETSI) or physical silicon qualification.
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
import zlib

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
# Shared Helpers (Bitwise, ARM64 Clang, DP8390 Hardware Model, AArch64 Decode)
# ============================================================================

def _sext(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    v = val & mask
    sign = 1 << (bits - 1)
    return v - (1 << bits) if (v & sign) else v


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
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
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
    assert len(sentinel) == 24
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


class WirelessDp8390Model:
    """Clean-room DP8390/NE2000 16-register MMIO hardware model for Python reference CPUs."""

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
        if off == 0x07:
            self.regs[0x07] &= (~b) & 0xFF
            return
        self.regs[off] = b
        if off == 0x00:
            if (b & 0x38) == 0x10:
                self.dma_addr = self.regs[0x08] | (self.regs[0x09] << 8)
                self.dma_rem = self.regs[0x0A] | (self.regs[0x0B] << 8)
            if (b & 0x07) == 0x06:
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


def _dp8390_c_harness_snippet(mmio_base: int) -> str:
    return f'''
typedef struct wmcu_dp8390 {{
    int card_present;
    uint8_t regs[16];
    uint8_t sram[0x10000];
    uint16_t dma_addr;
    uint16_t dma_rem;
    uint32_t dma_bytes_written;
    int tx_kicked;
    uint8_t tx_frame[256];
    uint16_t tx_len;
    uint32_t tx_count;
}} wmcu_dp8390_t;

static uint32_t wmcu_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    wmcu_dp8390_t *nic = (wmcu_dp8390_t *)bus->user_ctx;
    if (addr < 0x{mmio_base:08X}u || addr > 0x{mmio_base + 0x0F:08X}u) return 0xFFu;
    if (!nic->card_present) {{
        if (width == 4) return 0xFFFFFFFFu;
        if (width == 2) return 0xFFFFu;
        return 0xFFu;
    }}
    uint32_t off = addr - 0x{mmio_base:08X}u;
    uint32_t val = 0u;
    for (int i = 0; i < width; ++i) {{
        uint32_t r = off + (uint32_t)i;
        uint8_t b = 0u;
        if (r <= 0x0Fu) {{
            b = (r == 0x07u) ? (uint8_t)(nic->regs[0x07] & 0x7Fu) : nic->regs[r];
        }}
        val |= ((uint32_t)b) << (8 * i);
    }}
    return val;
}}

static void wmcu_dp8390_wbyte(wmcu_dp8390_t *nic, uint32_t reg, uint8_t b) {{
    if (reg == 0x07u) {{
        nic->regs[0x07] = (uint8_t)(nic->regs[0x07] & (uint8_t)~b);
        return;
    }}
    nic->regs[reg] = b;
    if (reg == 0x00u) {{
        if ((b & 0x38u) == 0x10u) {{
            nic->dma_addr = (uint16_t)((uint16_t)nic->regs[0x08] | ((uint16_t)nic->regs[0x09] << 8));
            nic->dma_rem = (uint16_t)((uint16_t)nic->regs[0x0A] | ((uint16_t)nic->regs[0x0B] << 8));
        }}
        if ((b & 0x07u) == 0x06u) {{
            uint32_t tx_start = (uint32_t)nic->regs[0x04] << 8;
            uint32_t tx_len = (uint32_t)nic->regs[0x05] | ((uint32_t)nic->regs[0x06] << 8);
            if (tx_len > 0u && tx_len <= sizeof(nic->tx_frame) && tx_start + tx_len <= sizeof(nic->sram)) {{
                memcpy(nic->tx_frame, &nic->sram[tx_start], tx_len);
                nic->tx_len = (uint16_t)tx_len;
                nic->tx_kicked = 1;
                nic->tx_count++;
            }}
        }}
    }} else if (reg == 0x0Fu) {{
        if (nic->dma_rem > 0u) {{
            nic->sram[nic->dma_addr] = b;
            nic->dma_addr = (uint16_t)(nic->dma_addr + 1u);
            nic->dma_rem = (uint16_t)(nic->dma_rem - 1u);
            nic->dma_bytes_written++;
        }}
    }}
}}

static void wmcu_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    wmcu_dp8390_t *nic = (wmcu_dp8390_t *)bus->user_ctx;
    if (addr < 0x{mmio_base:08X}u || addr > 0x{mmio_base + 0x0F:08X}u) return;
    if (!nic->card_present) return;
    uint32_t off = addr - 0x{mmio_base:08X}u;
    for (int i = 0; i < width; ++i) {{
        if (off + (uint32_t)i <= 0x0Fu) {{
            wmcu_dp8390_wbyte(nic, off + (uint32_t)i, (uint8_t)((val >> (8 * i)) & 0xFFu));
        }}
    }}
}}
'''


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
# CPU ISA #28: TENSILICA XTENSA LX6/LX7 (arch="xtensa", format="ESP32_BIN")
# ============================================================================
# ============================================================================

ESP32_IMAGE_MAGIC = 0xE9
ESP32_CHECKSUM_SEED = 0xEF
ESP32_IRAM_BASE = 0x40080000
ESP32_DRAM_STACK_INIT = 0x3FFF0000
ESP32_DRAM_BASE = 0x3FFE0000
ESP32_DRAM_SIZE = 0x00018000
ESP32_MMIO_NE2K_BASE = 0x3FF40000
XTENSA_RET_SENTINEL = 0xFFFFFFF0

ESP32_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x32, 0xE5, 0x06])
SENTINEL_ESP32_XTENSA = b"JANUS-ESP32-XTENSA-LX6!!"
assert len(SENTINEL_ESP32_XTENSA) == 24

XTENSA_RUNTIME_C = r'''#ifndef JANUS_XTENSA_RUNTIME_DEFINED
#define JANUS_XTENSA_RUNTIME_DEFINED

#define XTENSA_RET_SENTINEL 0xFFFFFFF0u

typedef struct janus_xtensa_cpu janus_xtensa_cpu_t;
typedef void (*janus_xtensa_import_fn)(janus_xtensa_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_xtensa_cpu {
    uint32_t a[16];
    uint32_t pc;
    uint32_t sar;
    uint32_t lbeg;
    uint32_t lend;
    uint32_t lcount;
    janus_bus_t *bus;
    janus_xtensa_import_fn on_import;
    uint64_t block_count;
    int halted;
    uint32_t fault;
    uint64_t insn_count;
};

JANUS_INLINE uint32_t xtensa_srai(uint32_t val, uint32_t sa) {
    if (sa == 0u) return val;
    if (sa >= 32u) return (val & 0x80000000u) ? 0xFFFFFFFFu : 0u;
    uint32_t u = val >> sa;
    if (val & 0x80000000u) {
        u |= (0xFFFFFFFFu << (32u - sa));
    }
    return u;
}

#endif /* JANUS_XTENSA_RUNTIME_DEFINED */
'''


@dataclass
class DecodedXtensaInsn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    r: int = 0
    s: int = 0
    t: int = 0
    imm: int = 0
    target: Optional[int] = None


def decode_xtensa_insn(buf: Sequence[int], pc: int, *, base: int = 0) -> DecodedXtensaInsn:
    """Decode one authentic 24-bit or 16-bit narrow little-endian Xtensa LX6/LX7 instruction."""
    off = pc - base
    if off < 0 or off + 2 > len(buf):
        raise UnsupportedInstructionError(f"Xtensa fetch out of bounds at 0x{pc:08X}")
    b0 = buf[off]
    op0 = b0 & 0x0F

    # 16-bit Code Density narrow instructions have bit 3 of op0 set (0x8..0xF)
    if op0 >= 0x8:
        hw = b0 | (buf[off + 1] << 8)
        raw = bytes(buf[off : off + 2])
        t = (hw >> 4) & 0xF
        s = (hw >> 8) & 0xF
        r = (hw >> 12) & 0xF
        if op0 == 0xD:
            if r == 0x0:
                return DecodedXtensaInsn(pc, 2, raw, "MOV.N", f"a{t}, a{s}", r=r, s=s, t=t)
            if r == 0xF and s == 0 and t == 0:
                return DecodedXtensaInsn(pc, 2, raw, "RET.N", "")
            if r == 0xF and s == 0 and t == 3:
                return DecodedXtensaInsn(pc, 2, raw, "NOP.N", "")
        if op0 == 0xA:
            return DecodedXtensaInsn(pc, 2, raw, "ADD.N", f"a{r}, a{s}, a{t}", r=r, s=s, t=t)
        if op0 == 0xC and (t & 0x8) == 0:
            imm7 = ((t & 7) << 4) | r
            if imm7 >= 96:
                imm7 -= 128
            return DecodedXtensaInsn(pc, 2, raw, "MOVI.N", f"a{s}, {imm7}", s=s, imm=imm7)
        raise UnsupportedInstructionError(f"Unsupported Xtensa narrow opcode 0x{hw:04X} at 0x{pc:08X}")

    # 24-bit standard Xtensa instruction
    if off + 3 > len(buf):
        raise UnsupportedInstructionError(f"Xtensa 24-bit fetch truncated at 0x{pc:08X}")
    w = b0 | (buf[off + 1] << 8) | (buf[off + 2] << 16)
    raw = bytes(buf[off : off + 3])
    t = (w >> 4) & 0xF
    s = (w >> 8) & 0xF
    r = (w >> 12) & 0xF
    op1 = (w >> 16) & 0xF
    op2 = (w >> 20) & 0xF
    imm8 = (w >> 16) & 0xFF

    if op0 == 0x0:
        if op1 == 0x0:
            if op2 == 0x0:
                if r == 0x0 and t == 0x8 and s == 0x0:
                    return DecodedXtensaInsn(pc, 3, raw, "RET", "")
                if r == 0x0 and t == 0xA:
                    return DecodedXtensaInsn(pc, 3, raw, "JX", f"a{s}", s=s)
                if r == 0x0 and t == 0xC:
                    return DecodedXtensaInsn(pc, 3, raw, "CALLX0", f"a{s}", s=s)
                if r == 0x2 and s == 0x0 and t == 0xF:
                    return DecodedXtensaInsn(pc, 3, raw, "NOP", "")
                if r == 0x5 and s == 0x0 and t == 0x0:
                    return DecodedXtensaInsn(pc, 3, raw, "SYSCALL", "")
            elif op2 == 0x1:
                return DecodedXtensaInsn(pc, 3, raw, "AND", f"a{r}, a{s}, a{t}", r=r, s=s, t=t)
            elif op2 == 0x2:
                return DecodedXtensaInsn(pc, 3, raw, "OR", f"a{r}, a{s}, a{t}", r=r, s=s, t=t)
            elif op2 == 0x3:
                return DecodedXtensaInsn(pc, 3, raw, "XOR", f"a{r}, a{s}, a{t}", r=r, s=s, t=t)
            elif op2 == 0x8:
                return DecodedXtensaInsn(pc, 3, raw, "ADD", f"a{r}, a{s}, a{t}", r=r, s=s, t=t)
            elif op2 == 0xC:
                return DecodedXtensaInsn(pc, 3, raw, "SUB", f"a{r}, a{s}, a{t}", r=r, s=s, t=t)
        elif op1 == 0x1:
            if op2 in (0x0, 0x1):
                sa = 32 - (((op2 & 1) << 4) | t)
                if 1 <= sa <= 31:
                    return DecodedXtensaInsn(pc, 3, raw, "SLLI", f"a{r}, a{s}, {sa}", r=r, s=s, imm=sa)
            elif op2 in (0x2, 0x3):
                sa = ((op2 & 1) << 4) | s
                return DecodedXtensaInsn(pc, 3, raw, "SRAI", f"a{r}, a{t}, {sa}", r=r, t=t, imm=sa)
            elif op2 == 0x4:
                sa = s
                return DecodedXtensaInsn(pc, 3, raw, "SRLI", f"a{r}, a{t}, {sa}", r=r, t=t, imm=sa)
    elif op0 == 0x2:
        if r == 0x0:
            return DecodedXtensaInsn(pc, 3, raw, "L8UI", f"a{t}, a{s}, {imm8}", s=s, t=t, imm=imm8)
        if r == 0x1:
            return DecodedXtensaInsn(pc, 3, raw, "L16UI", f"a{t}, a{s}, {imm8 << 1}", s=s, t=t, imm=imm8 << 1)
        if r == 0x2:
            return DecodedXtensaInsn(pc, 3, raw, "L32I", f"a{t}, a{s}, {imm8 << 2}", s=s, t=t, imm=imm8 << 2)
        if r == 0x4:
            return DecodedXtensaInsn(pc, 3, raw, "S8I", f"a{t}, a{s}, {imm8}", s=s, t=t, imm=imm8)
        if r == 0x5:
            return DecodedXtensaInsn(pc, 3, raw, "S16I", f"a{t}, a{s}, {imm8 << 1}", s=s, t=t, imm=imm8 << 1)
        if r == 0x6:
            return DecodedXtensaInsn(pc, 3, raw, "S32I", f"a{t}, a{s}, {imm8 << 2}", s=s, t=t, imm=imm8 << 2)
        if r == 0xA:
            imm12 = _sext((s << 8) | imm8, 12)
            return DecodedXtensaInsn(pc, 3, raw, "MOVI", f"a{t}, {imm12}", t=t, imm=imm12)
        if r == 0xC:
            simm8 = _sext(imm8, 8)
            return DecodedXtensaInsn(pc, 3, raw, "ADDI", f"a{t}, a{s}, {simm8}", s=s, t=t, imm=simm8)
        if r == 0xD:
            simm8 = _sext(imm8, 8) << 8
            return DecodedXtensaInsn(pc, 3, raw, "ADDMI", f"a{t}, a{s}, {simm8}", s=s, t=t, imm=simm8)
    elif op0 == 0x5:
        n = (w >> 4) & 0x3
        if n == 0:
            off18 = _sext((w >> 6) & 0x3FFFF, 18)
            tgt = ((pc & ~3) + (off18 << 2) + 4) & 0xFFFFFFFF
            return DecodedXtensaInsn(pc, 3, raw, "CALL0", f"0x{tgt:08X}", target=tgt)
    elif op0 == 0x6:
        n = (w >> 4) & 0x3
        if n == 0:
            off18 = _sext((w >> 6) & 0x3FFFF, 18)
            tgt = (pc + off18 + 4) & 0xFFFFFFFF
            return DecodedXtensaInsn(pc, 3, raw, "J", f"0x{tgt:08X}", target=tgt)
        if n == 1:
            m = (w >> 6) & 0x3
            off12 = _sext((w >> 12) & 0xFFF, 12)
            tgt = (pc + off12 + 4) & 0xFFFFFFFF
            bmn = {0: "BEQZ", 1: "BNEZ", 2: "BLTZ", 3: "BGEZ"}[m]
            return DecodedXtensaInsn(pc, 3, raw, bmn, f"a{s}, 0x{tgt:08X}", s=s, target=tgt)
    elif op0 == 0x7:
        off8 = _sext(imm8, 8)
        tgt = (pc + off8 + 4) & 0xFFFFFFFF
        rmap = {0x1: "BEQ", 0x2: "BLT", 0x3: "BLTU", 0x9: "BNE", 0xA: "BGE", 0xB: "BGEU"}
        if r in rmap:
            return DecodedXtensaInsn(pc, 3, raw, rmap[r], f"a{s}, a{t}, 0x{tgt:08X}", s=s, t=t, target=tgt)

    raise UnsupportedInstructionError(f"Unsupported Xtensa opcode 0x{w:06X} at 0x{pc:08X}")


_XTENSA_COND_BRANCHES = {"BEQ", "BNE", "BLT", "BGE", "BLTU", "BGEU", "BEQZ", "BNEZ", "BLTZ", "BGEZ"}
_XTENSA_TERM_OPS = _XTENSA_COND_BRANCHES | {"J", "JX", "CALL0", "CALLX0", "RET", "RET.N", "SYSCALL"}


def discover_xtensa_blocks(
    drv: LoadedDriver,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedXtensaInsn]], List[str]]:
    exec_ranges = [
        (s.vaddr, s.vaddr + s.vsize)
        for s in drv.sections
        if s.executable and s.vsize > 0
    ]
    if not exec_ranges:
        exec_ranges = [(drv.image_base, drv.image_base + len(drv.image))]

    def in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    seeds: List[int] = [drv.entry_va]
    if extra_seeds:
        seeds.extend(extra_seeds)
    block_starts: Set[int] = set(seeds)
    insns_by_pc: Dict[int, DecodedXtensaInsn] = {}
    unsupported: List[str] = []
    work: List[int] = list(seeds)
    visited: Set[int] = set()

    while work:
        pc = work.pop()
        if pc in visited or not in_exec(pc):
            continue
        while in_exec(pc) and pc not in visited:
            visited.add(pc)
            try:
                ins = decode_xtensa_insn(drv.image, pc, base=drv.image_base)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            insns_by_pc[pc] = ins
            nxt = (pc + ins.size) & 0xFFFFFFFF
            mn = ins.mnemonic
            if mn == "J":
                assert ins.target is not None
                block_starts.add(ins.target)
                work.append(ins.target)
                break
            if mn == "CALL0":
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn in ("CALLX0",):
                block_starts.add(nxt)
                work.append(nxt)
                break
            if mn in ("RET", "RET.N", "JX", "SYSCALL"):
                break
            if mn in _XTENSA_COND_BRANCHES:
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            pc = nxt

    blocks: Dict[int, List[DecodedXtensaInsn]] = {}
    for start in sorted(block_starts):
        if start not in insns_by_pc:
            continue
        cur = start
        blk: List[DecodedXtensaInsn] = []
        while cur in insns_by_pc:
            if cur != start and cur in block_starts:
                break
            ins = insns_by_pc[cur]
            blk.append(ins)
            if ins.mnemonic in _XTENSA_TERM_OPS:
                break
            cur = (cur + ins.size) & 0xFFFFFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_xtensa_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
) -> LiftResult:
    """Lift a Tensilica Xtensa LX6/LX7 `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix if prefix is not None else drv.name, "xtensa")
    upfx = pfx.upper()
    blocks, unsupported = discover_xtensa_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable Xtensa basic blocks discovered in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:08x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:08X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        XTENSA_RUNTIME_C,
        f"/* Lifted Tensilica Xtensa LX6/LX7 Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:08X}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:08X}u",
        f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{",
    ]
    if not drv.image:
        lines.append("    0x00u")
    else:
        for i in range(0, len(drv.image), 16):
            chunk = drv.image[i : i + 16]
            lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_xtensa_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_xtensa_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_xtensa_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            lines.append(f"    /* 0x{ins.address:08X}: {ins.raw.hex():<6s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:08X}u; c->insn_count++;")
            mn = ins.mnemonic
            nxt = (ins.address + ins.size) & 0xFFFFFFFF

            if mn in ("NOP", "NOP.N"):
                lines.append("    (void)0;")
            elif mn == "ADD" or mn == "ADD.N":
                lines.append(f"    c->a[{ins.r}] = (uint32_t)(c->a[{ins.s}] + c->a[{ins.t}]);")
            elif mn == "SUB":
                lines.append(f"    c->a[{ins.r}] = (uint32_t)(c->a[{ins.s}] - c->a[{ins.t}]);")
            elif mn in ("ADDI", "ADDMI"):
                lines.append(f"    c->a[{ins.t}] = (uint32_t)(c->a[{ins.s}] + (uint32_t)(int32_t)({ins.imm}));")
            elif mn == "MOVI":
                lines.append(f"    c->a[{ins.t}] = (uint32_t)(int32_t)({ins.imm});")
            elif mn == "MOVI.N":
                lines.append(f"    c->a[{ins.s}] = (uint32_t)(int32_t)({ins.imm});")
            elif mn == "MOV.N":
                lines.append(f"    c->a[{ins.t}] = c->a[{ins.s}];")
            elif mn == "AND":
                lines.append(f"    c->a[{ins.r}] = c->a[{ins.s}] & c->a[{ins.t}];")
            elif mn == "OR":
                lines.append(f"    c->a[{ins.r}] = c->a[{ins.s}] | c->a[{ins.t}];")
            elif mn == "XOR":
                lines.append(f"    c->a[{ins.r}] = c->a[{ins.s}] ^ c->a[{ins.t}];")
            elif mn == "SLLI":
                lines.append(f"    c->a[{ins.r}] = (uint32_t)(c->a[{ins.s}] << {ins.imm}u);")
            elif mn == "SRLI":
                lines.append(f"    c->a[{ins.r}] = (uint32_t)(c->a[{ins.t}] >> {ins.imm}u);")
            elif mn == "SRAI":
                lines.append(f"    c->a[{ins.r}] = xtensa_srai(c->a[{ins.t}], {ins.imm}u);")
            elif mn == "L8UI":
                lines.append(f"    c->a[{ins.t}] = (uint32_t)janus_mem_r8(c->bus, (uint32_t)(c->a[{ins.s}] + {ins.imm}u));")
            elif mn == "L16UI":
                lines.append(f"    c->a[{ins.t}] = (uint32_t)janus_mem_r16(c->bus, (uint32_t)(c->a[{ins.s}] + {ins.imm}u));")
            elif mn == "L32I":
                lines.append(f"    c->a[{ins.t}] = janus_mem_r32(c->bus, (uint32_t)(c->a[{ins.s}] + {ins.imm}u));")
            elif mn == "S8I":
                lines.append(f"    janus_mem_w8(c->bus, (uint32_t)(c->a[{ins.s}] + {ins.imm}u), (uint8_t)(c->a[{ins.t}] & 0xFFu));")
            elif mn == "S16I":
                lines.append(f"    janus_mem_w16(c->bus, (uint32_t)(c->a[{ins.s}] + {ins.imm}u), (uint16_t)(c->a[{ins.t}] & 0xFFFFu));")
            elif mn == "S32I":
                lines.append(f"    janus_mem_w32(c->bus, (uint32_t)(c->a[{ins.s}] + {ins.imm}u), c->a[{ins.t}]);")
            elif mn == "J":
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "JX":
                lines.append(f"    c->pc = c->a[{ins.s}]; JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                terminated = True
            elif mn == "CALL0":
                assert ins.target is not None
                lines.append(f"    c->a[0] = 0x{nxt:08X}u;")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "CALLX0":
                lines.append(f"    {{ uint32_t tgt = c->a[{ins.s}]; c->a[0] = 0x{nxt:08X}u; c->pc = tgt; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}")
                terminated = True
            elif mn in ("RET", "RET.N"):
                lines.append("    if (c->a[0] == XTENSA_RET_SENTINEL) return;")
                lines.append(f"    c->pc = c->a[0]; JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                terminated = True
            elif mn == "SYSCALL":
                lines.append('    if (c->on_import) { c->on_import(c, c->a[2], "xtensa_syscall"); }')
                lines.append("    c->halted = 1; return;")
                terminated = True
            elif mn in _XTENSA_COND_BRANCHES:
                assert ins.target is not None
                if mn in ("BEQ", "BNE", "BLT", "BGE", "BLTU", "BGEU"):
                    cond_map = {
                        "BEQ": "(_lhs == _rhs)",
                        "BNE": "(_lhs != _rhs)",
                        "BLT": "((int32_t)_lhs < (int32_t)_rhs)",
                        "BGE": "((int32_t)_lhs >= (int32_t)_rhs)",
                        "BLTU": "(_lhs < _rhs)",
                        "BGEU": "(_lhs >= _rhs)",
                    }
                    lines.append(
                        f"    {{ uint32_t _lhs = c->a[{ins.s}]; uint32_t _rhs = c->a[{ins.t}];"
                        f" if {cond_map[mn]} {{ {jump_expr(ins.target)} }} }}"
                    )
                else:
                    cond_map_z = {
                        "BEQZ": f"(c->a[{ins.s}] == 0u)",
                        "BNEZ": f"(c->a[{ins.s}] != 0u)",
                        "BLTZ": f"((int32_t)c->a[{ins.s}] < 0)",
                        "BGEZ": f"((int32_t)c->a[{ins.s}] >= 0)",
                    }
                    lines.append(f"    if {cond_map_z[mn]} {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            else:
                raise UnsupportedInstructionError(f"Xtensa lifter unhandled op {mn} at 0x{ins.address:08X}")

        if not terminated:
            fall = (blk[-1].address + blk[-1].size) & 0xFFFFFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_xtensa_cpu_t *c) {{")
    lines.append("    uint32_t target = c->pc;")
    lines.append("    if (target == XTENSA_RET_SENTINEL) return;")
    lines.append("    switch (target) {")
    for va in sorted(blocks.keys()):
        lines.append(f"    case 0x{va:08X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("    default:")
    lines.append("        c->fault++;")
    lines.append("        c->halted = 1;")
    lines.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    lines.append("        return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_xtensa_cpu_t *c, uint32_t entry_va) {{")
    lines.append("    c->a[0] = XTENSA_RET_SENTINEL;")
    lines.append(f"    c->pc = entry_va; {pfx}_dispatch(c);")
    lines.append("}")

    return LiftResult(
        c_source="\n".join(lines) + "\n",
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="xtensa",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class XtensaAsm:
    """Clean-room two-pass Tensilica Xtensa LX6/LX7 assembler."""

    def __init__(self, origin: int = ESP32_IRAM_BASE) -> None:
        self.origin = origin
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self._fixups: List[Tuple[int, str, str, int]] = []

    @property
    def pc(self) -> int:
        return self.origin + len(self.buf)

    def _emit24(self, w: int) -> "XtensaAsm":
        self.buf.extend([w & 0xFF, (w >> 8) & 0xFF, (w >> 16) & 0xFF])
        return self

    def _emit16(self, hw: int) -> "XtensaAsm":
        self.buf.extend([hw & 0xFF, (hw >> 8) & 0xFF])
        return self

    def label(self, name: str) -> "XtensaAsm":
        if name in self.labels:
            raise ValueError(f"Duplicate Xtensa label: {name}")
        self.labels[name] = self.pc
        return self

    def align4(self) -> "XtensaAsm":
        rem = self.pc & 3
        if rem == 1:
            self.nop()
        elif rem == 2:
            self.nop_n()
        elif rem == 3:
            self.nop().nop_n()
        assert (self.pc & 3) == 0
        return self

    def nop(self) -> "XtensaAsm":
        return self._emit24(0x0020F0)

    def nop_n(self) -> "XtensaAsm":
        return self._emit16(0xF03D)

    def ret(self) -> "XtensaAsm":
        return self._emit24(0x000080)

    def ret_n(self) -> "XtensaAsm":
        return self._emit16(0xF00D)

    def syscall(self) -> "XtensaAsm":
        return self._emit24(0x005000)

    def mov_n(self, at: int, as_: int) -> "XtensaAsm":
        return self._emit16(0x000D | ((at & 0xF) << 4) | ((as_ & 0xF) << 8))

    def _rrr(self, op2: int, op1: int, r: int, s: int, t: int) -> "XtensaAsm":
        w = (op2 << 20) | (op1 << 16) | ((r & 0xF) << 12) | ((s & 0xF) << 8) | ((t & 0xF) << 4) | 0x0
        return self._emit24(w)

    def add(self, ar: int, as_: int, at: int) -> "XtensaAsm":
        return self._rrr(0x8, 0x0, ar, as_, at)

    def sub(self, ar: int, as_: int, at: int) -> "XtensaAsm":
        return self._rrr(0xC, 0x0, ar, as_, at)

    def and_(self, ar: int, as_: int, at: int) -> "XtensaAsm":
        return self._rrr(0x1, 0x0, ar, as_, at)

    def or_(self, ar: int, as_: int, at: int) -> "XtensaAsm":
        return self._rrr(0x2, 0x0, ar, as_, at)

    def xor(self, ar: int, as_: int, at: int) -> "XtensaAsm":
        return self._rrr(0x3, 0x0, ar, as_, at)

    def slli(self, ar: int, as_: int, sa: int) -> "XtensaAsm":
        assert 1 <= sa <= 31
        enc = 32 - sa
        return self._rrr((enc >> 4) & 1, 0x1, ar, as_, enc & 0xF)

    def srli(self, ar: int, at: int, sa: int) -> "XtensaAsm":
        assert 0 <= sa <= 15
        return self._rrr(0x4, 0x1, ar, sa, at)

    def srai(self, ar: int, at: int, sa: int) -> "XtensaAsm":
        assert 0 <= sa <= 31
        return self._rrr(0x2 | ((sa >> 4) & 1), 0x1, ar, sa & 0xF, at)

    def _rri8(self, r: int, s: int, t: int, imm8: int) -> "XtensaAsm":
        w = ((imm8 & 0xFF) << 16) | ((r & 0xF) << 12) | ((s & 0xF) << 8) | ((t & 0xF) << 4) | 0x2
        return self._emit24(w)

    def l8ui(self, at: int, as_: int, off: int = 0) -> "XtensaAsm":
        assert 0 <= off <= 255
        return self._rri8(0x0, as_, at, off)

    def l16ui(self, at: int, as_: int, off: int = 0) -> "XtensaAsm":
        assert 0 <= off <= 510 and (off & 1) == 0
        return self._rri8(0x1, as_, at, off >> 1)

    def l32i(self, at: int, as_: int, off: int = 0) -> "XtensaAsm":
        assert 0 <= off <= 1020 and (off & 3) == 0
        return self._rri8(0x2, as_, at, off >> 2)

    def s8i(self, at: int, as_: int, off: int = 0) -> "XtensaAsm":
        assert 0 <= off <= 255
        return self._rri8(0x4, as_, at, off)

    def s16i(self, at: int, as_: int, off: int = 0) -> "XtensaAsm":
        assert 0 <= off <= 510 and (off & 1) == 0
        return self._rri8(0x5, as_, at, off >> 1)

    def s32i(self, at: int, as_: int, off: int = 0) -> "XtensaAsm":
        assert 0 <= off <= 1020 and (off & 3) == 0
        return self._rri8(0x6, as_, at, off >> 2)

    def movi(self, at: int, imm12: int) -> "XtensaAsm":
        assert -2048 <= imm12 <= 2047
        u = imm12 & 0xFFF
        return self._rri8(0xA, (u >> 8) & 0xF, at, u & 0xFF)

    def addi(self, at: int, as_: int, imm8: int) -> "XtensaAsm":
        assert -128 <= imm8 <= 127
        return self._rri8(0xC, as_, at, imm8 & 0xFF)

    def addmi(self, at: int, as_: int, imm: int) -> "XtensaAsm":
        assert -32768 <= imm <= 32512 and (imm & 0xFF) == 0
        return self._rri8(0xD, as_, at, (imm >> 8) & 0xFF)

    def mov_imm32(self, at: int, val: int) -> "XtensaAsm":
        """Emit exact 32-bit constant load into a[at] using MOVI/SLLI/ADDI/ADDMI."""
        v = val & 0xFFFFFFFF
        sv = _sext(v, 32)
        if -2048 <= sv <= 2047:
            return self.movi(at, sv)
        # Decompose into top 11 bits + middle 11 bits + low 10 bits using shifts and adds
        hi = (v >> 22) & 0x3FF
        mid = (v >> 11) & 0x7FF
        lo = v & 0x7FF
        if hi == 0 and mid == 0:
            return self.movi(at, lo)
        if hi == 0:
            self.movi(at, mid)
            self.slli(at, at, 11)
            if lo != 0:
                hi_lo = (lo >> 8) & 0xFF
                lo_lo = lo & 0xFF
                if lo_lo >= 128:
                    hi_lo += 1
                    lo_lo -= 256
                if hi_lo != 0:
                    self.addmi(at, at, hi_lo << 8)
                if lo_lo != 0:
                    self.addi(at, at, lo_lo)
            return self
        self.movi(at, hi)
        self.slli(at, at, 11)
        if mid != 0:
            hm = (mid >> 8) & 0xFF
            lm = mid & 0xFF
            if lm >= 128:
                hm += 1
                lm -= 256
            if hm != 0:
                self.addmi(at, at, hm << 8)
            if lm != 0:
                self.addi(at, at, lm)
        self.slli(at, at, 11)
        if lo != 0:
            hl = (lo >> 8) & 0xFF
            ll = lo & 0xFF
            if ll >= 128:
                hl += 1
                ll -= 256
            if hl != 0:
                self.addmi(at, at, hl << 8)
            if ll != 0:
                self.addi(at, at, ll)
        return self

    def j(self, label: str) -> "XtensaAsm":
        self._fixups.append((len(self.buf), "j18", label, self.pc))
        return self._emit24(0x000006)

    def call0(self, label: str) -> "XtensaAsm":
        self._fixups.append((len(self.buf), "call18", label, self.pc))
        return self._emit24(0x000005)

    def _bz(self, m: int, as_: int, label: str) -> "XtensaAsm":
        self._fixups.append((len(self.buf), "b12", label, self.pc))
        w = ((as_ & 0xF) << 8) | ((m & 3) << 6) | (1 << 4) | 0x6
        return self._emit24(w)

    def beqz(self, as_: int, label: str) -> "XtensaAsm":
        return self._bz(0, as_, label)

    def bnez(self, as_: int, label: str) -> "XtensaAsm":
        return self._bz(1, as_, label)

    def bltz(self, as_: int, label: str) -> "XtensaAsm":
        return self._bz(2, as_, label)

    def bgez(self, as_: int, label: str) -> "XtensaAsm":
        return self._bz(3, as_, label)

    def _bcc(self, r: int, as_: int, at: int, label: str) -> "XtensaAsm":
        self._fixups.append((len(self.buf), "b8", label, self.pc))
        w = ((r & 0xF) << 12) | ((as_ & 0xF) << 8) | ((at & 0xF) << 4) | 0x7
        return self._emit24(w)

    def beq(self, as_: int, at: int, label: str) -> "XtensaAsm":
        return self._bcc(0x1, as_, at, label)

    def blt(self, as_: int, at: int, label: str) -> "XtensaAsm":
        return self._bcc(0x2, as_, at, label)

    def bltu(self, as_: int, at: int, label: str) -> "XtensaAsm":
        return self._bcc(0x3, as_, at, label)

    def bne(self, as_: int, at: int, label: str) -> "XtensaAsm":
        return self._bcc(0x9, as_, at, label)

    def bge(self, as_: int, at: int, label: str) -> "XtensaAsm":
        return self._bcc(0xA, as_, at, label)

    def bgeu(self, as_: int, at: int, label: str) -> "XtensaAsm":
        return self._bcc(0xB, as_, at, label)

    def finish(self) -> Tuple[bytes, Dict[str, int]]:
        out = bytearray(self.buf)
        for off, kind, lbl, ins_pc in self._fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved Xtensa label: {lbl}")
            tgt = self.labels[lbl]
            w = out[off] | (out[off + 1] << 8) | (out[off + 2] << 16)
            if kind == "j18":
                rel = tgt - ins_pc - 4
                if not (-131072 <= rel <= 131071):
                    raise ValueError(f"Xtensa J out of range to {lbl}: {rel}")
                w = (w & 0x3F) | ((rel & 0x3FFFF) << 6)
            elif kind == "call18":
                if (tgt & 3) != 0:
                    raise ValueError(f"Xtensa CALL0 target {lbl} (0x{tgt:08X}) must be 4-byte aligned")
                rel4 = (tgt - (ins_pc & ~3) - 4) >> 2
                if not (-131072 <= rel4 <= 131071):
                    raise ValueError(f"Xtensa CALL0 out of range to {lbl}: {rel4}")
                w = (w & 0x3F) | ((rel4 & 0x3FFFF) << 6)
            elif kind == "b12":
                rel = tgt - ins_pc - 4
                if not (-2048 <= rel <= 2047):
                    raise ValueError(f"Xtensa B*Z out of range to {lbl}: {rel}")
                w = (w & 0xFFF) | ((rel & 0xFFF) << 12)
            elif kind == "b8":
                rel = tgt - ins_pc - 4
                if not (-128 <= rel <= 127):
                    raise ValueError(f"Xtensa Bcc out of range to {lbl}: {rel}")
                w = (w & 0xFFFF) | ((rel & 0xFF) << 16)
            else:
                raise ValueError(f"Unknown Xtensa fixup kind {kind}")
            out[off] = w & 0xFF
            out[off + 1] = (w >> 8) & 0xFF
            out[off + 2] = (w >> 16) & 0xFF
        return bytes(out), dict(self.labels)


class XtensaRefCPU:
    """Independent pure-Python Tensilica Xtensa LX6/LX7 reference CPU."""

    def __init__(
        self,
        code_image: bytes,
        *,
        image_base: int = ESP32_IRAM_BASE,
        dram_base: int = ESP32_DRAM_BASE,
        dram_size: int = ESP32_DRAM_SIZE,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], bool]] = None,
    ) -> None:
        self.image_base = image_base
        self.image = bytearray(code_image)
        self.dram_base = dram_base
        self.dram = bytearray(dram_size)
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.a = [0] * 16
        self.a[1] = ESP32_DRAM_STACK_INIT
        self.pc = 0
        self.sar = 0
        self.lbeg = 0
        self.lend = 0
        self.lcount = 0
        self.halted = 0
        self.fault = 0
        self.insn_count = 0

    def _r8(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if self.mmio_read is not None:
            mv = self.mmio_read(addr, 1)
            if mv is not None:
                return mv & 0xFF
        if self.dram_base <= addr < self.dram_base + len(self.dram):
            return self.dram[addr - self.dram_base]
        if self.image_base <= addr < self.image_base + len(self.image):
            return self.image[addr - self.image_base]
        self.fault += 1
        return 0

    def _w8(self, addr: int, val: int) -> None:
        addr &= 0xFFFFFFFF
        val &= 0xFF
        if self.mmio_write is not None and self.mmio_write(addr, val, 1):
            return
        if self.dram_base <= addr < self.dram_base + len(self.dram):
            self.dram[addr - self.dram_base] = val
            return
        if self.image_base <= addr < self.image_base + len(self.image):
            self.image[addr - self.image_base] = val
            return
        self.fault += 1

    def _r16(self, addr: int) -> int:
        return self._r8(addr) | (self._r8(addr + 1) << 8)

    def _r32(self, addr: int) -> int:
        return (
            self._r8(addr)
            | (self._r8(addr + 1) << 8)
            | (self._r8(addr + 2) << 16)
            | (self._r8(addr + 3) << 24)
        )

    def _w16(self, addr: int, val: int) -> None:
        self._w8(addr, val & 0xFF)
        self._w8(addr + 1, (val >> 8) & 0xFF)

    def _w32(self, addr: int, val: int) -> None:
        self._w8(addr, val & 0xFF)
        self._w8(addr + 1, (val >> 8) & 0xFF)
        self._w8(addr + 2, (val >> 16) & 0xFF)
        self._w8(addr + 3, (val >> 24) & 0xFF)

    def run(self, entry_va: int, *, max_steps: int = 200000) -> Dict[str, Any]:
        self.a[0] = XTENSA_RET_SENTINEL
        self.pc = entry_va & 0xFFFFFFFF
        for _ in range(max_steps):
            ins = decode_xtensa_insn(self.image, self.pc, base=self.image_base)
            self.insn_count += 1
            mn = ins.mnemonic
            nxt = (self.pc + ins.size) & 0xFFFFFFFF

            if mn in ("NOP", "NOP.N"):
                self.pc = nxt
            elif mn in ("ADD", "ADD.N"):
                self.a[ins.r] = (self.a[ins.s] + self.a[ins.t]) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "SUB":
                self.a[ins.r] = (self.a[ins.s] - self.a[ins.t]) & 0xFFFFFFFF
                self.pc = nxt
            elif mn in ("ADDI", "ADDMI"):
                self.a[ins.t] = (self.a[ins.s] + ins.imm) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOVI":
                self.a[ins.t] = ins.imm & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOVI.N":
                self.a[ins.s] = ins.imm & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOV.N":
                self.a[ins.t] = self.a[ins.s]
                self.pc = nxt
            elif mn == "AND":
                self.a[ins.r] = self.a[ins.s] & self.a[ins.t]
                self.pc = nxt
            elif mn == "OR":
                self.a[ins.r] = self.a[ins.s] | self.a[ins.t]
                self.pc = nxt
            elif mn == "XOR":
                self.a[ins.r] = self.a[ins.s] ^ self.a[ins.t]
                self.pc = nxt
            elif mn == "SLLI":
                self.a[ins.r] = (self.a[ins.s] << ins.imm) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "SRLI":
                self.a[ins.r] = (self.a[ins.t] & 0xFFFFFFFF) >> ins.imm
                self.pc = nxt
            elif mn == "SRAI":
                self.a[ins.r] = (_sext(self.a[ins.t], 32) >> ins.imm) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "L8UI":
                self.a[ins.t] = self._r8((self.a[ins.s] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "L16UI":
                self.a[ins.t] = self._r16((self.a[ins.s] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "L32I":
                self.a[ins.t] = self._r32((self.a[ins.s] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "S8I":
                self._w8((self.a[ins.s] + ins.imm) & 0xFFFFFFFF, self.a[ins.t])
                self.pc = nxt
            elif mn == "S16I":
                self._w16((self.a[ins.s] + ins.imm) & 0xFFFFFFFF, self.a[ins.t])
                self.pc = nxt
            elif mn == "S32I":
                self._w32((self.a[ins.s] + ins.imm) & 0xFFFFFFFF, self.a[ins.t])
                self.pc = nxt
            elif mn == "J":
                assert ins.target is not None
                self.pc = ins.target
            elif mn == "JX":
                self.pc = self.a[ins.s]
            elif mn == "CALL0":
                assert ins.target is not None
                self.a[0] = nxt
                self.pc = ins.target
            elif mn == "CALLX0":
                tgt = self.a[ins.s]
                self.a[0] = nxt
                self.pc = tgt
            elif mn in ("RET", "RET.N"):
                if self.a[0] == XTENSA_RET_SENTINEL:
                    break
                self.pc = self.a[0]
            elif mn == "SYSCALL":
                self.halted = 1
                break
            elif mn == "BEQ":
                assert ins.target is not None
                self.pc = ins.target if self.a[ins.s] == self.a[ins.t] else nxt
            elif mn == "BNE":
                assert ins.target is not None
                self.pc = ins.target if self.a[ins.s] != self.a[ins.t] else nxt
            elif mn == "BLT":
                assert ins.target is not None
                self.pc = ins.target if _sext(self.a[ins.s], 32) < _sext(self.a[ins.t], 32) else nxt
            elif mn == "BGE":
                assert ins.target is not None
                self.pc = ins.target if _sext(self.a[ins.s], 32) >= _sext(self.a[ins.t], 32) else nxt
            elif mn == "BLTU":
                assert ins.target is not None
                self.pc = ins.target if self.a[ins.s] < self.a[ins.t] else nxt
            elif mn == "BGEU":
                assert ins.target is not None
                self.pc = ins.target if self.a[ins.s] >= self.a[ins.t] else nxt
            elif mn == "BEQZ":
                assert ins.target is not None
                self.pc = ins.target if self.a[ins.s] == 0 else nxt
            elif mn == "BNEZ":
                assert ins.target is not None
                self.pc = ins.target if self.a[ins.s] != 0 else nxt
            elif mn == "BLTZ":
                assert ins.target is not None
                self.pc = ins.target if _sext(self.a[ins.s], 32) < 0 else nxt
            elif mn == "BGEZ":
                assert ins.target is not None
                self.pc = ins.target if _sext(self.a[ins.s], 32) >= 0 else nxt
            else:
                self.fault += 1
                break
        else:
            self.fault += 1

        return {
            "a": list(self.a),
            "ret_i32": _sext(self.a[2], 32),
            "halted": self.halted,
            "fault": self.fault,
            "insn_count": self.insn_count,
        }


def package_esp32_bin(
    segments: Sequence[Tuple[int, bytes]],
    *,
    entry_va: int,
    spi_mode: int = 0x02,
    spi_speed_size: int = 0x20,
    wp_pin: int = 0xEE,
    chip_id: int = 0x0000,
) -> bytes:
    """Package segments into an authentic Espressif `ESP32_BIN` boot image with 16-byte aligned XOR checksum."""
    if not segments or len(segments) > 16:
        raise ValueError(f"ESP32_BIN requires 1..16 segments (got {len(segments)})")
    out = bytearray()
    # 8-byte common header
    out.extend(struct.pack("<BBBBI", ESP32_IMAGE_MAGIC, len(segments), spi_mode, spi_speed_size, entry_va & 0xFFFFFFFF))
    # 16-byte extended ESP32 header (wp_pin, 3 spi_pin_drv, chip_id, min_rev, 8 reserved, hash_appended=0)
    out.extend(struct.pack("<B3sHB8sB", wp_pin & 0xFF, b"\x00\x00\x00", chip_id & 0xFFFF, 0, b"\x00" * 8, 0))
    assert len(out) == 24
    cksum = ESP32_CHECKSUM_SEED
    for load_addr, data in segments:
        out.extend(struct.pack("<II", load_addr & 0xFFFFFFFF, len(data)))
        out.extend(data)
        for b in data:
            cksum ^= b
    # Pad with 0x00 so total length including trailing checksum byte is a multiple of 16
    pad_len = (16 - ((len(out) + 1) % 16)) % 16
    out.extend(b"\x00" * pad_len)
    out.append(cksum & 0xFF)
    assert len(out) % 16 == 0
    return bytes(out)


def parse_esp32_bin(raw: bytes, *, name: str = "esp32_fw.bin") -> LoadedDriver:
    """Parse and strictly validate an authentic Espressif `ESP32_BIN` firmware image."""
    if len(raw) < 40 or (len(raw) % 16) != 0:
        raise ValueError(f"ESP32_BIN invalid length {len(raw)} B (must be >= 40 and 16-byte aligned)")
    magic, seg_count, _spi_mode, _spi_ss, entry_va = struct.unpack_from("<BBBBI", raw, 0)
    if magic != ESP32_IMAGE_MAGIC:
        raise ValueError(f"ESP32_BIN bad magic 0x{magic:02X} (expected 0xE9)")
    if seg_count < 1 or seg_count > 16:
        raise ValueError(f"ESP32_BIN invalid segment_count {seg_count}")
    _wp_pin, _spi_drv, chip_id, _min_rev, _rsv, hash_appended = struct.unpack_from("<B3sHB8sB", raw, 8)
    if chip_id not in (0x0000, 0x0002, 0x0009):
        raise ValueError(f"ESP32_BIN unsupported chip_id 0x{chip_id:04X}")
    if hash_appended != 0:
        raise ValueError(f"ESP32_BIN unexpected hash_appended flag {hash_appended}")

    pos = 24
    segs: List[Tuple[int, bytes]] = []
    cksum = ESP32_CHECKSUM_SEED
    for idx in range(seg_count):
        if pos + 8 > len(raw) - 1:
            raise ValueError(f"ESP32_BIN truncated segment {idx} header at offset {pos}")
        load_addr, data_len = struct.unpack_from("<II", raw, pos)
        pos += 8
        if data_len == 0 or pos + data_len > len(raw) - 1:
            raise ValueError(f"ESP32_BIN segment {idx} length {data_len} out of bounds")
        seg_data = raw[pos : pos + data_len]
        pos += data_len
        for b in seg_data:
            cksum ^= b
        segs.append((load_addr, seg_data))

    rem = len(raw) - 1 - pos
    if rem < 0 or rem >= 16:
        raise ValueError(f"ESP32_BIN trailing padding length {rem} out of range 0..15")
    if any(b != 0 for b in raw[pos : len(raw) - 1]):
        raise ValueError("ESP32_BIN non-zero padding before checksum byte")
    got_cksum = raw[-1]
    if got_cksum != (cksum & 0xFF):
        raise ValueError(f"ESP32_BIN XOR checksum mismatch: header=0x{got_cksum:02X}, computed=0x{cksum & 0xFF:02X}")

    min_addr = min(addr for addr, _ in segs)
    max_end = max(addr + len(data) for addr, data in segs)
    span = max_end - min_addr
    if span > 0x200000:
        raise ValueError(f"ESP32_BIN address span too large ({span} B)")
    img = bytearray(span)
    sections: List[SectionInfo] = []
    entry_in_exec = False
    for idx, (load_addr, seg_data) in enumerate(segs):
        off = load_addr - min_addr
        img[off : off + len(seg_data)] = seg_data
        is_exec = (idx == 0) or (load_addr <= entry_va < load_addr + len(seg_data))
        if is_exec and (load_addr <= entry_va < load_addr + len(seg_data)):
            entry_in_exec = True
        chars = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if is_exec else IMAGE_SCN_MEM_WRITE)
        sections.append(SectionInfo(
            name=".iram0.text" if is_exec else f".dram0.data{idx}",
            vaddr=load_addr,
            vsize=len(seg_data),
            raw_size=len(seg_data),
            characteristics=chars,
        ))
    if not entry_in_exec:
        raise ValueError(f"ESP32_BIN entry_va 0x{entry_va:08X} outside loaded segments")

    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="ESP32_BIN",
        arch="xtensa",
        image_base=min_addr,
        entry_va=entry_va,
        image=img,
        sections=sections,
    )


def expected_esp32_xtensa_arp_frame() -> bytes:
    return _build_arp_frame(ESP32_ARP_MAC, SENTINEL_ESP32_XTENSA)


def build_sample_esp32_xtensa_bin(mutate_break_io: bool = False) -> bytes:
    """Build an authentic ESP32 Xtensa LX6 DP8390/NE2000 sample firmware (`ESP32_BIN`)."""
    frame = expected_esp32_xtensa_arp_frame()
    rodata_addr = ESP32_IRAM_BASE + 0x200
    a = XtensaAsm(origin=ESP32_IRAM_BASE)
    a.label("entry")
    # a3 = MMIO base (0x3FF40000)
    a.mov_imm32(3, ESP32_MMIO_NE2K_BASE)
    # Probe presence: ISR (mmio+7) == 0xFF -> absent (-19)
    a.l8ui(4, 3, 7)
    a.movi(5, 0xFF)
    a.bne(4, 5, "present")
    a.movi(2, -19)
    a.ret()

    a.label("present")
    # Initialize DP8390 registers
    for reg_off, val in (
        (0x00, 0x21),  # CR STOP
        (0x0E, 0x48),  # DCR
        (0x01, 0x46),  # PSTART
        (0x02, 0x80),  # PSTOP
        (0x03, 0x46),  # BNRY
        (0x07, 0xFF),  # ISR clear
        (0x00, 0x22),  # CR START
        (0x0C, 0x04),  # RCR
        (0x0D, 0x00),  # TCR
        (0x08, 0x00),  # RSAR0
        (0x09, 0x40),  # RSAR1 -> 0x4000
        (0x0A, 0x3C),  # RBCR0 = 60
        (0x0B, 0x00),  # RBCR1 = 0
        (0x00, 0x12),  # Remote DMA Write
    ):
        a.movi(4, val).s8i(4, 3, reg_off)

    # Stream 60-byte ARP frame from rodata_addr -> mmio+0x0F
    a.mov_imm32(6, rodata_addr)
    a.movi(7, 60)
    a.label("dma_loop")
    a.l8ui(4, 6, 0)
    a.s8i(4, 3, 0x0F)
    a.addi(6, 6, 1)
    a.addi(7, 7, -1)
    a.bnez(7, "dma_loop")

    # TX descriptors and kick
    a.movi(4, 0x40).s8i(4, 3, 0x04)  # TPSR
    a.movi(4, 0x3C).s8i(4, 3, 0x05)  # TBCR0 = 60
    a.movi(4, 0x00).s8i(4, 3, 0x06)  # TBCR1 = 0
    tx_cr = 0x21 if mutate_break_io else 0x26
    a.movi(4, tx_cr).s8i(4, 3, 0x00)
    a.movi(2, 60)
    a.ret()

    code, labels = a.finish()
    assert len(code) <= 0x200
    return package_esp32_bin([(ESP32_IRAM_BASE, code), (rodata_addr, frame)], entry_va=labels["entry"])


def certify_xtensa_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential/semantic certifier comparing XtensaRefCPU vs ARM64 `-O2` lifted C."""

    def c1(a: XtensaAsm) -> None:
        a.movi(3, 1000).movi(4, -350).add(5, 3, 4).sub(6, 3, 4)
        a.addi(7, 5, 42).addmi(7, 7, 512).mov_n(2, 7).ret()

    def c2(a: XtensaAsm) -> None:
        a.movi(3, 0x5A5).movi(4, 0x3C3).and_(5, 3, 4).or_(6, 3, 4).xor(7, 5, 6)
        a.add(2, 6, 7).ret()

    def c3(a: XtensaAsm) -> None:
        a.movi(3, -128).slli(4, 3, 3).srli(5, 4, 4).srai(6, 3, 2)
        a.xor(2, 5, 6).ret()

    def c4(a: XtensaAsm) -> None:
        # Load/store 8, 16, 32-bit in DRAM stack frame
        a.mov_imm32(8, ESP32_DRAM_BASE + 0x100)
        a.mov_imm32(3, 0x12345678).s32i(3, 8, 0)
        a.l8ui(4, 8, 0).l16ui(5, 8, 2).l32i(6, 8, 0)
        a.movi(7, 0xAB).s8i(7, 8, 8).movi(9, 0x567).s16i(9, 8, 10)
        a.l8ui(10, 8, 8).l16ui(11, 8, 10)
        a.add(2, 4, 5).add(2, 2, 10).xor(2, 2, 11).ret()

    def c5(a: XtensaAsm) -> None:
        # Signed vs unsigned branches: BLT, BGE, BEQ, BNE
        a.movi(3, -5).movi(4, 3).movi(2, 0)
        a.blt(3, 4, "c5_t1").j("c5_e1")
        a.label("c5_t1").addi(2, 2, 10)
        a.label("c5_e1").bge(4, 3, "c5_t2").j("c5_e2")
        a.label("c5_t2").addi(2, 2, 20)
        a.label("c5_e2").bne(3, 4, "c5_t3").j("c5_e3")
        a.label("c5_t3").addi(2, 2, 40)
        a.label("c5_e3").beq(3, 3, "c5_t4").j("c5_done")
        a.label("c5_t4").addi(2, 2, 7)
        a.label("c5_done").ret()

    def c6(a: XtensaAsm) -> None:
        # Loop with BEQZ / BNEZ summing 1..10 = 55
        a.movi(3, 10).movi(2, 0)
        a.label("c6_lp").beqz(3, "c6_done").add(2, 2, 3).addi(3, 3, -1).bnez(3, "c6_lp")
        a.label("c6_done").ret()

    def c7(a: XtensaAsm) -> None:
        # Nested CALL0 / RET with stack save of a[0]
        a.addi(1, 1, -16).s32i(0, 1, 0)
        a.movi(2, 11).call0("c7_sub")
        a.l32i(0, 1, 0).addi(1, 1, 16).ret()
        a.align4().label("c7_sub")
        a.addi(1, 1, -16).s32i(0, 1, 0)
        a.addi(2, 2, 19).call0("c7_leaf")
        a.l32i(0, 1, 0).addi(1, 1, 16).ret()
        a.align4().label("c7_leaf")
        a.slli(2, 2, 1).addi(2, 2, 3).ret()

    def c8(a: XtensaAsm) -> None:
        # SYSCALL halts cleanly and preserves a[2]
        a.movi(2, 0x123).addi(2, 2, 7).syscall()

    cases = [
        ("add_sub_addi_addmi", c1),
        ("bitwise_and_or_xor", c2),
        ("shifts_slli_srli_srai", c3),
        ("mem_l8ui_l16ui_l32i_s8i_s16i_s32i", c4),
        ("branches_beq_bne_blt_bge", c5),
        ("loop_beqz_bnez", c6),
        ("nested_call0_ret_stack", c7),
        ("syscall_halt_semantics", c8),
    ]

    asm = XtensaAsm(origin=ESP32_IRAM_BASE)
    entry_labels: List[str] = []
    for idx, (cname, builder) in enumerate(cases):
        asm.align4()
        lbl = f"case_{idx}_{cname}"
        entry_labels.append(lbl)
        asm.label(lbl)
        builder(asm)
    code, labels = asm.finish()
    img = package_esp32_bin([(ESP32_IRAM_BASE, code)], entry_va=labels[entry_labels[0]])
    drv = parse_esp32_bin(img, name="cert_xtensa.bin")
    seeds = [labels[lbl] for lbl in entry_labels]
    lifted = lift_xtensa_driver(drv, prefix="cert_xtensa", strict=True, extra_seeds=seeds)
    lifted_c = lifted.c_source
    if inject_mutation:
        mutated_c = lifted_c.replace(
            "c->a[5] = (uint32_t)(c->a[3] + c->a[4]);",
            "c->a[5] = (uint32_t)(c->a[3] - c->a[4]);",
            1,
        )
        assert mutated_c != lifted_c, "Xtensa certifier mutation control did not match!"
        lifted_c = mutated_c

    ref_results: List[Dict[str, Any]] = []
    for va in seeds:
        rcpu = XtensaRefCPU(bytes(drv.image), image_base=drv.image_base)
        ref_results.append(rcpu.run(va))

    harness = [
        "#include <stdio.h>",
        "#include <string.h>",
        lifted_c,
        f"static const uint32_t SEEDS[{len(seeds)}] = {{ " + ", ".join(f"0x{s:08X}u" for s in seeds) + " };",
        "int main(void) {",
        f"    static uint8_t dram[0x{ESP32_DRAM_SIZE:X}];",
        f"    for (int i = 0; i < {len(seeds)}; ++i) {{",
        "        memset(dram, 0, sizeof(dram));",
        "        janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        f"        janus_bus_map(&bus, 0x{ESP32_DRAM_BASE:08X}u, sizeof(dram), dram, JANUS_MEM_RAM);",
        "        janus_bus_map(&bus, CERT_XTENSA_IMAGE_BASE, CERT_XTENSA_IMAGE_SIZE, (uint8_t *)cert_xtensa_image_bytes, JANUS_MEM_RO);",
        "        janus_xtensa_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        f"        cpu.a[1] = 0x{ESP32_DRAM_STACK_INIT:08X}u; cpu.bus = &bus;",
        "        cert_xtensa_call(&cpu, SEEDS[i]);",
        '        printf("%d %u %u %u %d %u %u %u %u %u\\n",',
        "            i, cpu.a[2], cpu.a[3], cpu.a[4], cpu.halted, cpu.fault,",
        "            bus.fault_count, cpu.a[5], cpu.a[6], cpu.a[7]);",
        "    }",
        "    return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="janus_cert_xtensa_") as td:
        bin_path = Path(td) / "cert_xtensa"
        _compile_arm64_c("\n".join(harness), bin_path)
        out = _run_native_bin(bin_path)

    passed = 0
    failures: List[str] = []
    for line in out.strip().splitlines():
        parts = [int(x) for x in line.split()]
        idx = parts[0]
        got = {
            "a2": parts[1], "a3": parts[2], "a4": parts[3], "halted": parts[4],
            "fault": parts[5], "bus_faults": parts[6],
            "a5": parts[7], "a6": parts[8], "a7": parts[9],
        }
        exp = ref_results[idx]
        ok = (
            got["fault"] == 0 and got["bus_faults"] == 0 and exp["fault"] == 0
            and got["a2"] == exp["a"][2]
            and got["a3"] == exp["a"][3]
            and got["a4"] == exp["a"][4]
            and got["a5"] == exp["a"][5]
            and got["a6"] == exp["a"][6]
            and got["a7"] == exp["a"][7]
            and got["halted"] == exp["halted"]
        )
        if ok:
            passed += 1
        else:
            failures.append(f"{cases[idx][0]}: got={got} exp_a2={exp['a'][2]} exp_halted={exp['halted']}")

    return RiscCertReport(
        arch="xtensa",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=False,
    )


@dataclass
class XtensaTargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_xtensa_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_xtensa(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into native Xtensa LX6 `ESP32_BIN`."""
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _ = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    rodata_secs = _collect_arm64_rodata(drv)

    # Map ARM64 rodata sections into ESP32_IRAM_BASE + 0x1000+ (contiguous inside ESP32_BIN image)
    rodata_map: List[Tuple[int, int, int, bytes]] = []
    next_ro = ESP32_IRAM_BASE + 0x1000
    for va_lo, va_hi, raw in rodata_secs:
        rodata_map.append((va_lo, va_hi, next_ro, raw))
        next_ro = (next_ro + len(raw) + 15) & ~15

    def map_a64_va(va: int) -> int:
        for va_lo, va_hi, xbase, _raw in rodata_map:
            if va_lo <= va < va_hi:
                return xbase + (va - va_lo)
        return va & 0xFFFFFFFF

    def slot_of(r: Optional[int]) -> Optional[int]:
        if r is None:
            return None
        if r == 31:
            return 15
        if 0 <= r <= 14:
            return r
        raise _UnsupportedRecompileOp(f"ARM64 reg x{r} outside Xtensa virtual register file")

    # Xtensa registers during recompiled execution:
    #   a[12] = VREGS base in DRAM (0x3FFE8000, 16 x 4B = 64B)
    #   a[13] = virtual Z flag (1 if equal, 0 otherwise)
    #   a[14], a[15], a[3], a[4] = temporaries
    VREGS_BASE = ESP32_DRAM_BASE + 0x8000
    VSTACK_TOP = ESP32_DRAM_BASE + 0xC000

    a = XtensaAsm(origin=ESP32_IRAM_BASE)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"xt_{tag}_{lbl_seq}"

    def load_v(r: Optional[int], dst: int) -> None:
        sl = slot_of(r)
        if sl is None:
            a.movi(dst, 0)
        else:
            a.l32i(dst, 12, sl * 4)

    def store_v(r: Optional[int], src: int) -> None:
        sl = slot_of(r)
        if sl is not None:
            a.s32i(src, 12, sl * 4)

    def emit_ea(mem_op: Any, dst: int) -> None:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        load_v(base_r, dst)
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            load_v(idx_r, 15)
            a.add(dst, dst, 15)
        disp = int(mem_op.mem.disp)
        if disp != 0:
            if -128 <= disp <= 127:
                a.addi(dst, dst, disp)
            else:
                a.mov_imm32(15, disp)
                a.add(dst, dst, 15)

    a.label("xtensa_entry")
    a.mov_imm32(12, VREGS_BASE)
    a.movi(3, 0)
    for sl in range(16):
        a.s32i(3, 12, sl * 4)
    # x0 = ESP32_MMIO_NE2K_BASE, sp (slot 15) = VSTACK_TOP
    a.mov_imm32(3, ESP32_MMIO_NE2K_BASE).s32i(3, 12, 0)
    a.mov_imm32(3, VSTACK_TOP).s32i(3, 12, 15 * 4)
    a.movi(13, 0)
    a.j(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        a.label(f"a64_{va:x}")

        if mn == "nop":
            a.nop()
            continue
        if mn == "b":
            a.j(f"a64_{int(ops[0].imm):x}")
            continue
        if mn == "ret":
            a.l32i(2, 12, 0)
            a.ret()
            continue
        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            mapped = map_a64_va(int(ops[1].imm))
            a.mov_imm32(3, mapped)
            store_v(rd, 3)
            continue
        if mn in ("mov", "movz", "movn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = (~val if mn == "movn" else val) & 0xFFFFFFFF
                a.mov_imm32(3, val)
                store_v(rd, 3)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                load_v(rs, 3)
                store_v(rd, 3)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported Xtensa mov at 0x{va:x}")
            continue
        if mn in ("add", "sub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_v(rn, 3)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                imm = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    imm <<= op2.shift.value
                if mn == "add":
                    if -128 <= imm <= 127:
                        a.addi(3, 3, imm)
                    else:
                        a.mov_imm32(4, imm).add(3, 3, 4)
                else:
                    if -128 <= -imm <= 127:
                        a.addi(3, 3, -imm)
                    else:
                        a.mov_imm32(4, imm).sub(3, 3, 4)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                load_v(rm, 4)
                if mn == "add":
                    a.add(3, 3, 4)
                else:
                    a.sub(3, 3, 4)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported Xtensa {mn} at 0x{va:x}")
            store_v(rd, 3)
            continue
        if mn == "cmp":
            rn, _ = _a64_reg_info(ops[0].reg)
            load_v(rn, 3)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                a.mov_imm32(4, int(op1.imm) & 0xFFFFFFFF)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                load_v(rm, 4)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported Xtensa cmp at 0x{va:x}")
            eq_l = next_lbl("eq")
            end_l = next_lbl("end")
            a.movi(13, 0)
            a.beq(3, 4, eq_l)
            a.j(end_l)
            a.label(eq_l).movi(13, 1)
            a.label(end_l)
            continue
        if mn in ("b.eq", "b.ne"):
            tgt = f"a64_{int(ops[0].imm):x}"
            skip = next_lbl("skip")
            if mn == "b.eq":
                a.beqz(13, skip)
            else:
                a.bnez(13, skip)
            a.j(tgt)
            a.label(skip)
            continue
        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            load_v(rt, 3)
            tgt = f"a64_{int(ops[1].imm):x}"
            skip = next_lbl("cbz_skip")
            if mn == "cbz":
                a.bnez(3, skip)
            else:
                a.beqz(3, skip)
            a.j(tgt)
            a.label(skip)
            continue
        if mn in ("ldrb", "ldurb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1], 14)
            a.l8ui(3, 14, 0)
            store_v(rt, 3)
            continue
        if mn in ("ldrh", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1], 14)
            a.l16ui(3, 14, 0)
            store_v(rt, 3)
            continue
        if mn in ("ldr", "ldur"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1], 14)
            a.l32i(3, 14, 0)
            store_v(rt, 3)
            continue
        if mn in ("strb", "sturb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1], 14)
            load_v(rt, 3)
            a.s8i(3, 14, 0)
            continue
        if mn in ("strh", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1], 14)
            load_v(rt, 3)
            a.s16i(3, 14, 0)
            continue
        if mn in ("str", "stur"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1], 14)
            load_v(rt, 3)
            a.s32i(3, 14, 0)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for Xtensa at 0x{va:x}: {mn} {ins.op_str}")

    code, labels = a.finish()
    if len(code) > 0x1000:
        raise _UnsupportedRecompileOp(f"Recompiled Xtensa code ({len(code)} B) exceeded 4 KB IRAM budget")
    segs: List[Tuple[int, bytes]] = [(ESP32_IRAM_BASE, code)]
    for _vlo, _vhi, xbase, raw in rodata_map:
        if raw:
            segs.append((xbase, raw))
    return package_esp32_bin(segs, entry_va=labels["xtensa_entry"])


def build_esp32_xtensa_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> XtensaTargetAudit:
    """Recompile a driver into an authentic Espressif ESP32 Xtensa LX6 `ESP32_BIN` image."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name, "xtensa")
    out_path = od / f"{pfx}_esp32.bin"
    c_path = od / f"{pfx}_esp32.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            img_bytes = _translate_arm64_to_xtensa(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            img_bytes = b""
    else:
        reason = f"source arch {src_arch!r} outside direct AArch64->Xtensa scope"
        img_bytes = b""

    if not native_ok:
        stub = XtensaAsm(origin=ESP32_IRAM_BASE)
        stub.label("stub").movi(2, -19).ret()
        code, lbls = stub.finish()
        img_bytes = package_esp32_bin([(ESP32_IRAM_BASE, code)], entry_va=lbls["stub"])

    try:
        parse_esp32_bin(img_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    out_path.write_bytes(img_bytes)
    note = (
        f"Native Xtensa LX6 machine code recompiled directly from {src_arch} into ESP32_BIN ({len(img_bytes)} B)."
        if native_ok
        else f"Portable ESP32_BIN envelope + lifted C emitted ({reason})."
    )
    return XtensaTargetAudit(
        path=str(out_path),
        target="esp32_xtensa_bin",
        source_arch=src_arch,
        format="ESP32_BIN",
        size_bytes=len(img_bytes),
        sha256=hashlib.sha256(img_bytes).hexdigest(),
        native_xtensa_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _run_xtensa_ref_ne2k(drv: LoadedDriver, *, card_present: bool = True) -> Dict[str, Any]:
    nic = WirelessDp8390Model(card_present=card_present)

    def mmio_r(addr: int, _w: int) -> Optional[int]:
        if ESP32_MMIO_NE2K_BASE <= addr < ESP32_MMIO_NE2K_BASE + 16:
            return nic.read_reg(addr - ESP32_MMIO_NE2K_BASE)
        return None

    def mmio_w(addr: int, val: int, _w: int) -> bool:
        if ESP32_MMIO_NE2K_BASE <= addr < ESP32_MMIO_NE2K_BASE + 16:
            nic.write_reg(addr - ESP32_MMIO_NE2K_BASE, val)
            return True
        return False

    cpu = XtensaRefCPU(bytes(drv.image), image_base=drv.image_base, mmio_read=mmio_r, mmio_write=mmio_w)
    st = cpu.run(drv.entry_va)
    return {
        "ret_u32": st["a"][2],
        "ret_i32": st["ret_i32"],
        "fault": st["fault"],
        "init_regs_match": nic.init_regs_match(),
        "tx_kicked": nic.tx_kicked,
        "tx_count": len(nic.tx_frames),
        "tx_frame_raw": nic.tx_frames[-1] if nic.tx_frames else b"",
    }


def _run_xtensa_arm64_ne2k(lifted: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lifted.prefix
    upfx = pfx.upper()
    c_src = f'''#include <stdio.h>
#include <string.h>
{lifted.c_source}
{_dp8390_c_harness_snippet(ESP32_MMIO_NE2K_BASE)}

int main(void) {{
    static uint8_t dram[0x{ESP32_DRAM_SIZE:X}];
    static wmcu_dp8390_t nic;
    memset(dram, 0, sizeof(dram));
    memset(&nic, 0, sizeof(nic));
    nic.card_present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &nic;
    bus.mmio_read = wmcu_mmio_read;
    bus.mmio_write = wmcu_mmio_write;
    janus_bus_map(&bus, 0x{ESP32_DRAM_BASE:08X}u, sizeof(dram), dram, JANUS_MEM_RAM);
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, (uint8_t *){pfx}_image_bytes, JANUS_MEM_RO);
    janus_bus_map(&bus, 0x{ESP32_MMIO_NE2K_BASE:08X}u, 16u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_xtensa_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.a[1] = 0x{ESP32_DRAM_STACK_INIT:08X}u;
    cpu.bus = &bus;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    int init_ok = (nic.regs[1]==0x46 && nic.regs[2]==0x80 && nic.regs[3]==0x46
                   && nic.regs[12]==0x04 && nic.regs[13]==0x00 && nic.regs[14]==0x48);
    printf("META %u %d %u %u %u %d %d %u %u\\n",
           cpu.a[2], (int32_t)cpu.a[2], cpu.fault, bus.fault_count, bus.trap_count,
           init_ok, nic.tx_kicked, nic.tx_count, nic.tx_len);
    printf("FRAME ");
    for (uint16_t i = 0; i < nic.tx_len; ++i) printf("%02x", nic.tx_frame[i]);
    printf("\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_xtensa_arm64_") as td:
        bin_path = Path(td) / f"{pfx}_run"
        _compile_arm64_c(c_src, bin_path)
        out = _run_native_bin(bin_path)

    meta = [l for l in out.splitlines() if l.startswith("META ")][0].split()
    frame_line = [l for l in out.splitlines() if l.startswith("FRAME ")][0]
    hex_str = frame_line[len("FRAME "):].strip()
    return {
        "ret_u32": int(meta[1]),
        "ret_i32": int(meta[2]),
        "fault": int(meta[3]),
        "bus_faults": int(meta[4]),
        "bus_traps": int(meta[5]),
        "init_regs_match": bool(int(meta[6])),
        "tx_kicked": bool(int(meta[7])),
        "tx_count": int(meta[8]),
        "tx_len": int(meta[9]),
        "tx_frame_raw": bytes.fromhex(hex_str) if hex_str else b"",
    }


# ============================================================================
# ============================================================================
# CPU ISA #29: ATMEL / MICROCHIP AVR (arch="avr", format="AVR_FW_BIN")
# ============================================================================
# ============================================================================

AVR_SREG_C = 0x01
AVR_SREG_Z = 0x02
AVR_SREG_N = 0x04
AVR_SREG_V = 0x08
AVR_SREG_S = 0x10
AVR_SREG_H = 0x20
AVR_SREG_T = 0x40
AVR_SREG_I = 0x80

AVR_SP_INIT = 0x08FF
AVR_RET_SENTINEL = 0xFFFE
AVR_SRAM_BASE = 0x0000
AVR_SRAM_SIZE = 0x1000
AVR_LOAD_VA = 0x1000
AVR_MMIO_NE2K_BASE = 0xE000

AVR_FW_MAGIC = b"AVRFW\x00"
AVR_FW_HEADER_SIZE = 28
AVR_MCU_ATMEGA328P = 0x1E95

AVR_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x0A, 0x76, 0x28])
SENTINEL_AVR_MCU = b"JANUS-ATMEL-AVR-ATMEGA!!"
assert len(SENTINEL_AVR_MCU) == 24

AVR_RUNTIME_C = r'''#ifndef JANUS_AVR_RUNTIME_DEFINED
#define JANUS_AVR_RUNTIME_DEFINED

#define AVR_SREG_C 0x01u
#define AVR_SREG_Z 0x02u
#define AVR_SREG_N 0x04u
#define AVR_SREG_V 0x08u
#define AVR_SREG_S 0x10u
#define AVR_SREG_H 0x20u
#define AVR_SREG_T 0x40u
#define AVR_SREG_I 0x80u

#define AVR_RET_SENTINEL 0xFFFEu

typedef struct janus_avr_cpu janus_avr_cpu_t;
typedef void (*janus_avr_import_fn)(janus_avr_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_avr_cpu {
    uint8_t r[32];
    uint8_t sreg;
    uint16_t sp;
    uint32_t pc;
    janus_bus_t *bus;
    janus_avr_import_fn on_import;
    uint64_t block_count;
    int halted;
    uint32_t fault;
    uint64_t insn_count;
};

JANUS_INLINE uint16_t avr_get_pair(const janus_avr_cpu_t *c, int lo_idx) {
    return (uint16_t)((uint16_t)c->r[lo_idx] | ((uint16_t)c->r[lo_idx + 1] << 8));
}

JANUS_INLINE void avr_set_pair(janus_avr_cpu_t *c, int lo_idx, uint16_t val) {
    c->r[lo_idx] = (uint8_t)(val & 0xFFu);
    c->r[lo_idx + 1] = (uint8_t)((val >> 8) & 0xFFu);
}

JANUS_INLINE void avr_push8(janus_avr_cpu_t *c, uint8_t val) {
    janus_mem_w8(c->bus, (uint32_t)c->sp, val);
    c->sp = (uint16_t)(c->sp - 1u);
}

JANUS_INLINE uint8_t avr_pop8(janus_avr_cpu_t *c) {
    c->sp = (uint16_t)(c->sp + 1u);
    return janus_mem_r8(c->bus, (uint32_t)c->sp);
}

JANUS_INLINE void avr_push16(janus_avr_cpu_t *c, uint16_t val) {
    avr_push8(c, (uint8_t)(val & 0xFFu));
    avr_push8(c, (uint8_t)((val >> 8) & 0xFFu));
}

JANUS_INLINE uint16_t avr_pop16(janus_avr_cpu_t *c) {
    uint16_t hi = (uint16_t)avr_pop8(c);
    uint16_t lo = (uint16_t)avr_pop8(c);
    return (uint16_t)((hi << 8) | lo);
}

JANUS_INLINE uint8_t avr_io_read(janus_avr_cpu_t *c, uint8_t port) {
    if (port == 0x3Fu) return c->sreg;
    if (port == 0x3Du) return (uint8_t)(c->sp & 0xFFu);
    if (port == 0x3Eu) return (uint8_t)((c->sp >> 8) & 0xFFu);
    return janus_mem_r8(c->bus, (uint32_t)(0x20u + (uint32_t)port));
}

JANUS_INLINE void avr_io_write(janus_avr_cpu_t *c, uint8_t port, uint8_t val) {
    if (port == 0x3Fu) { c->sreg = val; return; }
    if (port == 0x3Du) { c->sp = (uint16_t)((c->sp & 0xFF00u) | (uint16_t)val); return; }
    if (port == 0x3Eu) { c->sp = (uint16_t)((c->sp & 0x00FFu) | ((uint16_t)val << 8)); return; }
    janus_mem_w8(c->bus, (uint32_t)(0x20u + (uint32_t)port), val);
}

JANUS_INLINE uint8_t avr_add8(janus_avr_cpu_t *c, uint8_t d, uint8_t r, uint8_t cin) {
    uint16_t sum = (uint16_t)d + (uint16_t)r + (uint16_t)cin;
    uint8_t res = (uint8_t)(sum & 0xFFu);
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_H | AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C));
    if (((uint16_t)(d & 0x0Fu) + (uint16_t)(r & 0x0Fu) + (uint16_t)cin) > 0x0Fu) s |= AVR_SREG_H;
    uint8_t v = (uint8_t)(((~(d ^ r)) & (d ^ res) & 0x80u) ? 1u : 0u);
    uint8_t n = (uint8_t)((res & 0x80u) ? 1u : 0u);
    if (v) s |= AVR_SREG_V;
    if (n) s |= AVR_SREG_N;
    if (n ^ v) s |= AVR_SREG_S;
    if (res == 0u) s |= AVR_SREG_Z;
    if (sum > 0xFFu) s |= AVR_SREG_C;
    c->sreg = s;
    return res;
}

JANUS_INLINE uint8_t avr_sub8(janus_avr_cpu_t *c, uint8_t d, uint8_t r, uint8_t cin, int keep_z) {
    uint16_t sub = (uint16_t)r + (uint16_t)cin;
    uint8_t res = (uint8_t)((d - sub) & 0xFFu);
    uint8_t old_z = (uint8_t)(c->sreg & AVR_SREG_Z);
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_H | AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C));
    if ((uint16_t)(d & 0x0Fu) < ((uint16_t)(r & 0x0Fu) + (uint16_t)cin)) s |= AVR_SREG_H;
    uint8_t v = (uint8_t)(((d ^ r) & (d ^ res) & 0x80u) ? 1u : 0u);
    uint8_t n = (uint8_t)((res & 0x80u) ? 1u : 0u);
    if (v) s |= AVR_SREG_V;
    if (n) s |= AVR_SREG_N;
    if (n ^ v) s |= AVR_SREG_S;
    if (keep_z) {
        if (res == 0u) s |= old_z;
    } else {
        if (res == 0u) s |= AVR_SREG_Z;
    }
    if ((uint16_t)d < sub) s |= AVR_SREG_C;
    c->sreg = s;
    return res;
}

JANUS_INLINE uint8_t avr_logic8(janus_avr_cpu_t *c, uint8_t res) {
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z));
    if (res & 0x80u) s |= (AVR_SREG_N | AVR_SREG_S);
    if (res == 0u) s |= AVR_SREG_Z;
    c->sreg = s;
    return res;
}

JANUS_INLINE uint8_t avr_inc8(janus_avr_cpu_t *c, uint8_t d) {
    uint8_t res = (uint8_t)(d + 1u);
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z));
    uint8_t v = (res == 0x80u) ? 1u : 0u;
    uint8_t n = (res & 0x80u) ? 1u : 0u;
    if (v) s |= AVR_SREG_V;
    if (n) s |= AVR_SREG_N;
    if (n ^ v) s |= AVR_SREG_S;
    if (res == 0u) s |= AVR_SREG_Z;
    c->sreg = s;
    return res;
}

JANUS_INLINE uint8_t avr_dec8(janus_avr_cpu_t *c, uint8_t d) {
    uint8_t res = (uint8_t)(d - 1u);
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z));
    uint8_t v = (res == 0x7Fu) ? 1u : 0u;
    uint8_t n = (res & 0x80u) ? 1u : 0u;
    if (v) s |= AVR_SREG_V;
    if (n) s |= AVR_SREG_N;
    if (n ^ v) s |= AVR_SREG_S;
    if (res == 0u) s |= AVR_SREG_Z;
    c->sreg = s;
    return res;
}

JANUS_INLINE uint8_t avr_lsr8(janus_avr_cpu_t *c, uint8_t d) {
    uint8_t cout = (uint8_t)(d & 1u);
    uint8_t res = (uint8_t)(d >> 1);
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C));
    if (cout) s |= (AVR_SREG_C | AVR_SREG_V | AVR_SREG_S);
    if (res == 0u) s |= AVR_SREG_Z;
    c->sreg = s;
    return res;
}

JANUS_INLINE uint8_t avr_asr8(janus_avr_cpu_t *c, uint8_t d) {
    uint8_t cout = (uint8_t)(d & 1u);
    uint8_t res = (uint8_t)((d >> 1) | (d & 0x80u));
    uint8_t s = (uint8_t)(c->sreg & (uint8_t)~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C));
    uint8_t n = (res & 0x80u) ? 1u : 0u;
    uint8_t v = (uint8_t)(n ^ cout);
    if (cout) s |= AVR_SREG_C;
    if (n) s |= AVR_SREG_N;
    if (v) s |= AVR_SREG_V;
    if (n ^ v) s |= AVR_SREG_S;
    if (res == 0u) s |= AVR_SREG_Z;
    c->sreg = s;
    return res;
}

#endif /* JANUS_AVR_RUNTIME_DEFINED */
'''


@dataclass
class DecodedAvrInsn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    rd: int = 0
    rr: int = 0
    imm: int = 0
    bit: int = 0
    target: Optional[int] = None


def decode_avr_insn(buf: Sequence[int], pc: int, *, base: int = 0) -> DecodedAvrInsn:
    """Decode one authentic 16-bit or 32-bit little-endian Atmel AVR instruction."""
    off = pc - base
    if off < 0 or off + 2 > len(buf):
        raise UnsupportedInstructionError(f"AVR fetch out of bounds at 0x{pc:04X}")
    w = buf[off] | (buf[off + 1] << 8)
    raw2 = bytes(buf[off : off + 2])

    if w == 0x0000:
        return DecodedAvrInsn(pc, 2, raw2, "NOP", "")
    if w == 0x9508:
        return DecodedAvrInsn(pc, 2, raw2, "RET", "")
    if w == 0x9598:
        return DecodedAvrInsn(pc, 2, raw2, "BREAK", "")

    # 32-bit LDS / STS
    if (w & 0xFE0F) in (0x9000, 0x9200):
        if off + 4 > len(buf):
            raise UnsupportedInstructionError(f"AVR 32-bit LDS/STS truncated at 0x{pc:04X}")
        k16 = buf[off + 2] | (buf[off + 3] << 8)
        raw4 = bytes(buf[off : off + 4])
        reg = (w >> 4) & 0x1F
        if (w & 0xFE0F) == 0x9000:
            return DecodedAvrInsn(pc, 4, raw4, "LDS", f"r{reg}, 0x{k16:04X}", rd=reg, imm=k16)
        return DecodedAvrInsn(pc, 4, raw4, "STS", f"0x{k16:04X}, r{reg}", rr=reg, imm=k16)

    # Two-register ALU/MOV ops (00xx xxxx)
    hi6 = w & 0xFC00
    d5 = (w >> 4) & 0x1F
    r5 = ((w >> 5) & 0x10) | (w & 0x0F)
    if hi6 == 0x0C00:
        mn = "LSL" if d5 == r5 else "ADD"
        return DecodedAvrInsn(pc, 2, raw2, mn, f"r{d5}" if mn == "LSL" else f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x1C00:
        return DecodedAvrInsn(pc, 2, raw2, "ADC", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x1800:
        return DecodedAvrInsn(pc, 2, raw2, "SUB", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x0800:
        return DecodedAvrInsn(pc, 2, raw2, "SBC", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x1400:
        return DecodedAvrInsn(pc, 2, raw2, "CP", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x0400:
        return DecodedAvrInsn(pc, 2, raw2, "CPC", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x2000:
        return DecodedAvrInsn(pc, 2, raw2, "AND", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x2400:
        return DecodedAvrInsn(pc, 2, raw2, "EOR", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x2800:
        return DecodedAvrInsn(pc, 2, raw2, "OR", f"r{d5}, r{r5}", rd=d5, rr=r5)
    if hi6 == 0x2C00:
        return DecodedAvrInsn(pc, 2, raw2, "MOV", f"r{d5}, r{r5}", rd=d5, rr=r5)

    # Immediate ops (r16..r31)
    hi4 = w & 0xF000
    d_hi = 16 + ((w >> 4) & 0x0F)
    k8 = ((w >> 4) & 0xF0) | (w & 0x0F)
    if hi4 == 0xE000:
        return DecodedAvrInsn(pc, 2, raw2, "LDI", f"r{d_hi}, 0x{k8:02X}", rd=d_hi, imm=k8)
    if hi4 == 0x3000:
        return DecodedAvrInsn(pc, 2, raw2, "CPI", f"r{d_hi}, 0x{k8:02X}", rd=d_hi, imm=k8)
    if hi4 == 0x5000:
        return DecodedAvrInsn(pc, 2, raw2, "SUBI", f"r{d_hi}, 0x{k8:02X}", rd=d_hi, imm=k8)
    if hi4 == 0x4000:
        return DecodedAvrInsn(pc, 2, raw2, "SBCI", f"r{d_hi}, 0x{k8:02X}", rd=d_hi, imm=k8)
    if hi4 == 0x6000:
        return DecodedAvrInsn(pc, 2, raw2, "ORI", f"r{d_hi}, 0x{k8:02X}", rd=d_hi, imm=k8)
    if hi4 == 0x7000:
        return DecodedAvrInsn(pc, 2, raw2, "ANDI", f"r{d_hi}, 0x{k8:02X}", rd=d_hi, imm=k8)

    # RJMP / RCALL
    if hi4 == 0xC000:
        k12 = _sext(w & 0x0FFF, 12)
        tgt = (pc + 2 + 2 * k12) & 0xFFFF
        return DecodedAvrInsn(pc, 2, raw2, "RJMP", f"0x{tgt:04X}", target=tgt)
    if hi4 == 0xD000:
        k12 = _sext(w & 0x0FFF, 12)
        tgt = (pc + 2 + 2 * k12) & 0xFFFF
        return DecodedAvrInsn(pc, 2, raw2, "RCALL", f"0x{tgt:04X}", target=tgt)

    # IN / OUT
    if (w & 0xF800) == 0xB000:
        port = ((w >> 5) & 0x30) | (w & 0x0F)
        return DecodedAvrInsn(pc, 2, raw2, "IN", f"r{d5}, 0x{port:02X}", rd=d5, imm=port)
    if (w & 0xF800) == 0xB800:
        port = ((w >> 5) & 0x30) | (w & 0x0F)
        return DecodedAvrInsn(pc, 2, raw2, "OUT", f"0x{port:02X}, r{d5}", rr=d5, imm=port)

    # Single-register unary & indirect LD/ST & PUSH/POP
    m9 = w & 0xFE0F
    if m9 == 0x9403:
        return DecodedAvrInsn(pc, 2, raw2, "INC", f"r{d5}", rd=d5)
    if m9 == 0x940A:
        return DecodedAvrInsn(pc, 2, raw2, "DEC", f"r{d5}", rd=d5)
    if m9 == 0x9406:
        return DecodedAvrInsn(pc, 2, raw2, "LSR", f"r{d5}", rd=d5)
    if m9 == 0x9405:
        return DecodedAvrInsn(pc, 2, raw2, "ASR", f"r{d5}", rd=d5)
    if m9 == 0x920F:
        return DecodedAvrInsn(pc, 2, raw2, "PUSH", f"r{d5}", rr=d5)
    if m9 == 0x900F:
        return DecodedAvrInsn(pc, 2, raw2, "POP", f"r{d5}", rd=d5)

    # Indirect LD/ST via X (r26:27), Y (r28:29), Z (r30:31)
    ld_map = {
        0x900C: ("LD_X", "X"),
        0x900D: ("LD_X_INC", "X+"),
        0x8008: ("LD_Y", "Y"),
        0x9009: ("LD_Y_INC", "Y+"),
        0x8000: ("LD_Z", "Z"),
        0x9001: ("LD_Z_INC", "Z+"),
    }
    if m9 in ld_map:
        mn, ptr = ld_map[m9]
        return DecodedAvrInsn(pc, 2, raw2, mn, f"r{d5}, {ptr}", rd=d5)
    st_map = {
        0x920C: ("ST_X", "X"),
        0x920D: ("ST_X_INC", "X+"),
        0x8208: ("ST_Y", "Y"),
        0x9209: ("ST_Y_INC", "Y+"),
        0x8200: ("ST_Z", "Z"),
        0x9201: ("ST_Z_INC", "Z+"),
    }
    if m9 in st_map:
        mn, ptr = st_map[m9]
        return DecodedAvrInsn(pc, 2, raw2, mn, f"{ptr}, r{d5}", rr=d5)

    # Conditional branches BRBS / BRBC
    if (w & 0xFC00) == 0xF000:
        sbit = w & 7
        k7 = _sext((w >> 3) & 0x7F, 7)
        tgt = (pc + 2 + 2 * k7) & 0xFFFF
        bname = {0: "BRCS", 1: "BREQ", 2: "BRMI", 4: "BRLT"}.get(sbit, f"BRBS{sbit}")
        return DecodedAvrInsn(pc, 2, raw2, "BRBS", f"{bname} 0x{tgt:04X}", bit=sbit, target=tgt)
    if (w & 0xFC00) == 0xF400:
        sbit = w & 7
        k7 = _sext((w >> 3) & 0x7F, 7)
        tgt = (pc + 2 + 2 * k7) & 0xFFFF
        bname = {0: "BRCC", 1: "BRNE", 2: "BRPL", 4: "BRGE"}.get(sbit, f"BRBC{sbit}")
        return DecodedAvrInsn(pc, 2, raw2, "BRBC", f"{bname} 0x{tgt:04X}", bit=sbit, target=tgt)

    raise UnsupportedInstructionError(f"Unsupported AVR opcode 0x{w:04X} at 0x{pc:04X}")


_AVR_TERM_OPS = {"RJMP", "RCALL", "RET", "BREAK", "BRBS", "BRBC"}


def discover_avr_blocks(
    drv: LoadedDriver,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedAvrInsn]], List[str]]:
    exec_ranges = [
        (s.vaddr, s.vaddr + s.vsize)
        for s in drv.sections
        if s.executable and s.vsize > 0
    ]
    if not exec_ranges:
        exec_ranges = [(drv.image_base, drv.image_base + len(drv.image))]

    def in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    seeds: List[int] = [drv.entry_va]
    if extra_seeds:
        seeds.extend(extra_seeds)
    block_starts: Set[int] = set(seeds)
    insns_by_pc: Dict[int, DecodedAvrInsn] = {}
    unsupported: List[str] = []
    work: List[int] = list(seeds)
    visited: Set[int] = set()

    while work:
        pc = work.pop()
        if pc in visited or not in_exec(pc):
            continue
        while in_exec(pc) and pc not in visited:
            visited.add(pc)
            try:
                ins = decode_avr_insn(drv.image, pc, base=drv.image_base)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            insns_by_pc[pc] = ins
            nxt = (pc + ins.size) & 0xFFFF
            mn = ins.mnemonic
            if mn == "RJMP":
                assert ins.target is not None
                block_starts.add(ins.target)
                work.append(ins.target)
                break
            if mn == "RCALL":
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn in ("RET", "BREAK"):
                break
            if mn in ("BRBS", "BRBC"):
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            pc = nxt

    blocks: Dict[int, List[DecodedAvrInsn]] = {}
    for start in sorted(block_starts):
        if start not in insns_by_pc:
            continue
        cur = start
        blk: List[DecodedAvrInsn] = []
        while cur in insns_by_pc:
            if cur != start and cur in block_starts:
                break
            ins = insns_by_pc[cur]
            blk.append(ins)
            if ins.mnemonic in _AVR_TERM_OPS:
                break
            cur = (cur + ins.size) & 0xFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_avr_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
) -> LiftResult:
    """Lift an Atmel / Microchip AVR `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix if prefix is not None else drv.name, "avr")
    upfx = pfx.upper()
    blocks, unsupported = discover_avr_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable AVR basic blocks discovered in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:04x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:04X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        AVR_RUNTIME_C,
        f"/* Lifted Atmel / Microchip AVR Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:04X}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:04X}u",
        f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{",
    ]
    if not drv.image:
        lines.append("    0x00u")
    else:
        for i in range(0, len(drv.image), 16):
            chunk = drv.image[i : i + 16]
            lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_avr_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_avr_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_avr_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            lines.append(f"    /* 0x{ins.address:04X}: {ins.raw.hex():<8s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:04X}u; c->insn_count++;")
            mn = ins.mnemonic
            nxt = (ins.address + ins.size) & 0xFFFF

            if mn == "NOP":
                lines.append("    (void)0;")
            elif mn == "LDI":
                lines.append(f"    c->r[{ins.rd}] = 0x{ins.imm:02X}u;")
            elif mn == "MOV":
                lines.append(f"    c->r[{ins.rd}] = c->r[{ins.rr}];")
            elif mn in ("ADD", "LSL"):
                lines.append(f"    c->r[{ins.rd}] = avr_add8(c, c->r[{ins.rd}], c->r[{ins.rr}], 0u);")
            elif mn == "ADC":
                lines.append(f"    c->r[{ins.rd}] = avr_add8(c, c->r[{ins.rd}], c->r[{ins.rr}], (uint8_t)(c->sreg & AVR_SREG_C));")
            elif mn == "SUB":
                lines.append(f"    c->r[{ins.rd}] = avr_sub8(c, c->r[{ins.rd}], c->r[{ins.rr}], 0u, 0);")
            elif mn == "SBC":
                lines.append(f"    c->r[{ins.rd}] = avr_sub8(c, c->r[{ins.rd}], c->r[{ins.rr}], (uint8_t)(c->sreg & AVR_SREG_C), 1);")
            elif mn == "SUBI":
                lines.append(f"    c->r[{ins.rd}] = avr_sub8(c, c->r[{ins.rd}], 0x{ins.imm:02X}u, 0u, 0);")
            elif mn == "SBCI":
                lines.append(f"    c->r[{ins.rd}] = avr_sub8(c, c->r[{ins.rd}], 0x{ins.imm:02X}u, (uint8_t)(c->sreg & AVR_SREG_C), 1);")
            elif mn == "CP":
                lines.append(f"    (void)avr_sub8(c, c->r[{ins.rd}], c->r[{ins.rr}], 0u, 0);")
            elif mn == "CPC":
                lines.append(f"    (void)avr_sub8(c, c->r[{ins.rd}], c->r[{ins.rr}], (uint8_t)(c->sreg & AVR_SREG_C), 1);")
            elif mn == "CPI":
                lines.append(f"    (void)avr_sub8(c, c->r[{ins.rd}], 0x{ins.imm:02X}u, 0u, 0);")
            elif mn == "AND":
                lines.append(f"    c->r[{ins.rd}] = avr_logic8(c, (uint8_t)(c->r[{ins.rd}] & c->r[{ins.rr}]));")
            elif mn == "ANDI":
                lines.append(f"    c->r[{ins.rd}] = avr_logic8(c, (uint8_t)(c->r[{ins.rd}] & 0x{ins.imm:02X}u));")
            elif mn == "OR":
                lines.append(f"    c->r[{ins.rd}] = avr_logic8(c, (uint8_t)(c->r[{ins.rd}] | c->r[{ins.rr}]));")
            elif mn == "ORI":
                lines.append(f"    c->r[{ins.rd}] = avr_logic8(c, (uint8_t)(c->r[{ins.rd}] | 0x{ins.imm:02X}u));")
            elif mn == "EOR":
                lines.append(f"    c->r[{ins.rd}] = avr_logic8(c, (uint8_t)(c->r[{ins.rd}] ^ c->r[{ins.rr}]));")
            elif mn == "INC":
                lines.append(f"    c->r[{ins.rd}] = avr_inc8(c, c->r[{ins.rd}]);")
            elif mn == "DEC":
                lines.append(f"    c->r[{ins.rd}] = avr_dec8(c, c->r[{ins.rd}]);")
            elif mn == "LSR":
                lines.append(f"    c->r[{ins.rd}] = avr_lsr8(c, c->r[{ins.rd}]);")
            elif mn == "ASR":
                lines.append(f"    c->r[{ins.rd}] = avr_asr8(c, c->r[{ins.rd}]);")
            elif mn == "PUSH":
                lines.append(f"    avr_push8(c, c->r[{ins.rr}]);")
            elif mn == "POP":
                lines.append(f"    c->r[{ins.rd}] = avr_pop8(c);")
            elif mn == "LDS":
                lines.append(f"    c->r[{ins.rd}] = janus_mem_r8(c->bus, 0x{ins.imm:04X}u);")
            elif mn == "STS":
                lines.append(f"    janus_mem_w8(c->bus, 0x{ins.imm:04X}u, c->r[{ins.rr}]);")
            elif mn in ("LD_X", "LD_X_INC", "LD_Y", "LD_Y_INC", "LD_Z", "LD_Z_INC"):
                pair = {"LD_X": 26, "LD_X_INC": 26, "LD_Y": 28, "LD_Y_INC": 28, "LD_Z": 30, "LD_Z_INC": 30}[mn]
                inc = mn.endswith("_INC")
                lines.append(f"    {{ uint16_t ptr = avr_get_pair(c, {pair}); c->r[{ins.rd}] = janus_mem_r8(c->bus, (uint32_t)ptr);")
                if inc:
                    lines.append(f"      avr_set_pair(c, {pair}, (uint16_t)(ptr + 1u)); }}")
                else:
                    lines.append("    }")
            elif mn in ("ST_X", "ST_X_INC", "ST_Y", "ST_Y_INC", "ST_Z", "ST_Z_INC"):
                pair = {"ST_X": 26, "ST_X_INC": 26, "ST_Y": 28, "ST_Y_INC": 28, "ST_Z": 30, "ST_Z_INC": 30}[mn]
                inc = mn.endswith("_INC")
                lines.append(f"    {{ uint16_t ptr = avr_get_pair(c, {pair}); janus_mem_w8(c->bus, (uint32_t)ptr, c->r[{ins.rr}]);")
                if inc:
                    lines.append(f"      avr_set_pair(c, {pair}, (uint16_t)(ptr + 1u)); }}")
                else:
                    lines.append("    }")
            elif mn == "IN":
                lines.append(f"    c->r[{ins.rd}] = avr_io_read(c, 0x{ins.imm:02X}u);")
            elif mn == "OUT":
                lines.append(f"    avr_io_write(c, 0x{ins.imm:02X}u, c->r[{ins.rr}]);")
            elif mn == "RJMP":
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "RCALL":
                assert ins.target is not None
                lines.append(f"    avr_push16(c, 0x{nxt:04X}u);")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "RET":
                lines.append("    { uint16_t ret_pc = avr_pop16(c);")
                lines.append("      if (ret_pc == AVR_RET_SENTINEL) return;")
                lines.append(f"      c->pc = (uint32_t)ret_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}")
                terminated = True
            elif mn == "BREAK":
                lines.append('    if (c->on_import) { c->on_import(c, (uint32_t)c->r[24], "avr_break"); }')
                lines.append("    c->halted = 1; return;")
                terminated = True
            elif mn == "BRBS":
                assert ins.target is not None
                lines.append(f"    if (c->sreg & (1u << {ins.bit}u)) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BRBC":
                assert ins.target is not None
                lines.append(f"    if (!(c->sreg & (1u << {ins.bit}u))) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            else:
                raise UnsupportedInstructionError(f"AVR lifter unhandled op {mn} at 0x{ins.address:04X}")

        if not terminated:
            fall = (blk[-1].address + blk[-1].size) & 0xFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_avr_cpu_t *c) {{")
    lines.append("    uint32_t target = c->pc;")
    lines.append("    if (target == AVR_RET_SENTINEL) return;")
    lines.append("    switch (target) {")
    for va in sorted(blocks.keys()):
        lines.append(f"    case 0x{va:04X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("    default:")
    lines.append("        c->fault++;")
    lines.append("        c->halted = 1;")
    lines.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    lines.append("        return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_avr_cpu_t *c, uint32_t entry_va) {{")
    lines.append("    avr_push16(c, AVR_RET_SENTINEL);")
    lines.append(f"    c->pc = entry_va; {pfx}_dispatch(c);")
    lines.append("}")

    return LiftResult(
        c_source="\n".join(lines) + "\n",
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="avr",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class AvrAsm:
    """Clean-room two-pass Atmel / Microchip AVR assembler."""

    def __init__(self, origin: int = AVR_LOAD_VA) -> None:
        self.origin = origin
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self._fixups: List[Tuple[int, str, str, int, int]] = []  # (off, kind, label, pc_after, extra)

    @property
    def pc(self) -> int:
        return self.origin + len(self.buf)

    def _emit16(self, w: int) -> "AvrAsm":
        self.buf.extend([w & 0xFF, (w >> 8) & 0xFF])
        return self

    def label(self, name: str) -> "AvrAsm":
        if name in self.labels:
            raise ValueError(f"Duplicate AVR label: {name}")
        self.labels[name] = self.pc
        return self

    def db(self, data: Union[bytes, Sequence[int]]) -> "AvrAsm":
        self.buf.extend(data)
        if len(self.buf) & 1:
            self.buf.append(0)
        return self

    def nop(self) -> "AvrAsm":
        return self._emit16(0x0000)

    def ret(self) -> "AvrAsm":
        return self._emit16(0x9508)

    def brk(self) -> "AvrAsm":
        return self._emit16(0x9598)

    def _alu2(self, op: int, rd: int, rr: int) -> "AvrAsm":
        assert 0 <= rd <= 31 and 0 <= rr <= 31
        w = op | ((rr & 0x10) << 5) | ((rd & 0x1F) << 4) | (rr & 0x0F)
        return self._emit16(w)

    def _imm(self, op: int, rd: int, k8: int) -> "AvrAsm":
        assert 16 <= rd <= 31
        k = k8 & 0xFF
        w = op | ((k & 0xF0) << 4) | ((rd - 16) << 4) | (k & 0x0F)
        return self._emit16(w)

    def ldi(self, rd: int, k8: int) -> "AvrAsm":
        return self._imm(0xE000, rd, k8)

    def ldi16_label(self, r_lo: int, r_hi: int, label: str, addend: int = 0) -> "AvrAsm":
        assert 16 <= r_lo <= 31 and 16 <= r_hi <= 31
        self._fixups.append((len(self.buf), "ldi_lo", label, self.pc, addend))
        self.ldi(r_lo, 0)
        self._fixups.append((len(self.buf), "ldi_hi", label, self.pc, addend))
        self.ldi(r_hi, 0)
        return self

    def mov(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x2C00, rd, rr)

    def add(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x0C00, rd, rr)

    def lsl(self, rd: int) -> "AvrAsm":
        return self.add(rd, rd)

    def adc(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x1C00, rd, rr)

    def sub(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x1800, rd, rr)

    def sbc(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x0800, rd, rr)

    def subi(self, rd: int, k8: int) -> "AvrAsm":
        return self._imm(0x5000, rd, k8)

    def sbci(self, rd: int, k8: int) -> "AvrAsm":
        return self._imm(0x4000, rd, k8)

    def cp(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x1400, rd, rr)

    def cpc(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x0400, rd, rr)

    def cpi(self, rd: int, k8: int) -> "AvrAsm":
        return self._imm(0x3000, rd, k8)

    def and_(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x2000, rd, rr)

    def andi(self, rd: int, k8: int) -> "AvrAsm":
        return self._imm(0x7000, rd, k8)

    def or_(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x2800, rd, rr)

    def ori(self, rd: int, k8: int) -> "AvrAsm":
        return self._imm(0x6000, rd, k8)

    def eor(self, rd: int, rr: int) -> "AvrAsm":
        return self._alu2(0x2400, rd, rr)

    def inc(self, rd: int) -> "AvrAsm":
        return self._emit16(0x9403 | ((rd & 0x1F) << 4))

    def dec(self, rd: int) -> "AvrAsm":
        return self._emit16(0x940A | ((rd & 0x1F) << 4))

    def lsr(self, rd: int) -> "AvrAsm":
        return self._emit16(0x9406 | ((rd & 0x1F) << 4))

    def asr(self, rd: int) -> "AvrAsm":
        return self._emit16(0x9405 | ((rd & 0x1F) << 4))

    def push(self, rr: int) -> "AvrAsm":
        return self._emit16(0x920F | ((rr & 0x1F) << 4))

    def pop(self, rd: int) -> "AvrAsm":
        return self._emit16(0x900F | ((rd & 0x1F) << 4))

    def lds(self, rd: int, k16: int) -> "AvrAsm":
        return self._emit16(0x9000 | ((rd & 0x1F) << 4))._emit16(k16 & 0xFFFF)

    def sts(self, k16: int, rr: int) -> "AvrAsm":
        return self._emit16(0x9200 | ((rr & 0x1F) << 4))._emit16(k16 & 0xFFFF)

    def ld_x(self, rd: int, *, post_inc: bool = False) -> "AvrAsm":
        return self._emit16((0x900D if post_inc else 0x900C) | ((rd & 0x1F) << 4))

    def ld_y(self, rd: int, *, post_inc: bool = False) -> "AvrAsm":
        return self._emit16((0x9009 if post_inc else 0x8008) | ((rd & 0x1F) << 4))

    def ld_z(self, rd: int, *, post_inc: bool = False) -> "AvrAsm":
        return self._emit16((0x9001 if post_inc else 0x8000) | ((rd & 0x1F) << 4))

    def st_x(self, rr: int, *, post_inc: bool = False) -> "AvrAsm":
        return self._emit16((0x920D if post_inc else 0x920C) | ((rr & 0x1F) << 4))

    def st_y(self, rr: int, *, post_inc: bool = False) -> "AvrAsm":
        return self._emit16((0x9209 if post_inc else 0x8208) | ((rr & 0x1F) << 4))

    def st_z(self, rr: int, *, post_inc: bool = False) -> "AvrAsm":
        return self._emit16((0x9201 if post_inc else 0x8200) | ((rr & 0x1F) << 4))

    def in_(self, rd: int, port: int) -> "AvrAsm":
        assert 0 <= port <= 0x3F
        w = 0xB000 | ((port & 0x30) << 5) | ((rd & 0x1F) << 4) | (port & 0x0F)
        return self._emit16(w)

    def out(self, port: int, rr: int) -> "AvrAsm":
        assert 0 <= port <= 0x3F
        w = 0xB800 | ((port & 0x30) << 5) | ((rr & 0x1F) << 4) | (port & 0x0F)
        return self._emit16(w)

    def rjmp(self, label: str) -> "AvrAsm":
        self._fixups.append((len(self.buf), "rjmp", label, self.pc + 2, 0))
        return self._emit16(0xC000)

    def rcall(self, label: str) -> "AvrAsm":
        self._fixups.append((len(self.buf), "rcall", label, self.pc + 2, 0))
        return self._emit16(0xD000)

    def _br(self, base_op: int, bit: int, label: str) -> "AvrAsm":
        self._fixups.append((len(self.buf), "br7", label, self.pc + 2, bit))
        return self._emit16(base_op | (bit & 7))

    def brcs(self, label: str) -> "AvrAsm":
        return self._br(0xF000, 0, label)

    def brlo(self, label: str) -> "AvrAsm":
        return self.brcs(label)

    def breq(self, label: str) -> "AvrAsm":
        return self._br(0xF000, 1, label)

    def brmi(self, label: str) -> "AvrAsm":
        return self._br(0xF000, 2, label)

    def brcc(self, label: str) -> "AvrAsm":
        return self._br(0xF400, 0, label)

    def brsh(self, label: str) -> "AvrAsm":
        return self.brcc(label)

    def brne(self, label: str) -> "AvrAsm":
        return self._br(0xF400, 1, label)

    def brpl(self, label: str) -> "AvrAsm":
        return self._br(0xF400, 2, label)

    def finish(self) -> Tuple[bytes, Dict[str, int]]:
        out = bytearray(self.buf)
        for off, kind, lbl, pc_after, extra in self._fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved AVR label: {lbl}")
            tgt = self.labels[lbl] + extra
            w = out[off] | (out[off + 1] << 8)
            if kind in ("rjmp", "rcall"):
                diff = tgt - pc_after
                if (diff & 1) != 0:
                    raise ValueError(f"AVR {kind} target {lbl} not 16-bit aligned")
                k12 = diff // 2
                if not (-2048 <= k12 <= 2047):
                    raise ValueError(f"AVR {kind} out of range to {lbl}: {k12}")
                w = (w & 0xF000) | (k12 & 0x0FFF)
            elif kind == "br7":
                diff = tgt - pc_after
                k7 = diff // 2
                if not (-64 <= k7 <= 63):
                    raise ValueError(f"AVR branch out of range to {lbl}: {k7}")
                w = (w & 0xFC07) | ((k7 & 0x7F) << 3)
            elif kind == "ldi_lo":
                b = tgt & 0xFF
                w = (w & 0xF0F0) | ((b & 0xF0) << 4) | (b & 0x0F)
            elif kind == "ldi_hi":
                b = (tgt >> 8) & 0xFF
                w = (w & 0xF0F0) | ((b & 0xF0) << 4) | (b & 0x0F)
            else:
                raise ValueError(f"Unknown AVR fixup kind {kind}")
            out[off] = w & 0xFF
            out[off + 1] = (w >> 8) & 0xFF
        return bytes(out), dict(self.labels)


class AvrRefCPU:
    """Independent pure-Python Atmel / Microchip AVR reference CPU."""

    def __init__(
        self,
        image: bytes,
        *,
        image_base: int = AVR_LOAD_VA,
        mmio_read: Optional[Callable[[int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int], bool]] = None,
    ) -> None:
        self.image_base = image_base
        self.image = bytearray(image)
        self.sram = bytearray(0x10000)
        self.sram[image_base : image_base + len(image)] = image
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.r = [0] * 32
        self.sreg = 0
        self.sp = AVR_SP_INIT
        self.pc = 0
        self.halted = 0
        self.fault = 0
        self.insn_count = 0

    def _r8(self, addr: int) -> int:
        addr &= 0xFFFF
        if self.mmio_read is not None:
            mv = self.mmio_read(addr)
            if mv is not None:
                return mv & 0xFF
        return self.sram[addr]

    def _w8(self, addr: int, val: int) -> None:
        addr &= 0xFFFF
        val &= 0xFF
        if self.mmio_write is not None and self.mmio_write(addr, val):
            return
        self.sram[addr] = val

    def _push8(self, val: int) -> None:
        self._w8(self.sp, val & 0xFF)
        self.sp = (self.sp - 1) & 0xFFFF

    def _pop8(self) -> int:
        self.sp = (self.sp + 1) & 0xFFFF
        return self._r8(self.sp)

    def _push16(self, val: int) -> None:
        self._push8(val & 0xFF)
        self._push8((val >> 8) & 0xFF)

    def _pop16(self) -> int:
        hi = self._pop8()
        lo = self._pop8()
        return (hi << 8) | lo

    def _pair(self, lo: int) -> int:
        return self.r[lo] | (self.r[lo + 1] << 8)

    def _set_pair(self, lo: int, val: int) -> None:
        self.r[lo] = val & 0xFF
        self.r[lo + 1] = (val >> 8) & 0xFF

    def _add8(self, d: int, r: int, cin: int) -> int:
        s = d + r + cin
        res = s & 0xFF
        fl = self.sreg & (~(AVR_SREG_H | AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C) & 0xFF)
        if ((d & 0xF) + (r & 0xF) + cin) > 0xF:
            fl |= AVR_SREG_H
        v = 1 if (((~(d ^ r)) & (d ^ res)) & 0x80) else 0
        n = 1 if (res & 0x80) else 0
        if v:
            fl |= AVR_SREG_V
        if n:
            fl |= AVR_SREG_N
        if n ^ v:
            fl |= AVR_SREG_S
        if res == 0:
            fl |= AVR_SREG_Z
        if s > 0xFF:
            fl |= AVR_SREG_C
        self.sreg = fl
        return res

    def _sub8(self, d: int, r: int, cin: int, keep_z: bool) -> int:
        sub = r + cin
        res = (d - sub) & 0xFF
        old_z = self.sreg & AVR_SREG_Z
        fl = self.sreg & (~(AVR_SREG_H | AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C) & 0xFF)
        if (d & 0xF) < ((r & 0xF) + cin):
            fl |= AVR_SREG_H
        v = 1 if (((d ^ r) & (d ^ res)) & 0x80) else 0
        n = 1 if (res & 0x80) else 0
        if v:
            fl |= AVR_SREG_V
        if n:
            fl |= AVR_SREG_N
        if n ^ v:
            fl |= AVR_SREG_S
        if keep_z:
            if res == 0:
                fl |= old_z
        else:
            if res == 0:
                fl |= AVR_SREG_Z
        if d < sub:
            fl |= AVR_SREG_C
        self.sreg = fl
        return res

    def _logic8(self, res: int) -> int:
        res &= 0xFF
        fl = self.sreg & (~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z) & 0xFF)
        if res & 0x80:
            fl |= AVR_SREG_N | AVR_SREG_S
        if res == 0:
            fl |= AVR_SREG_Z
        self.sreg = fl
        return res

    def run(self, entry_va: int, *, max_steps: int = 200000) -> Dict[str, Any]:
        self._push16(AVR_RET_SENTINEL)
        self.pc = entry_va & 0xFFFF
        for _ in range(max_steps):
            ins = decode_avr_insn(self.image, self.pc, base=self.image_base)
            self.insn_count += 1
            mn = ins.mnemonic
            nxt = (self.pc + ins.size) & 0xFFFF

            if mn == "NOP":
                self.pc = nxt
            elif mn == "LDI":
                self.r[ins.rd] = ins.imm & 0xFF
                self.pc = nxt
            elif mn == "MOV":
                self.r[ins.rd] = self.r[ins.rr]
                self.pc = nxt
            elif mn in ("ADD", "LSL"):
                self.r[ins.rd] = self._add8(self.r[ins.rd], self.r[ins.rr], 0)
                self.pc = nxt
            elif mn == "ADC":
                self.r[ins.rd] = self._add8(self.r[ins.rd], self.r[ins.rr], self.sreg & 1)
                self.pc = nxt
            elif mn == "SUB":
                self.r[ins.rd] = self._sub8(self.r[ins.rd], self.r[ins.rr], 0, False)
                self.pc = nxt
            elif mn == "SBC":
                self.r[ins.rd] = self._sub8(self.r[ins.rd], self.r[ins.rr], self.sreg & 1, True)
                self.pc = nxt
            elif mn == "SUBI":
                self.r[ins.rd] = self._sub8(self.r[ins.rd], ins.imm, 0, False)
                self.pc = nxt
            elif mn == "SBCI":
                self.r[ins.rd] = self._sub8(self.r[ins.rd], ins.imm, self.sreg & 1, True)
                self.pc = nxt
            elif mn == "CP":
                self._sub8(self.r[ins.rd], self.r[ins.rr], 0, False)
                self.pc = nxt
            elif mn == "CPC":
                self._sub8(self.r[ins.rd], self.r[ins.rr], self.sreg & 1, True)
                self.pc = nxt
            elif mn == "CPI":
                self._sub8(self.r[ins.rd], ins.imm, 0, False)
                self.pc = nxt
            elif mn == "AND":
                self.r[ins.rd] = self._logic8(self.r[ins.rd] & self.r[ins.rr])
                self.pc = nxt
            elif mn == "ANDI":
                self.r[ins.rd] = self._logic8(self.r[ins.rd] & ins.imm)
                self.pc = nxt
            elif mn == "OR":
                self.r[ins.rd] = self._logic8(self.r[ins.rd] | self.r[ins.rr])
                self.pc = nxt
            elif mn == "ORI":
                self.r[ins.rd] = self._logic8(self.r[ins.rd] | ins.imm)
                self.pc = nxt
            elif mn == "EOR":
                self.r[ins.rd] = self._logic8(self.r[ins.rd] ^ self.r[ins.rr])
                self.pc = nxt
            elif mn == "INC":
                res = (self.r[ins.rd] + 1) & 0xFF
                fl = self.sreg & (~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z) & 0xFF)
                v = 1 if res == 0x80 else 0
                n = 1 if (res & 0x80) else 0
                if v:
                    fl |= AVR_SREG_V
                if n:
                    fl |= AVR_SREG_N
                if n ^ v:
                    fl |= AVR_SREG_S
                if res == 0:
                    fl |= AVR_SREG_Z
                self.sreg = fl
                self.r[ins.rd] = res
                self.pc = nxt
            elif mn == "DEC":
                res = (self.r[ins.rd] - 1) & 0xFF
                fl = self.sreg & (~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z) & 0xFF)
                v = 1 if res == 0x7F else 0
                n = 1 if (res & 0x80) else 0
                if v:
                    fl |= AVR_SREG_V
                if n:
                    fl |= AVR_SREG_N
                if n ^ v:
                    fl |= AVR_SREG_S
                if res == 0:
                    fl |= AVR_SREG_Z
                self.sreg = fl
                self.r[ins.rd] = res
                self.pc = nxt
            elif mn == "LSR":
                cout = self.r[ins.rd] & 1
                res = self.r[ins.rd] >> 1
                fl = self.sreg & (~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C) & 0xFF)
                if cout:
                    fl |= AVR_SREG_C | AVR_SREG_V | AVR_SREG_S
                if res == 0:
                    fl |= AVR_SREG_Z
                self.sreg = fl
                self.r[ins.rd] = res
                self.pc = nxt
            elif mn == "ASR":
                cout = self.r[ins.rd] & 1
                res = (self.r[ins.rd] >> 1) | (self.r[ins.rd] & 0x80)
                fl = self.sreg & (~(AVR_SREG_S | AVR_SREG_V | AVR_SREG_N | AVR_SREG_Z | AVR_SREG_C) & 0xFF)
                n = 1 if (res & 0x80) else 0
                v = n ^ cout
                if cout:
                    fl |= AVR_SREG_C
                if n:
                    fl |= AVR_SREG_N
                if v:
                    fl |= AVR_SREG_V
                if n ^ v:
                    fl |= AVR_SREG_S
                if res == 0:
                    fl |= AVR_SREG_Z
                self.sreg = fl
                self.r[ins.rd] = res
                self.pc = nxt
            elif mn == "PUSH":
                self._push8(self.r[ins.rr])
                self.pc = nxt
            elif mn == "POP":
                self.r[ins.rd] = self._pop8()
                self.pc = nxt
            elif mn == "LDS":
                self.r[ins.rd] = self._r8(ins.imm)
                self.pc = nxt
            elif mn == "STS":
                self._w8(ins.imm, self.r[ins.rr])
                self.pc = nxt
            elif mn in ("LD_X", "LD_X_INC", "LD_Y", "LD_Y_INC", "LD_Z", "LD_Z_INC"):
                pair = {"LD_X": 26, "LD_X_INC": 26, "LD_Y": 28, "LD_Y_INC": 28, "LD_Z": 30, "LD_Z_INC": 30}[mn]
                ptr = self._pair(pair)
                self.r[ins.rd] = self._r8(ptr)
                if mn.endswith("_INC"):
                    self._set_pair(pair, (ptr + 1) & 0xFFFF)
                self.pc = nxt
            elif mn in ("ST_X", "ST_X_INC", "ST_Y", "ST_Y_INC", "ST_Z", "ST_Z_INC"):
                pair = {"ST_X": 26, "ST_X_INC": 26, "ST_Y": 28, "ST_Y_INC": 28, "ST_Z": 30, "ST_Z_INC": 30}[mn]
                ptr = self._pair(pair)
                self._w8(ptr, self.r[ins.rr])
                if mn.endswith("_INC"):
                    self._set_pair(pair, (ptr + 1) & 0xFFFF)
                self.pc = nxt
            elif mn == "IN":
                p = ins.imm & 0x3F
                if p == 0x3F:
                    self.r[ins.rd] = self.sreg
                elif p == 0x3D:
                    self.r[ins.rd] = self.sp & 0xFF
                elif p == 0x3E:
                    self.r[ins.rd] = (self.sp >> 8) & 0xFF
                else:
                    self.r[ins.rd] = self._r8(0x20 + p)
                self.pc = nxt
            elif mn == "OUT":
                p = ins.imm & 0x3F
                v = self.r[ins.rr]
                if p == 0x3F:
                    self.sreg = v
                elif p == 0x3D:
                    self.sp = (self.sp & 0xFF00) | v
                elif p == 0x3E:
                    self.sp = (self.sp & 0x00FF) | (v << 8)
                else:
                    self._w8(0x20 + p, v)
                self.pc = nxt
            elif mn == "RJMP":
                assert ins.target is not None
                self.pc = ins.target
            elif mn == "RCALL":
                assert ins.target is not None
                self._push16(nxt)
                self.pc = ins.target
            elif mn == "RET":
                ret_pc = self._pop16()
                if ret_pc == AVR_RET_SENTINEL:
                    break
                self.pc = ret_pc
            elif mn == "BREAK":
                self.halted = 1
                break
            elif mn == "BRBS":
                assert ins.target is not None
                self.pc = ins.target if (self.sreg & (1 << ins.bit)) else nxt
            elif mn == "BRBC":
                assert ins.target is not None
                self.pc = ins.target if not (self.sreg & (1 << ins.bit)) else nxt
            else:
                self.fault += 1
                break
        else:
            self.fault += 1

        return {
            "r": list(self.r),
            "r24": self.r[24],
            "ret_i16": _sext((self.r[25] << 8) | self.r[24], 16),
            "sreg": self.sreg,
            "sp": self.sp,
            "halted": self.halted,
            "fault": self.fault,
            "insn_count": self.insn_count,
        }


def package_avr_fw_bin(
    code: bytes,
    data: bytes = b"",
    *,
    mcu_id: int = AVR_MCU_ATMEGA328P,
    load_va: int = AVR_LOAD_VA,
    entry_va: Optional[int] = None,
) -> bytes:
    """Package AVR flash code + data into a clean-room CRC-32 protected `AVR_FW_BIN` image."""
    if not code or (len(code) & 1) != 0:
        raise ValueError(f"AVR_FW_BIN code_len ({len(code)}) must be non-zero and 16-bit aligned")
    eva = load_va if entry_va is None else entry_va
    if not (load_va <= eva < load_va + len(code)) or ((eva - load_va) & 1) != 0:
        raise ValueError(f"AVR_FW_BIN entry_va 0x{eva:04X} invalid for code range")
    hdr_prefix = struct.pack("<6sHIIII", AVR_FW_MAGIC, mcu_id & 0xFFFF, load_va, eva, len(code), len(data))
    payload = code + data
    crc = zlib.crc32(hdr_prefix + payload) & 0xFFFFFFFF
    return hdr_prefix + struct.pack("<I", crc) + payload


def parse_avr_fw_bin(raw: bytes, *, name: str = "avr_fw.bin") -> LoadedDriver:
    """Parse and strictly validate an `AVR_FW_BIN` flash container."""
    if len(raw) < AVR_FW_HEADER_SIZE:
        raise ValueError(f"AVR_FW_BIN too small ({len(raw)} B)")
    magic, _mcu_id, load_va, entry_va, code_len, data_len, crc_hdr = struct.unpack_from("<6sHIIIII", raw, 0)
    if magic != AVR_FW_MAGIC:
        raise ValueError(f"AVR_FW_BIN bad magic {magic!r}")
    if len(raw) != AVR_FW_HEADER_SIZE + code_len + data_len:
        raise ValueError(f"AVR_FW_BIN size mismatch: header={AVR_FW_HEADER_SIZE + code_len + data_len}, actual={len(raw)}")
    if code_len == 0 or (code_len & 1) != 0:
        raise ValueError(f"AVR_FW_BIN invalid code_len {code_len}")
    if not (load_va <= entry_va < load_va + code_len) or ((entry_va - load_va) & 1) != 0:
        raise ValueError(f"AVR_FW_BIN entry_va 0x{entry_va:04X} outside code range")
    payload = raw[AVR_FW_HEADER_SIZE:]
    crc_calc = zlib.crc32(raw[:24] + payload) & 0xFFFFFFFF
    if crc_hdr != crc_calc:
        raise ValueError(f"AVR_FW_BIN CRC-32 mismatch: header=0x{crc_hdr:08X}, computed=0x{crc_calc:08X}")

    sections = [
        SectionInfo(
            name=".text",
            vaddr=load_va,
            vsize=code_len,
            raw_size=code_len,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_len > 0:
        sections.append(SectionInfo(
            name=".rodata",
            vaddr=load_va + code_len,
            vsize=data_len,
            raw_size=data_len,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ))
    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="AVR_FW_BIN",
        arch="avr",
        image_base=load_va,
        entry_va=entry_va,
        image=bytearray(payload),
        sections=sections,
    )


def expected_avr_mcu_arp_frame() -> bytes:
    return _build_arp_frame(AVR_ARP_MAC, SENTINEL_AVR_MCU)


def build_sample_avr_fw(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Atmel AVR DP8390/NE2000 sample firmware (`AVR_FW_BIN`)."""
    frame = expected_avr_mcu_arp_frame()
    a = AvrAsm(origin=AVR_LOAD_VA)
    a.label("entry")
    # Probe DP8390 ISR at 0xE007
    a.lds(16, AVR_MMIO_NE2K_BASE + 0x07)
    a.cpi(16, 0xFF)
    a.brne("present")
    a.ldi(24, (-19) & 0xFF).ldi(25, 0xFF)
    a.ret()

    a.label("present")
    # Initialize DP8390 registers
    for reg_off, val in (
        (0x00, 0x21),
        (0x0E, 0x48),
        (0x01, 0x46),
        (0x02, 0x80),
        (0x03, 0x46),
        (0x07, 0xFF),
        (0x00, 0x22),
        (0x0C, 0x04),
        (0x0D, 0x00),
        (0x08, 0x00),
        (0x09, 0x40),
        (0x0A, 0x3C),
        (0x0B, 0x00),
        (0x00, 0x12),
    ):
        a.ldi(16, val).sts(AVR_MMIO_NE2K_BASE + reg_off, 16)

    # Stream 60-byte ARP frame via Z (r30:r31) -> X (r26:r27 = 0xE00F)
    a.ldi16_label(30, 31, "arp_frame")
    a.ldi(26, (AVR_MMIO_NE2K_BASE + 0x0F) & 0xFF)
    a.ldi(27, ((AVR_MMIO_NE2K_BASE + 0x0F) >> 8) & 0xFF)
    a.ldi(17, 60)
    a.label("dma_loop")
    a.ld_z(16, post_inc=True)
    a.st_x(16, post_inc=False)
    a.dec(17)
    a.brne("dma_loop")

    # TX descriptors and kick
    a.ldi(16, 0x40).sts(AVR_MMIO_NE2K_BASE + 0x04, 16)
    a.ldi(16, 0x3C).sts(AVR_MMIO_NE2K_BASE + 0x05, 16)
    a.ldi(16, 0x00).sts(AVR_MMIO_NE2K_BASE + 0x06, 16)
    tx_cr = 0x21 if mutate_break_io else 0x26
    a.ldi(16, tx_cr).sts(AVR_MMIO_NE2K_BASE + 0x00, 16)
    a.ldi(24, 60).ldi(25, 0)
    a.ret()

    a.label("arp_frame")
    code, labels = a.finish()
    return package_avr_fw_bin(code, frame, entry_va=labels["entry"])


def certify_avr_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential/semantic certifier comparing AvrRefCPU vs ARM64 `-O2` lifted C."""

    def c1(a: AvrAsm) -> None:
        # ADD + ADC carry propagation and SREG flags
        a.ldi(16, 0x95).ldi(17, 0x8B).add(16, 17)
        a.ldi(18, 0x10).ldi(19, 0x05).adc(18, 19)
        a.mov(24, 16).mov(25, 18).ret()

    def c2(a: AvrAsm) -> None:
        # SUB / SUBI / CP / CPI and borrow branches (BRCS/BRCC)
        a.ldi(16, 0x20).subi(16, 0x30)  # borrow sets C
        a.ldi(24, 0)
        a.brcs("c2_has_c").rjmp("c2_chk2")
        a.label("c2_has_c").ori(24, 0x01)
        a.label("c2_chk2").ldi(17, 0x50).cpi(17, 0x20)
        a.brcc("c2_no_c").rjmp("c2_done")
        a.label("c2_no_c").ori(24, 0x02)
        a.label("c2_done").mov(25, 16).ret()

    def c3(a: AvrAsm) -> None:
        # AND / ANDI / OR / ORI / EOR / INC / DEC
        a.ldi(16, 0xF0).andi(16, 0x5A).ori(16, 0x03)
        a.ldi(17, 0xAA).eor(16, 17).inc(16).dec(17).and_(16, 17)
        a.ldi(18, 0x0F).or_(16, 18).mov(24, 16).mov(25, 17).ret()

    def c4(a: AvrAsm) -> None:
        # LSL / LSR / ASR + BRMI / BRPL
        a.ldi(16, 0x86).asr(16)   # 0xC3 (negative)
        a.ldi(24, 0)
        a.brmi("c4_neg").rjmp("c4_s2")
        a.label("c4_neg").ori(24, 0x10)
        a.label("c4_s2").ldi(17, 0x35).lsl(17).lsr(17)  # 0x35
        a.brpl("c4_pos").rjmp("c4_done")
        a.label("c4_pos").ori(24, 0x20)
        a.label("c4_done").add(24, 16).mov(25, 17).ret()

    def c5(a: AvrAsm) -> None:
        # LDS / STS + LD/ST via X, Y, Z pairs
        a.ldi(16, 0x42).sts(0x0200, 16)
        a.ldi(26, 0x00).ldi(27, 0x02)  # X = 0x0200
        a.ld_x(17, post_inc=True)
        a.ldi(18, 0x77).st_x(18, post_inc=False)  # [0x0201] = 0x77
        a.ldi(28, 0x01).ldi(29, 0x02)  # Y = 0x0201
        a.ld_y(19, post_inc=False)
        a.ldi(30, 0x02).ldi(31, 0x02)  # Z = 0x0202
        a.add(17, 19).st_z(17, post_inc=False)
        a.lds(24, 0x0202).mov(25, 19).ret()

    def c6(a: AvrAsm) -> None:
        # IN / OUT I/O space (port 0x10 -> data 0x30 + SREG read 0x3F)
        a.ldi(16, 0x5C).out(0x10, 16)
        a.in_(17, 0x10)
        a.cpi(17, 0x5C)
        a.in_(18, 0x3F)  # SREG should have Z=1
        a.mov(24, 17).mov(25, 18).ret()

    def c7(a: AvrAsm) -> None:
        # Nested RCALL / RET + PUSH / POP + loop summing 1..8 = 36
        a.ldi(16, 8).ldi(24, 0)
        a.label("c7_lp").rcall("c7_add").dec(16).brne("c7_lp")
        a.ret()
        a.label("c7_add").push(16).add(24, 16).pop(16).ret()

    def c8(a: AvrAsm) -> None:
        # BREAK halts cleanly and preserves r24
        a.ldi(24, 0x55).ldi(25, 0xAA).brk()

    cases = [
        ("add_adc_flags", c1),
        ("sub_subi_cpi_borrow", c2),
        ("logic_and_or_eor_inc_dec", c3),
        ("shifts_lsl_lsr_asr_sign", c4),
        ("lds_sts_xyz_indirect", c5),
        ("io_in_out_sreg", c6),
        ("rcall_ret_push_pop_loop", c7),
        ("break_halt_semantics", c8),
    ]

    asm = AvrAsm(origin=AVR_LOAD_VA)
    entry_labels: List[str] = []
    for idx, (cname, builder) in enumerate(cases):
        lbl = f"case_{idx}_{cname}"
        entry_labels.append(lbl)
        asm.label(lbl)
        builder(asm)
    code, labels = asm.finish()
    fw = package_avr_fw_bin(code, entry_va=labels[entry_labels[0]])
    drv = parse_avr_fw_bin(fw, name="cert_avr.bin")
    seeds = [labels[lbl] for lbl in entry_labels]
    lifted = lift_avr_driver(drv, prefix="cert_avr", strict=True, extra_seeds=seeds)
    lifted_c = lifted.c_source
    if inject_mutation:
        mutated_c = lifted_c.replace(
            "if (sum > 0xFFu) s |= AVR_SREG_C;",
            "if (sum <= 0xFFu) s |= AVR_SREG_C;",
            1,
        )
        assert mutated_c != lifted_c, "AVR certifier mutation control did not match!"
        lifted_c = mutated_c

    ref_results: List[Dict[str, Any]] = []
    for va in seeds:
        rcpu = AvrRefCPU(bytes(drv.image), image_base=drv.image_base)
        ref_results.append(rcpu.run(va))

    harness = [
        "#include <stdio.h>",
        "#include <string.h>",
        lifted_c,
        f"static const uint32_t SEEDS[{len(seeds)}] = {{ " + ", ".join(f"0x{s:04X}u" for s in seeds) + " };",
        "int main(void) {",
        "    static uint8_t sram[0x1000];",
        f"    for (int i = 0; i < {len(seeds)}; ++i) {{",
        "        memset(sram, 0, sizeof(sram));",
        "        janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "        janus_bus_map(&bus, 0x0000u, sizeof(sram), sram, JANUS_MEM_RAM);",
        "        janus_bus_map(&bus, CERT_AVR_IMAGE_BASE, CERT_AVR_IMAGE_SIZE, (uint8_t *)cert_avr_image_bytes, JANUS_MEM_RO);",
        "        janus_avr_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        f"        cpu.sp = 0x{AVR_SP_INIT:04X}u; cpu.bus = &bus;",
        "        cert_avr_call(&cpu, SEEDS[i]);",
        '        printf("%d %u %u %u %u %d %u %u\\n",',
        "            i, cpu.r[24], cpu.r[25], cpu.sreg, cpu.sp, cpu.halted, cpu.fault, bus.fault_count);",
        "    }",
        "    return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="janus_cert_avr_") as td:
        bin_path = Path(td) / "cert_avr"
        _compile_arm64_c("\n".join(harness), bin_path)
        out = _run_native_bin(bin_path)

    passed = 0
    failures: List[str] = []
    for line in out.strip().splitlines():
        parts = [int(x) for x in line.split()]
        idx = parts[0]
        got = {
            "r24": parts[1], "r25": parts[2], "sreg": parts[3], "sp": parts[4],
            "halted": parts[5], "fault": parts[6], "bus_faults": parts[7],
        }
        exp = ref_results[idx]
        ok = (
            got["fault"] == 0 and got["bus_faults"] == 0 and exp["fault"] == 0
            and got["r24"] == exp["r24"]
            and got["r25"] == exp["r"][25]
            and got["sreg"] == exp["sreg"]
            and got["sp"] == exp["sp"]
            and got["halted"] == exp["halted"]
        )
        if ok:
            passed += 1
        else:
            failures.append(f"{cases[idx][0]}: got={got} exp_r24={exp['r24']} exp_r25={exp['r'][25]} exp_sreg={exp['sreg']}")

    return RiscCertReport(
        arch="avr",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=False,
    )


@dataclass
class AvrTargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_avr_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_avr(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into native Atmel AVR `AVR_FW_BIN`."""
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _ = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    rodata_secs = _collect_arm64_rodata(drv)

    # Concatenate all rodata sections cleanly into the AVR_FW_BIN data payload
    rodata_blob = bytearray()
    rodata_map: List[Tuple[int, int, int]] = []  # (va_lo, va_hi, offset_in_rodata)
    for va_lo, va_hi, raw in rodata_secs:
        rodata_map.append((va_lo, va_hi, len(rodata_blob)))
        rodata_blob.extend(raw)

    def find_rodata_offset(va: int) -> Optional[int]:
        for va_lo, va_hi, ro_off in rodata_map:
            if va_lo <= va < va_hi:
                return ro_off + (va - va_lo)
        return None

    def slot_of(r: Optional[int]) -> Optional[int]:
        if r is None:
            return None
        if r == 31:
            return 15
        if 0 <= r <= 14:
            return r
        raise _UnsupportedRecompileOp(f"ARM64 reg x{r} outside AVR virtual register slots")

    # Virtual 16-bit ARM64 register file in AVR SRAM:
    #   0x0100 + 2*slot (lo), 0x0101 + 2*slot (hi) for slot 0..15
    #   0x0120 = FLAGS_Z (1 if equal, 0 else)
    #   0x0700 = virtual ARM64 stack top (below AVR hardware SP = 0x08FF)
    def vlo(sl: int) -> int:
        return 0x0100 + 2 * sl

    def vhi(sl: int) -> int:
        return 0x0101 + 2 * sl

    FLAGS_Z = 0x0120
    a = AvrAsm(origin=AVR_LOAD_VA)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"avr_{tag}_{lbl_seq}"

    def load_v16(r: Optional[int], r_lo: int, r_hi: int) -> None:
        sl = slot_of(r)
        if sl is None:
            a.ldi(r_lo, 0).ldi(r_hi, 0)
        else:
            a.lds(r_lo, vlo(sl)).lds(r_hi, vhi(sl))

    def store_v16(r: Optional[int], r_lo: int, r_hi: int) -> None:
        sl = slot_of(r)
        if sl is not None:
            a.sts(vlo(sl), r_lo).sts(vhi(sl), r_hi)

    def emit_ea_to_z(mem_op: Any) -> None:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        load_v16(base_r, 30, 31)
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            load_v16(idx_r, 18, 19)
            a.add(30, 18).adc(31, 19)
        disp = int(mem_op.mem.disp) & 0xFFFF
        if disp != 0:
            a.ldi(18, disp & 0xFF).ldi(19, (disp >> 8) & 0xFF)
            a.add(30, 18).adc(31, 19)

    a.label("avr_entry")
    a.ldi(16, 0)
    for sl in range(16):
        a.sts(vlo(sl), 16).sts(vhi(sl), 16)
    a.sts(FLAGS_Z, 16)
    # x0 = AVR_MMIO_NE2K_BASE (0xE000), sp (slot 15) = 0x0700
    a.ldi(16, AVR_MMIO_NE2K_BASE & 0xFF).sts(vlo(0), 16)
    a.ldi(16, (AVR_MMIO_NE2K_BASE >> 8) & 0xFF).sts(vhi(0), 16)
    a.ldi(16, 0x00).sts(vlo(15), 16)
    a.ldi(16, 0x07).sts(vhi(15), 16)
    a.rjmp(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        a.label(f"a64_{va:x}")

        if mn == "nop":
            a.nop()
            continue
        if mn == "b":
            a.rjmp(f"a64_{int(ops[0].imm):x}")
            continue
        if mn == "ret":
            a.lds(24, vlo(0)).lds(25, vhi(0))
            a.ret()
            continue
        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            target_va = int(ops[1].imm)
            ro_off = find_rodata_offset(target_va)
            if ro_off is not None:
                a.ldi16_label(16, 17, "rodata_base", addend=ro_off)
            else:
                a.ldi(16, target_va & 0xFF).ldi(17, (target_va >> 8) & 0xFF)
            store_v16(rd, 16, 17)
            continue
        if mn in ("mov", "movz", "movn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = (~val if mn == "movn" else val) & 0xFFFF
                a.ldi(16, val & 0xFF).ldi(17, (val >> 8) & 0xFF)
                store_v16(rd, 16, 17)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                load_v16(rs, 16, 17)
                store_v16(rd, 16, 17)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported AVR mov at 0x{va:x}")
            continue
        if mn in ("add", "sub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_v16(rn, 16, 17)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                imm = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    imm <<= op2.shift.value
                imm &= 0xFFFF
                if mn == "add":
                    a.ldi(18, imm & 0xFF).ldi(19, (imm >> 8) & 0xFF)
                    a.add(16, 18).adc(17, 19)
                else:
                    a.subi(16, imm & 0xFF).sbci(17, (imm >> 8) & 0xFF)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                load_v16(rm, 18, 19)
                if mn == "add":
                    a.add(16, 18).adc(17, 19)
                else:
                    a.sub(16, 18).sbc(17, 19)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported AVR {mn} at 0x{va:x}")
            store_v16(rd, 16, 17)
            continue
        if mn == "cmp":
            rn, _ = _a64_reg_info(ops[0].reg)
            load_v16(rn, 16, 17)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                imm = int(op1.imm) & 0xFFFF
                a.ldi(18, imm & 0xFF).ldi(19, (imm >> 8) & 0xFF)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                load_v16(rm, 18, 19)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported AVR cmp at 0x{va:x}")
            ne_l = next_lbl("ne")
            end_l = next_lbl("end")
            a.eor(16, 18).eor(17, 19).or_(16, 17)
            a.brne(ne_l)
            a.ldi(20, 1).sts(FLAGS_Z, 20).rjmp(end_l)
            a.label(ne_l).ldi(20, 0).sts(FLAGS_Z, 20)
            a.label(end_l)
            continue
        if mn in ("b.eq", "b.ne"):
            tgt = f"a64_{int(ops[0].imm):x}"
            skip = next_lbl("skip")
            a.lds(20, FLAGS_Z).cpi(20, 0)
            if mn == "b.eq":
                a.breq(skip)
            else:
                a.brne(skip)
            a.rjmp(tgt)
            a.label(skip)
            continue
        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            load_v16(rt, 16, 17)
            tgt = f"a64_{int(ops[1].imm):x}"
            skip = next_lbl("cbz_skip")
            a.or_(16, 17)
            if mn == "cbz":
                a.brne(skip)
            else:
                a.breq(skip)
            a.rjmp(tgt)
            a.label(skip)
            continue
        if mn in ("ldrb", "ldurb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_z(ops[1])
            a.ld_z(16, post_inc=False).ldi(17, 0)
            store_v16(rt, 16, 17)
            continue
        if mn in ("ldr", "ldur", "ldrh", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_z(ops[1])
            a.ld_z(16, post_inc=True).ld_z(17, post_inc=False)
            store_v16(rt, 16, 17)
            continue
        if mn in ("strb", "sturb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_z(ops[1])
            load_v16(rt, 16, 17)
            a.st_z(16, post_inc=False)
            continue
        if mn in ("str", "stur", "strh", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_z(ops[1])
            load_v16(rt, 16, 17)
            a.st_z(16, post_inc=True).st_z(17, post_inc=False)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for AVR at 0x{va:x}: {mn} {ins.op_str}")

    a.label("rodata_base")
    code, labels = a.finish()
    return package_avr_fw_bin(code, bytes(rodata_blob), entry_va=labels["avr_entry"])


def build_avr_mcu_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> AvrTargetAudit:
    """Recompile a driver into an authentic Atmel / Microchip AVR `AVR_FW_BIN` image."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name, "avr")
    out_path = od / f"{pfx}_avr.bin"
    c_path = od / f"{pfx}_avr.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            fw_bytes = _translate_arm64_to_avr(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            fw_bytes = b""
    else:
        reason = f"source arch {src_arch!r} outside direct AArch64->AVR scope"
        fw_bytes = b""

    if not native_ok:
        stub = AvrAsm(origin=AVR_LOAD_VA)
        stub.label("stub").ldi(24, (-19) & 0xFF).ldi(25, 0xFF).ret()
        code, lbls = stub.finish()
        fw_bytes = package_avr_fw_bin(code, entry_va=lbls["stub"])

    try:
        parse_avr_fw_bin(fw_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    out_path.write_bytes(fw_bytes)
    note = (
        f"Native Atmel AVR machine code recompiled directly from {src_arch} into AVR_FW_BIN ({len(fw_bytes)} B)."
        if native_ok
        else f"Portable AVR_FW_BIN envelope + lifted C emitted ({reason})."
    )
    return AvrTargetAudit(
        path=str(out_path),
        target="avr_mcu_fw",
        source_arch=src_arch,
        format="AVR_FW_BIN",
        size_bytes=len(fw_bytes),
        sha256=hashlib.sha256(fw_bytes).hexdigest(),
        native_avr_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _run_avr_ref_ne2k(drv: LoadedDriver, *, card_present: bool = True) -> Dict[str, Any]:
    nic = WirelessDp8390Model(card_present=card_present)

    def mmio_r(addr: int) -> Optional[int]:
        if AVR_MMIO_NE2K_BASE <= addr < AVR_MMIO_NE2K_BASE + 16:
            return nic.read_reg(addr - AVR_MMIO_NE2K_BASE)
        return None

    def mmio_w(addr: int, val: int) -> bool:
        if AVR_MMIO_NE2K_BASE <= addr < AVR_MMIO_NE2K_BASE + 16:
            nic.write_reg(addr - AVR_MMIO_NE2K_BASE, val)
            return True
        return False

    cpu = AvrRefCPU(bytes(drv.image), image_base=drv.image_base, mmio_read=mmio_r, mmio_write=mmio_w)
    st = cpu.run(drv.entry_va)
    return {
        "r24": st["r24"],
        "ret_i16": st["ret_i16"],
        "fault": st["fault"],
        "init_regs_match": nic.init_regs_match(),
        "tx_kicked": nic.tx_kicked,
        "tx_count": len(nic.tx_frames),
        "tx_frame_raw": nic.tx_frames[-1] if nic.tx_frames else b"",
    }


def _run_avr_arm64_ne2k(lifted: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lifted.prefix
    upfx = pfx.upper()
    c_src = f'''#include <stdio.h>
#include <string.h>
{lifted.c_source}
{_dp8390_c_harness_snippet(AVR_MMIO_NE2K_BASE)}

int main(void) {{
    static uint8_t sram[0x1000];
    static wmcu_dp8390_t nic;
    memset(sram, 0, sizeof(sram));
    memset(&nic, 0, sizeof(nic));
    nic.card_present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &nic;
    bus.mmio_read = wmcu_mmio_read;
    bus.mmio_write = wmcu_mmio_write;
    janus_bus_map(&bus, 0x0000u, sizeof(sram), sram, JANUS_MEM_RAM);
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, (uint8_t *){pfx}_image_bytes, JANUS_MEM_RO);
    janus_bus_map(&bus, 0x{AVR_MMIO_NE2K_BASE:04X}u, 16u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_avr_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.sp = 0x{AVR_SP_INIT:04X}u;
    cpu.bus = &bus;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    int init_ok = (nic.regs[1]==0x46 && nic.regs[2]==0x80 && nic.regs[3]==0x46
                   && nic.regs[12]==0x04 && nic.regs[13]==0x00 && nic.regs[14]==0x48);
    int16_t ret16 = (int16_t)(((uint16_t)cpu.r[25] << 8) | (uint16_t)cpu.r[24]);
    printf("META %u %d %u %u %u %d %d %u %u\\n",
           (uint32_t)cpu.r[24], (int)ret16, cpu.fault, bus.fault_count, bus.trap_count,
           init_ok, nic.tx_kicked, nic.tx_count, nic.tx_len);
    printf("FRAME ");
    for (uint16_t i = 0; i < nic.tx_len; ++i) printf("%02x", nic.tx_frame[i]);
    printf("\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_avr_arm64_") as td:
        bin_path = Path(td) / f"{pfx}_run"
        _compile_arm64_c(c_src, bin_path)
        out = _run_native_bin(bin_path)

    meta = [l for l in out.splitlines() if l.startswith("META ")][0].split()
    frame_line = [l for l in out.splitlines() if l.startswith("FRAME ")][0]
    hex_str = frame_line[len("FRAME "):].strip()
    return {
        "r24": int(meta[1]),
        "ret_i16": int(meta[2]),
        "fault": int(meta[3]),
        "bus_faults": int(meta[4]),
        "bus_traps": int(meta[5]),
        "init_regs_match": bool(int(meta[6])),
        "tx_kicked": bool(int(meta[7])),
        "tx_count": int(meta[8]),
        "tx_len": int(meta[9]),
        "tx_frame_raw": bytes.fromhex(hex_str) if hex_str else b"",
    }


# ============================================================================
# ============================================================================
# CPU ISA #30: MICROCHIP PIC18 (arch="pic18", format="PIC18_FW_BIN")
# ============================================================================
# ============================================================================

PIC18_C = 0x01
PIC18_DC = 0x02
PIC18_Z = 0x04
PIC18_OV = 0x08
PIC18_N = 0x10

PIC18_RET_SENTINEL = 0xFFFFFFF0
PIC18_LOAD_VA = 0x2000
PIC18_MMIO_NE2K_BASE = 0x0E00
PIC18_RODATA_RAM_BASE = 0x0200
PIC18_VSTACK_TOP = 0x0780

PIC18_SFR_STATUS = 0xFD8
PIC18_SFR_FSR2L = 0xFD9
PIC18_SFR_FSR2H = 0xFDA
PIC18_SFR_POSTDEC2 = 0xFDD
PIC18_SFR_POSTINC2 = 0xFDE
PIC18_SFR_INDF2 = 0xFDF
PIC18_SFR_BSR = 0xFE0
PIC18_SFR_FSR1L = 0xFE1
PIC18_SFR_FSR1H = 0xFE2
PIC18_SFR_POSTDEC1 = 0xFE5
PIC18_SFR_POSTINC1 = 0xFE6
PIC18_SFR_INDF1 = 0xFE7
PIC18_SFR_WREG = 0xFE8
PIC18_SFR_FSR0L = 0xFE9
PIC18_SFR_FSR0H = 0xFEA
PIC18_SFR_POSTDEC0 = 0xFED
PIC18_SFR_POSTINC0 = 0xFEE
PIC18_SFR_INDF0 = 0xFEF

PIC18_FW_MAGIC = b"PIC18\x00"
PIC18_FW_HEADER_SIZE = 28
PIC18_DEV_18F4550 = 0x4550

PIC18_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x18, 0x45, 0x50])
SENTINEL_PIC18_MCU = b"JANUS-MICROCHIP-PIC18!!!"
assert len(SENTINEL_PIC18_MCU) == 24

PIC18_RUNTIME_C = r'''#ifndef JANUS_PIC18_RUNTIME_DEFINED
#define JANUS_PIC18_RUNTIME_DEFINED

#define PIC18_C  0x01u
#define PIC18_DC 0x02u
#define PIC18_Z  0x04u
#define PIC18_OV 0x08u
#define PIC18_N  0x10u

#define PIC18_RET_SENTINEL 0xFFFFFFF0u

typedef struct janus_pic18_cpu janus_pic18_cpu_t;
typedef void (*janus_pic18_import_fn)(janus_pic18_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_pic18_cpu {
    uint8_t wreg;
    uint8_t status;
    uint8_t bsr;
    uint16_t fsr[3];
    uint8_t stkp;
    uint32_t hw_stack[31];
    uint32_t pc;
    janus_bus_t *bus;
    janus_pic18_import_fn on_import;
    uint64_t block_count;
    int halted;
    uint32_t fault;
    uint64_t insn_count;
};

JANUS_INLINE uint16_t pic18_eff_addr(const janus_pic18_cpu_t *c, uint8_t f, uint8_t a) {
    if (a == 0u) {
        return (f < 0x60u) ? (uint16_t)f : (uint16_t)(0x0F00u | (uint16_t)f);
    }
    return (uint16_t)((((uint16_t)c->bsr & 0x0Fu) << 8) | (uint16_t)f);
}

JANUS_INLINE uint8_t pic18_read_file(janus_pic18_cpu_t *c, uint16_t addr) {
    uint16_t a = (uint16_t)(addr & 0x0FFFu);
    switch (a) {
    case 0xFD8u: return c->status;
    case 0xFD9u: return (uint8_t)(c->fsr[2] & 0xFFu);
    case 0xFDAu: return (uint8_t)((c->fsr[2] >> 8) & 0x0Fu);
    case 0xFDDu: { uint8_t v = janus_mem_r8(c->bus, c->fsr[2]); c->fsr[2] = (uint16_t)((c->fsr[2] - 1u) & 0x0FFFu); return v; }
    case 0xFDEu: { uint8_t v = janus_mem_r8(c->bus, c->fsr[2]); c->fsr[2] = (uint16_t)((c->fsr[2] + 1u) & 0x0FFFu); return v; }
    case 0xFDFu: return janus_mem_r8(c->bus, c->fsr[2]);
    case 0xFE0u: return c->bsr;
    case 0xFE1u: return (uint8_t)(c->fsr[1] & 0xFFu);
    case 0xFE2u: return (uint8_t)((c->fsr[1] >> 8) & 0x0Fu);
    case 0xFE5u: { uint8_t v = janus_mem_r8(c->bus, c->fsr[1]); c->fsr[1] = (uint16_t)((c->fsr[1] - 1u) & 0x0FFFu); return v; }
    case 0xFE6u: { uint8_t v = janus_mem_r8(c->bus, c->fsr[1]); c->fsr[1] = (uint16_t)((c->fsr[1] + 1u) & 0x0FFFu); return v; }
    case 0xFE7u: return janus_mem_r8(c->bus, c->fsr[1]);
    case 0xFE8u: return c->wreg;
    case 0xFE9u: return (uint8_t)(c->fsr[0] & 0xFFu);
    case 0xFEAu: return (uint8_t)((c->fsr[0] >> 8) & 0x0Fu);
    case 0xFEDu: { uint8_t v = janus_mem_r8(c->bus, c->fsr[0]); c->fsr[0] = (uint16_t)((c->fsr[0] - 1u) & 0x0FFFu); return v; }
    case 0xFEEu: { uint8_t v = janus_mem_r8(c->bus, c->fsr[0]); c->fsr[0] = (uint16_t)((c->fsr[0] + 1u) & 0x0FFFu); return v; }
    case 0xFEFu: return janus_mem_r8(c->bus, c->fsr[0]);
    default: return janus_mem_r8(c->bus, (uint32_t)a);
    }
}

JANUS_INLINE void pic18_write_file(janus_pic18_cpu_t *c, uint16_t addr, uint8_t val) {
    uint16_t a = (uint16_t)(addr & 0x0FFFu);
    switch (a) {
    case 0xFD8u: c->status = (uint8_t)(val & 0x1Fu); return;
    case 0xFD9u: c->fsr[2] = (uint16_t)((c->fsr[2] & 0x0F00u) | (uint16_t)val); return;
    case 0xFDAu: c->fsr[2] = (uint16_t)((c->fsr[2] & 0x00FFu) | (((uint16_t)val & 0x0Fu) << 8)); return;
    case 0xFDDu: janus_mem_w8(c->bus, c->fsr[2], val); c->fsr[2] = (uint16_t)((c->fsr[2] - 1u) & 0x0FFFu); return;
    case 0xFDEu: janus_mem_w8(c->bus, c->fsr[2], val); c->fsr[2] = (uint16_t)((c->fsr[2] + 1u) & 0x0FFFu); return;
    case 0xFDFu: janus_mem_w8(c->bus, c->fsr[2], val); return;
    case 0xFE0u: c->bsr = (uint8_t)(val & 0x0Fu); return;
    case 0xFE1u: c->fsr[1] = (uint16_t)((c->fsr[1] & 0x0F00u) | (uint16_t)val); return;
    case 0xFE2u: c->fsr[1] = (uint16_t)((c->fsr[1] & 0x00FFu) | (((uint16_t)val & 0x0Fu) << 8)); return;
    case 0xFE5u: janus_mem_w8(c->bus, c->fsr[1], val); c->fsr[1] = (uint16_t)((c->fsr[1] - 1u) & 0x0FFFu); return;
    case 0xFE6u: janus_mem_w8(c->bus, c->fsr[1], val); c->fsr[1] = (uint16_t)((c->fsr[1] + 1u) & 0x0FFFu); return;
    case 0xFE7u: janus_mem_w8(c->bus, c->fsr[1], val); return;
    case 0xFE8u: c->wreg = val; return;
    case 0xFE9u: c->fsr[0] = (uint16_t)((c->fsr[0] & 0x0F00u) | (uint16_t)val); return;
    case 0xFEAu: c->fsr[0] = (uint16_t)((c->fsr[0] & 0x00FFu) | (((uint16_t)val & 0x0Fu) << 8)); return;
    case 0xFEDu: janus_mem_w8(c->bus, c->fsr[0], val); c->fsr[0] = (uint16_t)((c->fsr[0] - 1u) & 0x0FFFu); return;
    case 0xFEEu: janus_mem_w8(c->bus, c->fsr[0], val); c->fsr[0] = (uint16_t)((c->fsr[0] + 1u) & 0x0FFFu); return;
    case 0xFEFu: janus_mem_w8(c->bus, c->fsr[0], val); return;
    default: janus_mem_w8(c->bus, (uint32_t)a, val); return;
    }
}

JANUS_INLINE uint8_t pic18_set_zn(janus_pic18_cpu_t *c, uint8_t res) {
    uint8_t s = (uint8_t)(c->status & (uint8_t)~(PIC18_Z | PIC18_N));
    if (res == 0u) s |= PIC18_Z;
    if (res & 0x80u) s |= PIC18_N;
    c->status = s;
    return res;
}

JANUS_INLINE uint8_t pic18_add8(janus_pic18_cpu_t *c, uint8_t a, uint8_t b, uint8_t cin) {
    uint16_t sum = (uint16_t)a + (uint16_t)b + (uint16_t)cin;
    uint8_t res = (uint8_t)(sum & 0xFFu);
    uint8_t s = 0u;
    if (sum > 0xFFu) s |= PIC18_C;
    if (((uint16_t)(a & 0x0Fu) + (uint16_t)(b & 0x0Fu) + (uint16_t)cin) > 0x0Fu) s |= PIC18_DC;
    if (res == 0u) s |= PIC18_Z;
    if (((~(a ^ b)) & (a ^ res) & 0x80u) != 0u) s |= PIC18_OV;
    if (res & 0x80u) s |= PIC18_N;
    c->status = s;
    return res;
}

JANUS_INLINE uint8_t pic18_sub8(janus_pic18_cpu_t *c, uint8_t a, uint8_t b, uint8_t borrow) {
    uint16_t sub = (uint16_t)b + (uint16_t)borrow;
    uint8_t res = (uint8_t)((a - sub) & 0xFFu);
    uint8_t s = 0u;
    if ((uint16_t)a >= sub) s |= PIC18_C;
    if ((uint16_t)(a & 0x0Fu) >= ((uint16_t)(b & 0x0Fu) + (uint16_t)borrow)) s |= PIC18_DC;
    if (res == 0u) s |= PIC18_Z;
    if (((a ^ b) & (a ^ res) & 0x80u) != 0u) s |= PIC18_OV;
    if (res & 0x80u) s |= PIC18_N;
    c->status = s;
    return res;
}

#endif /* JANUS_PIC18_RUNTIME_DEFINED */
'''


def _pic18_is_2word(w0: int) -> bool:
    return (
        (w0 & 0xF000) == 0xC000
        or (w0 & 0xFFC0) == 0xEE00
        or (w0 & 0xFF00) == 0xEF00
        or (w0 & 0xFE00) == 0xEC00
    )


@dataclass
class DecodedPic18Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    f: int = 0
    d: int = 0
    a: int = 0
    imm: int = 0
    fs12: int = 0
    fd12: int = 0
    target: Optional[int] = None
    skip_target: Optional[int] = None


def decode_pic18_insn(buf: Sequence[int], pc: int, *, base: int = 0) -> DecodedPic18Insn:
    """Decode one authentic 16-bit or 32-bit little-endian Microchip PIC18 instruction."""
    off = pc - base
    if off < 0 or off + 2 > len(buf):
        raise UnsupportedInstructionError(f"PIC18 fetch out of bounds at 0x{pc:06X}")
    w = buf[off] | (buf[off + 1] << 8)
    raw2 = bytes(buf[off : off + 2])

    if w == 0x0000:
        return DecodedPic18Insn(pc, 2, raw2, "NOP", "")
    if w == 0x0003:
        return DecodedPic18Insn(pc, 2, raw2, "SLEEP", "")
    if w in (0x0012, 0x0013):
        return DecodedPic18Insn(pc, 2, raw2, "RETURN", "")

    # 32-bit (2-word) instructions
    if (w & 0xF000) == 0xC000:  # MOVFF fs, fd
        if off + 4 > len(buf):
            raise UnsupportedInstructionError(f"PIC18 MOVFF truncated at 0x{pc:06X}")
        w1 = buf[off + 2] | (buf[off + 3] << 8)
        if (w1 & 0xF000) != 0xF000:
            raise UnsupportedInstructionError(f"PIC18 MOVFF bad second word 0x{w1:04X} at 0x{pc:06X}")
        fs = w & 0x0FFF
        fd = w1 & 0x0FFF
        return DecodedPic18Insn(pc, 4, bytes(buf[off : off + 4]), "MOVFF", f"0x{fs:03X}, 0x{fd:03X}", fs12=fs, fd12=fd)
    if (w & 0xFFC0) == 0xEE00:  # LFSR f, k12
        if off + 4 > len(buf):
            raise UnsupportedInstructionError(f"PIC18 LFSR truncated at 0x{pc:06X}")
        w1 = buf[off + 2] | (buf[off + 3] << 8)
        if (w1 & 0xFF00) != 0xF000:
            raise UnsupportedInstructionError(f"PIC18 LFSR bad second word 0x{w1:04X} at 0x{pc:06X}")
        fidx = (w >> 4) & 3
        if fidx > 2:
            raise UnsupportedInstructionError(f"PIC18 LFSR invalid FSR index {fidx} at 0x{pc:06X}")
        k12 = ((w & 0x0F) << 8) | (w1 & 0xFF)
        return DecodedPic18Insn(pc, 4, bytes(buf[off : off + 4]), "LFSR", f"{fidx}, 0x{k12:03X}", f=fidx, imm=k12)
    if (w & 0xFF00) == 0xEF00:  # GOTO k20
        if off + 4 > len(buf):
            raise UnsupportedInstructionError(f"PIC18 GOTO truncated at 0x{pc:06X}")
        w1 = buf[off + 2] | (buf[off + 3] << 8)
        if (w1 & 0xF000) != 0xF000:
            raise UnsupportedInstructionError(f"PIC18 GOTO bad second word 0x{w1:04X} at 0x{pc:06X}")
        tgt = (((w1 & 0x0FFF) << 8) | (w & 0xFF)) << 1
        return DecodedPic18Insn(pc, 4, bytes(buf[off : off + 4]), "GOTO", f"0x{tgt:06X}", target=tgt)

    # Literal ops
    hi8 = w & 0xFF00
    k8 = w & 0xFF
    if hi8 == 0x0E00:
        return DecodedPic18Insn(pc, 2, raw2, "MOVLW", f"0x{k8:02X}", imm=k8)
    if hi8 == 0x0F00:
        return DecodedPic18Insn(pc, 2, raw2, "ADDLW", f"0x{k8:02X}", imm=k8)
    if hi8 == 0x0800:
        return DecodedPic18Insn(pc, 2, raw2, "SUBLW", f"0x{k8:02X}", imm=k8)
    if hi8 == 0x0900:
        return DecodedPic18Insn(pc, 2, raw2, "IORLW", f"0x{k8:02X}", imm=k8)
    if hi8 == 0x0A00:
        return DecodedPic18Insn(pc, 2, raw2, "XORLW", f"0x{k8:02X}", imm=k8)
    if hi8 == 0x0B00:
        return DecodedPic18Insn(pc, 2, raw2, "ANDLW", f"0x{k8:02X}", imm=k8)
    if (w & 0xFFF0) == 0x0100:
        return DecodedPic18Insn(pc, 2, raw2, "MOVLB", f"0x{w & 0xF:X}", imm=w & 0xF)

    # Conditional branches
    if hi8 in (0xE000, 0xE100, 0xE200, 0xE300):
        bmn = {0xE000: "BZ", 0xE100: "BNZ", 0xE200: "BC", 0xE300: "BNC"}[hi8]
        tgt = (pc + 2 + 2 * _sext(k8, 8)) & 0x1FFFFE
        return DecodedPic18Insn(pc, 2, raw2, bmn, f"0x{tgt:06X}", target=tgt)

    # Unconditional BRA / RCALL
    if (w & 0xF800) == 0xD000:
        tgt = (pc + 2 + 2 * _sext(w & 0x7FF, 11)) & 0x1FFFFE
        return DecodedPic18Insn(pc, 2, raw2, "BRA", f"0x{tgt:06X}", target=tgt)
    if (w & 0xF800) == 0xD800:
        tgt = (pc + 2 + 2 * _sext(w & 0x7FF, 11)) & 0x1FFFFE
        return DecodedPic18Insn(pc, 2, raw2, "RCALL", f"0x{tgt:06X}", target=tgt)

    # Byte-oriented file register ops (d, a, f)
    hi6 = w & 0xFC00
    d = (w >> 9) & 1
    a_bit = (w >> 8) & 1
    f = w & 0xFF
    byte_map = {
        0x1000: "IORWF",
        0x1400: "ANDWF",
        0x1800: "XORWF",
        0x2000: "ADDWFC",
        0x2400: "ADDWF",
        0x2800: "INCF",
        0x0400: "DECF",
        0x4000: "RRNCF",
        0x4400: "RLNCF",
        0x5000: "MOVF",
        0x5800: "SUBWFB",
        0x5C00: "SUBWF",
    }
    if hi6 in byte_map:
        mn = byte_map[hi6]
        return DecodedPic18Insn(pc, 2, raw2, mn, f"0x{f:02X}, {d}, {a_bit}", f=f, d=d, a=a_bit)

    # Single-operand file ops (a, f)
    hi7 = w & 0xFE00
    if hi7 == 0x6E00:
        return DecodedPic18Insn(pc, 2, raw2, "MOVWF", f"0x{f:02X}, {a_bit}", f=f, a=a_bit)
    if hi7 == 0x6A00:
        return DecodedPic18Insn(pc, 2, raw2, "CLRF", f"0x{f:02X}, {a_bit}", f=f, a=a_bit)
    if hi7 == 0x6800:
        return DecodedPic18Insn(pc, 2, raw2, "SETF", f"0x{f:02X}, {a_bit}", f=f, a=a_bit)
    if hi7 in (0x6000, 0x6200, 0x6400):
        mn = {0x6000: "CPFSLT", 0x6200: "CPFSEQ", 0x6400: "CPFSGT"}[hi7]
        next_sz = 2
        if off + 4 <= len(buf):
            nw = buf[off + 2] | (buf[off + 3] << 8)
            if _pic18_is_2word(nw):
                next_sz = 4
        skip_tgt = (pc + 2 + next_sz) & 0x1FFFFE
        return DecodedPic18Insn(pc, 2, raw2, mn, f"0x{f:02X}, {a_bit}", f=f, a=a_bit, skip_target=skip_tgt)

    raise UnsupportedInstructionError(f"Unsupported PIC18 opcode 0x{w:04X} at 0x{pc:06X}")


_PIC18_SKIP_OPS = {"CPFSEQ", "CPFSGT", "CPFSLT"}
_PIC18_COND_BR = {"BZ", "BNZ", "BC", "BNC"}
_PIC18_TERM_OPS = _PIC18_SKIP_OPS | _PIC18_COND_BR | {"BRA", "GOTO", "RCALL", "RETURN", "SLEEP"}


def discover_pic18_blocks(
    drv: LoadedDriver,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedPic18Insn]], List[str]]:
    exec_ranges = [
        (s.vaddr, s.vaddr + s.vsize)
        for s in drv.sections
        if s.executable and s.vsize > 0
    ]
    if not exec_ranges:
        exec_ranges = [(drv.image_base, drv.image_base + len(drv.image))]

    def in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    seeds: List[int] = [drv.entry_va]
    if extra_seeds:
        seeds.extend(extra_seeds)
    block_starts: Set[int] = set(seeds)
    insns_by_pc: Dict[int, DecodedPic18Insn] = {}
    unsupported: List[str] = []
    work: List[int] = list(seeds)
    visited: Set[int] = set()

    while work:
        pc = work.pop()
        if pc in visited or not in_exec(pc):
            continue
        while in_exec(pc) and pc not in visited:
            visited.add(pc)
            try:
                ins = decode_pic18_insn(drv.image, pc, base=drv.image_base)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            insns_by_pc[pc] = ins
            nxt = (pc + ins.size) & 0x1FFFFE
            mn = ins.mnemonic
            if mn in ("BRA", "GOTO"):
                assert ins.target is not None
                block_starts.add(ins.target)
                work.append(ins.target)
                break
            if mn == "RCALL":
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn in ("RETURN", "SLEEP"):
                break
            if mn in _PIC18_COND_BR:
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn in _PIC18_SKIP_OPS:
                assert ins.skip_target is not None
                block_starts.add(ins.skip_target)
                block_starts.add(nxt)
                work.append(ins.skip_target)
                work.append(nxt)
                break
            pc = nxt

    blocks: Dict[int, List[DecodedPic18Insn]] = {}
    for start in sorted(block_starts):
        if start not in insns_by_pc:
            continue
        cur = start
        blk: List[DecodedPic18Insn] = []
        while cur in insns_by_pc:
            if cur != start and cur in block_starts:
                break
            ins = insns_by_pc[cur]
            blk.append(ins)
            if ins.mnemonic in _PIC18_TERM_OPS:
                break
            cur = (cur + ins.size) & 0x1FFFFE
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_pic18_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
) -> LiftResult:
    """Lift a Microchip PIC18 `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix if prefix is not None else drv.name, "pic18")
    upfx = pfx.upper()
    blocks, unsupported = discover_pic18_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable PIC18 basic blocks discovered in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:06x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:06X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        PIC18_RUNTIME_C,
        f"/* Lifted Microchip PIC18 Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:06X}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:06X}u",
        f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{",
    ]
    if not drv.image:
        lines.append("    0x00u")
    else:
        for i in range(0, len(drv.image), 16):
            chunk = drv.image[i : i + 16]
            lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_pic18_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_pic18_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_pic18_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            lines.append(f"    /* 0x{ins.address:06X}: {ins.raw.hex():<8s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:06X}u; c->insn_count++;")
            mn = ins.mnemonic
            nxt = (ins.address + ins.size) & 0x1FFFFE

            if mn == "NOP":
                lines.append("    (void)0;")
            elif mn == "MOVLW":
                lines.append(f"    c->wreg = 0x{ins.imm:02X}u;")
            elif mn == "ADDLW":
                lines.append(f"    c->wreg = pic18_add8(c, c->wreg, 0x{ins.imm:02X}u, 0u);")
            elif mn == "SUBLW":
                lines.append(f"    c->wreg = pic18_sub8(c, 0x{ins.imm:02X}u, c->wreg, 0u);")
            elif mn == "ANDLW":
                lines.append(f"    c->wreg = pic18_set_zn(c, (uint8_t)(c->wreg & 0x{ins.imm:02X}u));")
            elif mn == "IORLW":
                lines.append(f"    c->wreg = pic18_set_zn(c, (uint8_t)(c->wreg | 0x{ins.imm:02X}u));")
            elif mn == "XORLW":
                lines.append(f"    c->wreg = pic18_set_zn(c, (uint8_t)(c->wreg ^ 0x{ins.imm:02X}u));")
            elif mn == "MOVLB":
                lines.append(f"    c->bsr = 0x{ins.imm & 0xF:X}u;")
            elif mn == "MOVWF":
                lines.append(f"    pic18_write_file(c, pic18_eff_addr(c, 0x{ins.f:02X}u, {ins.a}u), c->wreg);")
            elif mn == "CLRF":
                lines.append(f"    pic18_write_file(c, pic18_eff_addr(c, 0x{ins.f:02X}u, {ins.a}u), 0u); c->status |= PIC18_Z;")
            elif mn == "SETF":
                lines.append(f"    pic18_write_file(c, pic18_eff_addr(c, 0x{ins.f:02X}u, {ins.a}u), 0xFFu);")
            elif mn == "LFSR":
                lines.append(f"    c->fsr[{ins.f}] = 0x{ins.imm:03X}u;")
            elif mn == "MOVFF":
                lines.append(f"    pic18_write_file(c, 0x{ins.fd12:03X}u, pic18_read_file(c, 0x{ins.fs12:03X}u));")
            elif mn in ("MOVF", "ADDWF", "ADDWFC", "SUBWF", "SUBWFB", "ANDWF", "IORWF", "XORWF", "INCF", "DECF", "RLNCF", "RRNCF"):
                lines.append(f"    {{ uint16_t ea = pic18_eff_addr(c, 0x{ins.f:02X}u, {ins.a}u); uint8_t fv = pic18_read_file(c, ea);")
                if mn == "MOVF":
                    lines.append("      uint8_t res = pic18_set_zn(c, fv);")
                elif mn == "ADDWF":
                    lines.append("      uint8_t res = pic18_add8(c, fv, c->wreg, 0u);")
                elif mn == "ADDWFC":
                    lines.append("      uint8_t res = pic18_add8(c, fv, c->wreg, (uint8_t)(c->status & PIC18_C));")
                elif mn == "SUBWF":
                    lines.append("      uint8_t res = pic18_sub8(c, fv, c->wreg, 0u);")
                elif mn == "SUBWFB":
                    lines.append("      uint8_t res = pic18_sub8(c, fv, c->wreg, (c->status & PIC18_C) ? 0u : 1u);")
                elif mn == "ANDWF":
                    lines.append("      uint8_t res = pic18_set_zn(c, (uint8_t)(fv & c->wreg));")
                elif mn == "IORWF":
                    lines.append("      uint8_t res = pic18_set_zn(c, (uint8_t)(fv | c->wreg));")
                elif mn == "XORWF":
                    lines.append("      uint8_t res = pic18_set_zn(c, (uint8_t)(fv ^ c->wreg));")
                elif mn == "INCF":
                    lines.append("      uint8_t res = pic18_add8(c, fv, 1u, 0u);")
                elif mn == "DECF":
                    lines.append("      uint8_t res = pic18_sub8(c, fv, 1u, 0u);")
                elif mn == "RLNCF":
                    lines.append("      uint8_t res = pic18_set_zn(c, (uint8_t)((fv << 1) | ((fv >> 7) & 1u)));")
                elif mn == "RRNCF":
                    lines.append("      uint8_t res = pic18_set_zn(c, (uint8_t)((fv >> 1) | ((fv & 1u) << 7)));")
                if ins.d == 0:
                    lines.append("      c->wreg = res; }")
                else:
                    lines.append("      pic18_write_file(c, ea, res); }")
            elif mn in _PIC18_SKIP_OPS:
                assert ins.skip_target is not None
                cmp_op = {"CPFSEQ": "==", "CPFSGT": ">", "CPFSLT": "<"}[mn]
                lines.append(f"    if (pic18_read_file(c, pic18_eff_addr(c, 0x{ins.f:02X}u, {ins.a}u)) {cmp_op} c->wreg) {{ {jump_expr(ins.skip_target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn in _PIC18_COND_BR:
                assert ins.target is not None
                cond_expr = {
                    "BZ": "(c->status & PIC18_Z)",
                    "BNZ": "!(c->status & PIC18_Z)",
                    "BC": "(c->status & PIC18_C)",
                    "BNC": "!(c->status & PIC18_C)",
                }[mn]
                lines.append(f"    if ({cond_expr}) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn in ("BRA", "GOTO"):
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "RCALL":
                assert ins.target is not None
                lines.append(f"    if (c->stkp < 31u) {{ c->hw_stack[c->stkp++] = 0x{nxt:06X}u; }} else {{ c->fault++; c->halted = 1; return; }}")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "RETURN":
                lines.append("    if (c->stkp == 0u) return;")
                lines.append("    { uint32_t ret_pc = c->hw_stack[--c->stkp];")
                lines.append("      if (ret_pc == PIC18_RET_SENTINEL) return;")
                lines.append(f"      c->pc = ret_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}")
                terminated = True
            elif mn == "SLEEP":
                lines.append('    if (c->on_import) { c->on_import(c, (uint32_t)c->wreg, "pic18_sleep"); }')
                lines.append("    c->halted = 1; return;")
                terminated = True
            else:
                raise UnsupportedInstructionError(f"PIC18 lifter unhandled op {mn} at 0x{ins.address:06X}")

        if not terminated:
            fall = (blk[-1].address + blk[-1].size) & 0x1FFFFE
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_pic18_cpu_t *c) {{")
    lines.append("    uint32_t target = c->pc;")
    lines.append("    if (target == PIC18_RET_SENTINEL) return;")
    lines.append("    switch (target) {")
    for va in sorted(blocks.keys()):
        lines.append(f"    case 0x{va:06X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("    default:")
    lines.append("        c->fault++;")
    lines.append("        c->halted = 1;")
    lines.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    lines.append("        return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_pic18_cpu_t *c, uint32_t entry_va) {{")
    lines.append("    c->stkp = 0u;")
    lines.append("    c->hw_stack[c->stkp++] = PIC18_RET_SENTINEL;")
    lines.append(f"    c->pc = entry_va; {pfx}_dispatch(c);")
    lines.append("}")

    return LiftResult(
        c_source="\n".join(lines) + "\n",
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="pic18",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class Pic18Asm:
    """Clean-room two-pass Microchip PIC18 assembler."""

    def __init__(self, origin: int = PIC18_LOAD_VA) -> None:
        self.origin = origin
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self._fixups: List[Tuple[int, str, str, int]] = []

    @property
    def pc(self) -> int:
        return self.origin + len(self.buf)

    def _emit16(self, w: int) -> "Pic18Asm":
        self.buf.extend([w & 0xFF, (w >> 8) & 0xFF])
        return self

    def label(self, name: str) -> "Pic18Asm":
        if name in self.labels:
            raise ValueError(f"Duplicate PIC18 label: {name}")
        self.labels[name] = self.pc
        return self

    def nop(self) -> "Pic18Asm":
        return self._emit16(0x0000)

    def sleep(self) -> "Pic18Asm":
        return self._emit16(0x0003)

    def return_(self) -> "Pic18Asm":
        return self._emit16(0x0012)

    def movlw(self, k: int) -> "Pic18Asm":
        return self._emit16(0x0E00 | (k & 0xFF))

    def addlw(self, k: int) -> "Pic18Asm":
        return self._emit16(0x0F00 | (k & 0xFF))

    def sublw(self, k: int) -> "Pic18Asm":
        return self._emit16(0x0800 | (k & 0xFF))

    def iorlw(self, k: int) -> "Pic18Asm":
        return self._emit16(0x0900 | (k & 0xFF))

    def xorlw(self, k: int) -> "Pic18Asm":
        return self._emit16(0x0A00 | (k & 0xFF))

    def andlw(self, k: int) -> "Pic18Asm":
        return self._emit16(0x0B00 | (k & 0xFF))

    def movlb(self, bank: int) -> "Pic18Asm":
        return self._emit16(0x0100 | (bank & 0x0F))

    def _byteop(self, base_op: int, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._emit16(base_op | ((d & 1) << 9) | ((a & 1) << 8) | (f & 0xFF))

    def movf(self, f: int, d: int = 0, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x5000, f, d, a)

    def addwf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x2400, f, d, a)

    def addwfc(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x2000, f, d, a)

    def subwf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x5C00, f, d, a)

    def subwfb(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x5800, f, d, a)

    def andwf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x1400, f, d, a)

    def iorwf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x1000, f, d, a)

    def xorwf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x1800, f, d, a)

    def incf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x2800, f, d, a)

    def decf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x0400, f, d, a)

    def rlncf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x4400, f, d, a)

    def rrncf(self, f: int, d: int = 1, a: int = 0) -> "Pic18Asm":
        return self._byteop(0x4000, f, d, a)

    def movwf(self, f: int, a: int = 0) -> "Pic18Asm":
        return self._emit16(0x6E00 | ((a & 1) << 8) | (f & 0xFF))

    def clrf(self, f: int, a: int = 0) -> "Pic18Asm":
        return self._emit16(0x6A00 | ((a & 1) << 8) | (f & 0xFF))

    def setf(self, f: int, a: int = 0) -> "Pic18Asm":
        return self._emit16(0x6800 | ((a & 1) << 8) | (f & 0xFF))

    def cpfseq(self, f: int, a: int = 0) -> "Pic18Asm":
        return self._emit16(0x6200 | ((a & 1) << 8) | (f & 0xFF))

    def cpfsgt(self, f: int, a: int = 0) -> "Pic18Asm":
        return self._emit16(0x6400 | ((a & 1) << 8) | (f & 0xFF))

    def cpfslt(self, f: int, a: int = 0) -> "Pic18Asm":
        return self._emit16(0x6000 | ((a & 1) << 8) | (f & 0xFF))

    def lfsr(self, fsr_idx: int, k12: int) -> "Pic18Asm":
        assert 0 <= fsr_idx <= 2
        k = k12 & 0x0FFF
        w0 = 0xEE00 | (fsr_idx << 4) | ((k >> 8) & 0x0F)
        w1 = 0xF000 | (k & 0xFF)
        return self._emit16(w0)._emit16(w1)

    def movff(self, fs12: int, fd12: int) -> "Pic18Asm":
        return self._emit16(0xC000 | (fs12 & 0x0FFF))._emit16(0xF000 | (fd12 & 0x0FFF))

    def _br8(self, base_op: int, label: str) -> "Pic18Asm":
        self._fixups.append((len(self.buf), "br8", label, self.pc + 2))
        return self._emit16(base_op)

    def bz(self, label: str) -> "Pic18Asm":
        return self._br8(0xE000, label)

    def bnz(self, label: str) -> "Pic18Asm":
        return self._br8(0xE100, label)

    def bc(self, label: str) -> "Pic18Asm":
        return self._br8(0xE200, label)

    def bnc(self, label: str) -> "Pic18Asm":
        return self._br8(0xE300, label)

    def bra(self, label: str) -> "Pic18Asm":
        self._fixups.append((len(self.buf), "br11", label, self.pc + 2))
        return self._emit16(0xD000)

    def rcall(self, label: str) -> "Pic18Asm":
        self._fixups.append((len(self.buf), "br11", label, self.pc + 2))
        return self._emit16(0xD800)

    def goto(self, label: str) -> "Pic18Asm":
        self._fixups.append((len(self.buf), "goto20", label, self.pc + 4))
        return self._emit16(0xEF00)._emit16(0xF000)

    def finish(self) -> Tuple[bytes, Dict[str, int]]:
        out = bytearray(self.buf)
        for off, kind, lbl, pc_after in self._fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved PIC18 label: {lbl}")
            tgt = self.labels[lbl]
            if (tgt & 1) != 0:
                raise ValueError(f"PIC18 target {lbl} (0x{tgt:06X}) must be 16-bit aligned")
            if kind == "br8":
                n8 = (tgt - pc_after) // 2
                if not (-128 <= n8 <= 127):
                    raise ValueError(f"PIC18 br8 out of range to {lbl}: {n8}")
                w = (out[off] | (out[off + 1] << 8)) & 0xFF00
                w |= n8 & 0xFF
                out[off] = w & 0xFF
                out[off + 1] = (w >> 8) & 0xFF
            elif kind == "br11":
                n11 = (tgt - pc_after) // 2
                if not (-1024 <= n11 <= 1023):
                    raise ValueError(f"PIC18 br11 out of range to {lbl}: {n11}")
                w = (out[off] | (out[off + 1] << 8)) & 0xF800
                w |= n11 & 0x7FF
                out[off] = w & 0xFF
                out[off + 1] = (w >> 8) & 0xFF
            elif kind == "goto20":
                k20 = (tgt >> 1) & 0xFFFFF
                w0 = 0xEF00 | (k20 & 0xFF)
                w1 = 0xF000 | ((k20 >> 8) & 0x0FFF)
                out[off] = w0 & 0xFF
                out[off + 1] = (w0 >> 8) & 0xFF
                out[off + 2] = w1 & 0xFF
                out[off + 3] = (w1 >> 8) & 0xFF
            else:
                raise ValueError(f"Unknown PIC18 fixup kind {kind}")
        return bytes(out), dict(self.labels)


class Pic18RefCPU:
    """Independent pure-Python Microchip PIC18 reference CPU."""

    def __init__(
        self,
        image: bytes,
        *,
        image_base: int = PIC18_LOAD_VA,
        mmio_read: Optional[Callable[[int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int], bool]] = None,
    ) -> None:
        self.image_base = image_base
        self.image = bytearray(image)
        self.ram = bytearray(0x1000)
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.wreg = 0
        self.status = 0
        self.bsr = 0
        self.fsr = [0, 0, 0]
        self.stkp = 0
        self.hw_stack = [0] * 31
        self.pc = 0
        self.halted = 0
        self.fault = 0
        self.insn_count = 0

    def _bus_r8(self, addr: int) -> int:
        a = addr & 0x0FFF
        if self.mmio_read is not None:
            mv = self.mmio_read(a)
            if mv is not None:
                return mv & 0xFF
        return self.ram[a]

    def _bus_w8(self, addr: int, val: int) -> None:
        a = addr & 0x0FFF
        val &= 0xFF
        if self.mmio_write is not None and self.mmio_write(a, val):
            return
        self.ram[a] = val

    def _eff(self, f: int, a: int) -> int:
        if a == 0:
            return f if f < 0x60 else (0x0F00 | f)
        return ((self.bsr & 0x0F) << 8) | f

    def _rf(self, addr: int) -> int:
        a = addr & 0x0FFF
        if a == PIC18_SFR_STATUS:
            return self.status
        if a == PIC18_SFR_BSR:
            return self.bsr
        if a == PIC18_SFR_WREG:
            return self.wreg
        if a == PIC18_SFR_FSR0L:
            return self.fsr[0] & 0xFF
        if a == PIC18_SFR_FSR0H:
            return (self.fsr[0] >> 8) & 0x0F
        if a == PIC18_SFR_FSR1L:
            return self.fsr[1] & 0xFF
        if a == PIC18_SFR_FSR1H:
            return (self.fsr[1] >> 8) & 0x0F
        if a == PIC18_SFR_FSR2L:
            return self.fsr[2] & 0xFF
        if a == PIC18_SFR_FSR2H:
            return (self.fsr[2] >> 8) & 0x0F
        if a == PIC18_SFR_INDF0:
            return self._bus_r8(self.fsr[0])
        if a == PIC18_SFR_POSTINC0:
            v = self._bus_r8(self.fsr[0])
            self.fsr[0] = (self.fsr[0] + 1) & 0x0FFF
            return v
        if a == PIC18_SFR_POSTDEC0:
            v = self._bus_r8(self.fsr[0])
            self.fsr[0] = (self.fsr[0] - 1) & 0x0FFF
            return v
        if a == PIC18_SFR_INDF1:
            return self._bus_r8(self.fsr[1])
        if a == PIC18_SFR_POSTINC1:
            v = self._bus_r8(self.fsr[1])
            self.fsr[1] = (self.fsr[1] + 1) & 0x0FFF
            return v
        if a == PIC18_SFR_POSTDEC1:
            v = self._bus_r8(self.fsr[1])
            self.fsr[1] = (self.fsr[1] - 1) & 0x0FFF
            return v
        if a == PIC18_SFR_INDF2:
            return self._bus_r8(self.fsr[2])
        if a == PIC18_SFR_POSTINC2:
            v = self._bus_r8(self.fsr[2])
            self.fsr[2] = (self.fsr[2] + 1) & 0x0FFF
            return v
        if a == PIC18_SFR_POSTDEC2:
            v = self._bus_r8(self.fsr[2])
            self.fsr[2] = (self.fsr[2] - 1) & 0x0FFF
            return v
        return self._bus_r8(a)

    def _wf(self, addr: int, val: int) -> None:
        a = addr & 0x0FFF
        v = val & 0xFF
        if a == PIC18_SFR_STATUS:
            self.status = v & 0x1F
            return
        if a == PIC18_SFR_BSR:
            self.bsr = v & 0x0F
            return
        if a == PIC18_SFR_WREG:
            self.wreg = v
            return
        if a == PIC18_SFR_FSR0L:
            self.fsr[0] = (self.fsr[0] & 0x0F00) | v
            return
        if a == PIC18_SFR_FSR0H:
            self.fsr[0] = (self.fsr[0] & 0x00FF) | ((v & 0x0F) << 8)
            return
        if a == PIC18_SFR_FSR1L:
            self.fsr[1] = (self.fsr[1] & 0x0F00) | v
            return
        if a == PIC18_SFR_FSR1H:
            self.fsr[1] = (self.fsr[1] & 0x00FF) | ((v & 0x0F) << 8)
            return
        if a == PIC18_SFR_FSR2L:
            self.fsr[2] = (self.fsr[2] & 0x0F00) | v
            return
        if a == PIC18_SFR_FSR2H:
            self.fsr[2] = (self.fsr[2] & 0x00FF) | ((v & 0x0F) << 8)
            return
        if a == PIC18_SFR_INDF0:
            self._bus_w8(self.fsr[0], v)
            return
        if a == PIC18_SFR_POSTINC0:
            self._bus_w8(self.fsr[0], v)
            self.fsr[0] = (self.fsr[0] + 1) & 0x0FFF
            return
        if a == PIC18_SFR_POSTDEC0:
            self._bus_w8(self.fsr[0], v)
            self.fsr[0] = (self.fsr[0] - 1) & 0x0FFF
            return
        if a == PIC18_SFR_INDF1:
            self._bus_w8(self.fsr[1], v)
            return
        if a == PIC18_SFR_POSTINC1:
            self._bus_w8(self.fsr[1], v)
            self.fsr[1] = (self.fsr[1] + 1) & 0x0FFF
            return
        if a == PIC18_SFR_POSTDEC1:
            self._bus_w8(self.fsr[1], v)
            self.fsr[1] = (self.fsr[1] - 1) & 0x0FFF
            return
        if a == PIC18_SFR_INDF2:
            self._bus_w8(self.fsr[2], v)
            return
        if a == PIC18_SFR_POSTINC2:
            self._bus_w8(self.fsr[2], v)
            self.fsr[2] = (self.fsr[2] + 1) & 0x0FFF
            return
        if a == PIC18_SFR_POSTDEC2:
            self._bus_w8(self.fsr[2], v)
            self.fsr[2] = (self.fsr[2] - 1) & 0x0FFF
            return
        self._bus_w8(a, v)

    def _set_zn(self, res: int) -> int:
        res &= 0xFF
        s = self.status & (~(PIC18_Z | PIC18_N) & 0x1F)
        if res == 0:
            s |= PIC18_Z
        if res & 0x80:
            s |= PIC18_N
        self.status = s
        return res

    def _add8(self, a: int, b: int, cin: int) -> int:
        tot = a + b + cin
        res = tot & 0xFF
        s = 0
        if tot > 0xFF:
            s |= PIC18_C
        if ((a & 0x0F) + (b & 0x0F) + cin) > 0x0F:
            s |= PIC18_DC
        if res == 0:
            s |= PIC18_Z
        if ((~(a ^ b)) & (a ^ res) & 0x80) != 0:
            s |= PIC18_OV
        if res & 0x80:
            s |= PIC18_N
        self.status = s
        return res

    def _sub8(self, a: int, b: int, borrow: int) -> int:
        sub = b + borrow
        res = (a - sub) & 0xFF
        s = 0
        if a >= sub:
            s |= PIC18_C
        if (a & 0x0F) >= ((b & 0x0F) + borrow):
            s |= PIC18_DC
        if res == 0:
            s |= PIC18_Z
        if ((a ^ b) & (a ^ res) & 0x80) != 0:
            s |= PIC18_OV
        if res & 0x80:
            s |= PIC18_N
        self.status = s
        return res

    def run(self, entry_va: int, *, max_steps: int = 200000) -> Dict[str, Any]:
        self.stkp = 0
        self.hw_stack[self.stkp] = PIC18_RET_SENTINEL
        self.stkp += 1
        self.pc = entry_va & 0x1FFFFE
        for _ in range(max_steps):
            ins = decode_pic18_insn(self.image, self.pc, base=self.image_base)
            self.insn_count += 1
            mn = ins.mnemonic
            nxt = (self.pc + ins.size) & 0x1FFFFE

            if mn == "NOP":
                self.pc = nxt
            elif mn == "MOVLW":
                self.wreg = ins.imm & 0xFF
                self.pc = nxt
            elif mn == "ADDLW":
                self.wreg = self._add8(self.wreg, ins.imm, 0)
                self.pc = nxt
            elif mn == "SUBLW":
                self.wreg = self._sub8(ins.imm, self.wreg, 0)
                self.pc = nxt
            elif mn == "ANDLW":
                self.wreg = self._set_zn(self.wreg & ins.imm)
                self.pc = nxt
            elif mn == "IORLW":
                self.wreg = self._set_zn(self.wreg | ins.imm)
                self.pc = nxt
            elif mn == "XORLW":
                self.wreg = self._set_zn(self.wreg ^ ins.imm)
                self.pc = nxt
            elif mn == "MOVLB":
                self.bsr = ins.imm & 0x0F
                self.pc = nxt
            elif mn == "MOVWF":
                self._wf(self._eff(ins.f, ins.a), self.wreg)
                self.pc = nxt
            elif mn == "CLRF":
                self._wf(self._eff(ins.f, ins.a), 0)
                self.status |= PIC18_Z
                self.pc = nxt
            elif mn == "SETF":
                self._wf(self._eff(ins.f, ins.a), 0xFF)
                self.pc = nxt
            elif mn == "LFSR":
                self.fsr[ins.f] = ins.imm & 0x0FFF
                self.pc = nxt
            elif mn == "MOVFF":
                self._wf(ins.fd12, self._rf(ins.fs12))
                self.pc = nxt
            elif mn in ("MOVF", "ADDWF", "ADDWFC", "SUBWF", "SUBWFB", "ANDWF", "IORWF", "XORWF", "INCF", "DECF", "RLNCF", "RRNCF"):
                ea = self._eff(ins.f, ins.a)
                fv = self._rf(ea)
                if mn == "MOVF":
                    res = self._set_zn(fv)
                elif mn == "ADDWF":
                    res = self._add8(fv, self.wreg, 0)
                elif mn == "ADDWFC":
                    res = self._add8(fv, self.wreg, self.status & PIC18_C)
                elif mn == "SUBWF":
                    res = self._sub8(fv, self.wreg, 0)
                elif mn == "SUBWFB":
                    res = self._sub8(fv, self.wreg, 0 if (self.status & PIC18_C) else 1)
                elif mn == "ANDWF":
                    res = self._set_zn(fv & self.wreg)
                elif mn == "IORWF":
                    res = self._set_zn(fv | self.wreg)
                elif mn == "XORWF":
                    res = self._set_zn(fv ^ self.wreg)
                elif mn == "INCF":
                    res = self._add8(fv, 1, 0)
                elif mn == "DECF":
                    res = self._sub8(fv, 1, 0)
                elif mn == "RLNCF":
                    res = self._set_zn(((fv << 1) | ((fv >> 7) & 1)) & 0xFF)
                else:
                    res = self._set_zn(((fv >> 1) | ((fv & 1) << 7)) & 0xFF)
                if ins.d == 0:
                    self.wreg = res
                else:
                    self._wf(ea, res)
                self.pc = nxt
            elif mn in _PIC18_SKIP_OPS:
                assert ins.skip_target is not None
                fv = self._rf(self._eff(ins.f, ins.a))
                cond = (fv == self.wreg) if mn == "CPFSEQ" else ((fv > self.wreg) if mn == "CPFSGT" else (fv < self.wreg))
                self.pc = ins.skip_target if cond else nxt
            elif mn == "BZ":
                assert ins.target is not None
                self.pc = ins.target if (self.status & PIC18_Z) else nxt
            elif mn == "BNZ":
                assert ins.target is not None
                self.pc = ins.target if not (self.status & PIC18_Z) else nxt
            elif mn == "BC":
                assert ins.target is not None
                self.pc = ins.target if (self.status & PIC18_C) else nxt
            elif mn == "BNC":
                assert ins.target is not None
                self.pc = ins.target if not (self.status & PIC18_C) else nxt
            elif mn in ("BRA", "GOTO"):
                assert ins.target is not None
                self.pc = ins.target
            elif mn == "RCALL":
                assert ins.target is not None
                if self.stkp >= 31:
                    self.fault += 1
                    self.halted = 1
                    break
                self.hw_stack[self.stkp] = nxt
                self.stkp += 1
                self.pc = ins.target
            elif mn == "RETURN":
                if self.stkp == 0:
                    break
                self.stkp -= 1
                ret_pc = self.hw_stack[self.stkp]
                if ret_pc == PIC18_RET_SENTINEL:
                    break
                self.pc = ret_pc
            elif mn == "SLEEP":
                self.halted = 1
                break
            else:
                self.fault += 1
                break
        else:
            self.fault += 1

        return {
            "wreg": self.wreg,
            "ret_i8": _sext(self.wreg, 8),
            "status": self.status,
            "bsr": self.bsr,
            "fsr": list(self.fsr),
            "stkp": self.stkp,
            "halted": self.halted,
            "fault": self.fault,
            "insn_count": self.insn_count,
        }


def package_pic18_fw_bin(
    code: bytes,
    data: bytes = b"",
    *,
    dev_id: int = PIC18_DEV_18F4550,
    load_va: int = PIC18_LOAD_VA,
    entry_va: Optional[int] = None,
) -> bytes:
    """Package PIC18 flash code + data into a clean-room CRC-32 protected `PIC18_FW_BIN` container."""
    if not code or (len(code) & 1) != 0:
        raise ValueError(f"PIC18_FW_BIN code_len ({len(code)}) must be non-zero and 16-bit aligned")
    eva = load_va if entry_va is None else entry_va
    if not (load_va <= eva < load_va + len(code)) or ((eva - load_va) & 1) != 0:
        raise ValueError(f"PIC18_FW_BIN entry_va 0x{eva:06X} invalid for code range")
    hdr_prefix = struct.pack("<6sHIIII", PIC18_FW_MAGIC, dev_id & 0xFFFF, load_va, eva, len(code), len(data))
    payload = code + data
    crc = zlib.crc32(hdr_prefix + payload) & 0xFFFFFFFF
    return hdr_prefix + struct.pack("<I", crc) + payload


def parse_pic18_fw_bin(raw: bytes, *, name: str = "pic18_fw.bin") -> LoadedDriver:
    """Parse and strictly validate a `PIC18_FW_BIN` flash container."""
    if len(raw) < PIC18_FW_HEADER_SIZE:
        raise ValueError(f"PIC18_FW_BIN too small ({len(raw)} B)")
    magic, _dev_id, load_va, entry_va, code_len, data_len, crc_hdr = struct.unpack_from("<6sHIIIII", raw, 0)
    if magic != PIC18_FW_MAGIC:
        raise ValueError(f"PIC18_FW_BIN bad magic {magic!r}")
    if len(raw) != PIC18_FW_HEADER_SIZE + code_len + data_len:
        raise ValueError(f"PIC18_FW_BIN size mismatch: header={PIC18_FW_HEADER_SIZE + code_len + data_len}, actual={len(raw)}")
    if code_len == 0 or (code_len & 1) != 0:
        raise ValueError(f"PIC18_FW_BIN invalid code_len {code_len}")
    if not (load_va <= entry_va < load_va + code_len) or ((entry_va - load_va) & 1) != 0:
        raise ValueError(f"PIC18_FW_BIN entry_va 0x{entry_va:06X} outside code range")
    payload = raw[PIC18_FW_HEADER_SIZE:]
    crc_calc = zlib.crc32(raw[:24] + payload) & 0xFFFFFFFF
    if crc_hdr != crc_calc:
        raise ValueError(f"PIC18_FW_BIN CRC-32 mismatch: header=0x{crc_hdr:08X}, computed=0x{crc_calc:08X}")

    sections = [
        SectionInfo(
            name=".text",
            vaddr=load_va,
            vsize=code_len,
            raw_size=code_len,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_len > 0:
        sections.append(SectionInfo(
            name=".rodata",
            vaddr=load_va + code_len,
            vsize=data_len,
            raw_size=data_len,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ))
    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="PIC18_FW_BIN",
        arch="pic18",
        image_base=load_va,
        entry_va=entry_va,
        image=bytearray(payload),
        sections=sections,
    )


def expected_pic18_mcu_arp_frame() -> bytes:
    return _build_arp_frame(PIC18_ARP_MAC, SENTINEL_PIC18_MCU)


def build_sample_pic18_fw(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Microchip PIC18 DP8390/NE2000 sample firmware (`PIC18_FW_BIN`)."""
    frame = expected_pic18_mcu_arp_frame()
    a = Pic18Asm(origin=PIC18_LOAD_VA)
    a.label("entry")
    # Probe DP8390 ISR at 0xE07 via FSR0
    a.lfsr(0, PIC18_MMIO_NE2K_BASE + 0x07)
    a.movf(PIC18_SFR_INDF0 & 0xFF, d=0, a=0)  # W = [0xE07]
    a.movwf(0x10, a=0)
    a.movlw(0xFF)
    a.cpfseq(0x10, a=0)
    a.bra("present")
    a.movlw((-19) & 0xFF)
    a.return_()

    a.label("present")
    # Load 60-byte ARP frame into PIC18 Data RAM at PIC18_RODATA_RAM_BASE (0x200)
    a.lfsr(0, PIC18_RODATA_RAM_BASE)
    for b in frame:
        a.movlw(b).movwf(PIC18_SFR_POSTINC0 & 0xFF, a=0)

    # Initialize DP8390 registers at 0xE00..0xE0F via LFSR/MOVFF
    for reg_off, val in (
        (0x00, 0x21),
        (0x0E, 0x48),
        (0x01, 0x46),
        (0x02, 0x80),
        (0x03, 0x46),
        (0x07, 0xFF),
        (0x00, 0x22),
        (0x0C, 0x04),
        (0x0D, 0x00),
        (0x08, 0x00),
        (0x09, 0x40),
        (0x0A, 0x3C),
        (0x0B, 0x00),
        (0x00, 0x12),
    ):
        a.movlw(val).movwf(0x11, a=0).movff(0x011, PIC18_MMIO_NE2K_BASE + reg_off)

    # Stream 60 bytes from Data RAM 0x200 (FSR0 POSTINC0) -> MMIO DATA 0xE0F (FSR1 INDF1)
    a.lfsr(0, PIC18_RODATA_RAM_BASE)
    a.lfsr(1, PIC18_MMIO_NE2K_BASE + 0x0F)
    a.movlw(60).movwf(0x12, a=0)
    a.label("dma_loop")
    a.movf(PIC18_SFR_POSTINC0 & 0xFF, d=0, a=0)
    a.movwf(PIC18_SFR_INDF1 & 0xFF, a=0)
    a.decf(0x12, d=1, a=0)
    a.bnz("dma_loop")

    # TX descriptors and kick
    tx_cr = 0x21 if mutate_break_io else 0x26
    for reg_off, val in ((0x04, 0x40), (0x05, 0x3C), (0x06, 0x00), (0x00, tx_cr)):
        a.movlw(val).movwf(0x11, a=0).movff(0x011, PIC18_MMIO_NE2K_BASE + reg_off)

    a.movlw(60)
    a.return_()

    code, labels = a.finish()
    return package_pic18_fw_bin(code, frame, entry_va=labels["entry"])


def certify_pic18_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential/semantic certifier comparing Pic18RefCPU vs ARM64 `-O2` lifted C."""

    def c1(a: Pic18Asm) -> None:
        # MOVLW / ADDLW / SUBLW / ANDLW / IORLW / XORLW
        a.movlw(0x85).addlw(0x90)  # 0x15, C=1
        a.movwf(0x10, a=0)
        a.sublw(0x50)              # 0x50 - 0x15 = 0x3B, C=1
        a.andlw(0x3F).iorlw(0x80).xorlw(0x55)
        a.return_()

    def c2(a: Pic18Asm) -> None:
        # File ops: MOVWF, MOVF, ADDWF, SUBWF, ANDWF, IORWF, XORWF
        a.movlw(0x40).movwf(0x10, a=0)
        a.movlw(0x15).addwf(0x10, d=1, a=0)  # [0x10]=0x55
        a.movlw(0x12).subwf(0x10, d=1, a=0)  # [0x10]=0x43
        a.movlw(0x0F).andwf(0x10, d=0, a=0)  # W=0x03
        a.iorwf(0x10, d=1, a=0)              # [0x10]=0x43
        a.movlw(0x22).xorwf(0x10, d=0, a=0)  # W=0x61
        a.return_()

    def c3(a: Pic18Asm) -> None:
        # INCF / DECF / CLRF / SETF / RLNCF / RRNCF
        a.clrf(0x10, a=0).incf(0x10, d=1, a=0).incf(0x10, d=1, a=0)  # 2
        a.rlncf(0x10, d=1, a=0)  # 4
        a.setf(0x11, a=0).decf(0x11, d=1, a=0).rrncf(0x11, d=0, a=0)  # 0xFE >> 1 = 0x7F
        a.addwf(0x10, d=0, a=0)  # 0x83
        a.return_()

    def c4(a: Pic18Asm) -> None:
        # Skip ops CPFSEQ / CPFSGT / CPFSLT including skipping a 2-word MOVFF
        a.movlw(0x10).movwf(0x10, a=0)
        a.movlw(0x00).movwf(0x11, a=0)
        a.movlw(0x10).cpfseq(0x10, a=0)
        a.movff(0x010, 0x011)  # skipped!
        a.movlw(0x05).cpfsgt(0x10, a=0)
        a.bra("c4_bad")        # skipped!
        a.movlw(0x20).cpfslt(0x10, a=0)
        a.bra("c4_bad")        # skipped!
        a.movlw(0x42).addwf(0x11, d=0, a=0).return_()
        a.label("c4_bad").movlw(0xEE).return_()

    def c5(a: Pic18Asm) -> None:
        # Conditional branches BZ / BNZ / BC / BNC
        a.movlw(0).movwf(0x10, a=0)
        a.movlw(0xFF).addlw(0x01)  # Z=1, C=1
        a.bz("c5_z").bra("c5_chk_c")
        a.label("c5_z").incf(0x10, d=1, a=0)
        a.label("c5_chk_c").bc("c5_c").bra("c5_chk_nc")
        a.label("c5_c").incf(0x10, d=1, a=0)
        a.label("c5_chk_nc").movlw(0x01).addlw(0x02)  # Z=0, C=0
        a.bnc("c5_nc").bra("c5_chk_nz")
        a.label("c5_nc").incf(0x10, d=1, a=0)
        a.label("c5_chk_nz").bnz("c5_nz").bra("c5_done")
        a.label("c5_nz").incf(0x10, d=1, a=0)
        a.label("c5_done").movf(0x10, d=0, a=0).return_()

    def c6(a: Pic18Asm) -> None:
        # Banked addressing via BSR + LFSR + MOVFF + POSTINC0
        a.movlb(2)
        a.movlw(0x77).movwf(0x05, a=1)  # writes [0x205] = 0x77
        a.movff(0x205, 0x305)
        a.lfsr(0, 0x305)
        a.movf(PIC18_SFR_POSTINC0 & 0xFF, d=0, a=0)
        a.addlw(0x11)
        a.return_()

    def c7(a: Pic18Asm) -> None:
        # Nested RCALL / RETURN on 31-entry hardware stack
        a.movlw(0x0A).rcall("c7_sub1").return_()
        a.label("c7_sub1").addlw(0x05).rcall("c7_sub2").return_()
        a.label("c7_sub2").addlw(0x07).return_()

    def c8(a: Pic18Asm) -> None:
        # SLEEP halts cleanly and preserves WREG
        a.movlw(0x6D).sleep()

    cases = [
        ("literal_alu_ops", c1),
        ("file_register_alu", c2),
        ("inc_dec_clr_set_rot", c3),
        ("cpfseq_cpfsgt_cpfslt_skips", c4),
        ("branches_bz_bnz_bc_bnc", c5),
        ("bsr_banked_lfsr_movff", c6),
        ("nested_rcall_return_hwstack", c7),
        ("sleep_halt_semantics", c8),
    ]

    asm = Pic18Asm(origin=PIC18_LOAD_VA)
    entry_labels: List[str] = []
    for idx, (cname, builder) in enumerate(cases):
        lbl = f"case_{idx}_{cname}"
        entry_labels.append(lbl)
        asm.label(lbl)
        builder(asm)
    code, labels = asm.finish()
    fw = package_pic18_fw_bin(code, entry_va=labels[entry_labels[0]])
    drv = parse_pic18_fw_bin(fw, name="cert_pic18.bin")
    seeds = [labels[lbl] for lbl in entry_labels]
    lifted = lift_pic18_driver(drv, prefix="cert_pic18", strict=True, extra_seeds=seeds)
    lifted_c = lifted.c_source
    if inject_mutation:
        mutated_c = lifted_c.replace(
            "if (sum > 0xFFu) s |= PIC18_C;",
            "if (sum <= 0xFFu) s |= PIC18_C;",
            1,
        )
        assert mutated_c != lifted_c, "PIC18 certifier mutation control did not match!"
        lifted_c = mutated_c

    ref_results: List[Dict[str, Any]] = []
    for va in seeds:
        rcpu = Pic18RefCPU(bytes(drv.image), image_base=drv.image_base)
        ref_results.append(rcpu.run(va))

    harness = [
        "#include <stdio.h>",
        "#include <string.h>",
        lifted_c,
        f"static const uint32_t SEEDS[{len(seeds)}] = {{ " + ", ".join(f"0x{s:06X}u" for s in seeds) + " };",
        "int main(void) {",
        "    static uint8_t ram[0x1000];",
        f"    for (int i = 0; i < {len(seeds)}; ++i) {{",
        "        memset(ram, 0, sizeof(ram));",
        "        janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "        janus_bus_map(&bus, 0x0000u, sizeof(ram), ram, JANUS_MEM_RAM);",
        "        janus_bus_map(&bus, CERT_PIC18_IMAGE_BASE, CERT_PIC18_IMAGE_SIZE, (uint8_t *)cert_pic18_image_bytes, JANUS_MEM_RO);",
        "        janus_pic18_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "        cpu.bus = &bus;",
        "        cert_pic18_call(&cpu, SEEDS[i]);",
        '        printf("%d %u %u %u %u %u %d %u %u\\n",',
        "            i, cpu.wreg, cpu.status, cpu.bsr, cpu.fsr[0], cpu.stkp, cpu.halted, cpu.fault, bus.fault_count);",
        "    }",
        "    return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="janus_cert_pic18_") as td:
        bin_path = Path(td) / "cert_pic18"
        _compile_arm64_c("\n".join(harness), bin_path)
        out = _run_native_bin(bin_path)

    passed = 0
    failures: List[str] = []
    for line in out.strip().splitlines():
        parts = [int(x) for x in line.split()]
        idx = parts[0]
        got = {
            "wreg": parts[1], "status": parts[2], "bsr": parts[3], "fsr0": parts[4],
            "stkp": parts[5], "halted": parts[6], "fault": parts[7], "bus_faults": parts[8],
        }
        exp = ref_results[idx]
        ok = (
            got["fault"] == 0 and got["bus_faults"] == 0 and exp["fault"] == 0
            and got["wreg"] == exp["wreg"]
            and got["status"] == exp["status"]
            and got["bsr"] == exp["bsr"]
            and got["fsr0"] == exp["fsr"][0]
            and got["halted"] == exp["halted"]
        )
        if ok:
            passed += 1
        else:
            failures.append(f"{cases[idx][0]}: got={got} exp_wreg={exp['wreg']} exp_status={exp['status']}")

    return RiscCertReport(
        arch="pic18",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=False,
    )


@dataclass
class Pic18TargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_pic18_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_pic18(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into native Microchip PIC18 `PIC18_FW_BIN`."""
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _ = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    rodata_secs = _collect_arm64_rodata(drv)

    rodata_blob = bytearray()
    rodata_map: List[Tuple[int, int, int]] = []  # (va_lo, va_hi, pic18_ram_addr)
    next_ram = PIC18_RODATA_RAM_BASE
    for va_lo, va_hi, raw in rodata_secs:
        if next_ram + len(raw) > 0x0600:
            raise _UnsupportedRecompileOp(f"RODATA too large for PIC18 4 KB Data RAM ({len(raw)} B)")
        rodata_map.append((va_lo, va_hi, next_ram))
        rodata_blob.extend(raw)
        next_ram += len(raw)

    def map_a64_va(va: int) -> int:
        for va_lo, va_hi, ram_base in rodata_map:
            if va_lo <= va < va_hi:
                return ram_base + (va - va_lo)
        return va & 0x0FFF

    def slot_of(r: Optional[int]) -> Optional[int]:
        if r is None:
            return None
        if r == 31:
            return 15
        if 0 <= r <= 14:
            return r
        raise _UnsupportedRecompileOp(f"ARM64 reg x{r} outside PIC18 Access RAM virtual register slots")

    # Access RAM layout (a=0, 0x00..0x5F):
    #   0x00..0x1F: 16 virtual 16-bit ARM64 registers (vlo(sl)=2*sl, vhi(sl)=2*sl+1)
    #   0x20: FLAGS_Z
    #   0x21..0x26: TMP_LO, TMP_HI, EA_LO, EA_HI, OP_LO, OP_HI
    def vlo(sl: int) -> int:
        return 2 * sl

    def vhi(sl: int) -> int:
        return 2 * sl + 1

    FLAGS_Z = 0x20
    TMP_LO = 0x21
    TMP_HI = 0x22
    EA_LO = 0x23
    EA_HI = 0x24
    OP_LO = 0x25
    OP_HI = 0x26

    a = Pic18Asm(origin=PIC18_LOAD_VA)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"p18_{tag}_{lbl_seq}"

    def load_v16(r: Optional[int], dst_lo: int, dst_hi: int) -> None:
        sl = slot_of(r)
        if sl is None:
            a.clrf(dst_lo, a=0).clrf(dst_hi, a=0)
        else:
            a.movf(vlo(sl), d=0, a=0).movwf(dst_lo, a=0)
            a.movf(vhi(sl), d=0, a=0).movwf(dst_hi, a=0)

    def store_v16(r: Optional[int], src_lo: int, src_hi: int) -> None:
        sl = slot_of(r)
        if sl is not None:
            a.movf(src_lo, d=0, a=0).movwf(vlo(sl), a=0)
            a.movf(src_hi, d=0, a=0).movwf(vhi(sl), a=0)

    def emit_ea_to_fsr0(mem_op: Any) -> None:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        load_v16(base_r, EA_LO, EA_HI)
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            load_v16(idx_r, OP_LO, OP_HI)
            a.movf(OP_LO, d=0, a=0).addwf(EA_LO, d=1, a=0)
            a.movf(OP_HI, d=0, a=0).addwfc(EA_HI, d=1, a=0)
        disp = int(mem_op.mem.disp) & 0xFFFF
        if disp != 0:
            a.movlw(disp & 0xFF).addwf(EA_LO, d=1, a=0)
            a.movlw((disp >> 8) & 0xFF).addwfc(EA_HI, d=1, a=0)
        a.movf(EA_LO, d=0, a=0).movwf(PIC18_SFR_FSR0L & 0xFF, a=0)
        a.movf(EA_HI, d=0, a=0).movwf(PIC18_SFR_FSR0H & 0xFF, a=0)

    a.label("pic18_entry")
    for sl in range(16):
        a.clrf(vlo(sl), a=0).clrf(vhi(sl), a=0)
    a.clrf(FLAGS_Z, a=0)
    # x0 = PIC18_MMIO_NE2K_BASE (0x0E00), sp (slot 15) = PIC18_VSTACK_TOP (0x0780)
    a.movlw(PIC18_MMIO_NE2K_BASE & 0xFF).movwf(vlo(0), a=0)
    a.movlw((PIC18_MMIO_NE2K_BASE >> 8) & 0xFF).movwf(vhi(0), a=0)
    a.movlw(PIC18_VSTACK_TOP & 0xFF).movwf(vlo(15), a=0)
    a.movlw((PIC18_VSTACK_TOP >> 8) & 0xFF).movwf(vhi(15), a=0)

    # Populate embedded .rodata into PIC18 Data RAM at PIC18_RODATA_RAM_BASE
    if rodata_blob:
        a.lfsr(0, PIC18_RODATA_RAM_BASE)
        for b in rodata_blob:
            a.movlw(b).movwf(PIC18_SFR_POSTINC0 & 0xFF, a=0)

    a.goto(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        a.label(f"a64_{va:x}")

        if mn == "nop":
            a.nop()
            continue
        if mn == "b":
            a.goto(f"a64_{int(ops[0].imm):x}")
            continue
        if mn == "ret":
            a.movf(vlo(0), d=0, a=0)
            a.return_()
            continue
        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            mapped = map_a64_va(int(ops[1].imm))
            a.movlw(mapped & 0xFF).movwf(TMP_LO, a=0)
            a.movlw((mapped >> 8) & 0xFF).movwf(TMP_HI, a=0)
            store_v16(rd, TMP_LO, TMP_HI)
            continue
        if mn in ("mov", "movz", "movn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = (~val if mn == "movn" else val) & 0xFFFF
                a.movlw(val & 0xFF).movwf(TMP_LO, a=0)
                a.movlw((val >> 8) & 0xFF).movwf(TMP_HI, a=0)
                store_v16(rd, TMP_LO, TMP_HI)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                load_v16(rs, TMP_LO, TMP_HI)
                store_v16(rd, TMP_LO, TMP_HI)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported PIC18 mov at 0x{va:x}")
            continue
        if mn in ("add", "sub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_v16(rn, TMP_LO, TMP_HI)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                imm = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    imm <<= op2.shift.value
                imm &= 0xFFFF
                a.movlw(imm & 0xFF).movwf(OP_LO, a=0)
                a.movlw((imm >> 8) & 0xFF).movwf(OP_HI, a=0)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                load_v16(rm, OP_LO, OP_HI)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported PIC18 {mn} at 0x{va:x}")
            if mn == "add":
                a.movf(OP_LO, d=0, a=0).addwf(TMP_LO, d=1, a=0)
                a.movf(OP_HI, d=0, a=0).addwfc(TMP_HI, d=1, a=0)
            else:
                a.movf(OP_LO, d=0, a=0).subwf(TMP_LO, d=1, a=0)
                a.movf(OP_HI, d=0, a=0).subwfb(TMP_HI, d=1, a=0)
            store_v16(rd, TMP_LO, TMP_HI)
            continue
        if mn == "cmp":
            rn, _ = _a64_reg_info(ops[0].reg)
            load_v16(rn, TMP_LO, TMP_HI)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                imm = int(op1.imm) & 0xFFFF
                a.movlw(imm & 0xFF).movwf(OP_LO, a=0)
                a.movlw((imm >> 8) & 0xFF).movwf(OP_HI, a=0)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                load_v16(rm, OP_LO, OP_HI)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported PIC18 cmp at 0x{va:x}")
            ne_l = next_lbl("ne")
            end_l = next_lbl("end")
            a.movf(TMP_LO, d=0, a=0).xorwf(OP_LO, d=1, a=0)
            a.movf(TMP_HI, d=0, a=0).xorwf(OP_HI, d=1, a=0)
            a.movf(OP_LO, d=0, a=0).iorwf(OP_HI, d=0, a=0)
            a.bnz(ne_l)
            a.movlw(1).movwf(FLAGS_Z, a=0).bra(end_l)
            a.label(ne_l).clrf(FLAGS_Z, a=0)
            a.label(end_l)
            continue
        if mn in ("b.eq", "b.ne"):
            tgt = f"a64_{int(ops[0].imm):x}"
            skip = next_lbl("skip")
            a.movf(FLAGS_Z, d=0, a=0)
            if mn == "b.eq":
                a.bz(skip)
            else:
                a.bnz(skip)
            a.goto(tgt)
            a.label(skip)
            continue
        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            load_v16(rt, TMP_LO, TMP_HI)
            tgt = f"a64_{int(ops[1].imm):x}"
            skip = next_lbl("cbz_skip")
            a.movf(TMP_LO, d=0, a=0).iorwf(TMP_HI, d=0, a=0)
            if mn == "cbz":
                a.bnz(skip)
            else:
                a.bz(skip)
            a.goto(tgt)
            a.label(skip)
            continue
        if mn in ("ldrb", "ldurb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_fsr0(ops[1])
            a.movf(PIC18_SFR_INDF0 & 0xFF, d=0, a=0).movwf(TMP_LO, a=0)
            a.clrf(TMP_HI, a=0)
            store_v16(rt, TMP_LO, TMP_HI)
            continue
        if mn in ("ldr", "ldur", "ldrh", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_fsr0(ops[1])
            a.movf(PIC18_SFR_POSTINC0 & 0xFF, d=0, a=0).movwf(TMP_LO, a=0)
            a.movf(PIC18_SFR_INDF0 & 0xFF, d=0, a=0).movwf(TMP_HI, a=0)
            store_v16(rt, TMP_LO, TMP_HI)
            continue
        if mn in ("strb", "sturb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_fsr0(ops[1])
            load_v16(rt, TMP_LO, TMP_HI)
            a.movf(TMP_LO, d=0, a=0).movwf(PIC18_SFR_INDF0 & 0xFF, a=0)
            continue
        if mn in ("str", "stur", "strh", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_fsr0(ops[1])
            load_v16(rt, TMP_LO, TMP_HI)
            a.movf(TMP_LO, d=0, a=0).movwf(PIC18_SFR_POSTINC0 & 0xFF, a=0)
            a.movf(TMP_HI, d=0, a=0).movwf(PIC18_SFR_INDF0 & 0xFF, a=0)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for PIC18 at 0x{va:x}: {mn} {ins.op_str}")

    code, labels = a.finish()
    return package_pic18_fw_bin(code, bytes(rodata_blob), entry_va=labels["pic18_entry"])


def build_pic18_mcu_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> Pic18TargetAudit:
    """Recompile a driver into an authentic Microchip PIC18 `PIC18_FW_BIN` image."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name, "pic18")
    out_path = od / f"{pfx}_pic18.bin"
    c_path = od / f"{pfx}_pic18.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            fw_bytes = _translate_arm64_to_pic18(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            fw_bytes = b""
    else:
        reason = f"source arch {src_arch!r} outside direct AArch64->PIC18 scope"
        fw_bytes = b""

    if not native_ok:
        stub = Pic18Asm(origin=PIC18_LOAD_VA)
        stub.label("stub").movlw((-19) & 0xFF).return_()
        code, lbls = stub.finish()
        fw_bytes = package_pic18_fw_bin(code, entry_va=lbls["stub"])

    try:
        parse_pic18_fw_bin(fw_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    out_path.write_bytes(fw_bytes)
    note = (
        f"Native Microchip PIC18 machine code recompiled directly from {src_arch} into PIC18_FW_BIN ({len(fw_bytes)} B)."
        if native_ok
        else f"Portable PIC18_FW_BIN envelope + lifted C emitted ({reason})."
    )
    return Pic18TargetAudit(
        path=str(out_path),
        target="pic18_mcu_fw",
        source_arch=src_arch,
        format="PIC18_FW_BIN",
        size_bytes=len(fw_bytes),
        sha256=hashlib.sha256(fw_bytes).hexdigest(),
        native_pic18_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _run_pic18_ref_ne2k(drv: LoadedDriver, *, card_present: bool = True) -> Dict[str, Any]:
    nic = WirelessDp8390Model(card_present=card_present)

    def mmio_r(addr: int) -> Optional[int]:
        if PIC18_MMIO_NE2K_BASE <= addr < PIC18_MMIO_NE2K_BASE + 16:
            return nic.read_reg(addr - PIC18_MMIO_NE2K_BASE)
        return None

    def mmio_w(addr: int, val: int) -> bool:
        if PIC18_MMIO_NE2K_BASE <= addr < PIC18_MMIO_NE2K_BASE + 16:
            nic.write_reg(addr - PIC18_MMIO_NE2K_BASE, val)
            return True
        return False

    cpu = Pic18RefCPU(bytes(drv.image), image_base=drv.image_base, mmio_read=mmio_r, mmio_write=mmio_w)
    st = cpu.run(drv.entry_va)
    return {
        "wreg": st["wreg"],
        "ret_i8": st["ret_i8"],
        "fault": st["fault"],
        "init_regs_match": nic.init_regs_match(),
        "tx_kicked": nic.tx_kicked,
        "tx_count": len(nic.tx_frames),
        "tx_frame_raw": nic.tx_frames[-1] if nic.tx_frames else b"",
    }


def _run_pic18_arm64_ne2k(lifted: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lifted.prefix
    upfx = pfx.upper()
    c_src = f'''#include <stdio.h>
#include <string.h>
{lifted.c_source}
{_dp8390_c_harness_snippet(PIC18_MMIO_NE2K_BASE)}

int main(void) {{
    static uint8_t ram[0x1000];
    static wmcu_dp8390_t nic;
    memset(ram, 0, sizeof(ram));
    memset(&nic, 0, sizeof(nic));
    nic.card_present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &nic;
    bus.mmio_read = wmcu_mmio_read;
    bus.mmio_write = wmcu_mmio_write;
    /* Map MMIO window BEFORE general RAM so bus_translate matches 0x0E00..0x0E0F first */
    janus_bus_map(&bus, 0x{PIC18_MMIO_NE2K_BASE:04X}u, 16u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, 0x0000u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, (uint8_t *){pfx}_image_bytes, JANUS_MEM_RO);

    janus_pic18_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    int init_ok = (nic.regs[1]==0x46 && nic.regs[2]==0x80 && nic.regs[3]==0x46
                   && nic.regs[12]==0x04 && nic.regs[13]==0x00 && nic.regs[14]==0x48);
    printf("META %u %d %u %u %u %d %d %u %u\\n",
           (uint32_t)cpu.wreg, (int)(int8_t)cpu.wreg, cpu.fault, bus.fault_count, bus.trap_count,
           init_ok, nic.tx_kicked, nic.tx_count, nic.tx_len);
    printf("FRAME ");
    for (uint16_t i = 0; i < nic.tx_len; ++i) printf("%02x", nic.tx_frame[i]);
    printf("\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_pic18_arm64_") as td:
        bin_path = Path(td) / f"{pfx}_run"
        _compile_arm64_c(c_src, bin_path)
        out = _run_native_bin(bin_path)

    meta = [l for l in out.splitlines() if l.startswith("META ")][0].split()
    frame_line = [l for l in out.splitlines() if l.startswith("FRAME ")][0]
    hex_str = frame_line[len("FRAME "):].strip()
    return {
        "wreg": int(meta[1]),
        "ret_i8": int(meta[2]),
        "fault": int(meta[3]),
        "bus_faults": int(meta[4]),
        "bus_traps": int(meta[5]),
        "init_regs_match": bool(int(meta[6])),
        "tx_kicked": bool(int(meta[7])),
        "tx_count": int(meta[8]),
        "tx_len": int(meta[9]),
        "tx_frame_raw": bytes.fromhex(hex_str) if hex_str else b"",
    }


# ============================================================================
# ============================================================================
# 5 Live ARM64 Wireless / Radio Hardening Harnesses (-O2 -Wall -Wextra -Werror)
# ============================================================================
# ============================================================================

_ZIGBEE_TOUCHLINK_HARNESS_C = r'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define ZLL_CMD_SCAN_REQ            0x00u
#define ZLL_CMD_RESET_FACTORY_NEW   0x07u
#define ZLL_CMD_JOIN_NETWORK        0x10u

static const uint8_t ZIGBEE_DEFAULT_TCLK[16] = {
    0x5Au, 0x69u, 0x67u, 0x42u, 0x65u, 0x65u, 0x41u, 0x6Cu,
    0x6Cu, 0x69u, 0x61u, 0x6Eu, 0x63u, 0x65u, 0x30u, 0x39u
}; /* "ZigBeeAlliance09" */

typedef struct zigbee_peer {
    uint32_t last_aps_fcnt;
    uint8_t  key_installed;
    uint8_t  tclk[16];
} zigbee_peer_t;

typedef struct zigbee_frame {
    uint8_t  cmd;
    uint8_t  authenticated;
    int8_t   rssi_dbm;
    uint32_t aps_fcnt;
    uint8_t  link_key[16];
    uint16_t install_crc16;
} zigbee_frame_t;

static uint16_t zigbee_crc16_ccitt(const uint8_t *buf, size_t len) {
    uint16_t crc = 0xFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)buf[i];
        for (int b = 0; b < 8; ++b) {
            if (crc & 1u) crc = (uint16_t)((crc >> 1) ^ 0x8408u);
            else crc >>= 1;
        }
    }
    return (uint16_t)(~crc);
}

static int ct_eq16(const uint8_t a[16], const uint8_t b[16]) {
    uint8_t diff = 0u;
    for (int i = 0; i < 16; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static int zigbee_touchlink_tclk_gate(zigbee_peer_t *peer, const zigbee_frame_t *f) {
    if (!peer || !f) return -22;
    /* 1. Block unauthenticated Touchlink factory-reset (CVE-2016-1000031 / Philips Hue worm) */
    if (f->cmd == ZLL_CMD_RESET_FACTORY_NEW) {
        if (!f->authenticated || f->rssi_dbm < -45) {
            return -1; /* -EPERM */
        }
    }
    /* 2. Block default well-known ZigBeeAlliance09 Trust Center Link Key */
    if (ct_eq16(f->link_key, ZIGBEE_DEFAULT_TCLK)) {
        return -13; /* -EACCES */
    }
    /* 3. Reject APS frame counter replay (must strictly increase) */
    if (f->aps_fcnt <= peer->last_aps_fcnt) {
        return -71; /* -EPROTO */
    }
    /* 4. Require valid install-code CRC-16 and authenticated join */
    if (!f->authenticated) return -1;
    uint16_t exp_crc = zigbee_crc16_ccitt(f->link_key, 16u);
    if (f->install_crc16 != exp_crc) return -74;
    memcpy(peer->tclk, f->link_key, 16u);
    peer->last_aps_fcnt = f->aps_fcnt;
    peer->key_installed = 1u;
    return 0;
}

int main(void) {
    zigbee_peer_t peer;
    memset(&peer, 0, sizeof(peer));
    peer.last_aps_fcnt = 100u;

    uint8_t uniq_key[16] = {
        0x91u, 0x34u, 0xA8u, 0x7Cu, 0x22u, 0xE5u, 0x19u, 0x4Du,
        0xB0u, 0x67u, 0x03u, 0xFAu, 0x8Eu, 0x52u, 0xC1u, 0x1Fu
    };
    uint16_t uniq_crc = zigbee_crc16_ccitt(uniq_key, 16u);

    /* Case 1: unauthenticated Touchlink factory-reset -> -1 */
    zigbee_frame_t f1;
    memset(&f1, 0, sizeof(f1));
    f1.cmd = ZLL_CMD_RESET_FACTORY_NEW;
    f1.authenticated = 0u;
    f1.rssi_dbm = -70;
    f1.aps_fcnt = 101u;
    memcpy(f1.link_key, uniq_key, 16u);
    f1.install_crc16 = uniq_crc;
    int r1 = zigbee_touchlink_tclk_gate(&peer, &f1);

    /* Case 2: default ZigBeeAlliance09 TCLK -> -13 */
    zigbee_frame_t f2;
    memset(&f2, 0, sizeof(f2));
    f2.cmd = ZLL_CMD_JOIN_NETWORK;
    f2.authenticated = 1u;
    f2.rssi_dbm = -30;
    f2.aps_fcnt = 101u;
    memcpy(f2.link_key, ZIGBEE_DEFAULT_TCLK, 16u);
    f2.install_crc16 = zigbee_crc16_ccitt(ZIGBEE_DEFAULT_TCLK, 16u);
    int r2 = zigbee_touchlink_tclk_gate(&peer, &f2);

    /* Case 3: APS replay counter -> -71 */
    zigbee_frame_t f3;
    memset(&f3, 0, sizeof(f3));
    f3.cmd = ZLL_CMD_JOIN_NETWORK;
    f3.authenticated = 1u;
    f3.rssi_dbm = -30;
    f3.aps_fcnt = 100u; /* replay of last_aps_fcnt */
    memcpy(f3.link_key, uniq_key, 16u);
    f3.install_crc16 = uniq_crc;
    int r3 = zigbee_touchlink_tclk_gate(&peer, &f3);

    /* Case 4: authenticated install-code join -> 0 */
    zigbee_frame_t f4 = f3;
    f4.aps_fcnt = 101u;
    int r4 = zigbee_touchlink_tclk_gate(&peer, &f4);

    printf("RESULT %d %d %d %d %u %u\n", r1, r2, r3, r4, peer.last_aps_fcnt, (unsigned)peer.key_installed);
    return (r1 == -1 && r2 == -13 && r3 == -71 && r4 == 0 && peer.last_aps_fcnt == 101u && peer.key_installed == 1u) ? 0 : 1;
}
'''

_LORAWAN_FCNT32_HARNESS_C = r'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static uint64_t rotl64(uint64_t x, int b) {
    return (x << b) | (x >> (64 - b));
}

#define SIPROUND do { \
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while (0)

static uint32_t lorawan_compute_mic(const uint8_t key[16], uint32_t dev_addr, uint32_t fcnt32,
                                    const uint8_t *payload, size_t len) {
    uint64_t k0 = 0u, k1 = 0u;
    for (int i = 0; i < 8; ++i) {
        k0 |= ((uint64_t)key[i]) << (8 * i);
        k1 |= ((uint64_t)key[8 + i]) << (8 * i);
    }
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    uint64_t hdr = ((uint64_t)dev_addr) | (((uint64_t)fcnt32) << 32);
    v3 ^= hdr;
    SIPROUND; SIPROUND;
    v0 ^= hdr;

    size_t i = 0;
    while (i + 8u <= len) {
        uint64_t m = 0u;
        for (int j = 0; j < 8; ++j) m |= ((uint64_t)payload[i + (size_t)j]) << (8 * j);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
        i += 8u;
    }
    uint64_t tail = ((uint64_t)(len & 0xFFu)) << 56;
    for (size_t j = 0; i + j < len; ++j) {
        tail |= ((uint64_t)payload[i + j]) << (8u * j);
    }
    v3 ^= tail;
    SIPROUND; SIPROUND;
    v0 ^= tail;

    v2 ^= 0xFFu;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    uint64_t h = v0 ^ v1 ^ v2 ^ v3;
    return (uint32_t)(h ^ (h >> 32));
}

typedef struct lorawan_session {
    uint32_t dev_addr;
    uint32_t last_fcnt32;
    uint8_t  nwksintkey[16];
} lorawan_session_t;

typedef struct lorawan_frame {
    uint32_t dev_addr;
    uint32_t fcnt32;
    uint8_t  payload[32];
    size_t   payload_len;
    uint32_t mic;
} lorawan_frame_t;

static int lorawan_validate_frame(lorawan_session_t *sess, const lorawan_frame_t *f) {
    if (!sess || !f || f->payload_len > sizeof(f->payload)) return -22;
    if (f->dev_addr != sess->dev_addr) return -13;
    /* Strictly enforce full 32-bit monotonic counter (blocks 16-bit rollover replay) */
    if (f->fcnt32 <= sess->last_fcnt32) return -71; /* -EPROTO */
    uint32_t calc_mic = lorawan_compute_mic(sess->nwksintkey, f->dev_addr, f->fcnt32, f->payload, f->payload_len);
    if ((calc_mic ^ f->mic) != 0u) return -74; /* -EBADMSG */
    sess->last_fcnt32 = f->fcnt32;
    return 0;
}

int main(void) {
    lorawan_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.dev_addr = 0x26011ABCu;
    sess.last_fcnt32 = 0x00010005u; /* Past 16-bit rollover boundary */
    for (int i = 0; i < 16; ++i) sess.nwksintkey[i] = (uint8_t)(0xA1u + i * 7u);

    lorawan_frame_t valid;
    memset(&valid, 0, sizeof(valid));
    valid.dev_addr = sess.dev_addr;
    valid.fcnt32 = 0x00010006u;
    const char *msg = "OTAA-TELEM-OK-01";
    valid.payload_len = strlen(msg);
    memcpy(valid.payload, msg, valid.payload_len);
    valid.mic = lorawan_compute_mic(sess.nwksintkey, valid.dev_addr, valid.fcnt32, valid.payload, valid.payload_len);

    /* Case 1: 16-bit rollover replay (fcnt32 = 0x00000006 <= 0x00010005) -> -71 */
    lorawan_frame_t replay = valid;
    replay.fcnt32 = 0x00000006u;
    replay.mic = lorawan_compute_mic(sess.nwksintkey, replay.dev_addr, replay.fcnt32, replay.payload, replay.payload_len);
    int r1 = lorawan_validate_frame(&sess, &replay);

    /* Case 2: 1-bit payload flip -> -74 */
    lorawan_frame_t flipped = valid;
    flipped.payload[3] ^= 0x01u;
    int r2 = lorawan_validate_frame(&sess, &flipped);

    /* Case 3: valid OTAA frame -> 0 */
    int r3 = lorawan_validate_frame(&sess, &valid);

    printf("RESULT %d %d %d 0x%08x\n", r1, r2, r3, sess.last_fcnt32);
    return (r1 == -71 && r2 == -74 && r3 == 0 && sess.last_fcnt32 == 0x00010006u) ? 0 : 1;
}
'''

_NFC_NDEF_CANARY_HARNESS_C = r'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define CANARY_LO_VAL 0xCAFEBABE11223344ULL
#define CANARY_HI_VAL 0xDEADC0DE55667788ULL

typedef struct guarded_ndef_buf {
    uint64_t canary_lo;
    uint8_t  out[64];
    uint64_t canary_hi;
    size_t   out_len;
} guarded_ndef_buf_t;

static int parse_nfc_ndef_tlv(const uint8_t *raw, size_t raw_len, guarded_ndef_buf_t *dst) {
    if (!raw || !dst || raw_len < 3u) return -74;
    if (raw[0] != 0x03u) return -74; /* NDEF Message TLV tag */
    size_t tlv_len = raw[1];
    if (tlv_len == 0xFFu) return -22;
    if (2u + tlv_len > raw_len) return -74; /* Truncated TLV */
    if (tlv_len < 3u) return -74;

    const uint8_t *p = raw + 2u;
    size_t rem = tlv_len;
    uint8_t hdr = p[0];
    uint8_t sr = (uint8_t)((hdr >> 4) & 1u);
    uint8_t il = (uint8_t)((hdr >> 3) & 1u);
    uint8_t type_len = p[1];
    size_t pos = 2u;
    uint32_t payload_len = 0u;

    if (sr) {
        if (pos + 1u > rem) return -74;
        payload_len = p[pos++];
    } else {
        if (pos + 4u > rem) return -74;
        payload_len = ((uint32_t)p[pos] << 24) | ((uint32_t)p[pos + 1] << 16)
                    | ((uint32_t)p[pos + 2] << 8) | (uint32_t)p[pos + 3];
        pos += 4u;
    }
    uint8_t id_len = 0u;
    if (il) {
        if (pos + 1u > rem) return -74;
        id_len = p[pos++];
    }
    if (payload_len > sizeof(dst->out)) return -22; /* Oversized SR/IL payload overflow */
    if (pos + (size_t)type_len + (size_t)id_len + (size_t)payload_len > rem) return -74;
    const uint8_t *payload = p + pos + type_len + id_len;
    memcpy(dst->out, payload, payload_len);
    dst->out_len = payload_len;
    return 0;
}

int main(void) {
    guarded_ndef_buf_t g;
    memset(&g, 0, sizeof(g));
    g.canary_lo = CANARY_LO_VAL;
    g.canary_hi = CANARY_HI_VAL;

    /* Case 1: valid URI NDEF (TLV 0x03, len=16, D1 01 0C 55 04 "example.com", 0xFE) */
    const uint8_t valid_ndef[] = {
        0x03u, 16u,
        0xD1u, 0x01u, 12u, 'U', 0x04u,
        'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
        0xFEu
    };
    int r1 = parse_nfc_ndef_tlv(valid_ndef, sizeof(valid_ndef), &g);
    int c1_ok = (g.canary_lo == CANARY_LO_VAL && g.canary_hi == CANARY_HI_VAL && g.out_len == 12u);

    /* Case 2: oversized SR+IL payload overflow (declares 200 B payload > 64 B out) -> -22 */
    uint8_t overflow_ndef[220];
    memset(overflow_ndef, 0x41, sizeof(overflow_ndef));
    overflow_ndef[0] = 0x03u;
    overflow_ndef[1] = 210u;
    overflow_ndef[2] = 0xD9u; /* MB|ME|SR|IL|TNF=1 */
    overflow_ndef[3] = 0x01u; /* type_len */
    overflow_ndef[4] = 200u;  /* payload_len > 64 */
    overflow_ndef[5] = 0x02u; /* id_len */
    int r2 = parse_nfc_ndef_tlv(overflow_ndef, sizeof(overflow_ndef), &g);
    int c2_ok = (g.canary_lo == CANARY_LO_VAL && g.canary_hi == CANARY_HI_VAL);

    /* Case 3: truncated TLV (claims len=40 in 6-byte buffer) -> -74 */
    const uint8_t trunc_ndef[] = { 0x03u, 40u, 0xD1u, 0x01u, 0x10u, 'U' };
    int r3 = parse_nfc_ndef_tlv(trunc_ndef, sizeof(trunc_ndef), &g);
    int c3_ok = (g.canary_lo == CANARY_LO_VAL && g.canary_hi == CANARY_HI_VAL);

    printf("RESULT %d %d %d %d %d %d\n", r1, r2, r3, c1_ok, c2_ok, c3_ok);
    return (r1 == 0 && r2 == -22 && r3 == -74 && c1_ok && c2_ok && c3_ok) ? 0 : 1;
}
'''

_CELLULAR_BASEBAND_HARNESS_C = r'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define RAT_2G_GSM    2u
#define RAT_4G_LTE    4u
#define RAT_5G_NR     5u

#define CIPHER_A5_0   0u
#define CIPHER_EEA0   0u
#define CIPHER_EEA2   2u

#define INTEG_NONE    0u
#define INTEG_NIA2    2u

#define BB_CANARY_LO  0x13579BDF2468ACE0ULL
#define BB_CANARY_HI  0xFEDCBA9876543210ULL

typedef struct bb_guarded_rrc {
    uint64_t canary_lo;
    uint8_t  nas_out[48];
    uint64_t canary_hi;
    size_t   nas_len;
} bb_guarded_rrc_t;

typedef struct bb_attach_pdu {
    uint8_t  rat;
    uint8_t  cipher_alg;
    uint8_t  integ_alg;
    uint8_t  auth_ok;
    uint16_t asn1_declared_len;
    const uint8_t *asn1_body;
    size_t   asn1_actual_len;
} bb_attach_pdu_t;

static int baseband_nas_rrc_filter(const bb_attach_pdu_t *pdu, bb_guarded_rrc_t *dst) {
    if (!pdu || !dst) return -22;
    /* 1. Reject forced 2G/GSM downgrade or A5/0 / EEA0 null cipher (IMSI-catcher / Stingray) */
    if (pdu->rat == RAT_2G_GSM || pdu->cipher_alg == CIPHER_A5_0) {
        return -13; /* -EACCES */
    }
    if ((pdu->rat != RAT_4G_LTE && pdu->rat != RAT_5G_NR) || pdu->integ_alg != INTEG_NIA2 || !pdu->auth_ok) {
        return -13;
    }
    /* 2. Reject malformed RRC ASN.1 length overflow before copy */
    if (pdu->asn1_declared_len == 0u ||
        pdu->asn1_declared_len > sizeof(dst->nas_out) ||
        pdu->asn1_declared_len > pdu->asn1_actual_len) {
        return -22; /* -EINVAL */
    }
    memcpy(dst->nas_out, pdu->asn1_body, pdu->asn1_declared_len);
    dst->nas_len = pdu->asn1_declared_len;
    return 0;
}

int main(void) {
    bb_guarded_rrc_t g;
    memset(&g, 0, sizeof(g));
    g.canary_lo = BB_CANARY_LO;
    g.canary_hi = BB_CANARY_HI;

    const uint8_t ok_body[16] = {
        0x30u, 0x0Eu, 0x04u, 0x0Cu, '5', 'G', '-', 'E', 'E', 'A', '2', '-', 'N', 'I', 'A', '2'
    };

    /* Case 1: forced 2G/GSM A5/0 Stingray downgrade -> -13 */
    bb_attach_pdu_t p1 = { RAT_2G_GSM, CIPHER_A5_0, INTEG_NONE, 0u, 16u, ok_body, sizeof(ok_body) };
    int r1 = baseband_nas_rrc_filter(&p1, &g);

    /* Case 2: malformed RRC ASN.1 length overflow (512 B > 48 B buffer) -> -22, canaries intact */
    uint8_t big_body[64];
    memset(big_body, 0x5Au, sizeof(big_body));
    bb_attach_pdu_t p2 = { RAT_5G_NR, CIPHER_EEA2, INTEG_NIA2, 1u, 512u, big_body, sizeof(big_body) };
    int r2 = baseband_nas_rrc_filter(&p2, &g);
    int c2_ok = (g.canary_lo == BB_CANARY_LO && g.canary_hi == BB_CANARY_HI);

    /* Case 3: LTE/5G EEA2/NIA2 authenticated attach -> 0 */
    bb_attach_pdu_t p3 = { RAT_5G_NR, CIPHER_EEA2, INTEG_NIA2, 1u, 16u, ok_body, sizeof(ok_body) };
    int r3 = baseband_nas_rrc_filter(&p3, &g);
    int c3_ok = (g.canary_lo == BB_CANARY_LO && g.canary_hi == BB_CANARY_HI && g.nas_len == 16u);

    printf("RESULT %d %d %d %d %d\n", r1, r2, r3, c2_ok, c3_ok);
    return (r1 == -13 && r2 == -22 && r3 == 0 && c2_ok && c3_ok) ? 0 : 1;
}
'''

_ESP32_WIFI_BLE_COEX_HARNESS_C = r'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define DOMAIN_WIFI  1u
#define DOMAIN_BLE   2u

#define WIFI_CRED_SRAM_BASE 0x3FFB0000u
#define WIFI_CRED_SRAM_SIZE 0x00004000u
#define BLE_LL_SRAM_BASE    0x3FFB8000u
#define BLE_LL_SRAM_SIZE    0x00004000u
#define PTA_COEX_MBOX_BASE  0x3FFBC000u
#define PTA_COEX_MBOX_SIZE  0x00000100u

typedef struct coex_bus {
    uint8_t  wifi_cred_sram[64];
    uint8_t  ble_ll_sram[64];
    uint32_t pta_owner;
    uint32_t violation_count;
} coex_bus_t;

static int coex_pta_request(coex_bus_t *bus, uint32_t caller_domain, uint32_t req_domain) {
    if (caller_domain != req_domain) {
        bus->violation_count++;
        return -14; /* -EFAULT */
    }
    bus->pta_owner = req_domain;
    return 0;
}

static int coex_sram_read(coex_bus_t *bus, uint32_t caller_domain, uint32_t addr, uint8_t *out_byte) {
    if (!bus || !out_byte) return -22;
    *out_byte = 0u;
    if (addr >= WIFI_CRED_SRAM_BASE && addr < WIFI_CRED_SRAM_BASE + WIFI_CRED_SRAM_SIZE) {
        if (caller_domain != DOMAIN_WIFI) {
            bus->violation_count++;
            return -14; /* -EFAULT: cross-domain BLE -> Wi-Fi credential SRAM read blocked */
        }
        uint32_t off = addr - WIFI_CRED_SRAM_BASE;
        if (off >= sizeof(bus->wifi_cred_sram)) return -14;
        *out_byte = bus->wifi_cred_sram[off];
        return 0;
    }
    if (addr >= BLE_LL_SRAM_BASE && addr < BLE_LL_SRAM_BASE + BLE_LL_SRAM_SIZE) {
        if (caller_domain != DOMAIN_BLE) {
            bus->violation_count++;
            return -14;
        }
        uint32_t off = addr - BLE_LL_SRAM_BASE;
        if (off >= sizeof(bus->ble_ll_sram)) return -14;
        *out_byte = bus->ble_ll_sram[off];
        return 0;
    }
    if (addr >= PTA_COEX_MBOX_BASE && addr < PTA_COEX_MBOX_BASE + PTA_COEX_MBOX_SIZE) {
        *out_byte = (uint8_t)(bus->pta_owner & 0xFFu);
        return 0;
    }
    bus->violation_count++;
    return -14;
}

int main(void) {
    coex_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    memcpy(bus.wifi_cred_sram, "WPA3-SAE-PMK-SECRET-KEY-DO-NOT-LEAK!", 36u);
    memcpy(bus.ble_ll_sram, "BLE-ADV-NON-SECRET", 18u);

    /* Case 1: same-domain PTA grant + same-domain SRAM reads -> 0 */
    int r_pta_wifi = coex_pta_request(&bus, DOMAIN_WIFI, DOMAIN_WIFI);
    uint8_t b_wifi = 0u;
    int r_rd_wifi = coex_sram_read(&bus, DOMAIN_WIFI, WIFI_CRED_SRAM_BASE + 0u, &b_wifi);
    int r_pta_ble = coex_pta_request(&bus, DOMAIN_BLE, DOMAIN_BLE);
    uint8_t b_ble = 0u;
    int r_rd_ble = coex_sram_read(&bus, DOMAIN_BLE, BLE_LL_SRAM_BASE + 0u, &b_ble);

    /* Case 2: cross-domain BLE -> Wi-Fi credential SRAM read -> -14 and zero leaked byte */
    uint8_t leaked = 0xAAu;
    int r_xdom = coex_sram_read(&bus, DOMAIN_BLE, WIFI_CRED_SRAM_BASE + 4u, &leaked);

    printf("RESULT %d %d %d %d %d %u %u\n",
           r_pta_wifi, r_rd_wifi, r_pta_ble, r_rd_ble, r_xdom, (unsigned)leaked, bus.violation_count);
    return (r_pta_wifi == 0 && r_rd_wifi == 0 && b_wifi == (uint8_t)'W'
            && r_pta_ble == 0 && r_rd_ble == 0 && b_ble == (uint8_t)'B'
            && r_xdom == -14 && leaked == 0u && bus.violation_count == 1u) ? 0 : 1;
}
'''


def verify_wireless_radio_harnesses() -> Dict[str, Any]:
    """Compile and execute all 5 wireless/radio hardening C harnesses live on ARM64 (-O2 -Wall -Wextra -Werror)."""
    specs = [
        ("zigbee_touchlink_tclk_lock", _ZIGBEE_TOUCHLINK_HARNESS_C),
        ("lorawan_fcnt32_mic_guard", _LORAWAN_FCNT32_HARNESS_C),
        ("nfc_ndef_bounds_canary", _NFC_NDEF_CANARY_HARNESS_C),
        ("cellular_baseband_2g_downgrade_guard", _CELLULAR_BASEBAND_HARNESS_C),
        ("esp32_wifi_ble_coex_isolation", _ESP32_WIFI_BLE_COEX_HARNESS_C),
    ]
    results: Dict[str, Any] = {}
    all_ok = True
    with tempfile.TemporaryDirectory(prefix="janus_wireless_radio_") as td:
        for name, c_src in specs:
            bin_path = Path(td) / name
            try:
                _compile_arm64_c(c_src, bin_path, opt="-O2")
                out = _run_native_bin(bin_path).strip()
                results[name] = {"passed": True, "output": out}
            except Exception as exc:
                all_ok = False
                results[name] = {"passed": False, "error": str(exc)}
    return {
        "all_passed": all_ok,
        "harnesses_passed": sum(1 for v in results.values() if v.get("passed")),
        "harnesses_total": len(specs),
        "harnesses": results,
    }


# ============================================================================
# ============================================================================
# Unified End-to-End Verifier (Pass 22: ISAs #28, #29, #30 + 5 Radio Harnesses)
# ============================================================================
# ============================================================================

def verify_wireless_mcu_isas() -> Dict[str, Any]:
    """Verify Xtensa LX6/LX7 (ISA #28), AVR (ISA #29), PIC18 (ISA #30), and 5 radio hardening harnesses."""
    from .pdp11_unix_reversible import (
        SENTINEL_MODERN_TO_PDP11V7,
        build_modern_arm64_unix_ne2000_drv,
        expected_modern_arm64_arp_frame,
    )

    exp_xtensa = expected_esp32_xtensa_arp_frame()
    exp_avr = expected_avr_mcu_arp_frame()
    exp_pic18 = expected_pic18_mcu_arp_frame()
    exp_mod = expected_modern_arm64_arp_frame()

    # 1. All 3 8-Case Differential/Semantic Certifiers + Mutation Controls
    c_xt = certify_xtensa_semantics(inject_mutation=False)
    c_xt_mut = certify_xtensa_semantics(inject_mutation=True)
    c_xt.mutation_caught = c_xt_mut.cases_failed > 0
    xt_cert_ok = (c_xt.cases_tested == 8 and c_xt.cases_passed == 8 and c_xt.cases_failed == 0 and c_xt.mutation_caught)

    c_avr = certify_avr_semantics(inject_mutation=False)
    c_avr_mut = certify_avr_semantics(inject_mutation=True)
    c_avr.mutation_caught = c_avr_mut.cases_failed > 0
    avr_cert_ok = (c_avr.cases_tested == 8 and c_avr.cases_passed == 8 and c_avr.cases_failed == 0 and c_avr.mutation_caught)

    c_pic = certify_pic18_semantics(inject_mutation=False)
    c_pic_mut = certify_pic18_semantics(inject_mutation=True)
    c_pic.mutation_caught = c_pic_mut.cases_failed > 0
    pic_cert_ok = (c_pic.cases_tested == 8 and c_pic.cases_passed == 8 and c_pic.cases_failed == 0 and c_pic.mutation_caught)

    # 2. Sample #1: ESP32 Xtensa LX6 Firmware (`ESP32_BIN`)
    xt_raw = build_sample_esp32_xtensa_bin(mutate_break_io=False)
    xt_drv = parse_esp32_bin(xt_raw, name="esp32_xtensa_ne2k.bin")
    xt_lift = lift_xtensa_driver(xt_drv, prefix="sample_xtensa", strict=True)
    xt_ref = _run_xtensa_ref_ne2k(xt_drv, card_present=True)
    xt_ref_abs = _run_xtensa_ref_ne2k(xt_drv, card_present=False)
    xt_arm = _run_xtensa_arm64_ne2k(xt_lift, card_present=True)
    xt_arm_abs = _run_xtensa_arm64_ne2k(xt_lift, card_present=False)
    xt_mut_drv = parse_esp32_bin(build_sample_esp32_xtensa_bin(mutate_break_io=True), name="esp32_xtensa_mut.bin")
    xt_mut_arm = _run_xtensa_arm64_ne2k(lift_xtensa_driver(xt_mut_drv, prefix="sample_xtensa_mut", strict=True), card_present=True)

    xt_sample_ok = (
        xt_drv.fmt == "ESP32_BIN" and xt_drv.arch == "xtensa"
        and len(xt_lift.unsupported) == 0
        and xt_ref["fault"] == 0 and xt_ref["ret_i32"] == 60
        and xt_ref["tx_frame_raw"] == exp_xtensa
        and xt_ref_abs["ret_i32"] == -19 and xt_ref_abs["tx_count"] == 0
        and xt_arm["fault"] == 0 and xt_arm["bus_faults"] == 0 and xt_arm["bus_traps"] == 0
        and xt_arm["ret_i32"] == 60 and xt_arm["init_regs_match"] and xt_arm["tx_kicked"]
        and xt_arm["tx_frame_raw"] == exp_xtensa
        and SENTINEL_ESP32_XTENSA in xt_arm["tx_frame_raw"]
        and xt_arm_abs["ret_i32"] == -19 and xt_arm_abs["tx_count"] == 0
        and not xt_mut_arm["tx_kicked"] and xt_mut_arm["tx_count"] == 0
    )

    # 3. Sample #2: Atmel AVR Firmware (`AVR_FW_BIN`)
    avr_raw = build_sample_avr_fw(mutate_break_io=False)
    avr_drv = parse_avr_fw_bin(avr_raw, name="avr_atmega_ne2k.bin")
    avr_lift = lift_avr_driver(avr_drv, prefix="sample_avr", strict=True)
    avr_ref = _run_avr_ref_ne2k(avr_drv, card_present=True)
    avr_ref_abs = _run_avr_ref_ne2k(avr_drv, card_present=False)
    avr_arm = _run_avr_arm64_ne2k(avr_lift, card_present=True)
    avr_arm_abs = _run_avr_arm64_ne2k(avr_lift, card_present=False)
    avr_mut_drv = parse_avr_fw_bin(build_sample_avr_fw(mutate_break_io=True), name="avr_atmega_mut.bin")
    avr_mut_arm = _run_avr_arm64_ne2k(lift_avr_driver(avr_mut_drv, prefix="sample_avr_mut", strict=True), card_present=True)

    avr_sample_ok = (
        avr_drv.fmt == "AVR_FW_BIN" and avr_drv.arch == "avr"
        and len(avr_lift.unsupported) == 0
        and avr_ref["fault"] == 0 and avr_ref["r24"] == 60 and avr_ref["ret_i16"] == 60
        and avr_ref["tx_frame_raw"] == exp_avr
        and avr_ref_abs["ret_i16"] == -19 and avr_ref_abs["tx_count"] == 0
        and avr_arm["fault"] == 0 and avr_arm["bus_faults"] == 0 and avr_arm["bus_traps"] == 0
        and avr_arm["r24"] == 60 and avr_arm["ret_i16"] == 60 and avr_arm["init_regs_match"] and avr_arm["tx_kicked"]
        and avr_arm["tx_frame_raw"] == exp_avr
        and SENTINEL_AVR_MCU in avr_arm["tx_frame_raw"]
        and avr_arm_abs["ret_i16"] == -19 and avr_arm_abs["tx_count"] == 0
        and not avr_mut_arm["tx_kicked"] and avr_mut_arm["tx_count"] == 0
    )

    # 4. Sample #3: Microchip PIC18 Firmware (`PIC18_FW_BIN`)
    pic_raw = build_sample_pic18_fw(mutate_break_io=False)
    pic_drv = parse_pic18_fw_bin(pic_raw, name="pic18_mcu_ne2k.bin")
    pic_lift = lift_pic18_driver(pic_drv, prefix="sample_pic18", strict=True)
    pic_ref = _run_pic18_ref_ne2k(pic_drv, card_present=True)
    pic_ref_abs = _run_pic18_ref_ne2k(pic_drv, card_present=False)
    pic_arm = _run_pic18_arm64_ne2k(pic_lift, card_present=True)
    pic_arm_abs = _run_pic18_arm64_ne2k(pic_lift, card_present=False)
    pic_mut_drv = parse_pic18_fw_bin(build_sample_pic18_fw(mutate_break_io=True), name="pic18_mcu_mut.bin")
    pic_mut_arm = _run_pic18_arm64_ne2k(lift_pic18_driver(pic_mut_drv, prefix="sample_pic18_mut", strict=True), card_present=True)

    pic_sample_ok = (
        pic_drv.fmt == "PIC18_FW_BIN" and pic_drv.arch == "pic18"
        and len(pic_lift.unsupported) == 0
        and pic_ref["fault"] == 0 and pic_ref["wreg"] == 60
        and pic_ref["tx_frame_raw"] == exp_pic18
        and pic_ref_abs["ret_i8"] == -19 and pic_ref_abs["tx_count"] == 0
        and pic_arm["fault"] == 0 and pic_arm["bus_faults"] == 0 and pic_arm["bus_traps"] == 0
        and pic_arm["wreg"] == 60 and pic_arm["init_regs_match"] and pic_arm["tx_kicked"]
        and pic_arm["tx_frame_raw"] == exp_pic18
        and SENTINEL_PIC18_MCU in pic_arm["tx_frame_raw"]
        and pic_arm_abs["ret_i8"] == -19 and pic_arm_abs["tx_count"] == 0
        and not pic_mut_arm["tx_kicked"] and pic_mut_arm["tx_count"] == 0
    )

    # 5. Native ARM64 -> Xtensa / AVR / PIC18 Recompilation + Roundtrip Lift + Live ARM64
    with tempfile.TemporaryDirectory(prefix="janus_wmcu_recomp_") as td:
        od = Path(td)
        mod_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)
        mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_ne2k")
        mod_mut_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=True)
        mod_mut_drv = load_driver_bytes(mod_mut_raw, name="modern_arm64_ne2k_mut")

        # 5a. ARM64 -> ESP32 Xtensa LX6
        xt_audit = build_esp32_xtensa_target(mod_drv, out_dir=od / "xtensa")
        xt_rt_drv = parse_esp32_bin(Path(xt_audit.path).read_bytes(), name="rt_xtensa.bin")
        xt_rt_lift = lift_xtensa_driver(xt_rt_drv, prefix="rt_xtensa", strict=True)
        xt_rt_ref = _run_xtensa_ref_ne2k(xt_rt_drv, card_present=True)
        xt_rt_arm = _run_xtensa_arm64_ne2k(xt_rt_lift, card_present=True)
        xt_rt_arm_abs = _run_xtensa_arm64_ne2k(xt_rt_lift, card_present=False)
        xt_mut_audit = build_esp32_xtensa_target(mod_mut_drv, out_dir=od / "xtensa_mut")
        xt_mut_rt_ref = _run_xtensa_ref_ne2k(parse_esp32_bin(Path(xt_mut_audit.path).read_bytes()), card_present=True)
        xt_fb_audit = build_esp32_xtensa_target(xt_lift, out_dir=od / "xtensa_fb")

        arm64_to_xtensa_ok = (
            xt_audit.valid and xt_audit.native_xtensa_recompiled
            and len(xt_rt_lift.unsupported) == 0
            and xt_rt_ref["fault"] == 0 and xt_rt_ref["ret_u32"] == 60
            and xt_rt_ref["tx_frame_raw"] == exp_mod
            and xt_rt_arm["fault"] == 0 and xt_rt_arm["bus_faults"] == 0 and xt_rt_arm["bus_traps"] == 0
            and xt_rt_arm["ret_u32"] == 60 and xt_rt_arm["init_regs_match"] and xt_rt_arm["tx_kicked"]
            and xt_rt_arm["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in xt_rt_arm["tx_frame_raw"]
            and xt_rt_arm_abs["ret_u32"] == 0xFFFF and xt_rt_arm_abs["tx_count"] == 0
            and xt_mut_audit.native_xtensa_recompiled
            and not xt_mut_rt_ref["tx_kicked"] and xt_mut_rt_ref["tx_count"] == 0
            and xt_fb_audit.valid and (not xt_fb_audit.native_xtensa_recompiled)
        )

        # 5b. ARM64 -> Atmel AVR
        avr_audit = build_avr_mcu_target(mod_drv, out_dir=od / "avr")
        avr_rt_drv = parse_avr_fw_bin(Path(avr_audit.path).read_bytes(), name="rt_avr.bin")
        avr_rt_lift = lift_avr_driver(avr_rt_drv, prefix="rt_avr", strict=True)
        avr_rt_ref = _run_avr_ref_ne2k(avr_rt_drv, card_present=True)
        avr_rt_arm = _run_avr_arm64_ne2k(avr_rt_lift, card_present=True)
        avr_rt_arm_abs = _run_avr_arm64_ne2k(avr_rt_lift, card_present=False)
        avr_mut_audit = build_avr_mcu_target(mod_mut_drv, out_dir=od / "avr_mut")
        avr_mut_rt_ref = _run_avr_ref_ne2k(parse_avr_fw_bin(Path(avr_mut_audit.path).read_bytes()), card_present=True)
        avr_fb_audit = build_avr_mcu_target(avr_lift, out_dir=od / "avr_fb")

        arm64_to_avr_ok = (
            avr_audit.valid and avr_audit.native_avr_recompiled
            and len(avr_rt_lift.unsupported) == 0
            and avr_rt_ref["fault"] == 0 and avr_rt_ref["r24"] == 60
            and avr_rt_ref["tx_frame_raw"] == exp_mod
            and avr_rt_arm["fault"] == 0 and avr_rt_arm["bus_faults"] == 0 and avr_rt_arm["bus_traps"] == 0
            and avr_rt_arm["r24"] == 60 and avr_rt_arm["init_regs_match"] and avr_rt_arm["tx_kicked"]
            and avr_rt_arm["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in avr_rt_arm["tx_frame_raw"]
            and avr_rt_arm_abs["r24"] == 0xFF and avr_rt_arm_abs["tx_count"] == 0
            and avr_mut_audit.native_avr_recompiled
            and not avr_mut_rt_ref["tx_kicked"] and avr_mut_rt_ref["tx_count"] == 0
            and avr_fb_audit.valid and (not avr_fb_audit.native_avr_recompiled)
        )

        # 5c. ARM64 -> Microchip PIC18
        pic_audit = build_pic18_mcu_target(mod_drv, out_dir=od / "pic18")
        pic_rt_drv = parse_pic18_fw_bin(Path(pic_audit.path).read_bytes(), name="rt_pic18.bin")
        pic_rt_lift = lift_pic18_driver(pic_rt_drv, prefix="rt_pic18", strict=True)
        pic_rt_ref = _run_pic18_ref_ne2k(pic_rt_drv, card_present=True)
        pic_rt_arm = _run_pic18_arm64_ne2k(pic_rt_lift, card_present=True)
        pic_rt_arm_abs = _run_pic18_arm64_ne2k(pic_rt_lift, card_present=False)
        pic_mut_audit = build_pic18_mcu_target(mod_mut_drv, out_dir=od / "pic18_mut")
        pic_mut_rt_ref = _run_pic18_ref_ne2k(parse_pic18_fw_bin(Path(pic_mut_audit.path).read_bytes()), card_present=True)
        pic_fb_audit = build_pic18_mcu_target(pic_lift, out_dir=od / "pic18_fb")

        arm64_to_pic18_ok = (
            pic_audit.valid and pic_audit.native_pic18_recompiled
            and len(pic_rt_lift.unsupported) == 0
            and pic_rt_ref["fault"] == 0 and pic_rt_ref["wreg"] == 60
            and pic_rt_ref["tx_frame_raw"] == exp_mod
            and pic_rt_arm["fault"] == 0 and pic_rt_arm["bus_faults"] == 0 and pic_rt_arm["bus_traps"] == 0
            and pic_rt_arm["wreg"] == 60 and pic_rt_arm["init_regs_match"] and pic_rt_arm["tx_kicked"]
            and pic_rt_arm["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in pic_rt_arm["tx_frame_raw"]
            and pic_rt_arm_abs["wreg"] == 0xFF and pic_rt_arm_abs["tx_count"] == 0
            and pic_mut_audit.native_pic18_recompiled
            and not pic_mut_rt_ref["tx_kicked"] and pic_mut_rt_ref["tx_count"] == 0
            and pic_fb_audit.valid and (not pic_fb_audit.native_pic18_recompiled)
        )

    # 6. 5 Live Wireless/Radio Hardening Harnesses
    radio = verify_wireless_radio_harnesses()
    radio_ok = bool(radio["all_passed"])

    # 7. 3/3 Parser Integrity Mutation Controls + 3/3 Strict Fail-Closed Opcode Controls
    esp32_bad_checksum_caught = False
    try:
        bad = bytearray(xt_raw)
        bad[-1] ^= 0xFF
        parse_esp32_bin(bytes(bad))
    except ValueError:
        esp32_bad_checksum_caught = True

    avr_bad_crc32_caught = False
    try:
        bad = bytearray(avr_raw)
        bad[24] ^= 0xFF
        parse_avr_fw_bin(bytes(bad))
    except ValueError:
        avr_bad_crc32_caught = True

    pic18_bad_crc32_caught = False
    try:
        bad = bytearray(pic_raw)
        bad[24] ^= 0xFF
        parse_pic18_fw_bin(bytes(bad))
    except ValueError:
        pic18_bad_crc32_caught = True

    strict_xtensa_caught = False
    try:
        bad_drv = parse_esp32_bin(package_esp32_bin([(ESP32_IRAM_BASE, b"\x04\xFF\xFF\x00")], entry_va=ESP32_IRAM_BASE))
        lift_xtensa_driver(bad_drv, strict=True)
    except UnsupportedInstructionError:
        strict_xtensa_caught = True

    strict_avr_caught = False
    try:
        bad_drv = parse_avr_fw_bin(package_avr_fw_bin(b"\xFF\xFF"))
        lift_avr_driver(bad_drv, strict=True)
    except UnsupportedInstructionError:
        strict_avr_caught = True

    strict_pic18_caught = False
    try:
        bad_drv = parse_pic18_fw_bin(package_pic18_fw_bin(b"\xFF\xFF"))
        lift_pic18_driver(bad_drv, strict=True)
    except UnsupportedInstructionError:
        strict_pic18_caught = True

    controls_ok = (
        esp32_bad_checksum_caught and avr_bad_crc32_caught and pic18_bad_crc32_caught
        and strict_xtensa_caught and strict_avr_caught and strict_pic18_caught
    )

    all_passed = bool(
        xt_cert_ok and avr_cert_ok and pic_cert_ok
        and xt_sample_ok and avr_sample_ok and pic_sample_ok
        and arm64_to_xtensa_ok and arm64_to_avr_ok and arm64_to_pic18_ok
        and radio_ok and controls_ok
    )

    return {
        "all_passed": all_passed,
        "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
        "certifiers": {
            "xtensa": {"passed": xt_cert_ok, **asdict(c_xt), "mutation_cases_failed": c_xt_mut.cases_failed},
            "avr": {"passed": avr_cert_ok, **asdict(c_avr), "mutation_cases_failed": c_avr_mut.cases_failed},
            "pic18": {"passed": pic_cert_ok, **asdict(c_pic), "mutation_cases_failed": c_pic_mut.cases_failed},
        },
        "samples": {
            "esp32_xtensa_bin": {
                "passed": xt_sample_ok,
                "size_bytes": len(xt_raw),
                "blocks_lifted": xt_lift.block_count,
                "insns_lifted": xt_lift.insn_count,
                "unsupported_count": len(xt_lift.unsupported),
                "arm64_ret_i32": xt_arm["ret_i32"],
                "arm64_faults": xt_arm["fault"] + xt_arm["bus_faults"],
                "arm64_frame_len": xt_arm["tx_len"],
                "sentinel_verified": SENTINEL_ESP32_XTENSA in xt_arm["tx_frame_raw"],
                "absent_ret_i32": xt_arm_abs["ret_i32"],
                "absent_tx_count": xt_arm_abs["tx_count"],
                "mutated_tx_count": xt_mut_arm["tx_count"],
            },
            "avr_mcu_fw": {
                "passed": avr_sample_ok,
                "size_bytes": len(avr_raw),
                "blocks_lifted": avr_lift.block_count,
                "insns_lifted": avr_lift.insn_count,
                "unsupported_count": len(avr_lift.unsupported),
                "arm64_r24": avr_arm["r24"],
                "arm64_faults": avr_arm["fault"] + avr_arm["bus_faults"],
                "arm64_frame_len": avr_arm["tx_len"],
                "sentinel_verified": SENTINEL_AVR_MCU in avr_arm["tx_frame_raw"],
                "absent_ret_i16": avr_arm_abs["ret_i16"],
                "absent_tx_count": avr_arm_abs["tx_count"],
                "mutated_tx_count": avr_mut_arm["tx_count"],
            },
            "pic18_mcu_fw": {
                "passed": pic_sample_ok,
                "size_bytes": len(pic_raw),
                "blocks_lifted": pic_lift.block_count,
                "insns_lifted": pic_lift.insn_count,
                "unsupported_count": len(pic_lift.unsupported),
                "arm64_wreg": pic_arm["wreg"],
                "arm64_faults": pic_arm["fault"] + pic_arm["bus_faults"],
                "arm64_frame_len": pic_arm["tx_len"],
                "sentinel_verified": SENTINEL_PIC18_MCU in pic_arm["tx_frame_raw"],
                "absent_ret_i8": pic_arm_abs["ret_i8"],
                "absent_tx_count": pic_arm_abs["tx_count"],
                "mutated_tx_count": pic_mut_arm["tx_count"],
            },
        },
        "native_arm64_recompilations": {
            "arm64_to_xtensa": {
                "passed": arm64_to_xtensa_ok,
                "native_xtensa_recompiled": xt_audit.native_xtensa_recompiled,
                "size_bytes": xt_audit.size_bytes,
                "blocks_lifted": xt_rt_lift.block_count,
                "insns_lifted": xt_rt_lift.insn_count,
                "unsupported_count": len(xt_rt_lift.unsupported),
                "bit_exact_roundtrip": xt_rt_arm["tx_frame_raw"] == exp_mod,
                "absent_tx_count": xt_rt_arm_abs["tx_count"],
                "mutated_tx_count": xt_mut_rt_ref["tx_count"],
            },
            "arm64_to_avr": {
                "passed": arm64_to_avr_ok,
                "native_avr_recompiled": avr_audit.native_avr_recompiled,
                "size_bytes": avr_audit.size_bytes,
                "blocks_lifted": avr_rt_lift.block_count,
                "insns_lifted": avr_rt_lift.insn_count,
                "unsupported_count": len(avr_rt_lift.unsupported),
                "bit_exact_roundtrip": avr_rt_arm["tx_frame_raw"] == exp_mod,
                "absent_tx_count": avr_rt_arm_abs["tx_count"],
                "mutated_tx_count": avr_mut_rt_ref["tx_count"],
            },
            "arm64_to_pic18": {
                "passed": arm64_to_pic18_ok,
                "native_pic18_recompiled": pic_audit.native_pic18_recompiled,
                "size_bytes": pic_audit.size_bytes,
                "blocks_lifted": pic_rt_lift.block_count,
                "insns_lifted": pic_rt_lift.insn_count,
                "unsupported_count": len(pic_rt_lift.unsupported),
                "bit_exact_roundtrip": pic_rt_arm["tx_frame_raw"] == exp_mod,
                "absent_tx_count": pic_rt_arm_abs["tx_count"],
                "mutated_tx_count": pic_mut_rt_ref["tx_count"],
            },
        },
        "wireless_radio_harnesses": radio,
        "negative_controls": {
            "passed": controls_ok,
            "esp32_bad_checksum": esp32_bad_checksum_caught,
            "avr_bad_crc32": avr_bad_crc32_caught,
            "pic18_bad_crc32": pic18_bad_crc32_caught,
            "strict_xtensa_unknown_opcode": strict_xtensa_caught,
            "strict_avr_unknown_opcode": strict_avr_caught,
            "strict_pic18_unknown_opcode": strict_pic18_caught,
        },
    }


__all__ = [
    # ISA #28: Tensilica Xtensa LX6/LX7
    "ESP32_IMAGE_MAGIC",
    "ESP32_CHECKSUM_SEED",
    "ESP32_IRAM_BASE",
    "ESP32_DRAM_STACK_INIT",
    "ESP32_MMIO_NE2K_BASE",
    "XTENSA_RET_SENTINEL",
    "SENTINEL_ESP32_XTENSA",
    "XTENSA_RUNTIME_C",
    "DecodedXtensaInsn",
    "decode_xtensa_insn",
    "discover_xtensa_blocks",
    "lift_xtensa_driver",
    "XtensaAsm",
    "XtensaRefCPU",
    "package_esp32_bin",
    "parse_esp32_bin",
    "expected_esp32_xtensa_arp_frame",
    "build_sample_esp32_xtensa_bin",
    "certify_xtensa_semantics",
    "XtensaTargetAudit",
    "build_esp32_xtensa_target",
    # ISA #29: Atmel / Microchip AVR
    "AVR_SREG_C",
    "AVR_SREG_Z",
    "AVR_SREG_N",
    "AVR_SREG_V",
    "AVR_SREG_S",
    "AVR_SREG_H",
    "AVR_SP_INIT",
    "AVR_RET_SENTINEL",
    "AVR_LOAD_VA",
    "AVR_MMIO_NE2K_BASE",
    "AVR_FW_MAGIC",
    "SENTINEL_AVR_MCU",
    "AVR_RUNTIME_C",
    "DecodedAvrInsn",
    "decode_avr_insn",
    "discover_avr_blocks",
    "lift_avr_driver",
    "AvrAsm",
    "AvrRefCPU",
    "package_avr_fw_bin",
    "parse_avr_fw_bin",
    "expected_avr_mcu_arp_frame",
    "build_sample_avr_fw",
    "certify_avr_semantics",
    "AvrTargetAudit",
    "build_avr_mcu_target",
    # ISA #30: Microchip PIC18
    "PIC18_C",
    "PIC18_DC",
    "PIC18_Z",
    "PIC18_OV",
    "PIC18_N",
    "PIC18_RET_SENTINEL",
    "PIC18_LOAD_VA",
    "PIC18_MMIO_NE2K_BASE",
    "PIC18_FW_MAGIC",
    "SENTINEL_PIC18_MCU",
    "PIC18_RUNTIME_C",
    "DecodedPic18Insn",
    "decode_pic18_insn",
    "discover_pic18_blocks",
    "lift_pic18_driver",
    "Pic18Asm",
    "Pic18RefCPU",
    "package_pic18_fw_bin",
    "parse_pic18_fw_bin",
    "expected_pic18_mcu_arp_frame",
    "build_sample_pic18_fw",
    "certify_pic18_semantics",
    "Pic18TargetAudit",
    "build_pic18_mcu_target",
    # Wireless/Radio Hardening + Unified Verifier
    "WirelessDp8390Model",
    "verify_wireless_radio_harnesses",
    "verify_wireless_mcu_isas",
]


if __name__ == "__main__":
    summary = verify_wireless_mcu_isas()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
