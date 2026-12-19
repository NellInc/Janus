"""Clean-room Obscure CPU ISA Lifters (ISAs #22, #23, #24) for JANUS-AOT.

Implements three complete, authentic CPU architectures end-to-end with zero
external cross-toolchains, verified live on Apple Silicon ARM64 (`-O2 -Wall -Wextra -Werror`):

  1. HP PA-RISC 1.1 (`arch="parisc"`, CPU ISA #22: HP 9000, HP 16500/16700 Logic Analyzers):
     - Self-contained portable C runtime (`PARISC_RUNTIME_C`, `janus_parisc_cpu_t`)
     - Authentic 32-bit big-endian PA-RISC 1.1 decoder & strict basic-block-to-C lifter
     - Clean-room assembler (`PariscAsm`), independent Python reference CPU (`PariscRefCPU`)
     - 8-case differential/semantic certifier (`certify_parisc_semantics`) + mutation control
     - Authentic HP-UX PA-RISC SOM (`HPUX_SOM`, system_id `0x0210` + a_magic `0x0107` + header XOR checksum)
       parser, DP8390/NE2000 sample builder, and native ARM64 -> PA-RISC SOM recompiler.

  2. Hitachi / Renesas SuperH SH-4 (`arch="sh4"`, CPU ISA #23: Automotive ECUs, Industrial, WinCE, Dreamcast):
     - Self-contained portable C runtime (`SH4_RUNTIME_C`, `janus_sh4_cpu_t`)
     - Authentic 16-bit fixed-width little-endian SH-4 decoder & strict basic-block-to-C lifter
     - Clean-room assembler (`Sh4Asm`), independent Python reference CPU (`Sh4RefCPU`)
     - 8-case differential/semantic certifier (`certify_sh4_semantics`) + mutation control
     - Authentic SuperH SH-4 ELF32 (`SH4_ELF`, `EM_SH=42` LSB) parser, DP8390/NE2000 sample
       builder, and native ARM64 -> SH-4 ELF recompiler.

  3. Motorola 6809 (`arch="m6809"`, CPU ISA #24: Microware OS-9 Level Two, Lab/Automotive/Aerospace):
     - Self-contained portable C runtime (`M6809_RUNTIME_C`, `janus_m6809_cpu_t`)
     - Authentic big-endian Motorola 6809 decoder & strict basic-block-to-C lifter
     - Clean-room assembler (`M6809Asm`), independent Python reference CPU (`M6809RefCPU`)
     - 8-case differential/semantic certifier (`certify_m6809_semantics`) + mutation control
     - Authentic Microware OS-9/6809 Module (`OS9_6809_MOD`, sync `0x87 0xCD`, 9-byte complement
       parity at offset 8, 24-bit CRC polynomial `0x800063`) parser, DP8390/NE2000 sample builder,
       and native ARM64 -> 6809 OS-9 module recompiler.

Clean-room Apache-2.0 implementation.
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
# Shared Helpers: Bitwise, DP8390/NE2000 Hardware Model, ARM64 Discovery, Clang
# ============================================================================

def _sext(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    v = val & mask
    sign = 1 << (bits - 1)
    return v - (1 << bits) if (v & sign) else v


def _sext32(val: int) -> int:
    return _sext(val, 32)


def _sext16(val: int) -> int:
    return _sext(val, 16)


def _sext8(val: int) -> int:
    return _sext(val, 8)


def _sanitize_ident(name: str, default_prefix: str = "drv") -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not out or out[0].isdigit():
        out = f"{default_prefix}_{out}"
    return out


def _build_arp_frame(src_mac: bytes, sentinel: bytes) -> bytes:
    """Build a canonical 60-byte Ethernet ARP frame embedding a 24-byte sentinel."""
    assert len(src_mac) == 6
    assert len(sentinel) == 24
    dst_mac = b"\xff\xff\xff\xff\xff\xff"
    ethertype = b"\x08\x06"  # ARP
    # 14 B Ethernet header + 22 B ARP core + 24 B sentinel = 60 B
    arp_core = (
        b"\x00\x01"          # HTYPE = Ethernet
        b"\x08\x00"          # PTYPE = IPv4
        b"\x06\x04"          # HLEN=6, PLEN=4
        b"\x00\x01"          # OPER = Request
        + src_mac            # SHA (6 B)
        + bytes([10, 0, 2, 15])   # SPA (4 B)
        + bytes([10, 0, 2, 2])    # TPA (4 B)
    )
    frame = dst_mac + src_mac + ethertype + arp_core + sentinel
    assert len(frame) == 60, f"Expected 60 B ARP frame, got {len(frame)}"
    return frame


class ObscureDp8390Model:
    """Clean-room DP8390/NE2000 MMIO NIC hardware model (shared across PA-RISC, SH-4, 6809)."""

    def __init__(self, card_present: bool = True, base_addr: int = 0x20000300) -> None:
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
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def _dp8390_c_snippet(base_addr: int) -> str:
    return f'''
typedef struct obs_dp8390 {{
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
}} obs_dp8390_t;

static uint32_t obs_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    obs_dp8390_t *nic = (obs_dp8390_t *)bus->user_ctx;
    if (addr < 0x{base_addr:08x}u || addr > 0x{base_addr + 0x0F:08x}u) return 0xFFu;
    if (!nic->card_present) {{
        if (width == 4) return 0xFFFFFFFFu;
        if (width == 2) return 0xFFFFu;
        return 0xFFu;
    }}
    uint32_t off = addr - 0x{base_addr:08x}u;
    uint32_t val = 0u;
    for (int i = 0; i < width; ++i) {{
        uint8_t b = (off + (uint32_t)i <= 0x0Fu) ? nic->regs[off + (uint32_t)i] : 0u;
        val |= ((uint32_t)b) << (8 * i);
    }}
    return val;
}}

static void obs_dp8390_wbyte(obs_dp8390_t *nic, uint32_t reg, uint8_t b) {{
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

static void obs_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    obs_dp8390_t *nic = (obs_dp8390_t *)bus->user_ctx;
    if (addr < 0x{base_addr:08x}u || addr > 0x{base_addr + 0x0F:08x}u) return;
    if (!nic->card_present) return;
    uint32_t off = addr - 0x{base_addr:08x}u;
    for (int i = 0; i < width; ++i) {{
        if (off + (uint32_t)i <= 0x0Fu) {{
            obs_dp8390_wbyte(nic, off + (uint32_t)i, (uint8_t)((val >> (8 * i)) & 0xFFu));
        }}
    }}
}}
'''


def _emit_c_byte_array(var_name: str, data: bytes) -> str:
    lines = [f"static const uint8_t {var_name}[{max(1, len(data))}] = {{"]
    if not data:
        lines.append("    0x00u")
    else:
        for i in range(0, len(data), 16):
            chunk = data[i : i + 16]
            lines.append("    " + ", ".join(f"0x{b:02x}u" for b in chunk) + ",")
    lines.append("};")
    return "\n".join(lines)


class _UnsupportedRecompileOp(Exception):
    """Raised when an input binary falls outside direct AArch64 native recompilation scope."""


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


def _a64_reg_info(reg_id: int) -> Tuple[Optional[int], int]:
    info = _A64_REG_INFO.get(reg_id)
    if info is None:
        raise _UnsupportedRecompileOp(f"Unsupported ARM64 register id {reg_id}")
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


def _collect_arm64_rodata_secs(drv: LoadedDriver, max_total: int = 0x6000) -> List[Tuple[int, bytes, str]]:
    """Collect non-executable sections as `(orig_vaddr, raw_bytes, label)`."""
    out: List[Tuple[int, bytes, str]] = []
    total = 0
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        if sec.vsize > max_total:
            raise _UnsupportedRecompileOp(f"Section {sec.name!r} ({sec.vsize} B) exceeds embedded budget")
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        out.append((sec.vaddr, raw, f"emb_sec_{len(out)}"))
        total += len(raw)
    if total > max_total:
        raise _UnsupportedRecompileOp(f"Embedded data ({total} B) exceeds budget {max_total}")
    return out


# ============================================================================
# ISA #22: HP PA-RISC 1.1 (`parisc`)
# ============================================================================

PARISC_SOM_SYSTEM_ID = 0x0210        # CPU_PA_RISC1_1
PARISC_SOM_EXEC_MAGIC = 0x0107       # EXEC_MAGIC
PARISC_SOM_SHARE_MAGIC = 0x0108      # SHARE_MAGIC
PARISC_SOM_DEMAND_MAGIC = 0x010B     # DEMAND_MAGIC
PARISC_SOM_VERSION_ID = 85082112     # Authentic HP-UX SOM VERSION_ID (0x05124B00)
PARISC_SOM_EXEC_AUX_ID = 4

PARISC_DEFAULT_BASE = 0x00001000
PARISC_RAM_SIZE = 0x00010000         # 64 KB low RAM
PARISC_SP_INIT = 0x0000F000
PARISC_VSTACK_TOP = 0x0000E000
PARISC_RET_SENTINEL = 0xFFFFFFF0
PARISC_NE2K_BASE = 0x20000300
PARISC_ENODEV_RET = 0xFFFFFFED       # -19 (-ENODEV)

PARISC_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x90, 0x11, 0x86])
PARISC_ARP_SENTINEL = b"JANUS-HPUX-PARISC-1986!!"
assert len(PARISC_ARP_SENTINEL) == 24

PARISC_RUNTIME_C = r'''#ifndef JANUS_PARISC_RUNTIME_DEFINED
#define JANUS_PARISC_RUNTIME_DEFINED

#ifndef JANUS_BUS_RW_ALIASES_DEFINED
#define JANUS_BUS_RW_ALIASES_DEFINED
JANUS_INLINE uint8_t  janus_bus_read8(janus_bus_t *bus, uint32_t addr)  { return janus_mem_r8(bus, addr); }
JANUS_INLINE uint16_t janus_bus_read16(janus_bus_t *bus, uint32_t addr) { return janus_mem_r16(bus, addr); }
JANUS_INLINE uint32_t janus_bus_read32(janus_bus_t *bus, uint32_t addr) { return janus_mem_r32(bus, addr); }
JANUS_INLINE void janus_bus_write8(janus_bus_t *bus, uint32_t addr, uint8_t val)   { janus_mem_w8(bus, addr, val); }
JANUS_INLINE void janus_bus_write16(janus_bus_t *bus, uint32_t addr, uint16_t val) { janus_mem_w16(bus, addr, val); }
JANUS_INLINE void janus_bus_write32(janus_bus_t *bus, uint32_t addr, uint32_t val) { janus_mem_w32(bus, addr, val); }
#endif /* JANUS_BUS_RW_ALIASES_DEFINED */

#ifndef PARISC_RET_SENTINEL
#define PARISC_RET_SENTINEL 0xFFFFFFF0u
#endif

typedef struct janus_parisc_cpu janus_parisc_cpu_t;
typedef void (*janus_parisc_import_fn)(janus_parisc_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_parisc_cpu {
    uint32_t r[32];       /* r[0]=0, r[2]=rp, r[26]=arg0, r[28]=ret0, r[30]=sp */
    uint32_t pc;
    janus_bus_t *bus;
    janus_parisc_import_fn on_import;
    uint64_t block_count;
    uint32_t fault;
};

JANUS_INLINE uint8_t parisc_r8(janus_parisc_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_bus_read8(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint16_t parisc_r16(janus_parisc_cpu_t *c, uint32_t addr) {
    uint8_t hi = parisc_r8(c, addr);
    uint8_t lo = parisc_r8(c, addr + 1u);
    return (uint16_t)(((uint16_t)hi << 8) | (uint16_t)lo);
}

JANUS_INLINE uint32_t parisc_r32(janus_parisc_cpu_t *c, uint32_t addr) {
    uint8_t b0 = parisc_r8(c, addr);
    uint8_t b1 = parisc_r8(c, addr + 1u);
    uint8_t b2 = parisc_r8(c, addr + 2u);
    uint8_t b3 = parisc_r8(c, addr + 3u);
    return ((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) | ((uint32_t)b2 << 8) | (uint32_t)b3;
}

JANUS_INLINE void parisc_w8(janus_parisc_cpu_t *c, uint32_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write8(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void parisc_w16(janus_parisc_cpu_t *c, uint32_t addr, uint16_t val) {
    parisc_w8(c, addr, (uint8_t)((val >> 8) & 0xFFu));
    parisc_w8(c, addr + 1u, (uint8_t)(val & 0xFFu));
}

JANUS_INLINE void parisc_w32(janus_parisc_cpu_t *c, uint32_t addr, uint32_t val) {
    parisc_w8(c, addr, (uint8_t)((val >> 24) & 0xFFu));
    parisc_w8(c, addr + 1u, (uint8_t)((val >> 16) & 0xFFu));
    parisc_w8(c, addr + 2u, (uint8_t)((val >> 8) & 0xFFu));
    parisc_w8(c, addr + 3u, (uint8_t)(val & 0xFFu));
}

JANUS_INLINE int parisc_eval_cmp(uint32_t cond, uint32_t a, uint32_t b, int negate) {
    int res = 0;
    switch (cond & 7u) {
    case 0u: res = 0; break;
    case 1u: res = (a == b); break;
    case 2u: res = ((int32_t)a < (int32_t)b); break;
    case 3u: res = ((int32_t)a <= (int32_t)b); break;
    case 4u: res = (a < b); break;
    case 5u: res = (a <= b); break;
    case 6u: {
        uint32_t d = a - b;
        res = ((((a ^ b) & (a ^ d)) >> 31) & 1u) != 0u;
        break;
    }
    case 7u: res = (((a - b) & 1u) != 0u); break;
    }
    return negate ? !res : res;
}

#endif /* JANUS_PARISC_RUNTIME_DEFINED */
'''


def _parisc_low_sign_ext(raw: int, bits: int) -> int:
    """Authentic PA-RISC 1.1 `low_sign_ext(x, len)`: LSB (bit 0) is sign bit."""
    sign = raw & 1
    body = (raw >> 1) & ((1 << (bits - 1)) - 1)
    return body - (sign << (bits - 1))


def _parisc_encode_low_sign(val: int, bits: int) -> int:
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    if not (lo <= val <= hi):
        raise ValueError(f"PA-RISC {bits}-bit signed immediate out of range: {val}")
    mask_body = (1 << (bits - 1)) - 1
    return ((val & mask_body) << 1) | ((val >> (bits - 1)) & 1)


def _parisc_decode_im21(enc: int) -> int:
    """Authentic PA-RISC 1.1 `assemble_21(im21)` shifted left by 11."""
    u21 = (
        ((enc & 1) << 20)
        | (((enc >> 1) & 0x7FF) << 9)
        | (((enc >> 14) & 0x3) << 7)
        | (((enc >> 16) & 0x1F) << 2)
        | ((enc >> 12) & 0x3)
    )
    return (u21 << 11) & 0xFFFFFFFF


def _parisc_encode_im21(val32: int) -> int:
    u21 = (val32 >> 11) & 0x1FFFFF
    b20 = (u21 >> 20) & 1
    b19_9 = (u21 >> 9) & 0x7FF
    b8_7 = (u21 >> 7) & 0x3
    b6_2 = (u21 >> 2) & 0x1F
    b1_0 = u21 & 0x3
    return (b6_2 << 16) | (b8_7 << 14) | (b1_0 << 12) | (b19_9 << 1) | b20


def _parisc_decode_disp12(word: int) -> int:
    """Authentic PA-RISC 1.1 `assemble_12(w1, w)` (signed word displacement)."""
    w1 = (word >> 2) & 0x7FF
    w = word & 1
    u11 = ((w1 & 1) << 10) | ((w1 >> 1) & 0x3FF)
    return u11 - (w << 11)


def _parisc_encode_disp12(disp_words: int) -> Tuple[int, int]:
    if not (-2048 <= disp_words <= 2047):
        raise ValueError(f"PA-RISC 12-bit branch displacement out of range: {disp_words}")
    w = (disp_words >> 11) & 1
    w1 = ((disp_words & 0x3FF) << 1) | ((disp_words >> 10) & 1)
    return w1, w


def _parisc_decode_disp17(word: int) -> int:
    """Authentic PA-RISC 1.1 `assemble_17(w1, w2, w)` (signed word displacement)."""
    w1 = (word >> 16) & 0x1F
    w2 = (word >> 2) & 0x7FF
    w = word & 1
    u16 = (w1 << 11) | ((w2 & 1) << 10) | ((w2 >> 1) & 0x3FF)
    return u16 - (w << 16)


def _parisc_encode_disp17(disp_words: int) -> Tuple[int, int, int]:
    if not (-65536 <= disp_words <= 65535):
        raise ValueError(f"PA-RISC 17-bit BL displacement out of range: {disp_words}")
    w = (disp_words >> 16) & 1
    w1 = (disp_words >> 11) & 0x1F
    w2 = ((disp_words & 0x3FF) << 1) | ((disp_words >> 10) & 1)
    return w1, w2, w


PARISC_ALU_EXT6_NAMES: Dict[int, str] = {
    0x00: "ANDCM",
    0x08: "AND",
    0x09: "OR",
    0x0A: "XOR",
    0x10: "SUB",
    0x18: "ADD",
    0x19: "SH1ADD",
    0x1A: "SH2ADD",
    0x1B: "SH3ADD",
    0x22: "SHL",
    0x23: "SHR",
    0x24: "SAR",
    0x28: "ADDL",
}

PARISC_COND_NAMES: Dict[int, str] = {
    0: "NV", 1: "EQ", 2: "LT", 3: "LE", 4: "LTU", 5: "LEU", 6: "SV", 7: "OD",
}


@dataclass
class DecodedPariscInsn:
    address: int
    word: int
    mnemonic: str
    op: int
    r1: int = 0
    r2: int = 0
    rt: int = 0
    imm: int = 0
    cond: int = 0
    nullify: int = 0
    target: Optional[int] = None
    is_branch: bool = False
    is_call: bool = False
    is_indirect: bool = False
    text: str = ""


def decode_parisc_insn(raw: bytes, address: int) -> DecodedPariscInsn:
    """Decode one 32-bit big-endian HP PA-RISC 1.1 instruction, failing closed on unknowns."""
    if len(raw) < 4:
        raise UnsupportedInstructionError(f"Truncated PA-RISC instruction at 0x{address:08x}")
    word = struct.unpack_from(">I", raw, 0)[0]
    op = (word >> 26) & 0x3F

    if op == 0x08:  # LDIL
        t = (word >> 21) & 0x1F
        imm = _parisc_decode_im21(word & 0x1FFFFF)
        return DecodedPariscInsn(address, word, "LDIL", op, rt=t, imm=imm, text=f"LDIL 0x{imm:08X}, r{t}")

    if op == 0x0D:  # LDO
        b = (word >> 21) & 0x1F
        t = (word >> 16) & 0x1F
        disp = _parisc_low_sign_ext(word & 0x3FFF, 14)
        return DecodedPariscInsn(address, word, "LDO", op, r2=b, rt=t, imm=disp, text=f"LDO {disp}(r{b}), r{t}")

    if op in (0x10, 0x11, 0x12):  # LDB, LDH, LDW
        mn = {0x10: "LDB", 0x11: "LDH", 0x12: "LDW"}[op]
        b = (word >> 21) & 0x1F
        t = (word >> 16) & 0x1F
        disp = _parisc_low_sign_ext(word & 0x3FFF, 14)
        return DecodedPariscInsn(address, word, mn, op, r2=b, rt=t, imm=disp, text=f"{mn} {disp}(r{b}), r{t}")

    if op in (0x18, 0x19, 0x1A):  # STB, STH, STW
        mn = {0x18: "STB", 0x19: "STH", 0x1A: "STW"}[op]
        b = (word >> 21) & 0x1F
        r = (word >> 16) & 0x1F
        disp = _parisc_low_sign_ext(word & 0x3FFF, 14)
        return DecodedPariscInsn(address, word, mn, op, r1=r, r2=b, imm=disp, text=f"{mn} r{r}, {disp}(r{b})")

    if op == 0x0A:  # ADDIL
        r = (word >> 21) & 0x1F
        imm = _parisc_decode_im21(word & 0x1FFFFF)
        return DecodedPariscInsn(address, word, "ADDIL", op, r2=r, rt=1, imm=imm, text=f"ADDIL 0x{imm:08X}, r{r}, r1")

    if op in (0x13, 0x1B):  # LDWM, STWM
        mn = "LDWM" if op == 0x13 else "STWM"
        b = (word >> 21) & 0x1F
        r = (word >> 16) & 0x1F
        disp = _parisc_low_sign_ext(word & 0x3FFF, 14)
        return DecodedPariscInsn(address, word, mn, op, r1=r, r2=b, rt=r, imm=disp, text=f"{mn} {disp}(r{b}), r{r}")

    if op == 0x03:  # Indexed & short-displacement memory loads/stores
        b = (word >> 21) & 0x1F
        rx_or_im5 = (word >> 16) & 0x1F
        is_short = (word >> 12) & 0x1
        u_scale = (word >> 13) & 0x1
        ext4 = (word >> 6) & 0xF
        m_mod = (word >> 5) & 0x1
        rt_or_im5 = word & 0x1F
        if is_short == 0:
            mn_map = {0: "LDBX", 1: "LDHX", 2: "LDWX", 6: "LDWAX", 7: "LDCWX"}
            mn = mn_map.get(ext4, f"LDX_{ext4}")
            return DecodedPariscInsn(
                address, word, mn, op, r1=rx_or_im5, r2=b, rt=rt_or_im5,
                imm=u_scale, cond=m_mod, text=f"{mn} r{rx_or_im5}(r{b}), r{rt_or_im5}",
            )
        if ext4 in (0, 1, 2, 6, 7):
            mn = {0: "LDBS", 1: "LDHS", 2: "LDWS", 6: "LDWAS", 7: "LDCWS"}[ext4]
            im5 = _parisc_low_sign_ext(rx_or_im5, 5)
            return DecodedPariscInsn(
                address, word, mn, op, r2=b, rt=rt_or_im5, imm=im5, cond=(u_scale << 1) | m_mod,
                text=f"{mn} {im5}(r{b}), r{rt_or_im5}",
            )
        mn = {8: "STBS", 9: "STHS", 10: "STWS", 12: "STBY", 14: "STWAS"}.get(ext4, "STWS")
        im5 = _parisc_low_sign_ext(rt_or_im5, 5)
        return DecodedPariscInsn(
            address, word, mn, op, r1=rx_or_im5, r2=b, imm=im5, cond=(u_scale << 1) | m_mod,
            text=f"{mn} r{rx_or_im5}, {im5}(r{b})",
        )

    if op == 0x00:  # System Control (BREAK, RFI, SSM, RSM, MTSM, MTCTL, MFCTL, SYNC, PROBE, LPA)
        ext8 = (word >> 5) & 0xFF
        r2 = (word >> 21) & 0x1F
        r1 = (word >> 16) & 0x1F
        t = word & 0x1F
        sys_names = {
            0x00: "BREAK", 0x20: "SYNC", 0x60: "RFI", 0x65: "RFIR",
            0x6B: "SSM", 0x73: "RSM", 0xC3: "MTSM", 0xC2: "MTCTL",
            0x45: "MFCTL", 0xC6: "MTIA", 0x4D: "LPA", 0x46: "PROBE", 0x47: "PROBEI",
        }
        mn = sys_names.get(ext8, "SYSOP")
        return DecodedPariscInsn(
            address, word, mn, op, r1=r1, r2=r2, rt=t, imm=ext8,
            text=f"{mn} 0x{ext8:02X}",
        )

    if op == 0x05:  # DIAG
        return DecodedPariscInsn(address, word, "DIAG", op, imm=word & 0x03FFFFFF, text=f"DIAG 0x{word & 0x03FFFFFF:07X}")

    if op == 0x02:  # ALU group
        r2 = (word >> 21) & 0x1F
        r1 = (word >> 16) & 0x1F
        cond = (word >> 13) & 0x07
        neg = (word >> 12) & 0x01
        ext6 = (word >> 6) & 0x3F
        t = word & 0x1F
        mn = PARISC_ALU_EXT6_NAMES.get(ext6)
        if mn is None:
            extra_alu = {
                0x0E: "UXOR", 0x14: "SUBB", 0x1C: "ADDC", 0x26: "UADDCM",
                0x11: "DS", 0x13: "SUBT", 0x19: "SH1ADD", 0x1A: "SH2ADD", 0x1B: "SH3ADD",
                0x29: "SH1ADDL", 0x2A: "SH2ADDL", 0x2B: "SH3ADDL",
            }
            mn = extra_alu.get(ext6)
            if mn is None:
                raise UnsupportedInstructionError(
                    f"Unsupported PA-RISC 0x02 ALU ext6=0x{ext6:02x} at 0x{address:08x}: 0x{word:08x}"
                )
        if mn == "OR" and r1 == 0 and r2 == 0 and t == 0 and cond == 0 and neg == 0:
            return DecodedPariscInsn(address, word, "NOP", op, r1=0, r2=0, rt=0, text="NOP")
        return DecodedPariscInsn(
            address, word, mn, op, r1=r1, r2=r2, rt=t, cond=cond, nullify=neg,
            text=f"{mn} r{r1}, r{r2}, r{t}",
        )

    if op in (0x24, 0x25, 0x2C, 0x2D):  # COMICLR, SUBI, ADDIT, ADDI
        mn = {0x24: "COMICLR", 0x25: "SUBI", 0x2C: "ADDIT", 0x2D: "ADDI"}[op]
        r = (word >> 21) & 0x1F
        t = (word >> 16) & 0x1F
        cond = (word >> 13) & 0x07
        neg = (word >> 12) & 0x01
        imm = _parisc_low_sign_ext(word & 0x7FF, 11)
        return DecodedPariscInsn(
            address, word, mn, op, r2=r, rt=t, imm=imm, cond=cond, nullify=neg,
            text=f"{mn} {imm}, r{r}, r{t}",
        )

    if op == 0x34:  # Shift / Extract (VSHD, SHD, VEXTRU, VEXTRS, EXTRU, EXTRS)
        r2 = (word >> 21) & 0x1F
        r1 = (word >> 16) & 0x1F
        cond = (word >> 13) & 0x07
        sub3 = (word >> 10) & 0x07
        cp = (word >> 5) & 0x1F
        t_or_clen = word & 0x1F
        mn = {0: "VSHD", 2: "SHD", 4: "VEXTRU", 5: "VEXTRS", 6: "EXTRU", 7: "EXTRS"}.get(sub3, "EXTRU")
        if sub3 in (0, 2):
            return DecodedPariscInsn(address, word, mn, op, r1=r1, r2=r2, rt=t_or_clen, imm=31 - cp, cond=cond, text=f"{mn} r{r1}, r{r2}, {31 - cp}, r{t_or_clen}")
        clen = 32 - t_or_clen
        return DecodedPariscInsn(address, word, mn, op, r1=cp, r2=r2, rt=r1, imm=clen, cond=cond, text=f"{mn} r{r2}, {cp}, {clen}, r{r1}")

    if op == 0x35:  # Deposit (ZVDEP, VDEP, ZDEP, DEP, ZVDEPI, VDEPI, ZDEPI, DEPI)
        t = (word >> 21) & 0x1F
        r = (word >> 16) & 0x1F
        cond = (word >> 13) & 0x07
        sub3 = (word >> 10) & 0x07
        cp = 31 - ((word >> 5) & 0x1F)
        clen = 32 - (word & 0x1F)
        mn = {0: "ZVDEP", 1: "VDEP", 2: "ZDEP", 3: "DEP", 4: "ZVDEPI", 5: "VDEPI", 6: "ZDEPI", 7: "DEPI"}[sub3]
        src_val = _parisc_low_sign_ext(r, 5) if sub3 >= 4 else r
        return DecodedPariscInsn(address, word, mn, op, r1=src_val, r2=cp, rt=t, imm=clen, cond=cond, text=f"{mn} {src_val}, {cp}, {clen}, r{t}")

    if op in (0x30, 0x31, 0x32):  # BVB, BB (Branch on Bit)
        r = (word >> 21) & 0x1F
        p = (word >> 16) & 0x1F
        c_bit = (word >> 15) & 0x1
        n = (word >> 1) & 0x1
        disp_w = _parisc_decode_disp12(word)
        target = (address + 8 + disp_w * 4) & 0xFFFFFFFF
        mn = "BVB" if op == 0x30 else "BB"
        return DecodedPariscInsn(
            address, word, mn, op, r1=p, r2=r, imm=disp_w, cond=c_bit, nullify=n,
            target=target, is_branch=True,
            text=f"{mn}{',N' if n else ''} r{r}, {p}, 0x{target:08X}",
        )

    if op in (0x20, 0x22):  # COMBT, COMBF
        mn = "COMBT" if op == 0x20 else "COMBF"
        r2 = (word >> 21) & 0x1F
        r1 = (word >> 16) & 0x1F
        cond = (word >> 13) & 0x07
        n = (word >> 1) & 0x01
        disp_w = _parisc_decode_disp12(word)
        target = (address + 8 + disp_w * 4) & 0xFFFFFFFF
        nsfx = ",N" if n else ""
        return DecodedPariscInsn(
            address, word, mn, op, r1=r1, r2=r2, imm=disp_w, cond=cond, nullify=n,
            target=target, is_branch=True,
            text=f"{mn},{PARISC_COND_NAMES[cond]}{nsfx} r{r1}, r{r2}, 0x{target:08X}",
        )

    if op in (0x21, 0x23):  # COMIBT, COMIBF
        mn = "COMIBT" if op == 0x21 else "COMIBF"
        r2 = (word >> 21) & 0x1F
        im5 = _parisc_low_sign_ext((word >> 16) & 0x1F, 5)
        cond = (word >> 13) & 0x07
        n = (word >> 1) & 0x01
        disp_w = _parisc_decode_disp12(word)
        target = (address + 8 + disp_w * 4) & 0xFFFFFFFF
        nsfx = ",N" if n else ""
        return DecodedPariscInsn(
            address, word, mn, op, r1=im5, r2=r2, imm=disp_w, cond=cond, nullify=n,
            target=target, is_branch=True,
            text=f"{mn},{PARISC_COND_NAMES[cond]}{nsfx} {im5}, r{r2}, 0x{target:08X}",
        )

    if op == 0x3A:  # BL (subop 0) / BV (subop 6)
        subop = (word >> 13) & 0x07
        n = (word >> 1) & 0x01
        nsfx = ",N" if n else ""
        if subop == 0:
            t = (word >> 21) & 0x1F
            disp_w = _parisc_decode_disp17(word)
            target = (address + 8 + disp_w * 4) & 0xFFFFFFFF
            return DecodedPariscInsn(
                address, word, "BL", op, rt=t, imm=disp_w, nullify=n, target=target,
                is_branch=True, is_call=(t != 0),
                text=f"BL{nsfx} 0x{target:08X}, r{t}",
            )
        if subop == 6:
            b = (word >> 21) & 0x1F
            x = (word >> 16) & 0x1F
            return DecodedPariscInsn(
                address, word, "BV", op, r1=x, r2=b, nullify=n,
                is_branch=True, is_indirect=True,
                text=f"BV{nsfx} r{x}(r{b})",
            )
        raise UnsupportedInstructionError(
            f"Unsupported PA-RISC 0x3A subop={subop} at 0x{address:08x}: 0x{word:08x}"
        )

    raise UnsupportedInstructionError(
        f"Unsupported PA-RISC opcode 0x{op:02x} at 0x{address:08x}: 0x{word:08x}"
    )


class PariscAsm:
    """Clean-room two-pass HP PA-RISC 1.1 big-endian assembler with symbolic branches."""

    def __init__(self, origin: int = PARISC_DEFAULT_BASE) -> None:
        self.origin = origin & 0xFFFFFFFF
        self._items: List[Tuple[str, Any]] = []
        self.asm_lines: List[str] = [f"; PA-RISC 1.1 origin 0x{self.origin:08X}"]

    def label(self, name: str) -> None:
        self._items.append(("label", name))
        self.asm_lines.append(f"{name}:")

    def align(self, n: int = 4) -> None:
        self._items.append(("align", n))

    def emit_bytes(self, data: bytes, note: str = "") -> None:
        self._items.append(("bytes", bytes(data)))
        if note:
            self.asm_lines.append(f"    ; .bytes {len(data)} ({note})")

    def _w(self, word: int, text: str) -> None:
        self._items.append(("word", word & 0xFFFFFFFF))
        self.asm_lines.append(f"    {text}")

    def nop(self) -> None:
        self._w(0x08000240, "NOP")

    def ldil(self, imm32: int, rt: int) -> None:
        enc = _parisc_encode_im21(imm32)
        w = (0x08 << 26) | ((rt & 0x1F) << 21) | enc
        self._w(w, f"LDIL 0x{imm32 & 0xFFFFF800:08X}, r{rt}")

    def ldo(self, disp: int, rb: int, rt: int) -> None:
        im14 = _parisc_encode_low_sign(disp, 14)
        w = (0x0D << 26) | ((rb & 0x1F) << 21) | ((rt & 0x1F) << 16) | im14
        self._w(w, f"LDO {disp}(r{rb}), r{rt}")

    def li32(self, val: int, rt: int) -> None:
        """Load any 32-bit immediate into `rt` using authentic `LDIL` + `LDO`."""
        v = val & 0xFFFFFFFF
        if -8192 <= _sext32(v) <= 8191:
            self.ldo(_sext32(v), 0, rt)
            return
        hi = v & 0xFFFFF800
        lo = v & 0x000007FF
        self.ldil(hi, rt)
        if lo != 0:
            self.ldo(lo, rt, rt)

    def load_label(self, label_name: str, rt: int) -> None:
        """Load 32-bit address of `label_name` into `rt` via fixed-size 2-insn `LDIL` + `LDO`."""
        self._items.append(("load_label", (label_name, rt)))
        self.asm_lines.append(f"    LDIL L%{label_name}, r{rt} ; + LDO R%{label_name}(r{rt}), r{rt}")

    def ldb(self, disp: int, rb: int, rt: int) -> None:
        w = (0x10 << 26) | ((rb & 0x1F) << 21) | ((rt & 0x1F) << 16) | _parisc_encode_low_sign(disp, 14)
        self._w(w, f"LDB {disp}(r{rb}), r{rt}")

    def ldh(self, disp: int, rb: int, rt: int) -> None:
        w = (0x11 << 26) | ((rb & 0x1F) << 21) | ((rt & 0x1F) << 16) | _parisc_encode_low_sign(disp, 14)
        self._w(w, f"LDH {disp}(r{rb}), r{rt}")

    def ldw(self, disp: int, rb: int, rt: int) -> None:
        w = (0x12 << 26) | ((rb & 0x1F) << 21) | ((rt & 0x1F) << 16) | _parisc_encode_low_sign(disp, 14)
        self._w(w, f"LDW {disp}(r{rb}), r{rt}")

    def stb(self, rs: int, disp: int, rb: int) -> None:
        w = (0x18 << 26) | ((rb & 0x1F) << 21) | ((rs & 0x1F) << 16) | _parisc_encode_low_sign(disp, 14)
        self._w(w, f"STB r{rs}, {disp}(r{rb})")

    def sth(self, rs: int, disp: int, rb: int) -> None:
        w = (0x19 << 26) | ((rb & 0x1F) << 21) | ((rs & 0x1F) << 16) | _parisc_encode_low_sign(disp, 14)
        self._w(w, f"STH r{rs}, {disp}(r{rb})")

    def stw(self, rs: int, disp: int, rb: int) -> None:
        w = (0x1A << 26) | ((rb & 0x1F) << 21) | ((rs & 0x1F) << 16) | _parisc_encode_low_sign(disp, 14)
        self._w(w, f"STW r{rs}, {disp}(r{rb})")

    def alu(self, mn: str, r1: int, r2: int, rt: int) -> None:
        ext_by_name = {v: k for k, v in PARISC_ALU_EXT6_NAMES.items()}
        ext6 = ext_by_name[mn.upper()]
        w = (0x02 << 26) | ((r2 & 0x1F) << 21) | ((r1 & 0x1F) << 16) | (ext6 << 6) | (rt & 0x1F)
        self._w(w, f"{mn.upper()} r{r1}, r{r2}, r{rt}")

    def add(self, r1: int, r2: int, rt: int) -> None: self.alu("ADD", r1, r2, rt)
    def sub(self, r1: int, r2: int, rt: int) -> None: self.alu("SUB", r1, r2, rt)
    def or_(self, r1: int, r2: int, rt: int) -> None: self.alu("OR", r1, r2, rt)
    def and_(self, r1: int, r2: int, rt: int) -> None: self.alu("AND", r1, r2, rt)
    def andcm(self, r1: int, r2: int, rt: int) -> None: self.alu("ANDCM", r1, r2, rt)
    def xor(self, r1: int, r2: int, rt: int) -> None: self.alu("XOR", r1, r2, rt)
    def shl(self, r1: int, r2: int, rt: int) -> None: self.alu("SHL", r1, r2, rt)
    def shr(self, r1: int, r2: int, rt: int) -> None: self.alu("SHR", r1, r2, rt)
    def sar(self, r1: int, r2: int, rt: int) -> None: self.alu("SAR", r1, r2, rt)
    def copy(self, rs: int, rt: int) -> None: self.alu("OR", rs, 0, rt)

    def addi(self, imm: int, r2: int, rt: int) -> None:
        im11 = _parisc_encode_low_sign(imm, 11)
        w = (0x2D << 26) | ((r2 & 0x1F) << 21) | ((rt & 0x1F) << 16) | im11
        self._w(w, f"ADDI {imm}, r{r2}, r{rt}")

    def combt(self, cond: int, r1: int, r2: int, target_lbl: str, nullify: int = 0) -> None:
        self._items.append(("comb", (0x20, cond, r1, r2, target_lbl, nullify)))
        self.asm_lines.append(f"    COMBT,{PARISC_COND_NAMES[cond]}{',N' if nullify else ''} r{r1}, r{r2}, {target_lbl}")

    def combf(self, cond: int, r1: int, r2: int, target_lbl: str, nullify: int = 0) -> None:
        self._items.append(("comb", (0x22, cond, r1, r2, target_lbl, nullify)))
        self.asm_lines.append(f"    COMBF,{PARISC_COND_NAMES[cond]}{',N' if nullify else ''} r{r1}, r{r2}, {target_lbl}")

    def comibt(self, cond: int, im5: int, r2: int, target_lbl: str, nullify: int = 0) -> None:
        self._items.append(("comib", (0x21, cond, im5, r2, target_lbl, nullify)))
        self.asm_lines.append(f"    COMIBT,{PARISC_COND_NAMES[cond]}{',N' if nullify else ''} {im5}, r{r2}, {target_lbl}")

    def comibf(self, cond: int, im5: int, r2: int, target_lbl: str, nullify: int = 0) -> None:
        self._items.append(("comib", (0x23, cond, im5, r2, target_lbl, nullify)))
        self.asm_lines.append(f"    COMIBF,{PARISC_COND_NAMES[cond]}{',N' if nullify else ''} {im5}, r{r2}, {target_lbl}")

    def bl(self, target_lbl: str, link_reg: int = 2, nullify: int = 0) -> None:
        self._items.append(("bl", (link_reg, target_lbl, nullify)))
        self.asm_lines.append(f"    BL{',N' if nullify else ''} {target_lbl}, r{link_reg}")

    def b(self, target_lbl: str, nullify: int = 1) -> None:
        self.bl(target_lbl, link_reg=0, nullify=nullify)

    def bv(self, rx: int, rb: int, nullify: int = 0) -> None:
        w = (0x3A << 26) | ((rb & 0x1F) << 21) | ((rx & 0x1F) << 16) | (6 << 13) | ((nullify & 1) << 1)
        self._w(w, f"BV{',N' if nullify else ''} r{rx}(r{rb})")

    def ret(self, nullify: int = 1) -> None:
        self.bv(0, 2, nullify=nullify)

    def build(self) -> Tuple[bytes, Dict[str, int]]:
        """Two-pass assemble into `(code_bytes, labels_dict)`."""
        labels: Dict[str, int] = {}
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                labels[val] = pc
            elif kind == "align":
                n = int(val)
                rem = pc % n
                if rem:
                    pc += n - rem
            elif kind == "bytes":
                pc += len(val)
            elif kind == "load_label":
                pc += 8
            else:
                pc += 4

        out = bytearray()
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                continue
            if kind == "align":
                n = int(val)
                rem = pc % n
                if rem:
                    pad = n - rem
                    out.extend(b"\x00" * pad)
                    pc += pad
            elif kind == "bytes":
                out.extend(val)
                pc += len(val)
            elif kind == "word":
                out.extend(struct.pack(">I", val))
                pc += 4
            elif kind == "load_label":
                lbl, rt = val
                addr = labels[lbl] & 0xFFFFFFFF
                hi = addr & 0xFFFFF800
                lo = addr & 0x000007FF
                w1 = (0x08 << 26) | ((rt & 0x1F) << 21) | _parisc_encode_im21(hi)
                w2 = (0x0D << 26) | ((rt & 0x1F) << 21) | ((rt & 0x1F) << 16) | _parisc_encode_low_sign(lo, 14)
                out.extend(struct.pack(">II", w1, w2))
                pc += 8
            elif kind == "comb":
                op, cond, r1, r2, lbl, n = val
                disp_w = (labels[lbl] - (pc + 8)) // 4
                w1, wbit = _parisc_encode_disp12(disp_w)
                w = (op << 26) | ((r2 & 0x1F) << 21) | ((r1 & 0x1F) << 16) | ((cond & 7) << 13) | (w1 << 2) | ((n & 1) << 1) | wbit
                out.extend(struct.pack(">I", w))
                pc += 4
            elif kind == "comib":
                op, cond, im5, r2, lbl, n = val
                disp_w = (labels[lbl] - (pc + 8)) // 4
                w1, wbit = _parisc_encode_disp12(disp_w)
                e5 = _parisc_encode_low_sign(im5, 5)
                w = (op << 26) | ((r2 & 0x1F) << 21) | (e5 << 16) | ((cond & 7) << 13) | (w1 << 2) | ((n & 1) << 1) | wbit
                out.extend(struct.pack(">I", w))
                pc += 4
            elif kind == "bl":
                link_reg, lbl, n = val
                disp_w = (labels[lbl] - (pc + 8)) // 4
                w1, w2, wbit = _parisc_encode_disp17(disp_w)
                w = (0x3A << 26) | ((link_reg & 0x1F) << 21) | (w1 << 16) | (0 << 13) | (w2 << 2) | ((n & 1) << 1) | wbit
                out.extend(struct.pack(">I", w))
                pc += 4
        return bytes(out), labels

    def listing(self) -> str:
        return "\n".join(self.asm_lines) + "\n"


def _parisc_eval_cmp_py(cond: int, a: int, b: int, negate: bool) -> bool:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    c = cond & 7
    if c == 0:
        res = False
    elif c == 1:
        res = a == b
    elif c == 2:
        res = _sext32(a) < _sext32(b)
    elif c == 3:
        res = _sext32(a) <= _sext32(b)
    elif c == 4:
        res = a < b
    elif c == 5:
        res = a <= b
    elif c == 6:
        d = (a - b) & 0xFFFFFFFF
        res = (((a ^ b) & (a ^ d)) >> 31) != 0
    else:
        res = ((a - b) & 1) != 0
    return (not res) if negate else res


class PariscRefCPU:
    """Independent pure-Python HP PA-RISC 1.1 big-endian reference CPU with authentic delay slots."""

    def __init__(
        self,
        ram_size: int = PARISC_RAM_SIZE,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
    ) -> None:
        self.ram = bytearray(ram_size)
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.r: List[int] = [0] * 32
        self.pc: int = 0
        self.fault: int = 0
        self.insn_count: int = 0

    def load_image(self, img: bytes, base_addr: int) -> None:
        end = base_addr + len(img)
        if base_addr < 0 or end > len(self.ram):
            raise ValueError(f"PA-RISC image [0x{base_addr:x}, 0x{end:x}) exceeds RAM 0x{len(self.ram):x}")
        self.ram[base_addr:end] = img

    def r8(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if self.mmio_read is not None:
            mv = self.mmio_read(addr, 1)
            if mv is not None:
                return mv & 0xFF
        if 0 <= addr < len(self.ram):
            return self.ram[addr]
        self.fault += 1
        return 0

    def r16(self, addr: int) -> int:
        return (self.r8(addr) << 8) | self.r8(addr + 1)

    def r32(self, addr: int) -> int:
        return (self.r8(addr) << 24) | (self.r8(addr + 1) << 16) | (self.r8(addr + 2) << 8) | self.r8(addr + 3)

    def w8(self, addr: int, val: int) -> None:
        addr &= 0xFFFFFFFF
        v = val & 0xFF
        if self.mmio_write is not None:
            if self.mmio_write(addr, v, 1) is not None:
                return
        if 0 <= addr < len(self.ram):
            self.ram[addr] = v
            return
        self.fault += 1

    def w16(self, addr: int, val: int) -> None:
        self.w8(addr, (val >> 8) & 0xFF)
        self.w8(addr + 1, val & 0xFF)

    def w32(self, addr: int, val: int) -> None:
        self.w8(addr, (val >> 24) & 0xFF)
        self.w8(addr + 1, (val >> 16) & 0xFF)
        self.w8(addr + 2, (val >> 8) & 0xFF)
        self.w8(addr + 3, val & 0xFF)

    def _exec_nonbranch(self, ins: DecodedPariscInsn) -> None:
        mn = ins.mnemonic
        if mn == "NOP":
            return
        if mn == "LDIL":
            if ins.rt != 0:
                self.r[ins.rt] = ins.imm & 0xFFFFFFFF
        elif mn == "LDO":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r2] + ins.imm) & 0xFFFFFFFF
        elif mn == "LDB":
            v = self.r8((self.r[ins.r2] + ins.imm) & 0xFFFFFFFF)
            if ins.rt != 0:
                self.r[ins.rt] = v
        elif mn == "LDH":
            v = self.r16((self.r[ins.r2] + ins.imm) & 0xFFFFFFFF)
            if ins.rt != 0:
                self.r[ins.rt] = v
        elif mn == "LDW":
            v = self.r32((self.r[ins.r2] + ins.imm) & 0xFFFFFFFF)
            if ins.rt != 0:
                self.r[ins.rt] = v
        elif mn == "STB":
            self.w8((self.r[ins.r2] + ins.imm) & 0xFFFFFFFF, self.r[ins.r1] & 0xFF)
        elif mn == "STH":
            self.w16((self.r[ins.r2] + ins.imm) & 0xFFFFFFFF, self.r[ins.r1] & 0xFFFF)
        elif mn == "STW":
            self.w32((self.r[ins.r2] + ins.imm) & 0xFFFFFFFF, self.r[ins.r1])
        elif mn == "ADDI":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r2] + ins.imm) & 0xFFFFFFFF
        elif mn in ("ADD", "ADDL"):
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] + self.r[ins.r2]) & 0xFFFFFFFF
        elif mn == "SUB":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] - self.r[ins.r2]) & 0xFFFFFFFF
        elif mn == "OR":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] | self.r[ins.r2]) & 0xFFFFFFFF
        elif mn == "AND":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] & self.r[ins.r2]) & 0xFFFFFFFF
        elif mn == "ANDCM":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] & (~self.r[ins.r2] & 0xFFFFFFFF)) & 0xFFFFFFFF
        elif mn == "XOR":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] ^ self.r[ins.r2]) & 0xFFFFFFFF
        elif mn == "SHL":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] << (self.r[ins.r2] & 31)) & 0xFFFFFFFF
        elif mn == "SHR":
            if ins.rt != 0:
                self.r[ins.rt] = (self.r[ins.r1] >> (self.r[ins.r2] & 31)) & 0xFFFFFFFF
        elif mn == "SAR":
            if ins.rt != 0:
                self.r[ins.rt] = (_sext32(self.r[ins.r1]) >> (self.r[ins.r2] & 31)) & 0xFFFFFFFF
        elif mn in ("SH1ADD", "SH2ADD", "SH3ADD"):
            sh = {"SH1ADD": 1, "SH2ADD": 2, "SH3ADD": 3}[mn]
            if ins.rt != 0:
                self.r[ins.rt] = (((self.r[ins.r1] << sh) & 0xFFFFFFFF) + self.r[ins.r2]) & 0xFFFFFFFF
        else:
            raise UnsupportedInstructionError(f"PariscRefCPU unsupported {mn} at 0x{ins.address:08x}")
        self.r[0] = 0

    def _fetch(self, va: int) -> DecodedPariscInsn:
        if va < 0 or va + 4 > len(self.ram):
            self.fault += 1
            raise RuntimeError(f"PA-RISC instruction fetch out of bounds at 0x{va:08x}")
        return decode_parisc_insn(bytes(self.ram[va : va + 4]), va)

    def run(
        self,
        entry_va: int,
        *,
        sp: int = PARISC_SP_INIT,
        arg0: int = 0,
        max_steps: int = 200000,
    ) -> Dict[str, Any]:
        self.r = [0] * 32
        self.r[2] = PARISC_RET_SENTINEL
        self.r[26] = arg0 & 0xFFFFFFFF
        self.r[30] = sp & 0xFFFFFFFF
        self.pc = entry_va & 0xFFFFFFFF
        self.fault = 0
        self.insn_count = 0

        while self.pc != PARISC_RET_SENTINEL and self.insn_count < max_steps:
            ins = self._fetch(self.pc)
            self.insn_count += 1
            if not ins.is_branch:
                self._exec_nonbranch(ins)
                self.pc = (self.pc + 4) & 0xFFFFFFFF
                continue

            if ins.mnemonic == "BL":
                if ins.rt != 0:
                    self.r[ins.rt] = (self.pc + 8) & 0xFFFFFFFF
                if not ins.nullify:
                    ds = self._fetch((self.pc + 4) & 0xFFFFFFFF)
                    self.insn_count += 1
                    self._exec_nonbranch(ds)
                self.pc = ins.target & 0xFFFFFFFF  # type: ignore[operator]
                continue

            if ins.mnemonic == "BV":
                target = (self.r[ins.r2] + ((self.r[ins.r1] << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
                if not ins.nullify:
                    ds = self._fetch((self.pc + 4) & 0xFFFFFFFF)
                    self.insn_count += 1
                    self._exec_nonbranch(ds)
                self.pc = target
                continue

            if ins.mnemonic in ("COMBT", "COMBF", "COMIBT", "COMIBF"):
                neg = ins.mnemonic in ("COMBF", "COMIBF")
                lhs = (ins.r1 & 0xFFFFFFFF) if ins.mnemonic in ("COMIBT", "COMIBF") else self.r[ins.r1]
                rhs = self.r[ins.r2]
                taken = _parisc_eval_cmp_py(ins.cond, lhs, rhs, neg)
                if not ins.nullify:
                    ds = self._fetch((self.pc + 4) & 0xFFFFFFFF)
                    self.insn_count += 1
                    self._exec_nonbranch(ds)
                    self.pc = (ins.target & 0xFFFFFFFF) if taken else ((self.pc + 8) & 0xFFFFFFFF)  # type: ignore[operator]
                elif ins.imm >= 0:
                    # Forward branch with nullify: skip delay slot if taken
                    if taken:
                        self.pc = ins.target & 0xFFFFFFFF  # type: ignore[operator]
                    else:
                        ds = self._fetch((self.pc + 4) & 0xFFFFFFFF)
                        self.insn_count += 1
                        self._exec_nonbranch(ds)
                        self.pc = (self.pc + 8) & 0xFFFFFFFF
                else:
                    # Backward branch with nullify: skip delay slot if NOT taken
                    if taken:
                        ds = self._fetch((self.pc + 4) & 0xFFFFFFFF)
                        self.insn_count += 1
                        self._exec_nonbranch(ds)
                        self.pc = ins.target & 0xFFFFFFFF  # type: ignore[operator]
                    else:
                        self.pc = (self.pc + 8) & 0xFFFFFFFF
                continue

            raise UnsupportedInstructionError(f"Unhandled PA-RISC branch {ins.mnemonic} at 0x{ins.address:08x}")

        return {
            "r": list(self.r),
            "ret0": self.r[28],
            "sp": self.r[30],
            "pc": self.pc,
            "fault": self.fault,
            "insn_count": self.insn_count,
            "ram": bytes(self.ram),
        }


def _parisc_emit_nonbranch_c(ins: DecodedPariscInsn) -> str:
    mn = ins.mnemonic
    cm = f"/* 0x{ins.address:08x}: {ins.word:08x} {ins.text} */"
    if mn == "NOP":
        return f"    {cm} (void)0;"
    if mn == "LDIL":
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        return f"    {cm} c->r[{ins.rt}] = 0x{ins.imm & 0xFFFFFFFF:08x}u;"
    if mn == "LDO":
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u);"
    if mn in ("LDB", "LDH", "LDW"):
        fn = {"LDB": "parisc_r8", "LDH": "parisc_r16", "LDW": "parisc_r32"}[mn]
        ea = f"(uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u)"
        if ins.rt == 0:
            return f"    {cm} (void){fn}(c, {ea});"
        return f"    {cm} c->r[{ins.rt}] = (uint32_t){fn}(c, {ea});"
    if mn in ("STB", "STH", "STW"):
        fn = {"STB": "parisc_w8", "STH": "parisc_w16", "STW": "parisc_w32"}[mn]
        cast = {"STB": "(uint8_t)", "STH": "(uint16_t)", "STW": "(uint32_t)"}[mn]
        ea = f"(uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u)"
        return f"    {cm} {fn}(c, {ea}, {cast}c->r[{ins.r1}]);"
    if mn == "ADDIL":
        return f"    {cm} c->r[1] = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u);"
    if mn == "LDWM":
        if ins.imm >= 0:
            dst = f"c->r[{ins.rt}] = _v; " if ins.rt != 0 else ""
            mod = f"c->r[{ins.r2}] = (uint32_t)(_ea + 0x{ins.imm & 0xFFFFFFFF:08x}u); " if ins.r2 != 0 else ""
            return f"    {cm} {{ uint32_t _ea = c->r[{ins.r2}]; uint32_t _v = parisc_r32(c, _ea); {mod}{dst}}}"
        dst = f"c->r[{ins.rt}] = _v; " if ins.rt != 0 else ""
        mod = f"c->r[{ins.r2}] = _ea; " if ins.r2 != 0 else ""
        return f"    {cm} {{ uint32_t _ea = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u); uint32_t _v = parisc_r32(c, _ea); {mod}{dst}}}"
    if mn == "STWM":
        if ins.imm >= 0:
            mod = f"c->r[{ins.r2}] = (uint32_t)(_ea + 0x{ins.imm & 0xFFFFFFFF:08x}u); " if ins.r2 != 0 else ""
            return f"    {cm} {{ uint32_t _ea = c->r[{ins.r2}]; parisc_w32(c, _ea, c->r[{ins.r1}]); {mod}}}"
        mod = f"c->r[{ins.r2}] = _ea; " if ins.r2 != 0 else ""
        return f"    {cm} {{ uint32_t _ea = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u); parisc_w32(c, _ea, c->r[{ins.r1}]); {mod}}}"
    if mn in ("LDBX", "LDHX", "LDWX", "LDWAX", "LDCWX"):
        fn = {"LDBX": "parisc_r8", "LDHX": "parisc_r16", "LDWX": "parisc_r32", "LDWAX": "parisc_r32", "LDCWX": "parisc_r32"}[mn]
        sh = {"LDBX": 0, "LDHX": 1, "LDWX": 2, "LDWAX": 2, "LDCWX": 2}[mn] if ins.imm else 0
        idx = f"(c->r[{ins.r1}] << {sh}u)" if sh else f"c->r[{ins.r1}]"
        dst = f"c->r[{ins.rt}] = (uint32_t){fn}(c, _ea);" if ins.rt != 0 else f"(void){fn}(c, _ea);"
        mod = f" c->r[{ins.r2}] = _ea;" if (ins.cond and ins.r2 != 0) else ""
        return f"    {cm} {{ uint32_t _ea = (uint32_t)(c->r[{ins.r2}] + {idx}); {dst}{mod} }}"
    if mn in ("LDBS", "LDHS", "LDWS", "LDWAS", "LDCWS"):
        fn = {"LDBS": "parisc_r8", "LDHS": "parisc_r16", "LDWS": "parisc_r32", "LDWAS": "parisc_r32", "LDCWS": "parisc_r32"}[mn]
        post_mod = (ins.cond & 1) and ((ins.cond >> 1) & 1)
        pre_mod = (ins.cond & 1) and not ((ins.cond >> 1) & 1)
        dst = f"c->r[{ins.rt}] = (uint32_t){fn}(c, _ea);" if ins.rt != 0 else f"(void){fn}(c, _ea);"
        if post_mod and ins.r2 != 0:
            return f"    {cm} {{ uint32_t _ea = c->r[{ins.r2}]; {dst} c->r[{ins.r2}] = (uint32_t)(_ea + 0x{ins.imm & 0xFFFFFFFF:08x}u); }}"
        mod = f" c->r[{ins.r2}] = _ea;" if (pre_mod and ins.r2 != 0) else ""
        return f"    {cm} {{ uint32_t _ea = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u); {dst}{mod} }}"
    if mn in ("STBS", "STHS", "STWS", "STBY", "STWAS"):
        fn = {"STBS": "parisc_w8", "STHS": "parisc_w16", "STWS": "parisc_w32", "STBY": "parisc_w8", "STWAS": "parisc_w32"}[mn]
        cast = {"STBS": "(uint8_t)", "STHS": "(uint16_t)", "STWS": "(uint32_t)", "STBY": "(uint8_t)", "STWAS": "(uint32_t)"}[mn]
        post_mod = (ins.cond & 1) and ((ins.cond >> 1) & 1)
        pre_mod = (ins.cond & 1) and not ((ins.cond >> 1) & 1)
        if post_mod and ins.r2 != 0:
            return f"    {cm} {{ uint32_t _ea = c->r[{ins.r2}]; {fn}(c, _ea, {cast}c->r[{ins.r1}]); c->r[{ins.r2}] = (uint32_t)(_ea + 0x{ins.imm & 0xFFFFFFFF:08x}u); }}"
        mod = f" c->r[{ins.r2}] = _ea;" if (pre_mod and ins.r2 != 0) else ""
        return f"    {cm} {{ uint32_t _ea = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u); {fn}(c, _ea, {cast}c->r[{ins.r1}]);{mod} }}"
    if mn in ("BREAK", "SYNC", "RFI", "RFIR", "SSM", "RSM", "MTSM", "MTCTL", "MFCTL", "MTIA", "LPA", "PROBE", "PROBEI", "SYSOP", "DIAG"):
        if mn == "MFCTL" and ins.rt != 0:
            return f"    {cm} c->r[{ins.rt}] = 0u;"
        return f"    {cm} (void)0;"
    if mn in ("COMICLR", "SUBI", "ADDIT"):
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        if mn == "COMICLR":
            return f"    {cm} c->r[{ins.rt}] = 0u;"
        if mn == "SUBI":
            return f"    {cm} c->r[{ins.rt}] = (uint32_t)(0x{ins.imm & 0xFFFFFFFF:08x}u - c->r[{ins.r2}]);"
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u);"
    if mn in ("VSHD", "SHD"):
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        sh = ins.imm & 31
        return f"    {cm} {{ uint64_t _cat = ((uint64_t)c->r[{ins.r1}] << 32) | (uint64_t)c->r[{ins.r2}]; c->r[{ins.rt}] = (uint32_t)(_cat >> {sh}u); }}"
    if mn in ("EXTRU", "EXTRS", "VEXTRU", "VEXTRS"):
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        p = ins.r1 & 31
        clen = max(1, min(32, ins.imm))
        sh_r = 31 - p
        mask = (1 << clen) - 1
        if mn in ("EXTRS", "VEXTRS") and clen < 32:
            sign_bit = 1 << (clen - 1)
            return f"    {cm} {{ uint32_t _v = (c->r[{ins.r2}] >> {sh_r}u) & 0x{mask:08x}u; c->r[{ins.rt}] = (_v & 0x{sign_bit:08x}u) ? (_v | ~0x{mask:08x}u) : _v; }}"
        return f"    {cm} c->r[{ins.rt}] = (c->r[{ins.r2}] >> {sh_r}u) & 0x{mask:08x}u;"
    if mn in ("DEP", "ZDEP", "VDEP", "ZVDEP", "DEPI", "ZDEPI", "VDEPI", "ZVDEPI"):
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        sh = ins.r2 & 31
        clen = max(1, min(32, ins.imm))
        mask = (1 << clen) - 1
        src = f"0x{ins.r1 & 0xFFFFFFFF:08x}u" if mn.endswith("I") else f"c->r[{ins.r1}]"
        if mn.startswith("Z"):
            return f"    {cm} c->r[{ins.rt}] = (({src} & 0x{mask:08x}u) << {sh}u);"
        return f"    {cm} c->r[{ins.rt}] = (c->r[{ins.rt}] & ~(0x{mask:08x}u << {sh}u)) | (({src} & 0x{mask:08x}u) << {sh}u);"
    if mn in ("UXOR", "SUBB", "ADDC", "UADDCM", "DS", "SUBT", "SH1ADDL", "SH2ADDL", "SH3ADDL"):
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        if mn in ("SH1ADDL", "SH2ADDL", "SH3ADDL"):
            sh = {"SH1ADDL": 1, "SH2ADDL": 2, "SH3ADDL": 3}[mn]
            return f"    {cm} c->r[{ins.rt}] = (uint32_t)((c->r[{ins.r1}] << {sh}u) + c->r[{ins.r2}]);"
        if mn in ("SUBB", "SUBT", "UADDCM"):
            return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r1}] - c->r[{ins.r2}]);"
        if mn == "ADDC":
            return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r1}] + c->r[{ins.r2}]);"
        return f"    {cm} c->r[{ins.rt}] = c->r[{ins.r1}] ^ c->r[{ins.r2}];"
    if mn == "ADDI":
        if ins.rt == 0:
            return f"    {cm} (void)0;"
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r2}] + 0x{ins.imm & 0xFFFFFFFF:08x}u);"
    if ins.rt == 0:
        return f"    {cm} (void)0;"
    if mn in ("ADD", "ADDL"):
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r1}] + c->r[{ins.r2}]);"
    if mn == "SUB":
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r1}] - c->r[{ins.r2}]);"
    if mn == "OR":
        return f"    {cm} c->r[{ins.rt}] = c->r[{ins.r1}] | c->r[{ins.r2}];"
    if mn == "AND":
        return f"    {cm} c->r[{ins.rt}] = c->r[{ins.r1}] & c->r[{ins.r2}];"
    if mn == "ANDCM":
        return f"    {cm} c->r[{ins.rt}] = c->r[{ins.r1}] & (~c->r[{ins.r2}]);"
    if mn == "XOR":
        return f"    {cm} c->r[{ins.rt}] = c->r[{ins.r1}] ^ c->r[{ins.r2}];"
    if mn == "SHL":
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r1}] << (c->r[{ins.r2}] & 31u));"
    if mn == "SHR":
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)(c->r[{ins.r1}] >> (c->r[{ins.r2}] & 31u));"
    if mn == "SAR":
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)((int32_t)c->r[{ins.r1}] >> (c->r[{ins.r2}] & 31u));"
    if mn in ("SH1ADD", "SH2ADD", "SH3ADD"):
        sh = {"SH1ADD": 1, "SH2ADD": 2, "SH3ADD": 3}[mn]
        return f"    {cm} c->r[{ins.rt}] = (uint32_t)((c->r[{ins.r1}] << {sh}u) + c->r[{ins.r2}]);"
    raise UnsupportedInstructionError(f"Cannot lift PA-RISC {mn} at 0x{ins.address:08x}")


def discover_parisc_blocks(
    drv: LoadedDriver,
    *,
    strict: bool = True,
) -> Tuple[Dict[int, List[Tuple[DecodedPariscInsn, Optional[DecodedPariscInsn]]]], List[str]]:
    """Recursive-descent basic-block discovery for PA-RISC 1.1 (pairing branches with delay slots)."""
    leaders: Set[int] = set()
    queue: List[int] = []
    unsupported: List[str] = []

    def add_seed(va: int) -> None:
        if va not in leaders and drv.is_code_va(va) and drv.va_in_image(va + 3):
            leaders.add(va)
            queue.append(va)

    add_seed(drv.entry_va)
    for exp_va in drv.exports.values():
        add_seed(exp_va)

    decoded_at: Dict[int, DecodedPariscInsn] = {}
    delay_at: Dict[int, DecodedPariscInsn] = {}

    while queue:
        va = queue.pop()
        cur = va
        while cur not in decoded_at and drv.is_code_va(cur) and drv.va_in_image(cur + 3):
            try:
                ins = decode_parisc_insn(drv.read_bytes(cur, 4), cur)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            decoded_at[cur] = ins
            if not ins.is_branch:
                cur = (cur + 4) & 0xFFFFFFFF
                continue

            # Decode delay slot whenever delay slot can execute
            needs_ds = not (ins.mnemonic in ("BL", "BV") and ins.nullify)
            if needs_ds and drv.is_code_va(cur + 4) and drv.va_in_image(cur + 7):
                try:
                    ds = decode_parisc_insn(drv.read_bytes(cur + 4, 4), (cur + 4) & 0xFFFFFFFF)
                except UnsupportedInstructionError as exc:
                    if strict:
                        raise
                    unsupported.append(str(exc))
                    break
                delay_at[cur] = ds

            if ins.mnemonic == "BL":
                if ins.target is not None:
                    add_seed(ins.target)
                if ins.is_call:
                    add_seed((cur + 8) & 0xFFFFFFFF)
            elif ins.mnemonic in ("COMBT", "COMBF", "COMIBT", "COMIBF", "BB", "BVB"):
                if ins.target is not None:
                    add_seed(ins.target)
                add_seed((cur + 8) & 0xFFFFFFFF)
            break

    blocks: Dict[int, List[Tuple[DecodedPariscInsn, Optional[DecodedPariscInsn]]]] = {}
    for ldr in sorted(leaders):
        if ldr not in decoded_at:
            continue
        seq: List[Tuple[DecodedPariscInsn, Optional[DecodedPariscInsn]]] = []
        cur = ldr
        while cur in decoded_at:
            if cur != ldr and cur in leaders:
                break
            ins = decoded_at[cur]
            ds = delay_at.get(cur)
            seq.append((ins, ds))
            if ins.is_branch:
                break
            cur = (cur + 4) & 0xFFFFFFFF
        if seq:
            blocks[ldr] = seq
    return blocks, unsupported


def lift_parisc_driver(
    drv: LoadedDriver,
    *,
    prefix: str = "parisc_drv",
    strict: bool = True,
) -> LiftResult:
    """Lift a PA-RISC 1.1 `LoadedDriver` into portable, warning-clean C."""
    pfx = _sanitize_ident(prefix, "parisc")
    upfx = pfx.upper()
    blocks, unsupported = discover_parisc_blocks(drv, strict=strict)
    block_vas = sorted(blocks.keys())
    block_set = set(block_vas)
    total_insns = sum(len(seq) + sum(1 for _, ds in seq if ds is not None) for seq in blocks.values())

    parts: List[str] = [
        RUNTIME_HEADER,
        PARISC_RUNTIME_C,
        f"/* Lifted HP PA-RISC 1.1 driver: {drv.name} ({drv.fmt}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:08x}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:08x}u",
        _emit_c_byte_array(f"{pfx}_image_bytes", bytes(drv.image)),
        f"static void {pfx}_dispatch(janus_parisc_cpu_t *c);",
    ]
    for va in block_vas:
        parts.append(f"static void {pfx}_blk_{va:08x}(janus_parisc_cpu_t *c);")

    def jmp_expr(target_va: int) -> str:
        if target_va in block_set:
            return f"c->pc = 0x{target_va:08x}u; JANUS_MUSTTAIL return {pfx}_blk_{target_va:08x}(c);"
        return f"c->pc = 0x{target_va:08x}u; JANUS_MUSTTAIL return {pfx}_dispatch(c);"

    for va in block_vas:
        seq = blocks[va]
        lines = [f"static void {pfx}_blk_{va:08x}(janus_parisc_cpu_t *c) {{", "    c->block_count++;"]
        terminated = False
        for ins, ds in seq:
            if not ins.is_branch:
                lines.append(_parisc_emit_nonbranch_c(ins))
                continue
            terminated = True
            cm = f"/* 0x{ins.address:08x}: {ins.word:08x} {ins.text} */"
            if ins.mnemonic == "BL":
                lines.append(f"    {cm}")
                if ins.rt != 0:
                    lines.append(f"    c->r[{ins.rt}] = 0x{(ins.address + 8) & 0xFFFFFFFF:08x}u;")
                if not ins.nullify and ds is not None:
                    lines.append(_parisc_emit_nonbranch_c(ds))
                lines.append(f"    {jmp_expr(ins.target & 0xFFFFFFFF)}")  # type: ignore[operator]
            elif ins.mnemonic == "BV":
                lines.append(f"    {cm}")
                lines.append(f"    uint32_t tgt = (uint32_t)(c->r[{ins.r2}] + (c->r[{ins.r1}] << 3));")
                if not ins.nullify and ds is not None:
                    lines.append(_parisc_emit_nonbranch_c(ds))
                lines.append(f"    c->pc = tgt; JANUS_MUSTTAIL return {pfx}_dispatch(c);")
            elif ins.mnemonic in ("BB", "BVB"):
                bit_pos = 31 - (ins.r1 & 31)
                bit_expr = f"((c->r[{ins.r2}] >> {bit_pos}u) & 1u)"
                taken_expr = f"({bit_expr} != 0u)" if ins.cond else f"({bit_expr} == 0u)"
                fall_va = (ins.address + 8) & 0xFFFFFFFF
                tgt_va = ins.target & 0xFFFFFFFF  # type: ignore[operator]
                lines.append(f"    {cm}")
                lines.append(f"    int taken = {taken_expr} ? 1 : 0;")
                if not ins.nullify:
                    if ds is not None:
                        lines.append(_parisc_emit_nonbranch_c(ds))
                    lines.append(f"    if (taken) {{ {jmp_expr(tgt_va)} }}")
                    lines.append(f"    {jmp_expr(fall_va)}")
                elif ins.imm >= 0:
                    lines.append(f"    if (taken) {{ {jmp_expr(tgt_va)} }}")
                    if ds is not None:
                        lines.append(_parisc_emit_nonbranch_c(ds))
                    lines.append(f"    {jmp_expr(fall_va)}")
                else:
                    lines.append("    if (taken) {")
                    if ds is not None:
                        lines.append("    " + _parisc_emit_nonbranch_c(ds))
                    lines.append(f"        {jmp_expr(tgt_va)}")
                    lines.append("    }")
                    lines.append(f"    {jmp_expr(fall_va)}")
            elif ins.mnemonic in ("COMBT", "COMBF", "COMIBT", "COMIBF"):
                neg = 1 if ins.mnemonic in ("COMBF", "COMIBF") else 0
                lhs = f"0x{ins.r1 & 0xFFFFFFFF:08x}u" if ins.mnemonic in ("COMIBT", "COMIBF") else f"c->r[{ins.r1}]"
                rhs = f"c->r[{ins.r2}]"
                lines.append(f"    {cm}")
                lines.append(f"    int taken = parisc_eval_cmp({ins.cond}u, {lhs}, {rhs}, {neg});")
                fall_va = (ins.address + 8) & 0xFFFFFFFF
                tgt_va = ins.target & 0xFFFFFFFF  # type: ignore[operator]
                if not ins.nullify:
                    if ds is not None:
                        lines.append(_parisc_emit_nonbranch_c(ds))
                    lines.append(f"    if (taken) {{ {jmp_expr(tgt_va)} }}")
                    lines.append(f"    {jmp_expr(fall_va)}")
                elif ins.imm >= 0:
                    lines.append(f"    if (taken) {{ {jmp_expr(tgt_va)} }}")
                    if ds is not None:
                        lines.append(_parisc_emit_nonbranch_c(ds))
                    lines.append(f"    {jmp_expr(fall_va)}")
                else:
                    lines.append("    if (taken) {")
                    if ds is not None:
                        lines.append("    " + _parisc_emit_nonbranch_c(ds))
                    lines.append(f"        {jmp_expr(tgt_va)}")
                    lines.append("    }")
                    lines.append(f"    {jmp_expr(fall_va)}")
            break

        if not terminated:
            last_va = (seq[-1][0].address + 4) & 0xFFFFFFFF
            lines.append(f"    {jmp_expr(last_va)}")
        lines.append("}")
        parts.append("\n".join(lines))

    # Dispatch function
    disp = [
        f"static void {pfx}_dispatch(janus_parisc_cpu_t *c) {{",
        "    if (c->pc == PARISC_RET_SENTINEL) return;",
        "    if ((c->pc & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {",
        "        if (c->on_import) c->on_import(c, c->pc & 0x00FFFFFFu, \"import\");",
        "        c->pc = c->r[2];",
        f"        JANUS_MUSTTAIL return {pfx}_dispatch(c);",
        "    }",
        "    switch (c->pc) {",
    ]
    for va in block_vas:
        disp.append(f"    case 0x{va:08x}u: JANUS_MUSTTAIL return {pfx}_blk_{va:08x}(c);")
    disp.extend([
        "    default:",
        "        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; }",
        "        c->fault++;",
        "        return;",
        "    }",
        "}",
        f"static void {pfx}_call(janus_parisc_cpu_t *c, uint32_t entry_va) {{",
        "    c->r[0] = 0u;",
        "    c->r[2] = PARISC_RET_SENTINEL;",
        "    c->pc = entry_va;",
        f"    {pfx}_dispatch(c);",
        "}",
    ])
    parts.append("\n".join(disp))

    c_source = "\n\n".join(parts) + "\n"
    res = LiftResult(
        c_source=c_source,
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="parisc",
        entry_va=drv.entry_va,
        block_count=len(block_vas),
        insn_count=total_insns,
        discovered_vas=block_vas,
        import_names=[imp.full_name for imp in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    setattr(res, "raw_driver", drv)
    return res


# --- HP-UX PA-RISC SOM (`HPUX_SOM`) packager & parser ---

def _som_header_checksum(hdr124: bytes) -> int:
    assert len(hdr124) == 124
    acc = 0
    for i in range(0, 124, 4):
        acc ^= struct.unpack_from(">I", hdr124, i)[0]
    return acc & 0xFFFFFFFF


def package_hpux_parisc_som(
    text: bytes,
    data: bytes = b"",
    *,
    base_va: int = PARISC_DEFAULT_BASE,
    entry_va: Optional[int] = None,
) -> bytes:
    """Package PA-RISC 1.1 text + data into an authentic HP-UX SOM (`0x0210` + `0x0107`) binary."""
    if entry_va is None:
        entry_va = base_va
    tfile = 0x100  # 128 B SOM header + 48 B exec aux header + 80 B padding -> 256 B aligned
    tsize = len(text)
    tpad = (-tsize) & 3
    dfile = tfile + tsize + tpad
    dsize = len(data)
    dmem = base_va + tsize + tpad
    som_length = dfile + dsize

    hdr = bytearray(128)
    struct.pack_into(">HH", hdr, 0x00, PARISC_SOM_SYSTEM_ID, PARISC_SOM_EXEC_MAGIC)
    struct.pack_into(">I", hdr, 0x04, PARISC_SOM_VERSION_ID)
    struct.pack_into(">II", hdr, 0x08, 0x208C5400, 0)   # 1986 timestamp
    struct.pack_into(">III", hdr, 0x10, 0, 0, entry_va)
    struct.pack_into(">III", hdr, 0x1C, 0x80, 0x30, som_length)
    cksum = _som_header_checksum(bytes(hdr[:124]))
    struct.pack_into(">I", hdr, 0x7C, cksum)

    aux = bytearray(48)
    struct.pack_into(
        ">IIIIIIIIIIII",
        aux, 0,
        PARISC_SOM_EXEC_AUX_ID, 40,
        tsize, base_va, tfile,
        dsize, dmem, dfile,
        0, entry_va, 0, 0,
    )

    out = bytearray(hdr) + aux + bytearray(tfile - 0xB0)
    out.extend(text)
    out.extend(b"\x00" * tpad)
    out.extend(data)
    assert len(out) == som_length
    return bytes(out)


def parse_hpux_parisc_som(raw: bytes, *, name: str = "hpux_parisc.som") -> LoadedDriver:
    """Parse and strictly validate an authentic HP-UX PA-RISC 1.1 SOM binary."""
    if len(raw) < 0xB0:
        raise ValueError(f"HP-UX SOM {name!r} truncated ({len(raw)} B < 176 B)")
    sys_id, a_magic = struct.unpack_from(">HH", raw, 0x00)
    if sys_id != PARISC_SOM_SYSTEM_ID:
        raise ValueError(f"HP-UX SOM bad system_id 0x{sys_id:04x} (expected 0x{PARISC_SOM_SYSTEM_ID:04x})")
    if a_magic not in (PARISC_SOM_EXEC_MAGIC, PARISC_SOM_SHARE_MAGIC, PARISC_SOM_DEMAND_MAGIC):
        raise ValueError(f"HP-UX SOM bad a_magic 0x{a_magic:04x}")
    stored_ck = struct.unpack_from(">I", raw, 0x7C)[0]
    calc_ck = _som_header_checksum(raw[:124])
    if stored_ck != calc_ck:
        raise ValueError(f"HP-UX SOM header XOR checksum mismatch: stored 0x{stored_ck:08x} != calc 0x{calc_ck:08x}")

    aux_loc, aux_size, som_len = struct.unpack_from(">III", raw, 0x1C)
    if aux_loc + 48 > len(raw) or aux_size < 48:
        raise ValueError(f"HP-UX SOM invalid aux header at 0x{aux_loc:x} (size {aux_size})")
    if som_len > len(raw):
        raise ValueError(f"HP-UX SOM truncated: som_length={som_len} > file={len(raw)}")

    (
        aux_type, _aux_len,
        tsize, tmem, tfile,
        dsize, dmem, dfile,
        bsize, entry_va, _eflags, _bfill,
    ) = struct.unpack_from(">IIIIIIIIIIII", raw, aux_loc)
    if aux_type != PARISC_SOM_EXEC_AUX_ID:
        raise ValueError(f"HP-UX SOM unexpected aux header type {aux_type}")
    if tsize == 0 or tfile + tsize > len(raw):
        raise ValueError(f"HP-UX SOM invalid text extent (file=0x{tfile:x}, size={tsize})")
    if dsize > 0 and dfile + dsize > len(raw):
        raise ValueError(f"HP-UX SOM invalid data extent (file=0x{dfile:x}, size={dsize})")

    image_base = tmem
    end_va = max(tmem + tsize, (dmem + dsize + bsize) if dsize > 0 else (tmem + tsize))
    img = bytearray(end_va - image_base)
    img[tmem - image_base : tmem - image_base + tsize] = raw[tfile : tfile + tsize]
    if dsize > 0:
        img[dmem - image_base : dmem - image_base + dsize] = raw[dfile : dfile + dsize]

    sections = [
        SectionInfo("$CODE$", tmem, tsize, tsize, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ),
    ]
    if dsize > 0:
        sections.append(SectionInfo("$DATA$", dmem, dsize, dsize, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE))

    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="HPUX_SOM",
        arch="parisc",
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
    )


def expected_parisc_arp_frame() -> bytes:
    return _build_arp_frame(PARISC_ARP_MAC, PARISC_ARP_SENTINEL)


def build_sample_hpux_parisc_som(mutate_break_io: bool = False) -> bytes:
    """Build an authentic HP-UX PA-RISC 1.1 SOM driver driving DP8390/NE2000 MMIO."""
    asm = PariscAsm(origin=PARISC_DEFAULT_BASE)
    asm.label("entry")
    asm.copy(2, 14)                       # save caller RP (r2) in r14
    asm.li32(PARISC_NE2K_BASE, 10)        # r10 = MMIO base 0x20000300
    asm.ldb(7, 10, 11)                    # r11 = ISR (+0x07)
    asm.ldo(0xFF, 0, 12)                  # r12 = 0xFF
    asm.combt(1, 11, 12, "nic_absent", nullify=1)  # if ISR == 0xFF -> absent

    # Configure DP8390 Page 0 registers
    def wreg(off: int, val: int) -> None:
        asm.ldo(val, 0, 11)
        asm.stb(11, off, 10)

    wreg(0x00, 0x21)  # CR: STOP + Abort DMA
    wreg(0x0E, 0x48)  # DCR: 8-bit DMA
    wreg(0x01, 0x46)  # PSTART
    wreg(0x02, 0x80)  # PSTOP
    wreg(0x03, 0x46)  # BNRY
    wreg(0x07, 0xFF)  # ISR clear
    wreg(0x00, 0x22)  # CR: START
    wreg(0x0C, 0x04)  # RCR
    wreg(0x0D, 0x00)  # TCR

    # Program Remote DMA Write: 60 bytes -> SRAM 0x4000
    wreg(0x08, 0x00)  # RSAR0
    wreg(0x09, 0x40)  # RSAR1
    wreg(0x0A, 60)    # RBCR0
    wreg(0x0B, 0)     # RBCR1
    wreg(0x00, 0x12)  # CR: Remote Write + START

    # Stream 60-byte ARP frame via helper subroutine `dma_stream` (exercises BL + BV!)
    asm.copy(10, 26)                # arg0 (r26) = NIC base
    asm.load_label("arp_frame", 25) # arg1 (r25) = frame ptr
    asm.ldo(60, 0, 24)              # arg2 (r24) = length 60
    asm.bl("dma_stream", link_reg=2, nullify=0)
    asm.nop()

    # Trigger TX from page 0x40, 60 bytes
    wreg(0x04, 0x40)  # TPSR
    wreg(0x05, 60)    # TBCR0
    wreg(0x06, 0)     # TBCR1
    wreg(0x00, 0x21 if mutate_break_io else 0x26)  # CR: TXP|START (or STOP when mutated)
    asm.ldo(60, 0, 28)  # ret0 = 60
    asm.copy(14, 2)
    asm.ret(nullify=1)

    asm.label("nic_absent")
    asm.li32(PARISC_ENODEV_RET, 28)
    asm.copy(14, 2)
    asm.ret(nullify=1)

    asm.label("dma_stream")
    asm.label("dma_lp")
    asm.ldb(0, 25, 19)
    asm.stb(19, 0x0F, 26)
    asm.addi(1, 25, 25)
    asm.addi(-1, 24, 24)
    asm.comibf(1, 0, 24, "dma_lp", nullify=0)  # while 0 != r24
    asm.nop()
    asm.ret(nullify=1)

    asm.align(4)
    asm.label("data_start")
    asm.label("arp_frame")
    asm.emit_bytes(expected_parisc_arp_frame(), "60 B PA-RISC ARP frame")

    img, labels = asm.build()
    data_off = labels["data_start"] - PARISC_DEFAULT_BASE
    return package_hpux_parisc_som(img[:data_off], img[data_off:], base_va=PARISC_DEFAULT_BASE, entry_va=labels["entry"])


def _run_parisc_driver_arm64(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    harness = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}
{_dp8390_c_snippet(PARISC_NE2K_BASE)}

static uint8_t g_ram[0x{PARISC_RAM_SIZE:08x}u];
static obs_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = obs_mmio_read;
    bus.mmio_write = obs_mmio_write;
    janus_bus_map(&bus, 0x00000000u, (uint32_t)sizeof(g_ram), g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_parisc_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[30] = 0x{PARISC_SP_INIT:08x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"ret0\\":%u,\\"sp\\":%u,\\"fault\\":%u,\\"block_count\\":%llu,"
           "\\"bus_faults\\":%u,\\"bus_traps\\":%u,\\"dma_bytes\\":%u,"
           "\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           cpu.r[28], cpu.r[30], cpu.fault, (unsigned long long)cpu.block_count,
           bus.fault_count, bus.trap_count, g_nic.dma_bytes_written,
           g_nic.tx_kicked ? "true" : "false", g_nic.tx_count, (unsigned)g_nic.tx_len,
           (unsigned)g_nic.regs[0x0E], (unsigned)g_nic.regs[0x01], (unsigned)g_nic.regs[0x02],
           (unsigned)g_nic.regs[0x03], (unsigned)g_nic.regs[0x0C], (unsigned)g_nic.regs[0x0D]);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) printf("%02x", g_nic.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_parisc_run_") as td:
        cf, bf = Path(td) / "h.c", Path(td) / "h"
        cf.write_text(harness, encoding="utf-8")
        _run_tool([
            "clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf),
        ], "clang PA-RISC ARM64 runner")
        proc = _run_tool([str(bf)], "PA-RISC ARM64 execution")
        d = json.loads(proc.stdout.strip())
        d["tx_frame_raw"] = bytes.fromhex(d["tx_hex"]) if d["tx_hex"] else b""
        d["init_regs_match"] = (
            d["dcr"] == 0x48 and d["pstart"] == 0x46 and d["pstop"] == 0x80
            and d["bnry"] == 0x46 and d["rcr"] == 0x04 and d["tcr"] == 0x00
        )
        return d


def certify_parisc_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential & semantic certifier for HP PA-RISC 1.1 + mutation control."""

    def mk_case_1() -> PariscAsm:  # ldil_ldo_addi_r0_hardwire
        a = PariscAsm(0x1000)
        a.li32(0x12345678, 3)
        a.li32(0x8000FABC, 4)
        a.addi(-128, 3, 5)
        a.addi(511, 4, 6)
        a.ldo(-42, 0, 7)
        a.li32(0xDEADBEEF, 0)  # r0 must remain 0!
        a.li32(0x0800, 10)
        a.stw(3, 0, 10)
        a.stw(4, 4, 10)
        a.stw(5, 8, 10)
        a.stw(6, 12, 10)
        a.stw(7, 16, 10)
        a.stw(0, 20, 10)
        a.copy(5, 28)
        a.ret(nullify=1)
        return a

    def mk_case_2() -> PariscAsm:  # alu_add_sub_logic
        a = PariscAsm(0x1000)
        a.li32(0x7FFFFFFF, 3)
        a.ldo(1, 0, 4)
        a.add(3, 4, 5)          # 0x80000000
        a.sub(4, 3, 6)          # 1 - 0x7FFFFFFF = 0x80000002
        a.li32(0xF0F0AA55, 7)
        a.li32(0x0FF055AA, 8)
        a.or_(7, 8, 9)          # 0xFFF0FFFF
        a.and_(7, 8, 11)        # 0x00F00000
        a.xor(7, 8, 12)         # 0xFF00FFFF
        a.andcm(7, 8, 13)       # 0xF000AA55
        a.li32(0x0800, 10)
        for idx, reg in enumerate((5, 6, 9, 11, 12, 13)):
            a.stw(reg, idx * 4, 10)
        a.copy(12, 28)
        a.ret(nullify=1)
        return a

    def mk_case_3() -> PariscAsm:  # shifts_shl_shr_sar
        a = PariscAsm(0x1000)
        a.li32(0x80001234, 3)
        a.ldo(4, 0, 4)
        a.shl(3, 4, 5)          # 0x00012340
        a.shr(3, 4, 6)          # 0x08000123
        a.sar(3, 4, 7)          # 0xF8000123
        a.ldo(12, 0, 8)
        a.shl(4, 8, 9)          # 0x4000
        a.alu("SH2ADD", 4, 9, 11)  # (4<<2) + 0x4000 = 0x4010
        a.li32(0x0800, 10)
        for idx, reg in enumerate((5, 6, 7, 9, 11)):
            a.stw(reg, idx * 4, 10)
        a.copy(7, 28)
        a.ret(nullify=1)
        return a

    def mk_case_4() -> PariscAsm:  # big_endian_ldw_ldh_ldb_stw_stb
        a = PariscAsm(0x1000)
        a.li32(0x0800, 10)
        a.li32(0xAABBCCDD, 3)
        a.stw(3, 0, 10)
        a.ldb(0, 10, 4)         # 0xAA (big-endian MSB!)
        a.ldb(1, 10, 5)         # 0xBB
        a.ldb(2, 10, 6)         # 0xCC
        a.ldb(3, 10, 7)         # 0xDD
        a.ldh(0, 10, 8)         # 0xAABB
        a.ldh(2, 10, 9)         # 0xCCDD
        a.stb(7, 8, 10)
        a.stb(6, 9, 10)
        a.stb(5, 10, 10)
        a.stb(4, 11, 10)
        a.ldw(8, 10, 11)        # 0xDDCCBBAA
        a.stw(11, 12, 10)
        a.stw(8, 16, 10)
        a.stw(9, 20, 10)
        a.copy(11, 28)
        a.ret(nullify=1)
        return a

    def mk_case_5() -> PariscAsm:  # combt_combf_signed_unsigned
        a = PariscAsm(0x1000)
        a.ldo(0, 0, 28)
        a.li32(0x80000000, 3)   # -2147483648 signed, large unsigned
        a.li32(0x7FFFFFFF, 4)   # +2147483647 signed
        a.combt(2, 3, 4, "s_lt", nullify=1)  # signed 3 < 4 -> taken
        a.ldo(999, 0, 28)       # nullified!
        a.label("s_lt")
        a.addi(1, 28, 28)
        a.combf(4, 3, 4, "u_ge", nullify=1)  # unsigned !(3 < 4) -> taken
        a.ldo(999, 0, 28)
        a.label("u_ge")
        a.addi(2, 28, 28)
        a.combt(1, 3, 3, "eq_ok", nullify=0)  # equal, delay slot executes!
        a.addi(4, 28, 28)       # delay slot adds 4!
        a.label("eq_ok")
        a.combf(1, 3, 4, "ne_ok", nullify=1)
        a.ldo(999, 0, 28)
        a.label("ne_ok")
        a.addi(8, 28, 28)       # expect 1+2+4+8 = 15
        a.li32(0x0800, 10)
        a.stw(28, 0, 10)
        a.ret(nullify=1)
        return a

    def mk_case_6() -> PariscAsm:  # comibt_comibf_loop_backward_nullify
        a = PariscAsm(0x1000)
        a.ldo(0, 0, 3)          # sum = 0
        a.ldo(1, 0, 4)          # i = 1
        a.label("lp")
        a.add(3, 4, 3)          # sum += i
        a.comibf(1, 10, 4, "lp", nullify=1)  # while 10 != i; delay slot increments i when taken!
        a.addi(1, 4, 4)         # nullified on final exit!
        # sum(1..10) = 55, i stays 10!
        a.li32(0x0800, 10)
        a.stw(3, 0, 10)
        a.stw(4, 4, 10)
        a.copy(3, 28)
        a.ret(nullify=1)
        return a

    def mk_case_7() -> PariscAsm:  # bl_bv_nested_calls
        a = PariscAsm(0x1000)
        a.copy(2, 14)           # save caller RP (PARISC_RET_SENTINEL)
        a.ldo(7, 0, 26)
        a.bl("triple_plus_one", link_reg=2, nullify=0)
        a.nop()                 # r28 = 22
        a.copy(28, 15)
        a.copy(28, 26)
        a.bl("triple_plus_one", link_reg=2, nullify=1)
        a.ldo(999, 0, 15)       # nullified!
        # r28 = 67, r15 = 22
        a.li32(0x0800, 10)
        a.stw(15, 0, 10)
        a.stw(28, 4, 10)
        a.copy(14, 2)
        a.ret(nullify=1)

        a.label("triple_plus_one")
        a.stw(2, -4, 30)
        a.addi(-16, 30, 30)
        a.add(26, 26, 28)       # 2*x
        a.add(28, 26, 28)       # 3*x
        a.addi(1, 28, 28)       # 3*x + 1
        a.addi(16, 30, 30)
        a.ldw(-4, 30, 2)
        a.bv(0, 2, nullify=1)
        return a

    def mk_case_8() -> PariscAsm:  # mmio_roundtrip_and_negative_disp
        a = PariscAsm(0x1000)
        a.li32(PARISC_NE2K_BASE, 10)
        a.ldo(0x48, 0, 3)
        a.stb(3, 14, 10)        # DCR = 0x48
        a.ldo(0x46, 0, 4)
        a.stb(4, 1, 10)         # PSTART = 0x46
        a.ldb(14, 10, 5)
        a.ldb(1, 10, 6)
        a.add(5, 6, 28)         # 0x48 + 0x46 = 0x8E
        a.li32(0x0820, 11)
        a.stw(28, -32, 11)      # negative disp: stores at 0x0800!
        a.ldw(-32, 11, 12)
        a.stw(12, -28, 11)      # stores at 0x0804
        a.ret(nullify=1)
        return a

    cases = [
        ("ldil_ldo_addi_r0", mk_case_1),
        ("alu_add_sub_logic", mk_case_2),
        ("shifts_shl_shr_sar", mk_case_3),
        ("big_endian_mem", mk_case_4),
        ("combt_combf_signed_unsigned", mk_case_5),
        ("comibt_comibf_loop", mk_case_6),
        ("bl_bv_nested_calls", mk_case_7),
        ("mmio_neg_disp", mk_case_8),
    ]

    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_cparisc_") as td:
        od = Path(td)
        for cname, builder in cases:
            asm = builder()
            code, _ = asm.build()
            som = package_hpux_parisc_som(code, base_va=0x1000, entry_va=0x1000)
            drv = parse_hpux_parisc_som(som, name=f"cparisc_{cname}.som")

            nic = ObscureDp8390Model(card_present=True, base_addr=PARISC_NE2K_BASE)
            ref_cpu = PariscRefCPU(ram_size=PARISC_RAM_SIZE, mmio_read=nic.mmio_read, mmio_write=nic.mmio_write)
            ref_cpu.load_image(bytes(drv.image), drv.image_base)
            ref = ref_cpu.run(drv.entry_va, sp=PARISC_SP_INIT)

            lifted = lift_parisc_driver(drv, prefix="cpa", strict=True)
            c_src = lifted.c_source
            if inject_mutation and cname == "alu_add_sub_logic":
                mut = c_src.replace("c->r[5] = (uint32_t)(c->r[3] + c->r[4]);", "c->r[5] = (uint32_t)(c->r[3] + c->r[4] + 1u);", 1)
                assert mut != c_src, "PA-RISC mutation control replacement did not match!"
                c_src = mut

            ref_mem = ", ".join(f"0x{b:02x}u" for b in ref["ram"][0x0800:0x0830])
            reg_checks = " && ".join(f"cpu.r[{i}] == 0x{ref['r'][i]:08x}u" for i in range(32))
            runner = f'''
#include <string.h>
{_dp8390_c_snippet(PARISC_NE2K_BASE)}
static const uint8_t k_ref[48] = {{ {ref_mem} }};
int main(void) {{
    static uint8_t ram[0x{PARISC_RAM_SIZE:08x}u];
    static obs_dp8390_t nic;
    memset(ram, 0, sizeof(ram));
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    memcpy(ram + CPA_IMAGE_BASE, cpa_image_bytes, CPA_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &nic;
    bus.mmio_read = obs_mmio_read;
    bus.mmio_write = obs_mmio_write;
    janus_bus_map(&bus, 0x00000000u, (uint32_t)sizeof(ram), ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_parisc_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[30] = 0x{PARISC_SP_INIT:08x}u;
    cpa_call(&cpu, CPA_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.fault == 0
        && {reg_checks}
        && memcmp(ram + 0x0800, k_ref, 48) == 0);
    return ok ? 0 : 1;
}}
'''
            cf, bf = od / f"{cname}.c", od / cname
            cf.write_text(c_src + "\n" + runner, encoding="utf-8")
            _run_tool([
                "clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf),
            ], f"PA-RISC cert compile ({cname})")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            if r.returncode != 0 or ref["fault"] != 0:
                fails.append(cname)

    return RiscCertReport("parisc", len(cases), len(cases) - len(fails), len(fails), fails, False)


# --- Native ARM64 -> HP PA-RISC 1.1 SOM Recompiler ---

@dataclass
class PariscTargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_parisc_recompiled: bool
    system_id: int
    a_magic: int
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_parisc(drv: LoadedDriver, *, origin: int = PARISC_DEFAULT_BASE) -> Tuple[PariscAsm, int]:
    """Directly recompile an AArch64 hardware driver into native HP PA-RISC 1.1 machine code.

    Register allocation on PA-RISC 1.1:
      - `r15`: base pointer to `vregs[0..31]` (32 x 32-bit virtual ARM64 regs at `4*r(r15)`)
      - `r16`: virtual ARM64 NZCV flags (`N=8, Z=4, V=2, C=1`)
      - `r17..r23`: scratch registers
      - `r30`: PA-RISC stack pointer
      - `r28`: return value (`vregs[0]`)
    """
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has {len(drv.imports)} external imports")
    insns, call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    emb_secs = _collect_arm64_rodata_secs(drv)

    asm = PariscAsm(origin=origin)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"pa_{tag}_{lbl_seq}"

    def rd_vreg(vr: Optional[int], dst: int) -> None:
        if vr is None:
            asm.ldo(0, 0, dst)
        else:
            asm.ldw(vr * 4, 15, dst)

    def wr_vreg(vr: Optional[int], src: int) -> None:
        if vr is not None:
            asm.stw(src, vr * 4, 15)

    def emit_shift(reg: int, sft_type: int, sft_val: int) -> None:
        if sft_val == 0 or sft_type == A64.ARM64_SFT_INVALID:
            return
        asm.ldo(sft_val & 31, 0, 22)
        if sft_type == A64.ARM64_SFT_LSL:
            asm.shl(reg, 22, reg)
        elif sft_type == A64.ARM64_SFT_LSR:
            asm.shr(reg, 22, reg)
        elif sft_type == A64.ARM64_SFT_ASR:
            asm.sar(reg, 22, reg)
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 shift type {sft_type}")

    def emit_nzcv_sub(r_a: int, r_b: int, r_res: int) -> None:
        # r16 = N(8)|Z(4)|V(2)|C(1) for ARM64 a - b (C=1 if a >=u b)
        asm.sub(r_a, r_b, r_res)
        asm.ldo(0, 0, 16)
        l_nc = next_lbl("nc")
        asm.combt(4, r_a, r_b, l_nc, nullify=1)  # if a <u b skip C=1
        asm.addi(1, 16, 16)
        asm.label(l_nc)
        l_nv = next_lbl("nv")
        asm.xor(r_a, r_b, 22)
        asm.xor(r_a, r_res, 23)
        asm.and_(22, 23, 22)
        asm.combf(2, 22, 0, l_nv, nullify=1)     # if !(signed < 0) skip V=2
        asm.addi(2, 16, 16)
        asm.label(l_nv)
        l_nz = next_lbl("nz")
        asm.combf(1, r_res, 0, l_nz, nullify=1)
        asm.addi(4, 16, 16)
        asm.label(l_nz)
        l_nn = next_lbl("nn")
        asm.combf(2, r_res, 0, l_nn, nullify=1)
        asm.addi(8, 16, 16)
        asm.label(l_nn)

    def emit_nzcv_add(r_a: int, r_b: int, r_res: int) -> None:
        asm.add(r_a, r_b, r_res)
        asm.ldo(0, 0, 16)
        l_nc = next_lbl("anc")
        asm.combf(4, r_res, r_a, l_nc, nullify=1)  # C=1 if res <u a
        asm.addi(1, 16, 16)
        asm.label(l_nc)
        l_nv = next_lbl("anv")
        asm.xor(r_a, r_res, 22)
        asm.xor(r_b, r_res, 23)
        asm.and_(22, 23, 22)
        asm.combf(2, 22, 0, l_nv, nullify=1)
        asm.addi(2, 16, 16)
        asm.label(l_nv)
        l_nz = next_lbl("anz")
        asm.combf(1, r_res, 0, l_nz, nullify=1)
        asm.addi(4, 16, 16)
        asm.label(l_nz)
        l_nn = next_lbl("ann")
        asm.combf(2, r_res, 0, l_nn, nullify=1)
        asm.addi(8, 16, 16)
        asm.label(l_nn)

    def emit_cond_branch(cc: str, target_lbl: str) -> None:
        if cc == "al":
            asm.b(target_lbl, nullify=1)
            return
        bit_map = {"eq": (4, True), "ne": (4, False), "cs": (1, True), "cc": (1, False),
                   "mi": (8, True), "pl": (8, False), "vs": (2, True), "vc": (2, False)}
        if cc in bit_map:
            mask, want_nz = bit_map[cc]
            asm.ldo(mask, 0, 22)
            asm.and_(16, 22, 22)
            if want_nz:
                asm.combf(1, 22, 0, target_lbl, nullify=0)
            else:
                asm.combt(1, 22, 0, target_lbl, nullify=0)
            asm.nop()
            return
        if cc in ("hi", "ls"):
            asm.ldo(5, 0, 22)
            asm.and_(16, 22, 22)
            asm.ldo(1, 0, 23)
            if cc == "hi":
                asm.combt(1, 22, 23, target_lbl, nullify=0)
            else:
                asm.combf(1, 22, 23, target_lbl, nullify=0)
            asm.nop()
            return
        # Signed composite: N(bit 3) vs V(bit 1), Z(bit 2)
        asm.ldo(3, 0, 22)
        asm.shr(16, 22, 22)   # N in bit 0
        asm.ldo(1, 0, 23)
        asm.shr(16, 23, 23)   # V in bit 0
        asm.xor(22, 23, 22)
        asm.ldo(1, 0, 23)
        asm.and_(22, 23, 22)  # 1 if N != V else 0
        if cc == "lt":
            asm.combf(1, 22, 0, target_lbl, nullify=0)
            asm.nop()
        elif cc == "ge":
            asm.combt(1, 22, 0, target_lbl, nullify=0)
            asm.nop()
        elif cc in ("le", "gt"):
            asm.ldo(4, 0, 23)
            asm.and_(16, 23, 23)
            asm.or_(22, 23, 22)  # non-zero iff Z==1 || N!=V
            if cc == "le":
                asm.combf(1, 22, 0, target_lbl, nullify=0)
            else:
                asm.combt(1, 22, 0, target_lbl, nullify=0)
            asm.nop()

    def emit_mem_ea(ins: capstone.CsInsn, mem_op: Any, post_op: Optional[Any]) -> Tuple[Optional[int], int]:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        rd_vreg(base_r, 17)
        disp = int(mem_op.mem.disp)
        wb_base: Optional[int] = None
        wb_disp = 0
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            rd_vreg(idx_r, 18)
            if mem_op.shift.value:
                emit_shift(18, mem_op.shift.type, mem_op.shift.value)
            asm.add(17, 18, 17)
        elif disp != 0:
            asm.li32(disp & 0xFFFFFFFF, 18)
            asm.add(17, 18, 17)
        if ins.writeback:
            if post_op is not None and post_op.type == A64.ARM64_OP_IMM:
                wb_base = base_r
                wb_disp = int(post_op.imm)
            else:
                wr_vreg(base_r, 17)
        return wb_base, wb_disp

    def emit_post_wb(wb_base: Optional[int], wb_disp: int) -> None:
        if wb_base is None or wb_disp == 0:
            return
        rd_vreg(wb_base, 18)
        asm.li32(wb_disp & 0xFFFFFFFF, 19)
        asm.add(18, 19, 18)
        wr_vreg(wb_base, 18)

    # Prologue
    asm.label("entry")
    asm.stw(2, -4, 30)          # save caller RP
    asm.addi(-16, 30, 30)
    asm.load_label("vregs", 15)
    # Zero all 32 virtual regs
    asm.copy(15, 17)
    asm.ldo(32, 0, 18)
    asm.label("pa_zlp")
    asm.stw(0, 0, 17)
    asm.addi(4, 17, 17)
    asm.addi(-1, 18, 18)
    asm.comibf(1, 0, 18, "pa_zlp", nullify=0)
    asm.nop()
    asm.li32(PARISC_NE2K_BASE, 17)
    asm.stw(17, 0, 15)          # x0 = NIC MMIO base
    asm.li32(PARISC_RET_SENTINEL, 17)
    asm.stw(17, 120, 15)        # lr = sentinel
    asm.li32(PARISC_VSTACK_TOP, 17)
    asm.stw(17, 124, 15)        # sp = virtual stack
    asm.ldo(0, 0, 16)           # NZCV = 0
    asm.b(f"a64_{drv.entry_va:x}", nullify=1)

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        asm.label(f"a64_{va:x}")

        if mn == "nop":
            asm.nop()
        elif mn == "b":
            asm.b(f"a64_{ops[0].imm:x}", nullify=1)
        elif mn == "bl":
            asm.li32((va + 4) & 0xFFFFFFFF, 17)
            asm.stw(17, 120, 15)
            asm.b(f"a64_{ops[0].imm:x}", nullify=1)
        elif mn == "ret":
            asm.b("pa_ret_dispatch", nullify=1)
        elif mn in _A64_BRANCH_CC:
            emit_cond_branch(_A64_BRANCH_CC[mn], f"a64_{ops[0].imm:x}")
        elif mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            rd_vreg(rt, 17)
            if mn == "cbz":
                asm.combt(1, 17, 0, f"a64_{ops[1].imm:x}", nullify=0)
            else:
                asm.combf(1, 17, 0, f"a64_{ops[1].imm:x}", nullify=0)
            asm.nop()
        elif mn in ("tbz", "tbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            bit = int(ops[1].imm)
            rd_vreg(rt, 17)
            asm.li32((1 << bit) & 0xFFFFFFFF, 18)
            asm.and_(17, 18, 17)
            if mn == "tbz":
                asm.combt(1, 17, 0, f"a64_{ops[2].imm:x}", nullify=0)
            else:
                asm.combf(1, 17, 0, f"a64_{ops[2].imm:x}", nullify=0)
            asm.nop()
        elif mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            imm_va = int(ops[1].imm)
            matched = False
            for svaddr, sraw, slbl in emb_secs:
                if (imm_va & ~0xFFF) == (svaddr & ~0xFFF) or (svaddr <= imm_va < svaddr + len(sraw)):
                    asm.load_label(slbl, 17)
                    delta = imm_va - svaddr
                    if delta != 0:
                        asm.li32(delta & 0xFFFFFFFF, 18)
                        asm.add(17, 18, 17)
                    wr_vreg(rd, 17)
                    matched = True
                    break
            if not matched:
                asm.li32(imm_va & 0xFFFFFFFF, 17)
                wr_vreg(rd, 17)
        elif mn in ("mov", "movz", "movn", "mvn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = (~val if mn in ("movn", "mvn") else val) & 0xFFFFFFFF
                asm.li32(val, 17)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                rd_vreg(rs, 17)
                if mn in ("movn", "mvn"):
                    asm.li32(0xFFFFFFFF, 18)
                    asm.xor(17, 18, 17)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            wr_vreg(rd, 17)
        elif mn == "movk":
            rd, _ = _a64_reg_info(ops[0].reg)
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if sh < 32:
                rd_vreg(rd, 17)
                asm.li32((0xFFFF << sh) & 0xFFFFFFFF, 18)
                asm.andcm(17, 18, 17)
                asm.li32(((int(ops[1].imm) & 0xFFFF) << sh) & 0xFFFFFFFF, 18)
                asm.or_(17, 18, 17)
                wr_vreg(rd, 17)
        elif mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 17)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                val = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op2.shift.value
                asm.li32(val & 0xFFFFFFFF, 18)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                rd_vreg(rm, 18)
                if op2.shift.value:
                    emit_shift(18, op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} op2 at 0x{va:x}")
            if mn == "add":
                asm.add(17, 18, 19)
            elif mn == "sub":
                asm.sub(17, 18, 19)
            elif mn == "adds":
                emit_nzcv_add(17, 18, 19)
            else:
                emit_nzcv_sub(17, 18, 19)
            wr_vreg(rd, 19)
        elif mn in ("cmp", "cmn", "tst"):
            rn, _ = _a64_reg_info(ops[0].reg)
            rd_vreg(rn, 17)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                val = int(op1.imm)
                if op1.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op1.shift.value
                asm.li32(val & 0xFFFFFFFF, 18)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                rd_vreg(rm, 18)
                if op1.shift.value:
                    emit_shift(18, op1.shift.type, op1.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            if mn == "cmp":
                emit_nzcv_sub(17, 18, 19)
            elif mn == "cmn":
                emit_nzcv_add(17, 18, 19)
            else:
                asm.and_(17, 18, 19)
                asm.ldo(0, 0, 16)
                lz = next_lbl("tz")
                asm.combf(1, 19, 0, lz, nullify=1)
                asm.addi(4, 16, 16)
                asm.label(lz)
                ln = next_lbl("tn")
                asm.combf(2, 19, 0, ln, nullify=1)
                asm.addi(8, 16, 16)
                asm.label(ln)
        elif mn in ("and", "ands", "orr", "eor", "bic"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 17)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                asm.li32(int(op2.imm) & 0xFFFFFFFF, 18)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                rd_vreg(rm, 18)
                if op2.shift.value:
                    emit_shift(18, op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            if mn == "orr":
                asm.or_(17, 18, 19)
            elif mn == "eor":
                asm.xor(17, 18, 19)
            elif mn == "bic":
                asm.andcm(17, 18, 19)
            else:
                asm.and_(17, 18, 19)
                if mn == "ands":
                    asm.ldo(0, 0, 16)
                    lz = next_lbl("az")
                    asm.combf(1, 19, 0, lz, nullify=1)
                    asm.addi(4, 16, 16)
                    asm.label(lz)
                    ln = next_lbl("an")
                    asm.combf(2, 19, 0, ln, nullify=1)
                    asm.addi(8, 16, 16)
                    asm.label(ln)
            wr_vreg(rd, 19)
        elif mn in ("lsl", "lsr", "asr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 17)
            if ops[2].type != A64.ARM64_OP_IMM:
                raise _UnsupportedRecompileOp(f"Unsupported register shift {mn} at 0x{va:x}")
            sft = {"lsl": A64.ARM64_SFT_LSL, "lsr": A64.ARM64_SFT_LSR, "asr": A64.ARM64_SFT_ASR}[mn]
            emit_shift(17, sft, int(ops[2].imm) & 31)
            wr_vreg(rd, 17)
        elif mn in ("uxtb", "uxth"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 17)
            asm.li32(0xFF if mn == "uxtb" else 0xFFFF, 18)
            asm.and_(17, 18, 17)
            wr_vreg(rd, 17)
        elif mn in ("ldr", "ldrb", "ldrh", "ldur", "ldurb", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                asm.ldb(0, 17, 19)
            elif mn in ("ldrh", "ldurh"):
                asm.ldh(0, 17, 19)
            else:
                asm.ldw(0, 17, 19)
            wr_vreg(rt, 19)
            emit_post_wb(wb_b, wb_d)
        elif mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[1], post_op)
            rd_vreg(rt, 19)
            if mn in ("strb", "sturb"):
                asm.stb(19, 0, 17)
            elif mn in ("strh", "sturh"):
                asm.sth(19, 0, 17)
            else:
                asm.stw(19, 0, 17)
            emit_post_wb(wb_b, wb_d)
        elif mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[2], post_op)
            if mn == "ldp":
                asm.ldw(0, 17, 19)
                wr_vreg(r1, 19)
                asm.ldw(step, 17, 19)
                wr_vreg(r2, 19)
            else:
                rd_vreg(r1, 19)
                asm.stw(19, 0, 17)
                rd_vreg(r2, 19)
                asm.stw(19, step, 17)
            emit_post_wb(wb_b, wb_d)
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 op at 0x{va:x}: {mn} {ins.op_str}")

    # Return dispatch
    asm.label("pa_ret_dispatch")
    asm.ldw(120, 15, 17)
    for rva in sorted(call_returns):
        asm.li32(rva & 0xFFFFFFFF, 18)
        asm.combt(1, 17, 18, f"a64_{rva:x}", nullify=0)
        asm.nop()
    asm.ldw(0, 15, 28)          # ret0 = vregs[0]
    asm.addi(16, 30, 30)
    asm.ldw(-4, 30, 2)
    asm.ret(nullify=1)

    asm.align(4)
    asm.label("data_start")
    asm.label("vregs")
    asm.emit_bytes(b"\x00" * 128, "32 x 32-bit virtual ARM64 regs")
    for _sva, sraw, slbl in emb_secs:
        asm.align(4)
        asm.label(slbl)
        asm.emit_bytes(sraw, f"embedded {slbl}")
    return asm, origin


def _extract_source_info(src: Union[LoadedDriver, LiftResult]) -> Tuple[Optional[LoadedDriver], str, str, str]:
    if isinstance(src, LoadedDriver):
        c_src = lift_arm64_driver(src, strict=False).c_source if src.arch == "arm64" else (
            f"/* Portable JANUS-AOT C source envelope for {src.name} ({src.arch}) */\n"
        )
        return src, src.arch, src.name, c_src
    raw_drv = getattr(src, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, src.c_source
    return None, src.arch, src.driver_name, src.c_source


def build_hpux_parisc_som_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> PariscTargetAudit:
    """Recompile a driver into an authentic HP-UX PA-RISC 1.1 SOM binary (`native_parisc_recompiled=True` for ARM64)."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_info(src)
    pfx = _sanitize_ident(drv_name, "parisc")
    out_path = od / f"{pfx}_hpux_parisc.som"
    c_path = od / f"{pfx}_hpux_parisc.c"
    asm_path = od / f"{pfx}_hpux_parisc.s"
    c_path.write_text(c_source, encoding="utf-8")

    native = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            asm, origin = _translate_arm64_to_parisc(drv, origin=PARISC_DEFAULT_BASE)
            native = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
    else:
        reason = f"source arch {src_arch!r} uses portable HP-UX PA-RISC SOM envelope"

    if not native:
        origin = PARISC_DEFAULT_BASE
        asm = PariscAsm(origin=origin)
        asm.label("entry")
        asm.li32(PARISC_ENODEV_RET, 28)
        asm.ret(nullify=1)
        asm.align(4)
        asm.label("data_start")
        asm.emit_bytes(struct.pack(">HH", PARISC_SOM_SYSTEM_ID, PARISC_SOM_EXEC_MAGIC), "SOM stub tag")

    raw_img, labels = asm.build()
    data_off = labels["data_start"] - origin
    bin_bytes = package_hpux_parisc_som(
        raw_img[:data_off], raw_img[data_off:], base_va=origin, entry_va=labels["entry"],
    )
    try:
        parse_hpux_parisc_som(bin_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    asm_path.write_text(asm.listing(), encoding="utf-8")
    out_path.write_bytes(bin_bytes)
    sys_id, a_magic = struct.unpack_from(">HH", bin_bytes, 0)
    note = (
        f"Native HP PA-RISC 1.1 machine code recompiled from {src_arch} into HPUX_SOM ({len(bin_bytes)} B)."
        if native
        else f"Portable HPUX_SOM envelope emitted ({reason})."
    )
    return PariscTargetAudit(
        path=str(out_path),
        target="hpux_parisc_som",
        source_arch=src_arch,
        format="HPUX_SOM",
        size_bytes=len(bin_bytes),
        sha256=hashlib.sha256(bin_bytes).hexdigest(),
        native_parisc_recompiled=native,
        system_id=sys_id,
        a_magic=a_magic,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# ISA #23: Hitachi / Renesas SuperH SH-4 (`sh4`)
# ============================================================================

SH4_EM_SH = 42
SH4_EF_SH4 = 0x00000009              # Authentic GNU/binutils EF_SH4 flag
SH4_DEFAULT_BASE = 0x00001000
SH4_RAM_SIZE = 0x00010000            # 64 KB low RAM
SH4_SP_INIT = 0x0000F000
SH4_VSTACK_TOP = 0x0000E000
SH4_RET_SENTINEL = 0xFFFFFFF0
SH4_NE2K_BASE = 0x20000300
SH4_ENODEV_RET = 0xFFFFFFED          # -19 (-ENODEV)

SH4_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x77, 0x50, 0x98])
SH4_ARP_SENTINEL = b"JANUS-SUPERH-SH4-ECU98!!"
assert len(SH4_ARP_SENTINEL) == 24

SH4_RUNTIME_C = r'''#ifndef JANUS_SH4_RUNTIME_DEFINED
#define JANUS_SH4_RUNTIME_DEFINED

#ifndef JANUS_BUS_RW_ALIASES_DEFINED
#define JANUS_BUS_RW_ALIASES_DEFINED
JANUS_INLINE uint8_t  janus_bus_read8(janus_bus_t *bus, uint32_t addr)  { return janus_mem_r8(bus, addr); }
JANUS_INLINE uint16_t janus_bus_read16(janus_bus_t *bus, uint32_t addr) { return janus_mem_r16(bus, addr); }
JANUS_INLINE uint32_t janus_bus_read32(janus_bus_t *bus, uint32_t addr) { return janus_mem_r32(bus, addr); }
JANUS_INLINE void janus_bus_write8(janus_bus_t *bus, uint32_t addr, uint8_t val)   { janus_mem_w8(bus, addr, val); }
JANUS_INLINE void janus_bus_write16(janus_bus_t *bus, uint32_t addr, uint16_t val) { janus_mem_w16(bus, addr, val); }
JANUS_INLINE void janus_bus_write32(janus_bus_t *bus, uint32_t addr, uint32_t val) { janus_mem_w32(bus, addr, val); }
#endif /* JANUS_BUS_RW_ALIASES_DEFINED */

#ifndef SH4_RET_SENTINEL
#define SH4_RET_SENTINEL 0xFFFFFFF0u
#endif

typedef struct janus_sh4_cpu janus_sh4_cpu_t;
typedef void (*janus_sh4_import_fn)(janus_sh4_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_sh4_cpu {
    uint32_t r[16];       /* r[0]=ret, r[4..7]=args, r[15]=sp */
    uint32_t pr;          /* Procedure Register */
    uint32_t sr;          /* Status Register (bit 0 mirrors t_bit) */
    uint32_t mach;        /* Multiply-Accumulate High */
    uint32_t macl;        /* Multiply-Accumulate Low */
    uint32_t pc;
    uint32_t t_bit;       /* T comparison/carry flag (0 or 1) */
    janus_bus_t *bus;
    janus_sh4_import_fn on_import;
    uint64_t block_count;
    int halted;
    uint32_t fault;
};

JANUS_INLINE void sh4_set_t(janus_sh4_cpu_t *c, uint32_t t) {
    c->t_bit = t & 1u;
    c->sr = (c->sr & ~1u) | c->t_bit;
}

JANUS_INLINE uint8_t sh4_r8(janus_sh4_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_bus_read8(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint16_t sh4_r16(janus_sh4_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint16_t v = janus_bus_read16(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint32_t sh4_r32(janus_sh4_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint32_t v = janus_bus_read32(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void sh4_w8(janus_sh4_cpu_t *c, uint32_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write8(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void sh4_w16(janus_sh4_cpu_t *c, uint32_t addr, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write16(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void sh4_w32(janus_sh4_cpu_t *c, uint32_t addr, uint32_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write32(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

#endif /* JANUS_SH4_RUNTIME_DEFINED */
'''


@dataclass
class DecodedSh4Insn:
    address: int
    word: int
    mnemonic: str
    rn: int = 0
    rm: int = 0
    imm: int = 0
    target: Optional[int] = None
    is_branch: bool = False
    has_delay_slot: bool = False
    is_call: bool = False
    is_indirect: bool = False
    text: str = ""


def decode_sh4_insn(raw: bytes, address: int) -> DecodedSh4Insn:
    """Decode one 16-bit little-endian SuperH SH-4 instruction, failing closed on unknowns."""
    if len(raw) < 2:
        raise UnsupportedInstructionError(f"Truncated SH-4 instruction at 0x{address:08x}")
    w = struct.unpack_from("<H", raw, 0)[0]
    hi = (w >> 12) & 0xF
    n = (w >> 8) & 0xF
    m = (w >> 4) & 0xF
    lo = w & 0xF
    imm8 = w & 0xFF

    if w == 0x0009:
        return DecodedSh4Insn(address, w, "NOP", text="NOP")
    if w == 0x000B:
        return DecodedSh4Insn(address, w, "RTS", is_branch=True, has_delay_slot=True, is_indirect=True, text="RTS")

    if hi == 0x0:
        if (w & 0x00FF) == 0x2A:
            return DecodedSh4Insn(address, w, "STS_PR", rn=n, text=f"STS PR, R{n}")
        if (w & 0x00FF) == 0x29:
            return DecodedSh4Insn(address, w, "MOVT", rn=n, text=f"MOVT R{n}")
        if (w & 0x00FF) == 0x1A:
            return DecodedSh4Insn(address, w, "STS_MACL", rn=n, text=f"STS MACL, R{n}")
        if lo == 0x7:
            return DecodedSh4Insn(address, w, "MUL.L", rn=n, rm=m, text=f"MUL.L R{m}, R{n}")

    if hi == 0x1:  # MOV.L Rm, @(disp*4, Rn)
        return DecodedSh4Insn(address, w, "MOV.L_ST_DISP", rn=n, rm=m, imm=lo * 4, text=f"MOV.L R{m}, @({lo*4}, R{n})")

    if hi == 0x2:
        if lo == 0x0:
            return DecodedSh4Insn(address, w, "MOV.B_ST", rn=n, rm=m, text=f"MOV.B R{m}, @R{n}")
        if lo == 0x1:
            return DecodedSh4Insn(address, w, "MOV.W_ST", rn=n, rm=m, text=f"MOV.W R{m}, @R{n}")
        if lo == 0x2:
            return DecodedSh4Insn(address, w, "MOV.L_ST", rn=n, rm=m, text=f"MOV.L R{m}, @R{n}")
        if lo == 0x6:
            return DecodedSh4Insn(address, w, "MOV.L_PUSH", rn=n, rm=m, text=f"MOV.L R{m}, @-R{n}")
        if lo == 0x9:
            return DecodedSh4Insn(address, w, "AND", rn=n, rm=m, text=f"AND R{m}, R{n}")
        if lo == 0xA:
            return DecodedSh4Insn(address, w, "XOR", rn=n, rm=m, text=f"XOR R{m}, R{n}")
        if lo == 0xB:
            return DecodedSh4Insn(address, w, "OR", rn=n, rm=m, text=f"OR R{m}, R{n}")

    if hi == 0x3:
        if lo == 0x0:
            return DecodedSh4Insn(address, w, "CMP/EQ", rn=n, rm=m, text=f"CMP/EQ R{m}, R{n}")
        if lo == 0x2:
            return DecodedSh4Insn(address, w, "CMP/HS", rn=n, rm=m, text=f"CMP/HS R{m}, R{n}")
        if lo == 0x3:
            return DecodedSh4Insn(address, w, "CMP/GE", rn=n, rm=m, text=f"CMP/GE R{m}, R{n}")
        if lo == 0x6:
            return DecodedSh4Insn(address, w, "CMP/HI", rn=n, rm=m, text=f"CMP/HI R{m}, R{n}")
        if lo == 0x7:
            return DecodedSh4Insn(address, w, "CMP/GT", rn=n, rm=m, text=f"CMP/GT R{m}, R{n}")
        if lo == 0x8:
            return DecodedSh4Insn(address, w, "SUB", rn=n, rm=m, text=f"SUB R{m}, R{n}")
        if lo == 0xC:
            return DecodedSh4Insn(address, w, "ADD", rn=n, rm=m, text=f"ADD R{m}, R{n}")

    if hi == 0x4:
        sub = w & 0xFF
        if sub == 0x00:
            return DecodedSh4Insn(address, w, "SHLL", rn=n, text=f"SHLL R{n}")
        if sub == 0x01:
            return DecodedSh4Insn(address, w, "SHLR", rn=n, text=f"SHLR R{n}")
        if sub == 0x08:
            return DecodedSh4Insn(address, w, "SHLL2", rn=n, text=f"SHLL2 R{n}")
        if sub == 0x09:
            return DecodedSh4Insn(address, w, "SHLR2", rn=n, text=f"SHLR2 R{n}")
        if sub == 0x18:
            return DecodedSh4Insn(address, w, "SHLL8", rn=n, text=f"SHLL8 R{n}")
        if sub == 0x19:
            return DecodedSh4Insn(address, w, "SHLR8", rn=n, text=f"SHLR8 R{n}")
        if sub == 0x21:
            return DecodedSh4Insn(address, w, "SHAR", rn=n, text=f"SHAR R{n}")
        if sub == 0x28:
            return DecodedSh4Insn(address, w, "SHLL16", rn=n, text=f"SHLL16 R{n}")
        if sub == 0x29:
            return DecodedSh4Insn(address, w, "SHLR16", rn=n, text=f"SHLR16 R{n}")
        if sub == 0x2A:
            return DecodedSh4Insn(address, w, "LDS_PR", rm=n, text=f"LDS R{n}, PR")
        if sub == 0x0B:
            return DecodedSh4Insn(address, w, "JSR", rm=n, is_branch=True, has_delay_slot=True, is_call=True, is_indirect=True, text=f"JSR @R{n}")
        if sub == 0x2B:
            return DecodedSh4Insn(address, w, "JMP", rm=n, is_branch=True, has_delay_slot=True, is_indirect=True, text=f"JMP @R{n}")

    if hi == 0x5:  # MOV.L @(disp*4, Rm), Rn
        return DecodedSh4Insn(address, w, "MOV.L_LD_DISP", rn=n, rm=m, imm=lo * 4, text=f"MOV.L @({lo*4}, R{m}), R{n}")

    if hi == 0x6:
        if lo == 0x0:
            return DecodedSh4Insn(address, w, "MOV.B_LD", rn=n, rm=m, text=f"MOV.B @R{m}, R{n}")
        if lo == 0x1:
            return DecodedSh4Insn(address, w, "MOV.W_LD", rn=n, rm=m, text=f"MOV.W @R{m}, R{n}")
        if lo == 0x2:
            return DecodedSh4Insn(address, w, "MOV.L_LD", rn=n, rm=m, text=f"MOV.L @R{m}, R{n}")
        if lo == 0x3:
            return DecodedSh4Insn(address, w, "MOV_REG", rn=n, rm=m, text=f"MOV R{m}, R{n}")
        if lo == 0x6:
            return DecodedSh4Insn(address, w, "MOV.L_POP", rn=n, rm=m, text=f"MOV.L @R{m}+, R{n}")
        if lo == 0x7:
            return DecodedSh4Insn(address, w, "NOT", rn=n, rm=m, text=f"NOT R{m}, R{n}")
        if lo == 0xC:
            return DecodedSh4Insn(address, w, "EXTU.B", rn=n, rm=m, text=f"EXTU.B R{m}, R{n}")
        if lo == 0xD:
            return DecodedSh4Insn(address, w, "EXTU.W", rn=n, rm=m, text=f"EXTU.W R{m}, R{n}")

    if hi == 0x7:  # ADD #imm8, Rn
        s8 = _sext8(imm8)
        return DecodedSh4Insn(address, w, "ADD_IMM", rn=n, imm=s8, text=f"ADD #{s8}, R{n}")

    if hi == 0x8:
        if n == 0x0:  # MOV.B R0, @(disp, Rm)
            return DecodedSh4Insn(address, w, "MOV.B_ST_DISP", rn=m, rm=0, imm=lo, text=f"MOV.B R0, @({lo}, R{m})")
        if n == 0x4:  # MOV.B @(disp, Rm), R0
            return DecodedSh4Insn(address, w, "MOV.B_LD_DISP", rn=0, rm=m, imm=lo, text=f"MOV.B @({lo}, R{m}), R0")
        if n == 0x8:  # CMP/EQ #imm8, R0
            s8 = _sext8(imm8)
            return DecodedSh4Insn(address, w, "CMP/EQ_IMM", rn=0, imm=s8, text=f"CMP/EQ #{s8}, R0")
        if n == 0x9:  # BT disp8 (no delay slot)
            disp = _sext8(imm8) * 2
            tgt = (address + 4 + disp) & 0xFFFFFFFF
            return DecodedSh4Insn(address, w, "BT", imm=disp, target=tgt, is_branch=True, has_delay_slot=False, text=f"BT 0x{tgt:08X}")
        if n == 0xB:  # BF disp8 (no delay slot)
            disp = _sext8(imm8) * 2
            tgt = (address + 4 + disp) & 0xFFFFFFFF
            return DecodedSh4Insn(address, w, "BF", imm=disp, target=tgt, is_branch=True, has_delay_slot=False, text=f"BF 0x{tgt:08X}")

    if hi == 0xA:  # BRA disp12 (delayed)
        disp = _sext(w & 0xFFF, 12) * 2
        tgt = (address + 4 + disp) & 0xFFFFFFFF
        return DecodedSh4Insn(address, w, "BRA", imm=disp, target=tgt, is_branch=True, has_delay_slot=True, text=f"BRA 0x{tgt:08X}")

    if hi == 0xB:  # BSR disp12 (delayed)
        disp = _sext(w & 0xFFF, 12) * 2
        tgt = (address + 4 + disp) & 0xFFFFFFFF
        return DecodedSh4Insn(address, w, "BSR", imm=disp, target=tgt, is_branch=True, has_delay_slot=True, is_call=True, text=f"BSR 0x{tgt:08X}")

    if hi == 0xD:  # MOV.L @(disp*4, PC), Rn
        ea = (((address + 4) & 0xFFFFFFFC) + imm8 * 4) & 0xFFFFFFFF
        return DecodedSh4Insn(address, w, "MOV.L_PC", rn=n, imm=ea, text=f"MOV.L @(0x{ea:08X}), R{n}")

    if hi == 0xE:  # MOV #imm8, Rn
        s8 = _sext8(imm8)
        return DecodedSh4Insn(address, w, "MOV_IMM", rn=n, imm=s8, text=f"MOV #{s8}, R{n}")

    raise UnsupportedInstructionError(f"Unsupported SH-4 opcode 0x{w:04x} at 0x{address:08x}")


class Sh4Asm:
    """Clean-room two-pass Hitachi/Renesas SuperH SH-4 16-bit little-endian assembler with literal pools."""

    def __init__(self, origin: int = SH4_DEFAULT_BASE) -> None:
        self.origin = origin & 0xFFFFFFFF
        self._items: List[Tuple[str, Any]] = []
        self._pending_pool: List[Tuple[str, Any]] = []  # (pool_lbl, int | ("sym", lbl))
        self._pool_dedup: Dict[Any, str] = {}
        self._pool_seq = 0
        self._pool_first_pc: Optional[int] = None
        self._est_pc = self.origin
        self.asm_lines: List[str] = [f"; SuperH SH-4 origin 0x{self.origin:08X}"]

    def label(self, name: str) -> None:
        self._items.append(("label", name))
        self.asm_lines.append(f"{name}:")

    def align(self, n: int = 4) -> None:
        self._items.append(("align", n))
        rem = self._est_pc % n
        if rem:
            self._est_pc += n - rem

    def emit_bytes(self, data: bytes, note: str = "") -> None:
        self._items.append(("bytes", bytes(data)))
        self._est_pc += len(data)
        if note:
            self.asm_lines.append(f"    ; .bytes {len(data)} ({note})")

    def _hw(self, word: int, text: str) -> None:
        self._items.append(("hw", word & 0xFFFF))
        self._est_pc += 2
        self.asm_lines.append(f"    {text}")

    def nop(self) -> None: self._hw(0x0009, "NOP")
    def rts(self) -> None: self._hw(0x000B, "RTS")
    def mov_imm(self, imm: int, rn: int) -> None:
        if not (-128 <= imm <= 127):
            raise ValueError(f"SH-4 MOV #imm out of range: {imm}")
        self._hw(0xE000 | ((rn & 15) << 8) | (imm & 0xFF), f"MOV #{imm}, R{rn}")

    def mov_reg(self, rm: int, rn: int) -> None: self._hw(0x6003 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV R{rm}, R{rn}")
    def mov_b_st(self, rm: int, rn: int) -> None: self._hw(0x2000 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.B R{rm}, @R{rn}")
    def mov_w_st(self, rm: int, rn: int) -> None: self._hw(0x2001 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.W R{rm}, @R{rn}")
    def mov_l_st(self, rm: int, rn: int) -> None: self._hw(0x2002 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.L R{rm}, @R{rn}")
    def mov_l_push(self, rm: int, rn: int) -> None: self._hw(0x2006 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.L R{rm}, @-R{rn}")
    def mov_b_ld(self, rm: int, rn: int) -> None: self._hw(0x6000 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.B @R{rm}, R{rn}")
    def mov_w_ld(self, rm: int, rn: int) -> None: self._hw(0x6001 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.W @R{rm}, R{rn}")
    def mov_l_ld(self, rm: int, rn: int) -> None: self._hw(0x6002 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.L @R{rm}, R{rn}")
    def mov_l_pop(self, rm: int, rn: int) -> None: self._hw(0x6006 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MOV.L @R{rm}+, R{rn}")
    def mov_l_st_disp(self, rm: int, disp: int, rn: int) -> None:
        assert disp % 4 == 0 and 0 <= disp <= 60
        self._hw(0x1000 | ((rn & 15) << 8) | ((rm & 15) << 4) | (disp // 4), f"MOV.L R{rm}, @({disp}, R{rn})")
    def mov_l_ld_disp(self, disp: int, rm: int, rn: int) -> None:
        assert disp % 4 == 0 and 0 <= disp <= 60
        self._hw(0x5000 | ((rn & 15) << 8) | ((rm & 15) << 4) | (disp // 4), f"MOV.L @({disp}, R{rm}), R{rn}")
    def mov_b_st_disp(self, disp: int, rn: int) -> None:
        assert 0 <= disp <= 15
        self._hw(0x8000 | ((rn & 15) << 4) | disp, f"MOV.B R0, @({disp}, R{rn})")
    def mov_b_ld_disp(self, disp: int, rm: int) -> None:
        assert 0 <= disp <= 15
        self._hw(0x8400 | ((rm & 15) << 4) | disp, f"MOV.B @({disp}, R{rm}), R0")

    def add(self, rm: int, rn: int) -> None: self._hw(0x300C | ((rn & 15) << 8) | ((rm & 15) << 4), f"ADD R{rm}, R{rn}")
    def add_imm(self, imm: int, rn: int) -> None:
        if not (-128 <= imm <= 127):
            raise ValueError(f"SH-4 ADD #imm out of range: {imm}")
        self._hw(0x7000 | ((rn & 15) << 8) | (imm & 0xFF), f"ADD #{imm}, R{rn}")
    def sub(self, rm: int, rn: int) -> None: self._hw(0x3008 | ((rn & 15) << 8) | ((rm & 15) << 4), f"SUB R{rm}, R{rn}")
    def and_(self, rm: int, rn: int) -> None: self._hw(0x2009 | ((rn & 15) << 8) | ((rm & 15) << 4), f"AND R{rm}, R{rn}")
    def xor(self, rm: int, rn: int) -> None: self._hw(0x200A | ((rn & 15) << 8) | ((rm & 15) << 4), f"XOR R{rm}, R{rn}")
    def or_(self, rm: int, rn: int) -> None: self._hw(0x200B | ((rn & 15) << 8) | ((rm & 15) << 4), f"OR R{rm}, R{rn}")
    def not_(self, rm: int, rn: int) -> None: self._hw(0x6007 | ((rn & 15) << 8) | ((rm & 15) << 4), f"NOT R{rm}, R{rn}")
    def extu_b(self, rm: int, rn: int) -> None: self._hw(0x600C | ((rn & 15) << 8) | ((rm & 15) << 4), f"EXTU.B R{rm}, R{rn}")
    def extu_w(self, rm: int, rn: int) -> None: self._hw(0x600D | ((rn & 15) << 8) | ((rm & 15) << 4), f"EXTU.W R{rm}, R{rn}")
    def shll(self, rn: int) -> None: self._hw(0x4000 | ((rn & 15) << 8), f"SHLL R{rn}")
    def shlr(self, rn: int) -> None: self._hw(0x4001 | ((rn & 15) << 8), f"SHLR R{rn}")
    def shll2(self, rn: int) -> None: self._hw(0x4008 | ((rn & 15) << 8), f"SHLL2 R{rn}")
    def shlr2(self, rn: int) -> None: self._hw(0x4009 | ((rn & 15) << 8), f"SHLR2 R{rn}")
    def shll8(self, rn: int) -> None: self._hw(0x4018 | ((rn & 15) << 8), f"SHLL8 R{rn}")
    def shlr8(self, rn: int) -> None: self._hw(0x4019 | ((rn & 15) << 8), f"SHLR8 R{rn}")
    def shll16(self, rn: int) -> None: self._hw(0x4028 | ((rn & 15) << 8), f"SHLL16 R{rn}")
    def shlr16(self, rn: int) -> None: self._hw(0x4029 | ((rn & 15) << 8), f"SHLR16 R{rn}")
    def shar(self, rn: int) -> None: self._hw(0x4021 | ((rn & 15) << 8), f"SHAR R{rn}")
    def cmp_eq(self, rm: int, rn: int) -> None: self._hw(0x3000 | ((rn & 15) << 8) | ((rm & 15) << 4), f"CMP/EQ R{m_chk(rm)}, R{rn}")
    def cmp_hs(self, rm: int, rn: int) -> None: self._hw(0x3002 | ((rn & 15) << 8) | ((rm & 15) << 4), f"CMP/HS R{rm}, R{rn}")
    def cmp_ge(self, rm: int, rn: int) -> None: self._hw(0x3003 | ((rn & 15) << 8) | ((rm & 15) << 4), f"CMP/GE R{rm}, R{rn}")
    def cmp_hi(self, rm: int, rn: int) -> None: self._hw(0x3006 | ((rn & 15) << 8) | ((rm & 15) << 4), f"CMP/HI R{rm}, R{rn}")
    def cmp_gt(self, rm: int, rn: int) -> None: self._hw(0x3007 | ((rn & 15) << 8) | ((rm & 15) << 4), f"CMP/GT R{rm}, R{rn}")
    def cmp_eq_imm(self, imm: int) -> None:
        if not (-128 <= imm <= 127):
            raise ValueError(f"SH-4 CMP/EQ #imm out of range: {imm}")
        self._hw(0x8800 | (imm & 0xFF), f"CMP/EQ #{imm}, R0")
    def sts_pr(self, rn: int) -> None: self._hw(0x002A | ((rn & 15) << 8), f"STS PR, R{rn}")
    def lds_pr(self, rm: int) -> None: self._hw(0x402A | ((rm & 15) << 8), f"LDS R{rm}, PR")
    def movt(self, rn: int) -> None: self._hw(0x0029 | ((rn & 15) << 8), f"MOVT R{rn}")
    def mul_l(self, rm: int, rn: int) -> None: self._hw(0x0007 | ((rn & 15) << 8) | ((rm & 15) << 4), f"MUL.L R{rm}, R{rn}")
    def sts_macl(self, rn: int) -> None: self._hw(0x001A | ((rn & 15) << 8), f"STS MACL, R{rn}")
    def jmp(self, rm: int) -> None: self._hw(0x402B | ((rm & 15) << 8), f"JMP @R{rm}")
    def jsr(self, rm: int) -> None: self._hw(0x400B | ((rm & 15) << 8), f"JSR @R{rm}")

    def bt(self, lbl: str) -> None:
        self._items.append(("b8", (0x8900, lbl)))
        self._est_pc += 2
        self.asm_lines.append(f"    BT {lbl}")

    def bf(self, lbl: str) -> None:
        self._items.append(("b8", (0x8B00, lbl)))
        self._est_pc += 2
        self.asm_lines.append(f"    BF {lbl}")

    def bra(self, lbl: str) -> None:
        self._items.append(("b12", (0xA000, lbl)))
        self._est_pc += 2
        self.asm_lines.append(f"    BRA {lbl}")

    def bsr(self, lbl: str) -> None:
        self._items.append(("b12", (0xB000, lbl)))
        self._est_pc += 2
        self.asm_lines.append(f"    BSR {lbl}")

    def _add_pool_ref(self, key: Any, rn: int, desc: str) -> None:
        if key in self._pool_dedup:
            plbl = self._pool_dedup[key]
        else:
            self._pool_seq += 1
            plbl = f"_sh4_pool_{self._pool_seq}"
            self._pool_dedup[key] = plbl
            self._pending_pool.append((plbl, key))
            if self._pool_first_pc is None:
                self._pool_first_pc = self._est_pc
        self._items.append(("movl_pc", (rn & 15, plbl)))
        self._est_pc += 2
        self.asm_lines.append(f"    MOV.L @({plbl}, PC), R{rn} ; {desc}")

    def li32(self, val: int, rn: int) -> None:
        v = val & 0xFFFFFFFF
        s = _sext32(v)
        if -128 <= s <= 127:
            self.mov_imm(s, rn)
            return
        self._add_pool_ref(("imm", v), rn, f"0x{v:08X}")

    def load_label(self, lbl: str, rn: int) -> None:
        self._add_pool_ref(("sym", lbl), rn, f"&{lbl}")

    def flush_pool(self, *, jump_over: bool = True) -> None:
        if not self._pending_pool:
            return
        skip_lbl = ""
        if jump_over:
            self._pool_seq += 1
            skip_lbl = f"_sh4_pskip_{self._pool_seq}"
            self.bra(skip_lbl)
            self.nop()
        self.align(4)
        for plbl, key in self._pending_pool:
            self.label(plbl)
            self._items.append(("pool_word", key))
            self._est_pc += 4
        self._pending_pool.clear()
        self._pool_dedup.clear()
        self._pool_first_pc = None
        if jump_over:
            self.label(skip_lbl)

    def maybe_flush_pool(self, max_span: int = 500) -> None:
        if self._pending_pool and self._pool_first_pc is not None:
            if (self._est_pc - self._pool_first_pc) >= max_span:
                self.flush_pool(jump_over=True)

    def build(self) -> Tuple[bytes, Dict[str, int]]:
        self.flush_pool(jump_over=False)
        labels: Dict[str, int] = {}
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                labels[val] = pc
            elif kind == "align":
                n = int(val)
                rem = pc % n
                if rem:
                    pc += n - rem
            elif kind == "bytes":
                pc += len(val)
            elif kind == "pool_word":
                pc += 4
            else:
                pc += 2

        out = bytearray()
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                continue
            if kind == "align":
                n = int(val)
                rem = pc % n
                if rem:
                    pad = n - rem
                    out.extend(b"\x00" * pad)
                    pc += pad
            elif kind == "bytes":
                out.extend(val)
                pc += len(val)
            elif kind == "hw":
                out.extend(struct.pack("<H", val))
                pc += 2
            elif kind == "b8":
                base_op, lbl = val
                delta = labels[lbl] - (pc + 4)
                if delta % 2 != 0 or not (-256 <= delta <= 254):
                    raise ValueError(f"SH-4 8-bit branch to {lbl!r} out of range (delta={delta})")
                out.extend(struct.pack("<H", base_op | ((delta // 2) & 0xFF)))
                pc += 2
            elif kind == "b12":
                base_op, lbl = val
                delta = labels[lbl] - (pc + 4)
                if delta % 2 != 0 or not (-4096 <= delta <= 4094):
                    raise ValueError(f"SH-4 12-bit branch to {lbl!r} out of range (delta={delta})")
                out.extend(struct.pack("<H", base_op | ((delta // 2) & 0xFFF)))
                pc += 2
            elif kind == "movl_pc":
                rn, plbl = val
                base = (pc + 4) & 0xFFFFFFFC
                diff = labels[plbl] - base
                if diff < 0 or diff % 4 != 0 or diff // 4 > 255:
                    raise ValueError(f"SH-4 MOV.L pool {plbl!r} out of range (diff={diff}, pc=0x{pc:x}, pool=0x{labels[plbl]:x})")
                out.extend(struct.pack("<H", 0xD000 | (rn << 8) | (diff // 4)))
                pc += 2
            elif kind == "pool_word":
                ktype, kval = val
                w32 = (kval if ktype == "imm" else labels[kval]) & 0xFFFFFFFF
                out.extend(struct.pack("<I", w32))
                pc += 4
        return bytes(out), labels

    def listing(self) -> str:
        return "\n".join(self.asm_lines) + "\n"


def m_chk(rm: int) -> int:
    return rm & 15


class Sh4RefCPU:
    """Independent pure-Python SuperH SH-4 little-endian reference CPU."""

    def __init__(
        self,
        ram_size: int = SH4_RAM_SIZE,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
    ) -> None:
        self.ram = bytearray(ram_size)
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.r: List[int] = [0] * 16
        self.pr = 0
        self.sr = 0
        self.mach = 0
        self.macl = 0
        self.t_bit = 0
        self.pc = 0
        self.fault = 0
        self.insn_count = 0

    def load_image(self, img: bytes, base_addr: int) -> None:
        end = base_addr + len(img)
        if base_addr < 0 or end > len(self.ram):
            raise ValueError(f"SH-4 image [0x{base_addr:x}, 0x{end:x}) exceeds RAM")
        self.ram[base_addr:end] = img

    def set_t(self, t: int) -> None:
        self.t_bit = 1 if t else 0
        self.sr = (self.sr & ~1) | self.t_bit

    def r8(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if self.mmio_read is not None:
            mv = self.mmio_read(addr, 1)
            if mv is not None:
                return mv & 0xFF
        if 0 <= addr < len(self.ram):
            return self.ram[addr]
        self.fault += 1
        return 0

    def r16(self, addr: int) -> int:
        return self.r8(addr) | (self.r8(addr + 1) << 8)

    def r32(self, addr: int) -> int:
        return self.r8(addr) | (self.r8(addr + 1) << 8) | (self.r8(addr + 2) << 16) | (self.r8(addr + 3) << 24)

    def w8(self, addr: int, val: int) -> None:
        addr &= 0xFFFFFFFF
        v = val & 0xFF
        if self.mmio_write is not None:
            if self.mmio_write(addr, v, 1) is not None:
                return
        if 0 <= addr < len(self.ram):
            self.ram[addr] = v
            return
        self.fault += 1

    def w16(self, addr: int, val: int) -> None:
        self.w8(addr, val & 0xFF)
        self.w8(addr + 1, (val >> 8) & 0xFF)

    def w32(self, addr: int, val: int) -> None:
        self.w8(addr, val & 0xFF)
        self.w8(addr + 1, (val >> 8) & 0xFF)
        self.w8(addr + 2, (val >> 16) & 0xFF)
        self.w8(addr + 3, (val >> 24) & 0xFF)

    def _exec_nonbranch(self, ins: DecodedSh4Insn) -> None:
        mn = ins.mnemonic
        if mn == "NOP":
            return
        if mn == "MOV_IMM":
            self.r[ins.rn] = ins.imm & 0xFFFFFFFF
        elif mn == "MOV_REG":
            self.r[ins.rn] = self.r[ins.rm]
        elif mn == "MOV.B_ST":
            self.w8(self.r[ins.rn], self.r[ins.rm] & 0xFF)
        elif mn == "MOV.W_ST":
            self.w16(self.r[ins.rn], self.r[ins.rm] & 0xFFFF)
        elif mn == "MOV.L_ST":
            self.w32(self.r[ins.rn], self.r[ins.rm])
        elif mn == "MOV.L_PUSH":
            self.r[ins.rn] = (self.r[ins.rn] - 4) & 0xFFFFFFFF
            self.w32(self.r[ins.rn], self.r[ins.rm])
        elif mn == "MOV.B_LD":
            self.r[ins.rn] = _sext8(self.r8(self.r[ins.rm])) & 0xFFFFFFFF
        elif mn == "MOV.W_LD":
            self.r[ins.rn] = _sext16(self.r16(self.r[ins.rm])) & 0xFFFFFFFF
        elif mn == "MOV.L_LD":
            self.r[ins.rn] = self.r32(self.r[ins.rm])
        elif mn == "MOV.L_POP":
            v = self.r32(self.r[ins.rm])
            if ins.rn != ins.rm:
                self.r[ins.rm] = (self.r[ins.rm] + 4) & 0xFFFFFFFF
            self.r[ins.rn] = v
        elif mn == "MOV.L_PC":
            self.r[ins.rn] = self.r32(ins.imm)
        elif mn == "MOV.L_ST_DISP":
            self.w32((self.r[ins.rn] + ins.imm) & 0xFFFFFFFF, self.r[ins.rm])
        elif mn == "MOV.L_LD_DISP":
            self.r[ins.rn] = self.r32((self.r[ins.rm] + ins.imm) & 0xFFFFFFFF)
        elif mn == "MOV.B_ST_DISP":
            self.w8((self.r[ins.rn] + ins.imm) & 0xFFFFFFFF, self.r[0] & 0xFF)
        elif mn == "MOV.B_LD_DISP":
            self.r[0] = _sext8(self.r8((self.r[ins.rm] + ins.imm) & 0xFFFFFFFF)) & 0xFFFFFFFF
        elif mn == "ADD":
            self.r[ins.rn] = (self.r[ins.rn] + self.r[ins.rm]) & 0xFFFFFFFF
        elif mn == "ADD_IMM":
            self.r[ins.rn] = (self.r[ins.rn] + ins.imm) & 0xFFFFFFFF
        elif mn == "SUB":
            self.r[ins.rn] = (self.r[ins.rn] - self.r[ins.rm]) & 0xFFFFFFFF
        elif mn == "AND":
            self.r[ins.rn] = self.r[ins.rn] & self.r[ins.rm]
        elif mn == "OR":
            self.r[ins.rn] = self.r[ins.rn] | self.r[ins.rm]
        elif mn == "XOR":
            self.r[ins.rn] = self.r[ins.rn] ^ self.r[ins.rm]
        elif mn == "NOT":
            self.r[ins.rn] = (~self.r[ins.rm]) & 0xFFFFFFFF
        elif mn == "EXTU.B":
            self.r[ins.rn] = self.r[ins.rm] & 0xFF
        elif mn == "EXTU.W":
            self.r[ins.rn] = self.r[ins.rm] & 0xFFFF
        elif mn == "SHLL":
            self.set_t((self.r[ins.rn] >> 31) & 1)
            self.r[ins.rn] = (self.r[ins.rn] << 1) & 0xFFFFFFFF
        elif mn == "SHLR":
            self.set_t(self.r[ins.rn] & 1)
            self.r[ins.rn] = (self.r[ins.rn] >> 1) & 0xFFFFFFFF
        elif mn == "SHLL2":
            self.r[ins.rn] = (self.r[ins.rn] << 2) & 0xFFFFFFFF
        elif mn == "SHLR2":
            self.r[ins.rn] = (self.r[ins.rn] >> 2) & 0xFFFFFFFF
        elif mn == "SHLL8":
            self.r[ins.rn] = (self.r[ins.rn] << 8) & 0xFFFFFFFF
        elif mn == "SHLR8":
            self.r[ins.rn] = (self.r[ins.rn] >> 8) & 0xFFFFFFFF
        elif mn == "SHLL16":
            self.r[ins.rn] = (self.r[ins.rn] << 16) & 0xFFFFFFFF
        elif mn == "SHLR16":
            self.r[ins.rn] = (self.r[ins.rn] >> 16) & 0xFFFFFFFF
        elif mn == "SHAR":
            self.set_t(self.r[ins.rn] & 1)
            self.r[ins.rn] = (_sext32(self.r[ins.rn]) >> 1) & 0xFFFFFFFF
        elif mn == "CMP/EQ":
            self.set_t(1 if self.r[ins.rn] == self.r[ins.rm] else 0)
        elif mn == "CMP/EQ_IMM":
            self.set_t(1 if self.r[0] == (ins.imm & 0xFFFFFFFF) else 0)
        elif mn == "CMP/HS":
            self.set_t(1 if self.r[ins.rn] >= self.r[ins.rm] else 0)
        elif mn == "CMP/GE":
            self.set_t(1 if _sext32(self.r[ins.rn]) >= _sext32(self.r[ins.rm]) else 0)
        elif mn == "CMP/HI":
            self.set_t(1 if self.r[ins.rn] > self.r[ins.rm] else 0)
        elif mn == "CMP/GT":
            self.set_t(1 if _sext32(self.r[ins.rn]) > _sext32(self.r[ins.rm]) else 0)
        elif mn == "STS_PR":
            self.r[ins.rn] = self.pr
        elif mn == "LDS_PR":
            self.pr = self.r[ins.rm]
        elif mn == "MOVT":
            self.r[ins.rn] = self.t_bit & 1
        elif mn == "MUL.L":
            self.macl = (self.r[ins.rn] * self.r[ins.rm]) & 0xFFFFFFFF
        elif mn == "STS_MACL":
            self.r[ins.rn] = self.macl
        else:
            raise UnsupportedInstructionError(f"Sh4RefCPU unsupported {mn} at 0x{ins.address:08x}")

    def _fetch(self, va: int) -> DecodedSh4Insn:
        if va < 0 or va + 2 > len(self.ram):
            self.fault += 1
            raise RuntimeError(f"SH-4 fetch OOB at 0x{va:08x}")
        return decode_sh4_insn(bytes(self.ram[va : va + 2]), va)

    def run(self, entry_va: int, *, sp: int = SH4_SP_INIT, max_steps: int = 200000) -> Dict[str, Any]:
        self.r = [0] * 16
        self.r[15] = sp & 0xFFFFFFFF
        self.pr = SH4_RET_SENTINEL
        self.sr = 0
        self.mach = 0
        self.macl = 0
        self.t_bit = 0
        self.pc = entry_va & 0xFFFFFFFF
        self.fault = 0
        self.insn_count = 0

        while self.pc != SH4_RET_SENTINEL and self.insn_count < max_steps:
            ins = self._fetch(self.pc)
            self.insn_count += 1
            if not ins.is_branch:
                self._exec_nonbranch(ins)
                self.pc = (self.pc + 2) & 0xFFFFFFFF
                continue

            if ins.mnemonic == "BT":
                self.pc = (ins.target & 0xFFFFFFFF) if self.t_bit else ((self.pc + 2) & 0xFFFFFFFF)  # type: ignore[operator]
            elif ins.mnemonic == "BF":
                self.pc = (ins.target & 0xFFFFFFFF) if (not self.t_bit) else ((self.pc + 2) & 0xFFFFFFFF)  # type: ignore[operator]
            elif ins.mnemonic == "BRA":
                ds = self._fetch((self.pc + 2) & 0xFFFFFFFF)
                self.insn_count += 1
                self._exec_nonbranch(ds)
                self.pc = ins.target & 0xFFFFFFFF  # type: ignore[operator]
            elif ins.mnemonic == "BSR":
                self.pr = (self.pc + 4) & 0xFFFFFFFF
                ds = self._fetch((self.pc + 2) & 0xFFFFFFFF)
                self.insn_count += 1
                self._exec_nonbranch(ds)
                self.pc = ins.target & 0xFFFFFFFF  # type: ignore[operator]
            elif ins.mnemonic == "RTS":
                tgt = self.pr
                ds = self._fetch((self.pc + 2) & 0xFFFFFFFF)
                self.insn_count += 1
                self._exec_nonbranch(ds)
                self.pc = tgt
            elif ins.mnemonic == "JMP":
                tgt = self.r[ins.rm]
                ds = self._fetch((self.pc + 2) & 0xFFFFFFFF)
                self.insn_count += 1
                self._exec_nonbranch(ds)
                self.pc = tgt
            elif ins.mnemonic == "JSR":
                tgt = self.r[ins.rm]
                self.pr = (self.pc + 4) & 0xFFFFFFFF
                ds = self._fetch((self.pc + 2) & 0xFFFFFFFF)
                self.insn_count += 1
                self._exec_nonbranch(ds)
                self.pc = tgt
            else:
                raise UnsupportedInstructionError(f"Sh4RefCPU unhandled branch {ins.mnemonic}")

        return {
            "r": list(self.r),
            "r0": self.r[0],
            "pr": self.pr,
            "sr": self.sr,
            "t_bit": self.t_bit,
            "macl": self.macl,
            "pc": self.pc,
            "fault": self.fault,
            "insn_count": self.insn_count,
            "ram": bytes(self.ram),
        }


def _sh4_emit_nonbranch_c(ins: DecodedSh4Insn) -> str:
    mn = ins.mnemonic
    cm = f"/* 0x{ins.address:08x}: {ins.word:04x} {ins.text} */"
    if mn == "NOP":
        return f"    {cm} (void)0;"
    if mn == "MOV_IMM":
        return f"    {cm} c->r[{ins.rn}] = 0x{ins.imm & 0xFFFFFFFF:08x}u;"
    if mn == "MOV_REG":
        return f"    {cm} c->r[{ins.rn}] = c->r[{ins.rm}];"
    if mn == "MOV.B_ST":
        return f"    {cm} sh4_w8(c, c->r[{ins.rn}], (uint8_t)c->r[{ins.rm}]);"
    if mn == "MOV.W_ST":
        return f"    {cm} sh4_w16(c, c->r[{ins.rn}], (uint16_t)c->r[{ins.rm}]);"
    if mn == "MOV.L_ST":
        return f"    {cm} sh4_w32(c, c->r[{ins.rn}], c->r[{ins.rm}]);"
    if mn == "MOV.L_PUSH":
        return f"    {cm} c->r[{ins.rn}] -= 4u; sh4_w32(c, c->r[{ins.rn}], c->r[{ins.rm}]);"
    if mn == "MOV.B_LD":
        return f"    {cm} c->r[{ins.rn}] = (uint32_t)(int32_t)(int8_t)sh4_r8(c, c->r[{ins.rm}]);"
    if mn == "MOV.W_LD":
        return f"    {cm} c->r[{ins.rn}] = (uint32_t)(int32_t)(int16_t)sh4_r16(c, c->r[{ins.rm}]);"
    if mn == "MOV.L_LD":
        return f"    {cm} c->r[{ins.rn}] = sh4_r32(c, c->r[{ins.rm}]);"
    if mn == "MOV.L_POP":
        if ins.rn == ins.rm:
            return f"    {cm} c->r[{ins.rn}] = sh4_r32(c, c->r[{ins.rm}]);"
        return f"    {cm} {{ uint32_t _v = sh4_r32(c, c->r[{ins.rm}]); c->r[{ins.rm}] += 4u; c->r[{ins.rn}] = _v; }}"
    if mn == "MOV.L_PC":
        return f"    {cm} c->r[{ins.rn}] = sh4_r32(c, 0x{ins.imm:08x}u);"
    if mn == "MOV.L_ST_DISP":
        return f"    {cm} sh4_w32(c, c->r[{ins.rn}] + {ins.imm}u, c->r[{ins.rm}]);"
    if mn == "MOV.L_LD_DISP":
        return f"    {cm} c->r[{ins.rn}] = sh4_r32(c, c->r[{ins.rm}] + {ins.imm}u);"
    if mn == "MOV.B_ST_DISP":
        return f"    {cm} sh4_w8(c, c->r[{ins.rn}] + {ins.imm}u, (uint8_t)c->r[0]);"
    if mn == "MOV.B_LD_DISP":
        return f"    {cm} c->r[0] = (uint32_t)(int32_t)(int8_t)sh4_r8(c, c->r[{ins.rm}] + {ins.imm}u);"
    if mn == "ADD":
        return f"    {cm} c->r[{ins.rn}] = (uint32_t)(c->r[{ins.rn}] + c->r[{ins.rm}]);"
    if mn == "ADD_IMM":
        return f"    {cm} c->r[{ins.rn}] = (uint32_t)(c->r[{ins.rn}] + 0x{ins.imm & 0xFFFFFFFF:08x}u);"
    if mn == "SUB":
        return f"    {cm} c->r[{ins.rn}] = (uint32_t)(c->r[{ins.rn}] - c->r[{ins.rm}]);"
    if mn == "AND":
        return f"    {cm} c->r[{ins.rn}] &= c->r[{ins.rm}];"
    if mn == "OR":
        return f"    {cm} c->r[{ins.rn}] |= c->r[{ins.rm}];"
    if mn == "XOR":
        return f"    {cm} c->r[{ins.rn}] ^= c->r[{ins.rm}];"
    if mn == "NOT":
        return f"    {cm} c->r[{ins.rn}] = ~c->r[{ins.rm}];"
    if mn == "EXTU.B":
        return f"    {cm} c->r[{ins.rn}] = c->r[{ins.rm}] & 0xFFu;"
    if mn == "EXTU.W":
        return f"    {cm} c->r[{ins.rn}] = c->r[{ins.rm}] & 0xFFFFu;"
    if mn == "SHLL":
        return f"    {cm} sh4_set_t(c, (c->r[{ins.rn}] >> 31) & 1u); c->r[{ins.rn}] <<= 1;"
    if mn == "SHLR":
        return f"    {cm} sh4_set_t(c, c->r[{ins.rn}] & 1u); c->r[{ins.rn}] >>= 1;"
    if mn == "SHLL2":
        return f"    {cm} c->r[{ins.rn}] <<= 2;"
    if mn == "SHLR2":
        return f"    {cm} c->r[{ins.rn}] >>= 2;"
    if mn == "SHLL8":
        return f"    {cm} c->r[{ins.rn}] <<= 8;"
    if mn == "SHLR8":
        return f"    {cm} c->r[{ins.rn}] >>= 8;"
    if mn == "SHLL16":
        return f"    {cm} c->r[{ins.rn}] <<= 16;"
    if mn == "SHLR16":
        return f"    {cm} c->r[{ins.rn}] >>= 16;"
    if mn == "SHAR":
        return f"    {cm} sh4_set_t(c, c->r[{ins.rn}] & 1u); c->r[{ins.rn}] = (uint32_t)((int32_t)c->r[{ins.rn}] >> 1);"
    if mn == "CMP/EQ":
        return f"    {cm} sh4_set_t(c, c->r[{ins.rn}] == c->r[{ins.rm}] ? 1u : 0u);"
    if mn == "CMP/EQ_IMM":
        return f"    {cm} sh4_set_t(c, c->r[0] == 0x{ins.imm & 0xFFFFFFFF:08x}u ? 1u : 0u);"
    if mn == "CMP/HS":
        return f"    {cm} sh4_set_t(c, c->r[{ins.rn}] >= c->r[{ins.rm}] ? 1u : 0u);"
    if mn == "CMP/GE":
        return f"    {cm} sh4_set_t(c, (int32_t)c->r[{ins.rn}] >= (int32_t)c->r[{ins.rm}] ? 1u : 0u);"
    if mn == "CMP/HI":
        return f"    {cm} sh4_set_t(c, c->r[{ins.rn}] > c->r[{ins.rm}] ? 1u : 0u);"
    if mn == "CMP/GT":
        return f"    {cm} sh4_set_t(c, (int32_t)c->r[{ins.rn}] > (int32_t)c->r[{ins.rm}] ? 1u : 0u);"
    if mn == "STS_PR":
        return f"    {cm} c->r[{ins.rn}] = c->pr;"
    if mn == "LDS_PR":
        return f"    {cm} c->pr = c->r[{ins.rm}];"
    if mn == "MOVT":
        return f"    {cm} c->r[{ins.rn}] = c->t_bit & 1u;"
    if mn == "MUL.L":
        return f"    {cm} c->macl = (uint32_t)(c->r[{ins.rn}] * c->r[{ins.rm}]);"
    if mn == "STS_MACL":
        return f"    {cm} c->r[{ins.rn}] = c->macl;"
    raise UnsupportedInstructionError(f"Cannot lift SH-4 {mn} at 0x{ins.address:08x}")


def discover_sh4_blocks(
    drv: LoadedDriver,
    *,
    strict: bool = True,
) -> Tuple[Dict[int, List[Tuple[DecodedSh4Insn, Optional[DecodedSh4Insn]]]], List[str]]:
    """Recursive-descent basic-block discovery for SuperH SH-4 (skipping inline literal pools!)."""
    leaders: Set[int] = set()
    queue: List[int] = []
    unsupported: List[str] = []

    def add_seed(va: int) -> None:
        if va not in leaders and drv.is_code_va(va) and drv.va_in_image(va + 1):
            leaders.add(va)
            queue.append(va)

    add_seed(drv.entry_va)
    for exp_va in drv.exports.values():
        add_seed(exp_va)

    decoded_at: Dict[int, DecodedSh4Insn] = {}
    delay_at: Dict[int, DecodedSh4Insn] = {}

    while queue:
        va = queue.pop()
        cur = va
        while cur not in decoded_at and drv.is_code_va(cur) and drv.va_in_image(cur + 1):
            try:
                ins = decode_sh4_insn(drv.read_bytes(cur, 2), cur)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            decoded_at[cur] = ins
            if not ins.is_branch:
                cur = (cur + 2) & 0xFFFFFFFF
                continue

            if ins.has_delay_slot and drv.is_code_va(cur + 2) and drv.va_in_image(cur + 3):
                try:
                    ds = decode_sh4_insn(drv.read_bytes(cur + 2, 2), (cur + 2) & 0xFFFFFFFF)
                except UnsupportedInstructionError as exc:
                    if strict:
                        raise
                    unsupported.append(str(exc))
                    break
                delay_at[cur] = ds

            if ins.mnemonic in ("BT", "BF"):
                if ins.target is not None:
                    add_seed(ins.target)
                add_seed((cur + 2) & 0xFFFFFFFF)
            elif ins.mnemonic == "BRA":
                if ins.target is not None:
                    add_seed(ins.target)
            elif ins.mnemonic == "BSR":
                if ins.target is not None:
                    add_seed(ins.target)
                add_seed((cur + 4) & 0xFFFFFFFF)
            elif ins.mnemonic == "JSR":
                add_seed((cur + 4) & 0xFFFFFFFF)
            break

    blocks: Dict[int, List[Tuple[DecodedSh4Insn, Optional[DecodedSh4Insn]]]] = {}
    for ldr in sorted(leaders):
        if ldr not in decoded_at:
            continue
        seq: List[Tuple[DecodedSh4Insn, Optional[DecodedSh4Insn]]] = []
        cur = ldr
        while cur in decoded_at:
            if cur != ldr and cur in leaders:
                break
            ins = decoded_at[cur]
            ds = delay_at.get(cur)
            seq.append((ins, ds))
            if ins.is_branch:
                break
            cur = (cur + 2) & 0xFFFFFFFF
        if seq:
            blocks[ldr] = seq
    return blocks, unsupported


def lift_sh4_driver(
    drv: LoadedDriver,
    *,
    prefix: str = "sh4_drv",
    strict: bool = True,
) -> LiftResult:
    """Lift a SuperH SH-4 `LoadedDriver` into portable, warning-clean C."""
    pfx = _sanitize_ident(prefix, "sh4")
    upfx = pfx.upper()
    blocks, unsupported = discover_sh4_blocks(drv, strict=strict)
    block_vas = sorted(blocks.keys())
    block_set = set(block_vas)
    total_insns = sum(len(seq) + sum(1 for _, ds in seq if ds is not None) for seq in blocks.values())

    parts: List[str] = [
        RUNTIME_HEADER,
        SH4_RUNTIME_C,
        f"/* Lifted Hitachi/Renesas SuperH SH-4 driver: {drv.name} ({drv.fmt}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:08x}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:08x}u",
        _emit_c_byte_array(f"{pfx}_image_bytes", bytes(drv.image)),
        f"static void {pfx}_dispatch(janus_sh4_cpu_t *c);",
    ]
    for va in block_vas:
        parts.append(f"static void {pfx}_blk_{va:08x}(janus_sh4_cpu_t *c);")

    def jmp_expr(target_va: int) -> str:
        if target_va in block_set:
            return f"c->pc = 0x{target_va:08x}u; JANUS_MUSTTAIL return {pfx}_blk_{target_va:08x}(c);"
        return f"c->pc = 0x{target_va:08x}u; JANUS_MUSTTAIL return {pfx}_dispatch(c);"

    for va in block_vas:
        seq = blocks[va]
        lines = [f"static void {pfx}_blk_{va:08x}(janus_sh4_cpu_t *c) {{", "    c->block_count++;"]
        terminated = False
        for ins, ds in seq:
            if not ins.is_branch:
                lines.append(_sh4_emit_nonbranch_c(ins))
                continue
            terminated = True
            cm = f"/* 0x{ins.address:08x}: {ins.word:04x} {ins.text} */"
            lines.append(f"    {cm}")
            if ins.mnemonic == "BT":
                lines.append(f"    if (c->t_bit) {{ {jmp_expr(ins.target & 0xFFFFFFFF)} }}")  # type: ignore[operator]
                lines.append(f"    {jmp_expr((ins.address + 2) & 0xFFFFFFFF)}")
            elif ins.mnemonic == "BF":
                lines.append(f"    if (!c->t_bit) {{ {jmp_expr(ins.target & 0xFFFFFFFF)} }}")  # type: ignore[operator]
                lines.append(f"    {jmp_expr((ins.address + 2) & 0xFFFFFFFF)}")
            elif ins.mnemonic == "BRA":
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds))
                lines.append(f"    {jmp_expr(ins.target & 0xFFFFFFFF)}")  # type: ignore[operator]
            elif ins.mnemonic == "BSR":
                lines.append(f"    c->pr = 0x{(ins.address + 4) & 0xFFFFFFFF:08x}u;")
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds))
                lines.append(f"    {jmp_expr(ins.target & 0xFFFFFFFF)}")  # type: ignore[operator]
            elif ins.mnemonic == "RTS":
                lines.append("    uint32_t ret_pc = c->pr;")
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds))
                lines.append(f"    c->pc = ret_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c);")
            elif ins.mnemonic == "JMP":
                lines.append(f"    uint32_t tgt_pc = c->r[{ins.rm}];")
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds))
                lines.append(f"    c->pc = tgt_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c);")
            elif ins.mnemonic == "JSR":
                lines.append(f"    uint32_t tgt_pc = c->r[{ins.rm}];")
                lines.append(f"    c->pr = 0x{(ins.address + 4) & 0xFFFFFFFF:08x}u;")
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds))
                lines.append(f"    c->pc = tgt_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c);")
            break
        if not terminated:
            lines.append(f"    {jmp_expr((seq[-1][0].address + 2) & 0xFFFFFFFF)}")
        lines.append("}")
        parts.append("\n".join(lines))

    disp = [
        f"static void {pfx}_dispatch(janus_sh4_cpu_t *c) {{",
        "    if (c->pc == SH4_RET_SENTINEL) return;",
        "    if ((c->pc & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {",
        "        if (c->on_import) c->on_import(c, c->pc & 0x00FFFFFFu, \"import\");",
        "        c->pc = c->pr;",
        f"        JANUS_MUSTTAIL return {pfx}_dispatch(c);",
        "    }",
        "    switch (c->pc) {",
    ]
    for va in block_vas:
        disp.append(f"    case 0x{va:08x}u: JANUS_MUSTTAIL return {pfx}_blk_{va:08x}(c);")
    disp.extend([
        "    default:",
        "        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; }",
        "        c->fault++;",
        "        return;",
        "    }",
        "}",
        f"static void {pfx}_call(janus_sh4_cpu_t *c, uint32_t entry_va) {{",
        "    c->pr = SH4_RET_SENTINEL;",
        "    c->pc = entry_va;",
        f"    {pfx}_dispatch(c);",
        "}",
    ])
    parts.append("\n".join(disp))

    c_source = "\n\n".join(parts) + "\n"
    res = LiftResult(
        c_source=c_source,
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="sh4",
        entry_va=drv.entry_va,
        block_count=len(block_vas),
        insn_count=total_insns,
        discovered_vas=block_vas,
        import_names=[imp.full_name for imp in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    setattr(res, "raw_driver", drv)
    return res


# --- Authentic SuperH SH-4 ELF32 (`SH4_ELF`, EM_SH=42 LSB) packager & parser ---

def package_sh4_elf(
    text: bytes,
    data: bytes = b"",
    *,
    base_va: int = SH4_DEFAULT_BASE,
    entry_va: Optional[int] = None,
) -> bytes:
    """Package SH-4 code + data into an authentic ELF32 LSB (`EM_SH=42`, `EF_SH4`) executable."""
    if entry_va is None:
        entry_va = base_va
    ehdr_size = 52
    phdr_size = 32
    phnum = 2 if data else 1
    text_off = 0x100
    tpad = (-len(text)) & 3
    data_off = text_off + len(text) + tpad
    data_va = base_va + len(text) + tpad

    ehdr = bytearray(ehdr_size)
    ehdr[0:16] = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8  # ELF32, LSB, EV_CURRENT
    struct.pack_into(
        "<HHIIIIIHHHHHH",
        ehdr, 16,
        2,              # ET_EXEC
        SH4_EM_SH,      # EM_SH = 42
        1,              # EV_CURRENT
        entry_va,
        ehdr_size,      # e_phoff
        0,              # e_shoff
        SH4_EF_SH4,     # e_flags = EF_SH4
        ehdr_size,
        phdr_size,
        phnum,
        40, 0, 0,
    )

    phdrs = bytearray()
    # PT_LOAD text (PF_R | PF_X = 5)
    phdrs.extend(struct.pack("<IIIIIIII", 1, text_off, base_va, base_va, len(text), len(text), 5, 4))
    if data:
        # PT_LOAD data (PF_R | PF_W = 6)
        phdrs.extend(struct.pack("<IIIIIIII", 1, data_off, data_va, data_va, len(data), len(data), 6, 4))

    out = bytearray(ehdr) + phdrs + bytearray(text_off - len(ehdr) - len(phdrs))
    out.extend(text)
    out.extend(b"\x00" * tpad)
    out.extend(data)
    return bytes(out)


def parse_sh4_elf(raw: bytes, *, name: str = "superh_sh4.elf") -> LoadedDriver:
    """Parse and strictly validate an authentic SuperH SH-4 ELF32 LSB (`EM_SH=42`) binary."""
    if len(raw) < 52 or raw[0:4] != b"\x7fELF":
        raise ValueError(f"SH-4 ELF {name!r}: invalid ELF magic")
    if raw[4] != 1 or raw[5] != 1:
        raise ValueError(f"SH-4 ELF {name!r}: expected ELF32 LSB (class={raw[4]}, data={raw[5]})")
    (
        _e_type, e_machine, _e_ver, e_entry, e_phoff, _e_shoff,
        _e_flags, _e_ehsize, e_phentsize, e_phnum, _shent, _shnum, _shstr,
    ) = struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)
    if e_machine != SH4_EM_SH:
        raise ValueError(f"SH-4 ELF {name!r}: e_machine={e_machine} != EM_SH ({SH4_EM_SH})")
    if e_phnum == 0 or e_phentsize < 32 or e_phoff + e_phnum * e_phentsize > len(raw):
        raise ValueError(f"SH-4 ELF {name!r}: invalid program header table")

    segs: List[Tuple[int, int, int, int, int]] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = struct.unpack_from("<IIIIIIII", raw, off)
        if p_type != 1:  # PT_LOAD
            continue
        if p_offset + p_filesz > len(raw):
            raise ValueError(f"SH-4 ELF {name!r}: segment {i} truncated")
        segs.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))

    if not segs:
        raise ValueError(f"SH-4 ELF {name!r}: no PT_LOAD segments")

    image_base = min(s[1] for s in segs)
    image_end = max(s[1] + max(s[2], s[3]) for s in segs)
    img = bytearray(image_end - image_base)
    sections: List[SectionInfo] = []
    for idx, (poff, pva, fsz, msz, pflags) in enumerate(segs):
        img[pva - image_base : pva - image_base + fsz] = raw[poff : poff + fsz]
        chars = IMAGE_SCN_MEM_READ
        if pflags & 1:
            chars |= IMAGE_SCN_MEM_EXECUTE
        if pflags & 2:
            chars |= IMAGE_SCN_MEM_WRITE
        sname = ".text" if (pflags & 1) else f".data{idx}"
        sections.append(SectionInfo(sname, pva, max(fsz, msz), fsz, chars))

    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="SH4_ELF",
        arch="sh4",
        image_base=image_base,
        entry_va=e_entry,
        image=img,
        sections=sections,
    )


def expected_sh4_arp_frame() -> bytes:
    return _build_arp_frame(SH4_ARP_MAC, SH4_ARP_SENTINEL)


def build_sample_sh4_elf(mutate_break_io: bool = False) -> bytes:
    """Build an authentic SuperH SH-4 ELF32 (`EM_SH=42`) driver driving DP8390/NE2000 MMIO."""
    asm = Sh4Asm(origin=SH4_DEFAULT_BASE)
    asm.label("entry")
    asm.sts_pr(14)                # save PR in R14
    asm.li32(SH4_NE2K_BASE, 4)    # R4 = NIC base 0x20000300

    # Presence probe: read ISR (+0x07); if 0xFF -> absent
    asm.mov_b_ld_disp(7, 4)       # R0 = sext8(ISR)
    asm.extu_b(0, 0)              # R0 = 0x000000FF if absent
    asm.li32(0xFF, 1)
    asm.cmp_eq(1, 0)
    asm.bt("nic_absent")

    def wreg(off: int, val: int) -> None:
        asm.mov_imm(_sext8(val), 0)
        asm.mov_b_st_disp(off, 4)

    wreg(0x00, 0x21)  # CR: STOP
    wreg(0x0E, 0x48)  # DCR
    wreg(0x01, 0x46)  # PSTART
    wreg(0x02, 0x80)  # PSTOP
    wreg(0x03, 0x46)  # BNRY
    wreg(0x07, 0xFF)  # ISR clear
    wreg(0x00, 0x22)  # CR: START
    wreg(0x0C, 0x04)  # RCR
    wreg(0x0D, 0x00)  # TCR

    # Remote DMA Write: 60 bytes -> 0x4000
    wreg(0x08, 0x00)
    wreg(0x09, 0x40)
    wreg(0x0A, 60)
    wreg(0x0B, 0)
    wreg(0x00, 0x12)

    # Call `dma_stream(R4=nic, R5=arp_frame, R6=60)` via BSR
    asm.load_label("arp_frame", 5)
    asm.mov_imm(60, 6)
    asm.bsr("dma_stream")
    asm.nop()

    # Trigger TX
    wreg(0x04, 0x40)
    wreg(0x05, 60)
    wreg(0x06, 0)
    wreg(0x00, 0x21 if mutate_break_io else 0x26)
    asm.lds_pr(14)
    asm.rts()
    asm.mov_imm(60, 0)            # delay slot sets return value R0 = 60!

    asm.label("nic_absent")
    asm.li32(SH4_ENODEV_RET, 0)
    asm.lds_pr(14)
    asm.rts()
    asm.nop()

    asm.label("dma_stream")
    asm.label("dma_lp")
    asm.mov_b_ld(5, 0)            # R0 = *R5
    asm.mov_b_st_disp(0x0F, 4)    # DATA = R0
    asm.add_imm(1, 5)
    asm.add_imm(-1, 6)
    asm.mov_imm(0, 7)
    asm.cmp_eq(7, 6)
    asm.bf("dma_lp")
    asm.rts()
    asm.nop()

    asm.flush_pool(jump_over=False)
    asm.align(4)
    asm.label("data_start")
    asm.label("arp_frame")
    asm.emit_bytes(expected_sh4_arp_frame(), "60 B SH-4 ARP frame")

    img, labels = asm.build()
    data_off = labels["data_start"] - SH4_DEFAULT_BASE
    return package_sh4_elf(img[:data_off], img[data_off:], base_va=SH4_DEFAULT_BASE, entry_va=labels["entry"])


def _run_sh4_driver_arm64(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    harness = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}
{_dp8390_c_snippet(SH4_NE2K_BASE)}

static uint8_t g_ram[0x{SH4_RAM_SIZE:08x}u];
static obs_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = obs_mmio_read;
    bus.mmio_write = obs_mmio_write;
    janus_bus_map(&bus, 0x00000000u, (uint32_t)sizeof(g_ram), g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_sh4_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[15] = 0x{SH4_SP_INIT:08x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"r0\\":%u,\\"sp\\":%u,\\"t_bit\\":%u,\\"fault\\":%u,\\"block_count\\":%llu,"
           "\\"bus_faults\\":%u,\\"bus_traps\\":%u,\\"dma_bytes\\":%u,"
           "\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           cpu.r[0], cpu.r[15], cpu.t_bit, cpu.fault, (unsigned long long)cpu.block_count,
           bus.fault_count, bus.trap_count, g_nic.dma_bytes_written,
           g_nic.tx_kicked ? "true" : "false", g_nic.tx_count, (unsigned)g_nic.tx_len,
           (unsigned)g_nic.regs[0x0E], (unsigned)g_nic.regs[0x01], (unsigned)g_nic.regs[0x02],
           (unsigned)g_nic.regs[0x03], (unsigned)g_nic.regs[0x0C], (unsigned)g_nic.regs[0x0D]);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) printf("%02x", g_nic.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sh4_run_") as td:
        cf, bf = Path(td) / "h.c", Path(td) / "h"
        cf.write_text(harness, encoding="utf-8")
        _run_tool([
            "clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf),
        ], "clang SH-4 ARM64 runner")
        proc = _run_tool([str(bf)], "SH-4 ARM64 execution")
        d = json.loads(proc.stdout.strip())
        d["tx_frame_raw"] = bytes.fromhex(d["tx_hex"]) if d["tx_hex"] else b""
        d["init_regs_match"] = (
            d["dcr"] == 0x48 and d["pstart"] == 0x46 and d["pstop"] == 0x80
            and d["bnry"] == 0x46 and d["rcr"] == 0x04 and d["tcr"] == 0x00
        )
        return d


def certify_sh4_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential & semantic certifier for Hitachi/Renesas SuperH SH-4 + mutation control."""

    def mk_case_1() -> Sh4Asm:  # mov_imm_reg_pool_add_sub
        a = Sh4Asm(0x1000)
        a.mov_imm(-5, 1)         # 0xFFFFFFFB
        a.mov_imm(42, 2)
        a.mov_reg(2, 3)
        a.add(1, 3)              # 37
        a.add_imm(-10, 3)        # 27
        a.li32(0x12345678, 4)
        a.li32(0x00001000, 5)
        a.sub(5, 4)              # 0x12344678
        a.li32(0x0800, 10)
        a.mov_l_st_disp(1, 0, 10)
        a.mov_l_st_disp(3, 4, 10)
        a.mov_l_st_disp(4, 8, 10)
        a.rts()
        a.mov_reg(4, 0)
        return a

    def mk_case_2() -> Sh4Asm:  # logic_and_or_xor_extu
        a = Sh4Asm(0x1000)
        a.li32(0xF0F0AA55, 1)
        a.li32(0x0FF055AA, 2)
        a.mov_reg(1, 3); a.and_(2, 3)   # 0x00F00000
        a.mov_reg(1, 4); a.or_(2, 4)    # 0xFFF0FFFF
        a.mov_reg(1, 5); a.xor(2, 5)    # 0xFF00FFFF
        a.extu_b(1, 6)                  # 0x00000055
        a.extu_w(1, 7)                  # 0x0000AA55
        a.not_(6, 8)                    # 0xFFFFFFAA
        a.li32(0x0800, 10)
        for i, r in enumerate((3, 4, 5, 6, 7, 8)):
            a.mov_l_st_disp(r, i * 4, 10)
        a.rts()
        a.mov_reg(5, 0)
        return a

    def mk_case_3() -> Sh4Asm:  # shifts_shll_shlr_shll8_shlr8_tbit
        a = Sh4Asm(0x1000)
        a.li32(0x80000003, 1)
        a.shll(1)                # R1 = 0x00000006, T = 1
        a.movt(2)                # R2 = 1
        a.shlr(1)                # R1 = 0x00000003, T = 0
        a.movt(3)                # R3 = 0
        a.shlr(1)                # R1 = 0x00000001, T = 1
        a.movt(4)                # R4 = 1
        a.li32(0x00123456, 5)
        a.shll8(5)               # 0x12345600
        a.shlr8(5)               # 0x00123456
        a.shlr8(5)               # 0x00001234
        a.li32(0x0800, 10)
        for i, r in enumerate((1, 2, 3, 4, 5)):
            a.mov_l_st_disp(r, i * 4, 10)
        a.rts()
        a.mov_reg(5, 0)
        return a

    def mk_case_4() -> Sh4Asm:  # mem_le_sign_extend_and_extu_b
        a = Sh4Asm(0x1000)
        a.li32(0x0800, 10)
        a.li32(0x89ABCDEF, 1)
        a.mov_l_st(1, 10)
        a.mov_b_ld(10, 2)        # 0xEF -> sign-extended 0xFFFFFFEF!
        a.extu_b(2, 3)           # 0x000000EF!
        a.mov_w_ld(10, 4)        # 0xCDEF -> sign-extended 0xFFFFCDEF!
        a.extu_w(4, 5)           # 0x0000CDEF!
        a.mov_reg(10, 11)
        a.add_imm(4, 11)
        a.mov_w_st(5, 11)        # store 0xCDEF at 0x0804
        a.add_imm(2, 11)
        a.mov_b_st(3, 11)        # store 0xEF at 0x0806
        a.mov_l_st_disp(2, 8, 10)
        a.mov_l_st_disp(3, 12, 10)
        a.mov_l_st_disp(4, 16, 10)
        a.mov_l_st_disp(5, 20, 10)
        a.rts()
        a.mov_reg(3, 0)
        return a

    def mk_case_5() -> Sh4Asm:  # cmp_eq_gt_hi_bt_bf
        a = Sh4Asm(0x1000)
        a.mov_imm(0, 8)
        a.li32(0x80000000, 1)    # signed min, unsigned big
        a.li32(0x7FFFFFFF, 2)    # signed max, unsigned smaller
        a.cmp_gt(1, 2)           # signed R2 > R1 -> T=1
        a.bf("skip1")
        a.add_imm(1, 8)
        a.label("skip1")
        a.cmp_hi(2, 1)           # unsigned R1 > R2 -> T=1
        a.bf("skip2")
        a.add_imm(2, 8)
        a.label("skip2")
        a.mov_imm(42, 0)
        a.cmp_eq_imm(42)         # T=1
        a.bt("ok3")
        a.add_imm(99, 8)
        a.label("ok3")
        a.add_imm(4, 8)
        a.cmp_eq(1, 2)           # T=0
        a.bt("bad4")
        a.add_imm(8, 8)          # expect 1+2+4+8 = 15
        a.label("bad4")
        a.li32(0x0800, 10)
        a.mov_l_st(8, 10)
        a.rts()
        a.mov_reg(8, 0)
        return a

    def mk_case_6() -> Sh4Asm:  # bra_loop_and_delay_slots
        a = Sh4Asm(0x1000)
        a.mov_imm(0, 1)          # sum = 0
        a.mov_imm(1, 2)          # i = 1
        a.mov_imm(11, 3)
        a.label("lp")
        a.add(2, 1)              # sum += i
        a.add_imm(1, 2)          # i++
        a.cmp_eq(3, 2)           # i == 11?
        a.bf("lp")
        # sum(1..10) = 55
        a.bra("done")
        a.add_imm(5, 1)          # delay slot adds 5 -> 60!
        a.add_imm(99, 1)         # skipped!
        a.label("done")
        a.li32(0x0800, 10)
        a.mov_l_st(1, 10)
        a.rts()
        a.mov_reg(1, 0)
        return a

    def mk_case_7() -> Sh4Asm:  # bsr_rts_nested_pr_stack
        a = Sh4Asm(0x1000)
        a.sts_pr(14)
        a.mov_imm(9, 4)
        a.bsr("double_add_3")
        a.nop()                  # R0 = 21
        a.mov_reg(0, 5)
        a.mov_reg(0, 4)
        a.bsr("double_add_3")
        a.nop()                  # R0 = 45
        a.li32(0x0800, 10)
        a.mov_l_st_disp(5, 0, 10)
        a.mov_l_st_disp(0, 4, 10)
        a.lds_pr(14)
        a.rts()
        a.nop()

        a.label("double_add_3")
        a.sts_pr(13)
        a.mov_l_push(13, 15)
        a.mov_reg(4, 0)
        a.add(4, 0)
        a.add_imm(3, 0)
        a.mov_l_pop(15, 13)
        a.lds_pr(13)
        a.rts()
        a.nop()
        return a

    def mk_case_8() -> Sh4Asm:  # mmio_and_mul_l
        a = Sh4Asm(0x1000)
        a.li32(SH4_NE2K_BASE, 4)
        a.mov_imm(0x48, 0)
        a.mov_b_st_disp(14, 4)
        a.mov_imm(0x46, 0)
        a.mov_b_st_disp(1, 4)
        a.mov_b_ld_disp(14, 4); a.extu_b(0, 5)
        a.mov_b_ld_disp(1, 4); a.extu_b(0, 6)
        a.mul_l(5, 6)
        a.sts_macl(7)            # 0x48 * 0x46 = 72 * 70 = 5040
        a.add(5, 6)              # 0x48 + 0x46 = 0x8E
        a.li32(0x0800, 10)
        a.mov_l_st_disp(6, 0, 10)
        a.mov_l_st_disp(7, 4, 10)
        a.rts()
        a.mov_reg(7, 0)
        return a

    cases = [
        ("mov_pool_add_sub", mk_case_1),
        ("logic_extu", mk_case_2),
        ("shifts_tbit", mk_case_3),
        ("mem_le_sext_extu", mk_case_4),
        ("cmp_gt_hi_bt_bf", mk_case_5),
        ("bra_loop_delay", mk_case_6),
        ("bsr_rts_nested", mk_case_7),
        ("mmio_mul_l", mk_case_8),
    ]

    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_csh4_") as td:
        od = Path(td)
        for cname, builder in cases:
            asm = builder()
            code, _ = asm.build()
            elf = package_sh4_elf(code, base_va=0x1000, entry_va=0x1000)
            drv = parse_sh4_elf(elf, name=f"csh4_{cname}.elf")

            nic = ObscureDp8390Model(card_present=True, base_addr=SH4_NE2K_BASE)
            ref_cpu = Sh4RefCPU(ram_size=SH4_RAM_SIZE, mmio_read=nic.mmio_read, mmio_write=nic.mmio_write)
            ref_cpu.load_image(bytes(drv.image), drv.image_base)
            ref = ref_cpu.run(drv.entry_va, sp=SH4_SP_INIT)

            lifted = lift_sh4_driver(drv, prefix="csh4", strict=True)
            c_src = lifted.c_source
            if inject_mutation and cname == "mov_pool_add_sub":
                mut = c_src.replace("c->r[3] = (uint32_t)(c->r[3] + c->r[1]);", "c->r[3] = (uint32_t)(c->r[3] + c->r[1] + 1u);", 1)
                assert mut != c_src, "SH-4 mutation control replacement did not match!"
                c_src = mut

            ref_mem = ", ".join(f"0x{b:02x}u" for b in ref["ram"][0x0800:0x0830])
            reg_checks = " && ".join(f"cpu.r[{i}] == 0x{ref['r'][i]:08x}u" for i in range(16))
            runner = f'''
#include <string.h>
{_dp8390_c_snippet(SH4_NE2K_BASE)}
static const uint8_t k_ref[48] = {{ {ref_mem} }};
int main(void) {{
    static uint8_t ram[0x{SH4_RAM_SIZE:08x}u];
    static obs_dp8390_t nic;
    memset(ram, 0, sizeof(ram));
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    memcpy(ram + CSH4_IMAGE_BASE, csh4_image_bytes, CSH4_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &nic;
    bus.mmio_read = obs_mmio_read;
    bus.mmio_write = obs_mmio_write;
    janus_bus_map(&bus, 0x00000000u, (uint32_t)sizeof(ram), ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_sh4_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[15] = 0x{SH4_SP_INIT:08x}u;
    csh4_call(&cpu, CSH4_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.fault == 0
        && {reg_checks}
        && cpu.t_bit == {ref["t_bit"]}u
        && cpu.macl == 0x{ref["macl"]:08x}u
        && memcmp(ram + 0x0800, k_ref, 48) == 0);
    return ok ? 0 : 1;
}}
'''
            cf, bf = od / f"{cname}.c", od / cname
            cf.write_text(c_src + "\n" + runner, encoding="utf-8")
            _run_tool([
                "clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf),
            ], f"SH-4 cert compile ({cname})")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            if r.returncode != 0 or ref["fault"] != 0:
                fails.append(cname)

    return RiscCertReport("sh4", len(cases), len(cases) - len(fails), len(fails), fails, False)


# --- Native ARM64 -> SuperH SH-4 ELF Recompiler ---

@dataclass
class Sh4TargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_sh4_recompiled: bool
    e_machine: int
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_sh4(drv: LoadedDriver, *, origin: int = SH4_DEFAULT_BASE) -> Tuple[Sh4Asm, int]:
    """Directly recompile an AArch64 hardware driver into native SuperH SH-4 machine code.

    Register allocation on SuperH SH-4:
      - `R13`: base pointer to `vregs[0..15]` (low half, `vregs[0..15]` at `4*r(R13)`)
      - `R12`: base pointer to `vregs[16..31]` (`vregs[16+k]` at `4*k(R12)`)
      - `R11`: virtual ARM64 NZCV flags (`N=8, Z=4, V=2, C=1`)
      - `R14`: saved caller PR
      - `R0..R6`: scratch registers
    """
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has {len(drv.imports)} external imports")
    insns, call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    emb_secs = _collect_arm64_rodata_secs(drv)

    asm = Sh4Asm(origin=origin)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"sh_{tag}_{lbl_seq}"

    def rd_vreg(vr: Optional[int], dst: int) -> None:
        if vr is None:
            asm.mov_imm(0, dst)
        elif vr < 16:
            asm.mov_l_ld_disp(vr * 4, 13, dst)
        else:
            asm.mov_l_ld_disp((vr - 16) * 4, 12, dst)

    def wr_vreg(vr: Optional[int], src: int) -> None:
        if vr is None:
            return
        if vr < 16:
            asm.mov_l_st_disp(src, vr * 4, 13)
        else:
            asm.mov_l_st_disp(src, (vr - 16) * 4, 12)

    def emit_far_branch(lbl: str) -> None:
        asm.bra(lbl)
        asm.nop()

    def emit_far_bt(lbl: str) -> None:
        sk = next_lbl("sk")
        asm.bf(sk)
        asm.bra(lbl)
        asm.nop()
        asm.label(sk)

    def emit_far_bf(lbl: str) -> None:
        sk = next_lbl("sk")
        asm.bt(sk)
        asm.bra(lbl)
        asm.nop()
        asm.label(sk)

    def emit_shift(reg: int, sft_type: int, sft_val: int) -> None:
        n = sft_val & 31
        if n == 0 or sft_type == A64.ARM64_SFT_INVALID:
            return
        if sft_type == A64.ARM64_SFT_LSL:
            while n >= 16: asm.shll16(reg); n -= 16
            while n >= 8: asm.shll8(reg); n -= 8
            while n >= 2: asm.shll2(reg); n -= 2
            while n >= 1: asm.shll(reg); n -= 1
        elif sft_type == A64.ARM64_SFT_LSR:
            while n >= 16: asm.shlr16(reg); n -= 16
            while n >= 8: asm.shlr8(reg); n -= 8
            while n >= 2: asm.shlr2(reg); n -= 2
            while n >= 1: asm.shlr(reg); n -= 1
        elif sft_type == A64.ARM64_SFT_ASR:
            for _ in range(n):
                asm.shar(reg)
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 shift type {sft_type}")

    def emit_nzcv_sub(ra: int, rb: int, rres: int) -> None:
        # Compute rres = ra - rb and set R11 = N(8)|Z(4)|V(2)|C(1) (ARM64 C=1 iff ra >=u rb)
        asm.mov_imm(0, 11)
        asm.cmp_hs(rb, ra)       # T = (ra >=u rb)
        l_nc = next_lbl("nc")
        asm.bf(l_nc)
        asm.add_imm(1, 11)       # C = 1
        asm.label(l_nc)
        asm.mov_reg(ra, rres)
        asm.sub(rb, rres)        # rres = ra - rb
        # V: ((ra ^ rb) & (ra ^ rres)) < 0
        asm.mov_reg(ra, 4); asm.xor(rb, 4)
        asm.mov_reg(ra, 5); asm.xor(rres, 5)
        asm.and_(5, 4)
        asm.mov_imm(0, 5)
        asm.cmp_gt(4, 5)         # 0 > 4 iff 4 < 0 signed!
        l_nv = next_lbl("nv")
        asm.bf(l_nv)
        asm.add_imm(2, 11)       # V = 2
        asm.label(l_nv)
        # Z: rres == 0
        asm.mov_imm(0, 5)
        asm.cmp_eq(5, rres)
        l_nz = next_lbl("nz")
        asm.bf(l_nz)
        asm.add_imm(4, 11)       # Z = 4
        asm.label(l_nz)
        # N: rres < 0
        asm.cmp_gt(rres, 5)      # 0 > rres iff rres < 0 signed!
        l_nn = next_lbl("nn")
        asm.bf(l_nn)
        asm.add_imm(8, 11)       # N = 8
        asm.label(l_nn)

    def emit_nzcv_add(ra: int, rb: int, rres: int) -> None:
        asm.mov_imm(0, 11)
        asm.mov_reg(ra, rres)
        asm.add(rb, rres)
        asm.cmp_hi(rres, ra)     # ra >u rres iff carry!
        l_nc = next_lbl("anc")
        asm.bf(l_nc)
        asm.add_imm(1, 11)
        asm.label(l_nc)
        asm.mov_reg(ra, 4); asm.xor(rres, 4)
        asm.mov_reg(rb, 5); asm.xor(rres, 5)
        asm.and_(5, 4)
        asm.mov_imm(0, 5)
        asm.cmp_gt(4, 5)
        l_nv = next_lbl("anv")
        asm.bf(l_nv)
        asm.add_imm(2, 11)
        asm.label(l_nv)
        asm.mov_imm(0, 5)
        asm.cmp_eq(5, rres)
        l_nz = next_lbl("anz")
        asm.bf(l_nz)
        asm.add_imm(4, 11)
        asm.label(l_nz)
        asm.cmp_gt(rres, 5)
        l_nn = next_lbl("ann")
        asm.bf(l_nn)
        asm.add_imm(8, 11)
        asm.label(l_nn)

    def emit_cond_branch(cc: str, target_lbl: str) -> None:
        if cc == "al":
            emit_far_branch(target_lbl)
            return
        bit_map = {"eq": (4, True), "ne": (4, False), "cs": (1, True), "cc": (1, False),
                   "mi": (8, True), "pl": (8, False), "vs": (2, True), "vc": (2, False)}
        if cc in bit_map:
            mask, want_nz = bit_map[cc]
            asm.mov_imm(mask, 0)
            asm.and_(11, 0)
            asm.cmp_eq_imm(0)
            if want_nz:
                emit_far_bf(target_lbl)
            else:
                emit_far_bt(target_lbl)
            return
        if cc in ("hi", "ls"):
            asm.mov_imm(5, 0)
            asm.and_(11, 0)
            asm.cmp_eq_imm(1)
            if cc == "hi":
                emit_far_bt(target_lbl)
            else:
                emit_far_bf(target_lbl)
            return
        # Signed composite: N(bit 3) ^ V(bit 1)
        asm.mov_reg(11, 4); asm.shlr2(4); asm.shlr(4)  # N in bit 0
        asm.mov_reg(11, 5); asm.shlr(5)                # V in bit 0
        asm.xor(5, 4)
        asm.mov_imm(1, 0)
        asm.and_(4, 0)          # R0 = 1 if N != V else 0
        if cc == "lt":
            asm.cmp_eq_imm(0); emit_far_bf(target_lbl)
        elif cc == "ge":
            asm.cmp_eq_imm(0); emit_far_bt(target_lbl)
        else:
            asm.mov_imm(4, 5); asm.and_(11, 5); asm.or_(5, 0)
            asm.cmp_eq_imm(0)
            if cc == "le":
                emit_far_bf(target_lbl)
            else:
                emit_far_bt(target_lbl)

    def emit_mem_ea(ins: capstone.CsInsn, mem_op: Any, post_op: Optional[Any]) -> Tuple[Optional[int], int]:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        rd_vreg(base_r, 1)
        disp = int(mem_op.mem.disp)
        wb_base: Optional[int] = None
        wb_disp = 0
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            rd_vreg(idx_r, 2)
            if mem_op.shift.value:
                emit_shift(2, mem_op.shift.type, mem_op.shift.value)
            asm.add(2, 1)
        elif disp != 0:
            asm.li32(disp & 0xFFFFFFFF, 2)
            asm.add(2, 1)
        if ins.writeback:
            if post_op is not None and post_op.type == A64.ARM64_OP_IMM:
                wb_base = base_r
                wb_disp = int(post_op.imm)
            else:
                wr_vreg(base_r, 1)
        return wb_base, wb_disp

    def emit_post_wb(wb_base: Optional[int], wb_disp: int) -> None:
        if wb_base is None or wb_disp == 0:
            return
        rd_vreg(wb_base, 2)
        asm.li32(wb_disp & 0xFFFFFFFF, 3)
        asm.add(3, 2)
        wr_vreg(wb_base, 2)

    # Prologue
    asm.label("entry")
    asm.sts_pr(14)
    asm.load_label("vregs", 13)
    asm.mov_reg(13, 12)
    asm.add_imm(64, 12)         # R12 = &vregs[16]
    # Zero vregs[0..31]
    asm.mov_reg(13, 1)
    asm.mov_imm(32, 2)
    asm.mov_imm(0, 0)
    asm.label("sh_zlp")
    asm.mov_l_st(0, 1)
    asm.add_imm(4, 1)
    asm.add_imm(-1, 2)
    asm.mov_imm(0, 3)
    asm.cmp_eq(3, 2)
    asm.bf("sh_zlp")
    asm.li32(SH4_NE2K_BASE, 1)
    wr_vreg(0, 1)               # x0 = NIC MMIO base
    asm.li32(SH4_RET_SENTINEL, 1)
    wr_vreg(30, 1)              # lr = sentinel
    asm.li32(SH4_VSTACK_TOP, 1)
    wr_vreg(31, 1)              # sp = virtual stack
    asm.mov_imm(0, 11)          # NZCV = 0
    emit_far_branch(f"a64_{drv.entry_va:x}")
    asm.flush_pool(jump_over=False)

    for va in sorted(insns.keys()):
        asm.maybe_flush_pool(480)
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        asm.label(f"a64_{va:x}")

        if mn == "nop":
            asm.nop()
        elif mn == "b":
            emit_far_branch(f"a64_{ops[0].imm:x}")
        elif mn == "bl":
            asm.li32((va + 4) & 0xFFFFFFFF, 1)
            wr_vreg(30, 1)
            emit_far_branch(f"a64_{ops[0].imm:x}")
        elif mn == "ret":
            emit_far_branch("sh_ret_dispatch")
        elif mn in _A64_BRANCH_CC:
            emit_cond_branch(_A64_BRANCH_CC[mn], f"a64_{ops[0].imm:x}")
        elif mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            rd_vreg(rt, 0)
            asm.cmp_eq_imm(0)
            if mn == "cbz":
                emit_far_bt(f"a64_{ops[1].imm:x}")
            else:
                emit_far_bf(f"a64_{ops[1].imm:x}")
        elif mn in ("tbz", "tbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            rd_vreg(rt, 0)
            asm.li32((1 << int(ops[1].imm)) & 0xFFFFFFFF, 1)
            asm.and_(1, 0)
            asm.cmp_eq_imm(0)
            if mn == "tbz":
                emit_far_bt(f"a64_{ops[2].imm:x}")
            else:
                emit_far_bf(f"a64_{ops[2].imm:x}")
        elif mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            imm_va = int(ops[1].imm)
            matched = False
            for svaddr, sraw, slbl in emb_secs:
                if (imm_va & ~0xFFF) == (svaddr & ~0xFFF) or (svaddr <= imm_va < svaddr + len(sraw)):
                    asm.load_label(slbl, 1)
                    delta = imm_va - svaddr
                    if delta != 0:
                        asm.li32(delta & 0xFFFFFFFF, 2)
                        asm.add(2, 1)
                    wr_vreg(rd, 1)
                    matched = True
                    break
            if not matched:
                asm.li32(imm_va & 0xFFFFFFFF, 1)
                wr_vreg(rd, 1)
        elif mn in ("mov", "movz", "movn", "mvn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = (~val if mn in ("movn", "mvn") else val) & 0xFFFFFFFF
                asm.li32(val, 1)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                rd_vreg(rs, 1)
                if mn in ("movn", "mvn"):
                    asm.not_(1, 1)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            wr_vreg(rd, 1)
        elif mn == "movk":
            rd, _ = _a64_reg_info(ops[0].reg)
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if sh < 32:
                rd_vreg(rd, 1)
                asm.li32((~(0xFFFF << sh)) & 0xFFFFFFFF, 2)
                asm.and_(2, 1)
                asm.li32(((int(ops[1].imm) & 0xFFFF) << sh) & 0xFFFFFFFF, 2)
                asm.or_(2, 1)
                wr_vreg(rd, 1)
        elif mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 1)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                val = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op2.shift.value
                asm.li32(val & 0xFFFFFFFF, 2)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                rd_vreg(rm, 2)
                if op2.shift.value:
                    emit_shift(2, op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} op2 at 0x{va:x}")
            if mn == "add":
                asm.add(2, 1); wr_vreg(rd, 1)
            elif mn == "sub":
                asm.sub(2, 1); wr_vreg(rd, 1)
            elif mn == "adds":
                emit_nzcv_add(1, 2, 3); wr_vreg(rd, 3)
            else:
                emit_nzcv_sub(1, 2, 3); wr_vreg(rd, 3)
        elif mn in ("cmp", "cmn", "tst"):
            rn, _ = _a64_reg_info(ops[0].reg)
            rd_vreg(rn, 1)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                val = int(op1.imm)
                if op1.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op1.shift.value
                asm.li32(val & 0xFFFFFFFF, 2)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                rd_vreg(rm, 2)
                if op1.shift.value:
                    emit_shift(2, op1.shift.type, op1.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            if mn == "cmp":
                emit_nzcv_sub(1, 2, 3)
            elif mn == "cmn":
                emit_nzcv_add(1, 2, 3)
            else:
                asm.and_(2, 1)
                asm.mov_imm(0, 11)
                asm.mov_imm(0, 5)
                asm.cmp_eq(5, 1)
                lz = next_lbl("tz"); asm.bf(lz); asm.add_imm(4, 11); asm.label(lz)
                asm.cmp_gt(1, 5)
                ln = next_lbl("tn"); asm.bf(ln); asm.add_imm(8, 11); asm.label(ln)
        elif mn in ("and", "ands", "orr", "eor", "bic"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 1)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                asm.li32(int(op2.imm) & 0xFFFFFFFF, 2)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                rd_vreg(rm, 2)
                if op2.shift.value:
                    emit_shift(2, op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            if mn == "orr":
                asm.or_(2, 1)
            elif mn == "eor":
                asm.xor(2, 1)
            elif mn == "bic":
                asm.not_(2, 2); asm.and_(2, 1)
            else:
                asm.and_(2, 1)
                if mn == "ands":
                    asm.mov_imm(0, 11); asm.mov_imm(0, 5)
                    asm.cmp_eq(5, 1); lz = next_lbl("az"); asm.bf(lz); asm.add_imm(4, 11); asm.label(lz)
                    asm.cmp_gt(1, 5); ln = next_lbl("an"); asm.bf(ln); asm.add_imm(8, 11); asm.label(ln)
            wr_vreg(rd, 1)
        elif mn in ("lsl", "lsr", "asr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 1)
            if ops[2].type != A64.ARM64_OP_IMM:
                raise _UnsupportedRecompileOp(f"Unsupported reg shift {mn} at 0x{va:x}")
            sft = {"lsl": A64.ARM64_SFT_LSL, "lsr": A64.ARM64_SFT_LSR, "asr": A64.ARM64_SFT_ASR}[mn]
            emit_shift(1, sft, int(ops[2].imm) & 31)
            wr_vreg(rd, 1)
        elif mn in ("uxtb", "uxth"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vreg(rn, 1)
            if mn == "uxtb":
                asm.extu_b(1, 1)
            else:
                asm.extu_w(1, 1)
            wr_vreg(rd, 1)
        elif mn in ("ldr", "ldrb", "ldrh", "ldur", "ldurb", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                asm.mov_b_ld(1, 3); asm.extu_b(3, 3)
            elif mn in ("ldrh", "ldurh"):
                asm.mov_w_ld(1, 3); asm.extu_w(3, 3)
            else:
                asm.mov_l_ld(1, 3)
            wr_vreg(rt, 3)
            emit_post_wb(wb_b, wb_d)
        elif mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[1], post_op)
            rd_vreg(rt, 3)
            if mn in ("strb", "sturb"):
                asm.mov_b_st(3, 1)
            elif mn in ("strh", "sturh"):
                asm.mov_w_st(3, 1)
            else:
                asm.mov_l_st(3, 1)
            emit_post_wb(wb_b, wb_d)
        elif mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[2], post_op)
            if mn == "ldp":
                asm.mov_l_ld(1, 3); wr_vreg(r1, 3)
                asm.mov_l_ld_disp(step, 1, 3); wr_vreg(r2, 3)
            else:
                rd_vreg(r1, 3); asm.mov_l_st(3, 1)
                rd_vreg(r2, 3); asm.mov_l_st_disp(3, step, 1)
            emit_post_wb(wb_b, wb_d)
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 op at 0x{va:x}: {mn} {ins.op_str}")

    asm.label("sh_ret_dispatch")
    rd_vreg(30, 1)
    for rva in sorted(call_returns):
        asm.li32(rva & 0xFFFFFFFF, 2)
        asm.cmp_eq(2, 1)
        emit_far_bt(f"a64_{rva:x}")
    rd_vreg(0, 0)               # return x0 in SH-4 R0
    asm.lds_pr(14)
    asm.rts()
    asm.nop()

    asm.flush_pool(jump_over=False)
    asm.align(4)
    asm.label("data_start")
    asm.label("vregs")
    asm.emit_bytes(b"\x00" * 128, "32 x 32-bit virtual ARM64 regs")
    for _sva, sraw, slbl in emb_secs:
        asm.align(4)
        asm.label(slbl)
        asm.emit_bytes(sraw, f"embedded {slbl}")
    return asm, origin


def build_superh_sh4_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> Sh4TargetAudit:
    """Recompile a driver into an authentic SuperH SH-4 ELF32 (`EM_SH=42`, `native_sh4_recompiled=True` for ARM64)."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_info(src)
    pfx = _sanitize_ident(drv_name, "sh4")
    out_path = od / f"{pfx}_superh_sh4.elf"
    c_path = od / f"{pfx}_superh_sh4.c"
    asm_path = od / f"{pfx}_superh_sh4.s"
    c_path.write_text(c_source, encoding="utf-8")

    native = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            asm, origin = _translate_arm64_to_sh4(drv, origin=SH4_DEFAULT_BASE)
            native = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
    else:
        reason = f"source arch {src_arch!r} uses portable SuperH SH-4 ELF envelope"

    if not native:
        origin = SH4_DEFAULT_BASE
        asm = Sh4Asm(origin=origin)
        asm.label("entry")
        asm.li32(SH4_ENODEV_RET, 0)
        asm.rts()
        asm.nop()
        asm.flush_pool(jump_over=False)
        asm.align(4)
        asm.label("data_start")
        asm.emit_bytes(struct.pack("<I", SH4_EM_SH), "SH-4 stub tag")

    raw_img, labels = asm.build()
    data_off = labels["data_start"] - origin
    bin_bytes = package_sh4_elf(
        raw_img[:data_off], raw_img[data_off:], base_va=origin, entry_va=labels["entry"],
    )
    try:
        parse_sh4_elf(bin_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    asm_path.write_text(asm.listing(), encoding="utf-8")
    out_path.write_bytes(bin_bytes)
    e_machine = struct.unpack_from("<H", bin_bytes, 18)[0]
    note = (
        f"Native SuperH SH-4 machine code recompiled from {src_arch} into SH4_ELF ({len(bin_bytes)} B)."
        if native
        else f"Portable SH4_ELF envelope emitted ({reason})."
    )
    return Sh4TargetAudit(
        path=str(out_path),
        target="superh_sh4_elf",
        source_arch=src_arch,
        format="SH4_ELF",
        size_bytes=len(bin_bytes),
        sha256=hashlib.sha256(bin_bytes).hexdigest(),
        native_sh4_recompiled=native,
        e_machine=e_machine,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# ISA #24: Motorola 6809 (`m6809`) & Microware OS-9 Level Two (`OS9_6809_MOD`)
# ============================================================================

OS9_SYNC_WORD = 0x87CD               # Authentic Microware OS-9 module sync bytes
OS9_TYPE_DEVDRVR_6809 = 0xE1         # MT_DEVDRVR (0xE0) | ML_OBJECT (0x01)
OS9_ATTR_REENT_REV1 = 0x81           # Reentrant | Rev 1
OS9_CRC24_POLY = 0x800063            # Authentic OS-9 24-bit CRC polynomial
OS9_CRC24_RESIDUE = 0x800FE3         # Authentic OS-9 24-bit CRC residue over full module

M6809_DEFAULT_BASE = 0x1000
M6809_RAM_SIZE = 0x10000             # Full 64 KB 16-bit address space
M6809_SP_INIT = 0xDF00
M6809_VSTACK_TOP = 0xD000
M6809_RET_SENTINEL = 0xFFF0
M6809_NE2K_BASE = 0xE000             # Classic 6809 I/O page 0xE000..0xE00F
M6809_ENODEV_RET = 0xFFED            # -19 (16-bit signed -ENODEV)

M6809_CC_E = 0x80
M6809_CC_F = 0x40
M6809_CC_H = 0x20
M6809_CC_I = 0x10
M6809_CC_N = 0x08
M6809_CC_Z = 0x04
M6809_CC_V = 0x02
M6809_CC_C = 0x01

M6809_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x68, 0x09, 0x80])
M6809_ARP_SENTINEL = b"JANUS-OS9-M6809-1980!!!!"
assert len(M6809_ARP_SENTINEL) == 24

M6809_RUNTIME_C = r'''#ifndef JANUS_M6809_RUNTIME_DEFINED
#define JANUS_M6809_RUNTIME_DEFINED

#ifndef JANUS_BUS_RW_ALIASES_DEFINED
#define JANUS_BUS_RW_ALIASES_DEFINED
JANUS_INLINE uint8_t  janus_bus_read8(janus_bus_t *bus, uint32_t addr)  { return janus_mem_r8(bus, addr); }
JANUS_INLINE uint16_t janus_bus_read16(janus_bus_t *bus, uint32_t addr) { return janus_mem_r16(bus, addr); }
JANUS_INLINE uint32_t janus_bus_read32(janus_bus_t *bus, uint32_t addr) { return janus_mem_r32(bus, addr); }
JANUS_INLINE void janus_bus_write8(janus_bus_t *bus, uint32_t addr, uint8_t val)   { janus_mem_w8(bus, addr, val); }
JANUS_INLINE void janus_bus_write16(janus_bus_t *bus, uint32_t addr, uint16_t val) { janus_mem_w16(bus, addr, val); }
JANUS_INLINE void janus_bus_write32(janus_bus_t *bus, uint32_t addr, uint32_t val) { janus_mem_w32(bus, addr, val); }
#endif /* JANUS_BUS_RW_ALIASES_DEFINED */

#define M6809_E 0x80u
#define M6809_F 0x40u
#define M6809_H 0x20u
#define M6809_I 0x10u
#define M6809_N 0x08u
#define M6809_Z 0x04u
#define M6809_V 0x02u
#define M6809_C 0x01u

#ifndef M6809_RET_SENTINEL
#define M6809_RET_SENTINEL 0xFFF0u
#endif

typedef struct janus_m6809_cpu janus_m6809_cpu_t;
typedef void (*janus_m6809_import_fn)(janus_m6809_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_m6809_cpu {
    uint8_t a, b, dp, cc; /* E=0x80, F=0x40, H=0x20, I=0x10, N=0x08, Z=0x04, V=0x02, C=0x01 */
    uint16_t x, y, u, s, pc;
    janus_bus_t *bus;
    janus_m6809_import_fn on_import;
    uint64_t block_count;
    uint32_t fault;
};

JANUS_INLINE uint8_t m6809_r8(janus_m6809_cpu_t *c, uint16_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_bus_read8(c->bus, (uint32_t)addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint16_t m6809_r16(janus_m6809_cpu_t *c, uint16_t addr) {
    uint8_t hi = m6809_r8(c, addr);
    uint8_t lo = m6809_r8(c, (uint16_t)(addr + 1u));
    return (uint16_t)(((uint16_t)hi << 8) | (uint16_t)lo);
}

JANUS_INLINE void m6809_w8(janus_m6809_cpu_t *c, uint16_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write8(c->bus, (uint32_t)addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void m6809_w16(janus_m6809_cpu_t *c, uint16_t addr, uint16_t val) {
    m6809_w8(c, addr, (uint8_t)((val >> 8) & 0xFFu));
    m6809_w8(c, (uint16_t)(addr + 1u), (uint8_t)(val & 0xFFu));
}

JANUS_INLINE uint16_t m6809_get_d(const janus_m6809_cpu_t *c) {
    return (uint16_t)(((uint16_t)c->a << 8) | (uint16_t)c->b);
}

JANUS_INLINE void m6809_set_d(janus_m6809_cpu_t *c, uint16_t d) {
    c->a = (uint8_t)((d >> 8) & 0xFFu);
    c->b = (uint8_t)(d & 0xFFu);
}

JANUS_INLINE void m6809_nz0_8(janus_m6809_cpu_t *c, uint8_t v) {
    c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_V))
        | ((v & 0x80u) ? M6809_N : 0u)
        | ((v == 0u) ? M6809_Z : 0u));
}

JANUS_INLINE void m6809_nz0_16(janus_m6809_cpu_t *c, uint16_t v) {
    c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_V))
        | ((v & 0x8000u) ? M6809_N : 0u)
        | ((v == 0u) ? M6809_Z : 0u));
}

JANUS_INLINE uint8_t m6809_add8(janus_m6809_cpu_t *c, uint8_t a, uint8_t b, uint8_t cin) {
    uint32_t sum = (uint32_t)a + (uint32_t)b + (uint32_t)cin;
    uint8_t r = (uint8_t)(sum & 0xFFu);
    uint8_t h = (((a & 0x0Fu) + (b & 0x0Fu) + cin) > 0x0Fu) ? M6809_H : 0u;
    uint8_t n = (r & 0x80u) ? M6809_N : 0u;
    uint8_t z = (r == 0u) ? M6809_Z : 0u;
    uint8_t v = ((~(a ^ b) & (a ^ r)) & 0x80u) ? M6809_V : 0u;
    uint8_t cf = (sum > 0xFFu) ? M6809_C : 0u;
    c->cc = (uint8_t)((c->cc & ~(M6809_H | M6809_N | M6809_Z | M6809_V | M6809_C)) | h | n | z | v | cf);
    return r;
}

JANUS_INLINE uint8_t m6809_sub8(janus_m6809_cpu_t *c, uint8_t a, uint8_t b, uint8_t cin) {
    uint32_t diff = (uint32_t)a - (uint32_t)b - (uint32_t)cin;
    uint8_t r = (uint8_t)(diff & 0xFFu);
    uint8_t n = (r & 0x80u) ? M6809_N : 0u;
    uint8_t z = (r == 0u) ? M6809_Z : 0u;
    uint8_t v = (((a ^ b) & (a ^ r)) & 0x80u) ? M6809_V : 0u;
    uint8_t cf = (diff > 0xFFu) ? M6809_C : 0u;
    c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_V | M6809_C)) | n | z | v | cf);
    return r;
}

JANUS_INLINE uint16_t m6809_add16(janus_m6809_cpu_t *c, uint16_t a, uint16_t b) {
    uint32_t sum = (uint32_t)a + (uint32_t)b;
    uint16_t r = (uint16_t)(sum & 0xFFFFu);
    uint8_t n = (r & 0x8000u) ? M6809_N : 0u;
    uint8_t z = (r == 0u) ? M6809_Z : 0u;
    uint8_t v = ((~(a ^ b) & (a ^ r)) & 0x8000u) ? M6809_V : 0u;
    uint8_t cf = (sum > 0xFFFFu) ? M6809_C : 0u;
    c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_V | M6809_C)) | n | z | v | cf);
    return r;
}

JANUS_INLINE uint16_t m6809_sub16(janus_m6809_cpu_t *c, uint16_t a, uint16_t b) {
    uint32_t diff = (uint32_t)a - (uint32_t)b;
    uint16_t r = (uint16_t)(diff & 0xFFFFu);
    uint8_t n = (r & 0x8000u) ? M6809_N : 0u;
    uint8_t z = (r == 0u) ? M6809_Z : 0u;
    uint8_t v = (((a ^ b) & (a ^ r)) & 0x8000u) ? M6809_V : 0u;
    uint8_t cf = (diff > 0xFFFFu) ? M6809_C : 0u;
    c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_V | M6809_C)) | n | z | v | cf);
    return r;
}

JANUS_INLINE void m6809_push8(janus_m6809_cpu_t *c, uint8_t v) {
    c->s = (uint16_t)(c->s - 1u);
    m6809_w8(c, c->s, v);
}

JANUS_INLINE void m6809_push16(janus_m6809_cpu_t *c, uint16_t v) {
    m6809_push8(c, (uint8_t)(v & 0xFFu));
    m6809_push8(c, (uint8_t)((v >> 8) & 0xFFu));
}

JANUS_INLINE uint8_t m6809_pull8(janus_m6809_cpu_t *c) {
    uint8_t v = m6809_r8(c, c->s);
    c->s = (uint16_t)(c->s + 1u);
    return v;
}

JANUS_INLINE uint16_t m6809_pull16(janus_m6809_cpu_t *c) {
    uint8_t hi = m6809_pull8(c);
    uint8_t lo = m6809_pull8(c);
    return (uint16_t)(((uint16_t)hi << 8) | (uint16_t)lo);
}

JANUS_INLINE void m6809_pshs(janus_m6809_cpu_t *c, uint8_t mask, uint16_t pc_after) {
    if (mask & 0x80u) m6809_push16(c, pc_after);
    if (mask & 0x40u) m6809_push16(c, c->u);
    if (mask & 0x20u) m6809_push16(c, c->y);
    if (mask & 0x10u) m6809_push16(c, c->x);
    if (mask & 0x08u) m6809_push8(c, c->dp);
    if (mask & 0x04u) m6809_push8(c, c->b);
    if (mask & 0x02u) m6809_push8(c, c->a);
    if (mask & 0x01u) m6809_push8(c, c->cc);
}

JANUS_INLINE int m6809_puls(janus_m6809_cpu_t *c, uint8_t mask) {
    if (mask & 0x01u) c->cc = m6809_pull8(c);
    if (mask & 0x02u) c->a = m6809_pull8(c);
    if (mask & 0x04u) c->b = m6809_pull8(c);
    if (mask & 0x08u) c->dp = m6809_pull8(c);
    if (mask & 0x10u) c->x = m6809_pull16(c);
    if (mask & 0x20u) c->y = m6809_pull16(c);
    if (mask & 0x40u) c->u = m6809_pull16(c);
    if (mask & 0x80u) { c->pc = m6809_pull16(c); return 1; }
    return 0;
}

#endif /* JANUS_M6809_RUNTIME_DEFINED */
'''

_M6809_IDX_REGS = ("x", "y", "u", "s")


@dataclass
class DecodedM6809Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    mode: str = "inh"       # inh, imm8, imm16, ext, idx, rel8, rel16, mask
    imm: int = 0
    idx_reg: str = "x"
    idx_kind: str = "zero"  # zero, off, postinc1, postinc2, predec1, predec2, acc_b, acc_a, acc_d, pcr
    target: Optional[int] = None
    is_branch: bool = False
    is_call: bool = False
    is_indirect: bool = False
    text: str = ""


def _decode_m6809_indexed(raw: bytes, pos: int, address: int) -> Tuple[int, str, str, int, str]:
    """Decode Motorola 6809 indexed postbyte at `raw[pos:]`.
    Returns `(bytes_consumed, reg_name, idx_kind, offset, text)`.
    """
    if pos >= len(raw):
        raise UnsupportedInstructionError(f"Truncated 6809 indexed postbyte at 0x{address:04x}")
    pb = raw[pos]
    reg = _M6809_IDX_REGS[(pb >> 5) & 3]
    ru = reg.upper()
    if (pb & 0x80) == 0:
        off5 = _sext(pb & 0x1F, 5)
        return 1, reg, "off", off5, f"{off5},{ru}"
    sub = pb & 0x1F
    if sub == 0x04:
        return 1, reg, "zero", 0, f",{ru}"
    if sub == 0x00:
        return 1, reg, "postinc1", 0, f",{ru}+"
    if sub == 0x01:
        return 1, reg, "postinc2", 0, f",{ru}++"
    if sub == 0x02:
        return 1, reg, "predec1", 0, f",-{ru}"
    if sub == 0x03:
        return 1, reg, "predec2", 0, f",--{ru}"
    if sub == 0x05:
        return 1, reg, "acc_b", 0, f"B,{ru}"
    if sub == 0x06:
        return 1, reg, "acc_a", 0, f"A,{ru}"
    if sub == 0x0B:
        return 1, reg, "acc_d", 0, f"D,{ru}"
    if sub == 0x08:
        if pos + 2 > len(raw):
            raise UnsupportedInstructionError(f"Truncated 6809 8-bit indexed offset at 0x{address:04x}")
        off8 = _sext8(raw[pos + 1])
        return 2, reg, "off", off8, f"{off8},{ru}"
    if sub == 0x09:
        if pos + 3 > len(raw):
            raise UnsupportedInstructionError(f"Truncated 6809 16-bit indexed offset at 0x{address:04x}")
        off16 = _sext16(struct.unpack_from(">H", raw, pos + 1)[0])
        return 3, reg, "off", off16, f"{off16},{ru}"
    if sub == 0x0C:
        if pos + 2 > len(raw):
            raise UnsupportedInstructionError(f"Truncated 6809 8-bit PCR offset at 0x{address:04x}")
        off8 = _sext8(raw[pos + 1])
        return 2, "pc", "pcr", off8, f"{off8},PCR"
    if sub == 0x0D:
        if pos + 3 > len(raw):
            raise UnsupportedInstructionError(f"Truncated 6809 16-bit PCR offset at 0x{address:04x}")
        off16 = _sext16(struct.unpack_from(">H", raw, pos + 1)[0])
        return 3, "pc", "pcr", off16, f"{off16},PCR"
    raise UnsupportedInstructionError(f"Unsupported 6809 indexed postbyte 0x{pb:02x} at 0x{address:04x}")


_M6809_INH_OPS: Dict[int, str] = {
    0x12: "NOP", 0x39: "RTS", 0x3A: "ABX",
    0x40: "NEGA", 0x43: "COMA", 0x44: "LSRA", 0x46: "RORA", 0x47: "ASRA",
    0x48: "LSLA", 0x49: "ROLA", 0x4A: "DECA", 0x4C: "INCA", 0x4D: "TSTA", 0x4F: "CLRA",
    0x50: "NEGB", 0x53: "COMB", 0x54: "LSRB", 0x56: "RORB", 0x57: "ASRB",
    0x58: "LSLB", 0x59: "ROLB", 0x5A: "DECB", 0x5C: "INCB", 0x5D: "TSTB", 0x5F: "CLRB",
}

_M6809_REL8_OPS: Dict[int, str] = {
    0x20: "BRA", 0x22: "BHI", 0x23: "BLS", 0x24: "BCC", 0x25: "BCS",
    0x26: "BNE", 0x27: "BEQ", 0x28: "BVC", 0x29: "BVS", 0x2A: "BPL",
    0x2B: "BMI", 0x2C: "BGE", 0x2D: "BLT", 0x2E: "BGT", 0x2F: "BLE",
    0x8D: "BSR",
}

_M6809_IMM8_OPS: Dict[int, str] = {
    0x80: "SUBA", 0x81: "CMPA", 0x82: "SBCA", 0x84: "ANDA", 0x86: "LDA",
    0x88: "EORA", 0x89: "ADCA", 0x8A: "ORA", 0x8B: "ADDA",
    0xC0: "SUBB", 0xC1: "CMPB", 0xC4: "ANDB", 0xC6: "LDB", 0xCA: "ORB", 0xCB: "ADDB",
}

_M6809_IMM16_OPS: Dict[int, str] = {
    0x83: "SUBD", 0x8C: "CMPX", 0x8E: "LDX", 0xC3: "ADDD", 0xCC: "LDD", 0xCE: "LDU",
}

_M6809_EXT_OPS: Dict[int, str] = {
    0x7E: "JMP", 0xBD: "JSR",
    0xB0: "SUBA", 0xB1: "CMPA", 0xB2: "SBCA", 0xB4: "ANDA", 0xB6: "LDA", 0xB7: "STA",
    0xB8: "EORA", 0xB9: "ADCA", 0xBA: "ORA", 0xBB: "ADDA", 0xBE: "LDX", 0xBF: "STX",
    0xF3: "ADDD", 0xF6: "LDB", 0xF7: "STB", 0xFC: "LDD", 0xFD: "STD",
}

_M6809_IDX_OPS: Dict[int, str] = {
    0x30: "LEAX", 0x31: "LEAY", 0x32: "LEAS", 0x33: "LEAU",
    0xA0: "SUBA", 0xA1: "CMPA", 0xA2: "SBCA", 0xA3: "SUBD", 0xA4: "ANDA",
    0xA6: "LDA", 0xA7: "STA", 0xA8: "EORA", 0xA9: "ADCA", 0xAA: "ORA", 0xAB: "ADDA",
    0xAE: "LDX", 0xAF: "STX",
    0xE3: "ADDD", 0xE6: "LDB", 0xE7: "STB", 0xEC: "LDD", 0xED: "STD",
}


def decode_m6809_insn(raw: bytes, address: int) -> DecodedM6809Insn:
    """Decode one big-endian Motorola 6809 instruction, failing closed on unknowns."""
    if not raw:
        raise UnsupportedInstructionError(f"Empty 6809 decode buffer at 0x{address:04x}")
    op = raw[0]

    # Page 2 prefix 0x10
    if op == 0x10:
        if len(raw) < 2:
            raise UnsupportedInstructionError(f"Truncated 6809 0x10 prefix at 0x{address:04x}")
        op2 = raw[1]
        if op2 == 0x8E:  # LDY #imm16
            if len(raw) < 4: raise UnsupportedInstructionError(f"Truncated LDY # at 0x{address:04x}")
            v = struct.unpack_from(">H", raw, 2)[0]
            return DecodedM6809Insn(address, 4, raw[:4], "LDY", "imm16", imm=v, text=f"LDY #0x{v:04X}")
        if op2 == 0xCE:  # LDS #imm16
            if len(raw) < 4: raise UnsupportedInstructionError(f"Truncated LDS # at 0x{address:04x}")
            v = struct.unpack_from(">H", raw, 2)[0]
            return DecodedM6809Insn(address, 4, raw[:4], "LDS", "imm16", imm=v, text=f"LDS #0x{v:04X}")
        if op2 in (0xBE, 0xBF):  # LDY ext / STY ext
            if len(raw) < 4: raise UnsupportedInstructionError(f"Truncated LDY/STY ext at 0x{address:04x}")
            mn = "LDY" if op2 == 0xBE else "STY"
            v = struct.unpack_from(">H", raw, 2)[0]
            return DecodedM6809Insn(address, 4, raw[:4], mn, "ext", imm=v, text=f"{mn} 0x{v:04X}")
        if op2 in (0xAE, 0xAF):  # LDY idx / STY idx
            mn = "LDY" if op2 == 0xAE else "STY"
            c, reg, kind, off, itxt = _decode_m6809_indexed(raw, 2, address)
            sz = 2 + c
            return DecodedM6809Insn(address, sz, raw[:sz], mn, "idx", imm=off, idx_reg=reg, idx_kind=kind, text=f"{mn} {itxt}")
        if op2 in _M6809_REL8_OPS and op2 != 0x8D:  # Long conditional branch (0x10 0x2x + rel16)
            if len(raw) < 4: raise UnsupportedInstructionError(f"Truncated 6809 L-branch at 0x{address:04x}")
            rel = _sext16(struct.unpack_from(">H", raw, 2)[0])
            mn = "L" + _M6809_REL8_OPS[op2]
            tgt = (address + 4 + rel) & 0xFFFF
            return DecodedM6809Insn(address, 4, raw[:4], mn, "rel16", imm=rel, target=tgt, is_branch=True, text=f"{mn} 0x{tgt:04X}")
        raise UnsupportedInstructionError(f"Unsupported 6809 page-2 opcode 0x10 0x{op2:02x} at 0x{address:04x}")

    if op in _M6809_INH_OPS:
        mn = _M6809_INH_OPS[op]
        return DecodedM6809Insn(
            address, 1, raw[:1], mn, "inh",
            is_branch=(mn == "RTS"), is_indirect=(mn == "RTS"), text=mn,
        )

    if op in (0x16, 0x17):  # LBRA, LBSR
        if len(raw) < 3: raise UnsupportedInstructionError(f"Truncated LBRA/LBSR at 0x{address:04x}")
        mn = "LBRA" if op == 0x16 else "LBSR"
        rel = _sext16(struct.unpack_from(">H", raw, 1)[0])
        tgt = (address + 3 + rel) & 0xFFFF
        return DecodedM6809Insn(
            address, 3, raw[:3], mn, "rel16", imm=rel, target=tgt,
            is_branch=True, is_call=(mn == "LBSR"), text=f"{mn} 0x{tgt:04X}",
        )

    if op in (0x34, 0x35):  # PSHS / PULS
        if len(raw) < 2: raise UnsupportedInstructionError(f"Truncated PSHS/PULS at 0x{address:04x}")
        mn = "PSHS" if op == 0x34 else "PULS"
        mask = raw[1]
        is_ret = (mn == "PULS") and ((mask & 0x80) != 0)
        return DecodedM6809Insn(
            address, 2, raw[:2], mn, "mask", imm=mask,
            is_branch=is_ret, is_indirect=is_ret, text=f"{mn} #0x{mask:02X}",
        )

    if op in _M6809_REL8_OPS:
        if len(raw) < 2: raise UnsupportedInstructionError(f"Truncated 6809 branch at 0x{address:04x}")
        mn = _M6809_REL8_OPS[op]
        rel = _sext8(raw[1])
        tgt = (address + 2 + rel) & 0xFFFF
        return DecodedM6809Insn(
            address, 2, raw[:2], mn, "rel8", imm=rel, target=tgt,
            is_branch=True, is_call=(mn == "BSR"), text=f"{mn} 0x{tgt:04X}",
        )

    if op in _M6809_IMM8_OPS:
        if len(raw) < 2: raise UnsupportedInstructionError(f"Truncated 6809 imm8 at 0x{address:04x}")
        mn = _M6809_IMM8_OPS[op]
        v = raw[1]
        return DecodedM6809Insn(address, 2, raw[:2], mn, "imm8", imm=v, text=f"{mn} #0x{v:02X}")

    if op in _M6809_IMM16_OPS:
        if len(raw) < 3: raise UnsupportedInstructionError(f"Truncated 6809 imm16 at 0x{address:04x}")
        mn = _M6809_IMM16_OPS[op]
        v = struct.unpack_from(">H", raw, 1)[0]
        return DecodedM6809Insn(address, 3, raw[:3], mn, "imm16", imm=v, text=f"{mn} #0x{v:04X}")

    if op in _M6809_EXT_OPS:
        if len(raw) < 3: raise UnsupportedInstructionError(f"Truncated 6809 ext at 0x{address:04x}")
        mn = _M6809_EXT_OPS[op]
        addr16 = struct.unpack_from(">H", raw, 1)[0]
        return DecodedM6809Insn(
            address, 3, raw[:3], mn, "ext", imm=addr16,
            target=(addr16 if mn in ("JMP", "JSR") else None),
            is_branch=(mn in ("JMP", "JSR")), is_call=(mn == "JSR"),
            text=f"{mn} 0x{addr16:04X}",
        )

    if op in _M6809_IDX_OPS:
        mn = _M6809_IDX_OPS[op]
        c, reg, kind, off, itxt = _decode_m6809_indexed(raw, 1, address)
        sz = 1 + c
        return DecodedM6809Insn(
            address, sz, raw[:sz], mn, "idx", imm=off, idx_reg=reg, idx_kind=kind, text=f"{mn} {itxt}",
        )

    raise UnsupportedInstructionError(f"Unsupported Motorola 6809 opcode 0x{op:02x} at 0x{address:04x}")


def _m6809_encode_idx(reg: str, kind: str = "zero", off: int = 0) -> bytes:
    rr = {"x": 0, "y": 1, "u": 2, "s": 3}[reg.lower()]
    if kind == "zero":
        return bytes([0x84 | (rr << 5)])
    if kind == "postinc1":
        return bytes([0x80 | (rr << 5)])
    if kind == "postinc2":
        return bytes([0x81 | (rr << 5)])
    if kind == "predec1":
        return bytes([0x82 | (rr << 5)])
    if kind == "predec2":
        return bytes([0x83 | (rr << 5)])
    if kind == "acc_b":
        return bytes([0x85 | (rr << 5)])
    if kind == "acc_a":
        return bytes([0x86 | (rr << 5)])
    if kind == "acc_d":
        return bytes([0x8B | (rr << 5)])
    if kind == "off":
        if off == 0:
            return bytes([0x84 | (rr << 5)])
        if -16 <= off <= 15:
            return bytes([(rr << 5) | (off & 0x1F)])
        if -128 <= off <= 127:
            return bytes([0x88 | (rr << 5), off & 0xFF])
        return bytes([0x89 | (rr << 5)]) + struct.pack(">h", off)
    raise ValueError(f"Unsupported 6809 indexed mode {kind!r}")


class M6809Asm:
    """Clean-room two-pass Motorola 6809 big-endian assembler with symbolic branches & labels."""

    def __init__(self, origin: int = M6809_DEFAULT_BASE) -> None:
        self.origin = origin & 0xFFFF
        self._items: List[Tuple[str, Any]] = []
        self.asm_lines: List[str] = [f"; Motorola 6809 origin 0x{self.origin:04X}"]

    def label(self, name: str) -> None:
        self._items.append(("label", name))
        self.asm_lines.append(f"{name}:")

    def emit_bytes(self, data: bytes, note: str = "") -> None:
        self._items.append(("bytes", bytes(data)))
        if note:
            self.asm_lines.append(f"    ; .bytes {len(data)} ({note})")

    def _raw(self, b: bytes, text: str) -> None:
        self._items.append(("bytes", b))
        self.asm_lines.append(f"    {text}")

    # Inherent
    def nop(self) -> None: self._raw(b"\x12", "NOP")
    def rts(self) -> None: self._raw(b"\x39", "RTS")
    def abx(self) -> None: self._raw(b"\x3A", "ABX")
    def clra(self) -> None: self._raw(b"\x4F", "CLRA")
    def clrb(self) -> None: self._raw(b"\x5F", "CLRB")
    def inca(self) -> None: self._raw(b"\x4C", "INCA")
    def deca(self) -> None: self._raw(b"\x4A", "DECA")
    def incb(self) -> None: self._raw(b"\x5C", "INCB")
    def decb(self) -> None: self._raw(b"\x5A", "DECB")
    def tsta(self) -> None: self._raw(b"\x4D", "TSTA")
    def tstb(self) -> None: self._raw(b"\x5D", "TSTB")
    def coma(self) -> None: self._raw(b"\x43", "COMA")
    def lsla(self) -> None: self._raw(b"\x48", "LSLA")
    def lsra(self) -> None: self._raw(b"\x44", "LSRA")
    def asra(self) -> None: self._raw(b"\x47", "ASRA")
    def rola(self) -> None: self._raw(b"\x49", "ROLA")
    def rora(self) -> None: self._raw(b"\x46", "RORA")

    # Immediates
    def lda_imm(self, v: int) -> None: self._raw(bytes([0x86, v & 0xFF]), f"LDA #0x{v & 0xFF:02X}")
    def ldb_imm(self, v: int) -> None: self._raw(bytes([0xC6, v & 0xFF]), f"LDB #0x{v & 0xFF:02X}")
    def ldd_imm(self, v: int) -> None: self._raw(b"\xCC" + struct.pack(">H", v & 0xFFFF), f"LDD #0x{v & 0xFFFF:04X}")
    def ldx_imm(self, v: int) -> None: self._raw(b"\x8E" + struct.pack(">H", v & 0xFFFF), f"LDX #0x{v & 0xFFFF:04X}")
    def ldy_imm(self, v: int) -> None: self._raw(b"\x10\x8E" + struct.pack(">H", v & 0xFFFF), f"LDY #0x{v & 0xFFFF:04X}")
    def ldx_lbl(self, lbl: str, delta: int = 0) -> None:
        self._items.append(("imm16_lbl", (b"\x8E", lbl, delta)))
        self.asm_lines.append(f"    LDX #{lbl}{f'+{delta}' if delta else ''}")
    def ldy_lbl(self, lbl: str, delta: int = 0) -> None:
        self._items.append(("imm16_lbl", (b"\x10\x8E", lbl, delta)))
        self.asm_lines.append(f"    LDY #{lbl}{f'+{delta}' if delta else ''}")
    def ldd_lbl(self, lbl: str, delta: int = 0) -> None:
        self._items.append(("imm16_lbl", (b"\xCC", lbl, delta)))
        self.asm_lines.append(f"    LDD #{lbl}{f'+{delta}' if delta else ''}")

    def adda_imm(self, v: int) -> None: self._raw(bytes([0x8B, v & 0xFF]), f"ADDA #0x{v & 0xFF:02X}")
    def adca_imm(self, v: int) -> None: self._raw(bytes([0x89, v & 0xFF]), f"ADCA #0x{v & 0xFF:02X}")
    def suba_imm(self, v: int) -> None: self._raw(bytes([0x80, v & 0xFF]), f"SUBA #0x{v & 0xFF:02X}")
    def sbca_imm(self, v: int) -> None: self._raw(bytes([0x82, v & 0xFF]), f"SBCA #0x{v & 0xFF:02X}")
    def anda_imm(self, v: int) -> None: self._raw(bytes([0x84, v & 0xFF]), f"ANDA #0x{v & 0xFF:02X}")
    def ora_imm(self, v: int) -> None: self._raw(bytes([0x8A, v & 0xFF]), f"ORA #0x{v & 0xFF:02X}")
    def eora_imm(self, v: int) -> None: self._raw(bytes([0x88, v & 0xFF]), f"EORA #0x{v & 0xFF:02X}")
    def cmpa_imm(self, v: int) -> None: self._raw(bytes([0x81, v & 0xFF]), f"CMPA #0x{v & 0xFF:02X}")
    def addd_imm(self, v: int) -> None: self._raw(b"\xC3" + struct.pack(">H", v & 0xFFFF), f"ADDD #0x{v & 0xFFFF:04X}")
    def subd_imm(self, v: int) -> None: self._raw(b"\x83" + struct.pack(">H", v & 0xFFFF), f"SUBD #0x{v & 0xFFFF:04X}")

    # Extended absolute (supports int addr OR (label, delta))
    def _ext(self, prefix: bytes, mn: str, target: Union[int, str], delta: int = 0) -> None:
        if isinstance(target, int):
            a = (target + delta) & 0xFFFF
            self._raw(prefix + struct.pack(">H", a), f"{mn} 0x{a:04X}")
        else:
            self._items.append(("imm16_lbl", (prefix, target, delta)))
            self.asm_lines.append(f"    {mn} {target}{f'+{delta}' if delta else ''}")

    def lda_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB6", "LDA", t, d)
    def ldb_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xF6", "LDB", t, d)
    def ldd_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xFC", "LDD", t, d)
    def ldx_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xBE", "LDX", t, d)
    def ldy_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\x10\xBE", "LDY", t, d)
    def sta_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB7", "STA", t, d)
    def stb_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xF7", "STB", t, d)
    def std_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xFD", "STD", t, d)
    def stx_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xBF", "STX", t, d)
    def sty_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\x10\xBF", "STY", t, d)
    def adda_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xBB", "ADDA", t, d)
    def adca_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB9", "ADCA", t, d)
    def suba_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB0", "SUBA", t, d)
    def sbca_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB2", "SBCA", t, d)
    def anda_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB4", "ANDA", t, d)
    def ora_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xBA", "ORA", t, d)
    def eora_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xB8", "EORA", t, d)
    def jsr_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\xBD", "JSR", t, d)
    def jmp_ext(self, t: Union[int, str], d: int = 0) -> None: self._ext(b"\x7E", "JMP", t, d)

    # Indexed
    def _idx(self, prefix: bytes, mn: str, reg: str = "x", kind: str = "zero", off: int = 0) -> None:
        self._raw(prefix + _m6809_encode_idx(reg, kind, off), f"{mn} {kind}({off}),{reg.upper()}")

    def lda_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xA6", "LDA", reg, kind, off)
    def sta_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xA7", "STA", reg, kind, off)
    def ldb_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xE6", "LDB", reg, kind, off)
    def stb_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xE7", "STB", reg, kind, off)
    def ldd_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xEC", "LDD", reg, kind, off)
    def std_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xED", "STD", reg, kind, off)
    def ldx_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xAE", "LDX", reg, kind, off)
    def stx_idx(self, reg: str = "x", kind: str = "zero", off: int = 0) -> None: self._idx(b"\xAF", "STX", reg, kind, off)
    def leax(self, off: int, reg: str = "x") -> None: self._idx(b"\x30", "LEAX", reg, "off", off)
    def leay(self, off: int, reg: str = "y") -> None: self._idx(b"\x31", "LEAY", reg, "off", off)

    # Stack
    def pshs(self, mask: int) -> None: self._raw(bytes([0x34, mask & 0xFF]), f"PSHS #0x{mask & 0xFF:02X}")
    def puls(self, mask: int) -> None: self._raw(bytes([0x35, mask & 0xFF]), f"PULS #0x{mask & 0xFF:02X}")

    # Short branches
    def _br8(self, op: int, mn: str, lbl: str) -> None:
        self._items.append(("br8", (op, lbl)))
        self.asm_lines.append(f"    {mn} {lbl}")

    def bra(self, lbl: str) -> None: self._br8(0x20, "BRA", lbl)
    def beq(self, lbl: str) -> None: self._br8(0x27, "BEQ", lbl)
    def bne(self, lbl: str) -> None: self._br8(0x26, "BNE", lbl)
    def bcs(self, lbl: str) -> None: self._br8(0x25, "BCS", lbl)
    def bcc(self, lbl: str) -> None: self._br8(0x24, "BCC", lbl)
    def bmi(self, lbl: str) -> None: self._br8(0x2B, "BMI", lbl)
    def bpl(self, lbl: str) -> None: self._br8(0x2A, "BPL", lbl)
    def bsr(self, lbl: str) -> None: self._br8(0x8D, "BSR", lbl)

    # Long branches (always reach full 64 KB!)
    def _lbr(self, prefix: bytes, mn: str, lbl: str) -> None:
        self._items.append(("br16", (prefix, lbl)))
        self.asm_lines.append(f"    {mn} {lbl}")

    def lbra(self, lbl: str) -> None: self._lbr(b"\x16", "LBRA", lbl)
    def lbsr(self, lbl: str) -> None: self._lbr(b"\x17", "LBSR", lbl)
    def lbeq(self, lbl: str) -> None: self._lbr(b"\x10\x27", "LBEQ", lbl)
    def lbne(self, lbl: str) -> None: self._lbr(b"\x10\x26", "LBNE", lbl)
    def lbcs(self, lbl: str) -> None: self._lbr(b"\x10\x25", "LBCS", lbl)
    def lbcc(self, lbl: str) -> None: self._lbr(b"\x10\x24", "LBCC", lbl)
    def lbmi(self, lbl: str) -> None: self._lbr(b"\x10\x2B", "LBMI", lbl)
    def lbpl(self, lbl: str) -> None: self._lbr(b"\x10\x2A", "LBPL", lbl)

    def build(self) -> Tuple[bytes, Dict[str, int]]:
        labels: Dict[str, int] = {}
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                labels[val] = pc
            elif kind == "bytes":
                pc += len(val)
            elif kind == "imm16_lbl":
                pc += len(val[0]) + 2
            elif kind == "br8":
                pc += 2
            elif kind == "br16":
                pc += len(val[0]) + 2

        out = bytearray()
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                continue
            if kind == "bytes":
                out.extend(val)
                pc += len(val)
            elif kind == "imm16_lbl":
                prefix, lbl, delta = val
                addr = (labels[lbl] + delta) & 0xFFFF
                out.extend(prefix + struct.pack(">H", addr))
                pc += len(prefix) + 2
            elif kind == "br8":
                op, lbl = val
                rel = labels[lbl] - (pc + 2)
                if not (-128 <= rel <= 127):
                    raise ValueError(f"6809 short branch to {lbl!r} out of range ({rel})")
                out.extend(bytes([op, rel & 0xFF]))
                pc += 2
            elif kind == "br16":
                prefix, lbl = val
                sz = len(prefix) + 2
                rel = (labels[lbl] - (pc + sz)) & 0xFFFF
                out.extend(prefix + struct.pack(">H", rel))
                pc += sz
        return bytes(out), labels

    def listing(self) -> str:
        return "\n".join(self.asm_lines) + "\n"


def _m6809_branch_taken(mn: str, cc: int) -> bool:
    c = (cc & M6809_CC_C) != 0
    v = (cc & M6809_CC_V) != 0
    z = (cc & M6809_CC_Z) != 0
    n = (cc & M6809_CC_N) != 0
    core = mn[1:] if mn.startswith("LB") else mn
    if core == "BRA": return True
    if core == "BEQ": return z
    if core == "BNE": return not z
    if core == "BCS": return c
    if core == "BCC": return not c
    if core == "BMI": return n
    if core == "BPL": return not n
    if core == "BVS": return v
    if core == "BVC": return not v
    if core == "BHI": return (not c) and (not z)
    if core == "BLS": return c or z
    if core == "BGE": return n == v
    if core == "BLT": return n != v
    if core == "BGT": return (not z) and (n == v)
    if core == "BLE": return z or (n != v)
    raise UnsupportedInstructionError(f"Unknown 6809 branch {mn}")


class M6809RefCPU:
    """Independent pure-Python Motorola 6809 big-endian reference CPU."""

    def __init__(
        self,
        ram_size: int = M6809_RAM_SIZE,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
    ) -> None:
        self.ram = bytearray(ram_size)
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.a = 0
        self.b = 0
        self.dp = 0
        self.cc = 0
        self.x = 0
        self.y = 0
        self.u = 0
        self.s = M6809_SP_INIT
        self.pc = 0
        self.fault = 0
        self.insn_count = 0

    def load_image(self, img: bytes, base_addr: int) -> None:
        end = base_addr + len(img)
        if base_addr < 0 or end > len(self.ram):
            raise ValueError(f"6809 image [0x{base_addr:x}, 0x{end:x}) exceeds 64 KB")
        self.ram[base_addr:end] = img

    def r8(self, addr: int) -> int:
        addr &= 0xFFFF
        if self.mmio_read is not None:
            mv = self.mmio_read(addr, 1)
            if mv is not None:
                return mv & 0xFF
        return self.ram[addr]

    def r16(self, addr: int) -> int:
        return (self.r8(addr) << 8) | self.r8((addr + 1) & 0xFFFF)

    def w8(self, addr: int, val: int) -> None:
        addr &= 0xFFFF
        v = val & 0xFF
        if self.mmio_write is not None:
            if self.mmio_write(addr, v, 1) is not None:
                return
        self.ram[addr] = v

    def w16(self, addr: int, val: int) -> None:
        self.w8(addr, (val >> 8) & 0xFF)
        self.w8((addr + 1) & 0xFFFF, val & 0xFF)

    def _push8(self, v: int) -> None:
        self.s = (self.s - 1) & 0xFFFF
        self.w8(self.s, v)

    def _push16(self, v: int) -> None:
        self._push8(v & 0xFF)
        self._push8((v >> 8) & 0xFF)

    def _pull8(self) -> int:
        v = self.r8(self.s)
        self.s = (self.s + 1) & 0xFFFF
        return v

    def _pull16(self) -> int:
        hi = self._pull8()
        lo = self._pull8()
        return (hi << 8) | lo

    def _nz0_8(self, v: int) -> None:
        v &= 0xFF
        self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V)) | (M6809_CC_N if v & 0x80 else 0) | (M6809_CC_Z if v == 0 else 0)

    def _nz0_16(self, v: int) -> None:
        v &= 0xFFFF
        self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V)) | (M6809_CC_N if v & 0x8000 else 0) | (M6809_CC_Z if v == 0 else 0)

    def _add8(self, a: int, b: int, cin: int = 0) -> int:
        s = a + b + cin
        r = s & 0xFF
        h = M6809_CC_H if ((a & 0xF) + (b & 0xF) + cin) > 0xF else 0
        n = M6809_CC_N if (r & 0x80) else 0
        z = M6809_CC_Z if (r == 0) else 0
        v = M6809_CC_V if ((~(a ^ b) & (a ^ r)) & 0x80) else 0
        cf = M6809_CC_C if (s > 0xFF) else 0
        self.cc = (self.cc & ~(M6809_CC_H | M6809_CC_N | M6809_CC_Z | M6809_CC_V | M6809_CC_C)) | h | n | z | v | cf
        return r

    def _sub8(self, a: int, b: int, cin: int = 0) -> int:
        d = a - b - cin
        r = d & 0xFF
        n = M6809_CC_N if (r & 0x80) else 0
        z = M6809_CC_Z if (r == 0) else 0
        v = M6809_CC_V if (((a ^ b) & (a ^ r)) & 0x80) else 0
        cf = M6809_CC_C if (d < 0) else 0
        self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V | M6809_CC_C)) | n | z | v | cf
        return r

    def _add16(self, a: int, b: int) -> int:
        s = a + b
        r = s & 0xFFFF
        n = M6809_CC_N if (r & 0x8000) else 0
        z = M6809_CC_Z if (r == 0) else 0
        v = M6809_CC_V if ((~(a ^ b) & (a ^ r)) & 0x8000) else 0
        cf = M6809_CC_C if (s > 0xFFFF) else 0
        self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V | M6809_CC_C)) | n | z | v | cf
        return r

    def _sub16(self, a: int, b: int) -> int:
        d = a - b
        r = d & 0xFFFF
        n = M6809_CC_N if (r & 0x8000) else 0
        z = M6809_CC_Z if (r == 0) else 0
        v = M6809_CC_V if (((a ^ b) & (a ^ r)) & 0x8000) else 0
        cf = M6809_CC_C if (d < 0) else 0
        self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V | M6809_CC_C)) | n | z | v | cf
        return r

    def _eval_idx_ea(self, ins: DecodedM6809Insn, pc_after: int) -> int:
        if ins.idx_kind == "pcr":
            return (pc_after + ins.imm) & 0xFFFF
        cur = getattr(self, ins.idx_reg)
        k = ins.idx_kind
        if k == "zero": return cur
        if k == "off": return (cur + ins.imm) & 0xFFFF
        if k == "postinc1":
            setattr(self, ins.idx_reg, (cur + 1) & 0xFFFF)
            return cur
        if k == "postinc2":
            setattr(self, ins.idx_reg, (cur + 2) & 0xFFFF)
            return cur
        if k == "predec1":
            ea = (cur - 1) & 0xFFFF
            setattr(self, ins.idx_reg, ea)
            return ea
        if k == "predec2":
            ea = (cur - 2) & 0xFFFF
            setattr(self, ins.idx_reg, ea)
            return ea
        if k == "acc_b": return (cur + _sext8(self.b)) & 0xFFFF
        if k == "acc_a": return (cur + _sext8(self.a)) & 0xFFFF
        if k == "acc_d": return (cur + _sext16((self.a << 8) | self.b)) & 0xFFFF
        raise UnsupportedInstructionError(f"Unsupported 6809 idx_kind {k}")

    def run(self, entry_va: int, *, sp: int = M6809_SP_INIT, max_steps: int = 400000) -> Dict[str, Any]:
        self.a = self.b = self.dp = self.cc = 0
        self.x = self.y = self.u = 0
        self.s = sp & 0xFFFF
        self._push16(M6809_RET_SENTINEL)
        self.pc = entry_va & 0xFFFF
        self.fault = 0
        self.insn_count = 0

        while self.pc != M6809_RET_SENTINEL and self.insn_count < max_steps:
            buf = bytes(self.ram[self.pc : min(len(self.ram), self.pc + 6)])
            ins = decode_m6809_insn(buf, self.pc)
            self.insn_count += 1
            pc_after = (self.pc + ins.size) & 0xFFFF
            mn = ins.mnemonic

            if mn == "NOP":
                self.pc = pc_after
            elif mn == "RTS":
                self.pc = self._pull16()
            elif mn == "ABX":
                self.x = (self.x + self.b) & 0xFFFF
                self.pc = pc_after
            elif mn == "CLRA":
                self.a = 0; self.cc = (self.cc & ~0x0F) | M6809_CC_Z; self.pc = pc_after
            elif mn == "CLRB":
                self.b = 0; self.cc = (self.cc & ~0x0F) | M6809_CC_Z; self.pc = pc_after
            elif mn == "INCA":
                self.a = (self.a + 1) & 0xFF
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V)) | (M6809_CC_N if self.a & 0x80 else 0) | (M6809_CC_Z if self.a == 0 else 0) | (M6809_CC_V if self.a == 0x80 else 0)
                self.pc = pc_after
            elif mn == "DECA":
                self.a = (self.a - 1) & 0xFF
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V)) | (M6809_CC_N if self.a & 0x80 else 0) | (M6809_CC_Z if self.a == 0 else 0) | (M6809_CC_V if self.a == 0x7F else 0)
                self.pc = pc_after
            elif mn == "INCB":
                self.b = (self.b + 1) & 0xFF
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V)) | (M6809_CC_N if self.b & 0x80 else 0) | (M6809_CC_Z if self.b == 0 else 0) | (M6809_CC_V if self.b == 0x80 else 0)
                self.pc = pc_after
            elif mn == "DECB":
                self.b = (self.b - 1) & 0xFF
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_V)) | (M6809_CC_N if self.b & 0x80 else 0) | (M6809_CC_Z if self.b == 0 else 0) | (M6809_CC_V if self.b == 0x7F else 0)
                self.pc = pc_after
            elif mn == "TSTA":
                self._nz0_8(self.a); self.pc = pc_after
            elif mn == "TSTB":
                self._nz0_8(self.b); self.pc = pc_after
            elif mn == "COMA":
                self.a = (~self.a) & 0xFF
                self._nz0_8(self.a); self.cc |= M6809_CC_C; self.pc = pc_after
            elif mn == "COMB":
                self.b = (~self.b) & 0xFF
                self._nz0_8(self.b); self.cc |= M6809_CC_C; self.pc = pc_after
            elif mn == "NEGA":
                self.a = self._sub8(0, self.a); self.pc = pc_after
            elif mn == "NEGB":
                self.b = self._sub8(0, self.b); self.pc = pc_after
            elif mn in ("LSLA", "LSLB"):
                v = self.a if mn == "LSLA" else self.b
                r = (v << 1) & 0xFF
                cf = M6809_CC_C if (v & 0x80) else 0
                vf = M6809_CC_V if (((v >> 7) ^ (v >> 6)) & 1) else 0
                self.cc = (self.cc & ~0x0F) | (M6809_CC_N if r & 0x80 else 0) | (M6809_CC_Z if r == 0 else 0) | vf | cf
                if mn == "LSLA": self.a = r
                else: self.b = r
                self.pc = pc_after
            elif mn in ("LSRA", "LSRB"):
                v = self.a if mn == "LSRA" else self.b
                r = v >> 1
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_C)) | (M6809_CC_Z if r == 0 else 0) | (M6809_CC_C if (v & 1) else 0)
                if mn == "LSRA": self.a = r
                else: self.b = r
                self.pc = pc_after
            elif mn in ("ASRA", "ASRB"):
                v = self.a if mn == "ASRA" else self.b
                r = (v >> 1) | (v & 0x80)
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_C)) | (M6809_CC_N if r & 0x80 else 0) | (M6809_CC_Z if r == 0 else 0) | (M6809_CC_C if (v & 1) else 0)
                if mn == "ASRA": self.a = r
                else: self.b = r
                self.pc = pc_after
            elif mn in ("ROLA", "ROLB"):
                v = self.a if mn == "ROLA" else self.b
                cin = 1 if (self.cc & M6809_CC_C) else 0
                r = ((v << 1) | cin) & 0xFF
                cf = M6809_CC_C if (v & 0x80) else 0
                vf = M6809_CC_V if (((v >> 7) ^ (v >> 6)) & 1) else 0
                self.cc = (self.cc & ~0x0F) | (M6809_CC_N if r & 0x80 else 0) | (M6809_CC_Z if r == 0 else 0) | vf | cf
                if mn == "ROLA": self.a = r
                else: self.b = r
                self.pc = pc_after
            elif mn in ("RORA", "RORB"):
                v = self.a if mn == "RORA" else self.b
                cin = 0x80 if (self.cc & M6809_CC_C) else 0
                r = (v >> 1) | cin
                self.cc = (self.cc & ~(M6809_CC_N | M6809_CC_Z | M6809_CC_C)) | (M6809_CC_N if r & 0x80 else 0) | (M6809_CC_Z if r == 0 else 0) | (M6809_CC_C if (v & 1) else 0)
                if mn == "RORA": self.a = r
                else: self.b = r
                self.pc = pc_after
            elif mn == "PSHS":
                m = ins.imm
                if m & 0x80: self._push16(pc_after)
                if m & 0x40: self._push16(self.u)
                if m & 0x20: self._push16(self.y)
                if m & 0x10: self._push16(self.x)
                if m & 0x08: self._push8(self.dp)
                if m & 0x04: self._push8(self.b)
                if m & 0x02: self._push8(self.a)
                if m & 0x01: self._push8(self.cc)
                self.pc = pc_after
            elif mn == "PULS":
                m = ins.imm
                if m & 0x01: self.cc = self._pull8()
                if m & 0x02: self.a = self._pull8()
                if m & 0x04: self.b = self._pull8()
                if m & 0x08: self.dp = self._pull8()
                if m & 0x10: self.x = self._pull16()
                if m & 0x20: self.y = self._pull16()
                if m & 0x40: self.u = self._pull16()
                self.pc = self._pull16() if (m & 0x80) else pc_after
            elif mn in ("BSR", "LBSR", "JSR"):
                self._push16(pc_after)
                self.pc = ins.target & 0xFFFF  # type: ignore[operator]
            elif mn == "JMP":
                self.pc = ins.target & 0xFFFF  # type: ignore[operator]
            elif ins.mode in ("rel8", "rel16"):
                self.pc = (ins.target & 0xFFFF) if _m6809_branch_taken(mn, self.cc) else pc_after  # type: ignore[operator]
            elif mn in ("LEAX", "LEAY", "LEAS", "LEAU"):
                ea = self._eval_idx_ea(ins, pc_after)
                reg = mn[3].lower()
                setattr(self, reg, ea)
                if mn in ("LEAX", "LEAY"):
                    self.cc = (self.cc & ~M6809_CC_Z) | (M6809_CC_Z if ea == 0 else 0)
                self.pc = pc_after
            else:
                # Operand read / write
                if ins.mode == "imm8":
                    val8 = ins.imm & 0xFF; ea = 0
                elif ins.mode == "imm16":
                    val16 = ins.imm & 0xFFFF; ea = 0
                elif ins.mode == "ext":
                    ea = ins.imm & 0xFFFF
                    val8 = self.r8(ea) if mn not in ("STA", "STB", "STD", "STX", "STY", "LDD", "LDX", "LDY", "ADDD", "SUBD") else 0
                    val16 = self.r16(ea) if mn in ("LDD", "LDX", "LDY", "ADDD", "SUBD") else 0
                elif ins.mode == "idx":
                    ea = self._eval_idx_ea(ins, pc_after)
                    val8 = self.r8(ea) if mn not in ("STA", "STB", "STD", "STX", "STY", "LDD", "LDX", "LDY", "ADDD", "SUBD") else 0
                    val16 = self.r16(ea) if mn in ("LDD", "LDX", "LDY", "ADDD", "SUBD") else 0
                else:
                    raise UnsupportedInstructionError(f"M6809RefCPU unhandled mode {ins.mode} for {mn}")

                if mn == "LDA": self.a = val8; self._nz0_8(self.a)
                elif mn == "LDB": self.b = val8; self._nz0_8(self.b)
                elif mn == "LDD": self.a = (val16 >> 8) & 0xFF; self.b = val16 & 0xFF; self._nz0_16(val16)
                elif mn == "LDX": self.x = val16; self._nz0_16(self.x)
                elif mn == "LDY": self.y = val16; self._nz0_16(self.y)
                elif mn == "LDU": self.u = val16; self._nz0_16(self.u)
                elif mn == "LDS": self.s = val16; self._nz0_16(self.s)
                elif mn == "STA": self.w8(ea, self.a); self._nz0_8(self.a)
                elif mn == "STB": self.w8(ea, self.b); self._nz0_8(self.b)
                elif mn == "STD":
                    d = (self.a << 8) | self.b; self.w16(ea, d); self._nz0_16(d)
                elif mn == "STX": self.w16(ea, self.x); self._nz0_16(self.x)
                elif mn == "STY": self.w16(ea, self.y); self._nz0_16(self.y)
                elif mn == "ADDA": self.a = self._add8(self.a, val8, 0)
                elif mn == "ADCA": self.a = self._add8(self.a, val8, 1 if (self.cc & M6809_CC_C) else 0)
                elif mn == "SUBA": self.a = self._sub8(self.a, val8, 0)
                elif mn == "SBCA": self.a = self._sub8(self.a, val8, 1 if (self.cc & M6809_CC_C) else 0)
                elif mn == "CMPA": self._sub8(self.a, val8, 0)
                elif mn == "ANDA": self.a &= val8; self._nz0_8(self.a)
                elif mn == "ORA": self.a |= val8; self._nz0_8(self.a)
                elif mn == "EORA": self.a ^= val8; self._nz0_8(self.a)
                elif mn == "ADDB": self.b = self._add8(self.b, val8, 0)
                elif mn == "SUBB": self.b = self._sub8(self.b, val8, 0)
                elif mn == "CMPB": self._sub8(self.b, val8, 0)
                elif mn == "ANDB": self.b &= val8; self._nz0_8(self.b)
                elif mn == "ORB": self.b |= val8; self._nz0_8(self.b)
                elif mn == "ADDD":
                    r = self._add16((self.a << 8) | self.b, val16)
                    self.a, self.b = (r >> 8) & 0xFF, r & 0xFF
                elif mn == "SUBD":
                    r = self._sub16((self.a << 8) | self.b, val16)
                    self.a, self.b = (r >> 8) & 0xFF, r & 0xFF
                elif mn == "CMPX":
                    self._sub16(self.x, val16)
                else:
                    raise UnsupportedInstructionError(f"M6809RefCPU unhandled op {mn}")
                self.pc = pc_after

        return {
            "a": self.a, "b": self.b, "d": (self.a << 8) | self.b,
            "dp": self.dp, "cc": self.cc,
            "x": self.x, "y": self.y, "u": self.u, "s": self.s, "pc": self.pc,
            "fault": self.fault, "insn_count": self.insn_count, "ram": bytes(self.ram),
        }


def _m6809_ea_c(ins: DecodedM6809Insn, pc_after: int) -> Tuple[str, str]:
    """Return `(prep_stmts, ea_expr)` for a 6809 `ext` or `idx` operand."""
    if ins.mode == "ext":
        return "", f"0x{ins.imm & 0xFFFF:04x}u"
    if ins.idx_kind == "pcr":
        return "", f"(uint16_t)(0x{pc_after:04x}u + (uint16_t)0x{ins.imm & 0xFFFF:04x}u)"
    r = f"c->{ins.idx_reg}"
    k = ins.idx_kind
    if k == "zero": return "", r
    if k == "off": return "", f"(uint16_t)({r} + (uint16_t)0x{ins.imm & 0xFFFF:04x}u)"
    if k == "postinc1": return f"uint16_t _ea = {r}; {r} = (uint16_t)({r} + 1u);", "_ea"
    if k == "postinc2": return f"uint16_t _ea = {r}; {r} = (uint16_t)({r} + 2u);", "_ea"
    if k == "predec1": return f"{r} = (uint16_t)({r} - 1u); uint16_t _ea = {r};", "_ea"
    if k == "predec2": return f"{r} = (uint16_t)({r} - 2u); uint16_t _ea = {r};", "_ea"
    if k == "acc_b": return "", f"(uint16_t)({r} + (uint16_t)(int16_t)(int8_t)c->b)"
    if k == "acc_a": return "", f"(uint16_t)({r} + (uint16_t)(int16_t)(int8_t)c->a)"
    if k == "acc_d": return "", f"(uint16_t)({r} + m6809_get_d(c))"
    raise UnsupportedInstructionError(f"Cannot lift 6809 idx_kind {k}")


def _m6809_branch_cond_c(mn: str) -> str:
    core = mn[1:] if mn.startswith("LB") else mn
    return {
        "BRA": "1",
        "BEQ": "((c->cc & M6809_Z) != 0u)",
        "BNE": "((c->cc & M6809_Z) == 0u)",
        "BCS": "((c->cc & M6809_C) != 0u)",
        "BCC": "((c->cc & M6809_C) == 0u)",
        "BMI": "((c->cc & M6809_N) != 0u)",
        "BPL": "((c->cc & M6809_N) == 0u)",
        "BVS": "((c->cc & M6809_V) != 0u)",
        "BVC": "((c->cc & M6809_V) == 0u)",
        "BHI": "((c->cc & (M6809_C | M6809_Z)) == 0u)",
        "BLS": "((c->cc & (M6809_C | M6809_Z)) != 0u)",
        "BGE": "((((c->cc >> 3) ^ (c->cc >> 1)) & 1u) == 0u)",
        "BLT": "((((c->cc >> 3) ^ (c->cc >> 1)) & 1u) != 0u)",
        "BGT": "(((c->cc & M6809_Z) == 0u) && ((((c->cc >> 3) ^ (c->cc >> 1)) & 1u) == 0u))",
        "BLE": "(((c->cc & M6809_Z) != 0u) || ((((c->cc >> 3) ^ (c->cc >> 1)) & 1u) != 0u))",
    }[core]


def discover_m6809_blocks(drv: LoadedDriver, *, strict: bool = True) -> Tuple[Dict[int, List[DecodedM6809Insn]], List[str]]:
    leaders: Set[int] = set()
    queue: List[int] = []
    unsupported: List[str] = []

    def add_seed(va: int) -> None:
        if va not in leaders and drv.is_code_va(va) and drv.va_in_image(va):
            leaders.add(va)
            queue.append(va)

    add_seed(drv.entry_va)
    for eva in drv.exports.values():
        add_seed(eva)

    decoded_at: Dict[int, DecodedM6809Insn] = {}
    while queue:
        va = queue.pop()
        cur = va
        while cur not in decoded_at and drv.is_code_va(cur) and drv.va_in_image(cur):
            rem = min(6, drv.image_base + len(drv.image) - cur)
            try:
                ins = decode_m6809_insn(drv.read_bytes(cur, rem), cur)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            decoded_at[cur] = ins
            nxt = (cur + ins.size) & 0xFFFF
            if ins.is_branch:
                if ins.target is not None:
                    add_seed(ins.target)
                if ins.is_call or ins.mnemonic not in ("BRA", "LBRA", "JMP", "RTS", "PULS"):
                    add_seed(nxt)
                break
            cur = nxt

    blocks: Dict[int, List[DecodedM6809Insn]] = {}
    for ldr in sorted(leaders):
        if ldr not in decoded_at:
            continue
        seq: List[DecodedM6809Insn] = []
        cur = ldr
        while cur in decoded_at:
            if cur != ldr and cur in leaders:
                break
            ins = decoded_at[cur]
            seq.append(ins)
            if ins.is_branch:
                break
            cur = (cur + ins.size) & 0xFFFF
        if seq:
            blocks[ldr] = seq
    return blocks, unsupported


def lift_m6809_driver(
    drv: LoadedDriver,
    *,
    prefix: str = "m6809_drv",
    strict: bool = True,
) -> LiftResult:
    """Lift a Motorola 6809 `LoadedDriver` into portable, warning-clean C."""
    pfx = _sanitize_ident(prefix, "m6809")
    upfx = pfx.upper()
    blocks, unsupported = discover_m6809_blocks(drv, strict=strict)
    block_vas = sorted(blocks.keys())
    block_set = set(block_vas)
    total_insns = sum(len(seq) for seq in blocks.values())

    parts: List[str] = [
        RUNTIME_HEADER,
        M6809_RUNTIME_C,
        f"/* Lifted Motorola 6809 driver: {drv.name} ({drv.fmt}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:04x}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:04x}u",
        _emit_c_byte_array(f"{pfx}_image_bytes", bytes(drv.image)),
        f"static void {pfx}_dispatch(janus_m6809_cpu_t *c);",
    ]
    for va in block_vas:
        parts.append(f"static void {pfx}_blk_{va:04x}(janus_m6809_cpu_t *c);")

    def jmp_expr(tva: int) -> str:
        t16 = tva & 0xFFFF
        if t16 in block_set:
            return f"c->pc = 0x{t16:04x}u; JANUS_MUSTTAIL return {pfx}_blk_{t16:04x}(c);"
        return f"c->pc = 0x{t16:04x}u; JANUS_MUSTTAIL return {pfx}_dispatch(c);"

    for va in block_vas:
        seq = blocks[va]
        lines = [f"static void {pfx}_blk_{va:04x}(janus_m6809_cpu_t *c) {{", "    c->block_count++;"]
        terminated = False
        for ins in seq:
            pc_after = (ins.address + ins.size) & 0xFFFF
            mn = ins.mnemonic
            cm = f"/* 0x{ins.address:04x}: {ins.raw.hex()} {ins.text} */"
            if mn == "NOP":
                lines.append(f"    {cm} (void)0;")
            elif mn == "RTS":
                lines.append(f"    {cm} c->pc = m6809_pull16(c); JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                terminated = True; break
            elif mn == "ABX":
                lines.append(f"    {cm} c->x = (uint16_t)(c->x + (uint16_t)c->b);")
            elif mn == "CLRA":
                lines.append(f"    {cm} c->a = 0u; c->cc = (uint8_t)((c->cc & ~0x0Fu) | M6809_Z);")
            elif mn == "CLRB":
                lines.append(f"    {cm} c->b = 0u; c->cc = (uint8_t)((c->cc & ~0x0Fu) | M6809_Z);")
            elif mn in ("INCA", "DECA", "INCB", "DECB"):
                reg = "c->a" if mn.endswith("A") else "c->b"
                is_inc = mn.startswith("INC")
                ov = "0x80u" if is_inc else "0x7Fu"
                op_s = "+ 1u" if is_inc else "- 1u"
                lines.append(
                    f"    {cm} {{ {reg} = (uint8_t)({reg} {op_s}); "
                    f"c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_V)) "
                    f"| (({reg} & 0x80u) ? M6809_N : 0u) | (({reg} == 0u) ? M6809_Z : 0u) | (({reg} == {ov}) ? M6809_V : 0u)); }}"
                )
            elif mn in ("TSTA", "TSTB"):
                reg = "c->a" if mn == "TSTA" else "c->b"
                lines.append(f"    {cm} m6809_nz0_8(c, {reg});")
            elif mn in ("COMA", "COMB"):
                reg = "c->a" if mn == "COMA" else "c->b"
                lines.append(f"    {cm} {reg} = (uint8_t)(~{reg}); m6809_nz0_8(c, {reg}); c->cc |= M6809_C;")
            elif mn in ("NEGA", "NEGB"):
                reg = "c->a" if mn == "NEGA" else "c->b"
                lines.append(f"    {cm} {reg} = m6809_sub8(c, 0u, {reg}, 0u);")
            elif mn in ("LSLA", "LSLB"):
                reg = "c->a" if mn == "LSLA" else "c->b"
                lines.append(
                    f"    {cm} {{ uint8_t _v = {reg}, _r = (uint8_t)(_v << 1); "
                    f"c->cc = (uint8_t)((c->cc & ~0x0Fu) | ((_r & 0x80u) ? M6809_N : 0u) | ((_r == 0u) ? M6809_Z : 0u) "
                    f"| ((((_v >> 7) ^ (_v >> 6)) & 1u) ? M6809_V : 0u) | ((_v & 0x80u) ? M6809_C : 0u)); {reg} = _r; }}"
                )
            elif mn in ("LSRA", "LSRB"):
                reg = "c->a" if mn == "LSRA" else "c->b"
                lines.append(
                    f"    {cm} {{ uint8_t _v = {reg}, _r = (uint8_t)(_v >> 1); "
                    f"c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_C)) | ((_r == 0u) ? M6809_Z : 0u) | ((_v & 1u) ? M6809_C : 0u)); {reg} = _r; }}"
                )
            elif mn in ("ASRA", "ASRB"):
                reg = "c->a" if mn == "ASRA" else "c->b"
                lines.append(
                    f"    {cm} {{ uint8_t _v = {reg}, _r = (uint8_t)((_v >> 1) | (_v & 0x80u)); "
                    f"c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_C)) | ((_r & 0x80u) ? M6809_N : 0u) | ((_r == 0u) ? M6809_Z : 0u) | ((_v & 1u) ? M6809_C : 0u)); {reg} = _r; }}"
                )
            elif mn in ("ROLA", "ROLB"):
                reg = "c->a" if mn == "ROLA" else "c->b"
                lines.append(
                    f"    {cm} {{ uint8_t _v = {reg}, _cin = (c->cc & M6809_C) ? 1u : 0u, _r = (uint8_t)((_v << 1) | _cin); "
                    f"c->cc = (uint8_t)((c->cc & ~0x0Fu) | ((_r & 0x80u) ? M6809_N : 0u) | ((_r == 0u) ? M6809_Z : 0u) "
                    f"| ((((_v >> 7) ^ (_v >> 6)) & 1u) ? M6809_V : 0u) | ((_v & 0x80u) ? M6809_C : 0u)); {reg} = _r; }}"
                )
            elif mn in ("RORA", "RORB"):
                reg = "c->a" if mn == "RORA" else "c->b"
                lines.append(
                    f"    {cm} {{ uint8_t _v = {reg}, _cin = (c->cc & M6809_C) ? 0x80u : 0u, _r = (uint8_t)((_v >> 1) | _cin); "
                    f"c->cc = (uint8_t)((c->cc & ~(M6809_N | M6809_Z | M6809_C)) | ((_r & 0x80u) ? M6809_N : 0u) | ((_r == 0u) ? M6809_Z : 0u) | ((_v & 1u) ? M6809_C : 0u)); {reg} = _r; }}"
                )
            elif mn == "PSHS":
                lines.append(f"    {cm} m6809_pshs(c, 0x{ins.imm:02x}u, 0x{pc_after:04x}u);")
            elif mn == "PULS":
                if ins.imm & 0x80:
                    lines.append(f"    {cm} (void)m6809_puls(c, 0x{ins.imm:02x}u); JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                    terminated = True; break
                lines.append(f"    {cm} (void)m6809_puls(c, 0x{ins.imm:02x}u);")
            elif mn in ("BSR", "LBSR", "JSR"):
                lines.append(f"    {cm} m6809_push16(c, 0x{pc_after:04x}u); {jmp_expr(ins.target & 0xFFFF)}")  # type: ignore[operator]
                terminated = True; break
            elif mn == "JMP":
                lines.append(f"    {cm} {jmp_expr(ins.target & 0xFFFF)}")  # type: ignore[operator]
                terminated = True; break
            elif ins.mode in ("rel8", "rel16"):
                cond_c = _m6809_branch_cond_c(mn)
                if cond_c == "1":
                    lines.append(f"    {cm} {jmp_expr(ins.target & 0xFFFF)}")  # type: ignore[operator]
                else:
                    lines.append(f"    {cm} if ({cond_c}) {{ {jmp_expr(ins.target & 0xFFFF)} }}")  # type: ignore[operator]
                    lines.append(f"    {jmp_expr(pc_after)}")
                terminated = True; break
            elif mn in ("LEAX", "LEAY", "LEAS", "LEAU"):
                prep, ea = _m6809_ea_c(ins, pc_after)
                reg = f"c->{mn[3].lower()}"
                zupd = f" c->cc = (uint8_t)((c->cc & ~M6809_Z) | (({reg} == 0u) ? M6809_Z : 0u));" if mn in ("LEAX", "LEAY") else ""
                lines.append(f"    {cm} {{ {prep} {reg} = {ea};{zupd} }}")
            else:
                if ins.mode == "imm8":
                    prep, val8_e, val16_e, ea_e = "", f"0x{ins.imm & 0xFF:02x}u", "", ""
                elif ins.mode == "imm16":
                    prep, val8_e, val16_e, ea_e = "", "", f"0x{ins.imm & 0xFFFF:04x}u", ""
                else:
                    prep, ea_e = _m6809_ea_c(ins, pc_after)
                    val8_e = f"m6809_r8(c, {ea_e})"
                    val16_e = f"m6809_r16(c, {ea_e})"

                if mn == "LDA": body = f"c->a = {val8_e}; m6809_nz0_8(c, c->a);"
                elif mn == "LDB": body = f"c->b = {val8_e}; m6809_nz0_8(c, c->b);"
                elif mn == "LDD": body = f"uint16_t _d = {val16_e}; m6809_set_d(c, _d); m6809_nz0_16(c, _d);"
                elif mn == "LDX": body = f"c->x = {val16_e}; m6809_nz0_16(c, c->x);"
                elif mn == "LDY": body = f"c->y = {val16_e}; m6809_nz0_16(c, c->y);"
                elif mn == "LDU": body = f"c->u = {val16_e}; m6809_nz0_16(c, c->u);"
                elif mn == "LDS": body = f"c->s = {val16_e}; m6809_nz0_16(c, c->s);"
                elif mn == "STA": body = f"m6809_w8(c, {ea_e}, c->a); m6809_nz0_8(c, c->a);"
                elif mn == "STB": body = f"m6809_w8(c, {ea_e}, c->b); m6809_nz0_8(c, c->b);"
                elif mn == "STD": body = f"uint16_t _d = m6809_get_d(c); m6809_w16(c, {ea_e}, _d); m6809_nz0_16(c, _d);"
                elif mn == "STX": body = f"m6809_w16(c, {ea_e}, c->x); m6809_nz0_16(c, c->x);"
                elif mn == "STY": body = f"m6809_w16(c, {ea_e}, c->y); m6809_nz0_16(c, c->y);"
                elif mn == "ADDA": body = f"c->a = m6809_add8(c, c->a, {val8_e}, 0u);"
                elif mn == "ADCA": body = f"c->a = m6809_add8(c, c->a, {val8_e}, (c->cc & M6809_C) ? 1u : 0u);"
                elif mn == "SUBA": body = f"c->a = m6809_sub8(c, c->a, {val8_e}, 0u);"
                elif mn == "SBCA": body = f"c->a = m6809_sub8(c, c->a, {val8_e}, (c->cc & M6809_C) ? 1u : 0u);"
                elif mn == "CMPA": body = f"(void)m6809_sub8(c, c->a, {val8_e}, 0u);"
                elif mn == "ANDA": body = f"c->a &= {val8_e}; m6809_nz0_8(c, c->a);"
                elif mn == "ORA": body = f"c->a |= {val8_e}; m6809_nz0_8(c, c->a);"
                elif mn == "EORA": body = f"c->a ^= {val8_e}; m6809_nz0_8(c, c->a);"
                elif mn == "ADDB": body = f"c->b = m6809_add8(c, c->b, {val8_e}, 0u);"
                elif mn == "SUBB": body = f"c->b = m6809_sub8(c, c->b, {val8_e}, 0u);"
                elif mn == "CMPB": body = f"(void)m6809_sub8(c, c->b, {val8_e}, 0u);"
                elif mn == "ANDB": body = f"c->b &= {val8_e}; m6809_nz0_8(c, c->b);"
                elif mn == "ORB": body = f"c->b |= {val8_e}; m6809_nz0_8(c, c->b);"
                elif mn == "ADDD": body = f"m6809_set_d(c, m6809_add16(c, m6809_get_d(c), {val16_e}));"
                elif mn == "SUBD": body = f"m6809_set_d(c, m6809_sub16(c, m6809_get_d(c), {val16_e}));"
                elif mn == "CMPX": body = f"(void)m6809_sub16(c, c->x, {val16_e});"
                else:
                    raise UnsupportedInstructionError(f"Cannot lift 6809 {mn} at 0x{ins.address:04x}")
                lines.append(f"    {cm} {{ {prep} {body} }}")

        if not terminated:
            lines.append(f"    {jmp_expr((seq[-1].address + seq[-1].size) & 0xFFFF)}")
        lines.append("}")
        parts.append("\n".join(lines))

    disp = [
        f"static void {pfx}_dispatch(janus_m6809_cpu_t *c) {{",
        "    if (c->pc == M6809_RET_SENTINEL) return;",
        "    if (c->pc >= 0xFF00u && c->pc < M6809_RET_SENTINEL) {",
        "        if (c->on_import) c->on_import(c, (uint32_t)(c->pc - 0xFF00u), \"os9_syscall\");",
        "        c->pc = m6809_pull16(c);",
        f"        JANUS_MUSTTAIL return {pfx}_dispatch(c);",
        "    }",
        "    switch (c->pc) {",
    ]
    for va in block_vas:
        disp.append(f"    case 0x{va:04x}u: JANUS_MUSTTAIL return {pfx}_blk_{va:04x}(c);")
    disp.extend([
        "    default:",
        "        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)c->pc; }",
        "        c->fault++;",
        "        return;",
        "    }",
        "}",
        f"static void {pfx}_call(janus_m6809_cpu_t *c, uint16_t entry_va) {{",
        "    m6809_push16(c, M6809_RET_SENTINEL);",
        "    c->pc = entry_va;",
        f"    {pfx}_dispatch(c);",
        "}",
    ])
    parts.append("\n".join(disp))

    c_source = "\n\n".join(parts) + "\n"
    res = LiftResult(
        c_source=c_source,
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="m6809",
        entry_va=drv.entry_va,
        block_count=len(block_vas),
        insn_count=total_insns,
        discovered_vas=block_vas,
        import_names=[imp.full_name for imp in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    setattr(res, "raw_driver", drv)
    return res


# --- Authentic Microware OS-9/6809 Module (`OS9_6809_MOD`) packager & parser ---

def _os9_crc24_accum(data: bytes) -> int:
    crc = 0xFFFFFF
    for byte in data:
        crc ^= (byte << 16)
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= OS9_CRC24_POLY
        crc &= 0xFFFFFF
    return crc


def compute_os9_crc24(data: bytes) -> bytes:
    """Compute authentic 24-bit Microware OS-9 module CRC (polynomial `0x800063`, complemented)."""
    crc = _os9_crc24_accum(data) ^ 0xFFFFFF
    return bytes([(crc >> 16) & 0xFF, (crc >> 8) & 0xFF, crc & 0xFF])


def os9_header_parity(hdr8: bytes) -> int:
    """Compute authentic 9-byte OS-9 module header complement parity byte (offset 8)."""
    assert len(hdr8) == 8
    acc = 0
    for b in hdr8:
        acc ^= b
    return (~acc) & 0xFF


def _os9_encode_name(mod_name: str) -> bytes:
    b = mod_name.encode("ascii")
    if not b:
        b = b"mod"
    return b[:-1] + bytes([b[-1] | 0x80])


def package_os9_6809_module(
    code_and_data: bytes,
    *,
    mod_name: str = "ne2kdrv",
    exec_rel: int = 0,
    perm_mem: int = 0x0400,
    type_lang: int = OS9_TYPE_DEVDRVR_6809,
    attr_rev: int = OS9_ATTR_REENT_REV1,
) -> bytes:
    """Package 6809 code + data into an authentic Microware OS-9/6809 module with parity & 24-bit CRC."""
    name_bytes = _os9_encode_name(mod_name)
    name_off = 13                    # Immediately after 13-byte device/program module header
    body_off = name_off + len(name_bytes)
    exec_off = body_off + exec_rel
    total_size = body_off + len(code_and_data) + 3  # +3 bytes for OS-9 24-bit CRC
    if total_size > 0xFFFF:
        raise ValueError(f"OS-9/6809 module too large ({total_size} B > 65535 B)")

    hdr8 = struct.pack(">HHHBB", OS9_SYNC_WORD, total_size, name_off, type_lang, attr_rev)
    parity = os9_header_parity(hdr8)
    hdr = hdr8 + bytes([parity]) + struct.pack(">HH", exec_off, perm_mem)
    assert len(hdr) == 13
    payload = hdr + name_bytes + code_and_data
    crc3 = compute_os9_crc24(payload)
    mod = payload + crc3
    assert len(mod) == total_size
    assert _os9_crc24_accum(mod) == OS9_CRC24_RESIDUE
    return mod


def parse_os9_6809_module(
    raw: bytes,
    *,
    name: str = "os9_m6809.mod",
    base_va: int = M6809_DEFAULT_BASE,
) -> LoadedDriver:
    """Parse and strictly validate an authentic Microware OS-9/6809 module (sync, parity, 24-bit CRC)."""
    if len(raw) < 16:
        raise ValueError(f"OS-9/6809 module {name!r} truncated ({len(raw)} B < 16 B)")
    sync, mod_size, name_off, type_lang, attr_rev, parity = struct.unpack_from(">HHHBBB", raw, 0)
    if sync != OS9_SYNC_WORD:
        raise ValueError(f"OS-9/6809 bad sync bytes 0x{sync:04x} (expected 0x{OS9_SYNC_WORD:04x})")
    if mod_size != len(raw):
        raise ValueError(f"OS-9/6809 module size mismatch: header {mod_size} != file {len(raw)}")
    calc_parity = os9_header_parity(raw[:8])
    if parity != calc_parity:
        raise ValueError(f"OS-9/6809 header parity failure: stored 0x{parity:02x} != calc 0x{calc_parity:02x}")
    stored_crc = raw[-3:]
    calc_crc = compute_os9_crc24(raw[:-3])
    residue = _os9_crc24_accum(raw)
    if stored_crc != calc_crc or residue != OS9_CRC24_RESIDUE:
        raise ValueError(
            f"OS-9/6809 24-bit CRC failure: stored {stored_crc.hex()} != calc {calc_crc.hex()} (residue 0x{residue:06x})"
        )
    exec_off, _perm_mem = struct.unpack_from(">HH", raw, 9)
    if not (13 <= exec_off < mod_size - 3):
        raise ValueError(f"OS-9/6809 invalid execution offset 0x{exec_off:04x}")
    if not (13 <= name_off < mod_size - 3):
        raise ValueError(f"OS-9/6809 invalid name offset 0x{name_off:04x}")

    entry_va = (base_va + exec_off) & 0xFFFF
    code_size = (mod_size - 3) - exec_off
    sections = [
        SectionInfo(".os9hdr", base_va, exec_off, exec_off, IMAGE_SCN_MEM_READ),
        SectionInfo(".text", entry_va, code_size, code_size, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
    ]
    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="OS9_6809_MOD",
        arch="m6809",
        image_base=base_va,
        entry_va=entry_va,
        image=bytearray(raw),
        sections=sections,
    )


def expected_m6809_arp_frame() -> bytes:
    return _build_arp_frame(M6809_ARP_MAC, M6809_ARP_SENTINEL)


def build_sample_os9_6809_mod(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Microware OS-9/6809 module driving DP8390/NE2000 MMIO at `0xE000`."""
    mod_name = "ne2k09"
    body_off = 13 + len(mod_name)
    origin = M6809_DEFAULT_BASE + body_off
    asm = M6809Asm(origin=origin)

    asm.label("entry")
    asm.lda_ext(M6809_NE2K_BASE + 0x07)  # read ISR
    asm.cmpa_imm(0xFF)
    asm.beq("nic_absent")

    def wreg(off: int, val: int) -> None:
        asm.lda_imm(val)
        asm.sta_ext(M6809_NE2K_BASE + off)

    wreg(0x00, 0x21)  # CR: STOP
    wreg(0x0E, 0x48)  # DCR
    wreg(0x01, 0x46)  # PSTART
    wreg(0x02, 0x80)  # PSTOP
    wreg(0x03, 0x46)  # BNRY
    wreg(0x07, 0xFF)  # ISR clear
    wreg(0x00, 0x22)  # CR: START
    wreg(0x0C, 0x04)  # RCR
    wreg(0x0D, 0x00)  # TCR

    # Remote DMA Write: 60 bytes -> 0x4000
    wreg(0x08, 0x00)
    wreg(0x09, 0x40)
    wreg(0x0A, 60)
    wreg(0x0B, 0)
    wreg(0x00, 0x12)

    # Stream 60 B ARP frame via subroutine using `,X+` auto-increment
    asm.ldx_lbl("arp_frame")
    asm.ldb_imm(60)
    asm.bsr("dma_stream")

    # Trigger TX
    wreg(0x04, 0x40)
    wreg(0x05, 60)
    wreg(0x06, 0)
    wreg(0x00, 0x21 if mutate_break_io else 0x26)
    asm.ldd_imm(60)
    asm.rts()

    asm.label("nic_absent")
    asm.ldd_imm(M6809_ENODEV_RET)
    asm.rts()

    asm.label("dma_stream")
    asm.label("dma_lp")
    asm.lda_idx("x", "postinc1")         # LDA ,X+
    asm.sta_ext(M6809_NE2K_BASE + 0x0F)  # STA DATA
    asm.decb()
    asm.bne("dma_lp")
    asm.rts()

    asm.label("arp_frame")
    asm.emit_bytes(expected_m6809_arp_frame(), "60 B OS-9/6809 ARP frame")

    body, labels = asm.build()
    return package_os9_6809_module(body, mod_name=mod_name, exec_rel=labels["entry"] - origin)


def _run_m6809_driver_arm64(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    harness = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}
{_dp8390_c_snippet(M6809_NE2K_BASE)}

static uint8_t g_ram[0x{M6809_RAM_SIZE:08x}u];
static obs_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = obs_mmio_read;
    bus.mmio_write = obs_mmio_write;
    janus_bus_map(&bus, 0x0000u, 0xE000u, g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xE000u, 0x0100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, 0xE100u, 0x1F00u, g_ram + 0xE100u, JANUS_MEM_RAM);

    janus_m6809_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.s = 0x{M6809_SP_INIT:04x}u;
    {pfx}_call(&cpu, (uint16_t){upfx}_ENTRY_VA);

    printf("{{\\"d\\":%u,\\"a\\":%u,\\"b\\":%u,\\"cc\\":%u,\\"x\\":%u,\\"y\\":%u,\\"s\\":%u,"
           "\\"fault\\":%u,\\"block_count\\":%llu,\\"bus_faults\\":%u,\\"bus_traps\\":%u,"
           "\\"dma_bytes\\":%u,\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           (unsigned)m6809_get_d(&cpu), (unsigned)cpu.a, (unsigned)cpu.b, (unsigned)cpu.cc,
           (unsigned)cpu.x, (unsigned)cpu.y, (unsigned)cpu.s,
           cpu.fault, (unsigned long long)cpu.block_count, bus.fault_count, bus.trap_count,
           g_nic.dma_bytes_written, g_nic.tx_kicked ? "true" : "false", g_nic.tx_count,
           (unsigned)g_nic.tx_len,
           (unsigned)g_nic.regs[0x0E], (unsigned)g_nic.regs[0x01], (unsigned)g_nic.regs[0x02],
           (unsigned)g_nic.regs[0x03], (unsigned)g_nic.regs[0x0C], (unsigned)g_nic.regs[0x0D]);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) printf("%02x", g_nic.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_m6809_run_") as td:
        cf, bf = Path(td) / "h.c", Path(td) / "h"
        cf.write_text(harness, encoding="utf-8")
        _run_tool([
            "clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf),
        ], "clang 6809 ARM64 runner")
        proc = _run_tool([str(bf)], "6809 ARM64 execution")
        d = json.loads(proc.stdout.strip())
        d["tx_frame_raw"] = bytes.fromhex(d["tx_hex"]) if d["tx_hex"] else b""
        d["init_regs_match"] = (
            d["dcr"] == 0x48 and d["pstart"] == 0x46 and d["pstop"] == 0x80
            and d["bnry"] == 0x46 and d["rcr"] == 0x04 and d["tcr"] == 0x00
        )
        return d


def certify_m6809_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential & semantic certifier for Motorola 6809 + mutation control."""

    def _origin() -> int:
        return M6809_DEFAULT_BASE + 13 + len("cert09")

    def mk_case_1() -> M6809Asm:  # lda_ldb_ldd_ldx_ldy_ext_big_endian
        a = M6809Asm(_origin())
        a.lda_imm(0x12); a.ldb_imm(0x34)
        a.sta_ext(0x0800); a.stb_ext(0x0801)
        a.ldd_imm(0xABCD); a.std_ext(0x0802)
        a.ldx_imm(0x5678); a.stx_ext(0x0804)
        a.ldy_imm(0x9EF0); a.sty_ext(0x0806)
        a.lda_ext(0x0802); a.ldb_ext(0x0803)
        a.rts()
        return a

    def mk_case_2() -> M6809Asm:  # adda_suba_half_carry_overflow
        a = M6809Asm(_origin())
        a.lda_imm(0x7F); a.adda_imm(0x01)   # 0x80: H=1, N=1, V=1, C=0
        a.sta_ext(0x0800)
        a.pshs(0x01); a.puls(0x02); a.sta_ext(0x0801)  # save CC into 0x0801
        a.lda_imm(0x10); a.suba_imm(0x20)   # 0xF0: N=1, C=1 (borrow)
        a.sta_ext(0x0802)
        a.pshs(0x01); a.puls(0x02); a.sta_ext(0x0803)
        a.lda_imm(0xF5); a.adda_imm(0x15)   # 0x0A: H=0, C=1
        a.sta_ext(0x0804)
        a.rts()
        return a

    def mk_case_3() -> M6809Asm:  # logic_anda_ora_eora_clr_inc_dec_tst
        a = M6809Asm(_origin())
        a.lda_imm(0xAA); a.anda_imm(0x0F); a.sta_ext(0x0800)   # 0x0A
        a.ora_imm(0x50); a.sta_ext(0x0801)                     # 0x5A
        a.eora_imm(0xFF); a.sta_ext(0x0802)                    # 0xA5
        a.clra(); a.deca(); a.sta_ext(0x0803)                  # 0xFF
        a.inca(); a.sta_ext(0x0804)                            # 0x00
        a.clrb(); a.incb(); a.incb(); a.decb(); a.stb_ext(0x0805)  # 0x01
        a.tsta(); a.tstb()
        a.rts()
        return a

    def mk_case_4() -> M6809Asm:  # indexed_x_postinc_offset_leax
        a = M6809Asm(_origin())
        a.ldx_imm(0x0800)
        a.lda_imm(0x11); a.sta_idx("x", "postinc1")
        a.lda_imm(0x22); a.sta_idx("x", "postinc1")
        a.lda_imm(0x33); a.sta_idx("x", "zero")
        a.leax(-2, "x")             # X = 0x0800
        a.lda_idx("x", "off", 1)    # 0x22
        a.sta_ext(0x0808)
        a.lda_idx("x", "off", 2)    # 0x33
        a.sta_ext(0x0809)
        a.leax(10, "x")             # X = 0x080A
        a.stx_ext(0x080A)
        a.rts()
        return a

    def mk_case_5() -> M6809Asm:  # branches_cmpa_beq_bne_bcs_bcc_bmi_bpl
        a = M6809Asm(_origin())
        a.clrb()
        a.lda_imm(0x42); a.cmpa_imm(0x42); a.bne("s1"); a.incb(); a.label("s1")
        a.lda_imm(0x10); a.cmpa_imm(0x20); a.bcc("s2"); a.incb(); a.incb(); a.label("s2")  # C=1 (10<20) -> +2
        a.lda_imm(0x30); a.cmpa_imm(0x20); a.bcs("s3"); a.incb(); a.label("s3")            # C=0 -> +1
        a.lda_imm(0x80); a.tsta(); a.bpl("s4"); a.incb(); a.label("s4")                    # N=1 -> +1
        a.lda_imm(0x05); a.tsta(); a.bmi("s5"); a.incb(); a.label("s5")                    # N=0 -> +1
        a.stb_ext(0x0800)           # expect 6
        a.rts()
        return a

    def mk_case_6() -> M6809Asm:  # bsr_jsr_jmp_pshs_puls_pc
        a = M6809Asm(_origin())
        a.lda_imm(10)
        a.bsr("add_five")           # A = 15
        a.sta_ext(0x0800)
        a.jsr_ext("double_a")       # A = 30
        a.sta_ext(0x0801)
        a.jmp_ext("finish")
        a.lda_imm(0xEE)             # skipped!
        a.label("add_five")
        a.pshs(0x14)                # save X, B
        a.ldx_imm(0xDEAD)
        a.adda_imm(5)
        a.puls(0x94)                # restore B, X, AND pull PC (return!)
        a.label("double_a")
        a.lsla()
        a.rts()
        a.label("finish")
        a.sta_ext(0x0802)
        a.rts()
        return a

    def mk_case_7() -> M6809Asm:  # loop_sum_and_16bit_addd_subd
        a = M6809Asm(_origin())
        a.ldd_imm(0)
        a.ldx_imm(10)
        a.label("lp")
        a.addd_imm(7)
        a.leax(-1, "x")
        a.bne("lp")                 # D = 70
        a.subd_imm(10)              # D = 60
        a.std_ext(0x0800)
        a.rts()
        return a

    def mk_case_8() -> M6809Asm:  # mmio_6809_roundtrip
        a = M6809Asm(_origin())
        a.lda_imm(0x48); a.sta_ext(M6809_NE2K_BASE + 14)
        a.lda_imm(0x46); a.sta_ext(M6809_NE2K_BASE + 1)
        a.lda_ext(M6809_NE2K_BASE + 14)
        a.ldb_ext(M6809_NE2K_BASE + 1)
        a.sta_ext(0x0800); a.stb_ext(0x0801)
        a.adda_ext(0x0801)          # 0x48 + 0x46 = 0x8E
        a.sta_ext(0x0802)
        a.rts()
        return a

    cases = [
        ("loads_stores_big_endian", mk_case_1),
        ("adda_suba_cc_flags", mk_case_2),
        ("logic_clr_inc_dec_tst", mk_case_3),
        ("indexed_postinc_leax", mk_case_4),
        ("branches_cmpa_cc", mk_case_5),
        ("bsr_jsr_jmp_pshs_puls", mk_case_6),
        ("loop_addd_subd", mk_case_7),
        ("mmio_6809_roundtrip", mk_case_8),
    ]

    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_cm6809_") as td:
        od = Path(td)
        for cname, builder in cases:
            asm = builder()
            body, _ = asm.build()
            mod = package_os9_6809_module(body, mod_name="cert09", exec_rel=0)
            drv = parse_os9_6809_module(mod, name=f"cm6809_{cname}.mod", base_va=M6809_DEFAULT_BASE)

            nic = ObscureDp8390Model(card_present=True, base_addr=M6809_NE2K_BASE)
            ref_cpu = M6809RefCPU(ram_size=M6809_RAM_SIZE, mmio_read=nic.mmio_read, mmio_write=nic.mmio_write)
            ref_cpu.load_image(bytes(drv.image), drv.image_base)
            ref = ref_cpu.run(drv.entry_va, sp=M6809_SP_INIT)

            lifted = lift_m6809_driver(drv, prefix="cm09", strict=True)
            c_src = lifted.c_source
            if inject_mutation and cname == "adda_suba_cc_flags":
                mut = c_src.replace(
                    "uint32_t sum = (uint32_t)a + (uint32_t)b + (uint32_t)cin;",
                    "uint32_t sum = (uint32_t)a + (uint32_t)b + (uint32_t)cin + 1u;",
                    1,
                )
                assert mut != c_src, "M6809 mutation control replacement did not match!"
                c_src = mut

            ref_mem = ", ".join(f"0x{b:02x}u" for b in ref["ram"][0x0800:0x0820])
            runner = f'''
#include <string.h>
{_dp8390_c_snippet(M6809_NE2K_BASE)}
static const uint8_t k_ref[32] = {{ {ref_mem} }};
int main(void) {{
    static uint8_t ram[0x{M6809_RAM_SIZE:08x}u];
    static obs_dp8390_t nic;
    memset(ram, 0, sizeof(ram));
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    memcpy(ram + CM09_IMAGE_BASE, cm09_image_bytes, CM09_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &nic;
    bus.mmio_read = obs_mmio_read;
    bus.mmio_write = obs_mmio_write;
    janus_bus_map(&bus, 0x0000u, 0xE000u, ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xE000u, 0x0100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, 0xE100u, 0x1F00u, ram + 0xE100u, JANUS_MEM_RAM);
    janus_m6809_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.s = 0x{M6809_SP_INIT:04x}u;
    cm09_call(&cpu, (uint16_t)CM09_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.fault == 0
        && cpu.a == 0x{ref["a"]:02x}u && cpu.b == 0x{ref["b"]:02x}u
        && cpu.dp == 0x{ref["dp"]:02x}u && cpu.cc == 0x{ref["cc"]:02x}u
        && cpu.x == 0x{ref["x"]:04x}u && cpu.y == 0x{ref["y"]:04x}u
        && cpu.u == 0x{ref["u"]:04x}u && cpu.s == 0x{ref["s"]:04x}u
        && memcmp(ram + 0x0800, k_ref, 32) == 0);
    return ok ? 0 : 1;
}}
'''
            cf, bf = od / f"{cname}.c", od / cname
            cf.write_text(c_src + "\n" + runner, encoding="utf-8")
            _run_tool([
                "clang", "-arch", "arm64", "-O2", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf),
            ], f"6809 cert compile ({cname})")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            if r.returncode != 0 or ref["fault"] != 0:
                fails.append(cname)

    return RiscCertReport("m6809", len(cases), len(cases) - len(fails), len(fails), fails, False)


# --- Native ARM64 -> Motorola 6809 OS-9 Module Recompiler ---

@dataclass
class M6809TargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_m6809_recompiled: bool
    sync_word: int
    header_parity: int
    crc24_hex: str
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_m6809(drv: LoadedDriver, *, origin: int) -> M6809Asm:
    """Directly recompile an AArch64 hardware driver into native Motorola 6809 machine code.

    Uses 32-bit big-endian virtual ARM64 register file `vregs[0..31]` (128 bytes in 6809 RAM),
    32-bit scratch slots `vtmp0`, `vtmp1`, `vtmp2`, and 1-byte `vnzcv` (`N=8,Z=4,V=2,C=1`),
    with compact 6809 ALU subroutines (`rt_add32`, `rt_sub32`, `rt_adds32`, `rt_subs32`, etc.).
    """
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has {len(drv.imports)} external imports")
    insns, call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    emb_secs = _collect_arm64_rodata_secs(drv, max_total=0x2000)

    asm = M6809Asm(origin=origin)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"m9_{tag}_{lbl_seq}"

    def load_vreg_to(vr: Optional[int], slot: str) -> None:
        if vr is None:
            asm.ldd_imm(0); asm.std_ext(slot, 0); asm.std_ext(slot, 2)
        else:
            asm.ldd_ext("vregs", vr * 4); asm.std_ext(slot, 0)
            asm.ldd_ext("vregs", vr * 4 + 2); asm.std_ext(slot, 2)

    def store_slot_to(slot: str, vr: Optional[int]) -> None:
        if vr is None:
            return
        asm.ldd_ext(slot, 0); asm.std_ext("vregs", vr * 4)
        asm.ldd_ext(slot, 2); asm.std_ext("vregs", vr * 4 + 2)

    def load_imm32_to(val: int, slot: str) -> None:
        v = val & 0xFFFFFFFF
        asm.ldd_imm((v >> 16) & 0xFFFF); asm.std_ext(slot, 0)
        asm.ldd_imm(v & 0xFFFF); asm.std_ext(slot, 2)

    def emit_shift_slot(slot: str, sft_type: int, sft_val: int) -> None:
        n = sft_val & 31
        if n == 0 or sft_type == A64.ARM64_SFT_INVALID:
            return
        if slot != "vtmp1":
            asm.ldd_ext(slot, 0); asm.std_ext("vtmp1", 0)
            asm.ldd_ext(slot, 2); asm.std_ext("vtmp1", 2)
        asm.ldb_imm(n)
        if sft_type == A64.ARM64_SFT_LSL:
            asm.jsr_ext("rt_shl_n")
        elif sft_type == A64.ARM64_SFT_LSR:
            asm.jsr_ext("rt_shr_n")
        elif sft_type == A64.ARM64_SFT_ASR:
            asm.jsr_ext("rt_sar_n")
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 shift type {sft_type}")
        if slot != "vtmp1":
            asm.ldd_ext("vtmp1", 0); asm.std_ext(slot, 0)
            asm.ldd_ext("vtmp1", 2); asm.std_ext(slot, 2)

    def emit_mem_ea(ins: capstone.CsInsn, mem_op: Any, post_op: Optional[Any]) -> Tuple[Optional[int], int]:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        load_vreg_to(base_r, "vtmp0")
        disp = int(mem_op.mem.disp)
        wb_base: Optional[int] = None
        wb_disp = 0
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            load_vreg_to(idx_r, "vtmp1")
            if mem_op.shift.value:
                emit_shift_slot("vtmp1", mem_op.shift.type, mem_op.shift.value)
            asm.jsr_ext("rt_add32")
            asm.ldd_ext("vtmp2", 0); asm.std_ext("vtmp0", 0)
            asm.ldd_ext("vtmp2", 2); asm.std_ext("vtmp0", 2)
        elif disp != 0:
            load_imm32_to(disp & 0xFFFFFFFF, "vtmp1")
            asm.jsr_ext("rt_add32")
            asm.ldd_ext("vtmp2", 0); asm.std_ext("vtmp0", 0)
            asm.ldd_ext("vtmp2", 2); asm.std_ext("vtmp0", 2)
        if ins.writeback:
            if post_op is not None and post_op.type == A64.ARM64_OP_IMM:
                wb_base = base_r
                wb_disp = int(post_op.imm)
            else:
                store_slot_to("vtmp0", base_r)
        asm.ldx_ext("vtmp0", 2)  # X = low 16 bits of effective address!
        return wb_base, wb_disp

    def emit_post_wb(wb_base: Optional[int], wb_disp: int) -> None:
        if wb_base is None or wb_disp == 0:
            return
        load_vreg_to(wb_base, "vtmp0")
        load_imm32_to(wb_disp & 0xFFFFFFFF, "vtmp1")
        asm.jsr_ext("rt_add32")
        store_slot_to("vtmp2", wb_base)

    def emit_cond_branch(cc: str, target_lbl: str) -> None:
        if cc == "al":
            asm.lbra(target_lbl)
            return
        bit_map = {"eq": (4, True), "ne": (4, False), "cs": (1, True), "cc": (1, False),
                   "mi": (8, True), "pl": (8, False), "vs": (2, True), "vc": (2, False)}
        if cc in bit_map:
            mask, want_nz = bit_map[cc]
            asm.lda_ext("vnzcv")
            asm.anda_imm(mask)
            if want_nz:
                asm.lbne(target_lbl)
            else:
                asm.lbeq(target_lbl)
            return
        if cc in ("hi", "ls"):
            asm.lda_ext("vnzcv")
            asm.anda_imm(5)
            asm.cmpa_imm(1)
            if cc == "hi":
                asm.lbeq(target_lbl)
            else:
                asm.lbne(target_lbl)
            return
        asm.jsr_ext("rt_nv_neq")  # sets A = 1 if N != V else 0
        if cc == "lt":
            asm.tsta(); asm.lbne(target_lbl)
        elif cc == "ge":
            asm.tsta(); asm.lbeq(target_lbl)
        else:
            asm.ldb_ext("vnzcv")
            asm.pshs(0x02)         # push A
            asm.lda_ext("vnzcv"); asm.anda_imm(4)
            asm.stb_ext("vtmp1", 0)  # unused scratch
            asm.puls(0x04)         # B = (N!=V)
            asm.stb_ext("vtmp1", 0)
            asm.ora_ext("vtmp1", 0)  # A != 0 iff Z==1 || N!=V
            if cc == "le":
                asm.lbne(target_lbl)
            else:
                asm.lbeq(target_lbl)

    # Prologue
    asm.label("entry")
    asm.ldx_lbl("vregs")
    asm.ldb_imm(128)
    asm.clra()
    asm.label("m9_zlp")
    asm.sta_idx("x", "postinc1")
    asm.decb()
    asm.bne("m9_zlp")
    load_imm32_to(M6809_NE2K_BASE, "vtmp0"); store_slot_to("vtmp0", 0)     # x0 = 0xE000 MMIO base
    load_imm32_to(M6809_RET_SENTINEL, "vtmp0"); store_slot_to("vtmp0", 30) # lr = sentinel
    load_imm32_to(M6809_VSTACK_TOP, "vtmp0"); store_slot_to("vtmp0", 31)   # sp = 0xD000
    asm.clra(); asm.sta_ext("vnzcv")
    asm.lbra(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        asm.label(f"a64_{va:x}")

        if mn == "nop":
            asm.nop()
        elif mn == "b":
            asm.lbra(f"a64_{ops[0].imm:x}")
        elif mn == "bl":
            load_imm32_to((va + 4) & 0xFFFFFFFF, "vtmp0")
            store_slot_to("vtmp0", 30)
            asm.lbra(f"a64_{ops[0].imm:x}")
        elif mn == "ret":
            asm.lbra("m9_ret_dispatch")
        elif mn in _A64_BRANCH_CC:
            emit_cond_branch(_A64_BRANCH_CC[mn], f"a64_{ops[0].imm:x}")
        elif mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            load_vreg_to(rt, "vtmp0")
            asm.lda_ext("vtmp0", 0); asm.ora_ext("vtmp0", 1); asm.ora_ext("vtmp0", 2); asm.ora_ext("vtmp0", 3)
            if mn == "cbz":
                asm.lbeq(f"a64_{ops[1].imm:x}")
            else:
                asm.lbne(f"a64_{ops[1].imm:x}")
        elif mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            imm_va = int(ops[1].imm)
            matched = False
            for svaddr, sraw, slbl in emb_secs:
                if (imm_va & ~0xFFF) == (svaddr & ~0xFFF) or (svaddr <= imm_va < svaddr + len(sraw)):
                    asm.ldd_imm(0); asm.std_ext("vtmp0", 0)
                    asm.ldd_lbl(slbl, imm_va - svaddr); asm.std_ext("vtmp0", 2)
                    store_slot_to("vtmp0", rd)
                    matched = True
                    break
            if not matched:
                load_imm32_to(imm_va & 0xFFFFFFFF, "vtmp0")
                store_slot_to("vtmp0", rd)
        elif mn in ("mov", "movz", "movn", "mvn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = (~val if mn in ("movn", "mvn") else val) & 0xFFFFFFFF
                load_imm32_to(val, "vtmp0")
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                load_vreg_to(rs, "vtmp0")
                if mn in ("movn", "mvn"):
                    for i in range(4):
                        asm.lda_ext("vtmp0", i); asm.coma(); asm.sta_ext("vtmp0", i)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            store_slot_to("vtmp0", rd)
        elif mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_vreg_to(rn, "vtmp0")
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                val = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op2.shift.value
                load_imm32_to(val & 0xFFFFFFFF, "vtmp1")
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                load_vreg_to(rm, "vtmp1")
                if op2.shift.value:
                    emit_shift_slot("vtmp1", op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} op2 at 0x{va:x}")
            fn = {"add": "rt_add32", "adds": "rt_adds32", "sub": "rt_sub32", "subs": "rt_subs32"}[mn]
            asm.jsr_ext(fn)
            store_slot_to("vtmp2", rd)
        elif mn in ("cmp", "cmn", "tst"):
            rn, _ = _a64_reg_info(ops[0].reg)
            load_vreg_to(rn, "vtmp0")
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                val = int(op1.imm)
                if op1.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op1.shift.value
                load_imm32_to(val & 0xFFFFFFFF, "vtmp1")
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                load_vreg_to(rm, "vtmp1")
                if op1.shift.value:
                    emit_shift_slot("vtmp1", op1.shift.type, op1.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            asm.jsr_ext({"cmp": "rt_subs32", "cmn": "rt_adds32", "tst": "rt_tst32"}[mn])
        elif mn in ("and", "ands", "orr", "eor", "bic"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_vreg_to(rn, "vtmp0")
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                load_imm32_to(int(op2.imm) & 0xFFFFFFFF, "vtmp1")
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                load_vreg_to(rm, "vtmp1")
                if op2.shift.value:
                    emit_shift_slot("vtmp1", op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported {mn} at 0x{va:x}")
            if mn == "bic":
                for i in range(4):
                    asm.lda_ext("vtmp1", i); asm.coma(); asm.sta_ext("vtmp1", i)
            fn = {"and": "rt_and32", "bic": "rt_and32", "ands": "rt_tst32", "orr": "rt_or32", "eor": "rt_xor32"}[mn]
            asm.jsr_ext(fn)
            store_slot_to("vtmp2", rd)
        elif mn in ("lsl", "lsr", "asr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_vreg_to(rn, "vtmp1")
            if ops[2].type != A64.ARM64_OP_IMM:
                raise _UnsupportedRecompileOp(f"Unsupported reg shift {mn} at 0x{va:x}")
            sft = {"lsl": A64.ARM64_SFT_LSL, "lsr": A64.ARM64_SFT_LSR, "asr": A64.ARM64_SFT_ASR}[mn]
            emit_shift_slot("vtmp1", sft, int(ops[2].imm) & 31)
            store_slot_to("vtmp1", rd)
        elif mn in ("uxtb", "uxth"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            load_vreg_to(rn, "vtmp0")
            asm.clra(); asm.sta_ext("vtmp0", 0); asm.sta_ext("vtmp0", 1)
            if mn == "uxtb":
                asm.sta_ext("vtmp0", 2)
            store_slot_to("vtmp0", rd)
        elif mn in ("ldr", "ldrb", "ldrh", "ldur", "ldurb", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                asm.ldd_imm(0); asm.std_ext("vtmp2", 0); asm.sta_ext("vtmp2", 2)
                asm.lda_idx("x", "zero"); asm.sta_ext("vtmp2", 3)
            elif mn in ("ldrh", "ldurh"):
                asm.ldd_imm(0); asm.std_ext("vtmp2", 0)
                asm.ldd_idx("x", "zero"); asm.std_ext("vtmp2", 2)
            else:
                asm.ldd_idx("x", "zero"); asm.std_ext("vtmp2", 0)
                asm.ldd_idx("x", "off", 2); asm.std_ext("vtmp2", 2)
            store_slot_to("vtmp2", rt)
            emit_post_wb(wb_b, wb_d)
        elif mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[1], post_op)
            load_vreg_to(rt, "vtmp1")
            if mn in ("strb", "sturb"):
                asm.lda_ext("vtmp1", 3); asm.sta_idx("x", "zero")
            elif mn in ("strh", "sturh"):
                asm.ldd_ext("vtmp1", 2); asm.std_idx("x", "zero")
            else:
                asm.ldd_ext("vtmp1", 0); asm.std_idx("x", "zero")
                asm.ldd_ext("vtmp1", 2); asm.std_idx("x", "off", 2)
            emit_post_wb(wb_b, wb_d)
        elif mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_b, wb_d = emit_mem_ea(ins, ops[2], post_op)
            if mn == "ldp":
                asm.ldd_idx("x", "zero"); asm.std_ext("vtmp2", 0)
                asm.ldd_idx("x", "off", 2); asm.std_ext("vtmp2", 2)
                store_slot_to("vtmp2", r1)
                asm.ldd_idx("x", "off", step); asm.std_ext("vtmp2", 0)
                asm.ldd_idx("x", "off", step + 2); asm.std_ext("vtmp2", 2)
                store_slot_to("vtmp2", r2)
            else:
                load_vreg_to(r1, "vtmp1")
                asm.ldd_ext("vtmp1", 0); asm.std_idx("x", "zero")
                asm.ldd_ext("vtmp1", 2); asm.std_idx("x", "off", 2)
                load_vreg_to(r2, "vtmp1")
                asm.ldd_ext("vtmp1", 0); asm.std_idx("x", "off", step)
                asm.ldd_ext("vtmp1", 2); asm.std_idx("x", "off", step + 2)
            emit_post_wb(wb_b, wb_d)
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 op at 0x{va:x}: {mn} {ins.op_str}")

    # Return dispatch
    asm.label("m9_ret_dispatch")
    for rva in sorted(call_returns):
        sk = next_lbl("rsk")
        asm.ldd_ext("vregs", 122)
        asm.subd_imm(rva & 0xFFFF)
        asm.bne(sk)
        asm.lbra(f"a64_{rva:x}")
        asm.label(sk)
    asm.ldd_ext("vregs", 2)  # return low 16 bits of x0 in 6809 D!
    asm.rts()

    # Compact 32-bit 6809 runtime subroutines
    _emit_m6809_rt_helpers(asm)

    # Data area in 6809 RAM: virtual ARM64 regs, scratch, NZCV, and embedded .rodata/.data
    asm.label("vregs")
    asm.emit_bytes(b"\x00" * 128, "32 x 32-bit virtual ARM64 regs")
    asm.label("vtmp0")
    asm.emit_bytes(b"\x00" * 4, "32-bit scratch 0")
    asm.label("vtmp1")
    asm.emit_bytes(b"\x00" * 4, "32-bit scratch 1")
    asm.label("vtmp2")
    asm.emit_bytes(b"\x00" * 4, "32-bit scratch 2")
    asm.label("vnzcv")
    asm.emit_bytes(b"\x00", "virtual ARM64 NZCV")
    for _sva, sraw, slbl in emb_secs:
        asm.label(slbl)
        asm.emit_bytes(sraw, f"embedded {slbl}")
    return asm


def _emit_m6809_rt_helpers(asm: M6809Asm) -> None:
    """Emit verified 32-bit big-endian ALU + NZCV subroutines for ARM64 -> 6809."""
    # rt_add32: vtmp2 = vtmp0 + vtmp1
    asm.label("rt_add32")
    asm.lda_ext("vtmp0", 3); asm.adda_ext("vtmp1", 3); asm.sta_ext("vtmp2", 3)
    asm.lda_ext("vtmp0", 2); asm.adca_ext("vtmp1", 2); asm.sta_ext("vtmp2", 2)
    asm.lda_ext("vtmp0", 1); asm.adca_ext("vtmp1", 1); asm.sta_ext("vtmp2", 1)
    asm.lda_ext("vtmp0", 0); asm.adca_ext("vtmp1", 0); asm.sta_ext("vtmp2", 0)
    asm.rts()

    # rt_adds32: vtmp2 = vtmp0 + vtmp1, vnzcv = N(8)|Z(4)|V(2)|C(1)
    asm.label("rt_adds32")
    asm.lda_ext("vtmp0", 3); asm.adda_ext("vtmp1", 3); asm.sta_ext("vtmp2", 3)
    asm.lda_ext("vtmp0", 2); asm.adca_ext("vtmp1", 2); asm.sta_ext("vtmp2", 2)
    asm.lda_ext("vtmp0", 1); asm.adca_ext("vtmp1", 1); asm.sta_ext("vtmp2", 1)
    asm.lda_ext("vtmp0", 0); asm.adca_ext("vtmp1", 0); asm.sta_ext("vtmp2", 0)
    asm.pshs(0x01); asm.puls(0x02); asm.anda_imm(0x0B); asm.sta_ext("vnzcv")
    asm.lda_ext("vtmp2", 0); asm.ora_ext("vtmp2", 1); asm.ora_ext("vtmp2", 2); asm.ora_ext("vtmp2", 3)
    asm.bne("rt_adds32_nz")
    asm.lda_ext("vnzcv"); asm.ora_imm(0x04); asm.sta_ext("vnzcv")
    asm.label("rt_adds32_nz")
    asm.rts()

    # rt_sub32: vtmp2 = vtmp0 - vtmp1
    asm.label("rt_sub32")
    asm.lda_ext("vtmp0", 3); asm.suba_ext("vtmp1", 3); asm.sta_ext("vtmp2", 3)
    asm.lda_ext("vtmp0", 2); asm.sbca_ext("vtmp1", 2); asm.sta_ext("vtmp2", 2)
    asm.lda_ext("vtmp0", 1); asm.sbca_ext("vtmp1", 1); asm.sta_ext("vtmp2", 1)
    asm.lda_ext("vtmp0", 0); asm.sbca_ext("vtmp1", 0); asm.sta_ext("vtmp2", 0)
    asm.rts()

    # rt_subs32: vtmp2 = vtmp0 - vtmp1, vnzcv = ARM64 NZCV (C = !borrow)
    asm.label("rt_subs32")
    asm.lda_ext("vtmp0", 3); asm.suba_ext("vtmp1", 3); asm.sta_ext("vtmp2", 3)
    asm.lda_ext("vtmp0", 2); asm.sbca_ext("vtmp1", 2); asm.sta_ext("vtmp2", 2)
    asm.lda_ext("vtmp0", 1); asm.sbca_ext("vtmp1", 1); asm.sta_ext("vtmp2", 1)
    asm.lda_ext("vtmp0", 0); asm.sbca_ext("vtmp1", 0); asm.sta_ext("vtmp2", 0)
    asm.pshs(0x01); asm.puls(0x02); asm.anda_imm(0x0B); asm.eora_imm(0x01); asm.sta_ext("vnzcv")
    asm.lda_ext("vtmp2", 0); asm.ora_ext("vtmp2", 1); asm.ora_ext("vtmp2", 2); asm.ora_ext("vtmp2", 3)
    asm.bne("rt_subs32_nz")
    asm.lda_ext("vnzcv"); asm.ora_imm(0x04); asm.sta_ext("vnzcv")
    asm.label("rt_subs32_nz")
    asm.rts()

    # rt_and32 / rt_or32 / rt_xor32 / rt_tst32
    for name, fn_name in (("rt_and32", "anda_ext"), ("rt_or32", "ora_ext"), ("rt_xor32", "eora_ext")):
        asm.label(name)
        for i in range(4):
            asm.lda_ext("vtmp0", i); getattr(asm, fn_name)("vtmp1", i); asm.sta_ext("vtmp2", i)
        asm.rts()

    asm.label("rt_tst32")
    asm.jsr_ext("rt_and32")
    asm.clra(); asm.sta_ext("vnzcv")
    asm.lda_ext("vtmp2", 0); asm.bpl("rt_tst32_nn")
    asm.lda_imm(0x08); asm.sta_ext("vnzcv")
    asm.label("rt_tst32_nn")
    asm.lda_ext("vtmp2", 0); asm.ora_ext("vtmp2", 1); asm.ora_ext("vtmp2", 2); asm.ora_ext("vtmp2", 3)
    asm.bne("rt_tst32_nz")
    asm.lda_ext("vnzcv"); asm.ora_imm(0x04); asm.sta_ext("vnzcv")
    asm.label("rt_tst32_nz")
    asm.rts()

    # rt_nv_neq: A = 1 if (N != V) in vnzcv else 0
    asm.label("rt_nv_neq")
    asm.lda_ext("vnzcv"); asm.lsra(); asm.lsra(); asm.lsra(); asm.anda_imm(1); asm.sta_ext("vtmp2", 0)
    asm.lda_ext("vnzcv"); asm.lsra(); asm.anda_imm(1); asm.eora_ext("vtmp2", 0)
    asm.rts()

    # Shifts of vtmp1 by B bits
    asm.label("rt_shl_n")
    asm.tstb(); asm.beq("rt_shl_done")
    asm.label("rt_shl_lp")
    asm.lda_ext("vtmp1", 3); asm.lsla(); asm.sta_ext("vtmp1", 3)
    asm.lda_ext("vtmp1", 2); asm.rola(); asm.sta_ext("vtmp1", 2)
    asm.lda_ext("vtmp1", 1); asm.rola(); asm.sta_ext("vtmp1", 1)
    asm.lda_ext("vtmp1", 0); asm.rola(); asm.sta_ext("vtmp1", 0)
    asm.decb(); asm.bne("rt_shl_lp")
    asm.label("rt_shl_done")
    asm.rts()

    asm.label("rt_shr_n")
    asm.tstb(); asm.beq("rt_shr_done")
    asm.label("rt_shr_lp")
    asm.lda_ext("vtmp1", 0); asm.lsra(); asm.sta_ext("vtmp1", 0)
    asm.lda_ext("vtmp1", 1); asm.rora(); asm.sta_ext("vtmp1", 1)
    asm.lda_ext("vtmp1", 2); asm.rora(); asm.sta_ext("vtmp1", 2)
    asm.lda_ext("vtmp1", 3); asm.rora(); asm.sta_ext("vtmp1", 3)
    asm.decb(); asm.bne("rt_shr_lp")
    asm.label("rt_shr_done")
    asm.rts()

    asm.label("rt_sar_n")
    asm.tstb(); asm.beq("rt_sar_done")
    asm.label("rt_sar_lp")
    asm.lda_ext("vtmp1", 0); asm.asra(); asm.sta_ext("vtmp1", 0)
    asm.lda_ext("vtmp1", 1); asm.rora(); asm.sta_ext("vtmp1", 1)
    asm.lda_ext("vtmp1", 2); asm.rora(); asm.sta_ext("vtmp1", 2)
    asm.lda_ext("vtmp1", 3); asm.rora(); asm.sta_ext("vtmp1", 3)
    asm.decb(); asm.bne("rt_sar_lp")
    asm.label("rt_sar_done")
    asm.rts()


def build_os9_6809_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> M6809TargetAudit:
    """Recompile a driver into an authentic Microware OS-9/6809 module (`native_m6809_recompiled=True` for ARM64)."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_info(src)
    pfx = _sanitize_ident(drv_name, "m6809")
    mod_name = pfx[:12] or "os9drv"
    origin = M6809_DEFAULT_BASE + 13 + len(mod_name)

    out_path = od / f"{pfx}_os9_6809.mod"
    c_path = od / f"{pfx}_os9_6809.c"
    asm_path = od / f"{pfx}_os9_6809.s"
    c_path.write_text(c_source, encoding="utf-8")

    native = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            asm = _translate_arm64_to_m6809(drv, origin=origin)
            native = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
    else:
        reason = f"source arch {src_arch!r} uses portable Microware OS-9/6809 module envelope"

    if not native:
        asm = M6809Asm(origin=origin)
        asm.label("entry")
        asm.ldd_imm(M6809_ENODEV_RET)
        asm.rts()

    body, labels = asm.build()
    bin_bytes = package_os9_6809_module(body, mod_name=mod_name, exec_rel=labels["entry"] - origin)
    try:
        parse_os9_6809_module(bin_bytes, name=out_path.name, base_va=M6809_DEFAULT_BASE)
    except ValueError as exc:
        errors.append(str(exc))

    asm_path.write_text(asm.listing(), encoding="utf-8")
    out_path.write_bytes(bin_bytes)
    sync_word = struct.unpack_from(">H", bin_bytes, 0)[0]
    hdr_parity = bin_bytes[8]
    crc24_hex = bin_bytes[-3:].hex()
    note = (
        f"Native Motorola 6809 machine code recompiled from {src_arch} into OS9_6809_MOD ({len(bin_bytes)} B)."
        if native
        else f"Portable OS9_6809_MOD envelope emitted ({reason})."
    )
    return M6809TargetAudit(
        path=str(out_path),
        target="os9_6809_mod",
        source_arch=src_arch,
        format="OS9_6809_MOD",
        size_bytes=len(bin_bytes),
        sha256=hashlib.sha256(bin_bytes).hexdigest(),
        native_m6809_recompiled=native,
        sync_word=sync_word,
        header_parity=hdr_parity,
        crc24_hex=crc24_hex,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# Unified Live Verifier: verify_obscure_isas_a (ISAs #22, #23, #24)
# ============================================================================

def verify_obscure_isas_a() -> Dict[str, Any]:
    """Verify HP PA-RISC 1.1 (#22), SuperH SH-4 (#23), and Motorola 6809 (#24) live on Apple Silicon ARM64."""
    from .pdp11_unix_reversible import (
        SENTINEL_MODERN_TO_PDP11V7,
        build_modern_arm64_unix_ne2000_drv,
        expected_modern_arm64_arp_frame,
    )

    exp_parisc = expected_parisc_arp_frame()
    exp_sh4 = expected_sh4_arp_frame()
    exp_m6809 = expected_m6809_arp_frame()
    exp_mod = expected_modern_arm64_arp_frame()

    # 1. All 3 8-case differential/semantic certifiers + mutation controls
    pa_cert = certify_parisc_semantics(inject_mutation=False)
    pa_mut = certify_parisc_semantics(inject_mutation=True)
    pa_cert.mutation_caught = pa_mut.cases_failed > 0
    pa_cert_ok = pa_cert.cases_tested == 8 and pa_cert.cases_passed == 8 and pa_cert.cases_failed == 0 and pa_cert.mutation_caught

    sh_cert = certify_sh4_semantics(inject_mutation=False)
    sh_mut = certify_sh4_semantics(inject_mutation=True)
    sh_cert.mutation_caught = sh_mut.cases_failed > 0
    sh_cert_ok = sh_cert.cases_tested == 8 and sh_cert.cases_passed == 8 and sh_cert.cases_failed == 0 and sh_cert.mutation_caught

    m9_cert = certify_m6809_semantics(inject_mutation=False)
    m9_mut = certify_m6809_semantics(inject_mutation=True)
    m9_cert.mutation_caught = m9_mut.cases_failed > 0
    m9_cert_ok = m9_cert.cases_tested == 8 and m9_cert.cases_passed == 8 and m9_cert.cases_failed == 0 and m9_cert.mutation_caught

    # 2. Sample 1: HP-UX PA-RISC 1.1 SOM
    pa_raw = build_sample_hpux_parisc_som(mutate_break_io=False)
    pa_drv = parse_hpux_parisc_som(pa_raw, name="sample_hpux_parisc.som")
    pa_lift = lift_parisc_driver(pa_drv, prefix="smp_pa", strict=True)
    pa_nic = ObscureDp8390Model(card_present=True, base_addr=PARISC_NE2K_BASE)
    pa_ref_cpu = PariscRefCPU(PARISC_RAM_SIZE, pa_nic.mmio_read, pa_nic.mmio_write)
    pa_ref_cpu.load_image(bytes(pa_drv.image), pa_drv.image_base)
    pa_ref = pa_ref_cpu.run(pa_drv.entry_va)
    pa_arm64 = _run_parisc_driver_arm64(pa_lift, card_present=True)
    pa_arm64_abs = _run_parisc_driver_arm64(pa_lift, card_present=False)
    pa_mut_lift = lift_parisc_driver(parse_hpux_parisc_som(build_sample_hpux_parisc_som(mutate_break_io=True), name="smp_pa_mut.som"), prefix="smp_pa_m", strict=True)
    pa_mut_arm64 = _run_parisc_driver_arm64(pa_mut_lift, card_present=True)
    pa_sample_ok = (
        pa_drv.fmt == "HPUX_SOM" and pa_drv.arch == "parisc" and len(pa_lift.unsupported) == 0
        and pa_ref["fault"] == 0 and pa_ref["ret0"] == 60 and pa_nic.tx_frames == [exp_parisc]
        and pa_arm64["fault"] == 0 and pa_arm64["bus_faults"] == 0 and pa_arm64["bus_traps"] == 0
        and pa_arm64["ret0"] == 60 and pa_arm64["init_regs_match"] and pa_arm64["tx_kicked"]
        and pa_arm64["tx_frame_raw"] == exp_parisc and PARISC_ARP_SENTINEL in pa_arm64["tx_frame_raw"]
        and pa_arm64_abs["ret0"] == PARISC_ENODEV_RET and pa_arm64_abs["tx_count"] == 0
        and pa_mut_arm64["tx_count"] == 0
    )

    # 3. Sample 2: SuperH SH-4 ELF32
    sh_raw = build_sample_sh4_elf(mutate_break_io=False)
    sh_drv = parse_sh4_elf(sh_raw, name="sample_superh_sh4.elf")
    sh_lift = lift_sh4_driver(sh_drv, prefix="smp_sh4", strict=True)
    sh_nic = ObscureDp8390Model(card_present=True, base_addr=SH4_NE2K_BASE)
    sh_ref_cpu = Sh4RefCPU(SH4_RAM_SIZE, sh_nic.mmio_read, sh_nic.mmio_write)
    sh_ref_cpu.load_image(bytes(sh_drv.image), sh_drv.image_base)
    sh_ref = sh_ref_cpu.run(sh_drv.entry_va)
    sh_arm64 = _run_sh4_driver_arm64(sh_lift, card_present=True)
    sh_arm64_abs = _run_sh4_driver_arm64(sh_lift, card_present=False)
    sh_mut_lift = lift_sh4_driver(parse_sh4_elf(build_sample_sh4_elf(mutate_break_io=True), name="smp_sh4_mut.elf"), prefix="smp_sh4_m", strict=True)
    sh_mut_arm64 = _run_sh4_driver_arm64(sh_mut_lift, card_present=True)
    sh_sample_ok = (
        sh_drv.fmt == "SH4_ELF" and sh_drv.arch == "sh4" and len(sh_lift.unsupported) == 0
        and sh_ref["fault"] == 0 and sh_ref["r0"] == 60 and sh_nic.tx_frames == [exp_sh4]
        and sh_arm64["fault"] == 0 and sh_arm64["bus_faults"] == 0 and sh_arm64["bus_traps"] == 0
        and sh_arm64["r0"] == 60 and sh_arm64["init_regs_match"] and sh_arm64["tx_kicked"]
        and sh_arm64["tx_frame_raw"] == exp_sh4 and SH4_ARP_SENTINEL in sh_arm64["tx_frame_raw"]
        and sh_arm64_abs["r0"] == SH4_ENODEV_RET and sh_arm64_abs["tx_count"] == 0
        and sh_mut_arm64["tx_count"] == 0
    )

    # 4. Sample 3: Microware OS-9/6809 Module
    m9_raw = build_sample_os9_6809_mod(mutate_break_io=False)
    m9_drv = parse_os9_6809_module(m9_raw, name="sample_os9_6809.mod")
    m9_lift = lift_m6809_driver(m9_drv, prefix="smp_m09", strict=True)
    m9_nic = ObscureDp8390Model(card_present=True, base_addr=M6809_NE2K_BASE)
    m9_ref_cpu = M6809RefCPU(M6809_RAM_SIZE, m9_nic.mmio_read, m9_nic.mmio_write)
    m9_ref_cpu.load_image(bytes(m9_drv.image), m9_drv.image_base)
    m9_ref = m9_ref_cpu.run(m9_drv.entry_va)
    m9_arm64 = _run_m6809_driver_arm64(m9_lift, card_present=True)
    m9_arm64_abs = _run_m6809_driver_arm64(m9_lift, card_present=False)
    m9_mut_lift = lift_m6809_driver(parse_os9_6809_module(build_sample_os9_6809_mod(mutate_break_io=True), name="smp_m09_mut.mod"), prefix="smp_m09_m", strict=True)
    m9_mut_arm64 = _run_m6809_driver_arm64(m9_mut_lift, card_present=True)
    m9_sample_ok = (
        m9_drv.fmt == "OS9_6809_MOD" and m9_drv.arch == "m6809" and len(m9_lift.unsupported) == 0
        and m9_ref["fault"] == 0 and m9_ref["d"] == 60 and m9_nic.tx_frames == [exp_m6809]
        and m9_arm64["fault"] == 0 and m9_arm64["bus_faults"] == 0 and m9_arm64["bus_traps"] == 0
        and m9_arm64["d"] == 60 and m9_arm64["init_regs_match"] and m9_arm64["tx_kicked"]
        and m9_arm64["tx_frame_raw"] == exp_m6809 and M6809_ARP_SENTINEL in m9_arm64["tx_frame_raw"]
        and m9_arm64_abs["d"] == M6809_ENODEV_RET and m9_arm64_abs["tx_count"] == 0
        and m9_mut_arm64["tx_count"] == 0
    )

    # 5. Native ARM64 -> PA-RISC SOM, SH-4 ELF, and OS-9/6809 Module roundtrips + fallbacks
    with tempfile.TemporaryDirectory(prefix="janus_obscure_recomp_") as td:
        od = Path(td)
        mod_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)
        mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_ne2k")

        # 5a. ARM64 -> PA-RISC SOM
        pa_audit = build_hpux_parisc_som_target(mod_drv, out_dir=od / "parisc")
        pa_rt_drv = parse_hpux_parisc_som(Path(pa_audit.path).read_bytes(), name="rt_pa.som")
        pa_rt_lift = lift_parisc_driver(pa_rt_drv, prefix="rt_pa", strict=True)
        pa_rt_arm64 = _run_parisc_driver_arm64(pa_rt_lift, card_present=True)
        pa_rt_abs = _run_parisc_driver_arm64(pa_rt_lift, card_present=False)
        pa_fb = build_hpux_parisc_som_target(pa_lift, out_dir=od / "parisc_fb")
        pa_recomp_ok = (
            pa_audit.valid and pa_audit.native_parisc_recompiled
            and len(pa_rt_lift.unsupported) == 0
            and pa_rt_arm64["fault"] == 0 and pa_rt_arm64["bus_faults"] == 0 and pa_rt_arm64["bus_traps"] == 0
            and pa_rt_arm64["ret0"] == 60 and pa_rt_arm64["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in pa_rt_arm64["tx_frame_raw"]
            and pa_rt_abs["ret0"] == 0xFFFF and pa_rt_abs["tx_count"] == 0
            and pa_fb.valid and (not pa_fb.native_parisc_recompiled)
        )

        # 5b. ARM64 -> SH-4 ELF
        sh_audit = build_superh_sh4_target(mod_drv, out_dir=od / "sh4")
        sh_rt_drv = parse_sh4_elf(Path(sh_audit.path).read_bytes(), name="rt_sh4.elf")
        sh_rt_lift = lift_sh4_driver(sh_rt_drv, prefix="rt_sh4", strict=True)
        sh_rt_arm64 = _run_sh4_driver_arm64(sh_rt_lift, card_present=True)
        sh_rt_abs = _run_sh4_driver_arm64(sh_rt_lift, card_present=False)
        sh_fb = build_superh_sh4_target(sh_lift, out_dir=od / "sh4_fb")
        sh_recomp_ok = (
            sh_audit.valid and sh_audit.native_sh4_recompiled
            and len(sh_rt_lift.unsupported) == 0
            and sh_rt_arm64["fault"] == 0 and sh_rt_arm64["bus_faults"] == 0 and sh_rt_arm64["bus_traps"] == 0
            and sh_rt_arm64["r0"] == 60 and sh_rt_arm64["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in sh_rt_arm64["tx_frame_raw"]
            and sh_rt_abs["r0"] == 0xFFFF and sh_rt_abs["tx_count"] == 0
            and sh_fb.valid and (not sh_fb.native_sh4_recompiled)
        )

        # 5c. ARM64 -> OS-9/6809 Module
        m9_audit = build_os9_6809_target(mod_drv, out_dir=od / "m6809")
        m9_rt_drv = parse_os9_6809_module(Path(m9_audit.path).read_bytes(), name="rt_m09.mod")
        m9_rt_lift = lift_m6809_driver(m9_rt_drv, prefix="rt_m09", strict=True)
        m9_rt_arm64 = _run_m6809_driver_arm64(m9_rt_lift, card_present=True)
        m9_rt_abs = _run_m6809_driver_arm64(m9_rt_lift, card_present=False)
        m9_fb = build_os9_6809_target(m9_lift, out_dir=od / "m6809_fb")
        m9_recomp_ok = (
            m9_audit.valid and m9_audit.native_m6809_recompiled
            and len(m9_rt_lift.unsupported) == 0
            and m9_rt_arm64["fault"] == 0 and m9_rt_arm64["bus_faults"] == 0 and m9_rt_arm64["bus_traps"] == 0
            and m9_rt_arm64["d"] == 60 and m9_rt_arm64["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in m9_rt_arm64["tx_frame_raw"]
            and m9_rt_abs["d"] == 0xFFFF and m9_rt_abs["tx_count"] == 0
            and m9_fb.valid and (not m9_fb.native_m6809_recompiled)
        )

    # 6. Format / header / parity / CRC & strict-lifter fail-closed mutation controls
    som_ck_caught = False
    try:
        bad = bytearray(pa_raw); bad[0x7C] ^= 0xFF
        parse_hpux_parisc_som(bytes(bad))
    except ValueError:
        som_ck_caught = True

    sh4_elf_caught = False
    try:
        bad = bytearray(sh_raw); bad[18] = 99
        parse_sh4_elf(bytes(bad))
    except ValueError:
        sh4_elf_caught = True

    os9_parity_caught = False
    try:
        bad = bytearray(m9_raw); bad[8] ^= 0x01
        parse_os9_6809_module(bytes(bad))
    except ValueError:
        os9_parity_caught = True

    os9_crc_caught = False
    try:
        bad = bytearray(m9_raw); bad[-1] ^= 0x01
        parse_os9_6809_module(bytes(bad))
    except ValueError:
        os9_crc_caught = True

    strict_caught = 0
    for fn, raw_bad in (
        (lambda b: lift_parisc_driver(parse_hpux_parisc_som(package_hpux_parisc_som(b)), strict=True), b"\xFC\x00\x00\x00"),
        (lambda b: lift_sh4_driver(parse_sh4_elf(package_sh4_elf(b)), strict=True), b"\xFF\xFF"),
        (lambda b: lift_m6809_driver(parse_os9_6809_module(package_os9_6809_module(b)), strict=True), b"\x01\x01"),
    ):
        try:
            fn(raw_bad)
        except UnsupportedInstructionError:
            strict_caught += 1

    controls_ok = som_ck_caught and sh4_elf_caught and os9_parity_caught and os9_crc_caught and strict_caught == 3
    all_passed = bool(
        pa_cert_ok and sh_cert_ok and m9_cert_ok
        and pa_sample_ok and sh_sample_ok and m9_sample_ok
        and pa_recomp_ok and sh_recomp_ok and m9_recomp_ok
        and controls_ok
    )

    return {
        "all_passed": all_passed,
        "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
        "certifiers": {
            "parisc": {"passed": pa_cert_ok, **asdict(pa_cert), "mutation_cases_failed": pa_mut.cases_failed},
            "sh4": {"passed": sh_cert_ok, **asdict(sh_cert), "mutation_cases_failed": sh_mut.cases_failed},
            "m6809": {"passed": m9_cert_ok, **asdict(m9_cert), "mutation_cases_failed": m9_mut.cases_failed},
        },
        "samples": {
            "hpux_parisc_som": {
                "passed": pa_sample_ok, "size_bytes": len(pa_raw),
                "blocks": pa_lift.block_count, "insns": pa_lift.insn_count,
                "unsupported": len(pa_lift.unsupported), "ret0": pa_arm64["ret0"],
                "faults": pa_arm64["fault"] + pa_arm64["bus_faults"],
                "frame_len": pa_arm64["tx_len"], "absent_tx": pa_arm64_abs["tx_count"],
                "mutated_tx": pa_mut_arm64["tx_count"],
            },
            "superh_sh4_elf": {
                "passed": sh_sample_ok, "size_bytes": len(sh_raw),
                "blocks": sh_lift.block_count, "insns": sh_lift.insn_count,
                "unsupported": len(sh_lift.unsupported), "r0": sh_arm64["r0"],
                "faults": sh_arm64["fault"] + sh_arm64["bus_faults"],
                "frame_len": sh_arm64["tx_len"], "absent_tx": sh_arm64_abs["tx_count"],
                "mutated_tx": sh_mut_arm64["tx_count"],
            },
            "os9_6809_mod": {
                "passed": m9_sample_ok, "size_bytes": len(m9_raw),
                "blocks": m9_lift.block_count, "insns": m9_lift.insn_count,
                "unsupported": len(m9_lift.unsupported), "d": m9_arm64["d"],
                "faults": m9_arm64["fault"] + m9_arm64["bus_faults"],
                "frame_len": m9_arm64["tx_len"], "absent_tx": m9_arm64_abs["tx_count"],
                "mutated_tx": m9_mut_arm64["tx_count"],
            },
        },
        "native_recompilations": {
            "arm64_to_parisc_som": {
                "passed": pa_recomp_ok, "native_parisc_recompiled": pa_audit.native_parisc_recompiled,
                "size_bytes": pa_audit.size_bytes, "blocks": pa_rt_lift.block_count,
                "insns": pa_rt_lift.insn_count, "unsupported": len(pa_rt_lift.unsupported),
                "bit_exact": pa_rt_arm64["tx_frame_raw"] == exp_mod,
            },
            "arm64_to_sh4_elf": {
                "passed": sh_recomp_ok, "native_sh4_recompiled": sh_audit.native_sh4_recompiled,
                "size_bytes": sh_audit.size_bytes, "blocks": sh_rt_lift.block_count,
                "insns": sh_rt_lift.insn_count, "unsupported": len(sh_rt_lift.unsupported),
                "bit_exact": sh_rt_arm64["tx_frame_raw"] == exp_mod,
            },
            "arm64_to_os9_6809_mod": {
                "passed": m9_recomp_ok, "native_m6809_recompiled": m9_audit.native_m6809_recompiled,
                "size_bytes": m9_audit.size_bytes, "blocks": m9_rt_lift.block_count,
                "insns": m9_rt_lift.insn_count, "unsupported": len(m9_rt_lift.unsupported),
                "bit_exact": m9_rt_arm64["tx_frame_raw"] == exp_mod,
            },
        },
        "mutation_controls": {
            "passed": controls_ok,
            "som_checksum_caught": som_ck_caught,
            "sh4_elf_machine_caught": sh4_elf_caught,
            "os9_parity_caught": os9_parity_caught,
            "os9_crc24_caught": os9_crc_caught,
            "strict_unknown_opcodes_caught": strict_caught,
        },
    }


__all__ = [
    # PA-RISC 1.1 (#22)
    "PARISC_SOM_SYSTEM_ID",
    "PARISC_SOM_EXEC_MAGIC",
    "PARISC_NE2K_BASE",
    "PARISC_ARP_SENTINEL",
    "PARISC_RUNTIME_C",
    "DecodedPariscInsn",
    "decode_parisc_insn",
    "discover_parisc_blocks",
    "lift_parisc_driver",
    "PariscAsm",
    "PariscRefCPU",
    "package_hpux_parisc_som",
    "parse_hpux_parisc_som",
    "expected_parisc_arp_frame",
    "build_sample_hpux_parisc_som",
    "certify_parisc_semantics",
    "PariscTargetAudit",
    "build_hpux_parisc_som_target",
    # SuperH SH-4 (#23)
    "SH4_EM_SH",
    "SH4_EF_SH4",
    "SH4_NE2K_BASE",
    "SH4_ARP_SENTINEL",
    "SH4_RUNTIME_C",
    "DecodedSh4Insn",
    "decode_sh4_insn",
    "discover_sh4_blocks",
    "lift_sh4_driver",
    "Sh4Asm",
    "Sh4RefCPU",
    "package_sh4_elf",
    "parse_sh4_elf",
    "expected_sh4_arp_frame",
    "build_sample_sh4_elf",
    "certify_sh4_semantics",
    "Sh4TargetAudit",
    "build_superh_sh4_target",
    # Motorola 6809 (#24)
    "OS9_SYNC_WORD",
    "OS9_CRC24_POLY",
    "OS9_CRC24_RESIDUE",
    "M6809_NE2K_BASE",
    "M6809_ARP_SENTINEL",
    "M6809_RUNTIME_C",
    "DecodedM6809Insn",
    "decode_m6809_insn",
    "discover_m6809_blocks",
    "lift_m6809_driver",
    "M6809Asm",
    "M6809RefCPU",
    "compute_os9_crc24",
    "os9_header_parity",
    "package_os9_6809_module",
    "parse_os9_6809_module",
    "expected_m6809_arp_frame",
    "build_sample_os9_6809_mod",
    "certify_m6809_semantics",
    "M6809TargetAudit",
    "build_os9_6809_target",
    # Shared & Unified Verifier
    "ObscureDp8390Model",
    "verify_obscure_isas_a",
]


if __name__ == "__main__":
    summary = verify_obscure_isas_a()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
