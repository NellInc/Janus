"""Clean-room Critical Infrastructure, Automotive, Medical & Pre-Boot Suite for JANUS-AOT (Pass 23):
  - CPU ISA #31: Infineon TriCore (`arch="tricore"`, format `TRICORE_ELF`, `EM_TRICORE=44`)
  - CPU ISA #32: Texas Instruments MSP430 (`arch="msp430"`, format `MSP430_ELF`, `EM_MSP430=105`)
  - IEC 61131-3 PLC Instruction List / Ladder Lifter (`PLC_IEC61131` -> W^X C + zero-import `wasm32`)
  - 6 Critical Infrastructure, Pre-Boot & Peripheral Targets:
      1. `tricore_ecu_elf` (native ARM64 -> TriCore ELF32 machine-code recompiler)
      2. `msp430_pump_elf` (native ARM64 -> MSP430 ELF32 machine-code recompiler)
      3. `plc_iec61131_wasm` (IEC 61131-3 safety interlock -> freestanding `wasm32`)
      4. `uefi_dxe_option_rom` (PE32+ x86_64 `Subsystem=11`, valid checksum, NX/ASLR, 0 RWX)
      5. `openbmc_ast_fit` (Aspeed AST2600 ARM32 OpenBMC FIT `0xD00DFEED` + SHA-256 + W^X)
      6. `peripheral_twain_uvc_bridge` (ARM64 Mach-O `.dylib` TWAIN/SANE, UVC, FireWire 1394 bridge)
  - 5 Live ARM64 `-O2 -Wall -Wextra -Werror` Critical Infrastructure & Medical Harnesses:
      1. `scada_modbus_dnp3_iec61850`
      2. `automotive_canfd_nmea2000_guard`
      3. `rail_etcs_telegram_validator`
      4. `medical_dicom_hl7_infusion_gateway`
      5. `plc_iec61131_safety_interlock_live`
  - Unified verifier (`verify_infra_medical_and_preboot`) with 6/6 parser/W^X/strict-opcode mutation controls.

Clean-room Apache-2.0 implementation. 100% Rosetta-free on Apple Silicon ARM64.

Evidence boundary:
  Clean-room lifting, certifiers, PLC-to-WASM compilation, and critical-infrastructure/medical
  harnesses verify lifted C/WASM/ARM64 behavior in software. They do not constitute regulatory
  or functional-safety certification (FDA 510(k)/PMA, IEC 62304, IEC 61508 SIL, ISO 26262
  ASIL, EN 50128/50129, or DO-178C), and deploying onto OEM-locked hardware (TriCore HSM,
  MSP430 JTAG fuse, UEFI Secure Boot db/KEK signing, or OpenBMC Root of Trust) requires OEM
  keys or unlocked firmware targets.
"""
from __future__ import annotations

import ctypes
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
    import pefile
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    pefile = None  # type: ignore[assignment]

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
try:
    from .pdp11_unix_reversible import (
        SENTINEL_MODERN_TO_PDP11V7,
        build_modern_arm64_unix_ne2000_drv,
        expected_modern_arm64_arp_frame,
    )
except ImportError:  # pragma: no cover - slim Pyodide browser bundle
    SENTINEL_MODERN_TO_PDP11V7 = b""
    build_modern_arm64_unix_ne2000_drv = None  # type: ignore[assignment]
    expected_modern_arm64_arp_frame = None  # type: ignore[assignment]
from .runtime_h import RUNTIME_HEADER


# ============================================================================
# Shared Helpers: Bitwise, Toolchains, DP8390 Model, ARM64 Discovery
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


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def _sanitize_ident(name: str, fallback: str = "janus") -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", (name or "").lower()).strip("_")
    if not out or out[0].isdigit():
        out = f"{fallback}_{out}" if out else fallback
    return out[:48]


def _find_arm64_clang() -> str:
    for cand in ("/usr/bin/clang", "/opt/homebrew/opt/llvm/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found for Apple Silicon ARM64")


def _find_llvm_clang() -> str:
    for cand in ("/opt/homebrew/opt/llvm/bin/clang", "/usr/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No LLVM clang compiler found")


def _find_lld_link() -> str:
    for cand in (
        "/opt/homebrew/bin/lld-link",
        "/opt/homebrew/opt/lld/bin/lld-link",
        "/opt/homebrew/opt/llvm/bin/lld-link",
    ):
        if Path(cand).is_file():
            return cand
    found = shutil.which("lld-link")
    if found:
        return found
    raise RuntimeError("No lld-link linker found")


def _find_ld_lld() -> str:
    for cand in (
        "/opt/homebrew/bin/ld.lld",
        "/opt/homebrew/opt/lld/bin/ld.lld",
        "/opt/homebrew/opt/llvm/bin/ld.lld",
    ):
        if Path(cand).is_file():
            return cand
    found = shutil.which("ld.lld")
    if found:
        return found
    raise RuntimeError("No ld.lld linker found")


def _find_wasm_ld() -> str:
    for cand in (
        "/opt/homebrew/bin/wasm-ld",
        "/opt/homebrew/opt/lld/bin/wasm-ld",
        "/opt/homebrew/opt/llvm/bin/wasm-ld",
    ):
        if Path(cand).is_file():
            return cand
    found = shutil.which("wasm-ld")
    if found:
        return found
    raise RuntimeError("No wasm-ld linker found")


def _find_node() -> str:
    found = shutil.which("node")
    if found:
        return found
    for cand in (
        "/opt/homebrew/opt/node@24/bin/node",
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
    ):
        if Path(cand).is_file():
            return cand
    raise RuntimeError("No node runtime found")


def _run_cmd(cmd: List[str], label: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def _compile_and_run_arm64(c_source: str, label: str, opt: str = "-O2") -> str:
    clang = _find_arm64_clang()
    with tempfile.TemporaryDirectory(prefix="janus_infra_arm64_") as td:
        cf = Path(td) / "harness.c"
        bf = Path(td) / "harness"
        cf.write_text(c_source, encoding="utf-8")
        _run_cmd(
            [
                clang, "-arch", "arm64", opt,
                "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable",
                str(cf), "-o", str(bf),
            ],
            f"ARM64 clang ({label})",
        )
        proc = _run_cmd([str(bf)], f"ARM64 exec ({label})")
        return proc.stdout


def _build_arp_frame(mac: bytes, sentinel: bytes) -> bytes:
    """Build a canonical 60-byte Ethernet ARP frame embedding a 24-byte sentinel."""
    assert len(mac) == 6
    assert len(sentinel) == 24
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC
    frame.extend(mac)                                          # 6..11:  Src MAC
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Req
    frame.extend(mac)                                          # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP
    frame.extend(bytes([10, 0, 2, 2]))                         # 32..35: Target IP
    frame.extend(sentinel)                                     # 36..59: 24-byte sentinel
    assert len(frame) == 60
    return bytes(frame)


class InfraDp8390Model:
    """Clean-room DP8390/NE2000 16-register MMIO hardware model for reference CPU tests."""

    def __init__(self, card_present: bool = True, base_addr: int = 0x20000300) -> None:
        self.card_present = card_present
        self.base_addr = base_addr
        self.regs = bytearray(16)
        self.sram = bytearray(0x10000)
        self.dma_addr = 0
        self.dma_rem = 0
        self.dma_write_active = False
        self.dma_bytes_written = 0
        self.tx_kicked = False
        self.tx_frames: List[bytes] = []

    def mmio_read(self, addr: int, width: int = 1) -> Optional[int]:
        if not (self.base_addr <= addr <= self.base_addr + 0x0F):
            return None
        if not self.card_present:
            return {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        off = addr - self.base_addr
        val = 0
        for i in range(width):
            b = self.regs[off + i] if (off + i) <= 0x0F else 0
            val |= (b & 0xFF) << (8 * i)
        return val

    def mmio_write(self, addr: int, val: int, width: int = 1) -> Optional[bool]:
        if not (self.base_addr <= addr <= self.base_addr + 0x0F):
            return None
        if not self.card_present:
            return True
        off = addr - self.base_addr
        for i in range(width):
            if off + i <= 0x0F:
                self._write_byte(off + i, (val >> (8 * i)) & 0xFF)
        return True

    def _write_byte(self, reg: int, val: int) -> None:
        val &= 0xFF
        if reg == 0x07:
            self.regs[0x07] &= (~val) & 0xFF
            return
        if reg == 0x0F:
            self.regs[0x0F] = val
            if self.dma_write_active and self.dma_rem > 0:
                self.sram[self.dma_addr & 0xFFFF] = val
                self.dma_addr = (self.dma_addr + 1) & 0xFFFF
                self.dma_rem -= 1
                self.dma_bytes_written += 1
                if self.dma_rem == 0:
                    self.dma_write_active = False
                    self.regs[0x07] |= 0x40
            return
        self.regs[reg] = val
        if reg == 0x00:
            rd_cmd = (val >> 3) & 0x07
            if rd_cmd == 0x02:
                self.dma_addr = self.regs[0x08] | (self.regs[0x09] << 8)
                self.dma_rem = self.regs[0x0A] | (self.regs[0x0B] << 8)
                self.dma_write_active = self.dma_rem > 0
            elif rd_cmd == 0x04:
                self.dma_write_active = False
            if (val & 0x07) == 0x06:
                tx_start = self.regs[0x04] << 8
                tx_len = self.regs[0x05] | (self.regs[0x06] << 8)
                if 0 < tx_len <= 1536 and tx_start + tx_len <= len(self.sram):
                    self.tx_frames.append(bytes(self.sram[tx_start : tx_start + tx_len]))
                    self.tx_kicked = True
                    self.regs[0x07] |= 0x02

    def init_regs_match(self) -> bool:
        return (
            self.regs[0x0E] == 0x48
            and self.regs[0x01] == 0x46
            and self.regs[0x02] == 0x80
            and self.regs[0x03] == 0x46
            and self.regs[0x0C] == 0x04
            and self.regs[0x0D] == 0x00
        )


def _dp8390_c_snippet(base_addr: int) -> str:
    return f'''
typedef struct infra_dp8390 {{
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
}} infra_dp8390_t;

static uint32_t infra_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    infra_dp8390_t *nic = (infra_dp8390_t *)bus->user_ctx;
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

static void infra_dp8390_wbyte(infra_dp8390_t *nic, uint32_t reg, uint8_t b) {{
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
            nic->dma_addr = (uint16_t)(nic->regs[0x08] | ((uint16_t)nic->regs[0x09] << 8));
            nic->dma_rem  = (uint16_t)(nic->regs[0x0A] | ((uint16_t)nic->regs[0x0B] << 8));
            nic->dma_write_active = (nic->dma_rem > 0u) ? 1 : 0;
        }} else if (rd_cmd == 0x04u) {{
            nic->dma_write_active = 0;
        }}
        if ((b & 0x07u) == 0x06u) {{
            uint32_t tx_start = ((uint32_t)nic->regs[0x04]) << 8;
            uint16_t tx_len = (uint16_t)(nic->regs[0x05] | ((uint16_t)nic->regs[0x06] << 8));
            if (tx_len > 0u && tx_len <= 256u && tx_start + tx_len <= 0x10000u) {{
                for (uint16_t i = 0; i < tx_len; ++i) nic->tx_frame[i] = nic->sram[tx_start + i];
                nic->tx_len = tx_len;
                nic->tx_kicked = 1;
                nic->tx_count++;
                nic->regs[0x07] |= 0x02u;
            }}
        }}
    }}
}}

static void infra_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    infra_dp8390_t *nic = (infra_dp8390_t *)bus->user_ctx;
    if (addr < 0x{base_addr:08x}u || addr > 0x{base_addr + 0x0F:08x}u) return;
    if (!nic->card_present) return;
    uint32_t off = addr - 0x{base_addr:08x}u;
    for (int i = 0; i < width; ++i) {{
        if (off + (uint32_t)i <= 0x0Fu) {{
            infra_dp8390_wbyte(nic, off + (uint32_t)i, (uint8_t)((val >> (8 * i)) & 0xFFu));
        }}
    }}
}}
'''


class _UnsupportedRecompileOp(ValueError):
    """Raised when an AArch64 instruction falls outside direct native recompilation scope."""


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

_A64_CC_CONST: Dict[int, str] = (
    {
        A64.ARM64_CC_EQ: "eq", A64.ARM64_CC_NE: "ne",
        A64.ARM64_CC_HS: "cs", A64.ARM64_CC_LO: "cc",
        A64.ARM64_CC_MI: "mi", A64.ARM64_CC_PL: "pl",
        A64.ARM64_CC_VS: "vs", A64.ARM64_CC_VC: "vc",
        A64.ARM64_CC_HI: "hi", A64.ARM64_CC_LS: "ls",
        A64.ARM64_CC_GE: "ge", A64.ARM64_CC_LT: "lt",
        A64.ARM64_CC_GT: "gt", A64.ARM64_CC_LE: "le",
        A64.ARM64_CC_AL: "al", A64.ARM64_CC_NV: "al",
    }
    if A64 is not None
    else {}
)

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
    """Discover all reachable AArch64 instructions from `drv.entry_va`."""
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


def _package_elf32_lsb(
    code: bytes,
    data: bytes,
    *,
    e_machine: int,
    code_va: int,
    data_va: int,
    entry_va: int,
) -> bytes:
    """Package code + data into a clean W^X ELF32 little-endian executable."""
    ehdr_size = 52
    phdr_size = 32
    shdr_size = 40
    phnum = 2 if data else 1
    code_off = _align_up(ehdr_size + phnum * phdr_size, 16)
    data_off = _align_up(code_off + len(code), 16)

    shstrtab = bytearray(b"\x00")
    off_text = len(shstrtab); shstrtab.extend(b".text\x00")
    off_data = len(shstrtab); shstrtab.extend(b".data\x00")
    off_shstr = len(shstrtab); shstrtab.extend(b".shstrtab\x00")

    shstr_off = _align_up(data_off + len(data), 16)
    shoff = _align_up(shstr_off + len(shstrtab), 16)
    shnum = 4 if data else 3
    shstrndx = 3 if data else 2

    e_ident = bytes([
        0x7F, ord("E"), ord("L"), ord("F"),
        1,  # ELFCLASS32
        1,  # ELFDATA2LSB
        1,  # EV_CURRENT
        0,  # ELFOSABI_NONE
    ]) + b"\x00" * 8

    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,              # ET_EXEC
        e_machine,
        1,              # EV_CURRENT
        entry_va & 0xFFFFFFFF,
        ehdr_size,      # e_phoff
        shoff,          # e_shoff
        0,              # e_flags
        ehdr_size,
        phdr_size,
        phnum,
        shdr_size,
        shnum,
        shstrndx,
    )
    assert len(ehdr) == ehdr_size

    # PT_LOAD: R|X for .text, R|W for .data (strictly W^X clean)
    ph_text = struct.pack(
        "<IIIIIIII",
        1,              # PT_LOAD
        code_off,
        code_va & 0xFFFFFFFF,
        code_va & 0xFFFFFFFF,
        len(code),
        len(code),
        5,              # PF_R | PF_X
        16,
    )
    ph_data = struct.pack(
        "<IIIIIIII",
        1,              # PT_LOAD
        data_off,
        data_va & 0xFFFFFFFF,
        data_va & 0xFFFFFFFF,
        len(data),
        len(data),
        6,              # PF_R | PF_W
        16,
    )

    sh_null = b"\x00" * shdr_size
    sh_text = struct.pack(
        "<IIIIIIIIII",
        off_text, 1, 0x6, code_va & 0xFFFFFFFF, code_off, len(code), 0, 0, 4, 0,
    )
    sh_data = struct.pack(
        "<IIIIIIIIII",
        off_data, 1, 0x3, data_va & 0xFFFFFFFF, data_off, len(data), 0, 0, 4, 0,
    )
    sh_shstr = struct.pack(
        "<IIIIIIIIII",
        off_shstr, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0,
    )

    out = bytearray(ehdr)
    out.extend(ph_text)
    if data:
        out.extend(ph_data)
    out.extend(b"\x00" * (code_off - len(out)))
    out.extend(code)
    out.extend(b"\x00" * (data_off - len(out)))
    out.extend(data)
    out.extend(b"\x00" * (shstr_off - len(out)))
    out.extend(shstrtab)
    out.extend(b"\x00" * (shoff - len(out)))
    out.extend(sh_null)
    out.extend(sh_text)
    if data:
        out.extend(sh_data)
    out.extend(sh_shstr)
    return bytes(out)


def _parse_elf32_lsb_arch(
    raw: bytes,
    *,
    expected_em: int,
    fmt_name: str,
    arch_name: str,
    name: str,
    source_path: str,
) -> LoadedDriver:
    """Parse an authentic ELF32 LSB image for a specific `e_machine`, enforcing W^X."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        raise ValueError(f"{fmt_name}: invalid ELF magic")
    if raw[4] != 1 or raw[5] != 1:
        raise ValueError(f"{fmt_name}: expected ELF32 LSB, got class={raw[4]} data={raw[5]}")
    e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = (
        struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)
    )
    if e_machine != expected_em:
        raise ValueError(f"{fmt_name}: e_machine={e_machine} != expected {expected_em}")

    # Validate program headers for W^X
    for i in range(e_phnum):
        poff = e_phoff + i * e_phentsz
        if poff + 32 > len(raw):
            raise ValueError(f"{fmt_name}: truncated program header {i}")
        p_type, _p_off, _p_va, _p_pa, _p_fsz, _p_msz, p_flags, _p_align = struct.unpack_from("<IIIIIIII", raw, poff)
        if p_type == 1 and (p_flags & 0x3) == 0x3:
            raise ValueError(f"{fmt_name}: W^X violation in PT_LOAD segment {i} (PF_W|PF_X)")

    # Parse sections
    shstr = b""
    if e_shnum > 0 and e_shstrndx < e_shnum:
        soff = e_shoff + e_shstrndx * e_shentsz
        if soff + 40 <= len(raw):
            _, _, _, _, st_off, st_sz, _, _, _, _ = struct.unpack_from("<IIIIIIIIII", raw, soff)
            shstr = raw[st_off : st_off + st_sz]

    alloc_secs: List[Tuple[str, int, int, bytes, int]] = []
    for i in range(e_shnum):
        soff = e_shoff + i * e_shentsz
        if soff + 40 > len(raw):
            raise ValueError(f"{fmt_name}: truncated section header {i}")
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _, _, _, _ = struct.unpack_from("<IIIIIIIIII", raw, soff)
        if not (sh_flags & 0x2) or sh_size == 0:
            continue
        if (sh_flags & 0x1) and (sh_flags & 0x4):
            raise ValueError(f"{fmt_name}: W^X violation in section {i} (SHF_WRITE|SHF_EXECINSTR)")
        sname = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace") if shstr else f".sec{i}"
        sbytes = b"\x00" * sh_size if sh_type == 8 else raw[sh_offset : sh_offset + sh_size]
        ch = IMAGE_SCN_MEM_READ
        if sh_flags & 0x1:
            ch |= IMAGE_SCN_MEM_WRITE
        if sh_flags & 0x4:
            ch |= IMAGE_SCN_MEM_EXECUTE
        alloc_secs.append((sname, sh_addr, sh_size, sbytes, ch))

    if not alloc_secs:
        raise ValueError(f"{fmt_name}: no allocatable sections found")

    min_va = min(a[1] for a in alloc_secs)
    max_end = max(a[1] + a[2] for a in alloc_secs)
    if max_end - min_va > 0x01000000:
        raise ValueError(f"{fmt_name}: virtual address span too large ({max_end - min_va} B)")

    img = bytearray(max_end - min_va)
    sections: List[SectionInfo] = []
    for sname, sva, ssz, sbytes, ch in alloc_secs:
        rel = sva - min_va
        img[rel : rel + len(sbytes)] = sbytes
        sections.append(SectionInfo(name=sname, vaddr=sva, vsize=ssz, raw_size=len(sbytes), characteristics=ch))

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt=fmt_name,
        arch=arch_name,
        image_base=min_va,
        entry_va=e_entry,
        image=img,
        sections=sections,
        exports={f"{arch_name}_entry": e_entry},
    )


# ============================================================================
# ISA #31: Infineon TriCore (`arch="tricore"`, format `TRICORE_ELF`, EM=44)
# ============================================================================

EM_TRICORE = 44  # 0x2C
TRICORE_RET_SENTINEL = 0xFFFFFFF0
TRICORE_SP_INIT = 0xD000F000
TRICORE_DSPR_BASE = 0xD0000000
TRICORE_DSPR_SIZE = 0x00010000
TRICORE_DEFAULT_BASE = 0x80001000
TRICORE_NE2K_BASE = 0x20000300
TRICORE_ENODEV_RET = 0xFFFFFFED  # -19 (-ENODEV)

TRICORE_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x31, 0xEC, 0x01])
SENTINEL_TRICORE_ECU = b"JANUS-TRICORE-ECU-SAFE!!"
assert len(SENTINEL_TRICORE_ECU) == 24

TRICORE_RUNTIME_C = r'''#ifndef JANUS_TRICORE_RUNTIME_DEFINED
#define JANUS_TRICORE_RUNTIME_DEFINED

#ifndef JANUS_BUS_RW_ALIASES_DEFINED
#define JANUS_BUS_RW_ALIASES_DEFINED
JANUS_INLINE uint8_t  janus_bus_read8(janus_bus_t *bus, uint32_t addr)  { return janus_mem_r8(bus, addr); }
JANUS_INLINE uint16_t janus_bus_read16(janus_bus_t *bus, uint32_t addr) { return janus_mem_r16(bus, addr); }
JANUS_INLINE uint32_t janus_bus_read32(janus_bus_t *bus, uint32_t addr) { return janus_mem_r32(bus, addr); }
JANUS_INLINE void janus_bus_write8(janus_bus_t *bus, uint32_t addr, uint8_t val)   { janus_mem_w8(bus, addr, val); }
JANUS_INLINE void janus_bus_write16(janus_bus_t *bus, uint32_t addr, uint16_t val) { janus_mem_w16(bus, addr, val); }
JANUS_INLINE void janus_bus_write32(janus_bus_t *bus, uint32_t addr, uint32_t val) { janus_mem_w32(bus, addr, val); }
#endif /* JANUS_BUS_RW_ALIASES_DEFINED */

#ifndef TRICORE_RET_SENTINEL
#define TRICORE_RET_SENTINEL 0xFFFFFFF0u
#endif
#ifndef TRICORE_SP_INIT
#define TRICORE_SP_INIT 0xD000F000u
#endif

typedef struct janus_tricore_cpu janus_tricore_cpu_t;
typedef void (*janus_tricore_import_fn)(janus_tricore_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_tricore_cpu {
    uint32_t d[16];       /* Data registers D0..D15 (d[2] = return value) */
    uint32_t a[16];       /* Address registers A0..A15 (a[10] = SP, a[11] = RA) */
    uint32_t pc;
    uint32_t psw;
    janus_bus_t *bus;
    janus_tricore_import_fn on_import;
    uint64_t block_count;
    uint32_t halted;
    uint32_t fault;
};

JANUS_INLINE uint8_t tricore_r8(janus_tricore_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_bus_read8(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint16_t tricore_r16(janus_tricore_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint16_t v = janus_bus_read16(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint32_t tricore_r32(janus_tricore_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint32_t v = janus_bus_read32(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void tricore_w8(janus_tricore_cpu_t *c, uint32_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write8(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void tricore_w16(janus_tricore_cpu_t *c, uint32_t addr, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write16(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void tricore_w32(janus_tricore_cpu_t *c, uint32_t addr, uint32_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write32(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE uint32_t tricore_sh(uint32_t val, uint32_t cnt_raw) {
    int32_t cnt = (int32_t)((cnt_raw & 0x3Fu) << 26) >> 26; /* sext6 */
    if (cnt == 0) return val;
    if (cnt > 0) return (cnt >= 32) ? 0u : (val << (uint32_t)cnt);
    uint32_t r = (uint32_t)(-cnt);
    return (r >= 32u) ? 0u : (val >> r);
}

JANUS_INLINE uint32_t tricore_sha(uint32_t val, uint32_t cnt_raw) {
    int32_t cnt = (int32_t)((cnt_raw & 0x3Fu) << 26) >> 26;
    if (cnt == 0) return val;
    if (cnt > 0) return (cnt >= 32) ? 0u : (val << (uint32_t)cnt);
    uint32_t r = (uint32_t)(-cnt);
    if (r >= 32u) return (val & 0x80000000u) ? 0xFFFFFFFFu : 0u;
    return (uint32_t)((int32_t)val >> r);
}

JANUS_INLINE uint32_t tricore_add_psw(janus_tricore_cpu_t *c, uint32_t a, uint32_t b) {
    uint64_t full = (uint64_t)a + (uint64_t)b;
    uint32_t res = (uint32_t)full;
    uint32_t psw = c->psw & 0x07FFFFFFu;
    if (full >> 32) psw |= (1u << 31); /* C */
    if (((~(a ^ b)) & (a ^ res)) & 0x80000000u) psw |= (1u << 30); /* V */
    c->psw = psw;
    return res;
}

JANUS_INLINE uint32_t tricore_sub_psw(janus_tricore_cpu_t *c, uint32_t a, uint32_t b) {
    uint32_t res = a - b;
    uint32_t psw = c->psw & 0x07FFFFFFu;
    if (a >= b) psw |= (1u << 31); /* C */
    if (((a ^ b) & (a ^ res)) & 0x80000000u) psw |= (1u << 30); /* V */
    c->psw = psw;
    return res;
}

#endif /* JANUS_TRICORE_RUNTIME_DEFINED */
'''


def _tc_encode_off10(off: int) -> Tuple[int, int]:
    if not (-512 <= off <= 511):
        raise ValueError(f"TriCore off10 out of range: {off}")
    u = off & 0x3FF
    return (u & 0x3F), ((u >> 6) & 0xF)


def _tc_decode_off10(w: int) -> int:
    u = ((w >> 16) & 0x3F) | (((w >> 28) & 0xF) << 6)
    return _sext(u, 10)


def _tc_encode_off16(off: int) -> Tuple[int, int, int]:
    if not (-32768 <= off <= 32767):
        raise ValueError(f"TriCore off16 out of range: {off}")
    u = off & 0xFFFF
    return (u & 0x3F), ((u >> 6) & 0xF), ((u >> 10) & 0x3F)


def _tc_decode_off16(w: int) -> int:
    u = ((w >> 16) & 0x3F) | (((w >> 28) & 0xF) << 6) | (((w >> 22) & 0x3F) << 10)
    return _sext(u, 16)


@dataclass
class DecodedTriCoreInsn:
    address: int
    size: int
    raw: bytes
    word: int
    mnemonic: str
    op_str: str
    op1: int
    op2: int = 0
    ra: int = 0
    rb: int = 0
    rc: int = 0
    imm: int = 0
    target: Optional[int] = None


def decode_tricore_insn(word: int, pc: int) -> Optional[DecodedTriCoreInsn]:
    """Decode a 32-bit little-endian Infineon TriCore TC1.6 instruction."""
    w = word & 0xFFFFFFFF
    raw = struct.pack("<I", w)
    op1 = w & 0xFF
    ra = (w >> 8) & 0xF
    rb = (w >> 12) & 0xF
    rc = (w >> 28) & 0xF

    if op1 == 0x0D:
        op2 = (w >> 22) & 0x3F
        if op2 == 0x00:
            return DecodedTriCoreInsn(pc, 4, raw, w, "NOP", "", op1, op2)
        if op2 == 0x06:
            return DecodedTriCoreInsn(pc, 4, raw, w, "RET", "", op1, op2)
        return None

    if op1 == 0xAD:
        const9 = (w >> 12) & 0x1FF
        return DecodedTriCoreInsn(pc, 4, raw, w, "SYSCALL", f"0x{const9:x}", op1, 0, imm=const9)

    if op1 == 0x3B:
        imm = _sext16((w >> 12) & 0xFFFF)
        return DecodedTriCoreInsn(pc, 4, raw, w, "MOV", f"d{rc}, #{imm}", op1, 0, rc=rc, imm=imm)

    if op1 == 0xBB:
        imm = (w >> 12) & 0xFFFF
        return DecodedTriCoreInsn(pc, 4, raw, w, "MOV.U", f"d{rc}, #0x{imm:04x}", op1, 0, rc=rc, imm=imm)

    if op1 == 0x7B:
        imm = (w >> 12) & 0xFFFF
        return DecodedTriCoreInsn(pc, 4, raw, w, "MOVH", f"d{rc}, #0x{imm:04x}", op1, 0, rc=rc, imm=imm)

    if op1 == 0x91:
        imm = (w >> 12) & 0xFFFF
        return DecodedTriCoreInsn(pc, 4, raw, w, "MOVH.A", f"a{rc}, #0x{imm:04x}", op1, 0, rc=rc, imm=imm)

    if op1 == 0x1B:
        imm = _sext16((w >> 12) & 0xFFFF)
        return DecodedTriCoreInsn(pc, 4, raw, w, "ADDI", f"d{rc}, d{ra}, #{imm}", op1, 0, ra=ra, rc=rc, imm=imm)

    if op1 == 0xD9:
        off16 = _tc_decode_off16(w)
        return DecodedTriCoreInsn(pc, 4, raw, w, "LEA", f"a{ra}, [a{rb}]{off16}", op1, 0, ra=ra, rb=rb, imm=off16)

    if op1 == 0x0B:
        op2 = (w >> 20) & 0xFF
        if op2 == 0x00:
            return DecodedTriCoreInsn(pc, 4, raw, w, "ADD", f"d{rc}, d{ra}, d{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        if op2 == 0x08:
            return DecodedTriCoreInsn(pc, 4, raw, w, "SUB", f"d{rc}, d{ra}, d{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        if op2 == 0x1F:
            return DecodedTriCoreInsn(pc, 4, raw, w, "MOV", f"d{rc}, d{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        return None

    if op1 == 0x0F:
        op2 = (w >> 20) & 0xFF
        names = {0x00: "SH", 0x01: "SHA", 0x08: "AND", 0x0A: "OR", 0x0C: "XOR"}
        mn = names.get(op2)
        if mn is None:
            return None
        return DecodedTriCoreInsn(pc, 4, raw, w, mn, f"d{rc}, d{ra}, d{rb}", op1, op2, ra=ra, rb=rb, rc=rc)

    if op1 == 0x01:
        op2 = (w >> 20) & 0xFF
        if op2 == 0x00:
            return DecodedTriCoreInsn(pc, 4, raw, w, "MOV.AA", f"a{rc}, a{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        if op2 == 0x01:
            return DecodedTriCoreInsn(pc, 4, raw, w, "ADD.A", f"a{rc}, a{ra}, a{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        if op2 == 0x02:
            return DecodedTriCoreInsn(pc, 4, raw, w, "SUB.A", f"a{rc}, a{ra}, a{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        if op2 == 0x4C:
            return DecodedTriCoreInsn(pc, 4, raw, w, "MOV.D", f"d{rc}, a{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        if op2 == 0x63:
            return DecodedTriCoreInsn(pc, 4, raw, w, "MOV.A", f"a{rc}, d{ra}", op1, op2, ra=ra, rb=rb, rc=rc)
        return None

    if op1 == 0x73:
        op2 = (w >> 16) & 0xFF
        if op2 == 0x0A:
            return DecodedTriCoreInsn(pc, 4, raw, w, "MUL", f"d{rc}, d{ra}, d{rb}", op1, op2, ra=ra, rb=rb, rc=rc)
        return None

    if op1 == 0x09:
        op2 = (w >> 22) & 0x3F
        off10 = _tc_decode_off10(w)
        ld_names = {0x20: "LD.B", 0x21: "LD.BU", 0x22: "LD.H", 0x23: "LD.HU", 0x24: "LD.W", 0x26: "LD.A"}
        mn = ld_names.get(op2)
        if mn is None:
            return None
        dst_prefix = "a" if op2 == 0x26 else "d"
        return DecodedTriCoreInsn(pc, 4, raw, w, mn, f"{dst_prefix}{ra}, [a{rb}]{off10}", op1, op2, ra=ra, rb=rb, imm=off10)

    if op1 == 0x89:
        op2 = (w >> 22) & 0x3F
        off10 = _tc_decode_off10(w)
        st_names = {0x20: "ST.B", 0x22: "ST.H", 0x24: "ST.W", 0x26: "ST.A"}
        mn = st_names.get(op2)
        if mn is None:
            return None
        src_prefix = "a" if op2 == 0x26 else "d"
        return DecodedTriCoreInsn(pc, 4, raw, w, mn, f"[a{rb}]{off10}, {src_prefix}{ra}", op1, op2, ra=ra, rb=rb, imm=off10)

    if op1 in (0x5F, 0x3F, 0xBF):
        bit31 = (w >> 31) & 1
        disp15 = _sext((w >> 16) & 0x7FFF, 15)
        tgt = (pc + disp15 * 2) & 0xFFFFFFFF
        mn_map = {
            (0x5F, 0): "JEQ", (0x5F, 1): "JNE",
            (0x3F, 0): "JLT", (0x3F, 1): "JGE",
            (0xBF, 0): "JLT.U", (0xBF, 1): "JGE.U",
        }
        mn = mn_map[(op1, bit31)]
        return DecodedTriCoreInsn(pc, 4, raw, w, mn, f"d{ra}, d{rb}, 0x{tgt:08x}", op1, bit31, ra=ra, rb=rb, target=tgt)

    if op1 in (0x1D, 0x6D):
        disp24 = _sext(((w >> 16) & 0xFFFF) | (((w >> 8) & 0xFF) << 16), 24)
        tgt = (pc + disp24 * 2) & 0xFFFFFFFF
        mn = "J" if op1 == 0x1D else "CALL"
        return DecodedTriCoreInsn(pc, 4, raw, w, mn, f"0x{tgt:08x}", op1, 0, target=tgt)

    if op1 == 0x2D:
        op2 = (w >> 20) & 0xFF
        if op2 == 0x03:
            return DecodedTriCoreInsn(pc, 4, raw, w, "JI", f"a{ra}", op1, op2, ra=ra)
        return None

    return None


def discover_tricore_blocks(
    drv: LoadedDriver,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedTriCoreInsn]], List[str]]:
    """Recursive-descent basic block discovery for Infineon TriCore."""
    seeds: List[int] = [drv.entry_va]
    if extra_seeds:
        seeds.extend(extra_seeds)
    for exp_va in drv.exports.values():
        if drv.is_code_va(exp_va) and exp_va not in seeds:
            seeds.append(exp_va)

    leaders: Set[int] = set()
    queue: List[int] = []
    insns: Dict[int, DecodedTriCoreInsn] = {}
    unsupported: List[str] = []

    def add_leader(va: int) -> None:
        if drv.is_code_va(va) and drv.va_in_image(va + 3) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    for s in seeds:
        add_leader(s)

    while queue:
        va = queue.pop()
        while va not in insns and drv.is_code_va(va) and drv.va_in_image(va + 3):
            raw4 = drv.read_bytes(va, 4)
            word = struct.unpack("<I", raw4)[0]
            ins = decode_tricore_insn(word, va)
            if ins is None:
                msg = f"Unsupported TriCore opcode 0x{word:08X} at 0x{va:08X}"
                unsupported.append(msg)
                if strict:
                    raise UnsupportedInstructionError(msg)
                break
            insns[va] = ins
            mn = ins.mnemonic
            nxt = (va + 4) & 0xFFFFFFFF
            if mn in ("J",):
                if ins.target is not None:
                    add_leader(ins.target)
                break
            if mn == "CALL":
                if ins.target is not None:
                    add_leader(ins.target)
                add_leader(nxt)
                break
            if mn in ("RET", "JI"):
                break
            if mn in ("JEQ", "JNE", "JLT", "JGE", "JLT.U", "JGE.U"):
                if ins.target is not None:
                    add_leader(ins.target)
                add_leader(nxt)
                break
            va = nxt

    blocks: Dict[int, List[DecodedTriCoreInsn]] = {}
    for start in sorted(leaders):
        if start not in insns:
            continue
        blk: List[DecodedTriCoreInsn] = []
        va = start
        while va in insns:
            if va != start and va in leaders:
                break
            ins = insns[va]
            blk.append(ins)
            if ins.mnemonic in ("J", "CALL", "RET", "JI", "JEQ", "JNE", "JLT", "JGE", "JLT.U", "JGE.U"):
                break
            va = (va + 4) & 0xFFFFFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_tricore_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
) -> LiftResult:
    """Lift an Infineon TriCore `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix if prefix is not None else drv.name, "tricore")
    upfx = pfx.upper()
    blocks, unsupported = discover_tricore_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable TriCore basic blocks discovered in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:08x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:08X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        TRICORE_RUNTIME_C,
        f"/* Lifted Infineon TriCore Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:08X}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:08X}u",
        f"static const uint8_t {pfx}_image_bytes[{len(drv.image)}] = {{",
    ]
    for i in range(0, len(drv.image), 16):
        chunk = drv.image[i : i + 16]
        lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_tricore_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_tricore_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_tricore_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            lines.append(f"    /* 0x{ins.address:08X}: {ins.raw.hex()} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:08X}u;")
            mn = ins.mnemonic
            nxt = (ins.address + 4) & 0xFFFFFFFF

            if mn == "NOP":
                lines.append("    (void)0;")
            elif mn == "SYSCALL":
                lines.append(
                    f"    if (c->on_import) {{ c->on_import(c, {ins.imm}u, \"tricore_syscall\"); }}"
                    f" else {{ c->psw |= 1u; }}"
                )
            elif mn == "MOV" and ins.op1 == 0x3B:
                lines.append(f"    c->d[{ins.rc}] = 0x{ins.imm & 0xFFFFFFFF:08X}u;")
            elif mn == "MOV.U":
                lines.append(f"    c->d[{ins.rc}] = 0x{ins.imm & 0xFFFF:08X}u;")
            elif mn == "MOVH":
                lines.append(f"    c->d[{ins.rc}] = 0x{(ins.imm & 0xFFFF) << 16:08X}u;")
            elif mn == "MOVH.A":
                lines.append(f"    c->a[{ins.rc}] = 0x{(ins.imm & 0xFFFF) << 16:08X}u;")
            elif mn == "ADDI":
                lines.append(f"    c->d[{ins.rc}] = tricore_add_psw(c, c->d[{ins.ra}], 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "LEA":
                lines.append(f"    c->a[{ins.ra}] = c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u;")
            elif mn == "MOV" and ins.op1 == 0x0B:
                lines.append(f"    c->d[{ins.rc}] = c->d[{ins.rb}];")
            elif mn == "ADD":
                lines.append(f"    c->d[{ins.rc}] = tricore_add_psw(c, c->d[{ins.ra}], c->d[{ins.rb}]);")
            elif mn == "SUB":
                lines.append(f"    c->d[{ins.rc}] = tricore_sub_psw(c, c->d[{ins.ra}], c->d[{ins.rb}]);")
            elif mn == "AND":
                lines.append(f"    c->d[{ins.rc}] = c->d[{ins.ra}] & c->d[{ins.rb}];")
            elif mn == "OR":
                lines.append(f"    c->d[{ins.rc}] = c->d[{ins.ra}] | c->d[{ins.rb}];")
            elif mn == "XOR":
                lines.append(f"    c->d[{ins.rc}] = c->d[{ins.ra}] ^ c->d[{ins.rb}];")
            elif mn == "SH":
                lines.append(f"    c->d[{ins.rc}] = tricore_sh(c->d[{ins.ra}], c->d[{ins.rb}]);")
            elif mn == "SHA":
                lines.append(f"    c->d[{ins.rc}] = tricore_sha(c->d[{ins.ra}], c->d[{ins.rb}]);")
            elif mn == "MUL":
                lines.append(f"    c->d[{ins.rc}] = (uint32_t)(c->d[{ins.ra}] * c->d[{ins.rb}]);")
            elif mn == "MOV.AA":
                lines.append(f"    c->a[{ins.rc}] = c->a[{ins.rb}];")
            elif mn == "ADD.A":
                lines.append(f"    c->a[{ins.rc}] = c->a[{ins.ra}] + c->a[{ins.rb}];")
            elif mn == "SUB.A":
                lines.append(f"    c->a[{ins.rc}] = c->a[{ins.ra}] - c->a[{ins.rb}];")
            elif mn == "MOV.D":
                lines.append(f"    c->d[{ins.rc}] = c->a[{ins.rb}];")
            elif mn == "MOV.A":
                lines.append(f"    c->a[{ins.rc}] = c->d[{ins.ra}];")
            elif mn == "LD.B":
                lines.append(f"    c->d[{ins.ra}] = (uint32_t)(int32_t)(int8_t)tricore_r8(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "LD.BU":
                lines.append(f"    c->d[{ins.ra}] = (uint32_t)tricore_r8(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "LD.H":
                lines.append(f"    c->d[{ins.ra}] = (uint32_t)(int32_t)(int16_t)tricore_r16(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "LD.HU":
                lines.append(f"    c->d[{ins.ra}] = (uint32_t)tricore_r16(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "LD.W":
                lines.append(f"    c->d[{ins.ra}] = tricore_r32(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "LD.A":
                lines.append(f"    c->a[{ins.ra}] = tricore_r32(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u);")
            elif mn == "ST.B":
                lines.append(f"    tricore_w8(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u, (uint8_t)c->d[{ins.ra}]);")
            elif mn == "ST.H":
                lines.append(f"    tricore_w16(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u, (uint16_t)c->d[{ins.ra}]);")
            elif mn == "ST.W":
                lines.append(f"    tricore_w32(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u, c->d[{ins.ra}]);")
            elif mn == "ST.A":
                lines.append(f"    tricore_w32(c, c->a[{ins.rb}] + 0x{ins.imm & 0xFFFFFFFF:08X}u, c->a[{ins.ra}]);")
            elif mn in ("JEQ", "JNE", "JLT", "JGE", "JLT.U", "JGE.U"):
                assert ins.target is not None
                cond_map = {
                    "JEQ": "_lhs == _rhs",
                    "JNE": "_lhs != _rhs",
                    "JLT": "(int32_t)_lhs < (int32_t)_rhs",
                    "JGE": "(int32_t)_lhs >= (int32_t)_rhs",
                    "JLT.U": "_lhs < _rhs",
                    "JGE.U": "_lhs >= _rhs",
                }
                lines.append(f"    {{ uint32_t _lhs = c->d[{ins.ra}], _rhs = c->d[{ins.rb}]; if ({cond_map[mn]}) {{ {jump_expr(ins.target)} }} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "J":
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "CALL":
                assert ins.target is not None
                lines.append(f"    c->a[11] = 0x{nxt:08X}u;")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "RET":
                lines.append("    c->pc = c->a[11];")
                lines.append("    if (c->pc == TRICORE_RET_SENTINEL) { c->halted = 1u; return; }")
                lines.append(f"    JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                terminated = True
            elif mn == "JI":
                lines.append(f"    c->pc = c->a[{ins.ra}];")
                lines.append("    if (c->pc == TRICORE_RET_SENTINEL) { c->halted = 1u; return; }")
                lines.append(f"    JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                terminated = True
            else:
                raise UnsupportedInstructionError(f"Unhandled TriCore mnemonic {mn} at 0x{ins.address:08X}")
        if not terminated:
            fall = (blk[-1].address + 4) & 0xFFFFFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_tricore_cpu_t *c) {{")
    lines.append("    if (c->pc == TRICORE_RET_SENTINEL) { c->halted = 1u; return; }")
    lines.append("    switch (c->pc) {")
    for va in sorted(blocks.keys()):
        lines.append(f"        case 0x{va:08X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("        default:")
    lines.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; }")
    lines.append("            c->fault++;")
    lines.append("            c->halted = 1u;")
    lines.append("            return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_tricore_cpu_t *c, uint32_t entry_va) {{")
    lines.append("    if (c->a[10] == 0u) c->a[10] = TRICORE_SP_INIT;")
    lines.append("    c->a[11] = TRICORE_RET_SENTINEL;")
    lines.append("    c->halted = 0u;")
    lines.append("    c->pc = entry_va;")
    lines.append(f"    {pfx}_dispatch(c);")
    lines.append("}")
    lines.append("")

    return LiftResult(
        c_source="\n".join(lines),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="tricore",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class TriCoreAsm:
    """Clean-room two-pass Infineon TriCore 32-bit little-endian assembler."""

    def __init__(self, origin: int = TRICORE_DEFAULT_BASE) -> None:
        self.origin = origin & 0xFFFFFFFF
        self._items: List[Tuple[str, Any]] = []

    def label(self, name: str) -> "TriCoreAsm":
        self._items.append(("label", name))
        return self

    def align(self, n: int = 4) -> "TriCoreAsm":
        self._items.append(("align", n))
        return self

    def emit_bytes(self, data: bytes) -> "TriCoreAsm":
        self._items.append(("bytes", bytes(data)))
        return self

    def _w(self, word: int) -> "TriCoreAsm":
        self._items.append(("word", word & 0xFFFFFFFF))
        return self

    def nop(self) -> "TriCoreAsm":
        return self._w(0x0000000D)

    def ret(self) -> "TriCoreAsm":
        return self._w((0x06 << 22) | 0x0D)

    def syscall(self, const9: int) -> "TriCoreAsm":
        return self._w(((const9 & 0x1FF) << 12) | 0xAD)

    def mov_i(self, dc: int, imm16: int) -> "TriCoreAsm":
        return self._w(((dc & 0xF) << 28) | ((imm16 & 0xFFFF) << 12) | 0x3B)

    def mov_u(self, dc: int, imm16: int) -> "TriCoreAsm":
        return self._w(((dc & 0xF) << 28) | ((imm16 & 0xFFFF) << 12) | 0xBB)

    def movh(self, dc: int, hi16: int) -> "TriCoreAsm":
        return self._w(((dc & 0xF) << 28) | ((hi16 & 0xFFFF) << 12) | 0x7B)

    def movh_a(self, ac: int, hi16: int) -> "TriCoreAsm":
        return self._w(((ac & 0xF) << 28) | ((hi16 & 0xFFFF) << 12) | 0x91)

    def addi(self, dc: int, da: int, imm16: int) -> "TriCoreAsm":
        return self._w(((dc & 0xF) << 28) | ((imm16 & 0xFFFF) << 12) | ((da & 0xF) << 8) | 0x1B)

    def lea(self, ac: int, ab: int, off16: int) -> "TriCoreAsm":
        o_lo, o_mid, o_hi = _tc_encode_off16(off16)
        w = (o_mid << 28) | (o_hi << 22) | (o_lo << 16) | ((ab & 0xF) << 12) | ((ac & 0xF) << 8) | 0xD9
        return self._w(w)

    def li32(self, dc: int, val: int) -> "TriCoreAsm":
        v = val & 0xFFFFFFFF
        sv = _sext32(v)
        if -32768 <= sv <= 32767:
            return self.mov_i(dc, sv)
        if 0 <= v <= 0xFFFF:
            return self.mov_u(dc, v)
        lo = _sext16(v & 0xFFFF)
        hi = ((v - lo) >> 16) & 0xFFFF
        self.movh(dc, hi)
        if lo != 0:
            self.addi(dc, dc, lo)
        return self

    def la32(self, ac: int, addr: int) -> "TriCoreAsm":
        v = addr & 0xFFFFFFFF
        lo = _sext16(v & 0xFFFF)
        hi = ((v - lo) >> 16) & 0xFFFF
        self.movh_a(ac, hi)
        if lo != 0:
            self.lea(ac, ac, lo)
        return self

    def load_label_a(self, ac: int, lbl: str) -> "TriCoreAsm":
        self._items.append(("load_label_a", (ac & 0xF, lbl)))
        return self

    def load_label_d(self, dc: int, lbl: str) -> "TriCoreAsm":
        self._items.append(("load_label_d", (dc & 0xF, lbl)))
        return self

    def _rr(self, op1: int, op2: int, rc: int, ra: int, rb: int) -> "TriCoreAsm":
        return self._w(((rc & 0xF) << 28) | ((op2 & 0xFF) << 20) | ((rb & 0xF) << 12) | ((ra & 0xF) << 8) | (op1 & 0xFF))

    def mov_r(self, dc: int, db: int) -> "TriCoreAsm": return self._rr(0x0B, 0x1F, dc, 0, db)
    def add(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0B, 0x00, dc, da, db)
    def sub(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0B, 0x08, dc, da, db)
    def and_(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0F, 0x08, dc, da, db)
    def or_(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0F, 0x0A, dc, da, db)
    def xor(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0F, 0x0C, dc, da, db)
    def sh(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0F, 0x00, dc, da, db)
    def sha(self, dc: int, da: int, db: int) -> "TriCoreAsm": return self._rr(0x0F, 0x01, dc, da, db)
    def mov_aa(self, ac: int, ab: int) -> "TriCoreAsm": return self._rr(0x01, 0x00, ac, 0, ab)
    def add_a(self, ac: int, aa: int, ab: int) -> "TriCoreAsm": return self._rr(0x01, 0x01, ac, aa, ab)
    def sub_a(self, ac: int, aa: int, ab: int) -> "TriCoreAsm": return self._rr(0x01, 0x02, ac, aa, ab)
    def mov_d(self, dc: int, ab: int) -> "TriCoreAsm": return self._rr(0x01, 0x4C, dc, 0, ab)
    def mov_a(self, ac: int, da: int) -> "TriCoreAsm": return self._rr(0x01, 0x63, ac, da, 0)
    def ji(self, aa: int) -> "TriCoreAsm": return self._rr(0x2D, 0x03, 0, aa, 0)

    def mul(self, dc: int, da: int, db: int) -> "TriCoreAsm":
        return self._w(((dc & 0xF) << 28) | (0x0A << 16) | ((db & 0xF) << 12) | ((da & 0xF) << 8) | 0x73)

    def _bo(self, op1: int, op2: int, ra: int, rb: int, off10: int) -> "TriCoreAsm":
        o_lo, o_hi = _tc_encode_off10(off10)
        w = (o_hi << 28) | ((op2 & 0x3F) << 22) | (o_lo << 16) | ((rb & 0xF) << 12) | ((ra & 0xF) << 8) | (op1 & 0xFF)
        return self._w(w)

    def ld_b(self, da: int, ab: int, off: int = 0) -> "TriCoreAsm": return self._bo(0x09, 0x20, da, ab, off)
    def ld_bu(self, da: int, ab: int, off: int = 0) -> "TriCoreAsm": return self._bo(0x09, 0x21, da, ab, off)
    def ld_h(self, da: int, ab: int, off: int = 0) -> "TriCoreAsm": return self._bo(0x09, 0x22, da, ab, off)
    def ld_hu(self, da: int, ab: int, off: int = 0) -> "TriCoreAsm": return self._bo(0x09, 0x23, da, ab, off)
    def ld_w(self, da: int, ab: int, off: int = 0) -> "TriCoreAsm": return self._bo(0x09, 0x24, da, ab, off)
    def ld_a(self, aa: int, ab: int, off: int = 0) -> "TriCoreAsm": return self._bo(0x09, 0x26, aa, ab, off)
    def st_b(self, ab: int, off: int, da: int) -> "TriCoreAsm": return self._bo(0x89, 0x20, da, ab, off)
    def st_h(self, ab: int, off: int, da: int) -> "TriCoreAsm": return self._bo(0x89, 0x22, da, ab, off)
    def st_w(self, ab: int, off: int, da: int) -> "TriCoreAsm": return self._bo(0x89, 0x24, da, ab, off)
    def st_a(self, ab: int, off: int, aa: int) -> "TriCoreAsm": return self._bo(0x89, 0x26, aa, ab, off)

    def _brr(self, op1: int, bit31: int, da: int, db: int, lbl: str) -> "TriCoreAsm":
        self._items.append(("brr", (op1, bit31, da & 0xF, db & 0xF, lbl)))
        return self

    def jeq(self, da: int, db: int, lbl: str) -> "TriCoreAsm": return self._brr(0x5F, 0, da, db, lbl)
    def jne(self, da: int, db: int, lbl: str) -> "TriCoreAsm": return self._brr(0x5F, 1, da, db, lbl)
    def jlt(self, da: int, db: int, lbl: str) -> "TriCoreAsm": return self._brr(0x3F, 0, da, db, lbl)
    def jge(self, da: int, db: int, lbl: str) -> "TriCoreAsm": return self._brr(0x3F, 1, da, db, lbl)
    def jlt_u(self, da: int, db: int, lbl: str) -> "TriCoreAsm": return self._brr(0xBF, 0, da, db, lbl)
    def jge_u(self, da: int, db: int, lbl: str) -> "TriCoreAsm": return self._brr(0xBF, 1, da, db, lbl)

    def j(self, lbl: str) -> "TriCoreAsm":
        self._items.append(("b24", (0x1D, lbl)))
        return self

    def call(self, lbl: str) -> "TriCoreAsm":
        self._items.append(("b24", (0x6D, lbl)))
        return self

    def build(self) -> Tuple[bytes, Dict[str, int]]:
        labels: Dict[str, int] = {}
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                labels[val] = pc
            elif kind == "align":
                rem = pc % int(val)
                if rem:
                    pc += int(val) - rem
            elif kind == "bytes":
                pc += len(val)
            elif kind in ("load_label_a", "load_label_d"):
                pc += 8
            else:
                pc += 4

        out = bytearray()
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                continue
            if kind == "align":
                rem = pc % int(val)
                if rem:
                    pad = int(val) - rem
                    out.extend(b"\x00" * pad)
                    pc += pad
            elif kind == "bytes":
                out.extend(val)
                pc += len(val)
            elif kind == "word":
                out.extend(struct.pack("<I", val & 0xFFFFFFFF))
                pc += 4
            elif kind == "load_label_a":
                ac, lbl = val
                addr = labels[lbl] & 0xFFFFFFFF
                lo = _sext16(addr & 0xFFFF)
                hi = ((addr - lo) >> 16) & 0xFFFF
                w1 = (ac << 28) | (hi << 12) | 0x91
                o_lo, o_mid, o_hi = _tc_encode_off16(lo)
                w2 = (o_mid << 28) | (o_hi << 22) | (o_lo << 16) | (ac << 12) | (ac << 8) | 0xD9
                out.extend(struct.pack("<II", w1, w2))
                pc += 8
            elif kind == "load_label_d":
                dc, lbl = val
                addr = labels[lbl] & 0xFFFFFFFF
                lo = _sext16(addr & 0xFFFF)
                hi = ((addr - lo) >> 16) & 0xFFFF
                w1 = (dc << 28) | (hi << 12) | 0x7B
                w2 = (dc << 28) | ((lo & 0xFFFF) << 12) | (dc << 8) | 0x1B
                out.extend(struct.pack("<II", w1, w2))
                pc += 8
            elif kind == "brr":
                op1, bit31, da, db, lbl = val
                tgt = labels[lbl]
                delta_hw = (tgt - pc) // 2
                if not (-16384 <= delta_hw <= 16383):
                    raise ValueError(f"TriCore BRR disp15 out of range for {lbl}: {delta_hw}")
                w = (bit31 << 31) | ((delta_hw & 0x7FFF) << 16) | (db << 12) | (da << 8) | op1
                out.extend(struct.pack("<I", w))
                pc += 4
            elif kind == "b24":
                op1, lbl = val
                tgt = labels[lbl]
                delta_hw = (tgt - pc) // 2
                if not (-(1 << 23) <= delta_hw < (1 << 23)):
                    raise ValueError(f"TriCore B disp24 out of range for {lbl}: {delta_hw}")
                u = delta_hw & 0xFFFFFF
                w = ((u & 0xFFFF) << 16) | (((u >> 16) & 0xFF) << 8) | op1
                out.extend(struct.pack("<I", w))
                pc += 4
        return bytes(out), labels


class TriCoreRefCPU:
    """Independent pure-Python reference CPU for Infineon TriCore."""

    def __init__(
        self,
        image: bytes,
        image_base: int = TRICORE_DEFAULT_BASE,
        *,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
        on_syscall: Optional[Callable[["TriCoreRefCPU", int], None]] = None,
    ) -> None:
        self.image_base = image_base & 0xFFFFFFFF
        self.image = bytearray(image)
        self.dspr = bytearray(TRICORE_DSPR_SIZE)
        self.d = [0] * 16
        self.a = [0] * 16
        self.a[10] = TRICORE_SP_INIT
        self.a[11] = TRICORE_RET_SENTINEL
        self.pc = 0
        self.psw = 0
        self.halted = False
        self.fault = 0
        self.insn_count = 0
        self.syscalls: List[int] = []
        self._mmio_read = mmio_read
        self._mmio_write = mmio_write
        self._on_syscall = on_syscall

    def _read_byte(self, addr: int) -> int:
        a = addr & 0xFFFFFFFF
        if self._mmio_read is not None:
            v = self._mmio_read(a, 1)
            if v is not None:
                return v & 0xFF
        if self.image_base <= a < self.image_base + len(self.image):
            return self.image[a - self.image_base]
        if TRICORE_DSPR_BASE <= a < TRICORE_DSPR_BASE + len(self.dspr):
            return self.dspr[a - TRICORE_DSPR_BASE]
        self.fault += 1
        return 0

    def _write_byte(self, addr: int, val: int) -> None:
        a = addr & 0xFFFFFFFF
        if self._mmio_write is not None:
            if self._mmio_write(a, val & 0xFF, 1) is not None:
                return
        if self.image_base <= a < self.image_base + len(self.image):
            self.image[a - self.image_base] = val & 0xFF
            return
        if TRICORE_DSPR_BASE <= a < TRICORE_DSPR_BASE + len(self.dspr):
            self.dspr[a - TRICORE_DSPR_BASE] = val & 0xFF
            return
        self.fault += 1

    def r8(self, addr: int) -> int:
        return self._read_byte(addr)

    def r16(self, addr: int) -> int:
        a = addr & 0xFFFFFFFF
        if self._mmio_read is not None:
            v = self._mmio_read(a, 2)
            if v is not None:
                return v & 0xFFFF
        return self._read_byte(a) | (self._read_byte(a + 1) << 8)

    def r32(self, addr: int) -> int:
        a = addr & 0xFFFFFFFF
        if self._mmio_read is not None:
            v = self._mmio_read(a, 4)
            if v is not None:
                return v & 0xFFFFFFFF
        return (
            self._read_byte(a)
            | (self._read_byte(a + 1) << 8)
            | (self._read_byte(a + 2) << 16)
            | (self._read_byte(a + 3) << 24)
        )

    def w8(self, addr: int, val: int) -> None:
        self._write_byte(addr, val & 0xFF)

    def w16(self, addr: int, val: int) -> None:
        a = addr & 0xFFFFFFFF
        if self._mmio_write is not None and self._mmio_write(a, val & 0xFFFF, 2) is not None:
            return
        self._write_byte(a, val & 0xFF)
        self._write_byte(a + 1, (val >> 8) & 0xFF)

    def w32(self, addr: int, val: int) -> None:
        a = addr & 0xFFFFFFFF
        if self._mmio_write is not None and self._mmio_write(a, val & 0xFFFFFFFF, 4) is not None:
            return
        for i in range(4):
            self._write_byte(a + i, (val >> (8 * i)) & 0xFF)

    def run(self, entry_va: int, max_steps: int = 200000) -> Dict[str, Any]:
        self.pc = entry_va & 0xFFFFFFFF
        self.a[11] = TRICORE_RET_SENTINEL
        self.halted = False
        while not self.halted and self.insn_count < max_steps:
            if self.pc == TRICORE_RET_SENTINEL:
                self.halted = True
                break
            word = self.r32(self.pc)
            ins = decode_tricore_insn(word, self.pc)
            if ins is None:
                self.fault += 1
                self.halted = True
                break
            self.insn_count += 1
            nxt = (self.pc + 4) & 0xFFFFFFFF
            mn = ins.mnemonic

            if mn == "NOP":
                self.pc = nxt
            elif mn == "SYSCALL":
                self.syscalls.append(ins.imm)
                if self._on_syscall is not None:
                    self._on_syscall(self, ins.imm)
                else:
                    self.psw |= 1
                self.pc = nxt
            elif mn == "MOV" and ins.op1 == 0x3B:
                self.d[ins.rc] = ins.imm & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOV.U":
                self.d[ins.rc] = ins.imm & 0xFFFF
                self.pc = nxt
            elif mn == "MOVH":
                self.d[ins.rc] = ((ins.imm & 0xFFFF) << 16) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOVH.A":
                self.a[ins.rc] = ((ins.imm & 0xFFFF) << 16) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "ADDI":
                a, b = self.d[ins.ra], ins.imm & 0xFFFFFFFF
                full = a + b
                res = full & 0xFFFFFFFF
                psw = self.psw & 0x07FFFFFF
                if full >> 32:
                    psw |= (1 << 31)
                if ((~(a ^ b)) & (a ^ res)) & 0x80000000:
                    psw |= (1 << 30)
                self.psw = psw
                self.d[ins.rc] = res
                self.pc = nxt
            elif mn == "LEA":
                self.a[ins.ra] = (self.a[ins.rb] + ins.imm) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOV" and ins.op1 == 0x0B:
                self.d[ins.rc] = self.d[ins.rb]
                self.pc = nxt
            elif mn == "ADD":
                a, b = self.d[ins.ra], self.d[ins.rb]
                full = a + b
                res = full & 0xFFFFFFFF
                psw = self.psw & 0x07FFFFFF
                if full >> 32:
                    psw |= (1 << 31)
                if ((~(a ^ b)) & (a ^ res)) & 0x80000000:
                    psw |= (1 << 30)
                self.psw = psw
                self.d[ins.rc] = res
                self.pc = nxt
            elif mn == "SUB":
                a, b = self.d[ins.ra], self.d[ins.rb]
                res = (a - b) & 0xFFFFFFFF
                psw = self.psw & 0x07FFFFFF
                if a >= b:
                    psw |= (1 << 31)
                if ((a ^ b) & (a ^ res)) & 0x80000000:
                    psw |= (1 << 30)
                self.psw = psw
                self.d[ins.rc] = res
                self.pc = nxt
            elif mn == "AND":
                self.d[ins.rc] = self.d[ins.ra] & self.d[ins.rb]
                self.pc = nxt
            elif mn == "OR":
                self.d[ins.rc] = self.d[ins.ra] | self.d[ins.rb]
                self.pc = nxt
            elif mn == "XOR":
                self.d[ins.rc] = self.d[ins.ra] ^ self.d[ins.rb]
                self.pc = nxt
            elif mn == "SH":
                cnt = _sext(self.d[ins.rb] & 0x3F, 6)
                v = self.d[ins.ra]
                if cnt == 0:
                    res = v
                elif cnt > 0:
                    res = 0 if cnt >= 32 else ((v << cnt) & 0xFFFFFFFF)
                else:
                    r = -cnt
                    res = 0 if r >= 32 else (v >> r)
                self.d[ins.rc] = res
                self.pc = nxt
            elif mn == "SHA":
                cnt = _sext(self.d[ins.rb] & 0x3F, 6)
                v = self.d[ins.ra]
                if cnt == 0:
                    res = v
                elif cnt > 0:
                    res = 0 if cnt >= 32 else ((v << cnt) & 0xFFFFFFFF)
                else:
                    r = -cnt
                    if r >= 32:
                        res = 0xFFFFFFFF if (v & 0x80000000) else 0
                    else:
                        res = (_sext32(v) >> r) & 0xFFFFFFFF
                self.d[ins.rc] = res
                self.pc = nxt
            elif mn == "MUL":
                self.d[ins.rc] = (self.d[ins.ra] * self.d[ins.rb]) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOV.AA":
                self.a[ins.rc] = self.a[ins.rb]
                self.pc = nxt
            elif mn == "ADD.A":
                self.a[ins.rc] = (self.a[ins.ra] + self.a[ins.rb]) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "SUB.A":
                self.a[ins.rc] = (self.a[ins.ra] - self.a[ins.rb]) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "MOV.D":
                self.d[ins.rc] = self.a[ins.rb]
                self.pc = nxt
            elif mn == "MOV.A":
                self.a[ins.rc] = self.d[ins.ra]
                self.pc = nxt
            elif mn == "LD.B":
                self.d[ins.ra] = _sext8(self.r8((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF)) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "LD.BU":
                self.d[ins.ra] = self.r8((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "LD.H":
                self.d[ins.ra] = _sext16(self.r16((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF)) & 0xFFFFFFFF
                self.pc = nxt
            elif mn == "LD.HU":
                self.d[ins.ra] = self.r16((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "LD.W":
                self.d[ins.ra] = self.r32((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "LD.A":
                self.a[ins.ra] = self.r32((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF)
                self.pc = nxt
            elif mn == "ST.B":
                self.w8((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF, self.d[ins.ra])
                self.pc = nxt
            elif mn == "ST.H":
                self.w16((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF, self.d[ins.ra])
                self.pc = nxt
            elif mn == "ST.W":
                self.w32((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF, self.d[ins.ra])
                self.pc = nxt
            elif mn == "ST.A":
                self.w32((self.a[ins.rb] + ins.imm) & 0xFFFFFFFF, self.a[ins.ra])
                self.pc = nxt
            elif mn in ("JEQ", "JNE", "JLT", "JGE", "JLT.U", "JGE.U"):
                assert ins.target is not None
                va_d, vb_d = self.d[ins.ra], self.d[ins.rb]
                taken = {
                    "JEQ": va_d == vb_d,
                    "JNE": va_d != vb_d,
                    "JLT": _sext32(va_d) < _sext32(vb_d),
                    "JGE": _sext32(va_d) >= _sext32(vb_d),
                    "JLT.U": va_d < vb_d,
                    "JGE.U": va_d >= vb_d,
                }[mn]
                self.pc = ins.target if taken else nxt
            elif mn == "J":
                assert ins.target is not None
                self.pc = ins.target
            elif mn == "CALL":
                assert ins.target is not None
                self.a[11] = nxt
                self.pc = ins.target
            elif mn == "RET":
                self.pc = self.a[11]
                if self.pc == TRICORE_RET_SENTINEL:
                    self.halted = True
            elif mn == "JI":
                self.pc = self.a[ins.ra]
                if self.pc == TRICORE_RET_SENTINEL:
                    self.halted = True
            else:
                self.fault += 1
                self.halted = True
        return {
            "d": list(self.d),
            "a": list(self.a),
            "psw": self.psw,
            "fault": self.fault,
            "insn_count": self.insn_count,
            "syscalls": list(self.syscalls),
        }


def package_tricore_elf(
    code: bytes,
    data: bytes = b"",
    *,
    code_va: int = TRICORE_DEFAULT_BASE,
    data_va: Optional[int] = None,
    entry_va: Optional[int] = None,
) -> bytes:
    """Package TriCore code + data into an authentic ELF32 LSB `EM_TRICORE=44` binary."""
    d_va = data_va if data_va is not None else _align_up(code_va + len(code), 16)
    e_va = entry_va if entry_va is not None else code_va
    return _package_elf32_lsb(code, data, e_machine=EM_TRICORE, code_va=code_va, data_va=d_va, entry_va=e_va)


def parse_tricore_elf(raw: bytes, name: str = "ecu_tricore.elf", source_path: str = "") -> LoadedDriver:
    """Parse an authentic Infineon TriCore ELF32 LSB (`EM_TRICORE=44`) executable."""
    return _parse_elf32_lsb_arch(
        raw, expected_em=EM_TRICORE, fmt_name="TRICORE_ELF", arch_name="tricore",
        name=name, source_path=source_path,
    )


def expected_tricore_ecu_frame() -> bytes:
    return _build_arp_frame(TRICORE_ARP_MAC, SENTINEL_TRICORE_ECU)


def build_sample_tricore_ecu_elf(mutate_break_io: bool = False) -> bytes:
    """Build a live Infineon TriCore automotive ECU telemetry/ABS driver (`TRICORE_ELF`)."""
    frame = expected_tricore_ecu_frame()
    data_va_fixed = TRICORE_DEFAULT_BASE + 0x0200
    asm_clean = TriCoreAsm(origin=TRICORE_DEFAULT_BASE)
    asm_clean.label("entry")
    asm_clean.la32(4, TRICORE_NE2K_BASE)
    asm_clean.ld_bu(5, 4, 0x00)
    asm_clean.mov_u(6, 0xFF)
    asm_clean.jeq(5, 6, "absent")
    for reg_off, reg_val in (
        (0x00, 0x21), (0x0E, 0x48), (0x01, 0x46), (0x02, 0x80),
        (0x03, 0x46), (0x0C, 0x04), (0x0D, 0x00), (0x07, 0xFF),
        (0x08, 0x00), (0x09, 0x40), (0x0A, 0x3C), (0x0B, 0x00),
        (0x00, 0x12),
    ):
        asm_clean.mov_u(7, reg_val)
        asm_clean.st_b(4, reg_off, 7)
    asm_clean.st_a(10, -4, 11)
    asm_clean.lea(10, 10, -4)
    asm_clean.la32(5, data_va_fixed)
    asm_clean.mov_u(8, len(frame))
    asm_clean.call("ecu_dma_send")
    asm_clean.ld_a(11, 10, 0)
    asm_clean.lea(10, 10, 4)
    for reg_off, reg_val in (
        (0x04, 0x40), (0x05, 0x3C), (0x06, 0x00),
        (0x00, 0x21 if mutate_break_io else 0x26),
    ):
        asm_clean.mov_u(7, reg_val)
        asm_clean.st_b(4, reg_off, 7)
    asm_clean.mov_u(2, len(frame))
    asm_clean.ret()
    asm_clean.label("absent")
    asm_clean.li32(2, TRICORE_ENODEV_RET)
    asm_clean.ret()
    asm_clean.label("ecu_dma_send")
    asm_clean.mov_u(9, 0)
    asm_clean.mov_u(10, 0)
    asm_clean.mov_u(12, 1)
    asm_clean.label("dma_loop")
    asm_clean.jge(10, 8, "dma_done")
    asm_clean.ld_bu(11, 5, 0)
    asm_clean.st_b(4, 0x0F, 11)
    asm_clean.xor(9, 9, 11)
    asm_clean.lea(5, 5, 1)
    asm_clean.add(10, 10, 12)
    asm_clean.j("dma_loop")
    asm_clean.label("dma_done")
    asm_clean.ret()
    final_code, final_lbls = asm_clean.build()
    assert TRICORE_DEFAULT_BASE + len(final_code) <= data_va_fixed
    return package_tricore_elf(
        final_code, frame, code_va=TRICORE_DEFAULT_BASE, data_va=data_va_fixed, entry_va=final_lbls["entry"]
    )


def _run_tricore_arm64(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    harness = f'''#include <stdio.h>
#include <string.h>
{lift.c_source}
{_dp8390_c_snippet(TRICORE_NE2K_BASE)}

static uint8_t g_img[{upfx}_IMAGE_SIZE];
static uint8_t g_dspr[0x10000];
static infra_dp8390_t g_nic;

int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_dspr, 0, sizeof(g_dspr));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = infra_mmio_read;
    bus.mmio_write = infra_mmio_write;
    bus.user_ctx = &g_nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xD0000000u, 0x00010000u, g_dspr, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_tricore_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.a[10] = TRICORE_SP_INIT;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"ret\\":%d,\\"ret_u32\\":%u,\\"fault\\":%u,\\"bus_faults\\":%u,\\"bus_traps\\":%u,"
           "\\"block_count\\":%llu,\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           (int32_t)cpu.d[2], cpu.d[2], cpu.fault, bus.fault_count, bus.trap_count,
           (unsigned long long)cpu.block_count, g_nic.tx_kicked ? "true" : "false",
           g_nic.tx_count, (unsigned)g_nic.tx_len,
           (unsigned)g_nic.regs[0x0E], (unsigned)g_nic.regs[0x01], (unsigned)g_nic.regs[0x02],
           (unsigned)g_nic.regs[0x03], (unsigned)g_nic.regs[0x0C], (unsigned)g_nic.regs[0x0D]);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) printf("%02x", g_nic.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    out = _compile_and_run_arm64(harness, f"tricore_{pfx}")
    d = json.loads(out.strip())
    d["tx_frame_raw"] = bytes.fromhex(d["tx_hex"]) if d["tx_hex"] else b""
    d["init_regs_match"] = (
        d["dcr"] == 0x48 and d["pstart"] == 0x46 and d["pstop"] == 0x80
        and d["bnry"] == 0x46 and d["rcr"] == 0x04 and d["tcr"] == 0x00
    )
    return d


def certify_tricore_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential & semantic certifier for Infineon TriCore + mutation control."""
    SCRATCH = 0xD0001000

    def c1_mov_addi_movh() -> TriCoreAsm:
        a = TriCoreAsm()
        a.mov_i(3, -1234)
        a.mov_u(4, 0xBEEF)
        a.movh(5, 0x1234)
        a.addi(6, 5, 0x5678)
        a.movh_a(4, 0xD000)
        a.lea(4, 4, 0x1000)
        a.st_w(4, 0, 3); a.st_w(4, 4, 4); a.st_w(4, 8, 5); a.st_w(4, 12, 6)
        a.mov_r(2, 6)
        a.ret()
        return a

    def c2_add_sub_logic() -> TriCoreAsm:
        a = TriCoreAsm()
        a.li32(3, 0x7FFFFFFF)
        a.mov_u(4, 1)
        a.add(5, 3, 4)        # 0x80000000
        a.sub(6, 4, 3)        # 0x80000002
        a.li32(7, 0xF0F0AA55)
        a.li32(8, 0x0FF055AA)
        a.and_(9, 7, 8)       # 0x00F00000
        a.or_(10, 7, 8)       # 0xFFF0FFFF
        a.xor(11, 7, 8)       # 0xFF00FFFF
        a.la32(4, SCRATCH)
        for i, r in enumerate((5, 6, 9, 10, 11)):
            a.st_w(4, i * 4, r)
        a.mov_r(2, 11)
        a.ret()
        return a

    def c3_sh_sha_mul() -> TriCoreAsm:
        a = TriCoreAsm()
        a.li32(3, 0x80001234)
        a.mov_i(4, 4)         # left shift 4
        a.sh(5, 3, 4)         # 0x00012340
        a.mov_i(6, -4)        # right shift 4
        a.sh(7, 3, 6)         # logical 0x08000123
        a.sha(8, 3, 6)        # arith   0xF8000123
        a.li32(9, 12345)
        a.li32(10, 6789)
        a.mul(11, 9, 10)      # 83810205
        a.la32(4, SCRATCH)
        for i, r in enumerate((5, 7, 8, 11)):
            a.st_w(4, i * 4, r)
        a.mov_r(2, 11)
        a.ret()
        return a

    def c4_loads_stores_sign_zero() -> TriCoreAsm:
        a = TriCoreAsm()
        a.la32(4, SCRATCH)
        a.li32(3, 0x80FF7F01)
        a.st_w(4, 0, 3)
        a.ld_b(5, 4, 2)       # 0xFF -> -1
        a.ld_bu(6, 4, 2)      # 0x000000FF
        a.ld_h(7, 4, 2)       # 0x80FF -> 0xFFFF80FF
        a.ld_hu(8, 4, 2)      # 0x000080FF
        a.st_h(4, 8, 8)
        a.st_b(4, 12, 5)
        a.ld_w(9, 4, 8)
        a.st_w(4, 16, 5); a.st_w(4, 20, 6); a.st_w(4, 24, 7); a.st_w(4, 28, 8)
        a.mov_r(2, 7)
        a.ret()
        return a

    def c5_branches_signed_unsigned() -> TriCoreAsm:
        a = TriCoreAsm()
        a.mov_u(2, 0)
        a.li32(3, 0x80000000)  # -2147483648 signed
        a.li32(4, 0x7FFFFFFF)  # +2147483647 signed
        a.jlt(3, 4, "s_lt_ok")
        a.mov_u(2, 99)
        a.label("s_lt_ok")
        a.addi(2, 2, 1)
        a.jge_u(3, 4, "u_ge_ok")
        a.mov_u(2, 99)
        a.label("u_ge_ok")
        a.addi(2, 2, 2)
        a.jeq(3, 3, "eq_ok")
        a.mov_u(2, 99)
        a.label("eq_ok")
        a.addi(2, 2, 4)
        a.jne(3, 4, "ne_ok")
        a.mov_u(2, 99)
        a.label("ne_ok")
        a.addi(2, 2, 8)        # expect 15
        a.la32(4, SCRATCH)
        a.st_w(4, 0, 2)
        a.ret()
        return a

    def c6_call_ret_nested() -> TriCoreAsm:
        a = TriCoreAsm()
        a.mov_u(4, 7)
        a.st_a(10, -4, 11); a.lea(10, 10, -4)
        a.call("outer")
        a.ld_a(11, 10, 0); a.lea(10, 10, 4)
        a.la32(4, SCRATCH)
        a.st_w(4, 0, 2)
        a.ret()
        a.label("outer")
        a.st_a(10, -4, 11); a.lea(10, 10, -4)
        a.call("inner")
        a.addi(2, 2, 10)
        a.ld_a(11, 10, 0); a.lea(10, 10, 4)
        a.ret()
        a.label("inner")
        a.mul(2, 4, 4)         # 49 -> outer adds 10 = 59
        a.ret()
        return a

    def c7_loop_sum() -> TriCoreAsm:
        a = TriCoreAsm()
        a.mov_u(2, 0)
        a.mov_u(3, 1)
        a.mov_u(4, 11)
        a.mov_u(5, 1)
        a.label("lp")
        a.jge(3, 4, "done")
        a.add(2, 2, 3)
        a.add(3, 3, 5)
        a.j("lp")
        a.label("done")
        a.la32(4, SCRATCH)
        a.st_w(4, 0, 2)        # sum(1..10) = 55
        a.ret()
        return a

    def c8_syscall_and_addr_ops() -> TriCoreAsm:
        a = TriCoreAsm()
        a.la32(4, SCRATCH)
        a.mov_u(5, 16)
        a.mov_a(5, 5)
        a.add_a(6, 4, 5)
        a.mov_d(7, 6)
        a.st_w(6, 0, 7)
        a.nop()
        a.syscall(0x2A)
        a.ld_w(2, 4, 16)
        a.ret()
        return a

    cases = [
        ("mov_addi_movh", c1_mov_addi_movh),
        ("add_sub_logic", c2_add_sub_logic),
        ("sh_sha_mul", c3_sh_sha_mul),
        ("loads_stores_sign_zero", c4_loads_stores_sign_zero),
        ("branches_signed_unsigned", c5_branches_signed_unsigned),
        ("call_ret_nested", c6_call_ret_nested),
        ("loop_sum", c7_loop_sum),
        ("syscall_and_addr_ops", c8_syscall_and_addr_ops),
    ]

    passed = 0
    failures: List[str] = []

    for idx, (cname, builder) in enumerate(cases):
        asm = builder()
        code, _ = asm.build()
        raw_elf = package_tricore_elf(code, code_va=TRICORE_DEFAULT_BASE, entry_va=TRICORE_DEFAULT_BASE)
        drv = parse_tricore_elf(raw_elf, name=f"tc_cert_{cname}")
        ref = TriCoreRefCPU(bytes(drv.image), drv.image_base)
        ref_res = ref.run(drv.entry_va)

        lift = lift_tricore_driver(drv, prefix=f"tcc_{idx}", strict=True)
        c_src = lift.c_source
        if inject_mutation and idx == 1:
            mutated = c_src.replace("c->d[11] = c->d[7] ^ c->d[8];", "c->d[11] = (c->d[7] ^ c->d[8]) ^ 1u;", 1)
            assert mutated != c_src, "TriCore certifier mutation failed to match"
            c_src = mutated

        pfx = lift.prefix
        upfx = pfx.upper()
        harness = f'''#include <stdio.h>
#include <string.h>
{c_src}
static uint8_t g_img[{upfx}_IMAGE_SIZE];
static uint8_t g_dspr[0x10000];
static uint32_t g_sc_count = 0;
static uint32_t g_sc_last = 0;
static void on_sc(janus_tricore_cpu_t *c, uint32_t idx, const char *name) {{
    (void)c; (void)name; g_sc_count++; g_sc_last = idx;
}}
int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_dspr, 0, sizeof(g_dspr));
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xD0000000u, 0x00010000u, g_dspr, JANUS_MEM_RAM);
    janus_tricore_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.a[10] = TRICORE_SP_INIT; cpu.on_import = on_sc;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    printf("{{\\"d2\\":%u,\\"fault\\":%u,\\"bf\\":%u,\\"sc\\":%u,\\"sc_last\\":%u,\\"mem\\":\\"",
           cpu.d[2], cpu.fault, bus.fault_count, g_sc_count, g_sc_last);
    for (int i = 0; i < 32; ++i) printf("%02x", g_dspr[0x1000 + i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
        res = json.loads(_compile_and_run_arm64(harness, f"tc_cert_{cname}").strip())
        ref_mem = bytes(ref.dspr[0x1000 : 0x1020]).hex()
        ok = (
            res["fault"] == 0 and res["bf"] == 0 and ref_res["fault"] == 0
            and res["d2"] == ref_res["d"][2]
            and res["mem"] == ref_mem
            and res["sc"] == len(ref_res["syscalls"])
        )
        if ok:
            passed += 1
        else:
            failures.append(
                f"{cname}: d2 arm={res['d2']:#x} ref={ref_res['d'][2]:#x} mem_match={res['mem']==ref_mem} fault={res['fault']}"
            )

    mut_caught = False
    if not inject_mutation:
        mut_rep = certify_tricore_semantics(inject_mutation=True)
        mut_caught = mut_rep.cases_failed > 0

    return RiscCertReport(
        arch="tricore",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=mut_caught,
    )


@dataclass
class TriCoreTargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    e_machine: int
    size_bytes: int
    sha256: str
    wx_clean: bool
    native_tricore_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_tricore(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into native Infineon TriCore ELF32."""
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _call_rets = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    emb_secs = _collect_arm64_rodata_secs(drv)

    # Pack embedded rodata into .data section at fixed VA after code budget
    data_va = 0x80008000
    data_buf = bytearray()
    ro_map: List[Tuple[int, int, int]] = []  # (orig_lo, orig_hi, new_va)
    for orig_va, raw_b, _lbl in emb_secs:
        cur_va = data_va + len(data_buf)
        ro_map.append((orig_va, orig_va + len(raw_b), cur_va))
        data_buf.extend(raw_b)
        pad = _align_up(len(data_buf), 16) - len(data_buf)
        data_buf.extend(b"\x00" * pad)

    def remap_va(orig_addr: int) -> int:
        for lo, hi, nva in ro_map:
            if lo <= orig_addr < hi:
                return nva + (orig_addr - lo)
        return orig_addr & 0xFFFFFFFF

    # Register allocation on TriCore:
    # a[12] = base of vregs[0..31] in DSPR (0xD0002000, 128 B)
    # d[15] = virtual ARM64 NZCV flags (N=8, Z=4, V=2, C=1)
    # d[0..7], a[2..7] = scratch
    VREGS_BASE = 0xD0002000
    VSTACK_INIT = 0xD000E000

    asm = TriCoreAsm(origin=TRICORE_DEFAULT_BASE)
    seq = 0

    def nxt_lbl(tag: str) -> str:
        nonlocal seq
        seq += 1
        return f"tc_{tag}_{seq}"

    def rd_vr(vr: Optional[int], dst: int) -> None:
        if vr is None:
            asm.mov_u(dst, 0)
        else:
            asm.ld_w(dst, 12, vr * 4)

    def wr_vr(vr: Optional[int], src: int) -> None:
        if vr is not None:
            asm.st_w(12, vr * 4, src)

    def emit_shift(reg: int, sft_type: int, sft_val: int) -> None:
        n = sft_val & 31
        if n == 0 or sft_type == A64.ARM64_SFT_INVALID:
            return
        if sft_type == A64.ARM64_SFT_LSL:
            asm.mov_i(7, n); asm.sh(reg, reg, 7)
        elif sft_type == A64.ARM64_SFT_LSR:
            asm.mov_i(7, -n); asm.sh(reg, reg, 7)
        elif sft_type == A64.ARM64_SFT_ASR:
            asm.mov_i(7, -n); asm.sha(reg, reg, 7)
        else:
            raise _UnsupportedRecompileOp(f"Unsupported ARM64 shift type {sft_type}")

    def emit_nzcv_sub(ra: int, rb: int, rres: int) -> None:
        asm.mov_u(15, 0)
        # C = (ra >=u rb)
        l_nc = nxt_lbl("nc")
        asm.jlt_u(ra, rb, l_nc)
        asm.addi(15, 15, 1)
        asm.label(l_nc)
        asm.sub(rres, ra, rb)
        # V = ((ra ^ rb) & (ra ^ rres)) < 0
        asm.xor(5, ra, rb); asm.xor(6, ra, rres); asm.and_(5, 5, 6)
        asm.mov_u(6, 0)
        l_nv = nxt_lbl("nv")
        asm.jge(5, 6, l_nv)
        asm.addi(15, 15, 2)
        asm.label(l_nv)
        # Z = (rres == 0)
        l_nz = nxt_lbl("nz")
        asm.jne(rres, 6, l_nz)
        asm.addi(15, 15, 4)
        asm.label(l_nz)
        # N = (rres < 0)
        l_nn = nxt_lbl("nn")
        asm.jge(rres, 6, l_nn)
        asm.addi(15, 15, 8)
        asm.label(l_nn)

    def emit_nzcv_add(ra: int, rb: int, rres: int) -> None:
        asm.mov_u(15, 0)
        asm.add(rres, ra, rb)
        l_nc = nxt_lbl("anc")
        asm.jge_u(rres, ra, l_nc)
        asm.addi(15, 15, 1)
        asm.label(l_nc)
        asm.xor(5, ra, rres); asm.xor(6, rb, rres); asm.and_(5, 5, 6)
        asm.mov_u(6, 0)
        l_nv = nxt_lbl("anv")
        asm.jge(5, 6, l_nv)
        asm.addi(15, 15, 2)
        asm.label(l_nv)
        l_nz = nxt_lbl("anz")
        asm.jne(rres, 6, l_nz)
        asm.addi(15, 15, 4)
        asm.label(l_nz)
        l_nn = nxt_lbl("ann")
        asm.jge(rres, 6, l_nn)
        asm.addi(15, 15, 8)
        asm.label(l_nn)

    def emit_nzcv_logic(rres: int) -> None:
        asm.mov_u(15, 0)
        asm.mov_u(6, 0)
        l_nz = nxt_lbl("lnz")
        asm.jne(rres, 6, l_nz)
        asm.addi(15, 15, 4)
        asm.label(l_nz)
        l_nn = nxt_lbl("lnn")
        asm.jge(rres, 6, l_nn)
        asm.addi(15, 15, 8)
        asm.label(l_nn)

    def emit_cond_jump(cc: str, tgt: str) -> None:
        if cc == "al":
            asm.j(tgt)
            return
        simple = {"eq": (4, True), "ne": (4, False), "cs": (1, True), "cc": (1, False),
                  "mi": (8, True), "pl": (8, False), "vs": (2, True), "vc": (2, False)}
        if cc in simple:
            mask, want_nz = simple[cc]
            asm.mov_u(5, mask); asm.and_(5, 15, 5); asm.mov_u(6, 0)
            if want_nz:
                asm.jne(5, 6, tgt)
            else:
                asm.jeq(5, 6, tgt)
            return
        if cc in ("hi", "ls"):
            asm.mov_u(5, 5); asm.and_(5, 15, 5); asm.mov_u(6, 1)
            if cc == "hi":
                asm.jeq(5, 6, tgt)
            else:
                asm.jne(5, 6, tgt)
            return
        # Signed: N(bit 3) ^ V(bit 1)
        asm.mov_i(6, -3); asm.sh(5, 15, 6)
        asm.mov_i(6, -1); asm.sh(7, 15, 6)
        asm.xor(5, 5, 7); asm.mov_u(6, 1); asm.and_(5, 5, 6)
        asm.mov_u(6, 0)
        if cc == "lt":
            asm.jne(5, 6, tgt)
        elif cc == "ge":
            asm.jeq(5, 6, tgt)
        else:
            asm.mov_u(7, 4); asm.and_(7, 15, 7); asm.or_(5, 5, 7)
            if cc == "le":
                asm.jne(5, 6, tgt)
            else:
                asm.jeq(5, 6, tgt)

    # Prologue: save RA, set up vregs base and virtual SP
    asm.label("tricore_entry")
    asm.st_a(10, -4, 11); asm.lea(10, 10, -4)
    asm.la32(12, VREGS_BASE)
    asm.mov_u(0, 0)
    for i in range(32):
        asm.st_w(12, i * 4, 0)
    asm.li32(0, TRICORE_NE2K_BASE)
    asm.st_w(12, 0, 0)
    asm.li32(0, VSTACK_INIT)
    asm.st_w(12, 31 * 4, 0)
    asm.mov_u(15, 0)
    asm.j(f"a64_{drv.entry_va:08x}")

    asm.label("tricore_epilogue")
    asm.ld_w(2, 12, 0)  # return x0 in d[2]
    asm.ld_a(11, 10, 0); asm.lea(10, 10, 4)
    asm.ret()

    # Track ADRP base pages so ADRP + ADD/LDR resolves into remapped .data VAs cleanly
    adrp_pages: Dict[int, int] = {}
    sorted_vas = sorted(insns.keys())
    for va in sorted_vas:
        ins = insns[va]
        asm.label(f"a64_{va:08x}")
        mn = ins.mnemonic.lower()
        ops = ins.operands

        if mn == "nop":
            asm.nop()
            continue
        if mn == "ret":
            asm.j("tricore_epilogue")
            continue
        if mn == "b":
            asm.j(f"a64_{ops[0].imm:08x}")
            continue
        if mn in _A64_BRANCH_CC:
            emit_cond_jump(_A64_BRANCH_CC[mn], f"a64_{ops[0].imm:08x}")
            continue
        if mn in ("cbz", "cbnz"):
            vr, _ = _a64_reg_info(ops[0].reg)
            rd_vr(vr, 0); asm.mov_u(1, 0)
            if mn == "cbz":
                asm.jeq(0, 1, f"a64_{ops[1].imm:08x}")
            else:
                asm.jne(0, 1, f"a64_{ops[1].imm:08x}")
            continue
        if mn in ("tbz", "tbnz"):
            vr, _ = _a64_reg_info(ops[0].reg)
            bit = int(ops[1].imm) & 31
            rd_vr(vr, 0); asm.li32(1, 1 << bit); asm.and_(0, 0, 1); asm.mov_u(1, 0)
            if mn == "tbz":
                asm.jeq(0, 1, f"a64_{ops[2].imm:08x}")
            else:
                asm.jne(0, 1, f"a64_{ops[2].imm:08x}")
            continue
        if mn == "adrp":
            rd, _ = _a64_reg_info(ops[0].reg)
            page = int(ops[1].imm)
            if rd is not None:
                adrp_pages[rd] = page
            asm.li32(0, remap_va(page))
            wr_vr(rd, 0)
            continue
        if mn == "adr":
            rd, _ = _a64_reg_info(ops[0].reg)
            asm.li32(0, remap_va(int(ops[1].imm)))
            wr_vr(rd, 0)
            continue
        if mn in ("mov", "movz", "movn", "movk"):
            rd, _ = _a64_reg_info(ops[0].reg)
            if ops[1].type == A64.ARM64_OP_IMM:
                imm = int(ops[1].imm)
                shift = int(ops[1].shift.value) if ops[1].shift.type != A64.ARM64_SFT_INVALID else 0
                if mn == "movk":
                    rd_vr(rd, 0)
                    mask = (~(0xFFFF << shift)) & 0xFFFFFFFF
                    asm.li32(1, mask); asm.and_(0, 0, 1)
                    asm.li32(1, ((imm & 0xFFFF) << shift) & 0xFFFFFFFF); asm.or_(0, 0, 1)
                    wr_vr(rd, 0)
                elif mn == "movn":
                    val = (~((imm & 0xFFFF) << shift)) & 0xFFFFFFFF
                    asm.li32(0, val); wr_vr(rd, 0)
                else:
                    val = ((imm << shift) if mn == "movz" else imm) & 0xFFFFFFFF
                    asm.li32(0, val); wr_vr(rd, 0)
            elif ops[1].type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(ops[1].reg)
                rd_vr(rs, 0); wr_vr(rd, 0)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported TriCore MOV form: {mn} {ins.op_str}")
            continue
        if mn in ("add", "adds", "sub", "subs", "and", "ands", "orr", "eor", "lsl", "lsr", "asr", "mul"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            # Check ADRP + ADD immediate rodata remap
            if mn == "add" and ops[2].type == A64.ARM64_OP_IMM and rn in adrp_pages:
                orig_target = adrp_pages[rn] + int(ops[2].imm)
                remapped = remap_va(orig_target)
                if remapped != (orig_target & 0xFFFFFFFF):
                    asm.li32(0, remapped); wr_vr(rd, 0)
                    continue
            rd_vr(rn, 0)
            if ops[2].type == A64.ARM64_OP_IMM:
                imm = int(ops[2].imm)
                if ops[2].shift.type == A64.ARM64_SFT_LSL:
                    imm <<= int(ops[2].shift.value)
                asm.li32(1, imm & 0xFFFFFFFF)
            else:
                rm, _ = _a64_reg_info(ops[2].reg)
                rd_vr(rm, 1)
                if ops[2].shift.value:
                    emit_shift(1, ops[2].shift.type, ops[2].shift.value)
            if mn == "add":
                asm.add(2, 0, 1); wr_vr(rd, 2)
            elif mn == "adds":
                emit_nzcv_add(0, 1, 2); wr_vr(rd, 2)
            elif mn == "sub":
                asm.sub(2, 0, 1); wr_vr(rd, 2)
            elif mn == "subs":
                emit_nzcv_sub(0, 1, 2); wr_vr(rd, 2)
            elif mn == "and":
                asm.and_(2, 0, 1); wr_vr(rd, 2)
            elif mn == "ands":
                asm.and_(2, 0, 1); emit_nzcv_logic(2); wr_vr(rd, 2)
            elif mn == "orr":
                asm.or_(2, 0, 1); wr_vr(rd, 2)
            elif mn == "eor":
                asm.xor(2, 0, 1); wr_vr(rd, 2)
            elif mn == "lsl":
                asm.mov_u(3, 31); asm.and_(1, 1, 3); asm.sh(2, 0, 1); wr_vr(rd, 2)
            elif mn == "lsr":
                asm.mov_u(3, 31); asm.and_(1, 1, 3); asm.mov_u(3, 0); asm.sub(1, 3, 1); asm.sh(2, 0, 1); wr_vr(rd, 2)
            elif mn == "asr":
                asm.mov_u(3, 31); asm.and_(1, 1, 3); asm.mov_u(3, 0); asm.sub(1, 3, 1); asm.sha(2, 0, 1); wr_vr(rd, 2)
            elif mn == "mul":
                asm.mul(2, 0, 1); wr_vr(rd, 2)
            continue
        if mn in ("cmp", "cmn", "tst"):
            rn, _ = _a64_reg_info(ops[0].reg)
            rd_vr(rn, 0)
            if ops[1].type == A64.ARM64_OP_IMM:
                imm = int(ops[1].imm)
                if ops[1].shift.type == A64.ARM64_SFT_LSL:
                    imm <<= int(ops[1].shift.value)
                asm.li32(1, imm & 0xFFFFFFFF)
            else:
                rm, _ = _a64_reg_info(ops[1].reg)
                rd_vr(rm, 1)
                if ops[1].shift.value:
                    emit_shift(1, ops[1].shift.type, ops[1].shift.value)
            if mn == "cmp":
                emit_nzcv_sub(0, 1, 2)
            elif mn == "cmn":
                emit_nzcv_add(0, 1, 2)
            else:
                asm.and_(2, 0, 1); emit_nzcv_logic(2)
            continue
        if mn in ("uxtb", "uxth", "sxtb", "sxth"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vr(rn, 0)
            if mn == "uxtb":
                asm.mov_u(1, 0xFF); asm.and_(0, 0, 1)
            elif mn == "uxth":
                asm.mov_u(1, 0xFFFF); asm.and_(0, 0, 1)
            elif mn == "sxtb":
                asm.mov_i(1, 24); asm.sh(0, 0, 1); asm.mov_i(1, -24); asm.sha(0, 0, 1)
            else:
                asm.mov_i(1, 16); asm.sh(0, 0, 1); asm.mov_i(1, -16); asm.sha(0, 0, 1)
            wr_vr(rd, 0)
            continue
        if mn in ("csel", "csinc", "cset"):
            rd, _ = _a64_reg_info(ops[0].reg)
            cc_name = _A64_CC_CONST.get(ins.cc, "al")
            l_true = nxt_lbl("cs_t")
            l_done = nxt_lbl("cs_d")
            emit_cond_jump(cc_name, l_true)
            if mn == "cset":
                asm.mov_u(0, 0)
            else:
                rm, _ = _a64_reg_info(ops[2].reg)
                rd_vr(rm, 0)
                if mn == "csinc":
                    asm.addi(0, 0, 1)
            asm.j(l_done)
            asm.label(l_true)
            if mn == "cset":
                asm.mov_u(0, 1)
            else:
                rn, _ = _a64_reg_info(ops[1].reg)
                rd_vr(rn, 0)
            asm.label(l_done)
            wr_vr(rd, 0)
            continue
        if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "str", "strb", "strh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            mem = ops[1]
            base_r, _ = _a64_reg_info(mem.mem.base)
            rd_vr(base_r, 0)
            disp = int(mem.mem.disp)
            if mem.mem.index != 0:
                idx_r, _ = _a64_reg_info(mem.mem.index)
                rd_vr(idx_r, 1)
                if mem.shift.value:
                    emit_shift(1, mem.shift.type, mem.shift.value)
                asm.add(0, 0, 1)
            elif disp != 0:
                asm.li32(1, disp & 0xFFFFFFFF); asm.add(0, 0, 1)
            post_wb = (ins.writeback and len(ops) >= 3 and ops[2].type == A64.ARM64_OP_IMM)
            if ins.writeback and not post_wb:
                wr_vr(base_r, 0)
            asm.mov_a(2, 0)
            if mn == "ldrb":
                asm.ld_bu(1, 2, 0); wr_vr(rt, 1)
            elif mn == "ldrsb":
                asm.ld_b(1, 2, 0); wr_vr(rt, 1)
            elif mn == "ldrh":
                asm.ld_hu(1, 2, 0); wr_vr(rt, 1)
            elif mn == "ldrsh":
                asm.ld_h(1, 2, 0); wr_vr(rt, 1)
            elif mn == "ldr":
                asm.ld_w(1, 2, 0); wr_vr(rt, 1)
            elif mn == "strb":
                rd_vr(rt, 1); asm.st_b(2, 0, 1)
            elif mn == "strh":
                rd_vr(rt, 1); asm.st_h(2, 0, 1)
            elif mn == "str":
                rd_vr(rt, 1); asm.st_w(2, 0, 1)
            if post_wb:
                rd_vr(base_r, 0); asm.li32(1, int(ops[2].imm) & 0xFFFFFFFF); asm.add(0, 0, 1); wr_vr(base_r, 0)
            continue
        if mn in ("stp", "ldp"):
            rt1, _ = _a64_reg_info(ops[0].reg)
            rt2, _ = _a64_reg_info(ops[1].reg)
            mem = ops[2]
            base_r, _ = _a64_reg_info(mem.mem.base)
            rd_vr(base_r, 0)
            disp = int(mem.mem.disp)
            if disp != 0:
                asm.li32(1, disp & 0xFFFFFFFF); asm.add(0, 0, 1)
            post_wb = (ins.writeback and len(ops) >= 4 and ops[3].type == A64.ARM64_OP_IMM)
            if ins.writeback and not post_wb:
                wr_vr(base_r, 0)
            asm.mov_a(2, 0)
            if mn == "stp":
                rd_vr(rt1, 1); asm.st_w(2, 0, 1)
                rd_vr(rt2, 1); asm.st_w(2, 8, 1)
            else:
                asm.ld_w(1, 2, 0); wr_vr(rt1, 1)
                asm.ld_w(1, 2, 8); wr_vr(rt2, 1)
            if post_wb:
                rd_vr(base_r, 0); asm.li32(1, int(ops[3].imm) & 0xFFFFFFFF); asm.add(0, 0, 1); wr_vr(base_r, 0)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for TriCore at 0x{va:x}: {mn} {ins.op_str}")

    code_bytes, labels = asm.build()
    assert TRICORE_DEFAULT_BASE + len(code_bytes) <= data_va
    return package_tricore_elf(
        code_bytes, bytes(data_buf),
        code_va=TRICORE_DEFAULT_BASE, data_va=data_va, entry_va=labels["tricore_entry"],
    )


def build_tricore_ecu_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> TriCoreTargetAudit:
    """Recompile a driver into an authentic Infineon TriCore `TRICORE_ELF` (`EM_TRICORE=44`)."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    if isinstance(src, LiftResult):
        drv, src_arch, drv_name, c_src = None, src.arch, src.driver_name, src.c_source
    else:
        drv, src_arch, drv_name = src, src.arch, src.name
        c_src = lift_arm64_driver(src).c_source if src.arch == "arm64" else (
            lift_tricore_driver(src).c_source if src.arch == "tricore" else f"/* {src.name} ({src.arch}) */\n"
        )
    pfx = _sanitize_ident(drv_name, "tricore")
    out_path = od / f"{pfx}_tricore_ecu.elf"
    c_path = od / f"{pfx}_tricore_ecu.c"
    c_path.write_text(c_src, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            elf_bytes = _translate_arm64_to_tricore(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            elf_bytes = b""
    else:
        reason = f"source arch {src_arch!r} uses portable TriCore envelope + lifted C"
        elf_bytes = b""

    if not native_ok:
        stub = TriCoreAsm(TRICORE_DEFAULT_BASE)
        stub.label("stub").mov_u(2, 0).ret()
        cb, lb = stub.build()
        elf_bytes = package_tricore_elf(cb, code_va=TRICORE_DEFAULT_BASE, entry_va=lb["stub"])

    try:
        parsed = parse_tricore_elf(elf_bytes, name=out_path.name)
        wx_clean = all(not (s.executable and s.writable) for s in parsed.sections)
    except ValueError as exc:
        errors.append(str(exc))
        wx_clean = False

    out_path.write_bytes(elf_bytes)
    note = (
        f"Native Infineon TriCore machine code recompiled directly from {src_arch} into TRICORE_ELF ({len(elf_bytes)} B)."
        if native_ok
        else f"Portable TRICORE_ELF envelope + lifted C emitted ({reason})."
    )
    return TriCoreTargetAudit(
        path=str(out_path),
        target="tricore_ecu_elf",
        source_arch=src_arch,
        format="TRICORE_ELF",
        e_machine=EM_TRICORE,
        size_bytes=len(elf_bytes),
        sha256=hashlib.sha256(elf_bytes).hexdigest(),
        wx_clean=wx_clean,
        native_tricore_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0 and wx_clean),
        errors=errors,
    )


# ============================================================================
# ISA #32: Texas Instruments MSP430 (`arch="msp430"`, format `MSP430_ELF`, EM=105)
# ============================================================================

EM_MSP430 = 105  # 0x69
MSP430_SR_C = 0x0001
MSP430_SR_Z = 0x0002
MSP430_SR_N = 0x0004
MSP430_SR_V = 0x0100

MSP430_RET_SENTINEL = 0xFFFE
MSP430_SP_INIT = 0x09FE
MSP430_SRAM_BASE = 0x0200
MSP430_SRAM_SIZE = 0x0800
MSP430_DEFAULT_BASE = 0x8000
MSP430_NE2K_BASE = 0x0100
MSP430_ENODEV_RET = 0xFFED  # -19 (int16_t)

MSP430_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x32, 0x04, 0x30])
SENTINEL_MSP430_PUMP = b"JANUS-MSP430-INFUSION!!!"
assert len(SENTINEL_MSP430_PUMP) == 24

MSP430_RUNTIME_C = r'''#ifndef JANUS_MSP430_RUNTIME_DEFINED
#define JANUS_MSP430_RUNTIME_DEFINED

#ifndef JANUS_BUS_RW_ALIASES_DEFINED
#define JANUS_BUS_RW_ALIASES_DEFINED
JANUS_INLINE uint8_t  janus_bus_read8(janus_bus_t *bus, uint32_t addr)  { return janus_mem_r8(bus, addr); }
JANUS_INLINE uint16_t janus_bus_read16(janus_bus_t *bus, uint32_t addr) { return janus_mem_r16(bus, addr); }
JANUS_INLINE uint32_t janus_bus_read32(janus_bus_t *bus, uint32_t addr) { return janus_mem_r32(bus, addr); }
JANUS_INLINE void janus_bus_write8(janus_bus_t *bus, uint32_t addr, uint8_t val)   { janus_mem_w8(bus, addr, val); }
JANUS_INLINE void janus_bus_write16(janus_bus_t *bus, uint32_t addr, uint16_t val) { janus_mem_w16(bus, addr, val); }
JANUS_INLINE void janus_bus_write32(janus_bus_t *bus, uint32_t addr, uint32_t val) { janus_mem_w32(bus, addr, val); }
#endif /* JANUS_BUS_RW_ALIASES_DEFINED */

#ifndef MSP430_RET_SENTINEL
#define MSP430_RET_SENTINEL 0xFFFEu
#endif
#ifndef MSP430_SP_INIT
#define MSP430_SP_INIT 0x09FEu
#endif

#define MSP430_SR_C 0x0001u
#define MSP430_SR_Z 0x0002u
#define MSP430_SR_N 0x0004u
#define MSP430_SR_V 0x0100u

typedef struct janus_msp430_cpu janus_msp430_cpu_t;
typedef void (*janus_msp430_import_fn)(janus_msp430_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_msp430_cpu {
    uint16_t r[16];       /* r[0]=PC, r[1]=SP (0x09FE), r[2]=SR, r[3]=CG2, r[12]=ret */
    janus_bus_t *bus;
    janus_msp430_import_fn on_import;
    uint64_t block_count;
    uint32_t halted;
    uint32_t fault;
};

JANUS_INLINE uint8_t msp430_r8(janus_msp430_cpu_t *c, uint16_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_bus_read8(c->bus, (uint32_t)addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint16_t msp430_r16(janus_msp430_cpu_t *c, uint16_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint16_t v = janus_bus_read16(c->bus, (uint32_t)(addr & 0xFFFEu));
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void msp430_w8(janus_msp430_cpu_t *c, uint16_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write8(c->bus, (uint32_t)addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void msp430_w16(janus_msp430_cpu_t *c, uint16_t addr, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write16(c->bus, (uint32_t)(addr & 0xFFFEu), val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE uint16_t msp430_add(janus_msp430_cpu_t *c, uint16_t dst, uint16_t src, uint16_t cin, int is_byte) {
    uint32_t mask = is_byte ? 0xFFu : 0xFFFFu;
    uint32_t sign = is_byte ? 0x80u : 0x8000u;
    uint32_t d = dst & mask;
    uint32_t s = src & mask;
    uint32_t full = d + s + (cin & 1u);
    uint32_t res = full & mask;
    uint16_t sr = (uint16_t)(c->r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V));
    if (full > mask) sr |= MSP430_SR_C;
    if (res == 0u) sr |= MSP430_SR_Z;
    if (res & sign) sr |= MSP430_SR_N;
    if (((~(d ^ s)) & (d ^ res)) & sign) sr |= MSP430_SR_V;
    c->r[2] = sr;
    return (uint16_t)res;
}

JANUS_INLINE uint16_t msp430_sub(janus_msp430_cpu_t *c, uint16_t dst, uint16_t src, uint16_t cin, int is_byte) {
    uint32_t mask = is_byte ? 0xFFu : 0xFFFFu;
    uint32_t sign = is_byte ? 0x80u : 0x8000u;
    uint32_t d = dst & mask;
    uint32_t s = src & mask;
    uint32_t ns = (~s) & mask;
    uint32_t full = d + ns + (cin & 1u);
    uint32_t res = full & mask;
    uint16_t sr = (uint16_t)(c->r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V));
    if (full > mask) sr |= MSP430_SR_C;
    if (res == 0u) sr |= MSP430_SR_Z;
    if (res & sign) sr |= MSP430_SR_N;
    if (((d ^ s) & (d ^ res)) & sign) sr |= MSP430_SR_V;
    c->r[2] = sr;
    return (uint16_t)res;
}

JANUS_INLINE uint16_t msp430_logic_flags(janus_msp430_cpu_t *c, uint16_t res, int is_byte, int v_bit) {
    uint16_t mask = is_byte ? 0x00FFu : 0xFFFFu;
    uint16_t sign = is_byte ? 0x0080u : 0x8000u;
    uint16_t r = (uint16_t)(res & mask);
    uint16_t sr = (uint16_t)(c->r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V));
    if (r != 0u) sr |= MSP430_SR_C;
    if (r == 0u) sr |= MSP430_SR_Z;
    if (r & sign) sr |= MSP430_SR_N;
    if (v_bit) sr |= MSP430_SR_V;
    c->r[2] = sr;
    return r;
}

#endif /* JANUS_MSP430_RUNTIME_DEFINED */
'''


_MSP430_FMT1_NAMES: Dict[int, str] = {
    0x4: "MOV", 0x5: "ADD", 0x6: "ADDC", 0x7: "SUBC",
    0x8: "SUB", 0x9: "CMP", 0xB: "BIT", 0xC: "BIC",
    0xD: "BIS", 0xE: "XOR", 0xF: "AND",
}
_MSP430_FMT2_NAMES: Dict[int, str] = {
    0: "RRC", 1: "SWPB", 2: "RRA", 3: "SXT", 4: "PUSH", 5: "CALL", 6: "RETI",
}
_MSP430_FMT3_NAMES: Dict[int, str] = {
    0: "JNE", 1: "JEQ", 2: "JNC", 3: "JC", 4: "JN", 5: "JGE", 6: "JL", 7: "JMP",
}


@dataclass
class DecodedMsp430Insn:
    address: int
    size: int
    raw: bytes
    word: int
    fmt: int              # 1, 2, or 3
    mnemonic: str
    op_str: str
    op: int               # fmt1 op4, fmt2 subop, fmt3 cond
    bw: int = 0           # 0=word, 1=byte
    sreg: int = 0
    as_mode: int = 0
    dreg: int = 0
    ad_mode: int = 0
    src_ext: Optional[int] = None
    src_ext_pc: int = 0
    dst_ext: Optional[int] = None
    dst_ext_pc: int = 0
    target: Optional[int] = None


def _msp430_src_uses_ext(sreg: int, as_mode: int) -> bool:
    if sreg == 3:
        return False
    if sreg == 2:
        return as_mode == 1
    if sreg == 0:
        return as_mode in (1, 3)
    return as_mode == 1


def decode_msp430_insn(data: bytes, offset: int, pc: int) -> Optional[DecodedMsp430Insn]:
    """Decode an authentic 16-bit little-endian TI MSP430 instruction (2, 4, or 6 bytes)."""
    if offset < 0 or offset + 2 > len(data):
        return None
    w = struct.unpack_from("<H", data, offset)[0]
    top4 = (w >> 12) & 0xF

    # Format III: Jumps (0x2000..0x3FFF)
    if top4 in (2, 3):
        cond = (w >> 10) & 0x7
        off10 = _sext(w & 0x3FF, 10)
        tgt = (pc + 2 + off10 * 2) & 0xFFFF
        mn = _MSP430_FMT3_NAMES[cond]
        return DecodedMsp430Insn(
            address=pc, size=2, raw=data[offset : offset + 2], word=w,
            fmt=3, mnemonic=mn, op_str=f"0x{tgt:04X}", op=cond, target=tgt,
        )

    # Format II: Single-operand (0x1000..0x13FF)
    if (w & 0xFC00) == 0x1000:
        subop = (w >> 7) & 0x7
        mn = _MSP430_FMT2_NAMES.get(subop)
        if mn is None:
            return None
        if subop == 6:
            if w != 0x1300:
                return None
            return DecodedMsp430Insn(pc, 2, data[offset : offset + 2], w, 2, "RETI", "", subop)
        bw = (w >> 6) & 1
        as_mode = (w >> 4) & 3
        sreg = w & 0xF
        if subop in (1, 3, 5) and bw != 0:
            return None
        cur = offset + 2
        src_ext: Optional[int] = None
        src_ext_pc = (pc + 2) & 0xFFFF
        if _msp430_src_uses_ext(sreg, as_mode):
            if cur + 2 > len(data):
                return None
            src_ext = struct.unpack_from("<H", data, cur)[0]
            cur += 2
        size = cur - offset
        sfx = ".B" if bw else ""
        tgt = src_ext if (subop == 5 and sreg == 0 and as_mode == 3) else None
        return DecodedMsp430Insn(
            address=pc, size=size, raw=data[offset : cur], word=w,
            fmt=2, mnemonic=mn + sfx, op_str=f"r{sreg} (as={as_mode})",
            op=subop, bw=bw, sreg=sreg, as_mode=as_mode,
            src_ext=src_ext, src_ext_pc=src_ext_pc, target=tgt,
        )

    # Format I: Two-operand (0x4000..0xFFFF)
    if top4 >= 4:
        mn = _MSP430_FMT1_NAMES.get(top4)
        if mn is None:
            return None
        sreg = (w >> 8) & 0xF
        ad_mode = (w >> 7) & 1
        bw = (w >> 6) & 1
        as_mode = (w >> 4) & 3
        dreg = w & 0xF
        cur = offset + 2
        src_ext = None
        src_ext_pc = (pc + 2) & 0xFFFF
        if _msp430_src_uses_ext(sreg, as_mode):
            if cur + 2 > len(data):
                return None
            src_ext = struct.unpack_from("<H", data, cur)[0]
            cur += 2
        dst_ext = None
        dst_ext_pc = (pc + (cur - offset)) & 0xFFFF
        if ad_mode == 1:
            if cur + 2 > len(data):
                return None
            dst_ext = struct.unpack_from("<H", data, cur)[0]
            cur += 2
        size = cur - offset
        sfx = ".B" if bw else ""
        # Recognize canonical aliases for disassembly clarity
        if w == 0x4130:
            disp_mn, disp_op = "RET", ""
        elif w == 0x4303:
            disp_mn, disp_op = "NOP", ""
        else:
            disp_mn = mn + sfx
            disp_op = f"r{sreg}(as={as_mode}), r{dreg}(ad={ad_mode})"
        tgt = src_ext if (top4 == 4 and dreg == 0 and ad_mode == 0 and sreg == 0 and as_mode == 3) else None
        return DecodedMsp430Insn(
            address=pc, size=size, raw=data[offset : cur], word=w,
            fmt=1, mnemonic=disp_mn, op_str=disp_op,
            op=top4, bw=bw, sreg=sreg, as_mode=as_mode, dreg=dreg, ad_mode=ad_mode,
            src_ext=src_ext, src_ext_pc=src_ext_pc, dst_ext=dst_ext, dst_ext_pc=dst_ext_pc,
            target=tgt,
        )

    return None


def discover_msp430_blocks(
    drv: LoadedDriver,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedMsp430Insn]], List[str]]:
    """Recursive-descent basic block discovery for TI MSP430."""
    seeds: List[int] = [drv.entry_va & 0xFFFF]
    if extra_seeds:
        seeds.extend(s & 0xFFFF for s in extra_seeds)
    for exp_va in drv.exports.values():
        v = exp_va & 0xFFFF
        if drv.is_code_va(v) and v not in seeds:
            seeds.append(v)

    leaders: Set[int] = set()
    queue: List[int] = []
    insns: Dict[int, DecodedMsp430Insn] = {}
    unsupported: List[str] = []

    def add_leader(va: int) -> None:
        v = va & 0xFFFF
        if drv.is_code_va(v) and drv.va_in_image(v + 1) and v not in leaders:
            leaders.add(v)
            queue.append(v)

    for s in seeds:
        add_leader(s)

    img_bytes = bytes(drv.image)
    while queue:
        va = queue.pop()
        while va not in insns and drv.is_code_va(va) and drv.va_in_image(va + 1):
            off = va - drv.image_base
            ins = decode_msp430_insn(img_bytes, off, va)
            if ins is None:
                raw_w = struct.unpack_from("<H", img_bytes, off)[0]
                msg = f"Unsupported MSP430 opcode 0x{raw_w:04X} at 0x{va:04X}"
                unsupported.append(msg)
                if strict:
                    raise UnsupportedInstructionError(msg)
                break
            insns[va] = ins
            nxt = (va + ins.size) & 0xFFFF
            if ins.fmt == 3:
                if ins.target is not None:
                    add_leader(ins.target)
                if ins.op != 7:  # conditional jump falls through
                    add_leader(nxt)
                break
            if ins.fmt == 2 and ins.op == 5:  # CALL
                if ins.target is not None:
                    add_leader(ins.target)
                add_leader(nxt)
                break
            if ins.fmt == 2 and ins.op == 6:  # RETI
                break
            if ins.fmt == 1 and ins.dreg == 0 and ins.ad_mode == 0 and ins.op not in (9, 0xB):
                # Branch/RET/PC write
                if ins.target is not None:
                    add_leader(ins.target)
                break
            va = nxt

    blocks: Dict[int, List[DecodedMsp430Insn]] = {}
    for start in sorted(leaders):
        if start not in insns:
            continue
        blk: List[DecodedMsp430Insn] = []
        va = start
        while va in insns:
            if va != start and va in leaders:
                break
            ins = insns[va]
            blk.append(ins)
            if (
                ins.fmt == 3
                or (ins.fmt == 2 and ins.op in (5, 6))
                or (ins.fmt == 1 and ins.dreg == 0 and ins.ad_mode == 0 and ins.op not in (9, 0xB))
            ):
                break
            va = (va + ins.size) & 0xFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def _msp430_c_read_src(ins: DecodedMsp430Insn, nxt: int) -> str:
    """Return C statements defining `uint16_t src = ...;` with MSP430 Constant Generator semantics."""
    sreg, as_m, bw = ins.sreg, ins.as_mode, ins.bw
    rd_fn = "msp430_r8" if bw else "msp430_r16"
    mask = "0x00FFu" if bw else "0xFFFFu"
    if sreg == 3:
        cg = {0: "0x0000u", 1: "0x0001u", 2: "0x0002u", 3: "0x00FFu" if bw else "0xFFFFu"}[as_m]
        return f"uint16_t src = {cg};"
    if sreg == 2:
        if as_m == 0:
            return f"uint16_t src = (uint16_t)(c->r[2] & {mask});"
        if as_m == 1:
            assert ins.src_ext is not None
            return f"uint16_t src = {rd_fn}(c, 0x{ins.src_ext:04X}u);"
        if as_m == 2:
            return "uint16_t src = 0x0004u;"
        return "uint16_t src = 0x0008u;"
    if sreg == 0:
        if as_m == 0:
            return f"uint16_t src = (uint16_t)(0x{nxt:04X}u & {mask});"
        if as_m == 1:
            assert ins.src_ext is not None
            ea = (ins.src_ext_pc + _sext16(ins.src_ext)) & 0xFFFF
            return f"uint16_t src = {rd_fn}(c, 0x{ea:04X}u);"
        if as_m == 2:
            return f"uint16_t src = {rd_fn}(c, 0x{nxt:04X}u);"
        assert ins.src_ext is not None
        val = (ins.src_ext & 0xFF) if bw else ins.src_ext
        return f"uint16_t src = 0x{val:04X}u;"
    # General register sreg in 1, 4..15
    if as_m == 0:
        return f"uint16_t src = (uint16_t)(c->r[{sreg}] & {mask});"
    if as_m == 1:
        assert ins.src_ext is not None
        return f"uint16_t src = {rd_fn}(c, (uint16_t)(c->r[{sreg}] + 0x{ins.src_ext:04X}u));"
    if as_m == 2:
        return f"uint16_t src = {rd_fn}(c, c->r[{sreg}]);"
    inc = 2 if (bw == 0 or sreg == 1) else 1
    return f"uint16_t src_ea = c->r[{sreg}]; c->r[{sreg}] = (uint16_t)(src_ea + {inc}u); uint16_t src = {rd_fn}(c, src_ea);"


def _msp430_c_dst_ea(ins: DecodedMsp430Insn) -> str:
    """Return C expression for effective address when `ad_mode == 1`."""
    assert ins.dst_ext is not None
    if ins.dreg == 2:
        return f"0x{ins.dst_ext:04X}u"
    if ins.dreg == 0:
        ea = (ins.dst_ext_pc + _sext16(ins.dst_ext)) & 0xFFFF
        return f"0x{ea:04X}u"
    return f"(uint16_t)(c->r[{ins.dreg}] + 0x{ins.dst_ext:04X}u)"


def lift_msp430_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    *,
    extra_seeds: Optional[Sequence[int]] = None,
) -> LiftResult:
    """Lift a TI MSP430 `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix if prefix is not None else drv.name, "msp430")
    upfx = pfx.upper()
    blocks, unsupported = discover_msp430_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable MSP430 basic blocks discovered in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:04x}"

    def jump_expr(va: int) -> str:
        v = va & 0xFFFF
        if v in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(v)}(c);"
        return f"{{ c->r[0] = 0x{v:04X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        MSP430_RUNTIME_C,
        f"/* Lifted TI MSP430 Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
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
    lines.append(f"static void {pfx}_dispatch(janus_msp430_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_msp430_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_msp430_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            nxt = (ins.address + ins.size) & 0xFFFF
            lines.append(f"    /* 0x{ins.address:04X}: {ins.raw.hex():<12s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->r[0] = 0x{nxt:04X}u;")

            if ins.fmt == 3:
                assert ins.target is not None
                cond_exprs = {
                    0: "!(c->r[2] & MSP430_SR_Z)",
                    1: "(c->r[2] & MSP430_SR_Z)",
                    2: "!(c->r[2] & MSP430_SR_C)",
                    3: "(c->r[2] & MSP430_SR_C)",
                    4: "(c->r[2] & MSP430_SR_N)",
                    5: "(((c->r[2] >> 2) & 1u) == ((c->r[2] >> 8) & 1u))",
                    6: "(((c->r[2] >> 2) & 1u) != ((c->r[2] >> 8) & 1u))",
                }
                if ins.op == 7:
                    lines.append(f"    {jump_expr(ins.target)}")
                else:
                    lines.append(f"    if ({cond_exprs[ins.op]}) {{ {jump_expr(ins.target)} }}")
                    lines.append(f"    {jump_expr(nxt)}")
                terminated = True

            elif ins.fmt == 2:
                if ins.op == 6:  # RETI
                    lines.append("    c->r[2] = msp430_r16(c, c->r[1]); c->r[1] = (uint16_t)(c->r[1] + 2u);")
                    lines.append("    c->r[0] = msp430_r16(c, c->r[1]); c->r[1] = (uint16_t)(c->r[1] + 2u);")
                    lines.append(f"    JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                    terminated = True
                elif ins.op == 4:  # PUSH
                    lines.append(f"    {{ {_msp430_c_read_src(ins, nxt)} c->r[1] = (uint16_t)(c->r[1] - 2u); msp430_w16(c, c->r[1], src); }}")
                elif ins.op == 5:  # CALL
                    lines.append(
                        f"    {{ {_msp430_c_read_src(ins, nxt)} "
                        f"c->r[1] = (uint16_t)(c->r[1] - 2u); msp430_w16(c, c->r[1], 0x{nxt:04X}u); "
                        f"c->r[0] = src; }}"
                    )
                    if ins.target is not None:
                        lines.append(f"    {jump_expr(ins.target)}")
                    else:
                        lines.append(f"    JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                    terminated = True
                else:
                    # RRC(0), SWPB(1), RRA(2), SXT(3): read-modify-write operand
                    bw = ins.bw
                    rd_fn = "msp430_r8" if bw else "msp430_r16"
                    wr_fn = "msp430_w8" if bw else "msp430_w16"
                    mask = "0x00FFu" if bw else "0xFFFFu"
                    sign = "0x0080u" if bw else "0x8000u"
                    if ins.as_mode == 0:
                        load_s = f"uint16_t v = (uint16_t)(c->r[{ins.sreg}] & {mask});"
                        store_s = f"c->r[{ins.sreg}] = res;"
                    elif ins.as_mode == 1:
                        assert ins.src_ext is not None
                        ea_expr = f"0x{ins.src_ext:04X}u" if ins.sreg == 2 else f"(uint16_t)(c->r[{ins.sreg}] + 0x{ins.src_ext:04X}u)"
                        load_s = f"uint16_t ea = {ea_expr}; uint16_t v = {rd_fn}(c, ea);"
                        store_s = f"{wr_fn}(c, ea, ({'uint8_t' if bw else 'uint16_t'})res);"
                    elif ins.as_mode == 2:
                        load_s = f"uint16_t ea = c->r[{ins.sreg}]; uint16_t v = {rd_fn}(c, ea);"
                        store_s = f"{wr_fn}(c, ea, ({'uint8_t' if bw else 'uint16_t'})res);"
                    else:
                        inc = 2 if (bw == 0 or ins.sreg == 1) else 1
                        load_s = f"uint16_t ea = c->r[{ins.sreg}]; c->r[{ins.sreg}] = (uint16_t)(ea + {inc}u); uint16_t v = {rd_fn}(c, ea);"
                        store_s = f"{wr_fn}(c, ea, ({'uint8_t' if bw else 'uint16_t'})res);"

                    if ins.op == 0:  # RRC
                        op_s = (
                            f"uint16_t old_c = (c->r[2] & MSP430_SR_C) ? {sign} : 0u; "
                            f"uint16_t new_c = (v & 1u) ? MSP430_SR_C : 0u; "
                            f"uint16_t res = (uint16_t)((v >> 1) | old_c); "
                            f"uint16_t sr = (uint16_t)(c->r[2] & ~(MSP430_SR_C|MSP430_SR_Z|MSP430_SR_N|MSP430_SR_V)); "
                            f"sr |= new_c; if (res == 0u) sr |= MSP430_SR_Z; if (res & {sign}) sr |= MSP430_SR_N; c->r[2] = sr;"
                        )
                    elif ins.op == 1:  # SWPB
                        op_s = "uint16_t res = (uint16_t)(((v & 0x00FFu) << 8) | ((v >> 8) & 0x00FFu));"
                    elif ins.op == 2:  # RRA
                        op_s = (
                            f"uint16_t new_c = (v & 1u) ? MSP430_SR_C : 0u; "
                            f"uint16_t res = (uint16_t)((v >> 1) | (v & {sign})); "
                            f"uint16_t sr = (uint16_t)(c->r[2] & ~(MSP430_SR_C|MSP430_SR_Z|MSP430_SR_N|MSP430_SR_V)); "
                            f"sr |= new_c; if (res == 0u) sr |= MSP430_SR_Z; if (res & {sign}) sr |= MSP430_SR_N; c->r[2] = sr;"
                        )
                    else:  # SXT
                        op_s = "uint16_t res = (v & 0x0080u) ? (uint16_t)(v | 0xFF00u) : (uint16_t)(v & 0x00FFu); msp430_logic_flags(c, res, 0, 0);"
                    lines.append(f"    {{ {load_s} {op_s} {store_s} }}")

            elif ins.fmt == 1:
                if ins.word == 0x4303:  # NOP
                    lines.append("    (void)0;")
                elif ins.word == 0x4130:  # RET = MOV @SP+, PC
                    lines.append("    c->r[0] = msp430_r16(c, c->r[1]); c->r[1] = (uint16_t)(c->r[1] + 2u);")
                    lines.append("    if (c->r[0] == MSP430_RET_SENTINEL) { c->halted = 1u; return; }")
                    lines.append(f"    JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                    terminated = True
                else:
                    bw = ins.bw
                    rd_fn = "msp430_r8" if bw else "msp430_r16"
                    wr_fn = "msp430_w8" if bw else "msp430_w16"
                    mask = "0x00FFu" if bw else "0xFFFFu"
                    sign = "0x0080u" if bw else "0x8000u"
                    src_s = _msp430_c_read_src(ins, nxt)
                    if ins.ad_mode == 0:
                        dst_load = f"uint16_t dst = (uint16_t)(c->r[{ins.dreg}] & {mask});"
                        dst_store = f"c->r[{ins.dreg}] = res;" if ins.dreg != 3 else "(void)res;"
                    else:
                        ea_e = _msp430_c_dst_ea(ins)
                        dst_load = f"uint16_t dea = {ea_e}; uint16_t dst = {rd_fn}(c, dea);"
                        dst_store = f"{wr_fn}(c, dea, ({'uint8_t' if bw else 'uint16_t'})res);"

                    op = ins.op
                    if op == 0x4:  # MOV
                        if ins.ad_mode == 0:
                            body = f"{src_s} uint16_t res = (uint16_t)(src & {mask}); {dst_store}"
                        else:
                            ea_e = _msp430_c_dst_ea(ins)
                            body = f"{src_s} uint16_t dea = {ea_e}; {wr_fn}(c, dea, ({'uint8_t' if bw else 'uint16_t'})src);"
                    elif op == 0x5:
                        body = f"{src_s} {dst_load} uint16_t res = msp430_add(c, dst, src, 0u, {bw}); {dst_store}"
                    elif op == 0x6:
                        body = f"{src_s} {dst_load} uint16_t res = msp430_add(c, dst, src, c->r[2] & 1u, {bw}); {dst_store}"
                    elif op == 0x7:
                        body = f"{src_s} {dst_load} uint16_t res = msp430_sub(c, dst, src, c->r[2] & 1u, {bw}); {dst_store}"
                    elif op == 0x8:
                        body = f"{src_s} {dst_load} uint16_t res = msp430_sub(c, dst, src, 1u, {bw}); {dst_store}"
                    elif op == 0x9:
                        body = f"{src_s} {dst_load} (void)msp430_sub(c, dst, src, 1u, {bw});"
                    elif op == 0xB:
                        body = f"{src_s} {dst_load} (void)msp430_logic_flags(c, (uint16_t)(dst & src), {bw}, 0);"
                    elif op == 0xC:
                        body = f"{src_s} {dst_load} uint16_t res = (uint16_t)(dst & (~src) & {mask}); {dst_store}"
                    elif op == 0xD:
                        body = f"{src_s} {dst_load} uint16_t res = (uint16_t)((dst | src) & {mask}); {dst_store}"
                    elif op == 0xE:
                        body = f"{src_s} {dst_load} uint16_t res = msp430_logic_flags(c, (uint16_t)(dst ^ src), {bw}, ((dst & src & {sign}) != 0u)); {dst_store}"
                    elif op == 0xF:
                        body = f"{src_s} {dst_load} uint16_t res = msp430_logic_flags(c, (uint16_t)(dst & src), {bw}, 0); {dst_store}"
                    else:
                        raise UnsupportedInstructionError(f"Unhandled MSP430 op {op:#x} at 0x{ins.address:04X}")
                    lines.append(f"    {{ {body} }}")
                    if ins.dreg == 0 and ins.ad_mode == 0 and op not in (9, 0xB):
                        if ins.target is not None:
                            lines.append(f"    {jump_expr(ins.target)}")
                        else:
                            lines.append("    if (c->r[0] == MSP430_RET_SENTINEL) { c->halted = 1u; return; }")
                            lines.append(f"    JANUS_MUSTTAIL return {pfx}_dispatch(c);")
                        terminated = True

        if not terminated:
            fall = (blk[-1].address + blk[-1].size) & 0xFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_msp430_cpu_t *c) {{")
    lines.append("    if (c->r[0] == MSP430_RET_SENTINEL) { c->halted = 1u; return; }")
    lines.append("    switch (c->r[0]) {")
    for va in sorted(blocks.keys()):
        lines.append(f"        case 0x{va:04X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("        default:")
    lines.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->r[0]; }")
    lines.append("            c->fault++;")
    lines.append("            c->halted = 1u;")
    lines.append("            return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_msp430_cpu_t *c, uint16_t entry_va) {{")
    lines.append("    if (c->r[1] == 0u) c->r[1] = MSP430_SP_INIT;")
    lines.append("    c->r[1] = (uint16_t)(c->r[1] - 2u);")
    lines.append("    msp430_w16(c, c->r[1], MSP430_RET_SENTINEL);")
    lines.append("    c->halted = 0u;")
    lines.append("    c->r[0] = entry_va;")
    lines.append(f"    {pfx}_dispatch(c);")
    lines.append("}")
    lines.append("")

    return LiftResult(
        c_source="\n".join(lines),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="msp430",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class Msp430Asm:
    """Clean-room two-pass TI MSP430 16-bit little-endian assembler."""

    def __init__(self, origin: int = MSP430_DEFAULT_BASE) -> None:
        self.origin = origin & 0xFFFF
        self._items: List[Tuple[str, Any]] = []

    def label(self, name: str) -> "Msp430Asm":
        self._items.append(("label", name))
        return self

    def align(self, n: int = 2) -> "Msp430Asm":
        self._items.append(("align", n))
        return self

    def emit_bytes(self, data: bytes) -> "Msp430Asm":
        self._items.append(("bytes", bytes(data)))
        return self

    def _words(self, *words: int) -> "Msp430Asm":
        self._items.append(("words", [w & 0xFFFF for w in words]))
        return self

    def nop(self) -> "Msp430Asm":
        return self._words(0x4303)

    def ret(self) -> "Msp430Asm":
        return self._words(0x4130)

    def reti(self) -> "Msp430Asm":
        return self._words(0x1300)

    def fmt1(
        self, op4: int, sreg: int, as_m: int, dreg: int, ad_m: int, *,
        bw: int = 0, src_ext: Optional[int] = None, dst_ext: Optional[int] = None,
    ) -> "Msp430Asm":
        w = ((op4 & 0xF) << 12) | ((sreg & 0xF) << 8) | ((ad_m & 1) << 7) | ((bw & 1) << 6) | ((as_m & 3) << 4) | (dreg & 0xF)
        ws = [w]
        if src_ext is not None:
            ws.append(src_ext & 0xFFFF)
        if dst_ext is not None:
            ws.append(dst_ext & 0xFFFF)
        return self._words(*ws)

    def mov_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, src, 0, dst, 0, bw=bw)
    def mov_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def mov_ind(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, src, 2, dst, 0, bw=bw)
    def mov_inc(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, src, 3, dst, 0, bw=bw)
    def mov_idx_ld(self, off: int, base: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, base, 1, dst, 0, bw=bw, src_ext=off)
    def mov_idx_st(self, src: int, off: int, base: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, src, 0, base, 1, bw=bw, dst_ext=off)
    def mov_abs_ld(self, addr: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, 2, 1, dst, 0, bw=bw, src_ext=addr)
    def mov_abs_st(self, src: int, addr: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, src, 0, 2, 1, bw=bw, dst_ext=addr)
    def mov_imm_abs(self, imm: int, addr: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, 0, 3, 2, 1, bw=bw, src_ext=imm, dst_ext=addr)
    def mov_imm_idx(self, imm: int, off: int, base: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x4, 0, 3, base, 1, bw=bw, src_ext=imm, dst_ext=off)

    def add_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x5, src, 0, dst, 0, bw=bw)
    def add_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x5, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def addc_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x6, src, 0, dst, 0, bw=bw)
    def addc_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x6, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def subc_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x7, src, 0, dst, 0, bw=bw)
    def subc_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x7, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def sub_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x8, src, 0, dst, 0, bw=bw)
    def sub_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x8, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def cmp_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x9, src, 0, dst, 0, bw=bw)
    def cmp_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0x9, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def bit_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xB, src, 0, dst, 0, bw=bw)
    def bit_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xB, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def bic_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xC, src, 0, dst, 0, bw=bw)
    def bic_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xC, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def bis_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xD, src, 0, dst, 0, bw=bw)
    def bis_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xD, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def xor_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xE, src, 0, dst, 0, bw=bw)
    def xor_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xE, 0, 3, dst, 0, bw=bw, src_ext=imm)
    def and_rr(self, src: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xF, src, 0, dst, 0, bw=bw)
    def and_imm(self, imm: int, dst: int, bw: int = 0) -> "Msp430Asm": return self.fmt1(0xF, 0, 3, dst, 0, bw=bw, src_ext=imm)

    def fmt2(self, subop: int, reg: int, as_m: int = 0, bw: int = 0, ext: Optional[int] = None) -> "Msp430Asm":
        w = 0x1000 | ((subop & 7) << 7) | ((bw & 1) << 6) | ((as_m & 3) << 4) | (reg & 0xF)
        return self._words(w, ext & 0xFFFF) if ext is not None else self._words(w)

    def rrc(self, reg: int, bw: int = 0) -> "Msp430Asm": return self.fmt2(0, reg, 0, bw)
    def swpb(self, reg: int) -> "Msp430Asm": return self.fmt2(1, reg, 0, 0)
    def rra(self, reg: int, bw: int = 0) -> "Msp430Asm": return self.fmt2(2, reg, 0, bw)
    def sxt(self, reg: int) -> "Msp430Asm": return self.fmt2(3, reg, 0, 0)
    def push(self, reg: int) -> "Msp430Asm": return self.fmt2(4, reg, 0, 0)
    def pop(self, reg: int) -> "Msp430Asm": return self.mov_inc(1, reg, bw=0)

    def call_lbl(self, lbl: str) -> "Msp430Asm":
        self._items.append(("call_lbl", lbl))
        return self

    def br_lbl(self, lbl: str) -> "Msp430Asm":
        """Unconditional full-16-bit branch (`MOV #lbl, PC`)."""
        self._items.append(("br_lbl", lbl))
        return self

    def mov_lbl(self, lbl: str, dst: int) -> "Msp430Asm":
        self._items.append(("mov_lbl", (lbl, dst & 0xF)))
        return self

    def _jcc(self, cond: int, lbl: str) -> "Msp430Asm":
        self._items.append(("jcc", (cond & 7, lbl)))
        return self

    def jne(self, lbl: str) -> "Msp430Asm": return self._jcc(0, lbl)
    def jeq(self, lbl: str) -> "Msp430Asm": return self._jcc(1, lbl)
    def jnc(self, lbl: str) -> "Msp430Asm": return self._jcc(2, lbl)
    def jc(self, lbl: str) -> "Msp430Asm": return self._jcc(3, lbl)
    def jn(self, lbl: str) -> "Msp430Asm": return self._jcc(4, lbl)
    def jge(self, lbl: str) -> "Msp430Asm": return self._jcc(5, lbl)
    def jl(self, lbl: str) -> "Msp430Asm": return self._jcc(6, lbl)
    def jmp(self, lbl: str) -> "Msp430Asm": return self._jcc(7, lbl)

    def build(self) -> Tuple[bytes, Dict[str, int]]:
        labels: Dict[str, int] = {}
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                labels[val] = pc
            elif kind == "align":
                rem = pc % int(val)
                if rem:
                    pc += int(val) - rem
            elif kind == "bytes":
                pc += len(val)
            elif kind == "words":
                pc += len(val) * 2
            elif kind in ("call_lbl", "br_lbl", "mov_lbl"):
                pc += 4
            elif kind == "jcc":
                pc += 2

        out = bytearray()
        pc = self.origin
        for kind, val in self._items:
            if kind == "label":
                continue
            if kind == "align":
                rem = pc % int(val)
                if rem:
                    pad = int(val) - rem
                    out.extend(b"\x00" * pad)
                    pc += pad
            elif kind == "bytes":
                out.extend(val)
                pc += len(val)
            elif kind == "words":
                for w in val:
                    out.extend(struct.pack("<H", w & 0xFFFF))
                pc += len(val) * 2
            elif kind == "call_lbl":
                tgt = labels[val] & 0xFFFF
                out.extend(struct.pack("<HH", 0x12B0, tgt))  # CALL #tgt
                pc += 4
            elif kind == "br_lbl":
                tgt = labels[val] & 0xFFFF
                out.extend(struct.pack("<HH", 0x4030, tgt))  # MOV #tgt, PC
                pc += 4
            elif kind == "mov_lbl":
                lbl, dst = val
                tgt = labels[lbl] & 0xFFFF
                out.extend(struct.pack("<HH", 0x4030 | (dst & 0xF), tgt))
                pc += 4
            elif kind == "jcc":
                cond, lbl = val
                tgt = labels[lbl]
                delta = (tgt - (pc + 2)) // 2
                if not (-512 <= delta <= 511):
                    raise ValueError(f"MSP430 Jcc offset out of range for {lbl}: {delta}")
                w = 0x2000 | ((cond & 7) << 10) | (delta & 0x3FF)
                out.extend(struct.pack("<H", w))
                pc += 2
        return bytes(out), labels


class Msp430RefCPU:
    """Independent pure-Python reference CPU for TI MSP430."""

    def __init__(
        self,
        image: bytes,
        image_base: int = MSP430_DEFAULT_BASE,
        *,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
    ) -> None:
        self.image_base = image_base & 0xFFFF
        self.image = bytearray(image)
        self.sram = bytearray(MSP430_SRAM_SIZE)
        self.r = [0] * 16
        self.r[1] = MSP430_SP_INIT
        self.halted = False
        self.fault = 0
        self.insn_count = 0
        self._mmio_read = mmio_read
        self._mmio_write = mmio_write

    def r8(self, addr: int) -> int:
        a = addr & 0xFFFF
        if self._mmio_read is not None:
            v = self._mmio_read(a, 1)
            if v is not None:
                return v & 0xFF
        if MSP430_SRAM_BASE <= a < MSP430_SRAM_BASE + len(self.sram):
            return self.sram[a - MSP430_SRAM_BASE]
        if self.image_base <= a < self.image_base + len(self.image):
            return self.image[a - self.image_base]
        self.fault += 1
        return 0

    def r16(self, addr: int) -> int:
        a = addr & 0xFFFE
        if self._mmio_read is not None:
            v = self._mmio_read(a, 2)
            if v is not None:
                return v & 0xFFFF
        return self.r8(a) | (self.r8((a + 1) & 0xFFFF) << 8)

    def w8(self, addr: int, val: int) -> None:
        a = addr & 0xFFFF
        if self._mmio_write is not None and self._mmio_write(a, val & 0xFF, 1) is not None:
            return
        if MSP430_SRAM_BASE <= a < MSP430_SRAM_BASE + len(self.sram):
            self.sram[a - MSP430_SRAM_BASE] = val & 0xFF
            return
        if self.image_base <= a < self.image_base + len(self.image):
            self.image[a - self.image_base] = val & 0xFF
            return
        self.fault += 1

    def w16(self, addr: int, val: int) -> None:
        a = addr & 0xFFFE
        if self._mmio_write is not None and self._mmio_write(a, val & 0xFFFF, 2) is not None:
            return
        self.w8(a, val & 0xFF)
        self.w8((a + 1) & 0xFFFF, (val >> 8) & 0xFF)

    def _read_src(self, ins: DecodedMsp430Insn, nxt: int) -> int:
        sreg, as_m, bw = ins.sreg, ins.as_mode, ins.bw
        mask = 0xFF if bw else 0xFFFF
        if sreg == 3:
            return {0: 0, 1: 1, 2: 2, 3: mask}[as_m]
        if sreg == 2:
            if as_m == 0:
                return self.r[2] & mask
            if as_m == 1:
                assert ins.src_ext is not None
                return self.r8(ins.src_ext) if bw else self.r16(ins.src_ext)
            return 4 if as_m == 2 else 8
        if sreg == 0:
            if as_m == 0:
                return nxt & mask
            if as_m == 1:
                assert ins.src_ext is not None
                ea = (ins.src_ext_pc + _sext16(ins.src_ext)) & 0xFFFF
                return self.r8(ea) if bw else self.r16(ea)
            if as_m == 2:
                return self.r8(nxt) if bw else self.r16(nxt)
            assert ins.src_ext is not None
            return ins.src_ext & mask
        if as_m == 0:
            return self.r[sreg] & mask
        if as_m == 1:
            assert ins.src_ext is not None
            ea = (self.r[sreg] + ins.src_ext) & 0xFFFF
            return self.r8(ea) if bw else self.r16(ea)
        if as_m == 2:
            ea = self.r[sreg]
            return self.r8(ea) if bw else self.r16(ea)
        ea = self.r[sreg]
        inc = 2 if (bw == 0 or sreg == 1) else 1
        self.r[sreg] = (ea + inc) & 0xFFFF
        return self.r8(ea) if bw else self.r16(ea)

    def _add(self, d: int, s: int, cin: int, bw: int) -> int:
        mask = 0xFF if bw else 0xFFFF
        sign = 0x80 if bw else 0x8000
        d &= mask; s &= mask
        full = d + s + (cin & 1)
        res = full & mask
        sr = self.r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V)
        if full > mask: sr |= MSP430_SR_C
        if res == 0: sr |= MSP430_SR_Z
        if res & sign: sr |= MSP430_SR_N
        if ((~(d ^ s)) & (d ^ res)) & sign: sr |= MSP430_SR_V
        self.r[2] = sr
        return res

    def _sub(self, d: int, s: int, cin: int, bw: int) -> int:
        mask = 0xFF if bw else 0xFFFF
        sign = 0x80 if bw else 0x8000
        d &= mask; s &= mask
        ns = (~s) & mask
        full = d + ns + (cin & 1)
        res = full & mask
        sr = self.r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V)
        if full > mask: sr |= MSP430_SR_C
        if res == 0: sr |= MSP430_SR_Z
        if res & sign: sr |= MSP430_SR_N
        if ((d ^ s) & (d ^ res)) & sign: sr |= MSP430_SR_V
        self.r[2] = sr
        return res

    def _logic(self, res: int, bw: int, v_bit: bool = False) -> int:
        mask = 0xFF if bw else 0xFFFF
        sign = 0x80 if bw else 0x8000
        r = res & mask
        sr = self.r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V)
        if r != 0: sr |= MSP430_SR_C
        if r == 0: sr |= MSP430_SR_Z
        if r & sign: sr |= MSP430_SR_N
        if v_bit: sr |= MSP430_SR_V
        self.r[2] = sr
        return r

    def run(self, entry_va: int, max_steps: int = 250000) -> Dict[str, Any]:
        self.r[1] = (self.r[1] - 2) & 0xFFFF
        self.w16(self.r[1], MSP430_RET_SENTINEL)
        self.r[0] = entry_va & 0xFFFF
        self.halted = False
        img_bytes = bytes(self.image)

        while not self.halted and self.insn_count < max_steps:
            pc = self.r[0] & 0xFFFF
            if pc == MSP430_RET_SENTINEL:
                self.halted = True
                break
            off = pc - self.image_base
            ins = decode_msp430_insn(img_bytes, off, pc)
            if ins is None:
                self.fault += 1
                self.halted = True
                break
            self.insn_count += 1
            nxt = (pc + ins.size) & 0xFFFF
            self.r[0] = nxt

            if ins.fmt == 3:
                assert ins.target is not None
                sr = self.r[2]
                n_bit = (sr >> 2) & 1
                v_bit = (sr >> 8) & 1
                taken = {
                    0: not (sr & MSP430_SR_Z),
                    1: bool(sr & MSP430_SR_Z),
                    2: not (sr & MSP430_SR_C),
                    3: bool(sr & MSP430_SR_C),
                    4: bool(sr & MSP430_SR_N),
                    5: n_bit == v_bit,
                    6: n_bit != v_bit,
                    7: True,
                }[ins.op]
                if taken:
                    self.r[0] = ins.target
            elif ins.fmt == 2:
                if ins.op == 6:
                    self.r[2] = self.r16(self.r[1]); self.r[1] = (self.r[1] + 2) & 0xFFFF
                    self.r[0] = self.r16(self.r[1]); self.r[1] = (self.r[1] + 2) & 0xFFFF
                elif ins.op == 4:
                    v = self._read_src(ins, nxt)
                    self.r[1] = (self.r[1] - 2) & 0xFFFF
                    self.w16(self.r[1], v)
                elif ins.op == 5:
                    tgt = self._read_src(ins, nxt)
                    self.r[1] = (self.r[1] - 2) & 0xFFFF
                    self.w16(self.r[1], nxt)
                    self.r[0] = tgt & 0xFFFF
                else:
                    bw = ins.bw
                    mask = 0xFF if bw else 0xFFFF
                    sign = 0x80 if bw else 0x8000
                    if ins.as_mode == 0:
                        ea = -1
                        v = self.r[ins.sreg] & mask
                    else:
                        if ins.as_mode == 1:
                            assert ins.src_ext is not None
                            ea = ins.src_ext if ins.sreg == 2 else (self.r[ins.sreg] + ins.src_ext) & 0xFFFF
                        elif ins.as_mode == 2:
                            ea = self.r[ins.sreg]
                        else:
                            ea = self.r[ins.sreg]
                            self.r[ins.sreg] = (ea + (2 if (bw == 0 or ins.sreg == 1) else 1)) & 0xFFFF
                        v = self.r8(ea) if bw else self.r16(ea)
                    if ins.op == 0:
                        old_c = sign if (self.r[2] & MSP430_SR_C) else 0
                        new_c = MSP430_SR_C if (v & 1) else 0
                        res = (v >> 1) | old_c
                        sr = self.r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V)
                        sr |= new_c
                        if res == 0: sr |= MSP430_SR_Z
                        if res & sign: sr |= MSP430_SR_N
                        self.r[2] = sr
                    elif ins.op == 1:
                        res = ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)
                    elif ins.op == 2:
                        new_c = MSP430_SR_C if (v & 1) else 0
                        res = (v >> 1) | (v & sign)
                        sr = self.r[2] & ~(MSP430_SR_C | MSP430_SR_Z | MSP430_SR_N | MSP430_SR_V)
                        sr |= new_c
                        if res == 0: sr |= MSP430_SR_Z
                        if res & sign: sr |= MSP430_SR_N
                        self.r[2] = sr
                    else:
                        res = (v | 0xFF00) if (v & 0x80) else (v & 0xFF)
                        self._logic(res, 0, False)
                    if ea < 0:
                        self.r[ins.sreg] = res & 0xFFFF
                    elif bw:
                        self.w8(ea, res)
                    else:
                        self.w16(ea, res)
            elif ins.fmt == 1:
                if ins.word == 0x4303:
                    continue
                bw = ins.bw
                mask = 0xFF if bw else 0xFFFF
                sign = 0x80 if bw else 0x8000
                src = self._read_src(ins, nxt)
                if ins.ad_mode == 0:
                    dea = -1
                    dst = self.r[ins.dreg] & mask
                else:
                    assert ins.dst_ext is not None
                    if ins.dreg == 2:
                        dea = ins.dst_ext
                    elif ins.dreg == 0:
                        dea = (ins.dst_ext_pc + _sext16(ins.dst_ext)) & 0xFFFF
                    else:
                        dea = (self.r[ins.dreg] + ins.dst_ext) & 0xFFFF
                    dst = 0 if ins.op == 0x4 else (self.r8(dea) if bw else self.r16(dea))

                op = ins.op
                write_back = True
                if op == 0x4:
                    res = src & mask
                elif op == 0x5:
                    res = self._add(dst, src, 0, bw)
                elif op == 0x6:
                    res = self._add(dst, src, self.r[2] & 1, bw)
                elif op == 0x7:
                    res = self._sub(dst, src, self.r[2] & 1, bw)
                elif op == 0x8:
                    res = self._sub(dst, src, 1, bw)
                elif op == 0x9:
                    self._sub(dst, src, 1, bw); write_back = False; res = 0
                elif op == 0xB:
                    self._logic(dst & src, bw, False); write_back = False; res = 0
                elif op == 0xC:
                    res = (dst & (~src)) & mask
                elif op == 0xD:
                    res = (dst | src) & mask
                elif op == 0xE:
                    res = self._logic(dst ^ src, bw, bool((dst & src) & sign))
                elif op == 0xF:
                    res = self._logic(dst & src, bw, False)
                else:
                    self.fault += 1; self.halted = True; break

                if write_back:
                    if dea < 0:
                        if ins.dreg != 3:
                            self.r[ins.dreg] = res & 0xFFFF
                    elif bw:
                        self.w8(dea, res)
                    else:
                        self.w16(dea, res)

        return {
            "r": list(self.r),
            "ret16": _sext16(self.r[12]),
            "fault": self.fault,
            "insn_count": self.insn_count,
        }


def package_msp430_elf(
    code: bytes,
    data: bytes = b"",
    *,
    code_va: int = MSP430_DEFAULT_BASE,
    data_va: Optional[int] = None,
    entry_va: Optional[int] = None,
) -> bytes:
    """Package MSP430 code + data into an authentic ELF32 LSB `EM_MSP430=105` binary."""
    d_va = data_va if data_va is not None else _align_up(code_va + len(code), 16)
    e_va = entry_va if entry_va is not None else code_va
    return _package_elf32_lsb(code, data, e_machine=EM_MSP430, code_va=code_va, data_va=d_va, entry_va=e_va)


def parse_msp430_elf(raw: bytes, name: str = "pump_msp430.elf", source_path: str = "") -> LoadedDriver:
    """Parse an authentic TI MSP430 ELF32 LSB (`EM_MSP430=105`) executable."""
    return _parse_elf32_lsb_arch(
        raw, expected_em=EM_MSP430, fmt_name="MSP430_ELF", arch_name="msp430",
        name=name, source_path=source_path,
    )


def expected_msp430_pump_frame() -> bytes:
    return _build_arp_frame(MSP430_ARP_MAC, SENTINEL_MSP430_PUMP)


def build_sample_msp430_pump_elf(mutate_break_io: bool = False) -> bytes:
    """Build a live TI MSP430 medical infusion-pump telemetry driver (`MSP430_ELF`)."""
    frame = expected_msp430_pump_frame()
    data_va = 0x8200
    asm = Msp430Asm(origin=MSP430_DEFAULT_BASE)
    asm.label("entry")
    # Probe DP8390 CR at 0x0100; if absent (0xFF), return -19 in r12
    asm.mov_abs_ld(MSP430_NE2K_BASE + 0x00, 13, bw=1)
    asm.cmp_imm(0xFF, 13, bw=1)
    asm.jeq("absent")

    # Initialize DP8390 NIC registers via peripheral window 0x0100..0x010F
    for reg_off, reg_val in (
        (0x00, 0x21), (0x0E, 0x48), (0x01, 0x46), (0x02, 0x80),
        (0x03, 0x46), (0x0C, 0x04), (0x0D, 0x00), (0x07, 0xFF),
        (0x08, 0x00), (0x09, 0x40), (0x0A, 0x3C), (0x0B, 0x00),
        (0x00, 0x12),
    ):
        asm.mov_imm_abs(reg_val, MSP430_NE2K_BASE + reg_off, bw=1)

    # Call DMA helper: r14 = src ptr, r15 = byte count
    asm.mov_imm(data_va, 14)
    asm.mov_imm(len(frame), 15)
    asm.call_lbl("pump_dma_send")

    # Kick TX (0x26) or broken STOP (0x21) when mutated
    for reg_off, reg_val in (
        (0x04, 0x40), (0x05, 0x3C), (0x06, 0x00),
        (0x00, 0x21 if mutate_break_io else 0x26),
    ):
        asm.mov_imm_abs(reg_val, MSP430_NE2K_BASE + reg_off, bw=1)

    asm.mov_imm(len(frame), 12)
    asm.ret()

    asm.label("absent")
    asm.mov_imm(MSP430_ENODEV_RET, 12)
    asm.ret()

    asm.label("pump_dma_send")
    asm.mov_imm(0, 11)
    asm.label("dma_loop")
    asm.cmp_imm(0, 15)
    asm.jeq("dma_done")
    asm.mov_inc(14, 13, bw=1)
    asm.mov_abs_st(13, MSP430_NE2K_BASE + 0x0F, bw=1)
    asm.xor_rr(13, 11, bw=1)
    asm.sub_imm(1, 15)
    asm.jmp("dma_loop")
    asm.label("dma_done")
    asm.ret()

    code, labels = asm.build()
    assert MSP430_DEFAULT_BASE + len(code) <= data_va
    return package_msp430_elf(code, frame, code_va=MSP430_DEFAULT_BASE, data_va=data_va, entry_va=labels["entry"])


def _run_msp430_arm64(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    harness = f'''#include <stdio.h>
#include <string.h>
{lift.c_source}
{_dp8390_c_snippet(MSP430_NE2K_BASE)}

static uint8_t g_img[{upfx}_IMAGE_SIZE];
static uint8_t g_sram[0x0800];
static infra_dp8390_t g_nic;

int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_sram, 0, sizeof(g_sram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = infra_mmio_read;
    bus.mmio_write = infra_mmio_write;
    bus.user_ctx = &g_nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x0200u, 0x0800u, g_sram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x0100u, 0x0010u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_msp430_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[1] = MSP430_SP_INIT;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"ret\\":%d,\\"r12\\":%u,\\"fault\\":%u,\\"bus_faults\\":%u,\\"bus_traps\\":%u,"
           "\\"block_count\\":%llu,\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           (int32_t)(int16_t)cpu.r[12], (unsigned)cpu.r[12], cpu.fault, bus.fault_count, bus.trap_count,
           (unsigned long long)cpu.block_count, g_nic.tx_kicked ? "true" : "false",
           g_nic.tx_count, (unsigned)g_nic.tx_len,
           (unsigned)g_nic.regs[0x0E], (unsigned)g_nic.regs[0x01], (unsigned)g_nic.regs[0x02],
           (unsigned)g_nic.regs[0x03], (unsigned)g_nic.regs[0x0C], (unsigned)g_nic.regs[0x0D]);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) printf("%02x", g_nic.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    out = _compile_and_run_arm64(harness, f"msp430_{pfx}")
    d = json.loads(out.strip())
    d["tx_frame_raw"] = bytes.fromhex(d["tx_hex"]) if d["tx_hex"] else b""
    d["init_regs_match"] = (
        d["dcr"] == 0x48 and d["pstart"] == 0x46 and d["pstop"] == 0x80
        and d["bnry"] == 0x46 and d["rcr"] == 0x04 and d["tcr"] == 0x00
    )
    return d


def certify_msp430_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential & semantic certifier for TI MSP430 + mutation control."""
    SCR = 0x0300

    def c1_add_addc_sub_subc() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(0xFFFF, 4); a.mov_imm(0x0001, 5)
        a.add_rr(5, 4)        # 0x0000, C=1, Z=1
        a.mov_imm(0x1234, 6)
        a.addc_imm(0x0000, 6) # 0x1235
        a.mov_imm(0x0010, 7)
        a.sub_imm(0x0020, 7)  # 0xFFF0, C=0 (borrow), N=1
        a.mov_imm(0x0100, 8)
        a.subc_imm(0x0001, 8) # 0x00FE (sub with borrow!)
        a.mov_abs_st(4, SCR); a.mov_abs_st(6, SCR + 2); a.mov_abs_st(7, SCR + 4); a.mov_abs_st(8, SCR + 6)
        a.mov_rr(8, 12); a.ret()
        return a

    def c2_bit_bic_bis_xor_and() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(0xAA55, 4)
        a.bis_imm(0x0F00, 4)  # 0xAF55
        a.bic_imm(0x00F0, 4)  # 0xAF05
        a.mov_rr(4, 5)
        a.xor_imm(0xFFFF, 5)  # 0x50FA
        a.mov_rr(4, 6)
        a.and_imm(0x0FF0, 6)  # 0x0F00
        a.bit_imm(0x0100, 6)  # Z=0, C=1
        a.mov_rr(2, 7)
        a.mov_abs_st(4, SCR); a.mov_abs_st(5, SCR + 2); a.mov_abs_st(6, SCR + 4); a.mov_abs_st(7, SCR + 6)
        a.mov_rr(5, 12); a.ret()
        return a

    def c3_byte_zero_ext_modes() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(0xBEEF, 4)
        a.mov_imm(0x0081, 5)
        a.add_rr(5, 4, bw=1)  # 0xEF + 0x81 = 0x70 (zero-ext into r4 -> 0x0070!)
        a.mov_imm(SCR + 8, 6)
        a.mov_idx_st(4, 0, 6, bw=1)
        a.mov_imm(0xA5, 7, bw=1)
        a.mov_idx_st(7, 1, 6, bw=1)
        a.mov_ind(6, 8)       # 0xA570
        a.mov_abs_st(4, SCR); a.mov_abs_st(8, SCR + 2)
        a.mov_rr(8, 12); a.ret()
        return a

    def c4_fmt2_rrc_rra_swpb_sxt() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(0x8003, 4)
        a.rra(4)              # 0xC001, C=1
        a.mov_imm(0x0002, 5)
        a.rrc(5)              # 0x8001 (old C=1 enters bit 15)
        a.mov_imm(0x1234, 6)
        a.swpb(6)             # 0x3412
        a.mov_imm(0x0085, 7)
        a.sxt(7)              # 0xFF85
        a.mov_abs_st(4, SCR); a.mov_abs_st(5, SCR + 2); a.mov_abs_st(6, SCR + 4); a.mov_abs_st(7, SCR + 6)
        a.mov_rr(7, 12); a.ret()
        return a

    def c5_signed_unsigned_jumps() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(0, 12)
        a.mov_imm(0x8000, 4)  # -32768 signed, 32768 unsigned
        a.mov_imm(0x7FFF, 5)  # +32767 signed, 32767 unsigned
        a.cmp_rr(5, 4)        # 4 - 5: signed 4 < 5 (JL), unsigned 4 >= 5 (JC)
        a.jl("s_lt")
        a.mov_imm(99, 12)
        a.label("s_lt")
        a.add_imm(1, 12)
        a.cmp_rr(5, 4)
        a.jc("u_hs")
        a.mov_imm(99, 12)
        a.label("u_hs")
        a.add_imm(2, 12)
        a.cmp_rr(4, 5)        # 5 - 4: signed 5 >= 4 (JGE), unsigned 5 < 4 (JNC)
        a.jge("s_ge")
        a.mov_imm(99, 12)
        a.label("s_ge")
        a.add_imm(4, 12)
        a.cmp_rr(4, 5)
        a.jnc("u_lo")
        a.mov_imm(99, 12)
        a.label("u_lo")
        a.add_imm(8, 12)      # expect 15
        a.mov_abs_st(12, SCR); a.ret()
        return a

    def c6_push_pop_call_ret() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(0x1111, 4)
        a.push(4)
        a.mov_imm(9, 12)
        a.call_lbl("double_plus_one")
        a.pop(5)
        a.add_rr(5, 12)       # (9*2 + 1) + 0x1111 = 0x1124
        a.mov_abs_st(12, SCR); a.ret()
        a.label("double_plus_one")
        a.add_rr(12, 12)
        a.add_imm(1, 12)
        a.ret()
        return a

    def c7_autoinc_loop() -> Msp430Asm:
        a = Msp430Asm()
        a.mov_imm(SCR + 16, 4)
        a.mov_imm(10, 5); a.mov_idx_st(5, 0, 4)
        a.mov_imm(20, 5); a.mov_idx_st(5, 2, 4)
        a.mov_imm(30, 5); a.mov_idx_st(5, 4, 4)
        a.mov_imm(40, 5); a.mov_idx_st(5, 6, 4)
        a.mov_imm(0, 12)
        a.mov_imm(4, 6)
        a.label("sum_lp")
        a.mov_inc(4, 7)
        a.add_rr(7, 12)
        a.sub_imm(1, 6)
        a.jne("sum_lp")
        a.mov_abs_st(12, SCR) # 100
        a.ret()
        return a

    def c8_const_gen_and_nop() -> Msp430Asm:
        a = Msp430Asm()
        a.nop()
        a.fmt1(0x4, 3, 1, 4, 0)  # MOV #1, r4 (CG2 As=1)
        a.fmt1(0x5, 3, 2, 4, 0)  # ADD #2, r4 (CG2 As=2) -> 3
        a.fmt1(0x5, 2, 2, 4, 0)  # ADD #4, r4 (SR As=2)  -> 7
        a.fmt1(0x5, 2, 3, 4, 0)  # ADD #8, r4 (SR As=3)  -> 15
        a.fmt1(0x5, 3, 3, 4, 0)  # ADD #-1, r4 (CG2 As=3) -> 14
        a.mov_rr(4, 12)
        a.mov_abs_st(12, SCR)
        a.ret()
        return a

    cases = [
        ("add_addc_sub_subc", c1_add_addc_sub_subc),
        ("bit_bic_bis_xor_and", c2_bit_bic_bis_xor_and),
        ("byte_zero_ext_modes", c3_byte_zero_ext_modes),
        ("fmt2_rrc_rra_swpb_sxt", c4_fmt2_rrc_rra_swpb_sxt),
        ("signed_unsigned_jumps", c5_signed_unsigned_jumps),
        ("push_pop_call_ret", c6_push_pop_call_ret),
        ("autoinc_loop", c7_autoinc_loop),
        ("const_gen_and_nop", c8_const_gen_and_nop),
    ]

    passed = 0
    failures: List[str] = []

    for idx, (cname, builder) in enumerate(cases):
        asm = builder()
        code, _ = asm.build()
        raw_elf = package_msp430_elf(code, code_va=MSP430_DEFAULT_BASE, entry_va=MSP430_DEFAULT_BASE)
        drv = parse_msp430_elf(raw_elf, name=f"msp_cert_{cname}")
        ref = Msp430RefCPU(bytes(drv.image), drv.image_base)
        ref_res = ref.run(drv.entry_va)

        lift = lift_msp430_driver(drv, prefix=f"mspc_{idx}", strict=True)
        c_src = lift.c_source
        if inject_mutation and idx == 1:
            mutated = c_src.replace("dst ^ src", "(dst ^ src) ^ 1u", 1)
            assert mutated != c_src, "MSP430 certifier mutation failed to match"
            c_src = mutated

        pfx = lift.prefix
        upfx = pfx.upper()
        harness = f'''#include <stdio.h>
#include <string.h>
{c_src}
static uint8_t g_img[{upfx}_IMAGE_SIZE];
static uint8_t g_sram[0x0800];
int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_sram, 0, sizeof(g_sram));
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x0200u, 0x0800u, g_sram, JANUS_MEM_RAM);
    janus_msp430_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[1] = MSP430_SP_INIT;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    printf("{{\\"r12\\":%u,\\"fault\\":%u,\\"bf\\":%u,\\"mem\\":\\"",
           (unsigned)cpu.r[12], cpu.fault, bus.fault_count);
    for (int i = 0; i < 16; ++i) printf("%02x", g_sram[0x0100 + i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
        res = json.loads(_compile_and_run_arm64(harness, f"msp_cert_{cname}").strip())
        ref_mem = bytes(ref.sram[0x0100 : 0x0110]).hex()
        ok = (
            res["fault"] == 0 and res["bf"] == 0 and ref_res["fault"] == 0
            and res["r12"] == ref_res["r"][12]
            and res["mem"] == ref_mem
        )
        if ok:
            passed += 1
        else:
            failures.append(
                f"{cname}: r12 arm={res['r12']:#x} ref={ref_res['r'][12]:#x} mem_match={res['mem']==ref_mem} fault={res['fault']}"
            )

    mut_caught = False
    if not inject_mutation:
        mut_rep = certify_msp430_semantics(inject_mutation=True)
        mut_caught = mut_rep.cases_failed > 0

    return RiscCertReport(
        arch="msp430",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=mut_caught,
    )


@dataclass
class Msp430TargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    e_machine: int
    size_bytes: int
    sha256: str
    wx_clean: bool
    native_msp430_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_msp430(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into native TI MSP430 ELF32.

    Memory & register allocation on MSP430 (16-bit address space):
      - `0x0100..0x010F`: DP8390 MMIO peripheral window (remaps ARM64 `0x20000300..0x2000030F`)
      - `0x0200..0x027F`: 32 virtual 32-bit ARM64 registers (`vregs[i]` = `(lo, hi)` at `0x0200 + 4*i`)
      - `0x0280`: virtual ARM64 NZCV flags word (`N=8, Z=4, V=2, C=1`)
      - `0x0700..0x08FE`: virtual ARM64 stack (`SP` starts at `0x08E0`)
      - `0x0900..0x09FE`: native MSP430 call stack (`SP` starts at `0x09FE`)
      - `0x8000..`: MSP430 Flash code; `0xE000..`: embedded ARM64 `.rodata`/`.data`
    """
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _call_rets = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    emb_secs = _collect_arm64_rodata_secs(drv, max_total=0x1C00)

    DATA_VA = 0xE000
    VREGS_BASE = 0x0200
    VNZCV_ADDR = 0x0280
    VSTACK_INIT = 0x08E0

    data_buf = bytearray()
    ro_map: List[Tuple[int, int, int]] = []
    for orig_va, raw_b, _lbl in emb_secs:
        cur_va = DATA_VA + len(data_buf)
        ro_map.append((orig_va, orig_va + len(raw_b), cur_va))
        data_buf.extend(raw_b)
        pad = _align_up(len(data_buf), 4) - len(data_buf)
        data_buf.extend(b"\x00" * pad)

    def remap_va(orig_addr: int) -> Tuple[int, int]:
        for lo, hi, nva in ro_map:
            if lo <= orig_addr < hi:
                a = nva + (orig_addr - lo)
                return a & 0xFFFF, 0
        u = orig_addr & 0xFFFFFFFF
        return u & 0xFFFF, (u >> 16) & 0xFFFF

    asm = Msp430Asm(origin=MSP430_DEFAULT_BASE)
    seq = 0

    def nxt_lbl(tag: str) -> str:
        nonlocal seq
        seq += 1
        return f"m_{tag}_{seq}"

    # Scratch pairs: (r4=lo, r5=hi) and (r6=lo, r7=hi) and (r8=lo, r9=hi); r10,r11 temp
    def rd_vr(vr: Optional[int], r_lo: int, r_hi: int) -> None:
        if vr is None:
            asm.mov_imm(0, r_lo); asm.mov_imm(0, r_hi)
        else:
            asm.mov_abs_ld(VREGS_BASE + vr * 4, r_lo)
            asm.mov_abs_ld(VREGS_BASE + vr * 4 + 2, r_hi)

    def wr_vr(vr: Optional[int], r_lo: int, r_hi: int) -> None:
        if vr is not None:
            asm.mov_abs_st(r_lo, VREGS_BASE + vr * 4)
            asm.mov_abs_st(r_hi, VREGS_BASE + vr * 4 + 2)

    def emit_far_jcc(cond: int, tgt: str) -> None:
        # Invert short jump around full 16-bit BR #tgt
        inv = cond ^ 1  # JNE<->JEQ (0<->1), JNC<->JC (2<->3), JGE<->JL (5<->6) -> handle JN specially
        sk = nxt_lbl("sk")
        if cond == 4:  # JN
            l_go = nxt_lbl("jn_go")
            asm.jn(l_go)
            asm.jmp(sk)
            asm.label(l_go)
            asm.br_lbl(tgt)
            asm.label(sk)
            return
        if cond == 5:
            asm.jl(sk)
        elif cond == 6:
            asm.jge(sk)
        else:
            asm._jcc(inv, sk)
        asm.br_lbl(tgt)
        asm.label(sk)

    def emit_shift32(r_lo: int, r_hi: int, sft_type: int, n: int) -> None:
        n &= 31
        if n == 0 or sft_type == A64.ARM64_SFT_INVALID:
            return
        for _ in range(n):
            if sft_type == A64.ARM64_SFT_LSL:
                asm.add_rr(r_lo, r_lo)
                asm.addc_rr(r_hi, r_hi)
            elif sft_type == A64.ARM64_SFT_LSR:
                asm.bic_imm(MSP430_SR_C, 2)
                asm.rrc(r_hi)
                asm.rrc(r_lo)
            elif sft_type == A64.ARM64_SFT_ASR:
                asm.rra(r_hi)
                asm.rrc(r_lo)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported ARM64 shift {sft_type} for MSP430")

    def emit_nzcv_from_sub32() -> None:
        # Computes (r8,r9) = (r4,r5) - (r6,r7) and stores ARM64 NZCV in VNZCV_ADDR
        asm.mov_rr(4, 8); asm.mov_rr(5, 9)
        asm.sub_rr(6, 8)
        asm.subc_rr(7, 9)
        asm.mov_rr(2, 10)  # Save SR from high-word SUBC (has C, V, N!)
        asm.mov_imm(0, 11)
        # C bit (SR bit 0)
        asm.bit_imm(MSP430_SR_C, 10)
        l_nc = nxt_lbl("nc")
        asm.jeq(l_nc); asm.bis_imm(1, 11); asm.label(l_nc)
        # V bit (SR bit 8)
        asm.bit_imm(MSP430_SR_V, 10)
        l_nv = nxt_lbl("nv")
        asm.jeq(l_nv); asm.bis_imm(2, 11); asm.label(l_nv)
        # N bit (SR bit 2)
        asm.bit_imm(MSP430_SR_N, 10)
        l_nn = nxt_lbl("nn")
        asm.jeq(l_nn); asm.bis_imm(8, 11); asm.label(l_nn)
        # Z bit (r8 | r9 == 0)
        asm.mov_rr(8, 10); asm.bis_rr(9, 10)
        asm.cmp_imm(0, 10)
        l_nz = nxt_lbl("nz")
        asm.jne(l_nz); asm.bis_imm(4, 11); asm.label(l_nz)
        asm.mov_abs_st(11, VNZCV_ADDR)

    def emit_nzcv_from_add32() -> None:
        asm.mov_rr(4, 8); asm.mov_rr(5, 9)
        asm.add_rr(6, 8)
        asm.addc_rr(7, 9)
        asm.mov_rr(2, 10)
        asm.mov_imm(0, 11)
        asm.bit_imm(MSP430_SR_C, 10)
        l_nc = nxt_lbl("anc")
        asm.jeq(l_nc); asm.bis_imm(1, 11); asm.label(l_nc)
        asm.bit_imm(MSP430_SR_V, 10)
        l_nv = nxt_lbl("anv")
        asm.jeq(l_nv); asm.bis_imm(2, 11); asm.label(l_nv)
        asm.bit_imm(MSP430_SR_N, 10)
        l_nn = nxt_lbl("ann")
        asm.jeq(l_nn); asm.bis_imm(8, 11); asm.label(l_nn)
        asm.mov_rr(8, 10); asm.bis_rr(9, 10)
        asm.cmp_imm(0, 10)
        l_nz = nxt_lbl("anz")
        asm.jne(l_nz); asm.bis_imm(4, 11); asm.label(l_nz)
        asm.mov_abs_st(11, VNZCV_ADDR)

    def emit_nzcv_logic32() -> None:
        asm.mov_imm(0, 11)
        asm.bit_imm(0x8000, 9)
        l_nn = nxt_lbl("lnn")
        asm.jeq(l_nn); asm.bis_imm(8, 11); asm.label(l_nn)
        asm.mov_rr(8, 10); asm.bis_rr(9, 10)
        asm.cmp_imm(0, 10)
        l_nz = nxt_lbl("lnz")
        asm.jne(l_nz); asm.bis_imm(4, 11); asm.label(l_nz)
        asm.mov_abs_st(11, VNZCV_ADDR)

    def emit_cond_br(cc: str, tgt: str) -> None:
        if cc == "al":
            asm.br_lbl(tgt)
            return
        asm.mov_abs_ld(VNZCV_ADDR, 10)
        simple = {"eq": (4, True), "ne": (4, False), "cs": (1, True), "cc": (1, False),
                  "mi": (8, True), "pl": (8, False), "vs": (2, True), "vc": (2, False)}
        if cc in simple:
            mask, want_nz = simple[cc]
            asm.bit_imm(mask, 10)
            emit_far_jcc(0 if want_nz else 1, tgt)
            return
        if cc in ("hi", "ls"):
            asm.and_imm(5, 10)
            asm.cmp_imm(1, 10)
            emit_far_jcc(1 if cc == "hi" else 0, tgt)
            return
        # Signed N(8) ^ V(2)
        asm.mov_rr(10, 11)
        asm.bic_imm(MSP430_SR_C, 2); asm.rrc(11); asm.bic_imm(MSP430_SR_C, 2); asm.rrc(11)  # N -> bit 1
        asm.xor_rr(10, 11)
        asm.and_imm(2, 11)  # bit 1 = N ^ V
        if cc == "lt":
            asm.cmp_imm(0, 11); emit_far_jcc(0, tgt)
        elif cc == "ge":
            asm.cmp_imm(0, 11); emit_far_jcc(1, tgt)
        else:
            asm.and_imm(4, 10); asm.bis_rr(10, 11)
            asm.cmp_imm(0, 11)
            emit_far_jcc(0 if cc == "le" else 1, tgt)

    def emit_ea_map_to_r10() -> None:
        """Map 32-bit EA in (r4=lo, r5=hi) -> 16-bit MSP430 address in r10.
        If r5 == 0x2000 (DP8390 MMIO), maps to 0x0100 + (r4 & 0x0F). Else uses r4 directly."""
        l_ram = nxt_lbl("ea_ram")
        l_done = nxt_lbl("ea_done")
        asm.cmp_imm(0x2000, 5)
        asm.jne(l_ram)
        asm.mov_rr(4, 10)
        asm.and_imm(0x000F, 10)
        asm.bis_imm(MSP430_NE2K_BASE, 10)
        asm.jmp(l_done)
        asm.label(l_ram)
        asm.mov_rr(4, 10)
        asm.label(l_done)

    # Prologue
    asm.label("msp430_entry")
    asm.mov_imm(0, 4)
    for i in range(64):
        asm.mov_abs_st(4, VREGS_BASE + i * 2)
    asm.mov_imm(0x0300, 4); asm.mov_imm(0x2000, 5)
    wr_vr(0, 4, 5)
    asm.mov_imm(VSTACK_INIT, 4); asm.mov_imm(0, 5)
    wr_vr(31, 4, 5)
    asm.mov_imm(0, 4); asm.mov_abs_st(4, VNZCV_ADDR)
    asm.br_lbl(f"a64_{drv.entry_va:08x}")

    asm.label("msp430_epilogue")
    asm.mov_abs_ld(VREGS_BASE + 0, 12)  # return low 16 bits of x0 in r12
    asm.ret()

    adrp_pages: Dict[int, int] = {}
    for va in sorted(insns.keys()):
        ins = insns[va]
        asm.label(f"a64_{va:08x}")
        mn = ins.mnemonic.lower()
        ops = ins.operands

        if mn == "nop":
            asm.nop()
            continue
        if mn == "ret":
            asm.br_lbl("msp430_epilogue")
            continue
        if mn == "b":
            asm.br_lbl(f"a64_{ops[0].imm:08x}")
            continue
        if mn in _A64_BRANCH_CC:
            emit_cond_br(_A64_BRANCH_CC[mn], f"a64_{ops[0].imm:08x}")
            continue
        if mn in ("cbz", "cbnz"):
            vr, _ = _a64_reg_info(ops[0].reg)
            rd_vr(vr, 4, 5)
            asm.bis_rr(5, 4); asm.cmp_imm(0, 4)
            emit_far_jcc(1 if mn == "cbz" else 0, f"a64_{ops[1].imm:08x}")
            continue
        if mn in ("tbz", "tbnz"):
            vr, _ = _a64_reg_info(ops[0].reg)
            bit = int(ops[1].imm) & 31
            rd_vr(vr, 4, 5)
            if bit < 16:
                asm.bit_imm(1 << bit, 4)
            else:
                asm.bit_imm(1 << (bit - 16), 5)
            emit_far_jcc(1 if mn == "tbz" else 0, f"a64_{ops[2].imm:08x}")
            continue
        if mn == "adrp":
            rd, _ = _a64_reg_info(ops[0].reg)
            page = int(ops[1].imm)
            if rd is not None:
                adrp_pages[rd] = page
            lo, hi = remap_va(page)
            asm.mov_imm(lo, 4); asm.mov_imm(hi, 5); wr_vr(rd, 4, 5)
            continue
        if mn == "adr":
            rd, _ = _a64_reg_info(ops[0].reg)
            lo, hi = remap_va(int(ops[1].imm))
            asm.mov_imm(lo, 4); asm.mov_imm(hi, 5); wr_vr(rd, 4, 5)
            continue
        if mn in ("mov", "movz", "movn", "movk"):
            rd, _ = _a64_reg_info(ops[0].reg)
            if ops[1].type == A64.ARM64_OP_IMM:
                imm = int(ops[1].imm)
                shift = int(ops[1].shift.value) if ops[1].shift.type != A64.ARM64_SFT_INVALID else 0
                if mn == "movk":
                    rd_vr(rd, 4, 5)
                    if shift == 0:
                        asm.mov_imm(imm & 0xFFFF, 4)
                    elif shift == 16:
                        asm.mov_imm(imm & 0xFFFF, 5)
                    wr_vr(rd, 4, 5)
                elif mn == "movn":
                    v = (~((imm & 0xFFFF) << shift)) & 0xFFFFFFFF
                    asm.mov_imm(v & 0xFFFF, 4); asm.mov_imm((v >> 16) & 0xFFFF, 5); wr_vr(rd, 4, 5)
                else:
                    v = ((imm << shift) if mn == "movz" else imm) & 0xFFFFFFFF
                    asm.mov_imm(v & 0xFFFF, 4); asm.mov_imm((v >> 16) & 0xFFFF, 5); wr_vr(rd, 4, 5)
            elif ops[1].type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(ops[1].reg)
                rd_vr(rs, 4, 5); wr_vr(rd, 4, 5)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported MSP430 MOV: {mn} {ins.op_str}")
            continue
        if mn in ("add", "adds", "sub", "subs", "and", "ands", "orr", "eor", "lsl", "lsr", "asr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            if mn == "add" and ops[2].type == A64.ARM64_OP_IMM and rn in adrp_pages:
                orig_t = adrp_pages[rn] + int(ops[2].imm)
                lo, hi = remap_va(orig_t)
                if hi == 0 and lo >= DATA_VA:
                    asm.mov_imm(lo, 4); asm.mov_imm(0, 5); wr_vr(rd, 4, 5)
                    continue
            rd_vr(rn, 4, 5)
            if ops[2].type == A64.ARM64_OP_IMM:
                imm = int(ops[2].imm)
                if ops[2].shift.type == A64.ARM64_SFT_LSL:
                    imm <<= int(ops[2].shift.value)
                u = imm & 0xFFFFFFFF
                asm.mov_imm(u & 0xFFFF, 6); asm.mov_imm((u >> 16) & 0xFFFF, 7)
            else:
                rm, _ = _a64_reg_info(ops[2].reg)
                rd_vr(rm, 6, 7)
                if ops[2].shift.value:
                    emit_shift32(6, 7, ops[2].shift.type, int(ops[2].shift.value))
            if mn == "add":
                asm.add_rr(6, 4); asm.addc_rr(7, 5); wr_vr(rd, 4, 5)
            elif mn == "adds":
                emit_nzcv_from_add32(); wr_vr(rd, 8, 9)
            elif mn == "sub":
                asm.sub_rr(6, 4); asm.subc_rr(7, 5); wr_vr(rd, 4, 5)
            elif mn == "subs":
                emit_nzcv_from_sub32(); wr_vr(rd, 8, 9)
            elif mn in ("and", "ands"):
                asm.mov_rr(4, 8); asm.and_rr(6, 8)
                asm.mov_rr(5, 9); asm.and_rr(7, 9)
                if mn == "ands":
                    emit_nzcv_logic32()
                wr_vr(rd, 8, 9)
            elif mn == "orr":
                asm.bis_rr(6, 4); asm.bis_rr(7, 5); wr_vr(rd, 4, 5)
            elif mn == "eor":
                asm.xor_rr(6, 4); asm.xor_rr(7, 5); wr_vr(rd, 4, 5)
            else:
                if ops[2].type == A64.ARM64_OP_IMM:
                    sft_t = {"lsl": A64.ARM64_SFT_LSL, "lsr": A64.ARM64_SFT_LSR, "asr": A64.ARM64_SFT_ASR}[mn]
                    emit_shift32(4, 5, sft_t, int(ops[2].imm))
                    wr_vr(rd, 4, 5)
                else:
                    raise _UnsupportedRecompileOp(f"Variable shift {mn} not supported on MSP430")
            continue
        if mn in ("cmp", "cmn", "tst"):
            rn, _ = _a64_reg_info(ops[0].reg)
            rd_vr(rn, 4, 5)
            if ops[1].type == A64.ARM64_OP_IMM:
                imm = int(ops[1].imm)
                if ops[1].shift.type == A64.ARM64_SFT_LSL:
                    imm <<= int(ops[1].shift.value)
                u = imm & 0xFFFFFFFF
                asm.mov_imm(u & 0xFFFF, 6); asm.mov_imm((u >> 16) & 0xFFFF, 7)
            else:
                rm, _ = _a64_reg_info(ops[1].reg)
                rd_vr(rm, 6, 7)
                if ops[1].shift.value:
                    emit_shift32(6, 7, ops[1].shift.type, int(ops[1].shift.value))
            if mn == "cmp":
                emit_nzcv_from_sub32()
            elif mn == "cmn":
                emit_nzcv_from_add32()
            else:
                asm.mov_rr(4, 8); asm.and_rr(6, 8)
                asm.mov_rr(5, 9); asm.and_rr(7, 9)
                emit_nzcv_logic32()
            continue
        if mn in ("uxtb", "uxth", "sxtb", "sxth"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rd_vr(rn, 4, 5)
            if mn == "uxtb":
                asm.and_imm(0x00FF, 4); asm.mov_imm(0, 5)
            elif mn == "uxth":
                asm.mov_imm(0, 5)
            elif mn == "sxtb":
                asm.sxt(4); asm.mov_imm(0, 5); asm.bit_imm(0x8000, 4)
                l_pos = nxt_lbl("sp")
                asm.jeq(l_pos); asm.mov_imm(0xFFFF, 5); asm.label(l_pos)
            else:
                asm.mov_imm(0, 5); asm.bit_imm(0x8000, 4)
                l_pos = nxt_lbl("sph")
                asm.jeq(l_pos); asm.mov_imm(0xFFFF, 5); asm.label(l_pos)
            wr_vr(rd, 4, 5)
            continue
        if mn in ("csel", "csinc", "cset"):
            rd, _ = _a64_reg_info(ops[0].reg)
            cc_name = _A64_CC_CONST.get(ins.cc, "al")
            l_true = nxt_lbl("cst")
            l_done = nxt_lbl("csd")
            emit_cond_br(cc_name, l_true)
            if mn == "cset":
                asm.mov_imm(0, 4); asm.mov_imm(0, 5)
            else:
                rm, _ = _a64_reg_info(ops[2].reg)
                rd_vr(rm, 4, 5)
                if mn == "csinc":
                    asm.add_imm(1, 4); asm.addc_imm(0, 5)
            asm.br_lbl(l_done)
            asm.label(l_true)
            if mn == "cset":
                asm.mov_imm(1, 4); asm.mov_imm(0, 5)
            else:
                rn, _ = _a64_reg_info(ops[1].reg)
                rd_vr(rn, 4, 5)
            asm.label(l_done)
            wr_vr(rd, 4, 5)
            continue
        if mn in ("ldr", "ldrb", "ldrh", "str", "strb", "strh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            mem = ops[1]
            base_r, _ = _a64_reg_info(mem.mem.base)
            rd_vr(base_r, 4, 5)
            disp = int(mem.mem.disp)
            if mem.mem.index != 0:
                idx_r, _ = _a64_reg_info(mem.mem.index)
                rd_vr(idx_r, 6, 7)
                if mem.shift.value:
                    emit_shift32(6, 7, mem.shift.type, int(mem.shift.value))
                asm.add_rr(6, 4); asm.addc_rr(7, 5)
            elif disp != 0:
                u = disp & 0xFFFFFFFF
                asm.add_imm(u & 0xFFFF, 4); asm.addc_imm((u >> 16) & 0xFFFF, 5)
            post_wb = (ins.writeback and len(ops) >= 3 and ops[2].type == A64.ARM64_OP_IMM)
            if ins.writeback and not post_wb:
                wr_vr(base_r, 4, 5)
            emit_ea_map_to_r10()
            if mn == "ldrb":
                asm.mov_ind(10, 6, bw=1); asm.mov_imm(0, 7); wr_vr(rt, 6, 7)
            elif mn == "ldrh":
                asm.mov_ind(10, 6, bw=0); asm.mov_imm(0, 7); wr_vr(rt, 6, 7)
            elif mn == "ldr":
                asm.mov_idx_ld(0, 10, 6); asm.mov_idx_ld(2, 10, 7); wr_vr(rt, 6, 7)
            elif mn == "strb":
                rd_vr(rt, 6, 7); asm.mov_idx_st(6, 0, 10, bw=1)
            elif mn == "strh":
                rd_vr(rt, 6, 7); asm.mov_idx_st(6, 0, 10, bw=0)
            elif mn == "str":
                rd_vr(rt, 6, 7); asm.mov_idx_st(6, 0, 10); asm.mov_idx_st(7, 2, 10)
            if post_wb:
                rd_vr(base_r, 4, 5)
                u = int(ops[2].imm) & 0xFFFFFFFF
                asm.add_imm(u & 0xFFFF, 4); asm.addc_imm((u >> 16) & 0xFFFF, 5)
                wr_vr(base_r, 4, 5)
            continue
        if mn in ("stp", "ldp"):
            rt1, _ = _a64_reg_info(ops[0].reg)
            rt2, _ = _a64_reg_info(ops[1].reg)
            mem = ops[2]
            base_r, _ = _a64_reg_info(mem.mem.base)
            rd_vr(base_r, 4, 5)
            disp = int(mem.mem.disp)
            if disp != 0:
                u = disp & 0xFFFFFFFF
                asm.add_imm(u & 0xFFFF, 4); asm.addc_imm((u >> 16) & 0xFFFF, 5)
            post_wb = (ins.writeback and len(ops) >= 4 and ops[3].type == A64.ARM64_OP_IMM)
            if ins.writeback and not post_wb:
                wr_vr(base_r, 4, 5)
            emit_ea_map_to_r10()
            if mn == "stp":
                rd_vr(rt1, 6, 7); asm.mov_idx_st(6, 0, 10); asm.mov_idx_st(7, 2, 10)
                rd_vr(rt2, 6, 7); asm.mov_idx_st(6, 8, 10); asm.mov_idx_st(7, 10, 10)
            else:
                asm.mov_idx_ld(0, 10, 6); asm.mov_idx_ld(2, 10, 7); wr_vr(rt1, 6, 7)
                asm.mov_idx_ld(8, 10, 6); asm.mov_idx_ld(10, 10, 7); wr_vr(rt2, 6, 7)
            if post_wb:
                rd_vr(base_r, 4, 5)
                u = int(ops[3].imm) & 0xFFFFFFFF
                asm.add_imm(u & 0xFFFF, 4); asm.addc_imm((u >> 16) & 0xFFFF, 5)
                wr_vr(base_r, 4, 5)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for MSP430 at 0x{va:x}: {mn} {ins.op_str}")

    code_bytes, labels = asm.build()
    if MSP430_DEFAULT_BASE + len(code_bytes) > DATA_VA:
        raise _UnsupportedRecompileOp(f"Recompiled MSP430 code ({len(code_bytes)} B) exceeds Flash window")
    return package_msp430_elf(
        code_bytes, bytes(data_buf),
        code_va=MSP430_DEFAULT_BASE, data_va=DATA_VA, entry_va=labels["msp430_entry"],
    )


def build_msp430_pump_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> Msp430TargetAudit:
    """Recompile a driver into an authentic TI MSP430 `MSP430_ELF` (`EM_MSP430=105`)."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    if isinstance(src, LiftResult):
        drv, src_arch, drv_name, c_src = None, src.arch, src.driver_name, src.c_source
    else:
        drv, src_arch, drv_name = src, src.arch, src.name
        c_src = lift_arm64_driver(src).c_source if src.arch == "arm64" else (
            lift_msp430_driver(src).c_source if src.arch == "msp430" else f"/* {src.name} ({src.arch}) */\n"
        )
    pfx = _sanitize_ident(drv_name, "msp430")
    out_path = od / f"{pfx}_msp430_pump.elf"
    c_path = od / f"{pfx}_msp430_pump.c"
    c_path.write_text(c_src, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            elf_bytes = _translate_arm64_to_msp430(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            elf_bytes = b""
    else:
        reason = f"source arch {src_arch!r} uses portable MSP430 envelope + lifted C"
        elf_bytes = b""

    if not native_ok:
        stub = Msp430Asm(MSP430_DEFAULT_BASE)
        stub.label("stub").mov_imm(0, 12).ret()
        cb, lb = stub.build()
        elf_bytes = package_msp430_elf(cb, code_va=MSP430_DEFAULT_BASE, entry_va=lb["stub"])

    try:
        parsed = parse_msp430_elf(elf_bytes, name=out_path.name)
        wx_clean = all(not (s.executable and s.writable) for s in parsed.sections)
    except ValueError as exc:
        errors.append(str(exc))
        wx_clean = False

    out_path.write_bytes(elf_bytes)
    note = (
        f"Native TI MSP430 machine code recompiled directly from {src_arch} into MSP430_ELF ({len(elf_bytes)} B)."
        if native_ok
        else f"Portable MSP430_ELF envelope + lifted C emitted ({reason})."
    )
    return Msp430TargetAudit(
        path=str(out_path),
        target="msp430_pump_elf",
        source_arch=src_arch,
        format="MSP430_ELF",
        e_machine=EM_MSP430,
        size_bytes=len(elf_bytes),
        sha256=hashlib.sha256(elf_bytes).hexdigest(),
        wx_clean=wx_clean,
        native_msp430_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0 and wx_clean),
        errors=errors,
    )


# ============================================================================
# IEC 61131-3 PLC Instruction List / Ladder (`PLC_IEC61131`) Lifter & Target
# ============================================================================

PLC_IEC61131_HEADER = "(* JANUS-PLC-IEC61131 *)"
PLC_IEC61131_MNEMONICS: Set[str] = {
    "LD", "LDN", "AND", "ANDN", "OR", "ORN",
    "ST", "STN", "GT", "LT", "EQ", "ADD", "SUB", "CAL", "RET",
}

PLC_IO_FIELDS: Tuple[str, ...] = (
    "E_STOP", "PRESSURE", "MAX_PRESSURE", "TEMP", "MAX_TEMP",
    "START_CMD", "VALVE_OPEN", "ALARM_OUT", "OVERPRESSURE",
    "PRESSURE_MARGIN", "OVERTEMP", "SAFE_OK", "FAULT_LATCH",
    "NORMAL_PRESSURE", "WATCHDOG_COUNT", "AUX_OK",
)


def build_sample_plc_iec61131() -> bytes:
    """Build an authentic IEC 61131-3 Instruction List boiler/reactor safety interlock."""
    program = "\n".join([
        PLC_IEC61131_HEADER,
        "(* Boiler / Reactor Safety Interlock Network - IEC 61131-3 IL *)",
        "(* 1. Overpressure detection: PRESSURE > MAX_PRESSURE *)",
        "LD PRESSURE",
        "GT MAX_PRESSURE",
        "ST OVERPRESSURE",
        "",
        "(* 2. Compute positive safety pressure margin: MAX_PRESSURE - PRESSURE *)",
        "LD MAX_PRESSURE",
        "SUB PRESSURE",
        "ST PRESSURE_MARGIN",
        "",
        "(* 3. Normal pressure check and auxiliary interlock verification *)",
        "LD PRESSURE",
        "LT MAX_PRESSURE",
        "OR OVERPRESSURE",
        "ST AUX_OK",
        "LD PRESSURE",
        "EQ MAX_PRESSURE",
        "OR AUX_OK",
        "ST NORMAL_PRESSURE",
        "",
        "(* 4. Watchdog scan counter increment via ADD and CAL *)",
        "LD WATCHDOG_COUNT",
        "ADD 1",
        "ST WATCHDOG_COUNT",
        "CAL WATCHDOG_TICK",
        "",
        "(* 5. Alarm output: E_STOP OR OVERPRESSURE *)",
        "LD E_STOP",
        "OR OVERPRESSURE",
        "ST ALARM_OUT",
        "",
        "(* 6. Inverted safe-state indicator via LDN / STN / ORN *)",
        "LDN ALARM_OUT",
        "ST SAFE_OK",
        "LD SAFE_OK",
        "STN FAULT_LATCH",
        "LDN E_STOP",
        "ORN OVERPRESSURE",
        "AND SAFE_OK",
        "ST AUX_OK",
        "",
        "(* 7. Coolant valve permissive: START_CMD AND NOT E_STOP AND NOT OVERPRESSURE *)",
        "LD START_CMD",
        "ANDN E_STOP",
        "ANDN OVERPRESSURE",
        "ST VALVE_OPEN",
        "RET",
        "",
    ])
    return program.encode("utf-8")


def _parse_plc_il_lines(raw: bytes) -> List[Tuple[int, str, Optional[str]]]:
    """Parse IEC 61131-3 IL source bytes into `(line_no, mnemonic, operand)` tuples."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"PLC_IEC61131: invalid UTF-8 input: {exc}") from exc

    stripped_all = text.lstrip()
    if not stripped_all.startswith(PLC_IEC61131_HEADER):
        raise ValueError(f"PLC_IEC61131: missing required header {PLC_IEC61131_HEADER!r}")

    insns: List[Tuple[int, str, Optional[str]]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        # Strip IEC 61131-3 (* ... *) block comments
        line = re.sub(r"\(\*.*?\*\)", "", raw_line).strip()
        if not line:
            continue
        parts = line.split()
        mn = parts[0].upper()
        if mn not in PLC_IEC61131_MNEMONICS:
            raise ValueError(f"PLC_IEC61131: unsupported mnemonic {mn!r} at line {line_no}")
        operand: Optional[str] = None
        if mn == "RET":
            if len(parts) > 1:
                raise ValueError(f"PLC_IEC61131: unexpected operand for RET at line {line_no}")
        else:
            if len(parts) != 2:
                raise ValueError(f"PLC_IEC61131: {mn} requires exactly 1 operand at line {line_no}")
            operand = parts[1].upper()
            if mn != "CAL":
                if not (operand in PLC_IO_FIELDS or re.fullmatch(r"-?[0-9]+", operand)):
                    raise ValueError(f"PLC_IEC61131: unknown PLC symbol/literal {operand!r} at line {line_no}")
        insns.append((line_no, mn, operand))

    if not insns:
        raise ValueError("PLC_IEC61131: program contains zero IL instructions")
    return insns


def parse_plc_iec61131(
    raw: bytes,
    name: str = "safety_plc.il",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic IEC 61131-3 Instruction List program into a `LoadedDriver`."""
    parsed_insns = _parse_plc_il_lines(raw)
    img = bytearray(raw)
    sec = SectionInfo(
        name=".il_text",
        vaddr=0x00001000,
        vsize=len(img),
        raw_size=len(img),
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    )
    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="PLC_IEC61131",
        arch="plc_iec61131",
        image_base=0x00001000,
        entry_va=0x00001000,
        image=img,
        sections=[sec],
        exports={"plc_scan_cycle": 0x00001000},
    )
    drv.plc_insn_count = len(parsed_insns)  # type: ignore[attr-defined]
    return drv


def lift_plc_iec61131_to_c(raw: bytes, prefix: str = "plc") -> str:
    """Lift an IEC 61131-3 Instruction List program directly into deterministic freestanding C."""
    pfx = _sanitize_ident(prefix, "plc")
    insns = _parse_plc_il_lines(raw)

    def op_rval(op: Optional[str]) -> str:
        assert op is not None
        if re.fullmatch(r"-?[0-9]+", op):
            return f"((int32_t){int(op)})"
        return f"io->{op.lower()}"

    lines: List[str] = [
        "/* JANUS-AOT Clean-Room IEC 61131-3 PLC Instruction List -> Freestanding C */",
        "#include <stdint.h>",
        "",
        f"typedef struct {pfx}_plc_io {{",
    ]
    for fld in PLC_IO_FIELDS:
        lines.append(f"    int32_t {fld.lower()};")
    lines.extend([
        f"}} {pfx}_plc_io_t;",
        "",
        f"static void {pfx}_plc_fb_watchdog_tick({pfx}_plc_io_t *io) {{",
        "    if (io->watchdog_count < 0) io->watchdog_count = 0;",
        "}",
        "",
        f"static void {pfx}_plc_scan_cycle({pfx}_plc_io_t *io) {{",
        "    int32_t cr = 0;",
    ])

    for line_no, mn, op in insns:
        lines.append(f"    /* IL line {line_no}: {mn}{(' ' + op) if op else ''} */")
        if mn == "LD":
            lines.append(f"    cr = {op_rval(op)};")
        elif mn == "LDN":
            lines.append(f"    cr = ({op_rval(op)} == 0) ? 1 : 0;")
        elif mn == "AND":
            lines.append(f"    cr = ((cr != 0) && ({op_rval(op)} != 0)) ? 1 : 0;")
        elif mn == "ANDN":
            lines.append(f"    cr = ((cr != 0) && ({op_rval(op)} == 0)) ? 1 : 0;")
        elif mn == "OR":
            lines.append(f"    cr = ((cr != 0) || ({op_rval(op)} != 0)) ? 1 : 0;")
        elif mn == "ORN":
            lines.append(f"    cr = ((cr != 0) || ({op_rval(op)} == 0)) ? 1 : 0;")
        elif mn == "ST":
            assert op is not None and op in PLC_IO_FIELDS
            lines.append(f"    io->{op.lower()} = cr;")
        elif mn == "STN":
            assert op is not None and op in PLC_IO_FIELDS
            lines.append(f"    io->{op.lower()} = (cr == 0) ? 1 : 0;")
        elif mn == "GT":
            lines.append(f"    cr = (cr > {op_rval(op)}) ? 1 : 0;")
        elif mn == "LT":
            lines.append(f"    cr = (cr < {op_rval(op)}) ? 1 : 0;")
        elif mn == "EQ":
            lines.append(f"    cr = (cr == {op_rval(op)}) ? 1 : 0;")
        elif mn == "ADD":
            lines.append(f"    cr = (int32_t)((uint32_t)cr + (uint32_t){op_rval(op)});")
        elif mn == "SUB":
            lines.append(f"    cr = (int32_t)((uint32_t)cr - (uint32_t){op_rval(op)});")
        elif mn == "CAL":
            if op == "WATCHDOG_TICK":
                lines.append(f"    {pfx}_plc_fb_watchdog_tick(io);")
            else:
                lines.append(f"    (void)io; /* CAL {op} */")
        elif mn == "RET":
            lines.append("    return;")

    lines.extend([
        "}",
        "",
        "/* Freestanding WASM / C entrypoint: returns bit0=VALVE_OPEN | (bit1=ALARM_OUT) */",
        "__attribute__((visibility(\"default\"), used))",
        "int32_t janus_plc_eval(int32_t e_stop, int32_t pressure, int32_t max_pressure, int32_t start_cmd) {",
        f"    {pfx}_plc_io_t io;",
        "    volatile uint8_t *p = (volatile uint8_t *)&io;",
        "    for (unsigned long i = 0; i < sizeof(io); ++i) p[i] = 0u;",
        "    io.e_stop = e_stop;",
        "    io.pressure = pressure;",
        "    io.max_pressure = max_pressure;",
        "    io.start_cmd = start_cmd;",
        f"    {pfx}_plc_scan_cycle(&io);",
        "    return (io.valve_open & 1) | ((io.alarm_out & 1) << 1);",
        "}",
        "",
    ])
    return "\n".join(lines)


def _audit_wasm_zero_import(raw: bytes, required_exports: Sequence[str]) -> Tuple[bool, int, List[str], List[str], List[str]]:
    """Pure-Python WebAssembly MVP binary parser checking magic, version, 0 imports, and exports."""
    errors: List[str] = []
    exports: List[str] = []
    imports: List[str] = []
    sec_count = 0
    if len(raw) < 8 or raw[:4] != b"\x00asm":
        return False, 0, exports, imports, ["Invalid WASM magic"]
    ver = struct.unpack_from("<I", raw, 4)[0]
    if ver != 1:
        errors.append(f"Unsupported WASM version {ver}")

    def uleb(pos: int, end: int) -> Tuple[int, int]:
        res = 0; shift = 0
        for _ in range(5):
            if pos >= end:
                raise ValueError("Truncated ULEB128")
            b = raw[pos]; pos += 1
            res |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return res, pos
            shift += 7
        raise ValueError("Overlong ULEB128")

    pos = 8
    total = len(raw)
    try:
        while pos < total:
            sid = raw[pos]; pos += 1
            ssz, pos = uleb(pos, total)
            send = pos + ssz
            if send > total:
                errors.append("Truncated WASM section")
                break
            sec_count += 1
            if sid == 2:
                sp = pos
                cnt, sp = uleb(sp, send)
                for _ in range(cnt):
                    ml, sp = uleb(sp, send); mn = raw[sp : sp + ml].decode("utf-8", "replace"); sp += ml
                    fl, sp = uleb(sp, send); fn = raw[sp : sp + fl].decode("utf-8", "replace"); sp += fl
                    kind = raw[sp]; sp += 1
                    imports.append(f"{mn}.{fn}")
                    if kind == 0:
                        _, sp = uleb(sp, send)
                    elif kind == 1:
                        sp += 1; lf, sp = uleb(sp, send); _, sp = uleb(sp, send)
                        if lf & 1: _, sp = uleb(sp, send)
                    elif kind == 2:
                        lf, sp = uleb(sp, send); _, sp = uleb(sp, send)
                        if lf & 1: _, sp = uleb(sp, send)
                    elif kind == 3:
                        sp += 2
            elif sid == 7:
                sp = pos
                cnt, sp = uleb(sp, send)
                for _ in range(cnt):
                    nl, sp = uleb(sp, send); sym = raw[sp : sp + nl].decode("utf-8", "replace"); sp += nl
                    sp += 1  # kind
                    _, sp = uleb(sp, send)
                    exports.append(sym)
            pos = send
    except ValueError as exc:
        errors.append(str(exc))

    if imports:
        errors.append(f"Expected 0 WASM imports, found {imports}")
    for req in required_exports:
        if req not in exports:
            errors.append(f"Missing required WASM export {req!r}")
    return (len(errors) == 0), sec_count, exports, imports, errors


# ============================================================================
# 6 Critical Infrastructure, Medical, Pre-Boot & Peripheral Targets
# ============================================================================

INFRA_MEDICAL_TARGETS: Tuple[str, ...] = (
    "tricore_ecu_elf",
    "msp430_pump_elf",
    "plc_iec61131_wasm",
    "uefi_dxe_option_rom",
    "openbmc_ast_fit",
    "peripheral_twain_uvc_bridge",
)

IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER = 11
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_NOP = 0x00000004
FDT_END = 0x00000009

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_DYLIB = 6
LC_SEGMENT_64 = 0x19
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4


@dataclass
class InfraMedicalAudit:
    path: str
    target: str
    platform: str
    framework: str
    source_arch: str
    target_arch: str
    fmt: str
    size_bytes: int
    sha256: str
    wx_clean: bool
    rwx_sections: List[str]
    section_count: int
    exported_symbols: List[str]
    metadata: Dict[str, Any]
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)
    native_tricore_recompiled: bool = False
    native_msp430_recompiled: bool = False


def _ensure_lift(source: Union[LoadedDriver, LiftResult]) -> LiftResult:
    if isinstance(source, LiftResult):
        return source
    if source.arch == "tricore":
        return lift_tricore_driver(source)
    if source.arch == "msp430":
        return lift_msp430_driver(source)
    if source.arch == "arm64":
        return lift_arm64_driver(source)
    from .lift_x86 import lift_x86_driver
    from .lift_x64 import lift_x64_driver
    from .lift_arm32 import lift_arm32_driver
    if source.arch == "x86_32":
        return lift_x86_driver(source)
    if source.arch == "x86_64":
        return lift_x64_driver(source)
    if source.arch == "arm32":
        return lift_arm32_driver(source)
    raise ValueError(f"Unsupported source arch {source.arch!r} for direct lift in lift_infra_medical_isas")


def _infra_guest_runner_c(lift: LiftResult) -> str:
    """Emit a freestanding zero-libc C wrapper executing any lifted guest ISA."""
    pfx = lift.prefix
    upfx = pfx.upper()
    arch = lift.arch

    if arch == "tricore":
        return f'''{lift.c_source}
static uint8_t g_infra_img[{upfx}_IMAGE_SIZE];
static uint8_t g_infra_dspr[4096];

static int32_t janus_run_lifted_guest(void) {{
    volatile uint8_t *dst = (volatile uint8_t *)g_infra_img;
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) dst[i] = {pfx}_image_bytes[i];
    volatile uint8_t *sp = (volatile uint8_t *)g_infra_dspr;
    for (size_t i = 0; i < sizeof(g_infra_dspr); ++i) sp[i] = 0u;
    janus_bus_t bus;
    volatile uint8_t *bp = (volatile uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_infra_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xD000E800u, sizeof(g_infra_dspr), g_infra_dspr, JANUS_MEM_RAM);
    janus_tricore_cpu_t cpu;
    volatile uint8_t *cp = (volatile uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
    cpu.a[10] = 0xD000F000u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    return (int32_t)cpu.d[2];
}}
'''
    if arch == "msp430":
        return f'''{lift.c_source}
static uint8_t g_infra_img[{upfx}_IMAGE_SIZE];
static uint8_t g_infra_sram[0x0800];

static int32_t janus_run_lifted_guest(void) {{
    volatile uint8_t *dst = (volatile uint8_t *)g_infra_img;
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) dst[i] = {pfx}_image_bytes[i];
    volatile uint8_t *sp = (volatile uint8_t *)g_infra_sram;
    for (size_t i = 0; i < sizeof(g_infra_sram); ++i) sp[i] = 0u;
    janus_bus_t bus;
    volatile uint8_t *bp = (volatile uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_infra_img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x0200u, 0x0800u, g_infra_sram, JANUS_MEM_RAM);
    janus_msp430_cpu_t cpu;
    volatile uint8_t *cp = (volatile uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
    cpu.r[1] = MSP430_SP_INIT;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    return (int32_t)(int16_t)cpu.r[12];
}}
'''
    from .linux_shims import _cpu_dispatch_glue
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)
    return f'''{lift.c_source}
static uint8_t g_infra_img[{upfx}_IMAGE_SIZE];

static int32_t janus_run_lifted_guest(void) {{
    volatile uint8_t *dst = (volatile uint8_t *)g_infra_img;
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) dst[i] = {pfx}_image_bytes[i];
    {bus_type} bus;
    volatile uint8_t *bp = (volatile uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    {bus_map}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_infra_img, JANUS_MEM_RAM);
    {cpu_type} cpu;
    volatile uint8_t *cp = (volatile uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    return {ret_expr};
}}
'''


# --- Target 4: UEFI DXE Boot Service Driver / Option ROM (`uefi_dxe_option_rom`) ---

def audit_uefi_dxe_option_rom(
    efi_path: Union[str, Path],
    *,
    framework: str = "network",
    source_arch: str = "",
    c_source_path: str = "",
) -> InfraMedicalAudit:
    """Audit an authentic PE32+ x86_64 UEFI Boot Service Driver (`Subsystem=11`, W^X clean)."""
    p = Path(efi_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return InfraMedicalAudit(
            path=str(p), target="uefi_dxe_option_rom", platform="uefi_dxe", framework=framework,
            source_arch=source_arch, target_arch="x86_64", fmt="PE32+_EFI",
            size_bytes=len(raw), sha256=sha, wx_clean=False, rwx_sections=[],
            section_count=0, exported_symbols=[], metadata={}, c_source_path=c_source_path,
            activation_note="UEFI PE32+ parse failed.", valid=False, errors=[f"PE32+ parse failed: {exc}"],
        )

    if pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_AMD64:
        errors.append(f"Machine 0x{pe.FILE_HEADER.Machine:04x} != AMD64 (0x8664)")
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        errors.append(f"OptionalHeader.Magic 0x{pe.OPTIONAL_HEADER.Magic:x} != PE32+ (0x20B)")
    subsys = int(pe.OPTIONAL_HEADER.Subsystem)
    if subsys != IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
        errors.append(f"Subsystem {subsys} != IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER (11)")
    csum_ok = bool(pe.verify_checksum())
    if not csum_ok:
        errors.append("PE32+ CheckSum verification failed")
    dll_chars = int(pe.OPTIONAL_HEADER.DllCharacteristics)
    nx_compat = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
    dyn_base = bool(dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
    if not nx_compat:
        errors.append("Missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT")
    if not dyn_base:
        errors.append("Missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE")

    rwx_sections = [
        s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE) and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]
    if rwx_sections:
        errors.append(f"UEFI W^X violation: RWX sections present: {rwx_sections}")

    exported: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exported.append(exp.name.decode("latin-1", errors="replace"))
    if "efi_main" not in exported:
        errors.append("Missing required UEFI entry export 'efi_main'")

    return InfraMedicalAudit(
        path=str(p),
        target="uefi_dxe_option_rom",
        platform="uefi_dxe",
        framework=framework,
        source_arch=source_arch,
        target_arch="x86_64",
        fmt="PE32+_EFI",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=(len(rwx_sections) == 0),
        rwx_sections=rwx_sections,
        section_count=len(pe.sections),
        exported_symbols=sorted(exported),
        metadata={
            "machine": f"0x{pe.FILE_HEADER.Machine:04x}",
            "pe_magic": f"0x{pe.OPTIONAL_HEADER.Magic:04x}",
            "subsystem": subsys,
            "checksum_valid": csum_ok,
            "nx_compat": nx_compat,
            "dynamic_base": dyn_base,
            "entry_rva": f"0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x}",
        },
        c_source_path=c_source_path,
        activation_note=(
            "Authentic PE32+ x86_64 UEFI DXE Boot Service Driver (Subsystem=11, NX_COMPAT, "
            "DYNAMIC_BASE, valid PE checksum, 0 RWX sections, efi_main entry)."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


def _build_uefi_dxe_option_rom(
    source: Union[LoadedDriver, LiftResult],
    framework: str,
    out_dir: Path,
    opt_level: str,
) -> InfraMedicalAudit:
    lift = _ensure_lift(source)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_uefi_dxe"
    c_path = out_dir / f"{stem}.c"
    obj_path = out_dir / f"{stem}.obj"
    efi_path = out_dir / f"{stem}.efi"

    c_src = f'''{_infra_guest_runner_c(lift)}

/* Authentic UEFI DXE Boot Service Driver entry (Microsoft x64 EFI ABI) */
__declspec(dllexport) uint64_t efi_main(void *ImageHandle, void *SystemTable) {{
    (void)ImageHandle;
    (void)SystemTable;
    int32_t rc = janus_run_lifted_guest();
    return (rc >= 0) ? 0ULL : 0x8000000000000007ULL; /* EFI_SUCCESS or EFI_DEVICE_ERROR */
}}
'''
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    lld_link = _find_lld_link()
    _run_cmd(
        [
            clang, "-x", "c", "-target", "x86_64-pc-windows-msvc", opt_level,
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-mno-stack-arg-probe", "-mno-red-zone", "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_path),
        ],
        "UEFI DXE clang (x86_64)",
    )
    _run_cmd(
        [
            lld_link,
            "/machine:x64",
            "/SUBSYSTEM:EFI_BOOT_SERVICE_DRIVER",
            "/ENTRY:efi_main",
            "/NODEFAULTLIB",
            "/DYNAMICBASE",
            "/NXCOMPAT",
            "/TIMESTAMP:0",
            "/BREPRO",
            "/EXPORT:efi_main",
            f"/OUT:{efi_path}",
            str(obj_path),
        ],
        "UEFI DXE lld-link",
    )

    # Stamp authentic PE32+ CheckSum into OptionalHeader (+0x40)
    ba = bytearray(efi_path.read_bytes())
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, 0)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    csum = pe_tmp.generate_checksum() & 0xFFFFFFFF
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, csum)
    efi_path.write_bytes(bytes(ba))

    return audit_uefi_dxe_option_rom(
        efi_path, framework=framework, source_arch=lift.arch, c_source_path=str(c_path)
    )


# --- Target 5: OpenBMC Aspeed AST2600 FIT (`openbmc_ast_fit`, `OPENBMC_FIT`) ---

def _pack_openbmc_fit(
    arm32_payload: bytes,
    *,
    description: str = "JANUS-AOT OpenBMC Aspeed AST2600 FIT Image",
    compatible: str = "aspeed,ast2600-evb",
    wx_clean: bool = True,
) -> bytes:
    """Build an authentic Flattened Image Tree (FDT v17, 0xD00DFEED) for OpenBMC AST2600."""
    strings = bytearray()
    str_offs: Dict[str, int] = {}

    def intern_str(s: str) -> int:
        if s not in str_offs:
            str_offs[s] = len(strings)
            strings.extend(s.encode("ascii") + b"\x00")
        return str_offs[s]

    dt = bytearray()

    def pad4(buf: bytearray) -> None:
        rem = len(buf) % 4
        if rem:
            buf.extend(b"\x00" * (4 - rem))

    def begin_node(name: str) -> None:
        dt.extend(struct.pack(">I", FDT_BEGIN_NODE))
        dt.extend(name.encode("ascii") + b"\x00")
        pad4(dt)

    def end_node() -> None:
        dt.extend(struct.pack(">I", FDT_END_NODE))

    def prop(name: str, val: bytes) -> None:
        noff = intern_str(name)
        dt.extend(struct.pack(">III", FDT_PROP, len(val), noff))
        dt.extend(val)
        pad4(dt)

    payload_sha = hashlib.sha256(arm32_payload).digest()

    begin_node("")
    prop("description", description.encode("ascii") + b"\x00")
    prop("compatible", compatible.encode("ascii") + b"\x00")
    prop("#address-cells", struct.pack(">I", 1))
    begin_node("images")
    begin_node("janus-openbmc-driver")
    prop("description", b"JANUS-AOT AST2600 ARM32 Thumb-2 BMC Driver\x00")
    prop("type", b"firmware\x00")
    prop("arch", b"arm\x00")
    prop("os", b"openbmc\x00")
    prop("compression", b"none\x00")
    prop("wx-clean", struct.pack(">I", 1 if wx_clean else 0))
    prop("load", struct.pack(">I", 0x80000000))
    prop("entry", struct.pack(">I", 0x80000000))
    prop("data", arm32_payload)
    begin_node("hash-1")
    prop("algo", b"sha256\x00")
    prop("value", payload_sha)
    end_node()
    end_node()
    end_node()
    end_node()
    dt.extend(struct.pack(">I", FDT_END))

    hdr_size = 40
    mem_rsvmap = b"\x00" * 16  # 1 terminating (0, 0) reserve entry
    off_mem_rsvmap = hdr_size
    off_dt_struct = off_mem_rsvmap + len(mem_rsvmap)
    off_dt_strings = off_dt_struct + len(dt)
    totalsize = _align_up(off_dt_strings + len(strings), 4)

    hdr = struct.pack(
        ">IIIIIIIIII",
        FDT_MAGIC,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        17,             # version
        16,             # last_comp_version
        0,              # boot_cpuid_phys
        len(strings),
        len(dt),
    )
    out = bytearray(hdr)
    out.extend(mem_rsvmap)
    out.extend(dt)
    out.extend(strings)
    out.extend(b"\x00" * (totalsize - len(out)))
    return bytes(out)


def parse_openbmc_fit(
    raw: bytes,
    name: str = "openbmc_ast2600.itb",
    source_path: str = "",
) -> LoadedDriver:
    """Parse & cryptographically verify an Aspeed AST2600 OpenBMC FIT container (`OPENBMC_FIT`)."""
    if len(raw) < 40:
        raise ValueError("OPENBMC_FIT: image shorter than 40-byte FDT header")
    magic, totalsize, off_struct, off_strings, off_rsv, version, last_comp, _cpuid, sz_strings, sz_struct = (
        struct.unpack_from(">IIIIIIIIII", raw, 0)
    )
    if magic != FDT_MAGIC:
        raise ValueError(f"OPENBMC_FIT: bad FDT magic 0x{magic:08X} != 0xD00DFEED")
    if totalsize > len(raw) or off_struct + sz_struct > len(raw) or off_strings + sz_strings > len(raw):
        raise ValueError("OPENBMC_FIT: FDT header bounds exceed file size")
    if version < 16 or last_comp > version:
        raise ValueError(f"OPENBMC_FIT: unsupported FDT version {version}/{last_comp}")

    str_block = raw[off_strings : off_strings + sz_strings]
    pos = off_struct
    end = off_struct + sz_struct
    stack: List[str] = []
    props_by_path: Dict[str, Dict[str, bytes]] = {}

    while pos + 4 <= end:
        tok = struct.unpack_from(">I", raw, pos)[0]
        pos += 4
        if tok == FDT_BEGIN_NODE:
            nul = raw.find(b"\x00", pos, end)
            if nul < 0:
                raise ValueError("OPENBMC_FIT: unterminated node name")
            nname = raw[pos:nul].decode("ascii", errors="replace")
            pos = _align_up(nul + 1, 4)
            stack.append(nname)
            path = "/" + "/".join(p for p in stack if p)
            props_by_path.setdefault(path, {})
        elif tok == FDT_END_NODE:
            if not stack:
                raise ValueError("OPENBMC_FIT: unmatched FDT_END_NODE")
            stack.pop()
        elif tok == FDT_PROP:
            if pos + 8 > end:
                raise ValueError("OPENBMC_FIT: truncated FDT_PROP")
            plen, nameoff = struct.unpack_from(">II", raw, pos)
            pos += 8
            if pos + plen > end or nameoff >= len(str_block):
                raise ValueError("OPENBMC_FIT: FDT_PROP payload/name out of range")
            pname = str_block[nameoff:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            pval = raw[pos : pos + plen]
            pos = _align_up(pos + plen, 4)
            path = "/" + "/".join(p for p in stack if p)
            props_by_path.setdefault(path, {})[pname] = pval
        elif tok == FDT_NOP:
            continue
        elif tok == FDT_END:
            break
        else:
            raise ValueError(f"OPENBMC_FIT: unknown FDT token 0x{tok:08X}")

    root_props = props_by_path.get("/", {})
    compat = root_props.get("compatible", b"").rstrip(b"\x00").decode("ascii", errors="replace")
    if "aspeed,ast2600" not in compat:
        raise ValueError(f"OPENBMC_FIT: unexpected compatible {compat!r}")

    drv_node = props_by_path.get("/images/janus-openbmc-driver")
    hash_node = props_by_path.get("/images/janus-openbmc-driver/hash-1")
    if drv_node is None or hash_node is None:
        raise ValueError("OPENBMC_FIT: missing /images/janus-openbmc-driver or hash-1 node")

    payload = drv_node.get("data", b"")
    if not payload:
        raise ValueError("OPENBMC_FIT: empty ARM32 payload")
    algo = hash_node.get("algo", b"").rstrip(b"\x00").decode("ascii", errors="replace")
    expected_digest = hash_node.get("value", b"")
    if algo != "sha256" or len(expected_digest) != 32:
        raise ValueError(f"OPENBMC_FIT: invalid hash node algo={algo!r} len={len(expected_digest)}")
    actual_digest = hashlib.sha256(payload).digest()
    if actual_digest != expected_digest:
        raise ValueError(
            f"OPENBMC_FIT: SHA-256 mismatch (expected {expected_digest.hex()[:16]}, got {actual_digest.hex()[:16]})"
        )
    wx_flag = struct.unpack(">I", drv_node.get("wx-clean", b"\x00\x00\x00\x00"))[0]
    if wx_flag != 1:
        raise ValueError("OPENBMC_FIT: W^X clean flag not set")

    load_va = struct.unpack(">I", drv_node.get("load", struct.pack(">I", 0x80000000)))[0]
    entry_va = struct.unpack(">I", drv_node.get("entry", struct.pack(">I", load_va)))[0]
    sec = SectionInfo(
        name=".fit_arm32_text",
        vaddr=load_va,
        vsize=len(payload),
        raw_size=len(payload),
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    )
    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="OPENBMC_FIT",
        arch="arm32",
        image_base=load_va,
        entry_va=entry_va,
        image=bytearray(payload),
        sections=[sec],
        exports={"janus_openbmc_entry": entry_va},
    )
    drv.openbmc_meta = {  # type: ignore[attr-defined]
        "fdt_magic": f"0x{magic:08x}",
        "fdt_version": version,
        "compatible": compat,
        "payload_sha256": actual_digest.hex(),
        "payload_size": len(payload),
        "wx_clean": True,
    }
    return drv


def _build_openbmc_ast_fit(
    source: Union[LoadedDriver, LiftResult],
    framework: str,
    out_dir: Path,
    opt_level: str,
) -> InfraMedicalAudit:
    lift = _ensure_lift(source)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_openbmc_ast2600"
    c_path = out_dir / f"{stem}.c"
    obj_path = out_dir / f"{stem}.o"
    elf_path = out_dir / f"{stem}.elf"
    itb_path = out_dir / f"{stem}.itb"

    c_src = f'''{_infra_guest_runner_c(lift)}

__attribute__((visibility("default"), used))
int32_t janus_openbmc_ast2600_entry(void) {{
    return janus_run_lifted_guest();
}}
'''
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    _run_cmd(
        [
            clang, "-x", "c", "-target", "armv7a-none-eabi", "-mthumb", opt_level,
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_path),
        ],
        "OpenBMC AST2600 clang (armv7a thumb)",
    )
    _run_cmd(
        [
            ld_lld, "-z", "noexecstack", "-e", "janus_openbmc_ast2600_entry",
            "-Ttext=0x80000000", "-o", str(elf_path), str(obj_path),
        ],
        "OpenBMC AST2600 ld.lld",
    )

    # Verify ARM32 ELF W^X clean and extract .text payload
    elf_raw = elf_path.read_bytes()
    e_shoff = struct.unpack_from("<I", elf_raw, 32)[0]
    e_shentsz, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_raw, 46)
    rwx_secs: List[str] = []
    text_blob = b""
    shstr = b""
    if e_shnum > 0 and e_shstrndx < e_shnum:
        soff = e_shoff + e_shstrndx * e_shentsz
        _, _, _, _, st_off, st_sz, _, _, _, _ = struct.unpack_from("<IIIIIIIIII", elf_raw, soff)
        shstr = elf_raw[st_off : st_off + st_sz]
    for i in range(e_shnum):
        soff = e_shoff + i * e_shentsz
        sh_name, _sh_type, sh_flags, _sh_addr, sh_off, sh_sz, _, _, _, _ = struct.unpack_from("<IIIIIIIIII", elf_raw, soff)
        sname = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", errors="replace") if shstr else f".sec{i}"
        if (sh_flags & 0x1) and (sh_flags & 0x4):
            rwx_secs.append(sname)
        if sname == ".text" and sh_sz > 0:
            text_blob = elf_raw[sh_off : sh_off + sh_sz]

    if not text_blob:
        raise RuntimeError("OpenBMC AST2600 ARM32 ELF missing .text payload")

    fit_bytes = _pack_openbmc_fit(text_blob, wx_clean=(len(rwx_secs) == 0))
    itb_path.write_bytes(fit_bytes)

    errors: List[str] = []
    meta: Dict[str, Any] = {}
    try:
        parsed = parse_openbmc_fit(fit_bytes, name=itb_path.name, source_path=str(itb_path))
        meta = dict(getattr(parsed, "openbmc_meta", {}))
    except ValueError as exc:
        errors.append(str(exc))

    if rwx_secs:
        errors.append(f"OpenBMC ARM32 ELF W^X violation: {rwx_secs}")

    return InfraMedicalAudit(
        path=str(itb_path),
        target="openbmc_ast_fit",
        platform="openbmc_ast2600",
        framework=framework,
        source_arch=lift.arch,
        target_arch="arm32_thumb2",
        fmt="OPENBMC_FIT",
        size_bytes=len(fit_bytes),
        sha256=hashlib.sha256(fit_bytes).hexdigest(),
        wx_clean=(len(rwx_secs) == 0 and len(errors) == 0),
        rwx_sections=rwx_secs,
        section_count=1,
        exported_symbols=["janus_openbmc_ast2600_entry"],
        metadata=meta,
        c_source_path=str(c_path),
        activation_note=(
            "Authentic Aspeed AST2600 OpenBMC Flattened Image Tree (0xD00DFEED FDT v17) "
            "wrapping W^X-clean ARM32 Thumb-2 firmware payload with SHA-256 digest verification."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


# --- Target 6: TWAIN/SANE + UVC + FireWire 1394 Peripheral Bridge (`peripheral_twain_uvc_bridge`) ---

def _audit_macho64_dylib(dylib_path: Path) -> Tuple[bool, List[str], int, List[str]]:
    """Pure-Python Mach-O 64-bit ARM64 `.dylib` W^X + header verifier."""
    raw = dylib_path.read_bytes()
    errors: List[str] = []
    rwx_segs: List[str] = []
    if len(raw) < 32:
        return False, [], 0, ["Mach-O truncated"]
    magic, cputype, _sub, ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIIII", raw, 0)
    if magic != MH_MAGIC_64:
        errors.append(f"Bad Mach-O magic 0x{magic:08x}")
    if cputype != CPU_TYPE_ARM64:
        errors.append(f"Bad Mach-O cputype 0x{cputype:08x} != ARM64")
    if ftype != MH_DYLIB:
        errors.append(f"Bad Mach-O filetype {ftype} != MH_DYLIB (6)")
    pos = 32
    end = min(32 + sizeofcmds, len(raw))
    seg_cnt = 0
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            seg_raw, _vm, _vmsz, _fo, _fsz, _maxp, initp, _ns, _sf = struct.unpack_from("<16sQQQQIIII", raw, pos + 8)
            seg_name = seg_raw.split(b"\x00", 1)[0].decode("latin-1", "replace")
            seg_cnt += 1
            if (initp & VM_PROT_WRITE) and (initp & VM_PROT_EXECUTE):
                rwx_segs.append(seg_name)
                errors.append(f"Mach-O W^X violation in segment {seg_name}")
        pos += cmdsize
    return (len(errors) == 0 and len(rwx_segs) == 0), rwx_segs, seg_cnt, errors


def _build_peripheral_twain_uvc_bridge(
    source: Union[LoadedDriver, LiftResult],
    framework: str,
    out_dir: Path,
    opt_level: str,
) -> InfraMedicalAudit:
    lift = _ensure_lift(source)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_peripheral_bridge"
    c_path = out_dir / f"{stem}.c"
    dylib_path = out_dir / f"lib{stem}.dylib"

    c_src = f'''#include <stdint.h>
#include <stddef.h>

{_infra_guest_runner_c(lift)}

/* Hardened userspace TWAIN/SANE scanner line converter (grayscale 8-bit or RGB 24-bit) */
__attribute__((visibility("default"), used))
int32_t janus_twain_sane_scan_line(
    const uint8_t *raw_line, uint32_t width_px, uint32_t bpp,
    uint8_t *out_rgb, uint32_t out_cap
) {{
    if (!raw_line || !out_rgb || width_px == 0u || width_px > 16384u) return -22;
    if (bpp != 8u && bpp != 24u) return -22;
    uint32_t needed = width_px * 3u;
    if (needed > out_cap) return -22;
    if (bpp == 8u) {{
        for (uint32_t i = 0; i < width_px; ++i) {{
            uint8_t g = raw_line[i];
            out_rgb[i * 3u + 0u] = g;
            out_rgb[i * 3u + 1u] = g;
            out_rgb[i * 3u + 2u] = g;
        }}
    }} else {{
        for (uint32_t i = 0; i < needed; ++i) out_rgb[i] = raw_line[i];
    }}
    return (int32_t)needed;
}}

/* Hardened UVC (USB Video Class) frame validator (YUY2 or MJPEG SOI/EOI) */
__attribute__((visibility("default"), used))
int32_t janus_uvc_frame_validate(
    const uint8_t *frame, uint32_t len, uint32_t width, uint32_t height, uint32_t fourcc
) {{
    if (!frame || width == 0u || height == 0u || width > 7680u || height > 4320u) return -22;
    if (fourcc == 0x32595559u) {{ /* 'YUY2' */
        uint64_t expected = (uint64_t)width * (uint64_t)height * 2ULL;
        if ((uint64_t)len != expected) return -22;
        return 0;
    }}
    if (fourcc == 0x47504A4Du) {{ /* 'MJPG' */
        if (len < 4u) return -22;
        if (frame[0] != 0xFFu || frame[1] != 0xD8u) return -74;
        if (frame[len - 2u] != 0xFFu || frame[len - 1u] != 0xD9u) return -74;
        return 0;
    }}
    return -22;
}}

/* IEEE 1394 FireWire isochronous packet header + quadlet alignment validator */
__attribute__((visibility("default"), used))
int32_t janus_firewire_iso_validate(
    const uint8_t *pkt, uint32_t len, uint8_t expected_channel
) {{
    if (!pkt || len < 8u || (len & 3u) != 0u) return -22;
    uint32_t hdr = ((uint32_t)pkt[0] << 24) | ((uint32_t)pkt[1] << 16)
                 | ((uint32_t)pkt[2] << 8)  | (uint32_t)pkt[3];
    uint32_t data_len = (hdr >> 16) & 0xFFFFu;
    uint32_t chan = (hdr >> 8) & 0x3Fu;
    uint32_t tcode = (hdr >> 4) & 0x0Fu;
    if (tcode != 0x0Au) return -74; /* TCODE_STREAM_DATA = 0xA */
    if (chan != (uint32_t)(expected_channel & 0x3Fu)) return -13;
    uint32_t padded_payload = (data_len + 3u) & ~3u;
    if (len != 8u + padded_payload) return -22;
    /* Verify simple XOR header integrity tag stored in pkt[4..7] */
    uint32_t tag = ((uint32_t)pkt[4] << 24) | ((uint32_t)pkt[5] << 16)
                 | ((uint32_t)pkt[6] << 8)  | (uint32_t)pkt[7];
    if (tag != (hdr ^ 0x1394A55Au)) return -74;
    return (int32_t)data_len;
}}

__attribute__((visibility("default"), used))
int32_t janus_peripheral_bridge_guest_probe(void) {{
    return janus_run_lifted_guest();
}}
'''
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_arm64_clang()
    _run_cmd(
        [
            clang, "-arch", "arm64", "-dynamiclib", opt_level,
            "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden",
            "-Wno-unused-function", "-Wno-unused-const-variable",
            str(c_path), "-o", str(dylib_path),
        ],
        "Peripheral TWAIN/UVC/FireWire dylib clang",
    )

    wx_ok, rwx_segs, seg_cnt, errors = _audit_macho64_dylib(dylib_path)
    required_exports = [
        "janus_twain_sane_scan_line",
        "janus_uvc_frame_validate",
        "janus_firewire_iso_validate",
        "janus_peripheral_bridge_guest_probe",
    ]
    nm_out = _run_cmd(["nm", "-gU", str(dylib_path)], "nm dylib exports").stdout
    exported: List[str] = []
    for ln in nm_out.splitlines():
        toks = ln.split()
        if toks:
            sym = toks[-1].lstrip("_")
            if sym in required_exports:
                exported.append(sym)
    for req in required_exports:
        if req not in exported:
            errors.append(f"Missing required dylib export {req!r}")

    # Live ctypes verification on Apple Silicon ARM64
    live_ok = False
    if not errors:
        lib = ctypes.CDLL(str(dylib_path))
        lib.janus_twain_sane_scan_line.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32]
        lib.janus_twain_sane_scan_line.restype = ctypes.c_int32
        lib.janus_uvc_frame_validate.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
        lib.janus_uvc_frame_validate.restype = ctypes.c_int32
        lib.janus_firewire_iso_validate.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint8]
        lib.janus_firewire_iso_validate.restype = ctypes.c_int32

        out_rgb = ctypes.create_string_buffer(12)
        rc_scan_ok = lib.janus_twain_sane_scan_line(b"\x10\x20\x30\x40", 4, 8, out_rgb, 12)
        rc_scan_ovf = lib.janus_twain_sane_scan_line(b"\x10\x20\x30\x40", 4, 8, out_rgb, 6)
        rc_uvc_ok = lib.janus_uvc_frame_validate(b"\xFF\xD8\x00\x01\xFF\xD9", 6, 640, 480, 0x47504A4D)
        rc_uvc_bad = lib.janus_uvc_frame_validate(b"\x00\x00\x00\x01\xFF\xD9", 6, 640, 480, 0x47504A4D)
        fw_hdr = (8 << 16) | (3 << 8) | (0xA << 4)
        fw_pkt = struct.pack(">II", fw_hdr, fw_hdr ^ 0x1394A55A) + b"1394DATA"
        fw_bad = struct.pack(">II", fw_hdr, 0xDEADBEEF) + b"1394DATA"
        rc_fw_ok = lib.janus_firewire_iso_validate(fw_pkt, len(fw_pkt), 3)
        rc_fw_bad = lib.janus_firewire_iso_validate(fw_bad, len(fw_bad), 3)

        live_ok = (
            rc_scan_ok == 12
            and out_rgb.raw == b"\x10\x10\x10\x20\x20\x20\x30\x30\x30\x40\x40\x40"
            and rc_scan_ovf == -22
            and rc_uvc_ok == 0 and rc_uvc_bad == -74
            and rc_fw_ok == 8 and rc_fw_bad == -74
        )
        if not live_ok:
            errors.append("Live ctypes peripheral bridge validation failed")

    raw = dylib_path.read_bytes()
    return InfraMedicalAudit(
        path=str(dylib_path),
        target="peripheral_twain_uvc_bridge",
        platform="macos_arm64_userspace",
        framework=framework,
        source_arch=lift.arch,
        target_arch="arm64",
        fmt="MACHO_DYLIB",
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        wx_clean=wx_ok,
        rwx_sections=rwx_segs,
        section_count=seg_cnt,
        exported_symbols=sorted(exported),
        metadata={"live_ctypes_verified": live_ok},
        c_source_path=str(c_path),
        activation_note=(
            "Native Apple Silicon ARM64 W^X-clean Mach-O userspace peripheral bridge (.dylib) "
            "exporting TWAIN/SANE scanner, UVC webcam, and IEEE 1394 FireWire validators."
        ),
        valid=(len(errors) == 0 and wx_ok and live_ok),
        errors=errors,
    )


def _build_plc_iec61131_wasm(
    source: Union[LoadedDriver, LiftResult, bytes],
    framework: str,
    out_dir: Path,
    opt_level: str,
) -> InfraMedicalAudit:
    out_dir.mkdir(parents=True, exist_ok=True)
    if isinstance(source, bytes):
        raw_il = source
        stem = "safety_plc"
    elif isinstance(source, LoadedDriver) and source.fmt == "PLC_IEC61131":
        raw_il = bytes(source.image)
        stem = _sanitize_ident(source.name, "safety_plc")
    else:
        raw_il = build_sample_plc_iec61131()
        stem = "safety_plc"

    c_src = lift_plc_iec61131_to_c(raw_il, prefix=stem)
    c_path = out_dir / f"{stem}_iec61131.c"
    o_path = out_dir / f"{stem}_iec61131.o"
    wasm_path = out_dir / f"{stem}_iec61131.wasm"
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    wasm_ld = _find_wasm_ld()
    _run_cmd(
        [
            clang, "--target=wasm32-unknown-unknown", opt_level,
            "-ffreestanding", "-fno-builtin", "-nostdlib",
            "-Wall", "-Wextra", "-Werror",
            "-c", str(c_path), "-o", str(o_path),
        ],
        "IEC 61131-3 PLC wasm32 clang",
    )
    _run_cmd(
        [
            wasm_ld, "--no-entry", "--export-dynamic",
            "--export=janus_plc_eval",
            str(o_path), "-o", str(wasm_path),
        ],
        "IEC 61131-3 PLC wasm-ld",
    )

    wasm_raw = wasm_path.read_bytes()
    ok_bin, sec_cnt, exports, imports, errors = _audit_wasm_zero_import(wasm_raw, ["janus_plc_eval", "memory"])

    # Execute compiled .wasm LIVE inside Node.js and verify all 3 safety states
    node = _find_node()
    js_runner = (
        "const fs=require('fs');"
        "const buf=fs.readFileSync(process.argv[1]);"
        "WebAssembly.instantiate(buf,{}).then(({instance})=>{"
        "const ev=instance.exports.janus_plc_eval;"
        "console.log(JSON.stringify({"
        "normal:ev(0,60,100,1),"
        "overpressure:ev(0,150,100,1),"
        "estop:ev(1,40,100,1)"
        "}));});"
    )
    node_out = _run_cmd([node, "-e", js_runner, str(wasm_path)], "PLC WASM live Node.js").stdout.strip()
    states = json.loads(node_out)
    # bit0 = VALVE_OPEN, bit1 = ALARM_OUT: normal=1 (valve=1,alarm=0), overpressure=2 (valve=0,alarm=1), estop=2
    states_ok = (states["normal"] == 1 and states["overpressure"] == 2 and states["estop"] == 2)
    if not states_ok:
        errors.append(f"PLC WASM live safety states mismatch: {states}")

    return InfraMedicalAudit(
        path=str(wasm_path),
        target="plc_iec61131_wasm",
        platform="iec61131_wasm32",
        framework=framework,
        source_arch="plc_iec61131",
        target_arch="wasm32",
        fmt="WASM32",
        size_bytes=len(wasm_raw),
        sha256=hashlib.sha256(wasm_raw).hexdigest(),
        wx_clean=True,
        rwx_sections=[],
        section_count=sec_cnt,
        exported_symbols=sorted(exports),
        metadata={"imports": imports, "live_wasm_states": states, "states_ok": states_ok},
        c_source_path=str(c_path),
        activation_note=(
            "IEC 61131-3 PLC safety interlock lifted to freestanding C and compiled to "
            "zero-import wasm32; live-verified across normal, overpressure, and E_STOP states."
        ),
        valid=(ok_bin and states_ok and len(errors) == 0),
        errors=errors,
    )


def build_infra_medical_target(
    source: Union[LoadedDriver, LiftResult, bytes],
    target: str,
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> InfraMedicalAudit:
    """Unified builder for all 6 Pass-23 Critical Infrastructure, Medical & Pre-Boot targets."""
    if target not in INFRA_MEDICAL_TARGETS:
        raise ValueError(f"Unsupported target {target!r}; expected one of {INFRA_MEDICAL_TARGETS}")
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    if target == "tricore_ecu_elf":
        assert not isinstance(source, bytes)
        ta = build_tricore_ecu_target(source, out_dir=od)
        return InfraMedicalAudit(
            path=ta.path, target=target, platform="infineon_tricore", framework=framework,
            source_arch=ta.source_arch, target_arch="tricore", fmt=ta.format,
            size_bytes=ta.size_bytes, sha256=ta.sha256, wx_clean=ta.wx_clean,
            rwx_sections=[], section_count=2, exported_symbols=["tricore_entry"],
            metadata={"e_machine": ta.e_machine}, c_source_path=ta.c_source_path,
            activation_note=ta.activation_note, valid=ta.valid, errors=ta.errors,
            native_tricore_recompiled=ta.native_tricore_recompiled,
        )

    if target == "msp430_pump_elf":
        assert not isinstance(source, bytes)
        ma = build_msp430_pump_target(source, out_dir=od)
        return InfraMedicalAudit(
            path=ma.path, target=target, platform="ti_msp430", framework=framework,
            source_arch=ma.source_arch, target_arch="msp430", fmt=ma.format,
            size_bytes=ma.size_bytes, sha256=ma.sha256, wx_clean=ma.wx_clean,
            rwx_sections=[], section_count=2, exported_symbols=["msp430_entry"],
            metadata={"e_machine": ma.e_machine}, c_source_path=ma.c_source_path,
            activation_note=ma.activation_note, valid=ma.valid, errors=ma.errors,
            native_msp430_recompiled=ma.native_msp430_recompiled,
        )

    if target == "plc_iec61131_wasm":
        return _build_plc_iec61131_wasm(source, framework, od, opt_level)

    assert not isinstance(source, bytes)
    if target == "uefi_dxe_option_rom":
        return _build_uefi_dxe_option_rom(source, framework, od, opt_level)
    if target == "openbmc_ast_fit":
        return _build_openbmc_ast_fit(source, framework, od, opt_level)
    return _build_peripheral_twain_uvc_bridge(source, framework, od, opt_level)


# ============================================================================
# 5 Live ARM64 `-O2 -Wall -Wextra -Werror` Infrastructure & Medical Harnesses
# ============================================================================

_SHA256_HMAC_C = r'''
static const uint32_t g_sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sha256_compress(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16)
             | ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + g_sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

static void sha256_buf(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    size_t i = 0;
    while (i + 64 <= len) { sha256_compress(st, msg + i); i += 64; }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - i;
    if (rem > 0) memcpy(tail, msg + i, rem);
    tail[rem] = 0x80u;
    size_t blk_cnt = (rem + 9 <= 64) ? 1 : 2;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    size_t len_off = blk_cnt * 64 - 8;
    for (int k = 0; k < 8; ++k) tail[len_off + (size_t)k] = (uint8_t)(bit_len >> (56 - 8 * k));
    sha256_compress(st, tail);
    if (blk_cnt == 2) sha256_compress(st, tail + 64);
    for (int k = 0; k < 8; ++k) {
        out[k*4+0] = (uint8_t)(st[k] >> 24);
        out[k*4+1] = (uint8_t)(st[k] >> 16);
        out[k*4+2] = (uint8_t)(st[k] >> 8);
        out[k*4+3] = (uint8_t)(st[k]);
    }
}

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t kpad[64];
    memset(kpad, 0, 64);
    if (klen > 64) sha256_buf(key, klen, kpad);
    else memcpy(kpad, key, klen);
    uint8_t ibuf[64 + 256];
    uint8_t obuf[64 + 32];
    if (mlen > 256) mlen = 256;
    for (int i = 0; i < 64; ++i) { ibuf[i] = kpad[i] ^ 0x36u; obuf[i] = kpad[i] ^ 0x5cu; }
    memcpy(ibuf + 64, msg, mlen);
    sha256_buf(ibuf, 64 + mlen, obuf + 64);
    sha256_buf(obuf, 96, out);
}

static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}
'''


def verify_infra_and_medical_harnesses() -> Dict[str, Any]:
    """Compile and execute all 5 live ARM64 `-O2 -Wall -Wextra -Werror` safety harnesses."""
    results: Dict[str, Any] = {}

    # 1. SCADA Modbus + DNP3 Secure Auth + IEC 61850 GOOSE Replay Guard
    h1_c = f'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
{_SHA256_HMAC_C}

static int modbus_filter(uint8_t fc, int from_trusted_zone) {{
    if (fc >= 0x01u && fc <= 0x04u) return 0; /* read-only telemetry allowed */
    if (!from_trusted_zone && (fc == 0x05u || fc == 0x06u || fc == 0x0Fu || fc == 0x10u)) return -1;
    return from_trusted_zone ? 0 : -1;
}}

static int dnp3_sa_verify(const uint8_t *key, size_t klen, const uint8_t *pdu, size_t len, const uint8_t tag[16]) {{
    uint8_t calc[32];
    hmac_sha256(key, klen, pdu, len, calc);
    return ct_memeq(calc, tag, 16) ? 0 : -13;
}}

typedef struct {{ uint32_t last_st; uint32_t last_sq; int init; }} goose_state_t;

static int iec61850_goose_accept(goose_state_t *g, uint32_t st_num, uint32_t sq_num) {{
    if (!g->init) {{ g->init = 1; g->last_st = st_num; g->last_sq = sq_num; return 0; }}
    if (st_num < g->last_st) return -71;
    if (st_num == g->last_st && sq_num <= g->last_sq) return -71;
    g->last_st = st_num; g->last_sq = sq_num;
    return 0;
}}

int main(void) {{
    const uint8_t key[17] = "JANUS-DNP3-SA-K1";
    const uint8_t pdu[8] = {{0x05,0x64,0x0A,0xC4,0x01,0x00,0x02,0x00}};
    uint8_t valid_tag[32], bad_tag[16];
    hmac_sha256(key, 16, pdu, 8, valid_tag);
    memcpy(bad_tag, valid_tag, 16); bad_tag[0] ^= 0xFFu;

    int mb_read_ok = modbus_filter(0x03u, 0);
    int mb_coil_deny = modbus_filter(0x05u, 0);
    int mb_reg_deny = modbus_filter(0x06u, 0);
    int dnp3_ok = dnp3_sa_verify(key, 16, pdu, 8, valid_tag);
    int dnp3_spoof = dnp3_sa_verify(key, 16, pdu, 8, bad_tag);

    goose_state_t gs = {{0, 0, 0}};
    int g1 = iec61850_goose_accept(&gs, 10u, 1u);
    int g2 = iec61850_goose_accept(&gs, 10u, 2u);
    int g_replay = iec61850_goose_accept(&gs, 10u, 2u);
    int g_stale = iec61850_goose_accept(&gs, 9u, 99u);

    int ok = (mb_read_ok == 0 && mb_coil_deny == -1 && mb_reg_deny == -1 &&
              dnp3_ok == 0 && dnp3_spoof == -13 &&
              g1 == 0 && g2 == 0 && g_replay == -71 && g_stale == -71);
    printf("{{\\"passed\\":%s,\\"mb_read\\":%d,\\"mb_coil_deny\\":%d,\\"mb_reg_deny\\":%d,"
           "\\"dnp3_ok\\":%d,\\"dnp3_spoof\\":%d,\\"goose_ok\\":%d,\\"goose_replay\\":%d}}\\n",
           ok ? "true" : "false", mb_read_ok, mb_coil_deny, mb_reg_deny,
           dnp3_ok, dnp3_spoof, g2, g_replay);
    return ok ? 0 : 1;
}}
'''
    results["scada_modbus_dnp3_iec61850"] = json.loads(
        _compile_and_run_arm64(h1_c, "scada_modbus_dnp3_iec61850").strip()
    )

    # 2. Automotive CAN-FD & Marine NMEA 2000 PGN Guard
    h2_c = f'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
{_SHA256_HMAC_C}

typedef struct {{ uint32_t err_burst; uint32_t err_limit; }} can_guard_t;

static int canfd_nmea_check(
    can_guard_t *g, uint32_t arb_id, int is_error_frame,
    const uint8_t *payload, size_t plen, const uint8_t mac[8], const uint8_t key[16]
) {{
    if (is_error_frame) {{
        g->err_burst++;
        if (g->err_burst > g->err_limit) return -1; /* block bus-off flood */
        return 0;
    }}
    /* Allowlist: 0x120 powertrain, 0x080 brake (requires valid MAC), NMEA2000 PGN 129025 (0x1F801) */
    int allowed = (arb_id == 0x120u || arb_id == 0x080u || arb_id == 129025u);
    if (!allowed) return -13;
    uint8_t msg[72];
    if (plen > 64) return -22;
    msg[0] = (uint8_t)(arb_id >> 24); msg[1] = (uint8_t)(arb_id >> 16);
    msg[2] = (uint8_t)(arb_id >> 8);  msg[3] = (uint8_t)arb_id;
    memcpy(msg + 4, payload, plen);
    uint8_t calc[32];
    hmac_sha256(key, 16, msg, 4 + plen, calc);
    if (!ct_memeq(calc, mac, 8)) return -13;
    return 0;
}}

static void sign_frame(uint32_t id, const uint8_t *p, size_t n, const uint8_t key[16], uint8_t mac[8]) {{
    uint8_t msg[72];
    msg[0]=(uint8_t)(id>>24); msg[1]=(uint8_t)(id>>16); msg[2]=(uint8_t)(id>>8); msg[3]=(uint8_t)id;
    memcpy(msg + 4, p, n);
    uint8_t calc[32];
    hmac_sha256(key, 16, msg, 4 + n, calc);
    memcpy(mac, calc, 8);
}}

int main(void) {{
    const uint8_t key[17] = "JANUS-CANFD-KEY!";
    const uint8_t pwr[8] = {{0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88}};
    uint8_t mac_pwr[8], mac_gps[8], mac_bad[8];
    sign_frame(0x120u, pwr, 8, key, mac_pwr);
    sign_frame(129025u, pwr, 8, key, mac_gps);
    memcpy(mac_bad, mac_pwr, 8); mac_bad[3] ^= 0x5Au;

    can_guard_t cg = {{0u, 3u}};
    int rc_pwr = canfd_nmea_check(&cg, 0x120u, 0, pwr, 8, mac_pwr, key);
    int rc_gps = canfd_nmea_check(&cg, 129025u, 0, pwr, 8, mac_gps, key);
    int rc_spoof_brake = canfd_nmea_check(&cg, 0x080u, 0, pwr, 8, mac_bad, key);
    int rc_flood = 0;
    for (int i = 0; i < 5; ++i) rc_flood = canfd_nmea_check(&cg, 0u, 1, pwr, 0, mac_bad, key);

    int ok = (rc_pwr == 0 && rc_gps == 0 && rc_spoof_brake == -13 && rc_flood == -1);
    printf("{{\\"passed\\":%s,\\"powertrain_ok\\":%d,\\"nmea_gps_ok\\":%d,"
           "\\"spoof_brake\\":%d,\\"busoff_flood\\":%d}}\\n",
           ok ? "true" : "false", rc_pwr, rc_gps, rc_spoof_brake, rc_flood);
    return ok ? 0 : 1;
}}
'''
    results["automotive_canfd_nmea2000_guard"] = json.loads(
        _compile_and_run_arm64(h2_c, "automotive_canfd_nmea2000_guard").strip()
    )

    # 3. Rail ETCS Eurobalise / Euroradio Telegram Validator
    h3_c = r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>

static uint32_t ieee_crc32(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= buf[i];
        for (int b = 0; b < 8; ++b) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
    }
    return ~crc;
}

typedef struct {
    uint32_t balise_id;
    uint32_t seq_nonce;
    uint16_t v_max_kmh;
    uint16_t ma_dist_m;
    uint32_t crc32;
} etcs_telegram_t;

typedef struct { uint32_t last_nonce; uint16_t eb_ceiling_kmh; } etcs_ctx_t;

static int etcs_validate(etcs_ctx_t *ctx, const etcs_telegram_t *tg) {
    uint32_t calc = ieee_crc32((const uint8_t *)tg, sizeof(etcs_telegram_t) - sizeof(uint32_t));
    if (calc != tg->crc32) return -74; /* -EBADMSG */
    if (tg->seq_nonce <= ctx->last_nonce) return -71; /* -EPROTO replay */
    if (tg->v_max_kmh > ctx->eb_ceiling_kmh) return -22; /* -EINVAL overspeed MA */
    ctx->last_nonce = tg->seq_nonce;
    return 0;
}

int main(void) {
    etcs_ctx_t ctx = {100u, 300u};
    etcs_telegram_t good = {0x123456u, 101u, 220u, 4500u, 0u};
    good.crc32 = ieee_crc32((const uint8_t *)&good, sizeof(good) - 4u);

    etcs_telegram_t bad_crc = good; bad_crc.seq_nonce = 102u; bad_crc.crc32 ^= 0x01u;
    etcs_telegram_t replay = good;
    etcs_telegram_t overspeed = {0x123456u, 103u, 420u, 4500u, 0u};
    overspeed.crc32 = ieee_crc32((const uint8_t *)&overspeed, sizeof(overspeed) - 4u);

    int rc_ok = etcs_validate(&ctx, &good);
    int rc_crc = etcs_validate(&ctx, &bad_crc);
    int rc_rep = etcs_validate(&ctx, &replay);
    int rc_spd = etcs_validate(&ctx, &overspeed);

    int ok = (rc_ok == 0 && rc_crc == -74 && rc_rep == -71 && rc_spd == -22);
    printf("{\"passed\":%s,\"valid_ma\":%d,\"bad_crc\":%d,\"replay\":%d,\"overspeed\":%d}\n",
           ok ? "true" : "false", rc_ok, rc_crc, rc_rep, rc_spd);
    return ok ? 0 : 1;
}
'''
    results["rail_etcs_telegram_validator"] = json.loads(
        _compile_and_run_arm64(h3_c, "rail_etcs_telegram_validator").strip()
    )

    # 4. Medical DICOM / HL7 v2 / Infusion Pump Dose-Ceiling Gateway
    h4_c = r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int dicom_validate(const char *ae_title, const char *sop_path) {
    if (!ae_title || !sop_path) return -13;
    if (strcmp(ae_title, "JANUS_PACS_01") != 0) return -13;
    if (strstr(sop_path, "..") != NULL || sop_path[0] == '/') return -13;
    return 0;
}

typedef struct {
    uint64_t canary_lo;
    char seg_buf[64];
    uint64_t canary_hi;
} hl7_frame_t;

static int hl7_copy_segment(hl7_frame_t *f, const char *src, size_t len) {
    if (!f || !src || len == 0 || len >= sizeof(f->seg_buf)) return -22;
    if (len < 4 || memcmp(src, "MSH|", 4) != 0) return -22;
    memcpy(f->seg_buf, src, len);
    f->seg_buf[len] = '\0';
    return 0;
}

/* Infusion rate in tenths of mL/h (e.g. 50 = 5.0 mL/h, hard ceiling 250 = 25.0 mL/h) */
static int infusion_dose_check(uint32_t rate_tenths_ml_h, uint32_t hard_max_tenths) {
    if (rate_tenths_ml_h == 0u || rate_tenths_ml_h > hard_max_tenths) return -22;
    return 0;
}

int main(void) {
    int dc_ok = dicom_validate("JANUS_PACS_01", "study_2026/series_01.dcm");
    int dc_trav = dicom_validate("JANUS_PACS_01", "../etc/passwd");
    int dc_ae = dicom_validate("ROGUE_SCU", "study_2026/series_01.dcm");

    hl7_frame_t hf;
    hf.canary_lo = 0xCAFEBABE12345678ULL;
    hf.canary_hi = 0xDEADBEEF87654321ULL;
    memset(hf.seg_buf, 0, sizeof(hf.seg_buf));

    const char *good_hl7 = "MSH|^~\\&|PUMP|WARD|EHR|HOSP|2026||ORU^R01|1|P|2.5";
    char big_hl7[128];
    memset(big_hl7, 'A', sizeof(big_hl7));
    memcpy(big_hl7, "MSH|", 4);

    int hl7_ok = hl7_copy_segment(&hf, good_hl7, strlen(good_hl7));
    int hl7_ovf = hl7_copy_segment(&hf, big_hl7, sizeof(big_hl7));
    int canaries_intact = (hf.canary_lo == 0xCAFEBABE12345678ULL && hf.canary_hi == 0xDEADBEEF87654321ULL);

    int dose_ok = infusion_dose_check(50u, 250u);     /* 5.0 mL/h <= 25.0 mL/h */
    int dose_lethal = infusion_dose_check(5000u, 250u); /* 500.0 mL/h rejected */

    int ok = (dc_ok == 0 && dc_trav == -13 && dc_ae == -13 &&
              hl7_ok == 0 && hl7_ovf == -22 && canaries_intact &&
              dose_ok == 0 && dose_lethal == -22);
    printf("{\"passed\":%s,\"dicom_ok\":%d,\"dicom_trav\":%d,\"dicom_ae\":%d,"
           "\"hl7_ok\":%d,\"hl7_ovf\":%d,\"canaries_intact\":%s,"
           "\"dose_5mlh\":%d,\"dose_500mlh_reject\":%d}\n",
           ok ? "true" : "false", dc_ok, dc_trav, dc_ae,
           hl7_ok, hl7_ovf, canaries_intact ? "true" : "false",
           dose_ok, dose_lethal);
    return ok ? 0 : 1;
}
'''
    results["medical_dicom_hl7_infusion_gateway"] = json.loads(
        _compile_and_run_arm64(h4_c, "medical_dicom_hl7_infusion_gateway").strip()
    )

    # 5. Live IEC 61131-3 Safety Interlock on ARM64 + UEFI Subsystem=11 RWX Mutation Check
    plc_c = lift_plc_iec61131_to_c(build_sample_plc_iec61131(), prefix="plc_live")
    h5_c = f'''#include <stdio.h>
{plc_c}

int main(void) {{
    plc_live_plc_io_t norm = {{0}}, over = {{0}}, estop = {{0}};
    norm.e_stop = 0;  norm.pressure = 60;  norm.max_pressure = 100; norm.start_cmd = 1;
    over.e_stop = 0;  over.pressure = 150; over.max_pressure = 100; over.start_cmd = 1;
    estop.e_stop = 1; estop.pressure = 40; estop.max_pressure = 100; estop.start_cmd = 1;

    plc_live_plc_scan_cycle(&norm);
    plc_live_plc_scan_cycle(&over);
    plc_live_plc_scan_cycle(&estop);

    int ok = (norm.valve_open == 1 && norm.alarm_out == 0 && norm.pressure_margin == 40 &&
              over.valve_open == 0 && over.alarm_out == 1 && over.overpressure == 1 &&
              estop.valve_open == 0 && estop.alarm_out == 1 && estop.safe_ok == 0);
    printf("{{\\"passed\\":%s,\\"normal_valve\\":%d,\\"normal_alarm\\":%d,"
           "\\"over_valve\\":%d,\\"over_alarm\\":%d,"
           "\\"estop_valve\\":%d,\\"estop_alarm\\":%d}}\\n",
           ok ? "true" : "false",
           norm.valve_open, norm.alarm_out,
           over.valve_open, over.alarm_out,
           estop.valve_open, estop.alarm_out);
    return ok ? 0 : 1;
}}
'''
    h5_res = json.loads(_compile_and_run_arm64(h5_c, "plc_iec61131_safety_interlock_live").strip())
    # Also verify UEFI Subsystem=11 RWX mutation rejection
    uefi_rwx_rejected = False
    with tempfile.TemporaryDirectory(prefix="janus_h5_uefi_") as td:
        tc_drv = parse_tricore_elf(build_sample_tricore_ecu_elf(), name="h5_tc")
        uefi_aud = build_infra_medical_target(tc_drv, "uefi_dxe_option_rom", out_dir=Path(td))
        if uefi_aud.valid and uefi_aud.metadata.get("subsystem") == 11:
            mut_path = Path(td) / "mut_rwx.efi"
            ba = bytearray(Path(uefi_aud.path).read_bytes())
            pe_m = pefile.PE(data=bytes(ba), fast_load=True)
            sec0_ch_off = pe_m.sections[0].get_file_offset() + 36
            cur_ch = struct.unpack_from("<I", ba, sec0_ch_off)[0]
            struct.pack_into("<I", ba, sec0_ch_off, cur_ch | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
            mut_path.write_bytes(bytes(ba))
            mut_aud = audit_uefi_dxe_option_rom(mut_path)
            uefi_rwx_rejected = (not mut_aud.valid) and (not mut_aud.wx_clean)
    h5_res["uefi_subsys11_rwx_mutation_rejected"] = uefi_rwx_rejected
    h5_res["passed"] = bool(h5_res["passed"] and uefi_rwx_rejected)
    results["plc_iec61131_safety_interlock_live"] = h5_res

    all_h_ok = all(v.get("passed") for v in results.values())
    return {"all_passed": all_h_ok, "harnesses": results}


# ============================================================================
# Unified End-to-End Verifier (`verify_infra_medical_and_preboot`)
# ============================================================================

def verify_infra_medical_and_preboot() -> Dict[str, Any]:
    """Run complete Pass 23 verification across 2 ISAs, PLC IL, 6 targets, 5 harnesses & 6 controls."""
    # 1. Differential & Semantic Certifiers (8/8 + mutation control each)
    tc_cert = certify_tricore_semantics()
    msp_cert = certify_msp430_semantics()
    tc_cert_ok = (tc_cert.cases_tested == 8 and tc_cert.cases_passed == 8 and tc_cert.cases_failed == 0 and tc_cert.mutation_caught)
    msp_cert_ok = (msp_cert.cases_tested == 8 and msp_cert.cases_passed == 8 and msp_cert.cases_failed == 0 and msp_cert.mutation_caught)

    # 2. Live ARM64 Samples (TriCore ECU + MSP430 Infusion Pump)
    tc_raw = build_sample_tricore_ecu_elf(mutate_break_io=False)
    tc_drv = parse_tricore_elf(tc_raw, name="sample_tricore_ecu.elf")
    tc_lift = lift_tricore_driver(tc_drv, prefix="tc_ecu", strict=True)
    tc_exp = expected_tricore_ecu_frame()
    tc_pres = _run_tricore_arm64(tc_lift, card_present=True)
    tc_abs = _run_tricore_arm64(tc_lift, card_present=False)
    tc_mut_drv = parse_tricore_elf(build_sample_tricore_ecu_elf(mutate_break_io=True), name="sample_tricore_mut.elf")
    tc_mut_arm = _run_tricore_arm64(lift_tricore_driver(tc_mut_drv, prefix="tc_mut", strict=True), card_present=True)

    tc_sample_ok = (
        len(tc_lift.unsupported) == 0
        and tc_pres["fault"] == 0 and tc_pres["bus_faults"] == 0 and tc_pres["bus_traps"] == 0
        and tc_pres["ret"] == 60 and tc_pres["init_regs_match"] and tc_pres["tx_kicked"]
        and tc_pres["tx_frame_raw"] == tc_exp and SENTINEL_TRICORE_ECU in tc_pres["tx_frame_raw"]
        and tc_abs["ret"] == -19 and tc_abs["tx_count"] == 0
        and (not tc_mut_arm["tx_kicked"]) and tc_mut_arm["tx_count"] == 0
    )

    msp_raw = build_sample_msp430_pump_elf(mutate_break_io=False)
    msp_drv = parse_msp430_elf(msp_raw, name="sample_msp430_pump.elf")
    msp_lift = lift_msp430_driver(msp_drv, prefix="msp_pump", strict=True)
    msp_exp = expected_msp430_pump_frame()
    msp_pres = _run_msp430_arm64(msp_lift, card_present=True)
    msp_abs = _run_msp430_arm64(msp_lift, card_present=False)
    msp_mut_drv = parse_msp430_elf(build_sample_msp430_pump_elf(mutate_break_io=True), name="sample_msp430_mut.elf")
    msp_mut_arm = _run_msp430_arm64(lift_msp430_driver(msp_mut_drv, prefix="msp_mut", strict=True), card_present=True)

    msp_sample_ok = (
        len(msp_lift.unsupported) == 0
        and msp_pres["fault"] == 0 and msp_pres["bus_faults"] == 0 and msp_pres["bus_traps"] == 0
        and msp_pres["ret"] == 60 and msp_pres["init_regs_match"] and msp_pres["tx_kicked"]
        and msp_pres["tx_frame_raw"] == msp_exp and SENTINEL_MSP430_PUMP in msp_pres["tx_frame_raw"]
        and msp_abs["ret"] == -19 and msp_abs["tx_count"] == 0
        and (not msp_mut_arm["tx_kicked"]) and msp_mut_arm["tx_count"] == 0
    )

    # 3. All 6 Infrastructure, Medical, Pre-Boot & Peripheral Targets + Live ARM64 Roundtrips
    mod_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)
    mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_ne2k")
    mod_mut_drv = load_driver_bytes(build_modern_arm64_unix_ne2000_drv(mutate_break_io=True), name="modern_arm64_mut")
    exp_mod = expected_modern_arm64_arp_frame()

    plc_raw = build_sample_plc_iec61131()
    plc_drv = parse_plc_iec61131(plc_raw, name="boiler_interlock.il")

    target_reports: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="janus_pass23_targets_") as td:
        od = Path(td)

        # 3a. tricore_ecu_elf (Native ARM64 -> TriCore + Live Roundtrip!)
        aud_tc = build_infra_medical_target(mod_drv, "tricore_ecu_elf", out_dir=od / "tricore")
        rt_tc_drv = parse_tricore_elf(Path(aud_tc.path).read_bytes(), name="rt_tc.elf")
        rt_tc_lift = lift_tricore_driver(rt_tc_drv, prefix="rt_tc", strict=True)
        rt_tc_pres = _run_tricore_arm64(rt_tc_lift, card_present=True)
        rt_tc_abs = _run_tricore_arm64(rt_tc_lift, card_present=False)
        aud_tc_mut = build_tricore_ecu_target(mod_mut_drv, out_dir=od / "tricore_mut")
        rt_tc_mut = _run_tricore_arm64(
            lift_tricore_driver(parse_tricore_elf(Path(aud_tc_mut.path).read_bytes()), prefix="rt_tc_m"),
            card_present=True,
        )
        tc_rt_ok = (
            aud_tc.valid and aud_tc.native_tricore_recompiled
            and rt_tc_pres["fault"] == 0 and rt_tc_pres["bus_faults"] == 0
            and rt_tc_pres["ret"] == 60 and rt_tc_pres["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in rt_tc_pres["tx_frame_raw"]
            and rt_tc_abs["ret_u32"] == 0xFFFF and rt_tc_abs["tx_count"] == 0
            and rt_tc_mut["tx_count"] == 0
        )
        target_reports["tricore_ecu_elf"] = {
            "passed": tc_rt_ok,
            "size_bytes": aud_tc.size_bytes,
            "wx_clean": aud_tc.wx_clean,
            "native_tricore_recompiled": aud_tc.native_tricore_recompiled,
            "bit_exact_roundtrip": rt_tc_pres["tx_frame_raw"] == exp_mod,
            "absent_ret_u32": rt_tc_abs["ret_u32"],
            "mutated_tx_count": rt_tc_mut["tx_count"],
        }

        # 3b. msp430_pump_elf (Native ARM64 -> MSP430 + Live Roundtrip!)
        aud_msp = build_infra_medical_target(mod_drv, "msp430_pump_elf", out_dir=od / "msp430")
        rt_msp_drv = parse_msp430_elf(Path(aud_msp.path).read_bytes(), name="rt_msp.elf")
        rt_msp_lift = lift_msp430_driver(rt_msp_drv, prefix="rt_msp", strict=True)
        rt_msp_pres = _run_msp430_arm64(rt_msp_lift, card_present=True)
        rt_msp_abs = _run_msp430_arm64(rt_msp_lift, card_present=False)
        aud_msp_mut = build_msp430_pump_target(mod_mut_drv, out_dir=od / "msp430_mut")
        rt_msp_mut = _run_msp430_arm64(
            lift_msp430_driver(parse_msp430_elf(Path(aud_msp_mut.path).read_bytes()), prefix="rt_msp_m"),
            card_present=True,
        )
        msp_rt_ok = (
            aud_msp.valid and aud_msp.native_msp430_recompiled
            and rt_msp_pres["fault"] == 0 and rt_msp_pres["bus_faults"] == 0
            and rt_msp_pres["ret"] == 60 and rt_msp_pres["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in rt_msp_pres["tx_frame_raw"]
            and rt_msp_abs["r12"] == 0xFFFF and rt_msp_abs["tx_count"] == 0
            and rt_msp_mut["tx_count"] == 0
        )
        target_reports["msp430_pump_elf"] = {
            "passed": msp_rt_ok,
            "size_bytes": aud_msp.size_bytes,
            "wx_clean": aud_msp.wx_clean,
            "native_msp430_recompiled": aud_msp.native_msp430_recompiled,
            "bit_exact_roundtrip": rt_msp_pres["tx_frame_raw"] == exp_mod,
            "absent_r12": rt_msp_abs["r12"],
            "mutated_tx_count": rt_msp_mut["tx_count"],
        }

        # 3c. plc_iec61131_wasm
        aud_plc = build_infra_medical_target(plc_drv, "plc_iec61131_wasm", out_dir=od / "plc")
        target_reports["plc_iec61131_wasm"] = {
            "passed": aud_plc.valid,
            "size_bytes": aud_plc.size_bytes,
            "wx_clean": aud_plc.wx_clean,
            "exports": aud_plc.exported_symbols,
            "live_wasm_states": aud_plc.metadata.get("live_wasm_states"),
        }

        # 3d. uefi_dxe_option_rom (wrapping TriCore lifted ECU driver!)
        aud_uefi = build_infra_medical_target(tc_drv, "uefi_dxe_option_rom", out_dir=od / "uefi")
        target_reports["uefi_dxe_option_rom"] = {
            "passed": aud_uefi.valid,
            "size_bytes": aud_uefi.size_bytes,
            "wx_clean": aud_uefi.wx_clean,
            "metadata": aud_uefi.metadata,
            "exports": aud_uefi.exported_symbols,
        }

        # 3e. openbmc_ast_fit (wrapping MSP430 lifted pump driver!)
        aud_bmc = build_infra_medical_target(msp_drv, "openbmc_ast_fit", out_dir=od / "openbmc")
        target_reports["openbmc_ast_fit"] = {
            "passed": aud_bmc.valid,
            "size_bytes": aud_bmc.size_bytes,
            "wx_clean": aud_bmc.wx_clean,
            "metadata": aud_bmc.metadata,
        }

        # 3f. peripheral_twain_uvc_bridge (wrapping TriCore lifted driver + live ctypes)
        aud_periph = build_infra_medical_target(tc_drv, "peripheral_twain_uvc_bridge", out_dir=od / "periph")
        target_reports["peripheral_twain_uvc_bridge"] = {
            "passed": aud_periph.valid,
            "size_bytes": aud_periph.size_bytes,
            "wx_clean": aud_periph.wx_clean,
            "exports": aud_periph.exported_symbols,
            "live_ctypes_verified": aud_periph.metadata.get("live_ctypes_verified"),
        }

        # 4. 4/4 Parser & W^X Mutation Controls (+ 2 strict opcode controls)
        tricore_bad_em = False
        try:
            ba = bytearray(tc_raw)
            struct.pack_into("<H", ba, 18, 0x0003)  # corrupt e_machine != 44
            parse_tricore_elf(bytes(ba))
        except ValueError:
            tricore_bad_em = True

        msp430_bad_em = False
        try:
            ba = bytearray(msp_raw)
            struct.pack_into("<H", ba, 18, 0x0003)  # corrupt e_machine != 105
            parse_msp430_elf(bytes(ba))
        except ValueError:
            msp430_bad_em = True

        uefi_rwx_section = False
        ba_u = bytearray(Path(aud_uefi.path).read_bytes())
        pe_u = pefile.PE(data=bytes(ba_u), fast_load=True)
        ch_off = pe_u.sections[0].get_file_offset() + 36
        orig_ch = struct.unpack_from("<I", ba_u, ch_off)[0]
        struct.pack_into("<I", ba_u, ch_off, orig_ch | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        mut_uefi_p = od / "uefi_mut_rwx.efi"
        mut_uefi_p.write_bytes(bytes(ba_u))
        aud_u_mut = audit_uefi_dxe_option_rom(mut_uefi_p)
        uefi_rwx_section = (not aud_u_mut.valid) and (not aud_u_mut.wx_clean)

        openbmc_bad_sha256 = False
        try:
            ba_b = bytearray(Path(aud_bmc.path).read_bytes())
            # Flip 1 byte in the embedded ARM32 payload near the middle of the FIT
            parsed_ok = parse_openbmc_fit(bytes(ba_b))
            needle = bytes(parsed_ok.image[:16])
            idx = ba_b.find(needle)
            assert idx > 40
            ba_b[idx] ^= 0xFF
            parse_openbmc_fit(bytes(ba_b))
        except ValueError:
            openbmc_bad_sha256 = True

        strict_tricore_caught = False
        try:
            bad_tc = parse_tricore_elf(package_tricore_elf(b"\xFF\xFF\xFF\xFF"))
            lift_tricore_driver(bad_tc, strict=True)
        except UnsupportedInstructionError:
            strict_tricore_caught = True

        strict_msp430_caught = False
        try:
            bad_msp = parse_msp430_elf(package_msp430_elf(b"\x00\x00"))
            lift_msp430_driver(bad_msp, strict=True)
        except UnsupportedInstructionError:
            strict_msp430_caught = True

    # 5. 5 Live ARM64 Harnesses
    harness_report = verify_infra_and_medical_harnesses()

    targets_ok = all(v["passed"] for v in target_reports.values())
    controls_ok = (
        tricore_bad_em and msp430_bad_em and uefi_rwx_section and openbmc_bad_sha256
        and strict_tricore_caught and strict_msp430_caught
    )
    all_passed = bool(
        tc_cert_ok and msp_cert_ok
        and tc_sample_ok and msp_sample_ok
        and targets_ok and harness_report["all_passed"] and controls_ok
    )

    return {
        "all_passed": all_passed,
        "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
        "certifiers": {
            "tricore": {"passed": tc_cert_ok, **asdict(tc_cert)},
            "msp430": {"passed": msp_cert_ok, **asdict(msp_cert)},
        },
        "samples": {
            "tricore_ecu_elf": {
                "passed": tc_sample_ok,
                "size_bytes": len(tc_raw),
                "blocks_lifted": tc_lift.block_count,
                "insns_lifted": tc_lift.insn_count,
                "arm64_ret": tc_pres["ret"],
                "arm64_faults": tc_pres["fault"] + tc_pres["bus_faults"],
                "sentinel_verified": SENTINEL_TRICORE_ECU in tc_pres["tx_frame_raw"],
                "absent_ret": tc_abs["ret"],
                "mutated_tx_count": tc_mut_arm["tx_count"],
            },
            "msp430_pump_elf": {
                "passed": msp_sample_ok,
                "size_bytes": len(msp_raw),
                "blocks_lifted": msp_lift.block_count,
                "insns_lifted": msp_lift.insn_count,
                "arm64_ret": msp_pres["ret"],
                "arm64_faults": msp_pres["fault"] + msp_pres["bus_faults"],
                "sentinel_verified": SENTINEL_MSP430_PUMP in msp_pres["tx_frame_raw"],
                "absent_ret": msp_abs["ret"],
                "mutated_tx_count": msp_mut_arm["tx_count"],
            },
        },
        "plc_iec61131": {
            "fmt": plc_drv.fmt,
            "arch": plc_drv.arch,
            "il_insns": getattr(plc_drv, "plc_insn_count", 0),
        },
        "targets": target_reports,
        "harnesses": harness_report["harnesses"],
        "mutation_controls": {
            "passed": controls_ok,
            "tricore_bad_em": tricore_bad_em,
            "msp430_bad_em": msp430_bad_em,
            "uefi_rwx_section": uefi_rwx_section,
            "openbmc_bad_sha256": openbmc_bad_sha256,
            "strict_tricore_unknown_opcode": strict_tricore_caught,
            "strict_msp430_unknown_opcode": strict_msp430_caught,
        },
    }


__all__ = [
    # ISA #31: Infineon TriCore
    "EM_TRICORE",
    "TRICORE_RET_SENTINEL",
    "TRICORE_SP_INIT",
    "SENTINEL_TRICORE_ECU",
    "TRICORE_RUNTIME_C",
    "DecodedTriCoreInsn",
    "decode_tricore_insn",
    "discover_tricore_blocks",
    "lift_tricore_driver",
    "TriCoreAsm",
    "TriCoreRefCPU",
    "package_tricore_elf",
    "parse_tricore_elf",
    "expected_tricore_ecu_frame",
    "build_sample_tricore_ecu_elf",
    "certify_tricore_semantics",
    "TriCoreTargetAudit",
    "build_tricore_ecu_target",
    # ISA #32: TI MSP430
    "EM_MSP430",
    "MSP430_RET_SENTINEL",
    "MSP430_SP_INIT",
    "SENTINEL_MSP430_PUMP",
    "MSP430_RUNTIME_C",
    "DecodedMsp430Insn",
    "decode_msp430_insn",
    "discover_msp430_blocks",
    "lift_msp430_driver",
    "Msp430Asm",
    "Msp430RefCPU",
    "package_msp430_elf",
    "parse_msp430_elf",
    "expected_msp430_pump_frame",
    "build_sample_msp430_pump_elf",
    "certify_msp430_semantics",
    "Msp430TargetAudit",
    "build_msp430_pump_target",
    # IEC 61131-3 PLC IL Lifter
    "PLC_IEC61131_HEADER",
    "build_sample_plc_iec61131",
    "parse_plc_iec61131",
    "lift_plc_iec61131_to_c",
    # 6 Targets, OpenBMC FIT & UEFI Auditors
    "INFRA_MEDICAL_TARGETS",
    "InfraMedicalAudit",
    "audit_uefi_dxe_option_rom",
    "parse_openbmc_fit",
    "build_infra_medical_target",
    # 5 Live Harnesses & Unified Verifier
    "verify_infra_and_medical_harnesses",
    "verify_infra_medical_and_preboot",
]


if __name__ == "__main__":
    summary = verify_infra_medical_and_preboot()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
