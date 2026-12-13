"""Clean-room Modern ARM64 <-> 1975 Research Unix V7 DEC PDP-11 (`0407` `a.out`)
Reversible Transcompiler, Bidirectional Verifier, and 8-Case Differential Certifier
for JANUS-AOT.

Implements full bidirectional driver transcompilation spanning 51 years of Unix
hardware history (1975 Research Unix V7 DEC PDP-11 UNIBUS <-> modern ARM64 Linux,
FreeBSD, macOS/Apple Silicon, and Windows 11), 100% clean-room Apache-2.0, 100%
Rosetta-free, with ZERO external PDP-11 toolchains:

  1. Modern ARM64 Unix/Linux/macOS Hardware Driver:
     - `build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)` compiles
       freestanding C with LLVM `clang -target aarch64-unknown-linux-gnu -O2`
       into a genuine ELF64 AArch64 relocatable driver driving DP8390 registers
       `mmio[0x00..0x0F]` (base passed in `x0`), probing presence (`mmio[7] == 0xFF`),
       and transmitting a 60-byte Ethernet ARP frame carrying
       `JANUS-MODERN-TO-PDP11V7!` (MAC `52:54:00:64:11:75`; `0x26 -> 0x21` STOP
       when `mutate_break_io=True`).
  2. Genuine AArch64 -> Native DEC PDP-11 Machine-Code Recompiler:
     - `build_pdp11_unix_v7_target(source, out_dir=".", opt_level="-O2")`
       decodes compiled AArch64 machine code via Capstone `CS_ARCH_ARM64`,
       embeds the driver's `.rodata`/`.data` sections, translates each AArch64
       instruction directly into native 16-bit DEC PDP-11 machine code
       (`ADD`/`ADC`/`SUB`/`SBC`/`BIC`/`BIS`/`XOR`/`CMP`/`MOV`/`MOVB`/`ASR`/
       `ASL`/`ROR`/`ROL`/`JSR`/`RTS`) using a compact 32-bit virtual register
       file in PDP-11 RAM with `x0` mapped to UNIBUS `0xE300` (`0161400` octal),
       assembles via `lift_pdp11.assemble_pdp11`, and packages as an authentic
       1975 Research Unix V7 `0407` `a.out` binary (`Pdp11Audit`).
  3. Full 4-Leg Bidirectional Reversibility Proof
     (`verify_modern_pdp11_unix_reversibility`) & 8-Case Differential Certifier
     (`certify_pdp11_semantics`):
     - Leg 1 (Forward Modern ARM64 -> 1975 Unix V7 PDP-11 `a.out`): executed on
       independent pure-Python `run_pdp11_cpu` with UNIBUS `0xE300..0xE30F`
       DP8390 model + absent-card negative control + source-level mutation control.
     - Leg 2 (Round-Trip Return: Emitted 1975 PDP-11 `a.out` -> Modern ARM64):
       reloaded via `formats.load_driver_bytes`, lifted strictly via
       `lift_pdp11_driver(..., strict=True)`, compiled with `-Wall -Wextra -Werror`,
       executed natively on Apple Silicon ARM64 verifying bit-exact 60-byte
       `JANUS-MODERN-TO-PDP11V7!` frame + absent-card guard.
     - Leg 3 (Reverse: Authentic 1975 Unix V7 PDP-11 `a.out` -> Modern ARM64 +
       Linux 6.x ARM64 `.ko` + FreeBSD ARM64 `.ko` + Windows 11 ARM64 `.sys`):
       strict lift, live Apple Silicon execution bit-exact vs `run_pdp11_cpu`
       (`JANUS-UNIX-V7-PDP11-1975!`), plus W^X-clean modern OS kernel packages.
     - Leg 4 (PDP-11 Semantic/Differential Certifier `certify_pdp11_semantics`):
       8 differential cases comparing `run_pdp11_cpu` vs compiled ARM64 lifted C
       plus assertion-guarded mutation control.

Clean-room Apache-2.0 implementation.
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
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import capstone
from capstone import arm64_const as A64

from .certifier import RiscCertReport, _machine_guard, _semantic_report, mutation_detected
from .formats import (
    LoadedDriver,
    _looks_like_pdp11_aout,
    load_driver_bytes,
)
from .lift_arm64 import lift_arm64_driver
from .lift_pdp11 import (
    PDP11_AOUT_OMAGIC,
    PDP11_UNIBUS_BASE as PDP11_UNIBUS_BASE,
    PDP11_UNIBUS_NE2K_BASE,
    UNIX_V7_ARP_SENTINEL,
    assemble_pdp11,
    build_unix_v7_pdp11_ne2000_aout,
    expected_unix_v7_arp_frame,
    lift_pdp11_driver,
    package_pdp11_aout,
    run_pdp11_cpu,
)
from .lift_x86 import LiftResult
from .linux_shims import build_linux_ko_shim
from .unix_bsd_oglinux import build_freebsd_ko_shim
from .win_os_shims import build_win_os_shim_sys


# ============================================================================
# Constants & Audit Dataclass
# ============================================================================

PDP11_UNIBUS_RAM_LIMIT = 0xE000      # 56 KB RAM below UNIBUS I/O page (0160000 octal)
PDP11_MAX_IMAGE_SIZE = 0xB000        # 44 KB max code+data (leaving 0xB000..0xDFFF for stacks)
PDP11_VSTACK_TOP = 0xC000            # 4 KB virtual ARM64 stack (0xB000..0xBFFF)
PDP11_HW_SP_INIT = 0xD000            # Native PDP-11 hardware SP (0xC000..0xCFFF)
PDP11_RET_SENTINEL32 = 0xFFFFFFF0

MODERN_ARM64_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x64, 0x11, 0x75])
MODERN_ARM64_ARP_MAC_STR = "52:54:00:64:11:75"
SENTINEL_MODERN_TO_PDP11V7 = b"JANUS-MODERN-TO-PDP11V7!"
assert len(SENTINEL_MODERN_TO_PDP11V7) == 24


@dataclass
class Pdp11Audit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_pdp11_recompiled: bool
    fits_56kb_unibus_ram: bool
    magic: int
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


class _UnsupportedPdp11Op(Exception):
    """Raised when an input driver cannot be directly recompiled to native DEC PDP-11."""


def _sanitize_ident(name: str) -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not out or out[0].isdigit():
        out = "p11_" + out
    return out


def _find_llvm_clang() -> str:
    brew_clang = Path("/opt/homebrew/opt/llvm/bin/clang")
    if brew_clang.is_file():
        return str(brew_clang)
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found for ARM64 Unix driver build")


def _run_tool(cmd: List[str], label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def expected_modern_arm64_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the modern ARM64 Unix driver."""
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(MODERN_ARM64_ARP_MAC)                         # 6..11:  Src MAC (52:54:00:64:11:75)
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(MODERN_ARM64_ARP_MAC)                         # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix (4 B)
    frame.extend(SENTINEL_MODERN_TO_PDP11V7)                   # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


# ============================================================================
# 1. Modern ARM64 Unix/Linux/macOS Hardware Driver Builder
# ============================================================================

def _modern_arm64_unix_ne2000_c_source(mutate_break_io: bool = False) -> str:
    """Generate freestanding ARM64 Unix C source driving DP8390 mmio[0x00..0x0F]."""
    tx_cr = (
        "0x21u /* MUTATED: STOP instead of TXP|START */"
        if mutate_break_io
        else "0x26u /* Page 0, Abort DMA, TXP, START */"
    )
    frame = expected_modern_arm64_arp_frame()
    frame_rows: List[str] = []
    for i in range(0, len(frame), 12):
        chunk = frame[i : i + 12]
        frame_rows.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    frame_init = "\n".join(frame_rows)

    return f'''#include <stdint.h>

/* ============================================================================
 * JANUS-AOT Clean-Room Modern ARM64 Unix DP8390/NE2000 Hardware Driver
 * Register window mmio[0x00..0x0F] (base passed in x0):
 *   +0x00 CR    +0x01 PSTART +0x02 PSTOP +0x03 BNRY
 *   +0x04 TPSR  +0x05 TBCR0  +0x06 TBCR1 +0x07 ISR
 *   +0x08 RSAR0 +0x09 RSAR1  +0x0A RBCR0 +0x0B RBCR1
 *   +0x0C RCR   +0x0D TCR    +0x0E DCR   +0x0F DATA
 * ============================================================================ */

__attribute__((used, visibility("default")))
const uint8_t k_modern_unix_arp_frame[60] = {{
{frame_init}
}};

__attribute__((noinline, visibility("default"), used))
uint32_t modern_arm64_ne2k_run(volatile uint8_t *mmio) {{
    /* 1. Hardware presence probe at ISR (+0x07): floating bus reads 0xFF */
    if (mmio[0x07u] == 0xFFu) {{
        return 0xFFFFu;
    }}

    /* 2. Configure DP8390 Page 0 registers */
    mmio[0x00u] = 0x21u;  /* CR: Page 0, Abort DMA, STOP */
    mmio[0x0Eu] = 0x48u;  /* DCR: 8-bit DMA, normal operation, 8-byte FIFO */
    mmio[0x01u] = 0x46u;  /* PSTART = 0x46 */
    mmio[0x02u] = 0x80u;  /* PSTOP  = 0x80 */
    mmio[0x03u] = 0x46u;  /* BNRY   = 0x46 */
    mmio[0x07u] = 0xFFu;  /* ISR: clear pending interrupts */
    mmio[0x00u] = 0x22u;  /* CR: Page 0, Abort DMA, START */
    mmio[0x0Cu] = 0x04u;  /* RCR: accept broadcast packets */
    mmio[0x0Du] = 0x00u;  /* TCR: normal transmit mode */

    /* 3. Program Remote DMA Write: 60 bytes to NIC SRAM 0x4000 */
    mmio[0x08u] = 0x00u;  /* RSAR0 */
    mmio[0x09u] = 0x40u;  /* RSAR1 */
    mmio[0x0Au] = 60u;    /* RBCR0 */
    mmio[0x0Bu] = 0x00u;  /* RBCR1 */
    mmio[0x00u] = 0x12u;  /* CR: Page 0, Remote Write, START */

    /* Stream the 60-byte Ethernet ARP frame directly from .rodata */
    const uint8_t * volatile frame_ptr = k_modern_unix_arp_frame;
    const uint8_t *src = frame_ptr;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    /* 4. Trigger DP8390 Packet Transmit from page 0x40, 60 bytes */
    mmio[0x04u] = 0x40u;  /* TPSR  = 0x40 */
    mmio[0x05u] = 60u;    /* TBCR0 = 60 */
    mmio[0x06u] = 0x00u;  /* TBCR1 = 0 */
    mmio[0x00u] = {tx_cr};
    return 60u;
}}

__attribute__((visibility("default"), used))
uint32_t DriverEntry(volatile uint8_t *mmio) {{
    return modern_arm64_ne2k_run(mmio);
}}
'''


def build_modern_arm64_unix_ne2000_drv(mutate_break_io: bool = False) -> bytes:
    """Compile a genuine freestanding ARM64 ELF64 `.o` DP8390/NE2000 Unix hardware driver.

    Compiles with `/opt/homebrew/opt/llvm/bin/clang -target aarch64-unknown-linux-gnu -O2
    -ffreestanding -fno-builtin -fno-stack-protector -mgeneral-regs-only -c`.
    When `mutate_break_io=True`, corrupts the TX trigger (`0x26 -> 0x21` STOP) in the
    C source prior to compilation as an end-to-end mutation control.
    """
    clang_bin = _find_llvm_clang()
    src = _modern_arm64_unix_ne2000_c_source(mutate_break_io=mutate_break_io)
    with tempfile.TemporaryDirectory(prefix="janus_mod_a64_unix_") as td:
        c_path = Path(td) / "modern_unix_ne2k.c"
        obj_path = Path(td) / "modern_unix_ne2k.o"
        c_path.write_text(src, encoding="utf-8")
        cmd = [
            clang_bin,
            "-target",
            "aarch64-unknown-linux-gnu",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mgeneral-regs-only",
            "-fno-pic",
            "-c",
            str(c_path),
            "-o",
            str(obj_path),
        ]
        _run_tool(cmd, "LLVM clang ARM64 ELF64 Unix driver")
        return obj_path.read_bytes()


# ============================================================================
# 2. Genuine AArch64 -> Native DEC PDP-11 Machine-Code Recompiler
# ============================================================================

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

_A64_CC_CONST_TO_NAME: Dict[int, str] = {
    A64.ARM64_CC_EQ: "eq",
    A64.ARM64_CC_NE: "ne",
    A64.ARM64_CC_HS: "cs",
    A64.ARM64_CC_LO: "cc",
    A64.ARM64_CC_MI: "mi",
    A64.ARM64_CC_PL: "pl",
    A64.ARM64_CC_VS: "vs",
    A64.ARM64_CC_VC: "vc",
    A64.ARM64_CC_HI: "hi",
    A64.ARM64_CC_LS: "ls",
    A64.ARM64_CC_GE: "ge",
    A64.ARM64_CC_LT: "lt",
    A64.ARM64_CC_GT: "gt",
    A64.ARM64_CC_LE: "le",
    A64.ARM64_CC_AL: "al",
    A64.ARM64_CC_NV: "al",
}

_A64_REG_INFO: Dict[int, Tuple[Optional[int], int]] = {}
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
        raise _UnsupportedPdp11Op(f"Unsupported ARM64 register id {reg_id}")
    return info


def _collect_arm64_embedded_sections(drv: LoadedDriver) -> List[Tuple[int, bytes, str]]:
    """Collect non-empty `.rodata`/`.data` (and small `.text`) sections for PDP-11 RAM embedding."""
    out: List[Tuple[int, bytes, str]] = []
    total = 0
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        if sec.vsize > 0x7000:
            raise _UnsupportedPdp11Op(
                f"Section {sec.name!r} ({sec.vsize} B) exceeds 56 KB PDP-11 UNIBUS RAM budget"
            )
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        lbl = f"p11_sec_{len(out)}"
        out.append((sec.vaddr & 0xFFFFFFFF, raw, lbl))
        total += len(raw)

    for sec in drv.sections:
        if not sec.executable or sec.vsize <= 0 or sec.vsize > 4096:
            continue
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image) and total + sec.vsize <= 0x6000:
            raw = bytes(drv.image[off : off + sec.vsize])
            lbl = f"p11_sec_{len(out)}"
            out.append((sec.vaddr & 0xFFFFFFFF, raw, lbl))
            total += len(raw)

    if total > 0x7800:
        raise _UnsupportedPdp11Op(f"Embedded data ({total} B) exceeds 56 KB PDP-11 UNIBUS RAM budget")
    return out


def _discover_arm64_blocks(drv: LoadedDriver) -> Tuple[Dict[int, capstone.CsInsn], List[int], Set[int]]:
    """Fixed-point recursive-descent CFG discovery for AArch64 binaries."""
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
                raise _UnsupportedPdp11Op(f"Undecodable ARM64 word at 0x{va:x}: {raw4.hex()}")
            ins = decoded[0]
            insns[va] = ins
            mn = ins.mnemonic
            ops = ins.operands
            next_va = va + 4

            if mn in ("ret", "brk", "udf", "hlt"):
                break
            if mn == "b":
                add_seed(ops[0].imm & 0xFFFFFFFFFFFFFFFF)
                break
            if mn in _A64_BRANCH_CC or mn in ("cbz", "cbnz", "tbz", "tbnz"):
                add_seed(ops[-1].imm & 0xFFFFFFFFFFFFFFFF)
                add_seed(next_va)
                break
            if mn == "bl":
                add_seed(ops[0].imm & 0xFFFFFFFFFFFFFFFF)
                call_returns.add(next_va)
                add_seed(next_va)
                break
            if mn in ("br", "blr"):
                raise _UnsupportedPdp11Op(f"Indirect ARM64 branch at 0x{va:x}: {mn} {ins.op_str}")
            va = next_va

    if not insns:
        raise _UnsupportedPdp11Op("No reachable ARM64 instructions discovered")
    return insns, sorted(v for v in leaders if v in insns), call_returns


def _emit_load_imm32_p11(lines: List[str], dst_sym: str, val: int) -> None:
    v = val & 0xFFFFFFFF
    lo = v & 0xFFFF
    hi = (v >> 16) & 0xFFFF
    if lo == 0:
        lines.append(f"    CLR {dst_sym}")
    else:
        lines.append(f"    MOV #0x{lo:04X}, {dst_sym}")
    if hi == 0:
        lines.append(f"    CLR {dst_sym}+2")
    else:
        lines.append(f"    MOV #0x{hi:04X}, {dst_sym}+2")


def _emit_copy32_p11(lines: List[str], dst_sym: str, src_sym: str) -> None:
    lines.append(f"    MOV {src_sym}, {dst_sym}")
    lines.append(f"    MOV {src_sym}+2, {dst_sym}+2")


def _vreg_sym(idx: int) -> str:
    return f"vregs+{idx * 4}"


def _emit_read_vreg_p11(lines: List[str], reg_idx: Optional[int], dst_sym: str) -> None:
    if reg_idx is None:
        lines.append(f"    CLR {dst_sym}")
        lines.append(f"    CLR {dst_sym}+2")
    else:
        _emit_copy32_p11(lines, dst_sym, _vreg_sym(reg_idx))


def _emit_write_vreg_p11(lines: List[str], reg_idx: Optional[int], src_sym: str) -> None:
    if reg_idx is None:
        return
    _emit_copy32_p11(lines, _vreg_sym(reg_idx), src_sym)


def _emit_apply_shift_ext_p11(lines: List[str], sym: str, op: Any) -> None:
    """Apply AArch64 operand shift/extend to 32-bit value at `sym`."""
    ext = getattr(op, "ext", 0)
    if ext == A64.ARM64_EXT_UXTB:
        lines.append(f"    BIC #0xFF00, {sym}")
        lines.append(f"    CLR {sym}+2")
    elif ext == A64.ARM64_EXT_UXTH:
        lines.append(f"    CLR {sym}+2")
    elif ext == A64.ARM64_EXT_SXTB:
        lines.append(f"    MOVB {sym}, R0")
        lines.append(f"    MOV R0, {sym}")
        lines.append(f"    SXT {sym}+2")
    elif ext == A64.ARM64_EXT_SXTH:
        lines.append(f"    TST {sym}")
        lines.append(f"    SXT {sym}+2")
    elif ext in (0, A64.ARM64_EXT_UXTW, A64.ARM64_EXT_SXTW, A64.ARM64_EXT_UXTX, A64.ARM64_EXT_SXTX):
        pass
    else:
        raise _UnsupportedPdp11Op(f"Unsupported ARM64 operand extend type {ext}")

    sh_type = op.shift.type
    sh_val = op.shift.value
    if sh_type == A64.ARM64_SFT_INVALID or sh_val == 0:
        return
    if sh_val >= 32:
        if sh_type == A64.ARM64_SFT_ASR:
            lines.append(f"    TST {sym}+2")
            lines.append(f"    SXT {sym}")
            lines.append(f"    SXT {sym}+2")
        else:
            lines.append(f"    CLR {sym}")
            lines.append(f"    CLR {sym}+2")
        return
    lines.append(f"    MOV #{sh_val}, R2")
    if sym != "vtmp_b":
        _emit_copy32_p11(lines, "vtmp_b", sym)
    if sh_type == A64.ARM64_SFT_LSL:
        lines.append("    JSR PC, rt_lsl32_b")
    elif sh_type == A64.ARM64_SFT_LSR:
        lines.append("    JSR PC, rt_lsr32_b")
    elif sh_type == A64.ARM64_SFT_ASR:
        lines.append("    JSR PC, rt_asr32_b")
    elif sh_type == A64.ARM64_SFT_ROR:
        lines.append("    JSR PC, rt_ror32_b")
    else:
        raise _UnsupportedPdp11Op(f"Unsupported ARM64 shift type {sh_type}")
    if sym != "vtmp_b":
        _emit_copy32_p11(lines, sym, "vtmp_b")


def _emit_load_operand_p11(lines: List[str], op: Any, dst_sym: str) -> None:
    if op.type == A64.ARM64_OP_IMM:
        val = op.imm & 0xFFFFFFFF
        if op.shift.type == A64.ARM64_SFT_LSL and op.shift.value:
            val = (val << op.shift.value) & 0xFFFFFFFF
        _emit_load_imm32_p11(lines, dst_sym, val)
    elif op.type == A64.ARM64_OP_REG:
        r_idx, _w = _a64_reg_info(op.reg)
        _emit_read_vreg_p11(lines, r_idx, dst_sym)
        _emit_apply_shift_ext_p11(lines, dst_sym, op)
    else:
        raise _UnsupportedPdp11Op(f"Unsupported ARM64 operand type {op.type}")


def _emit_mem_ea_p11(lines: List[str], ins: capstone.CsInsn, mem_op: Any, post_imm_op: Any = None) -> Tuple[Optional[int], int]:
    """Compute effective address into `vtmp_a` and handle pre-index writeback.

    Returns `(post_writeback_base_idx_or_None, post_disp)` for post-index forms.
    """
    m = mem_op.mem
    base_idx, _ = _a64_reg_info(m.base)
    _emit_read_vreg_p11(lines, base_idx, "vtmp_a")

    has_idx = (m.index != 0)
    disp = m.disp

    if has_idx:
        idx_r, _ = _a64_reg_info(m.index)
        _emit_read_vreg_p11(lines, idx_r, "vtmp_b")
        _emit_apply_shift_ext_p11(lines, "vtmp_b", mem_op)
        lines.append("    JSR PC, rt_add32")
        _emit_copy32_p11(lines, "vtmp_a", "vtmp_r")
    elif disp != 0:
        _emit_load_imm32_p11(lines, "vtmp_b", disp & 0xFFFFFFFF)
        lines.append("    JSR PC, rt_add32")
        _emit_copy32_p11(lines, "vtmp_a", "vtmp_r")

    # Pre-index writeback (`[base, #imm]!`): Capstone sets ins.writeback=True and no trailing post_imm_op
    if ins.writeback and post_imm_op is None and base_idx is not None:
        _emit_write_vreg_p11(lines, base_idx, "vtmp_a")

    if post_imm_op is not None and post_imm_op.type == A64.ARM64_OP_IMM and base_idx is not None:
        return base_idx, int(post_imm_op.imm)
    return None, 0


def _emit_post_writeback_p11(lines: List[str], wb_base: Optional[int], wb_disp: int) -> None:
    if wb_base is None or wb_disp == 0:
        return
    _emit_read_vreg_p11(lines, wb_base, "vtmp_a")
    _emit_load_imm32_p11(lines, "vtmp_b", wb_disp & 0xFFFFFFFF)
    lines.append("    JSR PC, rt_add32")
    _emit_write_vreg_p11(lines, wb_base, "vtmp_r")


def _emit_pdp11_runtime_lib(embedded_secs: List[Tuple[int, bytes, str]]) -> str:
    """Emit compact native DEC PDP-11 runtime library for 32-bit virtual AArch64 execution."""
    sec_entries: List[str] = []
    sec_blobs: List[str] = []
    for va32, raw, lbl in embedded_secs:
        va_lo = va32 & 0xFFFF
        va_hi = (va32 >> 16) & 0xFFFF
        sec_entries.append(f"    .word 0x{va_lo:04X}, 0x{va_hi:04X}, 0x{len(raw):04X}, {lbl}")
        sec_blobs.append("    .even")
        sec_blobs.append(f"{lbl}:")
        for i in range(0, len(raw), 12):
            chunk = raw[i : i + 12]
            sec_blobs.append("    .byte " + ", ".join(f"0x{b:02X}" for b in chunk))
    sec_entries.append("    .word 0, 0, 0, 0")
    sec_table_asm = "\n".join(sec_entries)
    sec_blobs_asm = "\n".join(sec_blobs)

    return f"""
; ============================================================================
; JANUS-AOT Native DEC PDP-11 32-bit Virtual AArch64 Runtime Helpers
; ============================================================================

; 32-bit ADD: vtmp_r = vtmp_a + vtmp_b (no flags)
rt_add32:
    MOV vtmp_a, R0
    MOV vtmp_a+2, R1
    ADD vtmp_b, R0
    ADC R1
    ADD vtmp_b+2, R1
    MOV R0, vtmp_r
    MOV R1, vtmp_r+2
    RTS PC

; 32-bit ADDS: vtmp_r = vtmp_a + vtmp_b + ARM64 NZCV in vflags
rt_adds32:
    CLR R2
    MOV vtmp_a, R0
    ADD vtmp_b, R0
    MOV R0, vtmp_r
    MOV vtmp_a+2, R1
    BCC rt_adds_nc1
    ADD #1, R1
    BCC rt_adds_nc1
    BIS #0x20, R2
rt_adds_nc1:
    ADD vtmp_b+2, R1
    BCC rt_adds_nc2
    BIS #0x20, R2
rt_adds_nc2:
    MOV R1, vtmp_r+2
    TST R1
    BPL rt_adds_nn
    BIS #0x80, R2
rt_adds_nn:
    MOV R0, R3
    BIS R1, R3
    BNE rt_adds_nz
    BIS #0x40, R2
rt_adds_nz:
    MOV vtmp_a+2, R3
    MOV vtmp_b+2, R4
    XOR R3, R4
    XOR R1, R3
    BIC R4, R3
    TST R3
    BPL rt_adds_nv
    BIS #0x10, R2
rt_adds_nv:
    MOV R2, vflags
    RTS PC

; 32-bit SUB: vtmp_r = vtmp_a - vtmp_b (no flags)
rt_sub32:
    MOV vtmp_a, R0
    MOV vtmp_a+2, R1
    SUB vtmp_b, R0
    SBC R1
    SUB vtmp_b+2, R1
    MOV R0, vtmp_r
    MOV R1, vtmp_r+2
    RTS PC

; 32-bit SUBS / CMP: vtmp_r = vtmp_a - vtmp_b + ARM64 NZCV (C = !borrow)
rt_subs32:
    MOV #0x20, R2
    MOV vtmp_a, R0
    SUB vtmp_b, R0
    MOV R0, vtmp_r
    MOV vtmp_a+2, R1
    BCC rt_subs_nb1
    SUB #1, R1
    BCC rt_subs_nb1
    BIC #0x20, R2
rt_subs_nb1:
    SUB vtmp_b+2, R1
    BCC rt_subs_nb2
    BIC #0x20, R2
rt_subs_nb2:
    MOV R1, vtmp_r+2
    TST R1
    BPL rt_subs_nn
    BIS #0x80, R2
rt_subs_nn:
    MOV R0, R3
    BIS R1, R3
    BNE rt_subs_nz
    BIS #0x40, R2
rt_subs_nz:
    MOV vtmp_a+2, R3
    MOV vtmp_b+2, R4
    XOR R3, R4
    XOR R1, R3
    COM R4
    BIC R4, R3
    TST R3
    BPL rt_subs_nv
    BIS #0x10, R2
rt_subs_nv:
    MOV R2, vflags
    RTS PC

; 32-bit bitwise ops: vtmp_r = vtmp_a OP vtmp_b
rt_and32:
    MOV vtmp_a, R0
    MOV vtmp_b, R1
    COM R1
    BIC R1, R0
    MOV R0, vtmp_r
    MOV vtmp_a+2, R0
    MOV vtmp_b+2, R1
    COM R1
    BIC R1, R0
    MOV R0, vtmp_r+2
    RTS PC

rt_bic32:
    MOV vtmp_a, R0
    BIC vtmp_b, R0
    MOV R0, vtmp_r
    MOV vtmp_a+2, R0
    BIC vtmp_b+2, R0
    MOV R0, vtmp_r+2
    RTS PC

rt_orr32:
    MOV vtmp_a, R0
    BIS vtmp_b, R0
    MOV R0, vtmp_r
    MOV vtmp_a+2, R0
    BIS vtmp_b+2, R0
    MOV R0, vtmp_r+2
    RTS PC

rt_eor32:
    MOV vtmp_a, R0
    MOV vtmp_b, R1
    XOR R1, R0
    MOV R0, vtmp_r
    MOV vtmp_a+2, R0
    MOV vtmp_b+2, R1
    XOR R1, R0
    MOV R0, vtmp_r+2
    RTS PC

rt_set_nz_r:
    CLR R2
    TST vtmp_r+2
    BPL rt_snz_nn
    BIS #0x80, R2
rt_snz_nn:
    MOV vtmp_r, R0
    BIS vtmp_r+2, R0
    BNE rt_snz_nz
    BIS #0x40, R2
rt_snz_nz:
    MOV R2, vflags
    RTS PC

; 32-bit shifts on vtmp_b by count in R2 (1..31)
rt_lsl32_b:
    TST R2
    BEQ rt_sh_done
rt_lsl_lp:
    ASL vtmp_b
    ROL vtmp_b+2
    SOB R2, rt_lsl_lp
rt_sh_done:
    RTS PC

rt_lsr32_b:
    TST R2
    BEQ rt_sh_done
rt_lsr_lp:
    CLC
    ROR vtmp_b+2
    ROR vtmp_b
    SOB R2, rt_lsr_lp
    RTS PC

rt_asr32_b:
    TST R2
    BEQ rt_sh_done
rt_asr_lp:
    ASR vtmp_b+2
    ROR vtmp_b
    SOB R2, rt_asr_lp
    RTS PC

rt_ror32_b:
    TST R2
    BEQ rt_sh_done
rt_ror_lp:
    MOV vtmp_b, R0
    ROR R0
    ROR vtmp_b+2
    ROR vtmp_b
    SOB R2, rt_ror_lp
    RTS PC

; 32-bit multiply: vtmp_r = (vtmp_a * vtmp_b) & 0xFFFFFFFF (shift-and-add)
rt_mul32:
    CLR vtmp_r
    CLR vtmp_r+2
    MOV vtmp_a, vtmp_s
    MOV vtmp_a+2, vtmp_s+2
    MOV vtmp_b, R3
    MOV vtmp_b+2, R4
    MOV #32, R5
rt_mul_lp:
    BIT #1, R3
    BEQ rt_mul_skip
    MOV vtmp_r, R0
    MOV vtmp_r+2, R1
    ADD vtmp_s, R0
    ADC R1
    ADD vtmp_s+2, R1
    MOV R0, vtmp_r
    MOV R1, vtmp_r+2
rt_mul_skip:
    ASL vtmp_s
    ROL vtmp_s+2
    CLC
    ROR R4
    ROR R3
    SOB R5, rt_mul_lp
    RTS PC

; Translate 32-bit ARM64 EA in vtmp_a -> 16-bit PDP-11 address in R0
rt_xlat_ea:
    MOV vtmp_a, R0
    MOV vtmp_a+2, R1
    ; Direct UNIBUS I/O page: hi16 == 0 and lo16 >= 0xE000
    TST R1
    BNE rt_xlat_scan
    CMP R0, #0xE000
    BHIS rt_xlat_done
rt_xlat_scan:
    MOV #vsec_table, R2
rt_xlat_lp:
    MOV 4(R2), R3          ; section size (0 = end of table)
    BEQ rt_xlat_done
    ; Compute 32-bit delta = (R1:R0) - (va_hi:va_lo)
    MOV R0, R4
    MOV R1, R5
    SUB (R2), R4           ; R4 = lo - va_lo
    SBC R5
    SUB 2(R2), R5          ; R5 = hi - va_hi - borrow
    BNE rt_xlat_next       ; must be >= 0 and < 65536
    CMP R4, R3             ; delta < size (unsigned)?
    BHIS rt_xlat_next
    ADD 6(R2), R4          ; R4 = p11_base + delta
    MOV R4, R0
    RTS PC
rt_xlat_next:
    ADD #8, R2
    BR rt_xlat_lp
rt_xlat_done:
    RTS PC

; Memory Loads/Stores: EA in vtmp_a -> result in vtmp_r / value from vtmp_b
rt_ldrb:
    JSR PC, rt_xlat_ea
    CLR R1
    MOVB (R0), R1
    BIC #0xFF00, R1
    MOV R1, vtmp_r
    CLR vtmp_r+2
    RTS PC

rt_ldrsb:
    JSR PC, rt_xlat_ea
    MOVB (R0), R1
    MOV R1, vtmp_r
    SXT vtmp_r+2
    RTS PC

rt_ldrh:
    JSR PC, rt_xlat_ea
    MOV (R0), vtmp_r
    CLR vtmp_r+2
    RTS PC

rt_ldrsh:
    JSR PC, rt_xlat_ea
    MOV (R0), R1
    MOV R1, vtmp_r
    SXT vtmp_r+2
    RTS PC

rt_ldr32:
    JSR PC, rt_xlat_ea
    MOV (R0)+, vtmp_r
    MOV (R0), vtmp_r+2
    RTS PC

rt_strb:
    JSR PC, rt_xlat_ea
    MOVB vtmp_b, (R0)
    RTS PC

rt_strh:
    JSR PC, rt_xlat_ea
    MOV vtmp_b, (R0)
    RTS PC

rt_str32:
    JSR PC, rt_xlat_ea
    MOV vtmp_b, (R0)+
    MOV vtmp_b+2, (R0)
    RTS PC

rt_str64:
    JSR PC, rt_xlat_ea
    MOV vtmp_b, (R0)+
    MOV vtmp_b+2, (R0)+
    CLR (R0)+
    CLR (R0)
    RTS PC

; ARM64 Condition Evaluators -> R0 = 1 (true) or 0 (false), Z reflects R0
rt_cond_eq:
    CLR R0
    BIT #0x40, vflags
    BEQ rt_c_ret
    INC R0
rt_c_ret:
    TST R0
    RTS PC

rt_cond_ne:
    CLR R0
    BIT #0x40, vflags
    BNE rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_cs:
    CLR R0
    BIT #0x20, vflags
    BEQ rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_cc:
    CLR R0
    BIT #0x20, vflags
    BNE rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_mi:
    CLR R0
    BIT #0x80, vflags
    BEQ rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_pl:
    CLR R0
    BIT #0x80, vflags
    BNE rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_vs:
    CLR R0
    BIT #0x10, vflags
    BEQ rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_vc:
    CLR R0
    BIT #0x10, vflags
    BNE rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_hi:
    CLR R0
    MOV vflags, R1
    BIC #0xFF9F, R1        ; keep C(0x20) | Z(0x40)
    CMP R1, #0x20          ; C==1 && Z==0
    BNE rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_ls:
    CLR R0
    MOV vflags, R1
    BIC #0xFF9F, R1
    CMP R1, #0x20
    BEQ rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_ge:
    CLR R0
    MOV vflags, R1
    MOV R1, R2
    ASR R2
    ASR R2
    ASR R2                 ; bit 4 = N
    XOR R2, R1             ; bit 4 = N ^ V
    BIT #0x10, R1
    BNE rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_lt:
    CLR R0
    MOV vflags, R1
    MOV R1, R2
    ASR R2
    ASR R2
    ASR R2
    XOR R2, R1
    BIT #0x10, R1
    BEQ rt_c_ret
    INC R0
    TST R0
    RTS PC

rt_cond_gt:
    CLR R0
    BIT #0x40, vflags
    BNE rt_c_ret
    BR rt_cond_ge

rt_cond_le:
    CLR R0
    BIT #0x40, vflags
    BNE rt_c_true
    BR rt_cond_lt
rt_c_true:
    MOV #1, R0
    TST R0
    RTS PC

rt_cond_al:
    MOV #1, R0
    TST R0
    RTS PC

    .even
data_start:
vsec_table:
{sec_table_asm}
vregs:
    .space 128
vtmp_a:
    .word 0, 0
vtmp_b:
    .word 0, 0
vtmp_r:
    .word 0, 0
vtmp_s:
    .word 0, 0
vflags:
    .word 0
{sec_blobs_asm}
    .even
"""


def _translate_arm64_to_pdp11_asm(drv: LoadedDriver) -> str:
    """Translate a freestanding compiled ARM64 driver directly into native DEC PDP-11 assembly."""
    if drv.arch != "arm64":
        raise _UnsupportedPdp11Op(f"Direct PDP-11 recompiler requires arch='arm64', got {drv.arch!r}")
    if drv.imports:
        imp_list = ", ".join(ie.full_name for ie in drv.imports[:4])
        raise _UnsupportedPdp11Op(
            f"Input ARM64 driver has {len(drv.imports)} unresolved external kernel imports ({imp_list})"
        )

    embedded_secs = _collect_arm64_embedded_sections(drv)
    insns, _leaders, call_returns = _discover_arm64_blocks(drv)

    seq_counter = 0

    def next_lbl(prefix: str) -> str:
        nonlocal seq_counter
        seq_counter += 1
        return f"{prefix}_{seq_counter}"

    header = f"""; JANUS-AOT Genuine AArch64 -> Native DEC PDP-11 Static Recompiler Output
; Source: {drv.name} ({drv.fmt}/{drv.arch}, entry=0x{drv.entry_va:x})
; Target: 1975 Research Unix V7 DEC PDP-11 (0407 a.out, UNIBUS I/O @ 0xE300 / 0161400)
    .org 0x0000
p11_entry:
    ; Zero 32 x 32-bit virtual ARM64 register file (64 words = 128 bytes)
    MOV #vregs, R0
    MOV #64, R1
p11_zloop:
    CLR (R0)+
    SOB R1, p11_zloop
    CLR vflags
    ; Initialize x0 = 0x0000E300 (UNIBUS DP8390 base), sp = 0x0000C000, lr = 0xFFFFFFF0
    MOV #0x{PDP11_UNIBUS_NE2K_BASE:04X}, vregs
    CLR vregs+2
    MOV #0x{PDP11_VSTACK_TOP:04X}, vregs+124
    CLR vregs+126
    MOV #0x{PDP11_RET_SENTINEL32 & 0xFFFF:04X}, vregs+120
    MOV #0x{(PDP11_RET_SENTINEL32 >> 16) & 0xFFFF:04X}, vregs+122
    JMP @#a64_{drv.entry_va:x}
"""

    body: List[str] = []
    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic
        ops = ins.operands
        body.append(f"a64_{va:x}: ; 0x{va:x}: {mn} {ins.op_str}")

        if mn in ("nop", "dmb", "dsb", "isb", "hint", "bti", "pacibsp", "autibsp"):
            body.append("    NOP")
            continue

        if mn == "ret":
            body.append("    JMP @#p11_ret_dispatch")
            continue

        if mn == "b":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            body.append(f"    JMP @#a64_{tgt:x}")
            continue

        if mn == "bl":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            ret_va = (va + 4) & 0xFFFFFFFF
            _emit_load_imm32_p11(body, _vreg_sym(30), ret_va)
            body.append(f"    JMP @#a64_{tgt:x}")
            continue

        if mn in _A64_BRANCH_CC:
            cc = _A64_BRANCH_CC[mn]
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            skip = next_lbl("bcc_skip")
            body.append(f"    JSR PC, rt_cond_{cc}")
            body.append(f"    BEQ {skip}")
            body.append(f"    JMP @#a64_{tgt:x}")
            body.append(f"{skip}:")
            continue

        if mn in ("cbz", "cbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
            skip = next_lbl("cbz_skip")
            _emit_read_vreg_p11(body, r_idx, "vtmp_a")
            body.append("    MOV vtmp_a, R0")
            body.append("    BIS vtmp_a+2, R0")
            body.append(f"    {'BNE' if mn == 'cbz' else 'BEQ'} {skip}")
            body.append(f"    JMP @#a64_{tgt:x}")
            body.append(f"{skip}:")
            continue

        if mn in ("tbz", "tbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            bit_pos = int(ops[1].imm)
            tgt = ops[2].imm & 0xFFFFFFFFFFFFFFFF
            skip = next_lbl("tbz_skip")
            if bit_pos >= 32:
                # Upper 32 bits are 0 in our 32-bit virtual register model
                if mn == "tbz":
                    body.append(f"    JMP @#a64_{tgt:x}")
            else:
                _emit_read_vreg_p11(body, r_idx, "vtmp_a")
                word_sym = "vtmp_a" if bit_pos < 16 else "vtmp_a+2"
                mask = 1 << (bit_pos & 15)
                body.append(f"    BIT #0x{mask:04X}, {word_sym}")
                body.append(f"    {'BNE' if mn == 'tbz' else 'BEQ'} {skip}")
                body.append(f"    JMP @#a64_{tgt:x}")
                body.append(f"{skip}:")
            continue

        if mn in ("adr", "adrp"):
            rd, _ = _a64_reg_info(ops[0].reg)
            target_va32 = ops[1].imm & 0xFFFFFFFF
            _emit_load_imm32_p11(body, "vtmp_r", target_va32)
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn in ("mov", "movz"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_r")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn == "movn":
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_r")
            body.append("    COM vtmp_r")
            body.append("    COM vtmp_r+2")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn == "movk":
            rd, _ = _a64_reg_info(ops[0].reg)
            imm16 = ops[1].imm & 0xFFFF
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if rd is not None:
                if sh == 0:
                    body.append(f"    MOV #0x{imm16:04X}, {_vreg_sym(rd)}")
                elif sh == 16:
                    body.append(f"    MOV #0x{imm16:04X}, {_vreg_sym(rd)}+2")
                # sh >= 32 affects upper 32 bits of 64-bit register (ignored in 32-bit model)
            continue

        if mn == "mvn":
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_r")
            body.append("    COM vtmp_r")
            body.append("    COM vtmp_r+2")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_r")
            if mn == "uxtb":
                body.append("    BIC #0xFF00, vtmp_r")
                body.append("    CLR vtmp_r+2")
            elif mn == "uxth":
                body.append("    CLR vtmp_r+2")
            elif mn == "sxtb":
                body.append("    MOVB vtmp_r, R0")
                body.append("    MOV R0, vtmp_r")
                body.append("    SXT vtmp_r+2")
            elif mn == "sxth":
                body.append("    TST vtmp_r")
                body.append("    SXT vtmp_r+2")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_a")
            _emit_load_operand_p11(body, ops[2], "vtmp_b")
            body.append(f"    JSR PC, rt_{mn}32")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn in ("cmp", "cmn"):
            _emit_load_operand_p11(body, ops[0], "vtmp_a")
            _emit_load_operand_p11(body, ops[1], "vtmp_b")
            body.append(f"    JSR PC, {'rt_subs32' if mn == 'cmp' else 'rt_adds32'}")
            continue

        if mn in ("neg", "negs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_imm32_p11(body, "vtmp_a", 0)
            _emit_load_operand_p11(body, ops[1], "vtmp_b")
            body.append(f"    JSR PC, {'rt_subs32' if mn == 'negs' else 'rt_sub32'}")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn in ("and", "ands", "bic", "bics", "orr", "orn", "eor", "eon"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_a")
            _emit_load_operand_p11(body, ops[2], "vtmp_b")
            if mn in ("orn", "eon"):
                body.append("    COM vtmp_b")
                body.append("    COM vtmp_b+2")
            rt_map = {
                "and": "rt_and32", "ands": "rt_and32",
                "bic": "rt_bic32", "bics": "rt_bic32",
                "orr": "rt_orr32", "orn": "rt_orr32",
                "eor": "rt_eor32", "eon": "rt_eor32",
            }
            body.append(f"    JSR PC, {rt_map[mn]}")
            if mn in ("ands", "bics"):
                body.append("    JSR PC, rt_set_nz_r")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn == "tst":
            _emit_load_operand_p11(body, ops[0], "vtmp_a")
            _emit_load_operand_p11(body, ops[1], "vtmp_b")
            body.append("    JSR PC, rt_and32")
            body.append("    JSR PC, rt_set_nz_r")
            continue

        if mn in ("lsl", "lsr", "asr", "ror"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_b")
            if ops[2].type == A64.ARM64_OP_IMM:
                cnt = ops[2].imm & 31
                body.append(f"    MOV #{cnt}, R2")
            else:
                _emit_load_operand_p11(body, ops[2], "vtmp_a")
                body.append("    MOV vtmp_a, R2")
                body.append("    BIC #0xFFE0, R2")
            body.append(f"    JSR PC, rt_{mn}32_b")
            _emit_write_vreg_p11(body, rd, "vtmp_b")
            continue

        if mn in ("ubfx", "sbfx"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_b")
            lsb = int(ops[2].imm) & 31
            width = int(ops[3].imm)
            if mn == "ubfx":
                if lsb > 0:
                    body.append(f"    MOV #{lsb}, R2")
                    body.append("    JSR PC, rt_lsr32_b")
                if width < 32:
                    mask = (1 << width) - 1
                    _emit_copy32_p11(body, "vtmp_a", "vtmp_b")
                    _emit_load_imm32_p11(body, "vtmp_b", mask)
                    body.append("    JSR PC, rt_and32")
                    _emit_write_vreg_p11(body, rd, "vtmp_r")
                else:
                    _emit_write_vreg_p11(body, rd, "vtmp_b")
            else:
                lsh = 32 - (lsb + width)
                rsh = 32 - width
                if lsh > 0:
                    body.append(f"    MOV #{lsh}, R2")
                    body.append("    JSR PC, rt_lsl32_b")
                if rsh > 0:
                    body.append(f"    MOV #{rsh}, R2")
                    body.append("    JSR PC, rt_asr32_b")
                _emit_write_vreg_p11(body, rd, "vtmp_b")
            continue

        if mn in ("mul", "madd", "msub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_p11(body, ops[1], "vtmp_a")
            _emit_load_operand_p11(body, ops[2], "vtmp_b")
            body.append("    JSR PC, rt_mul32")
            if mn in ("madd", "msub"):
                _emit_load_operand_p11(body, ops[3], "vtmp_a")
                _emit_copy32_p11(body, "vtmp_b", "vtmp_r")
                body.append(f"    JSR PC, {'rt_add32' if mn == 'madd' else 'rt_sub32'}")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        if mn in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
            cc = _A64_CC_CONST_TO_NAME.get(ins.cc, "al")
            rd, _ = _a64_reg_info(ops[0].reg)
            lbl_f = next_lbl("csel_f")
            lbl_d = next_lbl("csel_d")
            body.append(f"    JSR PC, rt_cond_{cc}")
            body.append(f"    BEQ {lbl_f}")
            # True branch
            if mn == "cset":
                _emit_load_imm32_p11(body, "vtmp_r", 1)
            elif mn == "csetm":
                _emit_load_imm32_p11(body, "vtmp_r", 0xFFFFFFFF)
            elif mn in ("cinc", "cinv", "cneg"):
                _emit_load_operand_p11(body, ops[1], "vtmp_a")
                if mn == "cinc":
                    _emit_load_imm32_p11(body, "vtmp_b", 1)
                    body.append("    JSR PC, rt_add32")
                elif mn == "cinv":
                    _emit_copy32_p11(body, "vtmp_r", "vtmp_a")
                    body.append("    COM vtmp_r")
                    body.append("    COM vtmp_r+2")
                else:
                    _emit_copy32_p11(body, "vtmp_b", "vtmp_a")
                    _emit_load_imm32_p11(body, "vtmp_a", 0)
                    body.append("    JSR PC, rt_sub32")
            else:
                _emit_load_operand_p11(body, ops[1], "vtmp_r")
            body.append(f"    BR {lbl_d}")
            # False branch
            body.append(f"{lbl_f}:")
            if mn in ("cset", "csetm"):
                _emit_load_imm32_p11(body, "vtmp_r", 0)
            elif mn in ("cinc", "cinv", "cneg"):
                _emit_load_operand_p11(body, ops[1], "vtmp_r")
            elif mn == "csel":
                _emit_load_operand_p11(body, ops[2], "vtmp_r")
            elif mn == "csinc":
                _emit_load_operand_p11(body, ops[2], "vtmp_a")
                _emit_load_imm32_p11(body, "vtmp_b", 1)
                body.append("    JSR PC, rt_add32")
            elif mn == "csinv":
                _emit_load_operand_p11(body, ops[2], "vtmp_r")
                body.append("    COM vtmp_r")
                body.append("    COM vtmp_r+2")
            elif mn == "csneg":
                _emit_load_imm32_p11(body, "vtmp_a", 0)
                _emit_load_operand_p11(body, ops[2], "vtmp_b")
                body.append("    JSR PC, rt_sub32")
            body.append(f"{lbl_d}:")
            _emit_write_vreg_p11(body, rd, "vtmp_r")
            continue

        # Single Loads: ldr, ldrb, ldrh, ldrsb, ldrsh, ldrsw, ldur*
        if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw"):
            rt, _w = _a64_reg_info(ops[0].reg)
            if ops[1].type == A64.ARM64_OP_IMM:
                _emit_load_imm32_p11(body, "vtmp_a", ops[1].imm & 0xFFFFFFFF)
                wb_base, wb_disp = None, 0
            else:
                post_op = ops[2] if len(ops) >= 3 else None
                wb_base, wb_disp = _emit_mem_ea_p11(body, ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                body.append("    JSR PC, rt_ldrb")
            elif mn in ("ldrsb", "ldursb"):
                body.append("    JSR PC, rt_ldrsb")
            elif mn in ("ldrh", "ldurh"):
                body.append("    JSR PC, rt_ldrh")
            elif mn in ("ldrsh", "ldursh"):
                body.append("    JSR PC, rt_ldrsh")
            else:
                body.append("    JSR PC, rt_ldr32")
            _emit_write_vreg_p11(body, rt, "vtmp_r")
            _emit_post_writeback_p11(body, wb_base, wb_disp)
            continue

        # Single Stores: str, strb, strh, stur*
        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, rw = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_base, wb_disp = _emit_mem_ea_p11(body, ins, ops[1], post_op)
            _emit_read_vreg_p11(body, rt, "vtmp_b")
            if mn in ("strb", "sturb"):
                body.append("    JSR PC, rt_strb")
            elif mn in ("strh", "sturh"):
                body.append("    JSR PC, rt_strh")
            elif rw == 64:
                body.append("    JSR PC, rt_str64")
            else:
                body.append("    JSR PC, rt_str32")
            _emit_post_writeback_p11(body, wb_base, wb_disp)
            continue

        # Pair Loads / Stores: ldp, stp
        if mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_base, wb_disp = _emit_mem_ea_p11(body, ins, ops[2], post_op)
            _emit_copy32_p11(body, "vtmp_s", "vtmp_a")
            if mn == "ldp":
                body.append("    JSR PC, rt_ldr32")
                _emit_write_vreg_p11(body, r1, "vtmp_r")
                _emit_copy32_p11(body, "vtmp_a", "vtmp_s")
                _emit_load_imm32_p11(body, "vtmp_b", step)
                body.append("    JSR PC, rt_add32")
                _emit_copy32_p11(body, "vtmp_a", "vtmp_r")
                body.append("    JSR PC, rt_ldr32")
                _emit_write_vreg_p11(body, r2, "vtmp_r")
            else:
                _emit_read_vreg_p11(body, r1, "vtmp_b")
                body.append(f"    JSR PC, {'rt_str64' if rw == 64 else 'rt_str32'}")
                _emit_copy32_p11(body, "vtmp_a", "vtmp_s")
                _emit_load_imm32_p11(body, "vtmp_b", step)
                body.append("    JSR PC, rt_add32")
                _emit_copy32_p11(body, "vtmp_a", "vtmp_r")
                _emit_read_vreg_p11(body, r2, "vtmp_b")
                body.append(f"    JSR PC, {'rt_str64' if rw == 64 else 'rt_str32'}")
            _emit_post_writeback_p11(body, wb_base, wb_disp)
            continue

        raise _UnsupportedPdp11Op(f"Unsupported ARM64 instruction at 0x{va:x}: {mn} {ins.op_str}")

    # Return dispatcher for `ret` (checks lr against 0xFFFFFFF0 sentinel and all call_returns)
    ret_disp: List[str] = ["p11_ret_dispatch:"]
    ret_disp.append("    MOV vregs+120, R0")
    ret_disp.append("    MOV vregs+122, R1")
    for rva in sorted(call_returns):
        lo = rva & 0xFFFF
        hi = (rva >> 16) & 0xFFFF
        sk = next_lbl("ret_skip")
        ret_disp.append(f"    CMP R0, #0x{lo:04X}")
        ret_disp.append(f"    BNE {sk}")
        ret_disp.append(f"    CMP R1, #0x{hi:04X}")
        ret_disp.append(f"    BNE {sk}")
        ret_disp.append(f"    JMP @#a64_{rva:x}")
        ret_disp.append(f"{sk}:")
    ret_disp.append("    ; Final return to PDP-11 caller: return low 16 bits of x0 in R0")
    ret_disp.append("    MOV vregs, R0")
    ret_disp.append("    RTS PC")

    runtime_lib = _emit_pdp11_runtime_lib(embedded_secs)
    return header + "\n" + "\n".join(body) + "\n\n" + "\n".join(ret_disp) + "\n" + runtime_lib


def _build_pdp11_stub_asm(reason: str) -> str:
    safe_reason = re.sub(r"[^\x20-\x7E]", " ", reason)[:120]
    return f"""; JANUS-AOT 1975 Unix V7 DEC PDP-11 structural 0407 a.out stub
; Direct native PDP-11 recompilation unavailable: {safe_reason}
    .org 0x0000
p11_entry:
    MOV #0xFFFF, R0
    RTS PC
    .even
data_start:
    .word 0x0107
"""


def _extract_source_driver_and_c(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], str, str, str, int]:
    if isinstance(source, LoadedDriver):
        drv = source
        if drv.arch == "arm64":
            c_src = lift_arm64_driver(drv, strict=False).c_source
        elif drv.arch == "pdp11":
            c_src = lift_pdp11_driver(drv, strict=False).c_source
        else:
            c_src = f"/* Portable JANUS-AOT C source placeholder for {drv.name} ({drv.arch}) */\n"
        return drv, drv.arch, drv.name, c_src, max(drv.raw_size, len(drv.image))

    raw_drv = getattr(source, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, source.c_source, max(raw_drv.raw_size, len(raw_drv.image))
    img_sz = int(getattr(source, "image_size", len(source.c_source)))
    return None, source.arch, source.driver_name, source.c_source, img_sz


def build_pdp11_unix_v7_target(
    source: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> Pdp11Audit:
    """Recompile a compiled ARM64 driver directly into a 1975 Research Unix V7 DEC PDP-11 `0407` `a.out`.

    Emits:
      1. `<prefix>_pdp11_v7.out`: Authentic 1975 Research Unix V7 `0407` `a.out` binary
      2. `<prefix>_pdp11_v7.c`: Portable lifted C translation unit
      3. `<prefix>_pdp11_v7.s`: Readable DEC PDP-11 assembly listing
    """
    _ = opt_level
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    drv, src_arch, drv_name, c_source, src_size = _extract_source_driver_and_c(source)
    pfx = _sanitize_ident(drv_name)
    out_path = od / f"{pfx}_pdp11_v7.out"
    c_path = od / f"{pfx}_pdp11_v7.c"
    asm_path = od / f"{pfx}_pdp11_v7.s"

    c_path.write_text(c_source, encoding="utf-8")

    native_recompiled = False
    fits_56kb = src_size <= PDP11_UNIBUS_RAM_LIMIT
    reason = ""
    errors: List[str] = []
    asm_src = ""
    raw_img = b""
    labels: Dict[str, int] = {}

    if drv is not None and drv.arch == "arm64":
        try:
            asm_src = _translate_arm64_to_pdp11_asm(drv)
            raw_img, labels = assemble_pdp11(asm_src, origin=0)
            if len(raw_img) > PDP11_MAX_IMAGE_SIZE:
                raise _UnsupportedPdp11Op(
                    f"Assembled PDP-11 image ({len(raw_img)} B) exceeds 56 KB UNIBUS RAM budget"
                )
            native_recompiled = True
            fits_56kb = len(raw_img) <= PDP11_UNIBUS_RAM_LIMIT
        except _UnsupportedPdp11Op as exc:
            reason = str(exc)
    else:
        reason = (
            f"source arch {src_arch!r} is outside direct AArch64->PDP-11 recompiler scope"
            if drv is not None
            else "LiftResult did not carry raw LoadedDriver bytes for direct AArch64->PDP-11 recompilation"
        )

    if not native_recompiled:
        asm_src = _build_pdp11_stub_asm(reason)
        raw_img, labels = assemble_pdp11(asm_src, origin=0)
        fits_56kb = (src_size <= PDP11_UNIBUS_RAM_LIMIT) and (len(raw_img) <= PDP11_UNIBUS_RAM_LIMIT)

    data_off = labels.get("data_start", len(raw_img))
    text_sec = raw_img[:data_off]
    data_sec = raw_img[data_off:]
    entry_va = labels.get("p11_entry", 0)
    syms = {"_entry": entry_va}
    if "data_start" in labels:
        syms["_data"] = labels["data_start"]
    if "vregs" in labels:
        syms["_vregs"] = labels["vregs"]

    aout_bytes = package_pdp11_aout(text_sec, data=data_sec, entry=entry_va, symbols=syms)
    asm_path.write_text(asm_src, encoding="utf-8")
    out_path.write_bytes(aout_bytes)

    magic = struct.unpack_from("<H", aout_bytes, 0)[0]
    if magic != PDP11_AOUT_OMAGIC or not _looks_like_pdp11_aout(aout_bytes):
        errors.append(f"PDP-11 Unix V7 a.out validation failed (magic=0x{magic:04x}, size={len(aout_bytes)})")

    activation_note = (
        f"Native DEC PDP-11 machine code recompiled directly from {src_arch} into 1975 Research Unix V7 "
        f"0407 a.out ({len(text_sec)} B .text + {len(data_sec)} B .data, UNIBUS I/O @ 0xE300)."
        if native_recompiled
        else f"Structural 1975 Unix V7 0407 a.out stub + portable lifted C emitted ({reason})."
    )

    return Pdp11Audit(
        path=str(out_path),
        target="pdp11_unix_v7",
        source_arch=src_arch,
        format="PDP11_AOUT",
        size_bytes=len(aout_bytes),
        sha256=hashlib.sha256(aout_bytes).hexdigest(),
        native_pdp11_recompiled=native_recompiled,
        fits_56kb_unibus_ram=fits_56kb,
        magic=magic,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=activation_note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 3. UNIBUS DP8390 Hardware Model (0xE300..0xE30F) & Live Runners
# ============================================================================

class UnibusDp8390Model:
    """Clean-room UNIBUS (`0xE300..0xE30F` / `0161400..0161417`) DP8390/NE2000 NIC model."""

    def __init__(self, card_present: bool = True) -> None:
        self.card_present = card_present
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

    def io_read(self, addr: int, width: int = 1) -> Optional[int]:
        if not (PDP11_UNIBUS_NE2K_BASE <= addr <= PDP11_UNIBUS_NE2K_BASE + 0x0F):
            return None
        self.io_reads += 1
        if not self.card_present:
            return 0xFFFF if width == 2 else 0xFF
        off = addr - PDP11_UNIBUS_NE2K_BASE
        if width == 2 and off < 0x0F:
            return (self.regs[off] & 0xFF) | ((self.regs[off + 1] & 0xFF) << 8)
        return self.regs[off] & 0xFF

    def io_write(self, addr: int, val: int, width: int = 1) -> Optional[bool]:
        if not (PDP11_UNIBUS_NE2K_BASE <= addr <= PDP11_UNIBUS_NE2K_BASE + 0x0F):
            return None
        self.io_writes += 1
        if not self.card_present:
            return True
        if width == 2:
            self._write_byte(addr - PDP11_UNIBUS_NE2K_BASE, val & 0xFF)
            if addr - PDP11_UNIBUS_NE2K_BASE + 1 <= 0x0F:
                self._write_byte(addr - PDP11_UNIBUS_NE2K_BASE + 1, (val >> 8) & 0xFF)
            return True
        self._write_byte(addr - PDP11_UNIBUS_NE2K_BASE, val & 0xFF)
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
        if reg == 0x00:  # CR command register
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


def _run_pdp11_aout_on_interpreter(
    aout_bytes: bytes,
    *,
    card_present: bool = True,
) -> Dict[str, Any]:
    """Load a 1975 Unix V7 `0407` `a.out` and execute it on the independent Python `run_pdp11_cpu`."""
    _magic, a_text, a_data, _a_bss, _a_syms, a_entry, _unused, _flag = struct.unpack_from("<8H", aout_bytes, 0)
    body = aout_bytes[16 : 16 + a_text + a_data]
    nic = UnibusDp8390Model(card_present=card_present)
    trace = run_pdp11_cpu(
        body,
        a_entry,
        load_addr=0,
        sp=PDP11_HW_SP_INIT,
        io_read=nic.io_read,
        io_write=nic.io_write,
        max_steps=500_000,
    )
    return {
        "r0": trace.r[0],
        "sp": trace.r[6],
        "psw": trace.psw,
        "halted": trace.halted,
        "insns_executed": trace.insns_executed,
        "card_present": card_present,
        "init_regs_match": nic.init_regs_match(),
        "dma_bytes_written": nic.dma_bytes_written,
        "tx_kicked": nic.tx_kicked,
        "tx_frame_count": len(nic.tx_frames),
        "tx_frames": [fr.hex() for fr in nic.tx_frames],
        "tx_frames_raw": nic.tx_frames,
    }


def _run_lifted_pdp11_live_arm64(
    lift: LiftResult,
    *,
    card_present: bool = True,
    opt_level: str = "-O2",
) -> Dict[str, Any]:
    """Compile lifted PDP-11 C natively for Apple Silicon ARM64 (`-Wall -Wextra -Werror`) and execute."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct p11_dp8390 {{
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
}} p11_dp8390_t;

static uint32_t p11_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)width;
    p11_dp8390_t *nic = (p11_dp8390_t *)bus->user_ctx;
    if (addr < 0xE300u || addr > 0xE30Fu) return 0xFFu;
    if (!nic->card_present) return 0xFFu;
    return (uint32_t)nic->regs[addr - 0xE300u];
}}

static void p11_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)width;
    p11_dp8390_t *nic = (p11_dp8390_t *)bus->user_ctx;
    if (addr < 0xE300u || addr > 0xE30Fu) return;
    if (!nic->card_present) return;
    uint32_t reg = addr - 0xE300u;
    uint8_t b = (uint8_t)(val & 0xFFu);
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

static uint8_t g_ram[0xE000];
static p11_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = p11_mmio_read;
    bus.mmio_write = p11_mmio_write;
    janus_bus_map(&bus, 0x0000u, 0xE000u, g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xE000u, 0x2000u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_pdp11_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[6] = 0x{PDP11_HW_SP_INIT:04x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"r0\\":%u,\\"sp\\":%u,\\"psw\\":%u,\\"halted\\":%s,\\"block_count\\":%llu,"
           "\\"fault_count\\":%u,\\"trap_count\\":%u,\\"dma_bytes_written\\":%u,"
           "\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,\\"dcr\\":%u,"
           "\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           (unsigned)cpu.r[0],
           (unsigned)cpu.r[6],
           (unsigned)cpu.psw,
           cpu.halted ? "true" : "false",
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
    with tempfile.TemporaryDirectory(prefix="janus_p11_arm64_run_") as td:
        c_path = Path(td) / "harness.c"
        exe_path = Path(td) / "harness_arm64"
        c_path.write_text(harness_c, encoding="utf-8")
        cmd = [
            "clang",
            "-arch",
            "arm64",
            opt_level,
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            str(c_path),
            "-o",
            str(exe_path),
        ]
        _run_tool(cmd, "clang live Apple Silicon ARM64 PDP-11 runner")
        proc = _run_tool([str(exe_path)], "live Apple Silicon ARM64 PDP-11 execution")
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
# 4. PDP-11 Semantic & Differential Certifier (8 Cases + Mutation Control)
# ============================================================================

def certify_pdp11_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify DEC PDP-11 lifter semantics across 8 differential cases + assertion-guarded mutation control.

    Compares independent pure-Python `run_pdp11_cpu` against `clang -arch arm64 -O2 -Wall -Wextra -Werror`
    lifted C across:
      1. `alu_flags_add_sub_cmp`: `ADD`, `SUB`, `CMP`, `ADC`, `SBC`, `NEG`, `COM`, `INC`, `DEC`
      2. `byte_vs_word_modes`: `MOVB` sign-ext into reg vs `INCB`/`BISB`/`BICB` low-byte preservation + SP +/-2 rule
      3. `addressing_modes`: `(Rn)+`, `@(Rn)+`, `-(Rn)`, `@-(Rn)`, `X(Rn)`, `@X(Rn)`, `#imm`, `@#abs`
      4. `sob_and_branches`: `SOB` countdown + signed (`BGE`/`BLT`/`BGT`/`BLE`) & unsigned (`BHI`/`BLOS`/`BCC`/`BCS`)
      5. `swab_sxt_shifts`: `SWAB` low-byte N/Z quirk, `SXT`, `ROR/RORB`, `ROL/ROLB`, `ASR/ASRB`, `ASL/ASLB`
      6. `eis_ash_mul_div_xor`: `ASH`, `MUL` (even+odd reg), `DIV`, `XOR`
      7. `jsr_rts_stack_cc`: `JSR PC`, `JSR R5`/`RTS R5`, `CLC/SEC/CCC/SCC`
      8. `unix_v7_pdp11_unibus_aout`: Authentic 1975 Research Unix V7 UNIBUS DP8390 driver + absent-card guard
    """
    cases_asm: List[Tuple[str, str]] = [
        (
            "alu_flags_add_sub_cmp",
            """
            .org 0x0000
            MOV #0x7FFF, R0
            ADD #1, R0             ; R0=0x8000, N=1, Z=0, V=1, C=0
            MOV R0, @#0x0800
            MOV #0x1000, R1
            SUB #0x2000, R1        ; R1=0xF000, N=1, Z=0, V=0, C=1
            MOV R1, @#0x0802
            ADC R1                 ; R1=0xF001, C=0
            MOV R1, @#0x0804
            SEC
            SBC R1                 ; R1=0xF000
            NEG R1                 ; R1=0x1000, C=1
            MOV R1, @#0x0806
            COM R1                 ; R1=0xEFFF, C=1
            INC R1                 ; R1=0xF000
            DEC R1                 ; R1=0xEFFF
            CMP #0x0010, #0x0020   ; 0x10 - 0x20 -> N=1, C=1
            MOV R1, @#0x0808
            RTS PC
            """,
        ),
        (
            "byte_vs_word_modes",
            """
            .org 0x0000
            MOV #0x1234, R0
            MOVB #0x85, R0         ; MOVB to reg sign-extends -> 0xFF85!
            MOV R0, @#0x0800
            MOV #0x4400, R1
            BISB #0x25, R1         ; BISB preserves high byte -> 0x4425
            INCB R1                ; 0x4426
            BICB #0x06, R1         ; 0x4420
            MOV R1, @#0x0802
            ; Byte auto-inc on R2 steps by +1, while SP steps by +/-2 even in byte mode!
            MOV #0x0810, R2
            MOVB #0xAA, (R2)+
            MOVB #0xBB, (R2)+
            MOV R2, @#0x0804       ; expect 0x0812
            MOV SP, R3
            MOVB #0x55, -(SP)      ; SP decrements by 2!
            MOV SP, R4
            SUB R4, R3             ; R3 = old_SP - new_SP = 2
            MOV R3, @#0x0806
            MOVB (SP)+, R5         ; SP increments by 2, R5 = 0x0055
            MOV R5, @#0x0808
            RTS PC
            """,
        ),
        (
            "addressing_modes",
            """
            .org 0x0000
            ; Set up data & pointer table at 0x0820
            MOV #0x1122, @#0x0820
            MOV #0x3344, @#0x0822
            MOV #0x0820, @#0x0830
            MOV #0x0822, @#0x0832
            ; @(R0)+ autoincrement deferred
            MOV #0x0830, R0
            MOV @(R0)+, R1         ; R1=0x1122, R0=0x0832
            MOV @(R0)+, R2         ; R2=0x3344, R0=0x0834
            MOV R1, @#0x0800
            MOV R2, @#0x0802
            ; @-(R0) autodecrement deferred
            MOV @-(R0), R3         ; R0=0x0832, R3=0x3344
            MOV R3, @#0x0804
            ; X(Rn) indexed & @X(Rn) indexed deferred
            MOV #0x0810, R4
            MOV 0x10(R4), R5       ; [0x0820] = 0x1122
            MOV R5, @#0x0806
            MOV @0x22(R4), R5      ; [[0x0832]] = [0x0822] = 0x3344
            MOV R5, @#0x0808
            RTS PC
            """,
        ),
        (
            "sob_and_branches",
            """
            .org 0x0000
            CLR R0
            MOV #10, R1
        sum_lp:
            ADD R1, R0
            SOB R1, sum_lp         ; R0 = 55 (0x0037)
            MOV R0, @#0x0800
            ; Signed vs unsigned compare: 0xFFFF (-1) vs 0x0001 (+1)
            CLR R2
            CMP #0xFFFF, #0x0001
            BLT s_lt
            BR s_done
        s_lt:
            BIS #1, R2
        s_done:
            CMP #0xFFFF, #0x0001
            BHI u_hi
            BR u_done
        u_hi:
            BIS #2, R2
        u_done:
            CMP #5, #5
            BLE le_ok
            BR le_done
        le_ok:
            BIS #4, R2
        le_done:
            CMP #5, #3
            BGT gt_ok
            BR gt_done
        gt_ok:
            BIS #8, R2
        gt_done:
            MOV R2, @#0x0802       ; expect 0x000F
            RTS PC
            """,
        ),
        (
            "swab_sxt_shifts",
            """
            .org 0x0000
            MOV #0x8001, R0
            SWAB R0                ; R0=0x0180; low byte 0x80 -> N=1, Z=0!
            MOV R0, @#0x0800
            SXT R1                 ; N=1 -> R1=0xFFFF!
            MOV R1, @#0x0802
            MOV #0x0080, R2
            SWAB R2                ; R2=0x8000; low byte 0x00 -> N=0, Z=1!
            SXT R3                 ; N=0 -> R3=0x0000!
            MOV R3, @#0x0804
            MOV #0x8003, R4
            ASR R4                 ; 0xC001, C=1
            ROL R4                 ; 0x8003, C=1
            ROR R4                 ; 0xC001, C=1
            ASL R4                 ; 0x8002, C=1
            MOV R4, @#0x0806
            MOV #0x1281, R5
            ASRB R5                ; low byte 0x81 -> 0xC0, high byte 0x12 preserved!
            MOV R5, @#0x0808
            RTS PC
            """,
        ),
        (
            "eis_ash_mul_div_xor",
            """
            .org 0x0000
            MOV #0x0015, R0
            ASH #4, R0             ; R0 = 0x0150
            MOV R0, @#0x0800
            MOV #0x8000, R1
            ASH #-3, R1            ; arithmetic right shift -> 0xF000
            MOV R1, @#0x0802
            ; MUL even register pair (R2:R3 = 300 * 400 = 120000 = 0x0001D4C0)
            MOV #300, R2
            MUL #400, R2
            MOV R2, @#0x0804       ; hi = 0x0001
            MOV R3, @#0x0806       ; lo = 0xD4C0
            ; DIV signed 32-bit (R2:R3 = 120000) / 1000 -> q=120, rem=0
            DIV #1000, R2
            MOV R2, @#0x0808       ; 120
            MOV R3, @#0x080A       ; 0
            ; MUL odd register (R5 = -7 * 9 = -63 = 0xFFC1)
            MOV #-7, R5
            MUL #9, R5
            MOV R5, @#0x080C
            ; XOR Rn, dst
            MOV #0xA55A, R4
            XOR R4, @#0x080C
            RTS PC
            """,
        ),
        (
            "jsr_rts_stack_cc",
            """
            .org 0x0000
            MOV #10, R0
            JSR PC, add_five
            MOV R0, @#0x0800       ; 15
            MOV #0x1234, R5
            JSR R5, sub_r5         ; link via R5
            MOV R0, @#0x0802       ; 30
            MOV R5, @#0x0804       ; 0x1234 restored!
            SCC
            CCC
            SEC
            MOV #0, R1
            ADC R1
            MOV R1, @#0x0806       ; 1
            RTS PC
        add_five:
            ADD #5, R0
            RTS PC
        sub_r5:
            ADD R0, R0
            RTS R5
            """,
        ),
    ]

    values = []
    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_cpdp11_") as td:
        od = Path(td)
        # Cases 1..7: differential check against independent Python run_pdp11_cpu
        for cname, asm_src in cases_asm:
            code, syms = assemble_pdp11(asm_src, origin=0)
            aout = package_pdp11_aout(code, entry=0, symbols=syms)
            ref = run_pdp11_cpu(code, 0, load_addr=0, sp=PDP11_HW_SP_INIT)
            drv = load_driver_bytes(aout, name=f"cp11_{cname}.out")
            lifted = lift_pdp11_driver(drv, prefix="cp11", extra_roots=sorted(set(syms.values())), strict=True)
            c_src = lifted.c_source
            if inject_mutation:
                mut = c_src.replace(
                    "uint32_t sum = (uint32_t)dst + (uint32_t)src;",
                    "uint32_t sum = (uint32_t)dst + (uint32_t)src + 1u;",
                    1,
                )
                assert mut != c_src, "PDP-11 mutation control replacement did not match!"
                c_src = mut
            ref_mem = ", ".join(f"0x{b:02x}u" for b in ref.ram[0x0800:0x0820])
            guard = _machine_guard(
                "pdp11", cname, {**{f"r[{i}]": ref.r[i] for i in range(7)}, "psw": ref.psw},
                ref.ram[0x800:0x820], 0x800, inject_mutation,
            )
            runner = f'''
#include <stdio.h>
#include <string.h>
static const uint8_t k_ref_mem[32] = {{ {ref_mem} }};
int main(void) {{
    uint8_t ram[0xE000];
    memset(ram, 0, sizeof(ram));
    memcpy(ram + CP11_IMAGE_BASE, cp11_image_bytes, CP11_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, 0x0000u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_pdp11_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[6] = 0x{PDP11_HW_SP_INIT:04x}u;
    cp11_call(&cpu, CP11_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0 && !cpu.halted
        && cpu.r[0] == 0x{ref.r[0]:04x}u && cpu.r[1] == 0x{ref.r[1]:04x}u
        && cpu.r[2] == 0x{ref.r[2]:04x}u && cpu.r[3] == 0x{ref.r[3]:04x}u
        && cpu.r[4] == 0x{ref.r[4]:04x}u && cpu.r[5] == 0x{ref.r[5]:04x}u
        && cpu.r[6] == 0x{ref.r[6]:04x}u && (cpu.psw & 0x0Fu) == 0x{ref.psw & 0x0F:02x}u
        && memcmp(ram + 0x0800, k_ref_mem, 32) == 0);
    if (bus.trap_count || bus.fault_count) return 2;
    if (cpu.halted) return 2;
    {guard}
    puts(ok ? "PASS:{cname}" : "FAIL:{cname}");
    puts("DONE");
    return ok ? 0 : 1;
}}
'''
            cf, bf = od / f"{cname}.c", od / cname
            cf.write_text("#include <stdio.h>\n" + c_src + "\n" + runner, encoding="utf-8")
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
                raise RuntimeError(f"PDP-11 cert compile failed ({cname}):\n{p.stderr}")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            result = _semantic_report("pdp11", r, [cname])
            fails.extend(result.failures)
            values.extend(result.observed_values)

        # Case 8: Authentic 1975 Research Unix V7 UNIBUS DP8390 a.out + absent-card guard
        v7_aout = build_unix_v7_pdp11_ne2000_aout()
        exp_arp = expected_unix_v7_arp_frame()
        drv_v7 = load_driver_bytes(v7_aout, name="unix_v7_ne2k.out")
        lifted_v7 = lift_pdp11_driver(drv_v7, prefix="v7c", strict=True)
        if inject_mutation:
            mut_c = lifted_v7.c_source.replace(
                "uint16_t res = (uint16_t)(src - dst);",
                "uint16_t res = (uint16_t)(src - dst + 1u);",
                1,
            )
            assert mut_c != lifted_v7.c_source, "PDP-11 Unix V7 mutation replacement did not match!"
            lifted_v7 = LiftResult(
                c_source=mut_c,
                prefix=lifted_v7.prefix,
                driver_name=lifted_v7.driver_name,
                input_sha256=lifted_v7.input_sha256,
                arch=lifted_v7.arch,
                entry_va=lifted_v7.entry_va,
                block_count=lifted_v7.block_count,
                insn_count=lifted_v7.insn_count,
                discovered_vas=lifted_v7.discovered_vas,
                import_names=lifted_v7.import_names,
                vmm_services=lifted_v7.vmm_services,
                unsupported=lifted_v7.unsupported,
            )
        live_present = _run_lifted_pdp11_live_arm64(lifted_v7, card_present=True)
        live_absent = _run_lifted_pdp11_live_arm64(lifted_v7, card_present=False)
        ref_v7 = _run_pdp11_aout_on_interpreter(v7_aout, card_present=True)
        ok8 = (
            not live_present["halted"]
            and live_present["fault_count"] == 0
            and live_present["trap_count"] == 0
            and live_present["r0"] == 60
            and live_present["r0"] == ref_v7["r0"]
            and live_present["init_regs_match"]
            and live_present["tx_kicked"]
            and live_present["tx_frame_raw"] == exp_arp
            and ref_v7["tx_frames_raw"] == [exp_arp]
            and not live_absent["halted"]
            and not live_absent["fault_count"] and not live_absent["trap_count"]
            and live_present["tx_count"] == 1 and live_present["dma_bytes_written"] == 60
            and not live_absent["dma_bytes_written"]
            and live_absent["r0"] == 0xFFFF
            and not live_absent["tx_kicked"]
            and live_absent["tx_count"] == 0
        )
        if not ok8:
            fails.append("unix_v7_pdp11_unibus_aout")

    return RiscCertReport("pdp11", 8, 8 - len(fails), len(fails), fails, False, tuple(values))


# ============================================================================
# 5. Full 4-Leg Bidirectional Reversibility Verifier
# ============================================================================

def verify_modern_pdp11_unix_reversibility() -> Dict[str, Any]:
    """Prove all 4 bidirectional legs end-to-end (Modern ARM64 <-> 1975 Research Unix V7 PDP-11).

    Honors `JANUS_NO_ROSETTA=1` (100% native Apple Silicon ARM64 + pure-Python
    independent DEC PDP-11 reference CPU, zero external PDP-11 toolchains).
    """
    exp_modern_frame = expected_modern_arm64_arp_frame()
    exp_v7_frame = expected_unix_v7_arp_frame()

    with tempfile.TemporaryDirectory(prefix="janus_pdp11_verify_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # LEG 1: Forward (Modern ARM64 Unix ELF64 -> 1975 Unix V7 PDP-11 a.out)
        #        + absent-card negative control + source-level mutation control
        # ------------------------------------------------------------------
        mod_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)
        mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_unix_ne2k")
        leg1_audit = build_pdp11_unix_v7_target(mod_drv, out_dir=od / "leg1")
        leg1_aout = Path(leg1_audit.path).read_bytes()

        leg1_live = _run_pdp11_aout_on_interpreter(leg1_aout, card_present=True)
        leg1_absent = _run_pdp11_aout_on_interpreter(leg1_aout, card_present=False)

        mod_mut_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=True)
        mod_mut_drv = load_driver_bytes(mod_mut_raw, name="modern_arm64_unix_ne2k_mut")
        leg1_mut_audit = build_pdp11_unix_v7_target(mod_mut_drv, out_dir=od / "leg1_mut")
        leg1_mut_aout = Path(leg1_mut_audit.path).read_bytes()
        leg1_mut_run = _run_pdp11_aout_on_interpreter(leg1_mut_aout, card_present=True)

        leg1_ok = (
            mod_drv.fmt == "ELF64"
            and mod_drv.arch == "arm64"
            and "DriverEntry" in mod_drv.exports
            and "modern_arm64_ne2k_run" in mod_drv.exports
            and leg1_audit.valid
            and leg1_audit.native_pdp11_recompiled
            and leg1_audit.fits_56kb_unibus_ram
            and leg1_audit.magic == PDP11_AOUT_OMAGIC
            and not leg1_live["halted"]
            and leg1_live["r0"] == 60
            and leg1_live["init_regs_match"]
            and leg1_live["tx_kicked"]
            and leg1_live["tx_frames_raw"] == [exp_modern_frame]
            and SENTINEL_MODERN_TO_PDP11V7 in leg1_live["tx_frames_raw"][0]
            and not leg1_absent["halted"]
            and leg1_absent["r0"] == 0xFFFF
            and not leg1_absent["tx_kicked"]
            and leg1_absent["tx_frame_count"] == 0
            and leg1_mut_audit.native_pdp11_recompiled
            and not leg1_mut_run["halted"]
            and not leg1_mut_run["tx_kicked"]
            and leg1_mut_run["tx_frame_count"] == 0
        )

        # ------------------------------------------------------------------
        # LEG 2: Round-Trip Return (Emitted 1975 PDP-11 a.out -> Modern ARM64)
        # ------------------------------------------------------------------
        rt_drv = load_driver_bytes(leg1_aout, name="rt_modern_pdp11_v7.out")
        rt_lift = lift_pdp11_driver(rt_drv, prefix="rt_pdp11_v7", strict=True)
        rt_arm64_live = _run_lifted_pdp11_live_arm64(rt_lift, card_present=True)
        rt_arm64_absent = _run_lifted_pdp11_live_arm64(rt_lift, card_present=False)

        leg2_bit_exact = (
            rt_arm64_live["tx_frame_raw"] == exp_modern_frame
            and bool(leg1_live["tx_frames_raw"])
            and rt_arm64_live["tx_frame_raw"] == leg1_live["tx_frames_raw"][0]
        )
        leg2_ok = (
            rt_drv.fmt == "PDP11_AOUT"
            and rt_drv.arch == "pdp11"
            and rt_lift.block_count > 0
            and rt_lift.insn_count > 0
            and len(rt_lift.unsupported) == 0
            and not rt_arm64_live["halted"]
            and rt_arm64_live["fault_count"] == 0
            and rt_arm64_live["trap_count"] == 0
            and rt_arm64_live["r0"] == 60
            and rt_arm64_live["init_regs_match"]
            and rt_arm64_live["tx_kicked"]
            and leg2_bit_exact
            and not rt_arm64_absent["halted"]
            and rt_arm64_absent["r0"] == 0xFFFF
            and not rt_arm64_absent["tx_kicked"]
            and rt_arm64_absent["tx_count"] == 0
        )

        # ------------------------------------------------------------------
        # LEG 3: Reverse (Authentic 1975 Unix V7 PDP-11 a.out -> Modern ARM64
        #        + Linux 6.x ARM64 .ko + FreeBSD ARM64 .ko + Windows 11 ARM64 .sys)
        # ------------------------------------------------------------------
        orig_aout = build_unix_v7_pdp11_ne2000_aout()
        orig_drv = load_driver_bytes(orig_aout, name="unix_v7_1975_pdp11.out")
        orig_lift = lift_pdp11_driver(orig_drv, prefix="unix_v7_pdp11", strict=True)

        orig_arm64_live = _run_lifted_pdp11_live_arm64(orig_lift, card_present=True)
        orig_arm64_absent = _run_lifted_pdp11_live_arm64(orig_lift, card_present=False)
        orig_ref = _run_pdp11_aout_on_interpreter(orig_aout, card_present=True)

        linux_ko = build_linux_ko_shim(
            orig_lift,
            framework="network",
            out_dir=od / "leg3_linux_ko",
            target_arch="linux_arm64",
        )
        freebsd_ko = build_freebsd_ko_shim(
            orig_lift,
            framework="network",
            out_dir=od / "leg3_freebsd_ko",
            target_arch="freebsd_arm64",
        )
        win11_sys = build_win_os_shim_sys(
            orig_lift,
            framework="ndis",
            out_dir=od / "leg3_win11_sys",
            target_arch="arm64",
        )

        leg3_ok = (
            orig_drv.fmt == "PDP11_AOUT"
            and orig_drv.arch == "pdp11"
            and orig_lift.block_count > 0
            and orig_lift.insn_count > 0
            and len(orig_lift.unsupported) == 0
            and not orig_arm64_live["halted"]
            and orig_arm64_live["fault_count"] == 0
            and orig_arm64_live["trap_count"] == 0
            and orig_arm64_live["r0"] == 60
            and orig_arm64_live["r0"] == orig_ref["r0"]
            and orig_arm64_live["init_regs_match"]
            and orig_arm64_live["tx_kicked"]
            and orig_arm64_live["tx_frame_raw"] == exp_v7_frame
            and orig_ref["tx_frames_raw"] == [exp_v7_frame]
            and UNIX_V7_ARP_SENTINEL in orig_arm64_live["tx_frame_raw"]
            and not orig_arm64_absent["halted"]
            and orig_arm64_absent["r0"] == 0xFFFF
            and not orig_arm64_absent["tx_kicked"]
            and orig_arm64_absent["tx_count"] == 0
            and linux_ko.valid
            and linux_ko.wx_clean
            and freebsd_ko.valid
            and freebsd_ko.wx_clean
            and win11_sys.valid
            and win11_sys.hvci_wx_clean
        )

        # ------------------------------------------------------------------
        # LEG 4: PDP-11 Semantic/Differential Certifier (8 cases + mutation)
        # ------------------------------------------------------------------
        cert_rep = certify_pdp11_semantics(inject_mutation=False)
        cert_mut = certify_pdp11_semantics(inject_mutation=True)
        cert_rep.mutation_caught = mutation_detected(cert_rep, cert_mut)
        leg4_ok = (cert_rep.cases_passed == 8 and cert_rep.cases_failed == 0 and cert_rep.mutation_caught)

        return {
            "all_passed": bool(leg1_ok and leg2_ok and leg3_ok and leg4_ok),
            "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
            "leg1_forward_modern_arm64_to_pdp11_v7": {
                "passed": leg1_ok,
                "modern_elf64_size": len(mod_raw),
                "emitted_aout_size": leg1_audit.size_bytes,
                "emitted_aout_magic": f"0{leg1_audit.magic:04o}",
                "emitted_aout_sha256": leg1_audit.sha256,
                "native_pdp11_recompiled": leg1_audit.native_pdp11_recompiled,
                "fits_56kb_unibus_ram": leg1_audit.fits_56kb_unibus_ram,
                "live_pdp11_ret_r0": leg1_live["r0"],
                "live_pdp11_insns": leg1_live["insns_executed"],
                "live_pdp11_init_regs_match": leg1_live["init_regs_match"],
                "live_pdp11_tx_kicked": leg1_live["tx_kicked"],
                "live_pdp11_frame_len": len(leg1_live["tx_frames_raw"][0]) if leg1_live["tx_frames_raw"] else 0,
                "live_pdp11_sentinel_found": (
                    bool(leg1_live["tx_frames_raw"])
                    and SENTINEL_MODERN_TO_PDP11V7 in leg1_live["tx_frames_raw"][0]
                ),
                "absent_card_ret_r0": leg1_absent["r0"],
                "absent_card_tx_frames": leg1_absent["tx_frame_count"],
                "mutation_break_io_tx_kicked": leg1_mut_run["tx_kicked"],
                "mutation_break_io_tx_frames": leg1_mut_run["tx_frame_count"],
            },
            "leg2_roundtrip_pdp11_v7_to_modern_arm64": {
                "passed": leg2_ok,
                "reloaded_fmt": rt_drv.fmt,
                "reloaded_arch": rt_drv.arch,
                "blocks_lifted": rt_lift.block_count,
                "insns_lifted": rt_lift.insn_count,
                "unsupported_count": len(rt_lift.unsupported),
                "live_arm64_ret_r0": rt_arm64_live["r0"],
                "live_arm64_blocks_executed": rt_arm64_live["block_count"],
                "live_arm64_faults": rt_arm64_live["fault_count"],
                "live_arm64_traps": rt_arm64_live["trap_count"],
                "live_arm64_tx_kicked": rt_arm64_live["tx_kicked"],
                "live_arm64_frame_len": rt_arm64_live["tx_len"],
                "bit_exact_roundtrip_frame": leg2_bit_exact,
                "absent_card_ret_r0": rt_arm64_absent["r0"],
                "absent_card_tx_count": rt_arm64_absent["tx_count"],
            },
            "leg3_reverse_1975_v7_to_modern_oses": {
                "passed": leg3_ok,
                "aout_size": len(orig_aout),
                "blocks_lifted": orig_lift.block_count,
                "insns_lifted": orig_lift.insn_count,
                "unsupported_count": len(orig_lift.unsupported),
                "live_arm64_ret_r0": orig_arm64_live["r0"],
                "ref_pdp11_ret_r0": orig_ref["r0"],
                "live_arm64_tx_kicked": orig_arm64_live["tx_kicked"],
                "live_arm64_frame_len": orig_arm64_live["tx_len"],
                "sentinel_found": UNIX_V7_ARP_SENTINEL in orig_arm64_live["tx_frame_raw"],
                "diff_bit_exact_vs_pdp11_ref": (orig_arm64_live["tx_frame_raw"] == exp_v7_frame),
                "absent_card_ret_r0": orig_arm64_absent["r0"],
                "absent_card_tx_count": orig_arm64_absent["tx_count"],
                "linux_arm64_ko_valid": linux_ko.valid,
                "linux_arm64_ko_wx_clean": linux_ko.wx_clean,
                "linux_arm64_ko_size": linux_ko.size_bytes,
                "freebsd_arm64_ko_valid": freebsd_ko.valid,
                "freebsd_arm64_ko_wx_clean": freebsd_ko.wx_clean,
                "freebsd_arm64_ko_size": freebsd_ko.size_bytes,
                "win11_arm64_sys_valid": win11_sys.valid,
                "win11_arm64_sys_wx_clean": win11_sys.hvci_wx_clean,
                "win11_arm64_sys_size": win11_sys.size_bytes,
            },
            "leg4_pdp11_semantic_certifier": {
                "passed": leg4_ok,
                **asdict(cert_rep),
                "mutation_cases_failed": cert_mut.cases_failed,
                "mutation_evidence": "case_set_and_machine_values",
            },
        }


__all__ = [
    "PDP11_UNIBUS_RAM_LIMIT",
    "PDP11_MAX_IMAGE_SIZE",
    "MODERN_ARM64_ARP_MAC",
    "MODERN_ARM64_ARP_MAC_STR",
    "SENTINEL_MODERN_TO_PDP11V7",
    "Pdp11Audit",
    "UnibusDp8390Model",
    "expected_modern_arm64_arp_frame",
    "build_modern_arm64_unix_ne2000_drv",
    "build_pdp11_unix_v7_target",
    "certify_pdp11_semantics",
    "verify_modern_pdp11_unix_reversibility",
]
