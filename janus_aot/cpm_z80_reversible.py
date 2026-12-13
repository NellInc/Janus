"""Clean-room Modern ARM64 <-> 1974 Digital Research CP/M-80 Zilog Z80 (`.COM`)
Reversible Transcompiler, Bidirectional Verifier, and 8-Case Differential Certifier
for JANUS-AOT.

Implements full bidirectional driver transcompilation spanning 52 years of
microcomputer history (1974 Digital Research CP/M-80 Zilog Z80 S-100 / RC2014
port I/O <-> modern ARM64 Linux, macOS/Apple Silicon, and Windows 11), 100%
clean-room Apache-2.0, 100% Rosetta-free, with ZERO external Z80 toolchains:

  1. Modern ARM64 Hardware Driver (`build_modern_arm64_cpm_ne2000_drv`):
     - Compiles freestanding C with LLVM `clang -target aarch64-unknown-linux-gnu -O2`
       into a genuine ELF64 AArch64 relocatable driver driving DP8390 registers
       `mmio[0x00..0x0F]` (base passed in `x0`), probing presence (`mmio[7] == 0xFF`
       -> `0xFF`), and transmitting a 60-byte Ethernet ARP frame carrying
       `JANUS-ARM64-TO-CPM80-74!` (MAC `52:54:00:64:80:74`; `0x26 -> 0x21` STOP
       when `mutate_break_io=True`).
  2. Genuine AArch64 -> Native Zilog Z80 Machine-Code Recompiler
     (`build_cpm80_z80_target`):
     - Decodes compiled AArch64 machine code via Capstone `CS_ARCH_ARM64`, embeds
       `.rodata`/`.data` sections, translates each AArch64 instruction directly
       into native 8-bit/16-bit Zilog Z80 machine code using a compact 32-bit
       virtual register file in CP/M TPA RAM with `x0` mapped to synthetic I/O
       window `0xFF30..0xFF3F` dispatching real Z80 `IN A,(C)` / `OUT (C),A`
       port I/O on `0x30..0x3F`, assembles via `lift_z80.assemble_z80`, and
       packages as an authentic 1974 CP/M-80 `.COM` binary (`CpmZ80Audit`).
     - Emits an honest `native_z80_recompiled=False` structural `.COM` wrapper +
       portable C for non-ARM64, import-heavy, or oversized inputs.
  3. 8-Case Z80 Semantic & Differential Certifier (`certify_z80_semantics`):
     - Compares independent pure-Python `run_z80_cpu` against native Apple Silicon
       ARM64 compiled lifted C (`-O2 -Wall -Wextra -Werror`) across binary ALU +
       flags, `DAA` BCD, `CB` bit/shift/rotate, `LDIR`/`LDDR` block transfers,
       `IX+d`/`IY+d` indexed memory, `DJNZ` + conditional calls/jumps, port
       `IN`/`OUT` + `EXX`/`EX DE,HL`, and the authentic 1974 CP/M `.COM` DP8390
       + BDOS driver, with an assertion-guarded mutation control.
  4. Full 4-Leg Bidirectional Reversibility Proof
     (`verify_modern_cpm_z80_reversibility`):
     - Leg 1: Modern ARM64 -> 1974 CP/M Z80 `.COM` live on `run_z80_cpu` +
       absent-card & mutation controls + non-ARM64 fallback check.
     - Leg 2: Round-trip emitted `.COM` -> `lift_z80_driver(strict=True)` ->
       Apple Silicon ARM64 bit-exact 60-byte frame + absent-card guard.
     - Leg 3: Reverse authentic 1974 CP/M Z80 `.COM` -> Apple Silicon ARM64 live
       (bit-exact vs `run_z80_cpu` + BDOS capture) + Linux ARM64 `.ko` + Win11
       ARM64 `.sys`.
     - Leg 4: `certify_z80_semantics` `8/8` + mutation caught.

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
    _looks_like_cpm_z80,
    load_driver_bytes,
)
from .lift_arm64 import lift_arm64_driver
from .lift_x86 import LiftResult
from .lift_z80 import (
    CPM_NE2K_PORT_BASE,
    CPM_TPA_BASE,
    CPM_Z80_ARP_SENTINEL,
    assemble_z80,
    build_cpm80_z80_ne2000_com,
    expected_cpm80_arp_frame,
    lift_z80_driver,
    package_cpm_z80_com,
    run_z80_cpu,
)
from .linux_shims import build_linux_ko_shim
from .win_os_shims import build_win_os_shim_sys


# ============================================================================
# Constants & Audit Dataclass
# ============================================================================

CPM80_TPA_LIMIT = 60 * 1024          # 60 KB CP/M-80 TPA budget (61,440 bytes)
CPM80_MAX_IMAGE_SIZE = 0xB800        # 46 KB max code+data (below virtual & HW stacks)
CPM80_VSTACK_TOP = 0xE000            # 4 KB virtual ARM64 stack (0xD000..0xDFFF)
CPM80_HW_SP_INIT = 0xF000            # Native Z80 hardware SP (0xE000..0xEFFF)
CPM80_SYNTH_IO_BASE = 0xFF30         # Synthetic MMIO window -> Z80 I/O ports 0x30..0x3F
CPM80_RET_SENTINEL32 = 0xFFFFFFF0

MODERN_ARM64_CPM_MAC = bytes([0x52, 0x54, 0x00, 0x64, 0x80, 0x74])
MODERN_ARM64_CPM_MAC_STR = "52:54:00:64:80:74"
SENTINEL_ARM64_TO_CPM80 = b"JANUS-ARM64-TO-CPM80-74!"
assert len(SENTINEL_ARM64_TO_CPM80) == 24


@dataclass
class CpmZ80Audit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_z80_recompiled: bool
    fits_60kb_tpa: bool
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


class _UnsupportedZ80Op(Exception):
    """Raised when an input driver cannot be directly recompiled to native Zilog Z80."""


def _sanitize_ident(name: str) -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not out or out[0].isdigit():
        out = "z80_" + out
    return out


def _find_llvm_clang() -> str:
    brew_clang = Path("/opt/homebrew/opt/llvm/bin/clang")
    if brew_clang.is_file():
        return str(brew_clang)
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found for ARM64 CP/M driver build")


def _run_tool(cmd: List[str], label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def expected_modern_arm64_cpm_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the modern ARM64 driver."""
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(MODERN_ARM64_CPM_MAC)                         # 6..11:  Src MAC (52:54:00:64:80:74)
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(MODERN_ARM64_CPM_MAC)                         # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(SENTINEL_ARM64_TO_CPM80)                      # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


# ============================================================================
# 1. Modern ARM64 Hardware Driver Builder
# ============================================================================

def _modern_arm64_cpm_ne2000_c_source(mutate_break_io: bool = False) -> str:
    tx_cr = (
        "0x21u /* MUTATED: STOP instead of TXP|START */"
        if mutate_break_io
        else "0x26u /* Page 0, Abort DMA, TXP, START */"
    )
    frame = expected_modern_arm64_cpm_arp_frame()
    frame_rows: List[str] = []
    for i in range(0, len(frame), 12):
        chunk = frame[i : i + 12]
        frame_rows.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    frame_init = "\n".join(frame_rows)

    return f'''#include <stdint.h>

/* ============================================================================
 * JANUS-AOT Clean-Room Modern ARM64 DP8390/NE2000 Hardware Driver
 * Register window mmio[0x00..0x0F] (base passed in x0):
 *   +0x00 CR    +0x01 PSTART +0x02 PSTOP +0x03 BNRY
 *   +0x04 TPSR  +0x05 TBCR0  +0x06 TBCR1 +0x07 ISR
 *   +0x08 RSAR0 +0x09 RSAR1  +0x0A RBCR0 +0x0B RBCR1
 *   +0x0C RCR   +0x0D TCR    +0x0E DCR   +0x0F DATA
 * ============================================================================ */

__attribute__((used, visibility("default")))
const uint8_t k_modern_cpm_arp_frame[60] = {{
{frame_init}
}};

__attribute__((noinline, visibility("default"), used))
uint32_t modern_arm64_cpm_ne2k_run(volatile uint8_t *mmio) {{
    /* 1. Hardware presence probe at ISR (+0x07): floating bus reads 0xFF */
    if (mmio[0x07u] == 0xFFu) {{
        return 0xFFu;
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
    const uint8_t * volatile frame_ptr = k_modern_cpm_arp_frame;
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
    return modern_arm64_cpm_ne2k_run(mmio);
}}
'''


def build_modern_arm64_cpm_ne2000_drv(mutate_break_io: bool = False) -> bytes:
    """Compile a genuine freestanding LLVM AArch64 ELF64 `.o` DP8390/NE2000 driver.

    Transmits the 60-byte ARP frame carrying `JANUS-ARM64-TO-CPM80-74!`.
    When `mutate_break_io=True`, corrupts the TX trigger (`0x26 -> 0x21` STOP)
    in the C source prior to compilation as an end-to-end mutation control.
    """
    clang_bin = _find_llvm_clang()
    src = _modern_arm64_cpm_ne2000_c_source(mutate_break_io=mutate_break_io)
    with tempfile.TemporaryDirectory(prefix="janus_mod_a64_cpm_") as td:
        c_path = Path(td) / "modern_cpm_ne2k.c"
        obj_path = Path(td) / "modern_cpm_ne2k.o"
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
        _run_tool(cmd, "LLVM clang ARM64 ELF64 CP/M target driver")
        return obj_path.read_bytes()


# ============================================================================
# 2. Genuine AArch64 -> Native Zilog Z80 Machine-Code Recompiler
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
        raise _UnsupportedZ80Op(f"Unsupported ARM64 register id {reg_id}")
    return info


def _collect_arm64_embedded_sections(drv: LoadedDriver) -> List[Tuple[int, bytes, str]]:
    out: List[Tuple[int, bytes, str]] = []
    total = 0
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        if sec.vsize > 0x7000:
            raise _UnsupportedZ80Op(
                f"Section {sec.name!r} ({sec.vsize} B) exceeds 60 KB CP/M-80 TPA budget"
            )
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        lbl = f"z80_sec_{len(out)}"
        out.append((sec.vaddr & 0xFFFFFFFF, raw, lbl))
        total += len(raw)

    for sec in drv.sections:
        if not sec.executable or sec.vsize <= 0 or sec.vsize > 4096:
            continue
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image) and total + sec.vsize <= 0x6000:
            raw = bytes(drv.image[off : off + sec.vsize])
            lbl = f"z80_sec_{len(out)}"
            out.append((sec.vaddr & 0xFFFFFFFF, raw, lbl))
            total += len(raw)

    if total > 0x7800:
        raise _UnsupportedZ80Op(f"Embedded data ({total} B) exceeds 60 KB CP/M-80 TPA budget")
    return out


def _discover_arm64_blocks(drv: LoadedDriver) -> Tuple[Dict[int, capstone.CsInsn], List[int], Set[int]]:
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
                raise _UnsupportedZ80Op(f"Undecodable ARM64 word at 0x{va:x}: {raw4.hex()}")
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
                raise _UnsupportedZ80Op(f"Indirect ARM64 branch at 0x{va:x}: {mn} {ins.op_str}")
            va = next_va

    if not insns:
        raise _UnsupportedZ80Op("No reachable ARM64 instructions discovered")
    return insns, sorted(v for v in leaders if v in insns), call_returns


def _vreg_sym(idx: int) -> str:
    return f"vregs+{idx * 4}"


def _emit_load_imm32_z80(lines: List[str], dst_sym: str, val: int) -> None:
    v = val & 0xFFFFFFFF
    lo = v & 0xFFFF
    hi = (v >> 16) & 0xFFFF
    lines.append(f"    LD HL, 0x{lo:04X}")
    lines.append(f"    LD ({dst_sym}), HL")
    if hi != lo:
        lines.append(f"    LD HL, 0x{hi:04X}")
    lines.append(f"    LD ({dst_sym}+2), HL")


def _emit_copy32_z80(lines: List[str], dst_sym: str, src_sym: str) -> None:
    lines.append(f"    LD HL, ({src_sym})")
    lines.append(f"    LD ({dst_sym}), HL")
    lines.append(f"    LD HL, ({src_sym}+2)")
    lines.append(f"    LD ({dst_sym}+2), HL")


def _emit_read_vreg_z80(lines: List[str], reg_idx: Optional[int], dst_sym: str) -> None:
    if reg_idx is None:
        _emit_load_imm32_z80(lines, dst_sym, 0)
    else:
        _emit_copy32_z80(lines, dst_sym, _vreg_sym(reg_idx))


def _emit_write_vreg_z80(lines: List[str], reg_idx: Optional[int], src_sym: str) -> None:
    if reg_idx is None:
        return
    _emit_copy32_z80(lines, _vreg_sym(reg_idx), src_sym)


def _emit_apply_shift_ext_z80(lines: List[str], sym: str, op: Any) -> None:
    ext = getattr(op, "ext", 0)
    if ext == A64.ARM64_EXT_UXTB:
        lines.append("    XOR A")
        lines.append(f"    LD ({sym}+1), A")
        lines.append(f"    LD ({sym}+2), A")
        lines.append(f"    LD ({sym}+3), A")
    elif ext == A64.ARM64_EXT_UXTH:
        lines.append("    LD HL, 0")
        lines.append(f"    LD ({sym}+2), HL")
    elif ext == A64.ARM64_EXT_SXTB:
        if sym != "vtmp_r":
            _emit_copy32_z80(lines, "vtmp_r", sym)
        lines.append("    CALL rt_sxtb_r")
        if sym != "vtmp_r":
            _emit_copy32_z80(lines, sym, "vtmp_r")
    elif ext == A64.ARM64_EXT_SXTH:
        if sym != "vtmp_r":
            _emit_copy32_z80(lines, "vtmp_r", sym)
        lines.append("    CALL rt_sxth_r")
        if sym != "vtmp_r":
            _emit_copy32_z80(lines, sym, "vtmp_r")
    elif ext in (0, A64.ARM64_EXT_UXTW, A64.ARM64_EXT_SXTW, A64.ARM64_EXT_UXTX, A64.ARM64_EXT_SXTX):
        pass
    else:
        raise _UnsupportedZ80Op(f"Unsupported ARM64 operand extend type {ext}")

    sh_type = op.shift.type
    sh_val = op.shift.value
    if sh_type == A64.ARM64_SFT_INVALID or sh_val == 0:
        return
    if sh_val >= 32:
        if sh_type == A64.ARM64_SFT_ASR:
            lines.append(f"    LD A, ({sym}+3)")
            lines.append("    RLCA")
            lines.append("    SBC A, A")
            lines.append("    LD L, A")
            lines.append("    LD H, A")
            lines.append(f"    LD ({sym}), HL")
            lines.append(f"    LD ({sym}+2), HL")
        else:
            _emit_load_imm32_z80(lines, sym, 0)
        return
    if sym != "vtmp_b":
        _emit_copy32_z80(lines, "vtmp_b", sym)
    lines.append(f"    LD B, {sh_val}")
    if sh_type == A64.ARM64_SFT_LSL:
        lines.append("    CALL rt_lsl32_b")
    elif sh_type == A64.ARM64_SFT_LSR:
        lines.append("    CALL rt_lsr32_b")
    elif sh_type == A64.ARM64_SFT_ASR:
        lines.append("    CALL rt_asr32_b")
    elif sh_type == A64.ARM64_SFT_ROR:
        lines.append("    CALL rt_ror32_b")
    else:
        raise _UnsupportedZ80Op(f"Unsupported ARM64 shift type {sh_type}")
    if sym != "vtmp_b":
        _emit_copy32_z80(lines, sym, "vtmp_b")


def _emit_load_operand_z80(lines: List[str], op: Any, dst_sym: str) -> None:
    if op.type == A64.ARM64_OP_IMM:
        val = op.imm & 0xFFFFFFFF
        if op.shift.type == A64.ARM64_SFT_LSL and op.shift.value:
            val = (val << op.shift.value) & 0xFFFFFFFF
        _emit_load_imm32_z80(lines, dst_sym, val)
    elif op.type == A64.ARM64_OP_REG:
        r_idx, _w = _a64_reg_info(op.reg)
        _emit_read_vreg_z80(lines, r_idx, dst_sym)
        _emit_apply_shift_ext_z80(lines, dst_sym, op)
    else:
        raise _UnsupportedZ80Op(f"Unsupported ARM64 operand type {op.type}")


def _emit_mem_ea_z80(
    lines: List[str],
    ins: capstone.CsInsn,
    mem_op: Any,
    post_imm_op: Any = None,
) -> Tuple[Optional[int], int]:
    m = mem_op.mem
    base_idx, _ = _a64_reg_info(m.base)
    _emit_read_vreg_z80(lines, base_idx, "vtmp_a")

    has_idx = (m.index != 0)
    disp = m.disp

    if has_idx:
        idx_r, _ = _a64_reg_info(m.index)
        _emit_read_vreg_z80(lines, idx_r, "vtmp_b")
        _emit_apply_shift_ext_z80(lines, "vtmp_b", mem_op)
        lines.append("    CALL rt_add32")
        _emit_copy32_z80(lines, "vtmp_a", "vtmp_r")
    elif disp != 0:
        _emit_load_imm32_z80(lines, "vtmp_b", disp & 0xFFFFFFFF)
        lines.append("    CALL rt_add32")
        _emit_copy32_z80(lines, "vtmp_a", "vtmp_r")

    if ins.writeback and post_imm_op is None and base_idx is not None:
        _emit_write_vreg_z80(lines, base_idx, "vtmp_a")

    if post_imm_op is not None and post_imm_op.type == A64.ARM64_OP_IMM and base_idx is not None:
        return base_idx, int(post_imm_op.imm)
    return None, 0


def _emit_post_writeback_z80(lines: List[str], wb_base: Optional[int], wb_disp: int) -> None:
    if wb_base is None or wb_disp == 0:
        return
    _emit_read_vreg_z80(lines, wb_base, "vtmp_a")
    _emit_load_imm32_z80(lines, "vtmp_b", wb_disp & 0xFFFFFFFF)
    lines.append("    CALL rt_add32")
    _emit_write_vreg_z80(lines, wb_base, "vtmp_r")


def _emit_z80_runtime_lib(embedded_secs: List[Tuple[int, bytes, str]]) -> str:
    sec_entries: List[str] = []
    sec_blobs: List[str] = []
    for va32, raw, lbl in embedded_secs:
        va_lo = va32 & 0xFFFF
        va_hi = (va32 >> 16) & 0xFFFF
        sec_entries.append(f"    .word 0x{va_lo:04X}, 0x{va_hi:04X}, 0x{len(raw):04X}, {lbl}")
        sec_blobs.append(f"{lbl}:")
        for i in range(0, len(raw), 12):
            chunk = raw[i : i + 12]
            sec_blobs.append("    .byte " + ", ".join(f"0x{b:02X}" for b in chunk))
    sec_entries.append("    .word 0, 0, 0, 0")
    sec_table_asm = "\n".join(sec_entries)
    sec_blobs_asm = "\n".join(sec_blobs)

    return f"""
; ============================================================================
; JANUS-AOT Native Zilog Z80 32-bit Virtual AArch64 Runtime Helpers
; ============================================================================

; 32-bit ADD: vtmp_r = vtmp_a + vtmp_b
rt_add32:
    LD HL, (vtmp_a)
    LD DE, (vtmp_b)
    ADD HL, DE
    LD (vtmp_r), HL
    LD HL, (vtmp_a+2)
    LD DE, (vtmp_b+2)
    ADC HL, DE
    LD (vtmp_r+2), HL
    RET

; 32-bit ADDS: vtmp_r = vtmp_a + vtmp_b + ARM64 NZCV in vflags (N=80 Z=40 C=20 V=10)
rt_adds32:
    LD HL, (vtmp_a)
    LD DE, (vtmp_b)
    ADD HL, DE
    LD (vtmp_r), HL
    LD HL, (vtmp_a+2)
    LD DE, (vtmp_b+2)
    ADC HL, DE
    LD (vtmp_r+2), HL
    PUSH AF
    POP BC              ; C = Z80 F from ADC HL, DE
    LD B, 0
    BIT 7, C
    JR Z, rt_adds_nn
    SET 7, B
rt_adds_nn:
    BIT 0, C
    JR Z, rt_adds_nc
    SET 5, B
rt_adds_nc:
    BIT 2, C
    JR Z, rt_adds_nv
    SET 4, B
rt_adds_nv:
    LD HL, vtmp_r
    LD A, (HL)
    INC HL
    OR (HL)
    INC HL
    OR (HL)
    INC HL
    OR (HL)
    JR NZ, rt_adds_nz
    SET 6, B
rt_adds_nz:
    LD A, B
    LD (vflags), A
    RET

; 32-bit SUB: vtmp_r = vtmp_a - vtmp_b
rt_sub32:
    LD HL, (vtmp_a)
    LD DE, (vtmp_b)
    OR A
    SBC HL, DE
    LD (vtmp_r), HL
    LD HL, (vtmp_a+2)
    LD DE, (vtmp_b+2)
    SBC HL, DE
    LD (vtmp_r+2), HL
    RET

; 32-bit SUBS / CMP: vtmp_r = vtmp_a - vtmp_b + ARM64 NZCV (C = !borrow)
rt_subs32:
    LD HL, (vtmp_a)
    LD DE, (vtmp_b)
    OR A
    SBC HL, DE
    LD (vtmp_r), HL
    LD HL, (vtmp_a+2)
    LD DE, (vtmp_b+2)
    SBC HL, DE
    LD (vtmp_r+2), HL
    PUSH AF
    POP BC              ; C = Z80 F from SBC HL, DE (bit 0 = borrow)
    LD B, 0
    BIT 7, C
    JR Z, rt_subs_nn
    SET 7, B
rt_subs_nn:
    BIT 0, C
    JR NZ, rt_subs_nc
    SET 5, B            ; ARM64 C = !borrow
rt_subs_nc:
    BIT 2, C
    JR Z, rt_subs_nv
    SET 4, B
rt_subs_nv:
    LD HL, vtmp_r
    LD A, (HL)
    INC HL
    OR (HL)
    INC HL
    OR (HL)
    INC HL
    OR (HL)
    JR NZ, rt_subs_nz
    SET 6, B
rt_subs_nz:
    LD A, B
    LD (vflags), A
    RET

; 32-bit bitwise ops: vtmp_r = vtmp_a OP vtmp_b
rt_and32:
    LD HL, vtmp_a
    LD DE, vtmp_b
    LD IX, vtmp_r
    LD B, 4
rt_and_lp:
    LD A, (DE)
    AND (HL)
    LD (IX+0), A
    INC HL
    INC DE
    INC IX
    DJNZ rt_and_lp
    RET

rt_bic32:
    LD HL, vtmp_a
    LD DE, vtmp_b
    LD IX, vtmp_r
    LD B, 4
rt_bic_lp:
    LD A, (DE)
    CPL
    AND (HL)
    LD (IX+0), A
    INC HL
    INC DE
    INC IX
    DJNZ rt_bic_lp
    RET

rt_orr32:
    LD HL, vtmp_a
    LD DE, vtmp_b
    LD IX, vtmp_r
    LD B, 4
rt_orr_lp:
    LD A, (DE)
    OR (HL)
    LD (IX+0), A
    INC HL
    INC DE
    INC IX
    DJNZ rt_orr_lp
    RET

rt_eor32:
    LD HL, vtmp_a
    LD DE, vtmp_b
    LD IX, vtmp_r
    LD B, 4
rt_eor_lp:
    LD A, (DE)
    XOR (HL)
    LD (IX+0), A
    INC HL
    INC DE
    INC IX
    DJNZ rt_eor_lp
    RET

rt_not_r:
    LD HL, vtmp_r
    LD B, 4
rt_notr_lp:
    LD A, (HL)
    CPL
    LD (HL), A
    INC HL
    DJNZ rt_notr_lp
    RET

rt_not_b:
    LD HL, vtmp_b
    LD B, 4
rt_notb_lp:
    LD A, (HL)
    CPL
    LD (HL), A
    INC HL
    DJNZ rt_notb_lp
    RET

rt_sxtb_r:
    LD A, (vtmp_r)
    RLCA
    SBC A, A
    LD (vtmp_r+1), A
    LD (vtmp_r+2), A
    LD (vtmp_r+3), A
    RET

rt_sxth_r:
    LD A, (vtmp_r+1)
    RLCA
    SBC A, A
    LD (vtmp_r+2), A
    LD (vtmp_r+3), A
    RET

rt_set_nz_r:
    LD B, 0
    LD A, (vtmp_r+3)
    BIT 7, A
    JR Z, rt_snz_nn
    SET 7, B
rt_snz_nn:
    LD HL, vtmp_r
    LD A, (HL)
    INC HL
    OR (HL)
    INC HL
    OR (HL)
    INC HL
    OR (HL)
    JR NZ, rt_snz_nz
    SET 6, B
rt_snz_nz:
    LD A, B
    LD (vflags), A
    RET

; 32-bit shifts on vtmp_b by count in B (0..31)
rt_lsl32_b:
    LD A, B
    OR A
    RET Z
rt_lsl_lp:
    LD HL, vtmp_b
    SLA (HL)
    INC HL
    RL (HL)
    INC HL
    RL (HL)
    INC HL
    RL (HL)
    DJNZ rt_lsl_lp
    RET

rt_lsr32_b:
    LD A, B
    OR A
    RET Z
rt_lsr_lp:
    LD HL, vtmp_b+3
    SRL (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DJNZ rt_lsr_lp
    RET

rt_asr32_b:
    LD A, B
    OR A
    RET Z
rt_asr_lp:
    LD HL, vtmp_b+3
    SRA (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DJNZ rt_asr_lp
    RET

rt_ror32_b:
    LD A, B
    OR A
    RET Z
rt_ror_lp:
    LD A, (vtmp_b)
    RRA
    LD HL, vtmp_b+3
    RR (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DJNZ rt_ror_lp
    RET

; 32-bit multiply: vtmp_r = (vtmp_a * vtmp_b) & 0xFFFFFFFF
rt_mul32:
    LD HL, 0
    LD (vtmp_r), HL
    LD (vtmp_r+2), HL
    LD HL, (vtmp_a)
    LD (vtmp_s), HL
    LD HL, (vtmp_a+2)
    LD (vtmp_s+2), HL
    LD B, 32
rt_mul_lp:
    LD A, (vtmp_b)
    BIT 0, A
    JR Z, rt_mul_skip
    LD HL, (vtmp_r)
    LD DE, (vtmp_s)
    ADD HL, DE
    LD (vtmp_r), HL
    LD HL, (vtmp_r+2)
    LD DE, (vtmp_s+2)
    ADC HL, DE
    LD (vtmp_r+2), HL
rt_mul_skip:
    LD HL, vtmp_s
    SLA (HL)
    INC HL
    RL (HL)
    INC HL
    RL (HL)
    INC HL
    RL (HL)
    LD HL, vtmp_b+3
    SRL (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DEC HL
    RR (HL)
    DJNZ rt_mul_lp
    RET

; Translate 32-bit ARM64 EA in vtmp_a:
;   - If synthetic I/O window 0x0000FF30..0x0000FF3F: returns C=1, C-reg=port (0x30..0x3F)
;   - Otherwise: returns C=0, HL=16-bit Z80 RAM address
rt_xlat_ea:
    LD HL, (vtmp_a+2)
    LD A, H
    OR L
    JR NZ, rt_xlat_scan
    LD HL, (vtmp_a)
    LD A, H
    CP 0xFF
    JR NZ, rt_xlat_scan
    LD A, L
    AND 0xF0
    CP 0x30
    JR NZ, rt_xlat_scan
    LD C, L
    SCF
    RET
rt_xlat_scan:
    LD IX, vsec_table
rt_xlat_lp:
    LD E, (IX+4)
    LD D, (IX+5)
    LD A, D
    OR E
    JR Z, rt_xlat_ram
    LD HL, (vtmp_a)
    LD C, (IX+0)
    LD B, (IX+1)
    OR A
    SBC HL, BC
    PUSH HL
    LD HL, (vtmp_a+2)
    LD C, (IX+2)
    LD B, (IX+3)
    SBC HL, BC
    LD A, H
    OR L
    POP HL
    JR NZ, rt_xlat_next
    PUSH HL
    OR A
    SBC HL, DE
    POP HL
    JR NC, rt_xlat_next
    LD E, (IX+6)
    LD D, (IX+7)
    ADD HL, DE
    OR A
    RET
rt_xlat_next:
    LD DE, 8
    ADD IX, DE
    JR rt_xlat_lp
rt_xlat_ram:
    LD HL, (vtmp_a)
    OR A
    RET

; Memory & Port I/O Loads/Stores: EA in vtmp_a -> vtmp_r / value from vtmp_b
rt_ldrb:
    CALL rt_xlat_ea
    JR C, rt_ldrb_io
    LD A, (HL)
    JR rt_ldrb_st
rt_ldrb_io:
    IN A, (C)
rt_ldrb_st:
    LD (vtmp_r), A
    XOR A
    LD (vtmp_r+1), A
    LD (vtmp_r+2), A
    LD (vtmp_r+3), A
    RET

rt_ldrsb:
    CALL rt_xlat_ea
    JR C, rt_ldrsb_io
    LD A, (HL)
    JR rt_ldrsb_st
rt_ldrsb_io:
    IN A, (C)
rt_ldrsb_st:
    LD (vtmp_r), A
    JP rt_sxtb_r

rt_ldrh:
    CALL rt_xlat_ea
    LD E, (HL)
    INC HL
    LD D, (HL)
    LD (vtmp_r), DE
    LD HL, 0
    LD (vtmp_r+2), HL
    RET

rt_ldrsh:
    CALL rt_xlat_ea
    LD E, (HL)
    INC HL
    LD D, (HL)
    LD (vtmp_r), DE
    JP rt_sxth_r

rt_ldr32:
    CALL rt_xlat_ea
    LD DE, vtmp_r
    LD BC, 4
    LDIR
    RET

rt_strb:
    CALL rt_xlat_ea
    LD A, (vtmp_b)
    JR C, rt_strb_io
    LD (HL), A
    RET
rt_strb_io:
    OUT (C), A
    RET

rt_strh:
    CALL rt_xlat_ea
    LD DE, (vtmp_b)
    LD (HL), E
    INC HL
    LD (HL), D
    RET

rt_str32:
    CALL rt_xlat_ea
    EX DE, HL
    LD HL, vtmp_b
    LD BC, 4
    LDIR
    RET

rt_str64:
    CALL rt_xlat_ea
    EX DE, HL
    LD HL, vtmp_b
    LD BC, 4
    LDIR
    XOR A
    LD (DE), A
    INC DE
    LD (DE), A
    INC DE
    LD (DE), A
    INC DE
    LD (DE), A
    RET

; ARM64 Condition Evaluators -> A=1 (NZ) if true, A=0 (Z) if false
rt_c_true:
    LD A, 1
    OR A
    RET
rt_c_false:
    XOR A
    RET

rt_cond_eq:
    LD A, (vflags)
    AND 0x40
    JP NZ, rt_c_true
    JP rt_c_false

rt_cond_ne:
    LD A, (vflags)
    AND 0x40
    JP Z, rt_c_true
    JP rt_c_false

rt_cond_cs:
    LD A, (vflags)
    AND 0x20
    JP NZ, rt_c_true
    JP rt_c_false

rt_cond_cc:
    LD A, (vflags)
    AND 0x20
    JP Z, rt_c_true
    JP rt_c_false

rt_cond_mi:
    LD A, (vflags)
    AND 0x80
    JP NZ, rt_c_true
    JP rt_c_false

rt_cond_pl:
    LD A, (vflags)
    AND 0x80
    JP Z, rt_c_true
    JP rt_c_false

rt_cond_vs:
    LD A, (vflags)
    AND 0x10
    JP NZ, rt_c_true
    JP rt_c_false

rt_cond_vc:
    LD A, (vflags)
    AND 0x10
    JP Z, rt_c_true
    JP rt_c_false

rt_cond_hi:
    LD A, (vflags)
    AND 0x60
    CP 0x20
    JP Z, rt_c_true
    JP rt_c_false

rt_cond_ls:
    LD A, (vflags)
    AND 0x60
    CP 0x20
    JP NZ, rt_c_true
    JP rt_c_false

rt_cond_ge:
    LD A, (vflags)
    LD B, A
    SLA B
    SLA B
    SLA B
    XOR B
    AND 0x80
    JP Z, rt_c_true
    JP rt_c_false

rt_cond_lt:
    LD A, (vflags)
    LD B, A
    SLA B
    SLA B
    SLA B
    XOR B
    AND 0x80
    JP NZ, rt_c_true
    JP rt_c_false

rt_cond_gt:
    LD A, (vflags)
    BIT 6, A
    JP NZ, rt_c_false
    JP rt_cond_ge

rt_cond_le:
    LD A, (vflags)
    BIT 6, A
    JP NZ, rt_c_true
    JP rt_cond_lt

rt_cond_al:
    JP rt_c_true

; ============================================================================
; Data Tables, Virtual Register File & Embedded Driver Sections
; ============================================================================
vsec_table:
{sec_table_asm}
vregs:
    .fill 128, 0
vtmp_a:
    .word 0, 0
vtmp_b:
    .word 0, 0
vtmp_r:
    .word 0, 0
vtmp_s:
    .word 0, 0
vflags:
    .byte 0
{sec_blobs_asm}
"""


def _translate_arm64_to_z80_asm(drv: LoadedDriver) -> str:
    """Translate a freestanding compiled ARM64 driver directly into native Zilog Z80 assembly."""
    if drv.arch != "arm64":
        raise _UnsupportedZ80Op(f"Direct Z80 recompiler requires arch='arm64', got {drv.arch!r}")
    if drv.imports:
        imp_list = ", ".join(ie.full_name for ie in drv.imports[:4])
        raise _UnsupportedZ80Op(
            f"Input ARM64 driver has {len(drv.imports)} unresolved external kernel imports ({imp_list})"
        )

    embedded_secs = _collect_arm64_embedded_sections(drv)
    insns, _leaders, call_returns = _discover_arm64_blocks(drv)

    seq_counter = 0

    def next_lbl(prefix: str) -> str:
        nonlocal seq_counter
        seq_counter += 1
        return f"{prefix}_{seq_counter}"

    header = f"""; JANUS-AOT Genuine AArch64 -> Native Zilog Z80 Static Recompiler Output
; Source: {drv.name} ({drv.fmt}/{drv.arch}, entry=0x{drv.entry_va:x})
; Target: 1974 Digital Research CP/M-80 Zilog Z80 (.COM TPA @ $0100, I/O ports $30..$3F)
    .org $0100
    JP z80_entry
    .ascii "JANUS-CPM80\\0\\0"

z80_entry:
    ; Zero 32 x 32-bit virtual ARM64 register file (128 bytes) using LDIR
    XOR A
    LD (vregs), A
    LD HL, vregs
    LD DE, vregs+1
    LD BC, 127
    LDIR
    XOR A
    LD (vflags), A
    ; Initialize x0 = 0x0000FF30 (synthetic I/O -> ports $30..$3F), sp = $E000, lr = $FFFFFFF0
    LD HL, 0x{CPM80_SYNTH_IO_BASE:04X}
    LD (vregs), HL
    LD HL, 0x0000
    LD (vregs+2), HL
    LD HL, 0x{CPM80_VSTACK_TOP:04X}
    LD (vregs+124), HL
    LD HL, 0x0000
    LD (vregs+126), HL
    LD HL, 0x{CPM80_RET_SENTINEL32 & 0xFFFF:04X}
    LD (vregs+120), HL
    LD HL, 0x{(CPM80_RET_SENTINEL32 >> 16) & 0xFFFF:04X}
    LD (vregs+122), HL
    JP a64_{drv.entry_va:x}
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
            body.append("    JP z80_ret_dispatch")
            continue

        if mn == "b":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            body.append(f"    JP a64_{tgt:x}")
            continue

        if mn == "bl":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            ret_va = (va + 4) & 0xFFFFFFFF
            _emit_load_imm32_z80(body, _vreg_sym(30), ret_va)
            body.append(f"    JP a64_{tgt:x}")
            continue

        if mn in _A64_BRANCH_CC:
            cc = _A64_BRANCH_CC[mn]
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            body.append(f"    CALL rt_cond_{cc}")
            body.append(f"    JP NZ, a64_{tgt:x}")
            continue

        if mn in ("cbz", "cbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
            _emit_read_vreg_z80(body, r_idx, "vtmp_a")
            body.append("    LD HL, vtmp_a")
            body.append("    LD A, (HL)")
            body.append("    INC HL")
            body.append("    OR (HL)")
            body.append("    INC HL")
            body.append("    OR (HL)")
            body.append("    INC HL")
            body.append("    OR (HL)")
            body.append(f"    JP {'Z' if mn == 'cbz' else 'NZ'}, a64_{tgt:x}")
            continue

        if mn in ("tbz", "tbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            bit_pos = int(ops[1].imm)
            tgt = ops[2].imm & 0xFFFFFFFFFFFFFFFF
            if bit_pos >= 32:
                if mn == "tbz":
                    body.append(f"    JP a64_{tgt:x}")
            else:
                _emit_read_vreg_z80(body, r_idx, "vtmp_a")
                byte_off = bit_pos >> 3
                bit_in_byte = bit_pos & 7
                body.append(f"    LD A, (vtmp_a+{byte_off})")
                body.append(f"    BIT {bit_in_byte}, A")
                body.append(f"    JP {'Z' if mn == 'tbz' else 'NZ'}, a64_{tgt:x}")
            continue

        if mn in ("adr", "adrp"):
            rd, _ = _a64_reg_info(ops[0].reg)
            target_va32 = ops[1].imm & 0xFFFFFFFF
            _emit_load_imm32_z80(body, "vtmp_r", target_va32)
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("mov", "movz"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_r")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn == "movn":
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_r")
            body.append("    CALL rt_not_r")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn == "movk":
            rd, _ = _a64_reg_info(ops[0].reg)
            imm16 = ops[1].imm & 0xFFFF
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if rd is not None:
                if sh == 0:
                    body.append(f"    LD HL, 0x{imm16:04X}")
                    body.append(f"    LD ({_vreg_sym(rd)}), HL")
                elif sh == 16:
                    body.append(f"    LD HL, 0x{imm16:04X}")
                    body.append(f"    LD ({_vreg_sym(rd)}+2), HL")
            continue

        if mn == "mvn":
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_r")
            body.append("    CALL rt_not_r")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_r")
            if mn == "uxtb":
                body.append("    XOR A")
                body.append("    LD (vtmp_r+1), A")
                body.append("    LD (vtmp_r+2), A")
                body.append("    LD (vtmp_r+3), A")
            elif mn == "uxth":
                body.append("    LD HL, 0")
                body.append("    LD (vtmp_r+2), HL")
            elif mn == "sxtb":
                body.append("    CALL rt_sxtb_r")
            elif mn == "sxth":
                body.append("    CALL rt_sxth_r")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_a")
            _emit_load_operand_z80(body, ops[2], "vtmp_b")
            body.append(f"    CALL rt_{mn}32")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("cmp", "cmn"):
            _emit_load_operand_z80(body, ops[0], "vtmp_a")
            _emit_load_operand_z80(body, ops[1], "vtmp_b")
            body.append(f"    CALL {'rt_subs32' if mn == 'cmp' else 'rt_adds32'}")
            continue

        if mn in ("neg", "negs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_imm32_z80(body, "vtmp_a", 0)
            _emit_load_operand_z80(body, ops[1], "vtmp_b")
            body.append(f"    CALL {'rt_subs32' if mn == 'negs' else 'rt_sub32'}")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("and", "ands", "bic", "bics", "orr", "orn", "eor", "eon"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_a")
            _emit_load_operand_z80(body, ops[2], "vtmp_b")
            if mn in ("orn", "eon"):
                body.append("    CALL rt_not_b")
            rt_map = {
                "and": "rt_and32", "ands": "rt_and32",
                "bic": "rt_bic32", "bics": "rt_bic32",
                "orr": "rt_orr32", "orn": "rt_orr32",
                "eor": "rt_eor32", "eon": "rt_eor32",
            }
            body.append(f"    CALL {rt_map[mn]}")
            if mn in ("ands", "bics"):
                body.append("    CALL rt_set_nz_r")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn == "tst":
            _emit_load_operand_z80(body, ops[0], "vtmp_a")
            _emit_load_operand_z80(body, ops[1], "vtmp_b")
            body.append("    CALL rt_and32")
            body.append("    CALL rt_set_nz_r")
            continue

        if mn in ("lsl", "lsr", "asr", "ror"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_b")
            if ops[2].type == A64.ARM64_OP_IMM:
                cnt = ops[2].imm & 31
                body.append(f"    LD B, {cnt}")
            else:
                _emit_load_operand_z80(body, ops[2], "vtmp_a")
                body.append("    LD A, (vtmp_a)")
                body.append("    AND 0x1F")
                body.append("    LD B, A")
            body.append(f"    CALL rt_{mn}32_b")
            _emit_write_vreg_z80(body, rd, "vtmp_b")
            continue

        if mn in ("ubfx", "sbfx"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_b")
            lsb = int(ops[2].imm) & 31
            width = int(ops[3].imm)
            if mn == "ubfx":
                if lsb > 0:
                    body.append(f"    LD B, {lsb}")
                    body.append("    CALL rt_lsr32_b")
                if width < 32:
                    mask = (1 << width) - 1
                    _emit_copy32_z80(body, "vtmp_a", "vtmp_b")
                    _emit_load_imm32_z80(body, "vtmp_b", mask)
                    body.append("    CALL rt_and32")
                    _emit_write_vreg_z80(body, rd, "vtmp_r")
                else:
                    _emit_write_vreg_z80(body, rd, "vtmp_b")
            else:
                lsh = 32 - (lsb + width)
                rsh = 32 - width
                if lsh > 0:
                    body.append(f"    LD B, {lsh}")
                    body.append("    CALL rt_lsl32_b")
                if rsh > 0:
                    body.append(f"    LD B, {rsh}")
                    body.append("    CALL rt_asr32_b")
                _emit_write_vreg_z80(body, rd, "vtmp_b")
            continue

        if mn in ("mul", "madd", "msub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _emit_load_operand_z80(body, ops[1], "vtmp_a")
            _emit_load_operand_z80(body, ops[2], "vtmp_b")
            body.append("    CALL rt_mul32")
            if mn in ("madd", "msub"):
                _emit_load_operand_z80(body, ops[3], "vtmp_a")
                _emit_copy32_z80(body, "vtmp_b", "vtmp_r")
                body.append(f"    CALL {'rt_add32' if mn == 'madd' else 'rt_sub32'}")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
            cc = _A64_CC_CONST_TO_NAME.get(ins.cc, "al")
            rd, _ = _a64_reg_info(ops[0].reg)
            lbl_f = next_lbl("csel_f")
            lbl_d = next_lbl("csel_d")
            body.append(f"    CALL rt_cond_{cc}")
            body.append(f"    JP Z, {lbl_f}")
            if mn == "cset":
                _emit_load_imm32_z80(body, "vtmp_r", 1)
            elif mn == "csetm":
                _emit_load_imm32_z80(body, "vtmp_r", 0xFFFFFFFF)
            elif mn in ("cinc", "cinv", "cneg"):
                _emit_load_operand_z80(body, ops[1], "vtmp_a")
                if mn == "cinc":
                    _emit_load_imm32_z80(body, "vtmp_b", 1)
                    body.append("    CALL rt_add32")
                elif mn == "cinv":
                    _emit_copy32_z80(body, "vtmp_r", "vtmp_a")
                    body.append("    CALL rt_not_r")
                else:
                    _emit_copy32_z80(body, "vtmp_b", "vtmp_a")
                    _emit_load_imm32_z80(body, "vtmp_a", 0)
                    body.append("    CALL rt_sub32")
            else:
                _emit_load_operand_z80(body, ops[1], "vtmp_r")
            body.append(f"    JP {lbl_d}")
            body.append(f"{lbl_f}:")
            if mn in ("cset", "csetm"):
                _emit_load_imm32_z80(body, "vtmp_r", 0)
            elif mn in ("cinc", "cinv", "cneg"):
                _emit_load_operand_z80(body, ops[1], "vtmp_r")
            elif mn == "csel":
                _emit_load_operand_z80(body, ops[2], "vtmp_r")
            elif mn == "csinc":
                _emit_load_operand_z80(body, ops[2], "vtmp_a")
                _emit_load_imm32_z80(body, "vtmp_b", 1)
                body.append("    CALL rt_add32")
            elif mn == "csinv":
                _emit_load_operand_z80(body, ops[2], "vtmp_r")
                body.append("    CALL rt_not_r")
            elif mn == "csneg":
                _emit_load_imm32_z80(body, "vtmp_a", 0)
                _emit_load_operand_z80(body, ops[2], "vtmp_b")
                body.append("    CALL rt_sub32")
            body.append(f"{lbl_d}:")
            _emit_write_vreg_z80(body, rd, "vtmp_r")
            continue

        if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw"):
            rt, _w = _a64_reg_info(ops[0].reg)
            if ops[1].type == A64.ARM64_OP_IMM:
                _emit_load_imm32_z80(body, "vtmp_a", ops[1].imm & 0xFFFFFFFF)
                wb_base, wb_disp = None, 0
            else:
                post_op = ops[2] if len(ops) >= 3 else None
                wb_base, wb_disp = _emit_mem_ea_z80(body, ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                body.append("    CALL rt_ldrb")
            elif mn in ("ldrsb", "ldursb"):
                body.append("    CALL rt_ldrsb")
            elif mn in ("ldrh", "ldurh"):
                body.append("    CALL rt_ldrh")
            elif mn in ("ldrsh", "ldursh"):
                body.append("    CALL rt_ldrsh")
            else:
                body.append("    CALL rt_ldr32")
            _emit_write_vreg_z80(body, rt, "vtmp_r")
            _emit_post_writeback_z80(body, wb_base, wb_disp)
            continue

        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, rw = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_base, wb_disp = _emit_mem_ea_z80(body, ins, ops[1], post_op)
            _emit_read_vreg_z80(body, rt, "vtmp_b")
            if mn in ("strb", "sturb"):
                body.append("    CALL rt_strb")
            elif mn in ("strh", "sturh"):
                body.append("    CALL rt_strh")
            elif rw == 64:
                body.append("    CALL rt_str64")
            else:
                body.append("    CALL rt_str32")
            _emit_post_writeback_z80(body, wb_base, wb_disp)
            continue

        if mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_base, wb_disp = _emit_mem_ea_z80(body, ins, ops[2], post_op)
            _emit_copy32_z80(body, "vtmp_s", "vtmp_a")
            if mn == "ldp":
                body.append("    CALL rt_ldr32")
                _emit_write_vreg_z80(body, r1, "vtmp_r")
                _emit_copy32_z80(body, "vtmp_a", "vtmp_s")
                _emit_load_imm32_z80(body, "vtmp_b", step)
                body.append("    CALL rt_add32")
                _emit_copy32_z80(body, "vtmp_a", "vtmp_r")
                body.append("    CALL rt_ldr32")
                _emit_write_vreg_z80(body, r2, "vtmp_r")
            else:
                _emit_read_vreg_z80(body, r1, "vtmp_b")
                body.append(f"    CALL {'rt_str64' if rw == 64 else 'rt_str32'}")
                _emit_copy32_z80(body, "vtmp_a", "vtmp_s")
                _emit_load_imm32_z80(body, "vtmp_b", step)
                body.append("    CALL rt_add32")
                _emit_copy32_z80(body, "vtmp_a", "vtmp_r")
                _emit_read_vreg_z80(body, r2, "vtmp_b")
                body.append(f"    CALL {'rt_str64' if rw == 64 else 'rt_str32'}")
            _emit_post_writeback_z80(body, wb_base, wb_disp)
            continue

        raise _UnsupportedZ80Op(f"Unsupported ARM64 instruction at 0x{va:x}: {mn} {ins.op_str}")

    ret_disp: List[str] = ["z80_ret_dispatch:"]
    for rva in sorted(call_returns):
        lo = rva & 0xFFFF
        hi = (rva >> 16) & 0xFFFF
        sk = next_lbl("ret_skip")
        ret_disp.append("    LD HL, (vregs+120)")
        ret_disp.append(f"    LD DE, 0x{lo:04X}")
        ret_disp.append("    OR A")
        ret_disp.append("    SBC HL, DE")
        ret_disp.append(f"    JR NZ, {sk}")
        ret_disp.append("    LD HL, (vregs+122)")
        ret_disp.append(f"    LD DE, 0x{hi:04X}")
        ret_disp.append("    OR A")
        ret_disp.append("    SBC HL, DE")
        ret_disp.append(f"    JP Z, a64_{rva:x}")
        ret_disp.append(f"{sk}:")
    ret_disp.append("    ; Final return to CP/M-80 caller: return low 8 bits of x0 in A")
    ret_disp.append("    LD A, (vregs)")
    ret_disp.append("    RET")

    runtime_lib = _emit_z80_runtime_lib(embedded_secs)
    return header + "\n" + "\n".join(body) + "\n\n" + "\n".join(ret_disp) + "\n" + runtime_lib


def _build_z80_stub_asm(reason: str) -> str:
    safe_reason = re.sub(r"[^\x20-\x7E]", " ", reason)[:120]
    return f"""; JANUS-AOT 1974 Digital Research CP/M-80 Zilog Z80 structural .COM wrapper
; Direct native Z80 recompilation unavailable: {safe_reason}
    .org $0100
    JP z80_entry
    .ascii "JANUS-CPM80\\0\\0"
z80_entry:
    LD A, 0xFF
    RET
"""


def _extract_source_driver_and_c(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], str, str, str, int]:
    if isinstance(source, LoadedDriver):
        drv = source
        if drv.arch == "arm64":
            c_src = lift_arm64_driver(drv, strict=False).c_source
        elif drv.arch == "z80":
            c_src = lift_z80_driver(drv, strict=False).c_source
        else:
            c_src = f"/* Portable JANUS-AOT C source placeholder for {drv.name} ({drv.arch}) */\n"
        return drv, drv.arch, drv.name, c_src, max(drv.raw_size, len(drv.image))

    raw_drv = getattr(source, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, source.c_source, max(raw_drv.raw_size, len(raw_drv.image))
    img_sz = int(getattr(source, "image_size", len(source.c_source)))
    return None, source.arch, source.driver_name, source.c_source, img_sz


def build_cpm80_z80_target(
    source: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> CpmZ80Audit:
    """Recompile a compiled ARM64 driver directly into a 1974 CP/M-80 Zilog Z80 `.COM`.

    Emits:
      1. `<prefix>_cpm80.com`: Authentic 1974 Digital Research CP/M-80 `.COM` binary
      2. `<prefix>_cpm80.c`: Portable lifted C translation unit
      3. `<prefix>_cpm80.asm`: Readable Zilog Z80 assembly listing
    """
    _ = opt_level
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    drv, src_arch, drv_name, c_source, src_size = _extract_source_driver_and_c(source)
    pfx = _sanitize_ident(drv_name)
    out_path = od / f"{pfx}_cpm80.com"
    c_path = od / f"{pfx}_cpm80.c"
    asm_path = od / f"{pfx}_cpm80.asm"

    c_path.write_text(c_source, encoding="utf-8")

    native_recompiled = False
    fits_60kb = src_size <= CPM80_TPA_LIMIT
    reason = ""
    errors: List[str] = []
    asm_src = ""
    raw_img = b""
    labels: Dict[str, int] = {}

    if drv is not None and drv.arch == "arm64":
        try:
            asm_src = _translate_arm64_to_z80_asm(drv)
            raw_img, labels = assemble_z80(asm_src, origin=CPM_TPA_BASE)
            if len(raw_img) > CPM80_MAX_IMAGE_SIZE:
                raise _UnsupportedZ80Op(
                    f"Assembled Z80 image ({len(raw_img)} B) exceeds 60 KB CP/M-80 TPA budget"
                )
            native_recompiled = True
            fits_60kb = len(raw_img) <= CPM80_TPA_LIMIT
        except _UnsupportedZ80Op as exc:
            reason = str(exc)
    else:
        reason = (
            f"source arch {src_arch!r} is outside direct AArch64->Z80 recompiler scope"
            if drv is not None
            else "LiftResult did not carry raw LoadedDriver bytes for direct AArch64->Z80 recompilation"
        )

    if not native_recompiled:
        asm_src = _build_z80_stub_asm(reason)
        raw_img, labels = assemble_z80(asm_src, origin=CPM_TPA_BASE)
        fits_60kb = (src_size <= CPM80_TPA_LIMIT) and (len(raw_img) <= CPM80_TPA_LIMIT)

    entry_va = labels.get("z80_entry", CPM_TPA_BASE)
    com_bytes = package_cpm_z80_com(raw_img, entry=entry_va)
    asm_path.write_text(asm_src, encoding="utf-8")
    out_path.write_bytes(com_bytes)

    if not _looks_like_cpm_z80(com_bytes):
        errors.append(f"CP/M-80 Z80 .COM validation failed (size={len(com_bytes)}, head={com_bytes[:16]!r})")

    activation_note = (
        f"Native Zilog Z80 machine code recompiled directly from {src_arch} into 1974 Digital Research "
        f"CP/M-80 .COM ({len(com_bytes)} B at $0100 TPA, S-100 / RC2014 I/O ports $30..$3F)."
        if native_recompiled
        else f"Structural 1974 CP/M-80 .COM wrapper + portable lifted C emitted ({reason})."
    )

    return CpmZ80Audit(
        path=str(out_path),
        target="cpm80_z80",
        source_arch=src_arch,
        format="CPM_Z80",
        size_bytes=len(com_bytes),
        sha256=hashlib.sha256(com_bytes).hexdigest(),
        native_z80_recompiled=native_recompiled,
        fits_60kb_tpa=fits_60kb,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=activation_note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 3. S-100 / RC2014 Port-I/O DP8390 Model (0x30..0x3F) & Live Runners
# ============================================================================

class S100Dp8390Model:
    """Clean-room S-100 / RC2014 Z80 port I/O (`0x30..0x3F`) DP8390/NE2000 NIC model."""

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

    def port_in(self, port: int) -> int:
        p = port & 0xFF
        if not (CPM_NE2K_PORT_BASE <= p <= CPM_NE2K_PORT_BASE + 0x0F):
            return 0xFF
        self.io_reads += 1
        if not self.card_present:
            return 0xFF
        return self.regs[p - CPM_NE2K_PORT_BASE] & 0xFF

    def port_out(self, port: int, val: int) -> None:
        p = port & 0xFF
        if not (CPM_NE2K_PORT_BASE <= p <= CPM_NE2K_PORT_BASE + 0x0F):
            return
        self.io_writes += 1
        if not self.card_present:
            return
        reg = p - CPM_NE2K_PORT_BASE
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


def _run_cpm_com_on_interpreter(
    com_bytes: bytes,
    *,
    card_present: bool = True,
) -> Dict[str, Any]:
    """Load a 1974 CP/M-80 `.COM` at `$0100` and run it on the independent Python `run_z80_cpu`."""
    entry_va = struct.unpack_from("<H", com_bytes, 1)[0]
    nic = S100Dp8390Model(card_present=card_present)
    trace = run_z80_cpu(
        com_bytes,
        entry_va,
        load_addr=CPM_TPA_BASE,
        sp=CPM80_HW_SP_INIT,
        port_in=nic.port_in,
        port_out=nic.port_out,
        max_steps=500_000,
    )
    return {
        "a": trace.a,
        "f": trace.f,
        "sp": trace.sp,
        "halted": trace.halted,
        "insns_executed": trace.insns_executed,
        "bdos_calls": trace.bdos_calls,
        "bdos_count": len(trace.bdos_calls),
        "bdos_output": "".join(s for _fn, _de, s in trace.bdos_calls),
        "card_present": card_present,
        "init_regs_match": nic.init_regs_match(),
        "dma_bytes_written": nic.dma_bytes_written,
        "tx_kicked": nic.tx_kicked,
        "tx_frame_count": len(nic.tx_frames),
        "tx_frames": [fr.hex() for fr in nic.tx_frames],
        "tx_frames_raw": nic.tx_frames,
    }


def _run_lifted_z80_live_arm64(
    lift: LiftResult,
    *,
    card_present: bool = True,
    opt_level: str = "-O2",
) -> Dict[str, Any]:
    """Compile lifted Z80 C natively for Apple Silicon ARM64 (`-Wall -Wextra -Werror`) and execute."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct z80_dp8390 {{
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
    uint32_t bdos_count;
    char bdos_buf[256];
    size_t bdos_len;
}} z80_dp8390_t;

static uint32_t z80_port_in(janus_bus_t *bus, uint16_t port, int width) {{
    (void)width;
    z80_dp8390_t *nic = (z80_dp8390_t *)bus->user_ctx;
    uint16_t p = port & 0xFFu;
    if (p < 0x30u || p > 0x3Fu) return 0xFFu;
    if (!nic->card_present) return 0xFFu;
    return (uint32_t)nic->regs[p - 0x30u];
}}

static void z80_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {{
    (void)width;
    z80_dp8390_t *nic = (z80_dp8390_t *)bus->user_ctx;
    uint16_t p = port & 0xFFu;
    if (p < 0x30u || p > 0x3Fu) return;
    if (!nic->card_present) return;
    uint32_t reg = p - 0x30u;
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

static void z80_on_bdos(janus_z80_cpu_t *cpu, uint16_t call_addr) {{
    (void)call_addr;
    z80_dp8390_t *nic = (z80_dp8390_t *)cpu->bus->user_ctx;
    nic->bdos_count++;
    if (cpu->c == 9u) {{
        uint16_t ptr = z80_de(cpu);
        for (int i = 0; i < 250 && nic->bdos_len < sizeof(nic->bdos_buf) - 1u; ++i) {{
            uint8_t ch = z80_r8(cpu, ptr++);
            if (ch == (uint8_t)'$') break;
            if (ch >= 0x20u && ch <= 0x7Eu && ch != '"' && ch != '\\\\') {{
                nic->bdos_buf[nic->bdos_len++] = (char)ch;
            }}
        }}
        nic->bdos_buf[nic->bdos_len] = '\\0';
    }}
}}

static uint8_t g_ram[0x10000];
static z80_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.port_in = z80_port_in;
    bus.port_out = z80_port_out;
    janus_bus_map(&bus, 0x0000u, sizeof(g_ram), g_ram, JANUS_MEM_RAM);

    janus_z80_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_bdos = z80_on_bdos;
    cpu.sp = 0x{CPM80_HW_SP_INIT:04x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"a\\":%u,\\"f\\":%u,\\"sp\\":%u,\\"halted\\":%s,\\"block_count\\":%llu,"
           "\\"fault_count\\":%u,\\"trap_count\\":%u,\\"dma_bytes_written\\":%u,"
           "\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,\\"bdos_count\\":%u,"
           "\\"bdos_output\\":\\"%s\\",\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,"
           "\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,\\"tx_hex\\":\\"",
           (unsigned)cpu.a,
           (unsigned)cpu.f,
           (unsigned)cpu.sp,
           cpu.halted ? "true" : "false",
           (unsigned long long)cpu.block_count,
           bus.fault_count,
           bus.trap_count,
           g_nic.dma_bytes_written,
           g_nic.tx_kicked ? "true" : "false",
           g_nic.tx_count,
           (unsigned)g_nic.tx_len,
           g_nic.bdos_count,
           g_nic.bdos_buf,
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
    with tempfile.TemporaryDirectory(prefix="janus_z80_arm64_run_") as td:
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
        _run_tool(cmd, "clang live Apple Silicon ARM64 Z80 runner")
        proc = _run_tool([str(exe_path)], "live Apple Silicon ARM64 Z80 execution")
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
# 4. Z80 Semantic & Differential Certifier (8 Cases + Mutation Control)
# ============================================================================

def certify_z80_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Zilog Z80 lifter semantics across 8 differential cases + assertion-guarded mutation control.

    Compares independent pure-Python `run_z80_cpu` against `clang -arch arm64 -O2 -Wall -Wextra -Werror`
    lifted C across:
      1. `alu_flags_binary`: 8-bit & 16-bit ALU + flags (`ADD`/`ADC`/`SUB`/`SBC`/`AND`/`OR`/`XOR`/`CP`/`INC`/`DEC`/`CPL`/`SCF`/`CCF`/`NEG`/`ADD HL`/`ADC HL`/`SBC HL`)
      2. `daa_bcd`: `DAA` BCD addition and subtraction with carry and half-carry
      3. `cb_bit_shift_rotate`: `RLCA`/`RRCA`/`RLA`/`RRA` and `CB` `RLC`/`RRC`/`RL`/`RR`/`SLA`/`SRA`/`SRL`/`BIT`/`SET`/`RES`
      4. `ldir_lddr_block_transfer`: `LDIR`, `LDDR`, `LDI`, `LDD` + `PV` flag semantics
      5. `ix_iy_indexed_memory`: `DD`/`FD` `IX+d`/`IY+d` positive & negative displacements, `ADD IX,pp`, `PUSH/POP IX/IY`, `DD CB d`
      6. `djnz_branches_calls`: `DJNZ`, `JR`/`JR cc`, `JP`/`JP cc`, `JP (HL)`, `CALL`/`CALL cc`, `RET`/`RET cc`
      7. `port_io_exx_ex_de_hl`: `IN A,(n)`, `OUT (n),A`, `ED` `IN r,(C)`/`OUT (C),r`, `EX DE,HL`, `EX AF,AF'`, `EXX`, `EX (SP),HL`
      8. `cpm80_z80_dp8390_bdos`: Authentic 1974 CP/M `.COM` DP8390 + BDOS + absent-card guard
    """
    cases_asm: List[Tuple[str, str]] = [
        (
            "alu_flags_binary",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                LD A, $7F
                ADD A, 1             ; A=$80, S=1, H=1, PV=1, C=0
                PUSH AF
                POP BC
                LD ($2000), BC       ; F at $2000, A at $2001
                LD A, $10
                SUB $20              ; A=$F0, S=1, N=1, C=1
                PUSH AF
                POP DE
                LD ($2002), DE
                LD A, $05
                ADC A, $0A           ; +carry(1) -> $10, H=1
                LD ($2004), A
                SCF
                LD A, $20
                SBC A, $05           ; $1A
                LD ($2005), A
                AND $0F              ; $0A, H=1
                XOR $FF              ; $F5
                OR $08               ; $FD
                CPL                  ; $02
                NEG                  ; $FE, C=1
                LD ($2006), A
                LD B, $7F
                INC B                ; $80, PV=1
                LD C, $80
                DEC C                ; $7F, PV=1
                LD ($2008), BC
                CCF                  ; toggle carry
                LD HL, $7FFF
                LD DE, $0001
                OR A
                ADC HL, DE           ; $8000, S=1, PV=1
                LD ($200A), HL
                LD BC, $0002
                OR A
                SBC HL, BC           ; $7FFE, PV=1
                LD ($200C), HL
                ADD HL, DE           ; $7FFF
                LD ($200E), HL
                CP $FE
                RET
            """,
        ),
        (
            "daa_bcd",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                ; BCD Add: 15 + 27 = 42
                LD A, $15
                ADD A, $27
                DAA
                LD ($2000), A        ; $42
                PUSH AF
                POP BC
                LD ($2001), BC       ; F then A
                ; BCD Add with carry: 99 + 01 = 00, C=1
                LD A, $99
                ADD A, $01
                DAA
                LD ($2003), A        ; $00
                PUSH AF
                POP DE
                LD ($2004), DE       ; F(C=1,Z=1)
                ; BCD Add with carry-in: 48 + 57 + 1 = 06, C=1
                LD A, $48
                ADC A, $57
                DAA
                LD ($2006), A        ; $06
                ; BCD Sub: 42 - 17 = 25, C=0
                LD A, $42
                SUB $17
                DAA
                LD ($2007), A        ; $25
                PUSH AF
                POP HL
                LD ($2008), HL
                ; BCD Sub with borrow: 10 - 25 = 85, C=1
                LD A, $10
                SUB $25
                DAA
                LD ($200A), A        ; $85
                PUSH AF
                POP BC
                LD ($200B), BC
                RET
            """,
        ),
        (
            "cb_bit_shift_rotate",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                LD A, $85
                RLCA                 ; $0B, C=1
                LD ($2000), A
                RRA                  ; $85, C=1
                LD ($2001), A
                RLA                  ; $0B, C=1
                RRCA                 ; $85, C=1
                LD ($2002), A
                LD B, $81
                RLC B                ; $03, C=1
                LD C, $81
                RRC C                ; $C0, C=1
                LD ($2004), BC
                LD D, $40
                SLA D                ; $80, C=0
                LD E, $83
                SRA E                ; $C1, C=1
                LD ($2006), DE
                LD A, $81
                SRL A                ; $40, C=1
                RL A                 ; $81, C=0
                RR A                 ; $40, C=1
                LD ($2008), A
                ; BIT / SET / RES on register & (HL)
                LD HL, $200A
                LD (HL), $00
                SET 3, (HL)          ; $08
                SET 7, (HL)          ; $88
                RES 3, (HL)          ; $80
                BIT 7, (HL)          ; Z=0, S=1, H=1
                PUSH AF
                POP BC
                LD ($200C), BC
                BIT 0, (HL)          ; Z=1, PV=1, H=1
                PUSH AF
                POP DE
                LD ($200E), DE
                RET
            """,
        ),
        (
            "ldir_lddr_block_transfer",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                ; LDIR copy 8 bytes from src_data to $2000
                LD HL, src_data
                LD DE, $2000
                LD BC, 8
                LDIR
                PUSH AF
                POP BC               ; PV=0 because BC==0
                LD ($2010), BC
                ; LDDR reverse-copy 8 bytes from $2007 down to $200F
                LD HL, $2007
                LD DE, $200F
                LD BC, 8
                LDDR
                ; Single LDI with BC=2 leaves PV=1
                LD HL, src_data
                LD DE, $2012
                LD BC, 2
                LDI
                PUSH AF
                POP DE
                LD ($2014), DE       ; PV=1
                ; Single LDD decrements BC to 0 -> PV=0
                LDD
                PUSH AF
                POP HL
                LD ($2016), HL       ; PV=0
                RET
            src_data:
                .byte $11, $22, $33, $44, $55, $66, $77, $88
            """,
        ),
        (
            "ix_iy_indexed_memory",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                LD IX, $2008
                LD (IX+0), $AA
                LD (IX+4), $55
                LD (IX-4), $33
                LD A, (IX-4)
                ADD A, (IX+4)        ; $33 + $55 = $88
                LD (IX+2), A
                INC (IX+2)           ; $89
                DEC (IX+0)           ; $A9
                ; DD CB d bit/shift on (IX+d)
                SET 2, (IX+2)        ; $8D
                SRL (IX+2)           ; $46, C=1
                ; ADD IX, BC + PUSH/POP IX -> IY
                LD BC, $0004
                ADD IX, BC           ; IX = $200C
                PUSH IX
                POP IY               ; IY = $200C
                LD B, $77
                LD (IY-2), B         ; $200A = $77
                LD A, (IY-8)         ; $2004 = $33
                LD (IY+3), A         ; $200F = $33
                RET
            """,
        ),
        (
            "djnz_branches_calls",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                ; Sum 1..10 via DJNZ -> 55 ($37)
                XOR A
                LD B, 10
            sum_lp:
                ADD A, B
                DJNZ sum_lp
                LD ($2000), A        ; 55
                ; Conditional CALL / RET
                CP 55
                CALL Z, add_ten      ; 65
                CALL NZ, add_ten     ; not taken
                LD ($2001), A        ; 65
                ; Indirect JP (HL)
                LD HL, after_ind
                JP (HL)
                LD A, $EE            ; skipped
            after_ind:
                LD ($2002), A        ; 65
                ; Conditional JP + JR
                SUB 65               ; A=0, Z=1
                JP Z, z_ok
                LD B, $FF
            z_ok:
                JR NC, nc_ok
                LD B, $EE
            nc_ok:
                LD A, $42
                LD ($2003), A
                RET
            add_ten:
                ADD A, 10
                RET Z                ; not taken (65 != 0)
                RET
            """,
        ),
        (
            "port_io_exx_ex_de_hl",
            """
            .org $0100
            JP main
            .ascii "JANUS-CPM80\\0\\0"
            main:
                ; Test OUT (n), A and IN A, (n) (echo ports $10/$11)
                LD A, $5A
                OUT ($10), A
                LD A, $00
                SCF                  ; C=1, Z=0
                IN A, ($10)          ; reads $5A without changing F
                LD ($2000), A
                ; Test ED OUT (C), r and IN r, (C) (updates S/Z/PV flags!)
                LD C, $11
                LD B, $80
                OUT (C), B
                IN D, (C)            ; D=$80, S=1, Z=0
                LD A, D
                LD ($2001), A
                PUSH AF
                POP HL
                LD ($2002), HL       ; verify flags from IN D, (C)
                ; Test EX DE, HL, EX AF, AF', EXX, EX (SP), HL
                LD DE, $1234
                LD HL, $5678
                EX DE, HL            ; HL=$1234, DE=$5678
                LD ($2004), HL
                LD ($2006), DE
                LD A, $11
                EX AF, AF'
                LD A, $22
                EX AF, AF'           ; A=$11 again
                LD ($2008), A
                LD BC, $AAAA
                EXX
                LD BC, $BBBB
                EXX                  ; BC=$AAAA restored
                LD ($200A), BC
                LD HL, $CAFE
                PUSH HL
                LD HL, $BEEF
                EX (SP), HL          ; HL=$CAFE, [SP]=$BEEF
                LD ($200C), HL
                POP DE               ; DE=$BEEF
                LD ($200E), DE
                RET
            """,
        ),
    ]

    values = []
    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_cz80_") as td:
        od = Path(td)
        # Cases 1..7: differential check against independent Python run_z80_cpu
        for cname, asm_src in cases_asm:
            code, syms = assemble_z80(asm_src, origin=CPM_TPA_BASE)
            com = package_cpm_z80_com(code, entry=syms["main"])
            port_regs: Dict[int, int] = {}

            def _py_in(port: int, _pr: Dict[int, int] = port_regs) -> int:
                return _pr.get(port & 0xFF, 0xFF)

            def _py_out(port: int, val: int, _pr: Dict[int, int] = port_regs) -> None:
                _pr[port & 0xFF] = val & 0xFF

            ref = run_z80_cpu(
                com,
                syms["main"],
                load_addr=CPM_TPA_BASE,
                sp=CPM80_HW_SP_INIT,
                port_in=_py_in,
                port_out=_py_out,
            )
            drv = load_driver_bytes(com, name=f"cz80_{cname}.com")
            lifted = lift_z80_driver(drv, prefix="cz80", extra_roots=sorted(set(syms.values())), strict=True)
            c_src = lifted.c_source
            if inject_mutation:
                mut = c_src.replace(
                    "uint16_t sum = (uint16_t)c->a + (uint16_t)val + (uint16_t)cin;",
                    "uint16_t sum = (uint16_t)c->a + (uint16_t)val + (uint16_t)cin + 1u;",
                    1,
                )
                assert mut != c_src, "Z80 mutation control replacement did not match!"
                c_src = mut

            ref_mem = ", ".join(f"0x{b:02x}u" for b in ref.ram[0x2000:0x2020])
            guard = _machine_guard(
                "z80", cname, {k: getattr(ref, k) for k in ("a", "f", "b", "c", "d", "e", "h", "l", "ix", "iy", "sp")},
                ref.ram[0x2000:0x2020], 0x2000, inject_mutation,
            )
            runner = f'''
#include <stdio.h>
#include <string.h>
static uint8_t g_ports[256];
static uint32_t test_port_in(janus_bus_t *bus, uint16_t port, int width) {{
    (void)bus; (void)width;
    return (uint32_t)g_ports[port & 0xFFu];
}}
static void test_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {{
    (void)bus; (void)width;
    g_ports[port & 0xFFu] = (uint8_t)(val & 0xFFu);
}}
static const uint8_t k_ref_mem[32] = {{ {ref_mem} }};
int main(void) {{
    memset(g_ports, 0xFF, sizeof(g_ports));
    uint8_t ram[0x10000];
    memset(ram, 0, sizeof(ram));
    memcpy(ram + CZ80_IMAGE_BASE, cz80_image_bytes, CZ80_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.port_in = test_port_in;
    bus.port_out = test_port_out;
    janus_bus_map(&bus, 0x0000u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_z80_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.sp = 0x{CPM80_HW_SP_INIT:04x}u;
    cz80_call(&cpu, CZ80_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0 && !cpu.halted
        && cpu.a == 0x{ref.a:02x}u && cpu.f == 0x{ref.f:02x}u
        && cpu.b == 0x{ref.b:02x}u && cpu.c == 0x{ref.c:02x}u
        && cpu.d == 0x{ref.d:02x}u && cpu.e == 0x{ref.e:02x}u
        && cpu.h == 0x{ref.h:02x}u && cpu.l == 0x{ref.l:02x}u
        && cpu.ix == 0x{ref.ix:04x}u && cpu.iy == 0x{ref.iy:04x}u
        && cpu.sp == 0x{ref.sp:04x}u
        && memcmp(ram + 0x2000, k_ref_mem, 32) == 0);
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
                raise RuntimeError(f"Z80 cert compile failed ({cname}):\n{p.stderr}")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            result = _semantic_report("z80", r, [cname])
            fails.extend(result.failures)
            values.extend(result.observed_values)

        # Case 8: Authentic 1974 CP/M-80 Z80 DP8390 + BDOS .COM + absent-card guard
        cpm_com = build_cpm80_z80_ne2000_com()
        exp_arp = expected_cpm80_arp_frame()
        drv_cpm = load_driver_bytes(cpm_com, name="cpm80_1974_ne2k.com")
        lifted_cpm = lift_z80_driver(drv_cpm, prefix="cpmc", strict=True)
        if inject_mutation:
            mut_c = lifted_cpm.c_source.replace(
                "z80_out8(c, (uint16_t)c->c, c->a);",
                "z80_out8(c, (uint16_t)c->c, (uint8_t)(c->a ^ 0xFFu));",
                1,
            )
            assert mut_c != lifted_cpm.c_source, "Z80 CP/M-80 mutation replacement did not match!"
            lifted_cpm = LiftResult(
                c_source=mut_c,
                prefix=lifted_cpm.prefix,
                driver_name=lifted_cpm.driver_name,
                input_sha256=lifted_cpm.input_sha256,
                arch=lifted_cpm.arch,
                entry_va=lifted_cpm.entry_va,
                block_count=lifted_cpm.block_count,
                insn_count=lifted_cpm.insn_count,
                discovered_vas=lifted_cpm.discovered_vas,
                import_names=lifted_cpm.import_names,
                vmm_services=lifted_cpm.vmm_services,
                unsupported=lifted_cpm.unsupported,
            )
        live_present = _run_lifted_z80_live_arm64(lifted_cpm, card_present=True)
        live_absent = _run_lifted_z80_live_arm64(lifted_cpm, card_present=False)
        ref_cpm = _run_cpm_com_on_interpreter(cpm_com, card_present=True)
        ok8 = (
            not live_present["halted"]
            and live_present["fault_count"] == 0
            and live_present["trap_count"] == 0
            and live_present["a"] == 60
            and live_present["a"] == ref_cpm["a"]
            and live_present["init_regs_match"]
            and live_present["tx_kicked"]
            and live_present["tx_count"] == 1
            and live_present["dma_bytes_written"] == 60
            and live_present["tx_len"] == 60
            and ref_cpm["tx_frames_raw"] == [exp_arp]
            and live_present["bdos_count"] == 1
            and ref_cpm["bdos_count"] == 1
            and live_present["bdos_output"] == "JANUS CP/M-80 Z80 NE2000 TX OK"
            and not live_absent["halted"]
            and live_absent["a"] == 0xFF
            and not live_absent["tx_kicked"]
            and live_absent["tx_count"] == 0
        )
        frame = live_present["tx_frame_raw"]
        # Only OUT (C),A streams the payload. Neither NIC setup nor the
        # absent-card and BDOS paths should change.
        expected = bytes(b ^ 0xff for b in exp_arp) if inject_mutation else exp_arp
        if (not ok8 or frame != expected or len(frame) != 60
                or live_absent["trap_count"] or live_absent["fault_count"]
                or live_absent["bdos_count"] or live_absent["dma_bytes_written"]):
            raise RuntimeError("Unexpected CP/M Z80 transmit or absent-card state")
        values.append(frame[0])
        if frame != exp_arp:
            fails.append("cpm80_z80_dp8390_bdos")

    return RiscCertReport("z80", 8, 8 - len(fails), len(fails), fails, False, tuple(values))


# ============================================================================
# 5. Full 4-Leg Bidirectional Reversibility Verifier
# ============================================================================

def verify_modern_cpm_z80_reversibility() -> Dict[str, Any]:
    """Prove all 4 bidirectional legs end-to-end (Modern ARM64 <-> 1974 CP/M-80 Z80).

    Honors `JANUS_NO_ROSETTA=1` (100% native Apple Silicon ARM64 + pure-Python
    independent Zilog Z80 reference CPU, zero external Z80 toolchains).
    """
    exp_modern_frame = expected_modern_arm64_cpm_arp_frame()
    exp_cpm_frame = expected_cpm80_arp_frame()

    with tempfile.TemporaryDirectory(prefix="janus_cpm80_verify_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # LEG 1: Forward (Modern ARM64 ELF64 -> 1974 CP/M-80 Z80 .COM)
        #        + absent-card negative control + source-level mutation control
        #        + honest non-ARM64 fallback verification
        # ------------------------------------------------------------------
        mod_raw = build_modern_arm64_cpm_ne2000_drv(mutate_break_io=False)
        mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_cpm_ne2k")
        leg1_audit = build_cpm80_z80_target(mod_drv, out_dir=od / "leg1")
        leg1_com = Path(leg1_audit.path).read_bytes()

        leg1_live = _run_cpm_com_on_interpreter(leg1_com, card_present=True)
        leg1_absent = _run_cpm_com_on_interpreter(leg1_com, card_present=False)

        mod_mut_raw = build_modern_arm64_cpm_ne2000_drv(mutate_break_io=True)
        mod_mut_drv = load_driver_bytes(mod_mut_raw, name="modern_arm64_cpm_ne2k_mut")
        leg1_mut_audit = build_cpm80_z80_target(mod_mut_drv, out_dir=od / "leg1_mut")
        leg1_mut_com = Path(leg1_mut_audit.path).read_bytes()
        leg1_mut_run = _run_cpm_com_on_interpreter(leg1_mut_com, card_present=True)

        # Honest fallback check on non-ARM64 input
        orig_com_for_fb = build_cpm80_z80_ne2000_com()
        orig_drv_for_fb = load_driver_bytes(orig_com_for_fb, name="cpm80_fallback_probe.com")
        fallback_audit = build_cpm80_z80_target(orig_drv_for_fb, out_dir=od / "leg1_fb")

        leg1_ok = (
            mod_drv.fmt == "ELF64"
            and mod_drv.arch == "arm64"
            and "DriverEntry" in mod_drv.exports
            and "modern_arm64_cpm_ne2k_run" in mod_drv.exports
            and leg1_audit.valid
            and leg1_audit.native_z80_recompiled
            and leg1_audit.fits_60kb_tpa
            and leg1_audit.format == "CPM_Z80"
            and not leg1_live["halted"]
            and leg1_live["a"] == 60
            and leg1_live["init_regs_match"]
            and leg1_live["tx_kicked"]
            and leg1_live["tx_frames_raw"] == [exp_modern_frame]
            and SENTINEL_ARM64_TO_CPM80 in leg1_live["tx_frames_raw"][0]
            and not leg1_absent["halted"]
            and leg1_absent["a"] == 0xFF
            and not leg1_absent["tx_kicked"]
            and leg1_absent["tx_frame_count"] == 0
            and leg1_mut_audit.native_z80_recompiled
            and not leg1_mut_run["halted"]
            and not leg1_mut_run["tx_kicked"]
            and leg1_mut_run["tx_frame_count"] == 0
            and fallback_audit.valid
            and (not fallback_audit.native_z80_recompiled)
        )

        # ------------------------------------------------------------------
        # LEG 2: Round-Trip Return (Emitted 1974 CP/M Z80 .COM -> Modern ARM64)
        # ------------------------------------------------------------------
        rt_drv = load_driver_bytes(leg1_com, name="rt_modern_cpm80.com")
        rt_lift = lift_z80_driver(rt_drv, prefix="rt_cpm80", strict=True)
        rt_arm64_live = _run_lifted_z80_live_arm64(rt_lift, card_present=True)
        rt_arm64_absent = _run_lifted_z80_live_arm64(rt_lift, card_present=False)

        leg2_bit_exact = (
            rt_arm64_live["tx_frame_raw"] == exp_modern_frame
            and bool(leg1_live["tx_frames_raw"])
            and rt_arm64_live["tx_frame_raw"] == leg1_live["tx_frames_raw"][0]
        )
        leg2_ok = (
            rt_drv.fmt == "CPM_Z80"
            and rt_drv.arch == "z80"
            and rt_lift.block_count > 0
            and rt_lift.insn_count > 0
            and len(rt_lift.unsupported) == 0
            and not rt_arm64_live["halted"]
            and rt_arm64_live["fault_count"] == 0
            and rt_arm64_live["trap_count"] == 0
            and rt_arm64_live["a"] == 60
            and rt_arm64_live["init_regs_match"]
            and rt_arm64_live["tx_kicked"]
            and leg2_bit_exact
            and not rt_arm64_absent["halted"]
            and rt_arm64_absent["a"] == 0xFF
            and not rt_arm64_absent["tx_kicked"]
            and rt_arm64_absent["tx_count"] == 0
        )

        # ------------------------------------------------------------------
        # LEG 3: Reverse (Authentic 1974 CP/M-80 Z80 .COM -> Modern ARM64
        #        + Linux 6.x ARM64 .ko + Windows 11 ARM64 .sys)
        # ------------------------------------------------------------------
        orig_com = build_cpm80_z80_ne2000_com()
        orig_drv = load_driver_bytes(orig_com, name="cpm80_1974_z80.com")
        orig_lift = lift_z80_driver(orig_drv, prefix="cpm80_1974", strict=True)

        orig_arm64_live = _run_lifted_z80_live_arm64(orig_lift, card_present=True)
        orig_arm64_absent = _run_lifted_z80_live_arm64(orig_lift, card_present=False)
        orig_ref = _run_cpm_com_on_interpreter(orig_com, card_present=True)

        linux_ko = build_linux_ko_shim(
            orig_lift,
            framework="network",
            out_dir=od / "leg3_linux_ko",
            target_arch="linux_arm64",
        )
        win11_sys = build_win_os_shim_sys(
            orig_lift,
            framework="ndis",
            out_dir=od / "leg3_win11_sys",
            target_arch="arm64",
        )

        leg3_ok = (
            orig_drv.fmt == "CPM_Z80"
            and orig_drv.arch == "z80"
            and orig_lift.block_count > 0
            and orig_lift.insn_count > 0
            and len(orig_lift.unsupported) == 0
            and not orig_arm64_live["halted"]
            and orig_arm64_live["fault_count"] == 0
            and orig_arm64_live["trap_count"] == 0
            and orig_arm64_live["a"] == 60
            and orig_arm64_live["a"] == orig_ref["a"]
            and orig_arm64_live["init_regs_match"]
            and orig_arm64_live["tx_kicked"]
            and orig_arm64_live["tx_frame_raw"] == exp_cpm_frame
            and orig_ref["tx_frames_raw"] == [exp_cpm_frame]
            and CPM_Z80_ARP_SENTINEL in orig_arm64_live["tx_frame_raw"]
            and orig_arm64_live["bdos_count"] == 1
            and orig_ref["bdos_count"] == 1
            and "JANUS CP/M-80 Z80 NE2000 TX OK" in orig_arm64_live["bdos_output"]
            and not orig_arm64_absent["halted"]
            and orig_arm64_absent["a"] == 0xFF
            and not orig_arm64_absent["tx_kicked"]
            and orig_arm64_absent["tx_count"] == 0
            and linux_ko.valid
            and linux_ko.wx_clean
            and win11_sys.valid
            and win11_sys.hvci_wx_clean
        )

        # ------------------------------------------------------------------
        # LEG 4: Z80 Semantic/Differential Certifier (8 cases + mutation)
        # ------------------------------------------------------------------
        cert_rep = certify_z80_semantics(inject_mutation=False)
        cert_mut = certify_z80_semantics(inject_mutation=True)
        cert_rep.mutation_caught = mutation_detected(cert_rep, cert_mut)
        leg4_ok = (cert_rep.cases_passed == 8 and cert_rep.cases_failed == 0 and cert_rep.mutation_caught)

        return {
            "all_passed": bool(leg1_ok and leg2_ok and leg3_ok and leg4_ok),
            "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
            "leg1_forward_modern_arm64_to_cpm80_z80": {
                "passed": leg1_ok,
                "modern_elf64_size": len(mod_raw),
                "emitted_com_size": leg1_audit.size_bytes,
                "emitted_com_sha256": leg1_audit.sha256,
                "native_z80_recompiled": leg1_audit.native_z80_recompiled,
                "fits_60kb_tpa": leg1_audit.fits_60kb_tpa,
                "live_z80_ret_a": leg1_live["a"],
                "live_z80_insns": leg1_live["insns_executed"],
                "live_z80_init_regs_match": leg1_live["init_regs_match"],
                "live_z80_tx_kicked": leg1_live["tx_kicked"],
                "live_z80_frame_len": len(leg1_live["tx_frames_raw"][0]) if leg1_live["tx_frames_raw"] else 0,
                "live_z80_sentinel_found": (
                    bool(leg1_live["tx_frames_raw"])
                    and SENTINEL_ARM64_TO_CPM80 in leg1_live["tx_frames_raw"][0]
                ),
                "absent_card_ret_a": leg1_absent["a"],
                "absent_card_tx_frames": leg1_absent["tx_frame_count"],
                "mutation_break_io_tx_kicked": leg1_mut_run["tx_kicked"],
                "mutation_break_io_tx_frames": leg1_mut_run["tx_frame_count"],
                "fallback_non_arm64_valid": fallback_audit.valid,
                "fallback_non_arm64_native": fallback_audit.native_z80_recompiled,
            },
            "leg2_roundtrip_cpm80_z80_to_modern_arm64": {
                "passed": leg2_ok,
                "reloaded_fmt": rt_drv.fmt,
                "reloaded_arch": rt_drv.arch,
                "blocks_lifted": rt_lift.block_count,
                "insns_lifted": rt_lift.insn_count,
                "unsupported_count": len(rt_lift.unsupported),
                "live_arm64_ret_a": rt_arm64_live["a"],
                "live_arm64_blocks_executed": rt_arm64_live["block_count"],
                "live_arm64_faults": rt_arm64_live["fault_count"],
                "live_arm64_traps": rt_arm64_live["trap_count"],
                "live_arm64_tx_kicked": rt_arm64_live["tx_kicked"],
                "live_arm64_frame_len": rt_arm64_live["tx_len"],
                "bit_exact_roundtrip_frame": leg2_bit_exact,
                "absent_card_ret_a": rt_arm64_absent["a"],
                "absent_card_tx_count": rt_arm64_absent["tx_count"],
            },
            "leg3_reverse_1974_cpm80_to_modern_oses": {
                "passed": leg3_ok,
                "com_size": len(orig_com),
                "blocks_lifted": orig_lift.block_count,
                "insns_lifted": orig_lift.insn_count,
                "unsupported_count": len(orig_lift.unsupported),
                "live_arm64_ret_a": orig_arm64_live["a"],
                "ref_z80_ret_a": orig_ref["a"],
                "live_arm64_tx_kicked": orig_arm64_live["tx_kicked"],
                "live_arm64_frame_len": orig_arm64_live["tx_len"],
                "sentinel_found": CPM_Z80_ARP_SENTINEL in orig_arm64_live["tx_frame_raw"],
                "diff_bit_exact_vs_z80_ref": (orig_arm64_live["tx_frame_raw"] == exp_cpm_frame),
                "bdos_count": orig_arm64_live["bdos_count"],
                "bdos_output": orig_arm64_live["bdos_output"],
                "absent_card_ret_a": orig_arm64_absent["a"],
                "absent_card_tx_count": orig_arm64_absent["tx_count"],
                "linux_arm64_ko_valid": linux_ko.valid,
                "linux_arm64_ko_wx_clean": linux_ko.wx_clean,
                "linux_arm64_ko_size": linux_ko.size_bytes,
                "win11_arm64_sys_valid": win11_sys.valid,
                "win11_arm64_sys_wx_clean": win11_sys.hvci_wx_clean,
                "win11_arm64_sys_size": win11_sys.size_bytes,
            },
            "leg4_z80_semantic_certifier": {
                "passed": leg4_ok,
                **asdict(cert_rep),
                "mutation_cases_failed": cert_mut.cases_failed,
                "mutation_evidence": "case_set_and_machine_values",
            },
        }


__all__ = [
    "CPM80_TPA_LIMIT",
    "CPM80_MAX_IMAGE_SIZE",
    "MODERN_ARM64_CPM_MAC",
    "MODERN_ARM64_CPM_MAC_STR",
    "SENTINEL_ARM64_TO_CPM80",
    "CpmZ80Audit",
    "S100Dp8390Model",
    "expected_modern_arm64_cpm_arp_frame",
    "build_modern_arm64_cpm_ne2000_drv",
    "build_cpm80_z80_target",
    "certify_z80_semantics",
    "verify_modern_cpm_z80_reversibility",
]
