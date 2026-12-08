"""Clean-room Apple Silicon M-Series (ARM64) <-> 1977 Apple II (MOS 6502)
Reversible Transcompiler and Bidirectional Verification Engine for JANUS-AOT.

Implements full bidirectional driver transcompilation across 49 years of Apple
hardware history (1977 Apple II MOS 6502 <-> current Apple Silicon M-series
AArch64), 100% clean-room Apache-2.0, 100% Rosetta-free, and requiring ZERO
external 6502 toolchains:

  1. Real Current Apple Silicon M-Series ARM64 Device Driver:
     - ``build_mseries_arm64_ne2000_driver(mutate_break_io=False)`` compiles
       genuine freestanding C into an Apple Silicon ARM64 Mach-O binary
       exporting ``DriverEntry`` and ``mseries_ne2k_run`` that probes and
       configures the Slot 3 DP8390/Uthernet 16-byte register window
       (``$C0B0..$C0BF``), streams a 60-byte Ethernet ARP frame carrying
       ``JANUS-MSERIES-TO-APPLE2!`` from ``__const``, and kicks TX.
     - ``build_mseries_arm64_ne2000_object(mutate_break_io=False)`` and
       ``load_macho_arm64_with_relocs(...)`` also support unlinked Mach-O
       ``MH_OBJECT`` relocation resolution (``ARM64_RELOC_PAGE21``,
       ``ARM64_RELOC_PAGEOFF12``, ``ARM64_RELOC_BRANCH26``,
       ``ARM64_RELOC_UNSIGNED``, ``ARM64_RELOC_ADDEND``).
  2. Genuine AArch64 -> Native MOS 6502 Static Recompiler:
     - ``build_apple2_6502_target(source, out_dir, opt_level)`` decodes actual
       compiled AArch64 machine instructions via Capstone ``CS_ARCH_ARM64``,
       embeds the M-series binary's actual ``__const``/``.rodata``/``.data``
       sections, translates each AArch64 instruction into self-contained official
       NMOS 6502 assembly using a Zero-Page virtual register file (``$20..$9F``),
       direct Slot 3 ``$C0B0..$C0BF`` I/O, and a 4 KB virtual stack at
       ``$A000..$AFFF``, and assembles via ``lift_6502.assemble_6502`` at
       ``$0800`` into:
         * Authentic Apple II DOS 3.3 / ProDOS ``B``-file (``<prefix>_apple2.bin``)
         * Authentic 256-byte Apple II Slot 3 ``$C300`` Peripheral Card ROM with
           Pascal 1.1 ID bytes ``$38/$18/$01/$20`` + ``JSR $0800; RTS``
           (``<prefix>_slot3.rom``)
         * Portable lifted C (``<prefix>_apple2.c``) and 6502 assembly listing
           (``<prefix>_apple2.s``)
  3. Full Bidirectional Reversibility Proof (``verify_mseries_apple2_reversibility``):
     - Leg 1 (Forward): M-series ARM64 Mach-O -> native MOS 6502 DOS 3.3 B-file
       & Slot 3 ROM -> executed on independent MOS 6502 CPU (``run_6502_cpu``)
       against Slot 3 DP8390 model + Slot 3 ROM bootstrap + absent-card negative
       control + source-level mutation control (``0x26 -> 0x21``).
     - Leg 2 (Round-Trip Return): Emitted Apple II 6502 B-file -> reloaded via
       ``formats.load_driver_bytes`` -> strictly lifted via
       ``lift_6502_driver(..., strict=True)`` -> compiled and executed live on
       Apple Silicon ARM64 -> bit-exact 60-byte ``JANUS-MSERIES-TO-APPLE2!`` ARP
       frame + absent-card negative control.
     - Leg 3 (Reverse Live): Authentic 256-byte 1977 Apple II Slot 3 6502 ROM
       -> strictly lifted -> live Apple Silicon ARM64 execution verified bit-exact
       against ``run_6502_cpu`` (``JANUS-APPLE2-6502-SLOT3!``) + absent-card
       negative control.
     - Leg 4 (Reverse Packaging): Authentic 1977 Apple II Slot 3 6502 ROM ->
       W^X-clean Apple Silicon ``macos_kext_arm64`` (``.kext``),
       ``macos_dext_arm64`` (DriverKit ``.dext``), and ``macos_arm64``
       (``.dylib``).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import capstone
from capstone import arm64_const as A64

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    ImportEntry,
    LoadedDriver,
    SectionInfo,
    _looks_like_apple2_bin,
    _looks_like_apple2_slot_rom,
    load_driver_bytes,
)
from .lift_6502 import (
    A2_DP8390_BNRY,
    A2_DP8390_CR,
    A2_DP8390_DATA,
    A2_DP8390_DCR,
    A2_DP8390_ISR,
    A2_DP8390_PSTART,
    A2_DP8390_PSTOP,
    A2_DP8390_RBCR0,
    A2_DP8390_RBCR1,
    A2_DP8390_RCR,
    A2_DP8390_RSAR0,
    A2_DP8390_RSAR1,
    A2_DP8390_TBCR0,
    A2_DP8390_TBCR1,
    A2_DP8390_TCR,
    A2_DP8390_TPSR,
    APPLE2_SLOT3_IO_BASE,
    APPLE2_SLOT3_ROM_BASE,
    M6502_C,
    assemble_6502,
    build_apple2_6502_ne2000_rom,
    expected_apple2_arp_frame,
    lift_6502_driver,
    package_apple2_dos33_bin,
    run_6502_cpu,
)
from .lift_arm64 import lift_arm64_driver
from .lift_x86 import LiftResult
from .macos_legacy_shims import build_macos_legacy_driver
from .macos_shims import (
    CPU_TYPE_ARM64,
    MH_MAGIC_64,
    MH_OBJECT,
    build_macos_driver_artifact,
    build_macos_driverkit_dext,
)


# ============================================================================
# Constants & Audit Dataclass
# ============================================================================

APPLE2_LOAD_ADDR = 0x0800
APPLE2_MAX_CODE_SIZE = 0xB800      # $0800..$BFFF (below $C000 Apple II I/O)
APPLE2_VSTACK_BASE = 0xA000
APPLE2_VSTACK_TOP = 0xB000         # 4 KB virtual ARM64 stack ($A000..$AFFF)
APPLE2_RET_SENTINEL32 = 0xFFFFFFF0

MSERIES_ARP_MAC = bytes([0x52, 0x54, 0x00, 0xA2, 0xAA, 0x64])
MSERIES_ARP_MAC_STR = "52:54:00:a2:aa:64"
SENTINEL_MSERIES_TO_APPLE2 = b"JANUS-MSERIES-TO-APPLE2!"
assert len(SENTINEL_MSERIES_TO_APPLE2) == 24

# Mach-O ARM64 relocation types
ARM64_RELOC_UNSIGNED = 0
ARM64_RELOC_BRANCH26 = 2
ARM64_RELOC_PAGE21 = 3
ARM64_RELOC_PAGEOFF12 = 4
ARM64_RELOC_ADDEND = 10

# Zero-page layout for the AArch64 -> MOS 6502 virtual machine ($00..$9F)
ZP_VPTR = 0x00       # 2 bytes ($00..$01) indirect memory pointer
ZP_VTMP_A = 0x02     # 4 bytes ($02..$05) 32-bit operand A / EA
ZP_VTMP_B = 0x06     # 4 bytes ($06..$09) 32-bit operand B / store data
ZP_VTMP_R = 0x0A     # 4 bytes ($0A..$0D) 32-bit result
ZP_VFLAGS = 0x0E     # 1 byte  ($0E)      NZCV: N=$80, Z=$40, C=$20, V=$10
ZP_VCNT = 0x0F       # 1 byte  ($0F)      shift count scratch
ZP_VSCR0 = 0x10      # 1 byte  ($10)      general scratch
ZP_VSCR1 = 0x11      # 1 byte  ($11)      general scratch
ZP_VTMP_S = 0x12     # 4 bytes ($12..$15) 32-bit save scratch
ZP_VSCR16 = 0x16     # 2 bytes ($16..$17) 16-bit scratch
ZP_VREG_BASE = 0x20  # 128 bytes ($20..$9F): 32 x 32-bit registers R0..R31


@dataclass
class Apple2Audit:
    path: str
    slot_rom_path: str
    target: str
    source_arch: str
    format: str
    load_addr: int
    size_bytes: int
    slot_rom_size_bytes: int
    sha256: str
    native_6502_recompiled: bool
    fits_64kb_ram: bool
    pascal_sig_valid: bool
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


class _Unsupported6502Op(Exception):
    """Raised when an input driver cannot be directly recompiled to native MOS 6502."""


def _sanitize_ident(name: str) -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not out or out[0].isdigit():
        out = "a2_" + out
    return out


def _run_tool(cmd: List[str], label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def expected_mseries_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the M-series ARM64 driver."""
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(MSERIES_ARP_MAC)                              # 6..11:  Src MAC (52:54:00:A2:AA:64)
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(MSERIES_ARP_MAC)                              # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(SENTINEL_MSERIES_TO_APPLE2)                   # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


# ============================================================================
# 1. Real Current Apple Silicon M-Series ARM64 Device Driver Builder
# ============================================================================

def _mseries_arm64_ne2000_c_source(mutate_break_io: bool = False) -> str:
    """Generate freestanding Apple Silicon ARM64 C source for Slot 3 DP8390/Uthernet."""
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u /* Page 0, Abort DMA, TXP, START */"
    frame = expected_mseries_arp_frame()
    frame_rows: List[str] = []
    for i in range(0, len(frame), 12):
        chunk = frame[i : i + 12]
        frame_rows.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    frame_init = "\n".join(frame_rows)

    return f'''#include <stdint.h>

/* ============================================================================
 * JANUS-AOT Clean-Room Apple Silicon M-Series ARM64 DP8390/Uthernet Driver
 * Register map matches Apple II Slot 3 ($C0B0..$C0BF, 16-byte register window):
 *   +0x00 CR    +0x01 PSTART +0x02 PSTOP +0x03 BNRY
 *   +0x04 TPSR  +0x05 TBCR0  +0x06 TBCR1 +0x07 ISR
 *   +0x08 RSAR0 +0x09 RSAR1  +0x0A RBCR0 +0x0B RBCR1
 *   +0x0C RCR   +0x0D TCR    +0x0E DCR   +0x0F DATA
 * ============================================================================ */

__attribute__((used, visibility("default")))
const uint8_t k_mseries_arp_frame[60] = {{
{frame_init}
}};

__attribute__((noinline, visibility("default"), used))
uint32_t mseries_ne2k_run(volatile uint8_t *mmio) {{
    /* 1. Hardware presence probe at ISR (+0x07): floating bus returns 0xFF */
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

    /* Stream the 60-byte Ethernet ARP frame directly from __const via adrp+add */
    const uint8_t * volatile frame_ptr = k_mseries_arp_frame;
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
    return mseries_ne2k_run(mmio);
}}
'''


def build_mseries_arm64_ne2000_driver(mutate_break_io: bool = False) -> bytes:
    """Compile a genuine Apple Silicon M-series ARM64 Mach-O DP8390/Uthernet driver.

    Compiles freestanding C with Apple's ``clang -arch arm64 -O2`` into a linked
    Apple Silicon ARM64 Mach-O (``MH_KEXT_BUNDLE``) exporting ``DriverEntry`` and
    ``mseries_ne2k_run`` with resolved internal ``adrp+add`` references to the
    60-byte ``k_mseries_arp_frame`` table in ``__TEXT,__const``.

    When ``mutate_break_io=True``, corrupts the TX trigger (``0x26 -> 0x21`` STOP)
    in the C source before compilation to serve as a true end-to-end mutation control.
    """
    src = _mseries_arm64_ne2000_c_source(mutate_break_io=mutate_break_io)
    with tempfile.TemporaryDirectory(prefix="janus_mseries_a64_") as td:
        c_path = Path(td) / "mseries_ne2k.c"
        out_path = Path(td) / "mseries_ne2k.kext"
        c_path.write_text(src, encoding="utf-8")
        cmd = [
            "xcrun",
            "--sdk",
            "macosx",
            "clang",
            "-arch",
            "arm64",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mgeneral-regs-only",
            "-mbranch-protection=none",
            "-mkernel",
            "-nostdlib",
            "-Xlinker",
            "-kext",
            str(c_path),
            "-o",
            str(out_path),
        ]
        _run_tool(cmd, "xcrun clang M-series ARM64 Mach-O driver")
        return out_path.read_bytes()


def build_mseries_arm64_ne2000_object(mutate_break_io: bool = False) -> bytes:
    """Compile the same freestanding M-series ARM64 driver as an unlinked Mach-O MH_OBJECT (.o)."""
    src = _mseries_arm64_ne2000_c_source(mutate_break_io=mutate_break_io)
    with tempfile.TemporaryDirectory(prefix="janus_mseries_obj_") as td:
        c_path = Path(td) / "mseries_ne2k.c"
        obj_path = Path(td) / "mseries_ne2k.o"
        c_path.write_text(src, encoding="utf-8")
        cmd = [
            "xcrun",
            "--sdk",
            "macosx",
            "clang",
            "-arch",
            "arm64",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-mgeneral-regs-only",
            "-mbranch-protection=none",
            "-c",
            str(c_path),
            "-o",
            str(obj_path),
        ]
        _run_tool(cmd, "xcrun clang M-series ARM64 Mach-O object")
        return obj_path.read_bytes()


# ============================================================================
# 2. Mach-O 64-bit ARM64 MH_OBJECT Internal Relocation Resolver
# ============================================================================

def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def load_macho_arm64_with_relocs(
    raw: bytes,
    name: str = "macho_arm64",
    source_path: str = "<memory>",
) -> LoadedDriver:
    """Load an Apple Silicon ARM64 Mach-O (linked or ``MH_OBJECT``), resolving internal ARM64 relocations.

    Handles ``ARM64_RELOC_ADDEND``, ``ARM64_RELOC_PAGE21``, ``ARM64_RELOC_PAGEOFF12``,
    ``ARM64_RELOC_BRANCH26``, and ``ARM64_RELOC_UNSIGNED`` for ``MH_OBJECT`` inputs,
    and delegates already-linked Mach-O binaries directly to ``load_driver_bytes``.
    """
    if len(raw) < 32:
        return load_driver_bytes(raw, name=name, source_path=source_path)
    magic, cputype, _cpusub, filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<8I", raw, 0)
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64 or filetype != MH_OBJECT:
        return load_driver_bytes(raw, name=name, source_path=source_path)

    sha = hashlib.sha256(raw).hexdigest()
    raw_secs: List[Dict[str, Any]] = []
    symoff = nsyms = stroff = strsize = 0
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(raw):
            break
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            _segname = raw[off + 8 : off + 24]
            _vmaddr, _vmsize, _foff, _fsz, _maxp, initp, nsects = struct.unpack_from("<QQQQIII", raw, off + 24)
            soff = off + 72
            for _s in range(nsects):
                sname = raw[soff : soff + 16].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                saddr, ssize = struct.unpack_from("<QQ", raw, soff + 32)
                sfoff, salign, sreloff, snreloc, sflags = struct.unpack_from("<5I", raw, soff + 48)
                raw_secs.append({
                    "index": len(raw_secs) + 1,  # 1-based Mach-O n_sect
                    "name": sname,
                    "addr": saddr,
                    "size": ssize,
                    "foff": sfoff,
                    "align": 1 << min(salign, 12),
                    "reloff": sreloff,
                    "nreloc": snreloc,
                    "flags": sflags,
                    "initp": initp,
                })
                soff += 80
        elif cmd == 0x02:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", raw, off + 8)
        off += cmdsize

    if not raw_secs:
        raise ValueError(f"No sections in ARM64 MH_OBJECT {name}")

    image_base = 0x0000000100000000
    cursor = image_base
    sec_va_by_idx: Dict[int, int] = {}
    for sec in raw_secs:
        al = max(0x1000, sec["align"])
        va = (cursor + al - 1) & ~(al - 1)
        sec["va"] = va
        sec_va_by_idx[sec["index"]] = va
        cursor = va + max(0x1000, ((sec["size"] + 0xFFF) & ~0xFFF))

    img = bytearray(cursor - image_base)
    sections: List[SectionInfo] = []
    for sec in raw_secs:
        if sec["size"] == 0:
            continue
        va = sec["va"]
        sfoff = sec["foff"]
        ssize = sec["size"]
        sflags = sec["flags"]
        sname = sec["name"]
        if sfoff > 0 and sfoff + ssize <= len(raw) and (sflags & 0xFF) != 1:
            dst = va - image_base
            img[dst : dst + ssize] = raw[sfoff : sfoff + ssize]
        is_exec = bool((sflags & 0x80000000) or sname == "__text")
        is_write = bool(sname in ("__data", "__bss", "__common"))
        ch = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if is_exec else 0) | (IMAGE_SCN_MEM_WRITE if is_write else 0)
        sections.append(SectionInfo(name=sname, vaddr=va, vsize=ssize, raw_size=ssize if sfoff else 0, characteristics=ch))

    # Parse LC_SYMTAB
    sym_vas: Dict[int, int] = {}
    exports: Dict[str, int] = {}
    imports: List[ImportEntry] = []
    iat_by_va: Dict[int, ImportEntry] = {}
    sec_orig_addr: Dict[int, int] = {sec["index"]: sec["addr"] for sec in raw_secs}
    if symoff and nsyms and stroff:
        imp_idx = 0
        for si in range(nsyms):
            poff = symoff + si * 16
            if poff + 16 > len(raw):
                break
            n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", raw, poff)
            if (n_type & 0xE0) != 0:
                continue
            sname = ""
            if stroff + n_strx < len(raw):
                ei = raw.find(b"\x00", stroff + n_strx)
                if ei != -1:
                    sname = raw[stroff + n_strx : ei].decode("latin-1", errors="replace").lstrip("_")
            sym_t = n_type & 0x0E
            if sym_t == 0x0E and n_sect in sec_va_by_idx:
                # In MH_OBJECT, n_value is segment-relative; adjust by (new_sec_va - orig_sec_addr)
                va = sec_va_by_idx[n_sect] + (n_value - sec_orig_addr[n_sect])
                sym_vas[si] = va
                if sname and (n_type & 0x01):
                    exports[sname] = va
            elif sym_t == 0x00 and (n_type & 0x01) and sname:
                synth_va = 0xFFFF000000000000 | imp_idx
                ie = ImportEntry(index=imp_idx, iat_va=synth_va, dll="mach_kernel", name=sname)
                imports.append(ie)
                iat_by_va[synth_va] = ie
                sym_vas[si] = synth_va
                imp_idx += 1

    # Apply ARM64 relocations per section
    reloc_targets: Set[int] = set()
    reloc_sites: Set[int] = set()
    for sec in raw_secs:
        reloff = sec["reloff"]
        nreloc = sec["nreloc"]
        if not reloff or not nreloc:
            continue
        sec_va = sec["va"]
        pending_addend = 0
        for ri in range(nreloc):
            roff = reloff + ri * 8
            if roff + 8 > len(raw):
                break
            r_address, r_info = struct.unpack_from("<iI", raw, roff)
            r_symbolnum = r_info & 0x00FFFFFF
            r_pcrel = (r_info >> 24) & 1
            r_length = (r_info >> 25) & 3
            r_extern = (r_info >> 27) & 1
            r_type = (r_info >> 28) & 0xF

            if r_type == ARM64_RELOC_ADDEND:
                pending_addend = _sext(r_symbolnum, 24)
                continue

            addend = pending_addend
            pending_addend = 0
            P = sec_va + r_address
            site_off = P - image_base
            if not (0 <= site_off <= len(img) - 4):
                continue

            if r_extern:
                if r_symbolnum not in sym_vas:
                    continue
                target = sym_vas[r_symbolnum] + addend
            else:
                if r_symbolnum not in sec_va_by_idx:
                    continue
                target = sec_va_by_idx[r_symbolnum] + addend

            reloc_sites.add(P)
            if image_base <= target < image_base + len(img):
                reloc_targets.add(target)

            if r_type == ARM64_RELOC_BRANCH26:
                disp = (target - P) >> 2
                w = struct.unpack_from("<I", img, site_off)[0]
                struct.pack_into("<I", img, site_off, (w & 0xFC000000) | (disp & 0x03FFFFFF))
            elif r_type == ARM64_RELOC_PAGE21:
                page_diff = (target & ~0xFFF) - (P & ~0xFFF)
                imm21 = (page_diff >> 12) & 0x1FFFFF
                w = struct.unpack_from("<I", img, site_off)[0]
                w = (w & 0x9F00001F) | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5)
                struct.pack_into("<I", img, site_off, w)
            elif r_type == ARM64_RELOC_PAGEOFF12:
                w = struct.unpack_from("<I", img, site_off)[0]
                # Determine scale for LDR/STR unsigned imm vs ADD imm12
                if (w & 0x1F800000) == 0x11000000:
                    shift = 0
                else:
                    size_bits = (w >> 30) & 3
                    shift = size_bits
                imm12 = ((target & 0xFFF) >> shift) & 0xFFF
                struct.pack_into("<I", img, site_off, (w & 0xFFC003FF) | (imm12 << 10))
            elif r_type == ARM64_RELOC_UNSIGNED:
                if r_length == 3 and site_off <= len(img) - 8:
                    cur = struct.unpack_from("<Q", img, site_off)[0]
                    struct.pack_into("<Q", img, site_off, (target + cur) & 0xFFFFFFFFFFFFFFFF)
                elif r_length == 2:
                    cur = struct.unpack_from("<I", img, site_off)[0]
                    struct.pack_into("<I", img, site_off, (target + cur) & 0xFFFFFFFF)

    entry_va = None
    for cand in ("DriverEntry", "mseries_ne2k_run", "kmod_start", "start", "main"):
        if cand in exports:
            entry_va = exports[cand]
            break
    if entry_va is None:
        exec_secs = [s for s in sections if s.executable]
        entry_va = exec_secs[0].vaddr if exec_secs else image_base

    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=sha,
        raw_size=len(raw),
        fmt="MACHO",
        arch="arm64",
        image_base=image_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        imports=imports,
        iat_by_va=iat_by_va,
        exports=exports,
        reloc_targets=reloc_targets,
        reloc_sites=reloc_sites,
    )


# ============================================================================
# 3. Genuine AArch64 -> Native MOS 6502 Static Recompiler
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
        raise _Unsupported6502Op(f"Unsupported ARM64 register id {reg_id}")
    return info


def _vreg_zp(idx: int) -> int:
    return ZP_VREG_BASE + idx * 4


def _collect_arm64_embedded_sections(drv: LoadedDriver) -> List[Tuple[int, bytes, str]]:
    """Collect sections from `drv` to embed inside the Apple II binary.

    Returns ``[(va31, raw_bytes, asm_label), ...]``. Includes all non-empty data
    sections (``__const``, ``__cstring``, ``__data``, ``.rodata``, ``.data``),
    plus executable sections if compact (so PC-relative literal pools work too).
    """
    out: List[Tuple[int, bytes, str]] = []
    total = 0
    # First include all non-executable data/rodata sections
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        if sec.vsize > 0x7000:
            raise _Unsupported6502Op(
                f"Section {sec.name!r} ({sec.vsize} B) exceeds Apple II 64 KB RAM budget"
            )
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        lbl = f"a2_sec_{len(out)}"
        out.append((sec.vaddr & 0x7FFFFFFF, raw, lbl))
        total += len(raw)

    # Also embed small executable sections (<= 4 KB) in case of PC-relative literal loads
    for sec in drv.sections:
        if not sec.executable or sec.vsize <= 0 or sec.vsize > 4096:
            continue
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image) and total + sec.vsize <= 0x6000:
            raw = bytes(drv.image[off : off + sec.vsize])
            lbl = f"a2_sec_{len(out)}"
            out.append((sec.vaddr & 0x7FFFFFFF, raw, lbl))
            total += len(raw)

    if total > 0x7800:
        raise _Unsupported6502Op(f"Embedded data sections ({total} B) exceed Apple II 64 KB RAM budget")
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
                raise _Unsupported6502Op(f"Undecodable ARM64 word at 0x{va:x}: {raw4.hex()}")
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
                raise _Unsupported6502Op(f"Indirect ARM64 branch at 0x{va:x}: {mn} {ins.op_str}")
            va = next_va

    if not insns:
        raise _Unsupported6502Op("No reachable ARM64 instructions discovered")
    return insns, sorted(v for v in leaders if v in insns), call_returns


def _emit_load_imm32_6502(lines: List[str], dst_zp: int, val: int) -> None:
    """Emit compact 6502 code loading a 32-bit little-endian constant into `dst_zp..dst_zp+3`."""
    v = val & 0xFFFFFFFF
    if v == 0:
        if dst_zp == ZP_VTMP_A:
            lines.append("    JSR rt_zero_a")
            return
        if dst_zp == ZP_VTMP_B:
            lines.append("    JSR rt_zero_b")
            return
        if dst_zp == ZP_VTMP_R:
            lines.append("    JSR rt_zero_r")
            return
    if v <= 0xFF:
        if dst_zp == ZP_VTMP_A:
            lines.append(f"    LDA #${v:02X}")
            lines.append("    JSR rt_imm8_a")
            return
        if dst_zp == ZP_VTMP_B:
            lines.append(f"    LDA #${v:02X}")
            lines.append("    JSR rt_imm8_b")
            return
        if dst_zp == ZP_VTMP_R:
            lines.append(f"    LDA #${v:02X}")
            lines.append("    JSR rt_imm8_r")
            return
    if v <= 0xFFFF:
        lo, hi = v & 0xFF, (v >> 8) & 0xFF
        if dst_zp == ZP_VTMP_A:
            lines.append(f"    LDA #${lo:02X}")
            lines.append(f"    LDY #${hi:02X}")
            lines.append("    JSR rt_imm16_a")
            return
        if dst_zp == ZP_VTMP_B:
            lines.append(f"    LDA #${lo:02X}")
            lines.append(f"    LDY #${hi:02X}")
            lines.append("    JSR rt_imm16_b")
            return
        if dst_zp == ZP_VTMP_R:
            lines.append(f"    LDA #${lo:02X}")
            lines.append(f"    LDY #${hi:02X}")
            lines.append("    JSR rt_imm16_r")
            return
    b0, b1, b2, b3 = v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF
    lines.append(f"    LDA #${b0:02X}")
    lines.append(f"    STA ${dst_zp + 0:02X}")
    lines.append(f"    LDA #${b1:02X}")
    lines.append(f"    STA ${dst_zp + 1:02X}")
    lines.append(f"    LDA #${b2:02X}")
    lines.append(f"    STA ${dst_zp + 2:02X}")
    lines.append(f"    LDA #${b3:02X}")
    lines.append(f"    STA ${dst_zp + 3:02X}")


def _emit_copy4_6502(lines: List[str], dst_zp: int, src_zp: int) -> None:
    """Emit compact 4-byte Zero-Page copy `dst_zp <- src_zp`."""
    if dst_zp == src_zp:
        return
    if dst_zp == ZP_VTMP_A:
        lines.append(f"    LDX #${src_zp:02X}")
        lines.append("    JSR rt_load_a")
        return
    if dst_zp == ZP_VTMP_B:
        lines.append(f"    LDX #${src_zp:02X}")
        lines.append("    JSR rt_load_b")
        return
    if dst_zp == ZP_VTMP_R:
        lines.append(f"    LDX #${src_zp:02X}")
        lines.append("    JSR rt_load_r")
        return
    if src_zp == ZP_VTMP_R:
        lines.append(f"    LDX #${dst_zp:02X}")
        lines.append("    JSR rt_store_r")
        return
    for i in range(4):
        lines.append(f"    LDA ${src_zp + i:02X}")
        lines.append(f"    STA ${dst_zp + i:02X}")


def _emit_a64_read_op_6502(lines: List[str], op, dst_zp: int) -> None:
    """Read an ARM64 register or immediate operand (with optional extend/shift) into `dst_zp`."""
    if op.type == A64.ARM64_OP_REG:
        idx, _rbits = _a64_reg_info(op.reg)
        if idx is None:
            _emit_load_imm32_6502(lines, dst_zp, 0)
            return
        _emit_copy4_6502(lines, dst_zp, _vreg_zp(idx))
    elif op.type == A64.ARM64_OP_IMM:
        val = op.imm
        if op.shift.type == A64.ARM64_SFT_LSL and op.shift.value:
            val <<= op.shift.value
        _emit_load_imm32_6502(lines, dst_zp, val & 0xFFFFFFFF)
        return
    else:
        raise _Unsupported6502Op(f"Unsupported ARM64 operand type {op.type}")

    # Apply operand extension if present
    ext = getattr(op, "ext", A64.ARM64_EXT_INVALID)
    if ext == A64.ARM64_EXT_UXTB:
        lines.append("    LDA #$00")
        lines.append(f"    STA ${dst_zp + 1:02X}")
        lines.append(f"    STA ${dst_zp + 2:02X}")
        lines.append(f"    STA ${dst_zp + 3:02X}")
    elif ext == A64.ARM64_EXT_UXTH:
        lines.append("    LDA #$00")
        lines.append(f"    STA ${dst_zp + 2:02X}")
        lines.append(f"    STA ${dst_zp + 3:02X}")
    elif ext == A64.ARM64_EXT_SXTB:
        _emit_copy4_6502(lines, ZP_VTMP_R, dst_zp)
        lines.append("    JSR rt_sxtb")
        _emit_copy4_6502(lines, dst_zp, ZP_VTMP_R)
    elif ext == A64.ARM64_EXT_SXTH:
        _emit_copy4_6502(lines, ZP_VTMP_R, dst_zp)
        lines.append("    JSR rt_sxth")
        _emit_copy4_6502(lines, dst_zp, ZP_VTMP_R)

    # Apply register shift if present
    if op.shift.type != A64.ARM64_SFT_INVALID and op.shift.value:
        sh = op.shift.value & 31
        if dst_zp != ZP_VTMP_A:
            _emit_copy4_6502(lines, ZP_VTMP_S, ZP_VTMP_A)
            _emit_copy4_6502(lines, ZP_VTMP_A, dst_zp)
        lines.append(f"    LDA #${sh:02X}")
        lines.append("    STA VCNT")
        if op.shift.type == A64.ARM64_SFT_LSL:
            lines.append("    JSR rt_shl32")
        elif op.shift.type == A64.ARM64_SFT_LSR:
            lines.append("    JSR rt_shr32")
        elif op.shift.type == A64.ARM64_SFT_ASR:
            lines.append("    JSR rt_asr32")
        else:
            raise _Unsupported6502Op(f"Unsupported ARM64 shift type {op.shift.type}")
        _emit_copy4_6502(lines, dst_zp, ZP_VTMP_R)
        if dst_zp != ZP_VTMP_A:
            _emit_copy4_6502(lines, ZP_VTMP_A, ZP_VTMP_S)


def _emit_a64_write_reg_6502(lines: List[str], reg_id: int, src_zp: int) -> None:
    idx, _rbits = _a64_reg_info(reg_id)
    if idx is None:
        return  # XZR / WZR discards writes
    _emit_copy4_6502(lines, _vreg_zp(idx), src_zp)


def _emit_a64_mem_ea_6502(lines: List[str], mem_op) -> None:
    """Compute ARM64 memory operand effective address into `VTMP_A` (without touching `VFLAGS`)."""
    mem = mem_op.mem
    bidx, _ = _a64_reg_info(mem.base)
    if bidx is None:
        _emit_load_imm32_6502(lines, ZP_VTMP_A, 0)
    else:
        _emit_copy4_6502(lines, ZP_VTMP_A, _vreg_zp(bidx))

    if mem.index != 0:
        iidx, _ibits = _a64_reg_info(mem.index)
        if iidx is None:
            _emit_load_imm32_6502(lines, ZP_VTMP_B, 0)
        else:
            _emit_copy4_6502(lines, ZP_VTMP_B, _vreg_zp(iidx))
        if mem_op.shift.type == A64.ARM64_SFT_LSL and mem_op.shift.value:
            _emit_copy4_6502(lines, ZP_VTMP_S, ZP_VTMP_A)
            _emit_copy4_6502(lines, ZP_VTMP_A, ZP_VTMP_B)
            lines.append(f"    LDA #${mem_op.shift.value & 31:02X}")
            lines.append("    STA VCNT")
            lines.append("    JSR rt_shl32")
            _emit_copy4_6502(lines, ZP_VTMP_B, ZP_VTMP_R)
            _emit_copy4_6502(lines, ZP_VTMP_A, ZP_VTMP_S)
        lines.append("    JSR rt_add32_nf")
        _emit_copy4_6502(lines, ZP_VTMP_A, ZP_VTMP_R)

    if mem.disp != 0:
        _emit_load_imm32_6502(lines, ZP_VTMP_B, mem.disp & 0xFFFFFFFF)
        lines.append("    JSR rt_add32_nf")
        _emit_copy4_6502(lines, ZP_VTMP_A, ZP_VTMP_R)


def _emit_a64_cond_jump_6502(
    lines: List[str],
    cc: str,
    target_label: str,
    next_uid,
) -> None:
    """Emit a range-safe 6502 conditional jump on AArch64 `VFLAGS` (`N=$80 Z=$40 C=$20 V=$10`)."""
    if cc == "al":
        lines.append(f"    JMP {target_label}")
        return
    sk = f"cc_sk_{next_uid()}"
    if cc == "eq":
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$40")
        lines.append(f"    BEQ {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "ne":
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$40")
        lines.append(f"    BNE {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "cs":
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$20")
        lines.append(f"    BEQ {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "cc":
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$20")
        lines.append(f"    BNE {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "mi":
        lines.append("    LDA VFLAGS")
        lines.append(f"    BPL {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "pl":
        lines.append("    LDA VFLAGS")
        lines.append(f"    BMI {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "vs":
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$10")
        lines.append(f"    BEQ {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "vc":
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$10")
        lines.append(f"    BNE {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "hi":
        # C==1 && Z==0  <=>  (VFLAGS & $60) == $20
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$60")
        lines.append("    CMP #$20")
        lines.append(f"    BNE {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "ls":
        # C==0 || Z==1  <=>  (VFLAGS & $60) != $20
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$60")
        lines.append("    CMP #$20")
        lines.append(f"    BEQ {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "ge":
        # N == V  <=>  bit7((VFLAGS << 3) ^ VFLAGS) == 0
        lines.append("    JSR rt_nv_xor")
        lines.append(f"    BMI {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "lt":
        # N != V  <=>  bit7((VFLAGS << 3) ^ VFLAGS) == 1
        lines.append("    JSR rt_nv_xor")
        lines.append(f"    BPL {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "gt":
        # Z == 0 && N == V
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$40")
        lines.append(f"    BNE {sk}")
        lines.append("    JSR rt_nv_xor")
        lines.append(f"    BMI {sk}")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    if cc == "le":
        # Z == 1 || N != V
        tk = f"cc_tk_{next_uid()}"
        lines.append("    LDA VFLAGS")
        lines.append("    AND #$40")
        lines.append(f"    BNE {tk}")
        lines.append("    JSR rt_nv_xor")
        lines.append(f"    BPL {sk}")
        lines.append(f"{tk}:")
        lines.append(f"    JMP {target_label}")
        lines.append(f"{sk}:")
        return
    raise _Unsupported6502Op(f"Unsupported ARM64 condition code {cc!r}")


def _emit_6502_runtime_lib(embedded_secs: List[Tuple[int, bytes, str]]) -> str:
    """Emit the compact MOS 6502 Zero-Page 32-bit ALU, flag, shift, memory, and data library."""
    ea_checks: List[str] = []
    for idx, (sec_va31, sec_bytes, sec_lbl) in enumerate(embedded_secs):
        sz = len(sec_bytes)
        b0 = sec_va31 & 0xFF
        b1 = (sec_va31 >> 8) & 0xFF
        b2 = (sec_va31 >> 16) & 0xFF
        b3 = (sec_va31 >> 24) & 0x7F
        ea_checks.append(f"""    ; Map embedded section {sec_lbl} [0x{sec_va31:08X}, +0x{sz:04X})
    SEC
    LDA VTMP_S+0
    SBC #${b0:02X}
    STA VSCR16+0
    LDA VTMP_S+1
    SBC #${b1:02X}
    STA VSCR16+1
    LDA VTMP_S+2
    SBC #${b2:02X}
    STA VSCR0
    LDA VTMP_S+3
    SBC #${b3:02X}
    BCC rt_ea_next_{idx}
    ORA VSCR0
    BNE rt_ea_next_{idx}
    LDA VSCR16+1
    CMP #${(sz >> 8) & 0xFF:02X}
    BCC rt_ea_hit_{idx}
    BNE rt_ea_next_{idx}
    LDA VSCR16+0
    CMP #${sz & 0xFF:02X}
    BCS rt_ea_next_{idx}
rt_ea_hit_{idx}:
    CLC
    LDA VSCR16+0
    ADC #<{sec_lbl}
    STA VPTR+0
    LDA VSCR16+1
    ADC #>{sec_lbl}
    STA VPTR+1
    RTS
rt_ea_next_{idx}:""")

    data_blocks: List[str] = []
    for _va31, sec_bytes, sec_lbl in embedded_secs:
        data_blocks.append(f"{sec_lbl}:")
        for off in range(0, len(sec_bytes), 16):
            chunk = sec_bytes[off : off + 16]
            data_blocks.append("    .byte " + ", ".join(f"${b:02X}" for b in chunk))

    return f"""
; ============================================================================
; MOS 6502 32-bit Virtual Register, ALU, Shift & Memory Runtime Library
; ============================================================================

rt_zero_a:
    LDA #$00
    STA VTMP_A+0
    STA VTMP_A+1
    STA VTMP_A+2
    STA VTMP_A+3
    RTS

rt_zero_b:
    LDA #$00
    STA VTMP_B+0
    STA VTMP_B+1
    STA VTMP_B+2
    STA VTMP_B+3
    RTS

rt_zero_r:
    LDA #$00
    STA VTMP_R+0
    STA VTMP_R+1
    STA VTMP_R+2
    STA VTMP_R+3
    RTS

rt_imm8_a:
    STA VTMP_A+0
    LDA #$00
    STA VTMP_A+1
    STA VTMP_A+2
    STA VTMP_A+3
    RTS

rt_imm8_b:
    STA VTMP_B+0
    LDA #$00
    STA VTMP_B+1
    STA VTMP_B+2
    STA VTMP_B+3
    RTS

rt_imm8_r:
    STA VTMP_R+0
    LDA #$00
    STA VTMP_R+1
    STA VTMP_R+2
    STA VTMP_R+3
    RTS

rt_imm16_a:
    STA VTMP_A+0
    STY VTMP_A+1
    LDA #$00
    STA VTMP_A+2
    STA VTMP_A+3
    RTS

rt_imm16_b:
    STA VTMP_B+0
    STY VTMP_B+1
    LDA #$00
    STA VTMP_B+2
    STA VTMP_B+3
    RTS

rt_imm16_r:
    STA VTMP_R+0
    STY VTMP_R+1
    LDA #$00
    STA VTMP_R+2
    STA VTMP_R+3
    RTS

rt_load_a:
    LDA $00,X
    STA VTMP_A+0
    LDA $01,X
    STA VTMP_A+1
    LDA $02,X
    STA VTMP_A+2
    LDA $03,X
    STA VTMP_A+3
    RTS

rt_load_b:
    LDA $00,X
    STA VTMP_B+0
    LDA $01,X
    STA VTMP_B+1
    LDA $02,X
    STA VTMP_B+2
    LDA $03,X
    STA VTMP_B+3
    RTS

rt_load_r:
    LDA $00,X
    STA VTMP_R+0
    LDA $01,X
    STA VTMP_R+1
    LDA $02,X
    STA VTMP_R+2
    LDA $03,X
    STA VTMP_R+3
    RTS

rt_store_r:
    LDA VTMP_R+0
    STA $00,X
    LDA VTMP_R+1
    STA $01,X
    LDA VTMP_R+2
    STA $02,X
    LDA VTMP_R+3
    STA $03,X
    RTS

rt_add32_nf:
    CLC
    LDA VTMP_A+0
    ADC VTMP_B+0
    STA VTMP_R+0
    LDA VTMP_A+1
    ADC VTMP_B+1
    STA VTMP_R+1
    LDA VTMP_A+2
    ADC VTMP_B+2
    STA VTMP_R+2
    LDA VTMP_A+3
    ADC VTMP_B+3
    STA VTMP_R+3
    RTS

rt_add32_fl:
    JSR rt_add32_nf
    JMP rt_flags_cv_r

rt_sub32_nf:
    SEC
    LDA VTMP_A+0
    SBC VTMP_B+0
    STA VTMP_R+0
    LDA VTMP_A+1
    SBC VTMP_B+1
    STA VTMP_R+1
    LDA VTMP_A+2
    SBC VTMP_B+2
    STA VTMP_R+2
    LDA VTMP_A+3
    SBC VTMP_B+3
    STA VTMP_R+3
    RTS

rt_sub32_fl:
    JSR rt_sub32_nf
rt_flags_cv_r:
    LDA #$00
    BCC rt_fcv_nc
    ORA #$20
rt_fcv_nc:
    BVC rt_fcv_nv
    ORA #$10
rt_fcv_nv:
    LDX VTMP_R+3
    BPL rt_fcv_nn
    ORA #$80
rt_fcv_nn:
    STA VFLAGS
    LDA VTMP_R+0
    ORA VTMP_R+1
    ORA VTMP_R+2
    ORA VTMP_R+3
    BNE rt_fcv_nz
    LDA VFLAGS
    ORA #$40
    STA VFLAGS
rt_fcv_nz:
    RTS

rt_logic_flags:
    LDA #$00
    LDX VTMP_R+3
    BPL rt_lf_nn
    ORA #$80
rt_lf_nn:
    STA VFLAGS
    LDA VTMP_R+0
    ORA VTMP_R+1
    ORA VTMP_R+2
    ORA VTMP_R+3
    BNE rt_lf_nz
    LDA VFLAGS
    ORA #$40
    STA VFLAGS
rt_lf_nz:
    RTS

rt_nv_xor:
    LDA VFLAGS
    ASL A
    ASL A
    ASL A
    EOR VFLAGS
    RTS

rt_and32:
    LDA VTMP_A+0
    AND VTMP_B+0
    STA VTMP_R+0
    LDA VTMP_A+1
    AND VTMP_B+1
    STA VTMP_R+1
    LDA VTMP_A+2
    AND VTMP_B+2
    STA VTMP_R+2
    LDA VTMP_A+3
    AND VTMP_B+3
    STA VTMP_R+3
    RTS

rt_orr32:
    LDA VTMP_A+0
    ORA VTMP_B+0
    STA VTMP_R+0
    LDA VTMP_A+1
    ORA VTMP_B+1
    STA VTMP_R+1
    LDA VTMP_A+2
    ORA VTMP_B+2
    STA VTMP_R+2
    LDA VTMP_A+3
    ORA VTMP_B+3
    STA VTMP_R+3
    RTS

rt_eor32:
    LDA VTMP_A+0
    EOR VTMP_B+0
    STA VTMP_R+0
    LDA VTMP_A+1
    EOR VTMP_B+1
    STA VTMP_R+1
    LDA VTMP_A+2
    EOR VTMP_B+2
    STA VTMP_R+2
    LDA VTMP_A+3
    EOR VTMP_B+3
    STA VTMP_R+3
    RTS

rt_not_b:
    LDA VTMP_B+0
    EOR #$FF
    STA VTMP_B+0
    LDA VTMP_B+1
    EOR #$FF
    STA VTMP_B+1
    LDA VTMP_B+2
    EOR #$FF
    STA VTMP_B+2
    LDA VTMP_B+3
    EOR #$FF
    STA VTMP_B+3
    RTS

rt_not_r:
    LDA VTMP_R+0
    EOR #$FF
    STA VTMP_R+0
    LDA VTMP_R+1
    EOR #$FF
    STA VTMP_R+1
    LDA VTMP_R+2
    EOR #$FF
    STA VTMP_R+2
    LDA VTMP_R+3
    EOR #$FF
    STA VTMP_R+3
    RTS

rt_sxtb:
    LDA #$00
    LDX VTMP_R+0
    BPL rt_sxtb_p
    LDA #$FF
rt_sxtb_p:
    STA VTMP_R+1
    STA VTMP_R+2
    STA VTMP_R+3
    RTS

rt_sxth:
    LDA #$00
    LDX VTMP_R+1
    BPL rt_sxth_p
    LDA #$FF
rt_sxth_p:
    STA VTMP_R+2
    STA VTMP_R+3
    RTS

rt_shl32:
    LDX #VTMP_A
    JSR rt_load_r
    LDX VCNT
    BEQ rt_shl_dn
rt_shl_lp:
    ASL VTMP_R+0
    ROL VTMP_R+1
    ROL VTMP_R+2
    ROL VTMP_R+3
    DEX
    BNE rt_shl_lp
rt_shl_dn:
    RTS

rt_shr32:
    LDX #VTMP_A
    JSR rt_load_r
    LDX VCNT
    BEQ rt_shr_dn
rt_shr_lp:
    LSR VTMP_R+3
    ROR VTMP_R+2
    ROR VTMP_R+1
    ROR VTMP_R+0
    DEX
    BNE rt_shr_lp
rt_shr_dn:
    RTS

rt_asr32:
    LDX #VTMP_A
    JSR rt_load_r
    LDX VCNT
    BEQ rt_asr_dn
rt_asr_lp:
    LDA VTMP_R+3
    ASL A
    ROR VTMP_R+3
    ROR VTMP_R+2
    ROR VTMP_R+1
    ROR VTMP_R+0
    DEX
    BNE rt_asr_lp
rt_asr_dn:
    RTS

rt_ea_to_vptr:
    LDA VTMP_A+3
    BMI rt_ea_mapped
rt_ea_direct:
    LDA VTMP_A+0
    STA VPTR+0
    LDA VTMP_A+1
    STA VPTR+1
    RTS
rt_ea_mapped:
    AND #$7F
    STA VTMP_S+3
    LDA VTMP_A+0
    STA VTMP_S+0
    LDA VTMP_A+1
    STA VTMP_S+1
    LDA VTMP_A+2
    STA VTMP_S+2
{chr(10).join(ea_checks)}
    JMP rt_ea_direct

rt_mem_r8:
    JSR rt_ea_to_vptr
    LDY #$00
    LDA (VPTR),Y
    JMP rt_imm8_r

rt_mem_r16:
    JSR rt_ea_to_vptr
    LDY #$00
    LDA (VPTR),Y
    STA VTMP_R+0
    INY
    LDA (VPTR),Y
    STA VTMP_R+1
    LDA #$00
    STA VTMP_R+2
    STA VTMP_R+3
    RTS

rt_mem_r32:
    JSR rt_ea_to_vptr
    LDY #$00
    LDA (VPTR),Y
    STA VTMP_R+0
    INY
    LDA (VPTR),Y
    STA VTMP_R+1
    INY
    LDA (VPTR),Y
    STA VTMP_R+2
    INY
    LDA (VPTR),Y
    STA VTMP_R+3
    RTS

rt_mem_w8:
    JSR rt_ea_to_vptr
    LDY #$00
    LDA VTMP_B+0
    STA (VPTR),Y
    RTS

rt_mem_w16:
    JSR rt_ea_to_vptr
    LDY #$00
    LDA VTMP_B+0
    STA (VPTR),Y
    INY
    LDA VTMP_B+1
    STA (VPTR),Y
    RTS

rt_mem_w32:
    JSR rt_ea_to_vptr
    LDY #$00
    LDA VTMP_B+0
    STA (VPTR),Y
    INY
    LDA VTMP_B+1
    STA (VPTR),Y
    INY
    LDA VTMP_B+2
    STA (VPTR),Y
    INY
    LDA VTMP_B+3
    STA (VPTR),Y
    RTS

rt_mem_w64:
    JSR rt_mem_w32
    LDA #$00
    INY
    STA (VPTR),Y
    INY
    STA (VPTR),Y
    INY
    STA (VPTR),Y
    INY
    STA (VPTR),Y
    RTS

; ============================================================================
; Embedded Data Sections Extracted Directly From M-Series ARM64 Binary
; ============================================================================
{chr(10).join(data_blocks)}
"""


def _translate_arm64_to_6502_asm(drv: LoadedDriver, load_addr: int = APPLE2_LOAD_ADDR) -> str:
    """Recompile a compiled ARM64 driver binary directly into self-contained MOS 6502 assembly."""
    if drv.arch != "arm64":
        raise _Unsupported6502Op(f"Direct AArch64->6502 recompiler requires arch='arm64', got {drv.arch!r}")
    if drv.imports:
        raise _Unsupported6502Op(f"Driver has {len(drv.imports)} external OS imports")

    embedded_secs = _collect_arm64_embedded_sections(drv)
    insns, leaders, call_returns = _discover_arm64_blocks(drv)
    leader_set = set(leaders)

    blocks: Dict[int, List[capstone.CsInsn]] = {}
    for lva in leaders:
        blk: List[capstone.CsInsn] = []
        va = lva
        while va in insns:
            if va != lva and va in leader_set:
                break
            ins = insns[va]
            blk.append(ins)
            mn = ins.mnemonic
            if mn in ("ret", "b", "bl", "cbz", "cbnz", "tbz", "tbnz", "brk", "udf", "hlt") or mn in _A64_BRANCH_CC:
                break
            va += 4
        blocks[lva] = blk

    body: List[str] = []
    uid = [0]

    def next_uid() -> int:
        uid[0] += 1
        return uid[0]

    for lva in leaders:
        body.append(f"bb_{lva:016x}:")
        terminated = False
        for ins in blocks[lva]:
            va = ins.address
            next_va = va + 4
            mn = ins.mnemonic
            ops = ins.operands
            body.append(f"    ; a64 {va:016x}: {mn} {ins.op_str}")

            if mn in ("nop", "dmb", "dsb", "isb", "hint", "bti", "yield"):
                continue

            if mn in ("mov", "movz"):
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn == "movn":
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                body.append("    JSR rt_not_r")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn == "movk":
                idx, _dbits = _a64_reg_info(ops[0].reg)
                if idx is not None:
                    sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
                    if sh in (0, 16):
                        boff = _vreg_zp(idx) + (sh // 8)
                        imm16 = ops[1].imm & 0xFFFF
                        body.append(f"    LDA #${imm16 & 0xFF:02X}")
                        body.append(f"    STA ${boff:02X}")
                        body.append(f"    LDA #${(imm16 >> 8) & 0xFF:02X}")
                        body.append(f"    STA ${boff + 1:02X}")
                continue

            if mn in ("adr", "adrp"):
                # Tag binary-image pointers with bit 31 so rt_ea_to_vptr maps them to embedded sections
                tagged = 0x80000000 | (ops[1].imm & 0x7FFFFFFF)
                _emit_load_imm32_6502(body, ZP_VTMP_R, tagged)
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("add", "adds", "sub", "subs"):
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_A)
                _emit_a64_read_op_6502(body, ops[2], ZP_VTMP_B)
                if mn == "add":
                    body.append("    JSR rt_add32_nf")
                elif mn == "adds":
                    body.append("    JSR rt_add32_fl")
                elif mn == "sub":
                    body.append("    JSR rt_sub32_nf")
                else:
                    body.append("    JSR rt_sub32_fl")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("cmp", "cmn"):
                _emit_a64_read_op_6502(body, ops[0], ZP_VTMP_A)
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_B)
                body.append("    JSR rt_sub32_fl" if mn == "cmp" else "    JSR rt_add32_fl")
                continue

            if mn in ("neg", "negs"):
                _emit_load_imm32_6502(body, ZP_VTMP_A, 0)
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_B)
                body.append("    JSR rt_sub32_fl" if mn == "negs" else "    JSR rt_sub32_nf")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("and", "ands", "tst", "orr", "eor", "bic", "orn", "eon"):
                if mn == "tst":
                    _emit_a64_read_op_6502(body, ops[0], ZP_VTMP_A)
                    _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_B)
                    set_flags = True
                    write_dst = False
                    op_kind = "and"
                else:
                    _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_A)
                    _emit_a64_read_op_6502(body, ops[2], ZP_VTMP_B)
                    set_flags = (mn == "ands")
                    write_dst = True
                    op_kind = mn
                if op_kind in ("bic", "orn", "eon"):
                    body.append("    JSR rt_not_b")
                if op_kind in ("and", "ands", "bic"):
                    body.append("    JSR rt_and32")
                elif op_kind in ("orr", "orn"):
                    body.append("    JSR rt_orr32")
                else:
                    body.append("    JSR rt_eor32")
                if set_flags:
                    body.append("    JSR rt_logic_flags")
                if write_dst:
                    _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn == "mvn":
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                body.append("    JSR rt_not_r")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("lsl", "lsr", "asr"):
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_A)
                _emit_a64_read_op_6502(body, ops[2], ZP_VTMP_B)
                body.append("    LDA VTMP_B+0")
                body.append("    AND #$1F")
                body.append("    STA VCNT")
                if mn == "lsl":
                    body.append("    JSR rt_shl32")
                elif mn == "lsr":
                    body.append("    JSR rt_shr32")
                else:
                    body.append("    JSR rt_asr32")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                if mn == "uxtb":
                    body.append("    LDA #$00")
                    body.append("    STA VTMP_R+1")
                    body.append("    STA VTMP_R+2")
                    body.append("    STA VTMP_R+3")
                elif mn == "uxth":
                    body.append("    LDA #$00")
                    body.append("    STA VTMP_R+2")
                    body.append("    STA VTMP_R+3")
                elif mn == "sxtb":
                    body.append("    JSR rt_sxtb")
                elif mn == "sxth":
                    body.append("    JSR rt_sxth")
                # sxtw on 32-bit virtual regs is a direct copy
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("ubfx", "sbfx", "ubfiz", "sbfiz"):
                lsb = ops[2].imm & 31
                width = ops[3].imm
                _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_A)
                if mn == "ubfx":
                    if lsb:
                        body.append(f"    LDA #${lsb:02X}")
                        body.append("    STA VCNT")
                        body.append("    JSR rt_shr32")
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                    mask = ((1 << min(width, 32)) - 1) & 0xFFFFFFFF
                    _emit_load_imm32_6502(body, ZP_VTMP_B, mask)
                    body.append("    JSR rt_and32")
                elif mn == "sbfx":
                    shl_amt = max(0, 32 - (lsb + width)) & 31
                    asr_amt = max(0, 32 - width) & 31
                    if shl_amt:
                        body.append(f"    LDA #${shl_amt:02X}")
                        body.append("    STA VCNT")
                        body.append("    JSR rt_shl32")
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                    body.append(f"    LDA #${asr_amt:02X}")
                    body.append("    STA VCNT")
                    body.append("    JSR rt_asr32")
                elif mn == "ubfiz":
                    mask = ((1 << min(width, 32)) - 1) & 0xFFFFFFFF
                    _emit_load_imm32_6502(body, ZP_VTMP_B, mask)
                    body.append("    JSR rt_and32")
                    if lsb:
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                        body.append(f"    LDA #${lsb:02X}")
                        body.append("    STA VCNT")
                        body.append("    JSR rt_shl32")
                else:  # sbfiz
                    shl_top = max(0, 32 - width) & 31
                    if shl_top:
                        body.append(f"    LDA #${shl_top:02X}")
                        body.append("    STA VCNT")
                        body.append("    JSR rt_shl32")
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                        body.append(f"    LDA #${shl_top:02X}")
                        body.append("    STA VCNT")
                        body.append("    JSR rt_asr32")
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                    body.append(f"    LDA #${lsb:02X}")
                    body.append("    STA VCNT")
                    body.append("    JSR rt_shl32")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("csel", "csinc", "csinv", "csneg", "cinc", "cinv", "cneg"):
                cc = _A64_CC_CONST_TO_NAME.get(ins.cc)
                if cc is None:
                    raise _Unsupported6502Op(f"Unsupported {mn} cc={ins.cc} at 0x{va:x}")
                sid = next_uid()
                t_lbl = f"cs_t_{sid}"
                d_lbl = f"cs_d_{sid}"
                if mn in ("cinc", "cinv", "cneg"):
                    # Alias: Rd = cc ? op(Rn) : Rn
                    _emit_a64_cond_jump_6502(body, cc, t_lbl, next_uid)
                    _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                    body.append(f"    JMP {d_lbl}")
                    body.append(f"{t_lbl}:")
                    _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                    if mn == "cinc":
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                        _emit_load_imm32_6502(body, ZP_VTMP_B, 1)
                        body.append("    JSR rt_add32_nf")
                    elif mn == "cinv":
                        body.append("    JSR rt_not_r")
                    else:
                        _emit_load_imm32_6502(body, ZP_VTMP_A, 0)
                        _emit_copy4_6502(body, ZP_VTMP_B, ZP_VTMP_R)
                        body.append("    JSR rt_sub32_nf")
                    body.append(f"{d_lbl}:")
                else:
                    # Rd = cc ? Rn : op(Rm)
                    _emit_a64_cond_jump_6502(body, cc, t_lbl, next_uid)
                    _emit_a64_read_op_6502(body, ops[2], ZP_VTMP_R)
                    if mn == "csinc":
                        _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                        _emit_load_imm32_6502(body, ZP_VTMP_B, 1)
                        body.append("    JSR rt_add32_nf")
                    elif mn == "csinv":
                        body.append("    JSR rt_not_r")
                    elif mn == "csneg":
                        _emit_load_imm32_6502(body, ZP_VTMP_A, 0)
                        _emit_copy4_6502(body, ZP_VTMP_B, ZP_VTMP_R)
                        body.append("    JSR rt_sub32_nf")
                    body.append(f"    JMP {d_lbl}")
                    body.append(f"{t_lbl}:")
                    _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_R)
                    body.append(f"{d_lbl}:")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("cset", "csetm"):
                cc = _A64_CC_CONST_TO_NAME.get(ins.cc)
                if cc is None:
                    raise _Unsupported6502Op(f"Unsupported {mn} cc={ins.cc} at 0x{va:x}")
                sid = next_uid()
                t_lbl = f"cset_t_{sid}"
                d_lbl = f"cset_d_{sid}"
                _emit_a64_cond_jump_6502(body, cc, t_lbl, next_uid)
                _emit_load_imm32_6502(body, ZP_VTMP_R, 0)
                body.append(f"    JMP {d_lbl}")
                body.append(f"{t_lbl}:")
                _emit_load_imm32_6502(body, ZP_VTMP_R, 0xFFFFFFFF if mn == "csetm" else 1)
                body.append(f"{d_lbl}:")
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("ldrb", "ldrh", "ldr", "ldrsb", "ldrsh", "ldrsw"):
                load_fn = {
                    "ldrb": "rt_mem_r8", "ldrsb": "rt_mem_r8",
                    "ldrh": "rt_mem_r16", "ldrsh": "rt_mem_r16",
                    "ldr": "rt_mem_r32", "ldrsw": "rt_mem_r32",
                }[mn]
                if ops[1].type == A64.ARM64_OP_IMM:
                    # PC-relative literal load
                    tagged = 0x80000000 | (ops[1].imm & 0x7FFFFFFF)
                    _emit_load_imm32_6502(body, ZP_VTMP_A, tagged)
                    body.append(f"    JSR {load_fn}")
                else:
                    _emit_a64_mem_ea_6502(body, ops[1])
                    body.append(f"    JSR {load_fn}")
                    if mn == "ldrsb":
                        body.append("    JSR rt_sxtb")
                    elif mn == "ldrsh":
                        body.append("    JSR rt_sxth")
                    # Post-index or pre-index writeback
                    if len(ops) == 3 and ops[2].type == A64.ARM64_OP_IMM:
                        bidx, _ = _a64_reg_info(ops[1].mem.base)
                        if bidx is not None:
                            _emit_copy4_6502(body, ZP_VTMP_S, ZP_VTMP_R)
                            _emit_copy4_6502(body, ZP_VTMP_A, _vreg_zp(bidx))
                            _emit_load_imm32_6502(body, ZP_VTMP_B, ops[2].imm & 0xFFFFFFFF)
                            body.append("    JSR rt_add32_nf")
                            _emit_copy4_6502(body, _vreg_zp(bidx), ZP_VTMP_R)
                            _emit_copy4_6502(body, ZP_VTMP_R, ZP_VTMP_S)
                    elif ins.writeback:
                        bidx, _ = _a64_reg_info(ops[1].mem.base)
                        if bidx is not None:
                            _emit_copy4_6502(body, _vreg_zp(bidx), ZP_VTMP_A)
                _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                continue

            if mn in ("strb", "strh", "str"):
                _, sbits = _a64_reg_info(ops[0].reg)
                store_fn = {
                    "strb": "rt_mem_w8",
                    "strh": "rt_mem_w16",
                    "str": "rt_mem_w64" if sbits == 64 else "rt_mem_w32",
                }[mn]
                _emit_a64_mem_ea_6502(body, ops[1])
                _emit_a64_read_op_6502(body, ops[0], ZP_VTMP_B)
                body.append(f"    JSR {store_fn}")
                if len(ops) == 3 and ops[2].type == A64.ARM64_OP_IMM:
                    bidx, _ = _a64_reg_info(ops[1].mem.base)
                    if bidx is not None:
                        _emit_copy4_6502(body, ZP_VTMP_A, _vreg_zp(bidx))
                        _emit_load_imm32_6502(body, ZP_VTMP_B, ops[2].imm & 0xFFFFFFFF)
                        body.append("    JSR rt_add32_nf")
                        _emit_copy4_6502(body, _vreg_zp(bidx), ZP_VTMP_R)
                elif ins.writeback:
                    bidx, _ = _a64_reg_info(ops[1].mem.base)
                    if bidx is not None:
                        _emit_copy4_6502(body, _vreg_zp(bidx), ZP_VTMP_A)
                continue

            if mn in ("stp", "ldp"):
                _, rbits = _a64_reg_info(ops[0].reg)
                step = 8 if rbits == 64 else 4
                _emit_a64_mem_ea_6502(body, ops[2])
                # Save base EA on 6502 stack (4 bytes) so writeback / 2nd element works cleanly
                for i in range(4):
                    body.append(f"    LDA VTMP_A+{i}")
                    body.append("    PHA")
                if mn == "stp":
                    wfn = "rt_mem_w64" if rbits == 64 else "rt_mem_w32"
                    _emit_a64_read_op_6502(body, ops[0], ZP_VTMP_B)
                    body.append(f"    JSR {wfn}")
                    _emit_load_imm32_6502(body, ZP_VTMP_B, step)
                    body.append("    JSR rt_add32_nf")
                    _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                    _emit_a64_read_op_6502(body, ops[1], ZP_VTMP_B)
                    body.append(f"    JSR {wfn}")
                else:
                    body.append("    JSR rt_mem_r32")
                    _emit_a64_write_reg_6502(body, ops[0].reg, ZP_VTMP_R)
                    _emit_load_imm32_6502(body, ZP_VTMP_B, step)
                    body.append("    JSR rt_add32_nf")
                    _emit_copy4_6502(body, ZP_VTMP_A, ZP_VTMP_R)
                    body.append("    JSR rt_mem_r32")
                    _emit_a64_write_reg_6502(body, ops[1].reg, ZP_VTMP_R)
                for i in (3, 2, 1, 0):
                    body.append("    PLA")
                    body.append(f"    STA VTMP_A+{i}")
                if len(ops) == 4 and ops[3].type == A64.ARM64_OP_IMM:
                    bidx, _ = _a64_reg_info(ops[2].mem.base)
                    if bidx is not None:
                        _emit_copy4_6502(body, ZP_VTMP_A, _vreg_zp(bidx))
                        _emit_load_imm32_6502(body, ZP_VTMP_B, ops[3].imm & 0xFFFFFFFF)
                        body.append("    JSR rt_add32_nf")
                        _emit_copy4_6502(body, _vreg_zp(bidx), ZP_VTMP_R)
                elif ins.writeback:
                    bidx, _ = _a64_reg_info(ops[2].mem.base)
                    if bidx is not None:
                        _emit_copy4_6502(body, _vreg_zp(bidx), ZP_VTMP_A)
                continue

            if mn == "b":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                body.append(f"    JMP bb_{tgt:016x}")
                terminated = True
                break

            if mn in _A64_BRANCH_CC:
                cc = _A64_BRANCH_CC[mn]
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                _emit_a64_cond_jump_6502(body, cc, f"bb_{tgt:016x}", next_uid)
                if next_va in leader_set:
                    body.append(f"    JMP bb_{next_va:016x}")
                terminated = True
                break

            if mn in ("cbz", "cbnz"):
                tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
                sk = f"cb_sk_{next_uid()}"
                _emit_a64_read_op_6502(body, ops[0], ZP_VTMP_R)
                body.append("    LDA VTMP_R+0")
                body.append("    ORA VTMP_R+1")
                body.append("    ORA VTMP_R+2")
                body.append("    ORA VTMP_R+3")
                body.append(f"    {'BNE' if mn == 'cbz' else 'BEQ'} {sk}")
                body.append(f"    JMP bb_{tgt:016x}")
                body.append(f"{sk}:")
                if next_va in leader_set:
                    body.append(f"    JMP bb_{next_va:016x}")
                terminated = True
                break

            if mn in ("tbz", "tbnz"):
                bit = ops[1].imm & 63
                tgt = ops[2].imm & 0xFFFFFFFFFFFFFFFF
                sk = f"tb_sk_{next_uid()}"
                if bit >= 32:
                    # Upper 32 bits are 0 in 32-bit VM model
                    if mn == "tbz":
                        body.append(f"    JMP bb_{tgt:016x}")
                    elif next_va in leader_set:
                        body.append(f"    JMP bb_{next_va:016x}")
                else:
                    _emit_a64_read_op_6502(body, ops[0], ZP_VTMP_R)
                    boff = bit // 8
                    mask = 1 << (bit % 8)
                    body.append(f"    LDA VTMP_R+{boff}")
                    body.append(f"    AND #${mask:02X}")
                    body.append(f"    {'BNE' if mn == 'tbz' else 'BEQ'} {sk}")
                    body.append(f"    JMP bb_{tgt:016x}")
                    body.append(f"{sk}:")
                    if next_va in leader_set:
                        body.append(f"    JMP bb_{next_va:016x}")
                terminated = True
                break

            if mn == "bl":
                tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
                _emit_load_imm32_6502(body, _vreg_zp(30), next_va & 0xFFFFFFFF)
                body.append(f"    JMP bb_{tgt:016x}")
                terminated = True
                break

            if mn == "ret":
                lr_reg = ops[0].reg if ops else A64.ARM64_REG_LR
                lr_idx, _ = _a64_reg_info(lr_reg)
                if lr_idx is None:
                    body.append("    JMP janus_exit")
                else:
                    _emit_copy4_6502(body, ZP_VTMP_R, _vreg_zp(lr_idx))
                    body.append("    JMP janus_ret_dispatch")
                terminated = True
                break

            raise _Unsupported6502Op(f"Unsupported ARM64 instruction at 0x{va:x}: {mn} {ins.op_str}")

        if not terminated and blocks[lva]:
            fall = blocks[lva][-1].address + 4
            if fall in leader_set:
                body.append(f"    JMP bb_{fall:016x}")

    ret_disp: List[str] = ["janus_ret_dispatch:"]
    for ret_va in sorted(call_returns):
        if ret_va in leader_set:
            sk = f"rd_n_{next_uid()}"
            r32 = ret_va & 0xFFFFFFFF
            ret_disp.append("    LDA VTMP_R+0")
            ret_disp.append(f"    CMP #${r32 & 0xFF:02X}")
            ret_disp.append(f"    BNE {sk}")
            ret_disp.append("    LDA VTMP_R+1")
            ret_disp.append(f"    CMP #${(r32 >> 8) & 0xFF:02X}")
            ret_disp.append(f"    BNE {sk}")
            ret_disp.append("    LDA VTMP_R+2")
            ret_disp.append(f"    CMP #${(r32 >> 16) & 0xFF:02X}")
            ret_disp.append(f"    BNE {sk}")
            ret_disp.append(f"    JMP bb_{ret_va:016x}")
            ret_disp.append(f"{sk}:")
    ret_disp.append("    JMP janus_exit")

    r0_zp = _vreg_zp(0)
    r30_zp = _vreg_zp(30)
    r31_zp = _vreg_zp(31)

    header = f"""; ============================================================================
; JANUS-AOT Native MOS 6502 Recompilation of Apple Silicon ARM64 Driver
; Source: {drv.name} ({drv.fmt} / {drv.arch}) | SHA-256: {drv.sha256[:16]}...
; Target: 1977 Apple II (MOS 6502) DOS 3.3 B-file @ ${load_addr:04X}
; Slot 3 DP8390/Uthernet I/O: $C0B0..$C0BF | Virtual Stack: $A000..$AFFF
; ============================================================================

    .org ${load_addr:04X}

VPTR   = ${ZP_VPTR:02X}
VTMP_A = ${ZP_VTMP_A:02X}
VTMP_B = ${ZP_VTMP_B:02X}
VTMP_R = ${ZP_VTMP_R:02X}
VFLAGS = ${ZP_VFLAGS:02X}
VCNT   = ${ZP_VCNT:02X}
VSCR0  = ${ZP_VSCR0:02X}
VSCR1  = ${ZP_VSCR1:02X}
VTMP_S = ${ZP_VTMP_S:02X}
VSCR16 = ${ZP_VSCR16:02X}

janus_entry:
    CLD
    ; Zero virtual register file & scratch ($00..$9F)
    LDX #$00
    LDA #$00
janus_zclr:
    STA $00,X
    INX
    CPX #$A0
    BNE janus_zclr

    ; Initialize ARM64 X0 = $0000C0B0 (Apple II Slot 3 DP8390 I/O window)
    LDA #${APPLE2_SLOT3_IO_BASE & 0xFF:02X}
    STA ${r0_zp + 0:02X}
    LDA #${(APPLE2_SLOT3_IO_BASE >> 8) & 0xFF:02X}
    STA ${r0_zp + 1:02X}

    ; Initialize ARM64 X30 (LR) = $FFFFFFF0 (return sentinel)
    LDA #${APPLE2_RET_SENTINEL32 & 0xFF:02X}
    STA ${r30_zp + 0:02X}
    LDA #$FF
    STA ${r30_zp + 1:02X}
    STA ${r30_zp + 2:02X}
    STA ${r30_zp + 3:02X}

    ; Initialize ARM64 SP (R31) = $0000B000 (4 KB virtual stack $A000..$AFFF)
    LDA #${APPLE2_VSTACK_TOP & 0xFF:02X}
    STA ${r31_zp + 0:02X}
    LDA #${(APPLE2_VSTACK_TOP >> 8) & 0xFF:02X}
    STA ${r31_zp + 1:02X}

    JMP bb_{drv.entry_va:016x}

janus_exit:
    LDA ${r0_zp + 0:02X}
    CMP #$FF
    BEQ janus_exit_err
    CLC
    RTS
janus_exit_err:
    SEC
    RTS
"""
    runtime_lib = _emit_6502_runtime_lib(embedded_secs)
    return header + "\n" + "\n".join(body) + "\n\n" + "\n".join(ret_disp) + "\n" + runtime_lib


def _build_apple2_slot3_bootstrap_rom(load_addr: int = APPLE2_LOAD_ADDR) -> bytes:
    """Build an authentic 256-byte Apple II Slot 3 ($C300) Peripheral Card ROM.

    Includes standard Apple II Pascal 1.1 / ProDOS firmware signature bytes
    (`$C305=$38`, `$C307=$18`, `$C30B=$01`, `$C30C=$20`), Pascal 1.1 entry
    offsets at `$C30D..$C310`, and `JSR $0800; RTS` bootstrap.
    """
    src = f"""
    .org $C300
slot_entry:
    LDX #$03
    JMP pascal_init
    .byte $38, $B0, $18, $90, $00, $00, $01, $20
    .byte <(pascal_init - $C300)
    .byte <(pascal_read - $C300)
    .byte <(pascal_write - $C300)
    .byte <(pascal_status - $C300)

pascal_init:
    JSR ${load_addr:04X}
    RTS

pascal_read:
    LDA #$00
    CLC
    RTS

pascal_write:
    JSR ${load_addr:04X}
    RTS

pascal_status:
    LDA $C0B7
    CMP #$FF
    BEQ slot_absent
    LDA #$00
    CLC
    RTS

slot_absent:
    LDA #$FF
    SEC
    RTS

slot_tag:
    .ascii "JANUS-AOT-APPLE2-SLOT3-ROM"
"""
    code, _labels = assemble_6502(src, origin=APPLE2_SLOT3_ROM_BASE)
    if len(code) > 256:
        raise RuntimeError(f"Slot 3 bootstrap ROM exceeded 256 bytes: {len(code)}")
    rom = bytearray(code)
    rom.extend(b"\x00" * (256 - len(rom)))
    assert len(rom) == 256
    assert rom[0x05] == 0x38 and rom[0x07] == 0x18 and rom[0x0B] == 0x01 and rom[0x0C] == 0x20
    return bytes(rom)


def _build_apple2_stub_asm(load_addr: int, reason: str) -> str:
    """Emit an honest fail-closed MOS 6502 DOS 3.3 stub when direct recompilation is unavailable."""
    safe_reason = re.sub(r"[^\x20-\x7E]", " ", reason)[:120]
    return f"""; JANUS-AOT Apple II structural DOS 3.3 B-file stub
; Direct native 6502 recompilation unavailable: {safe_reason}
    .org ${load_addr:04X}
stub_entry:
    LDA #$FF
    SEC
    RTS
"""


def _extract_source_driver_and_c(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], str, str, str, int]:
    """Return ``(LoadedDriver_or_None, arch, name, c_source, source_size_bytes)``."""
    if isinstance(source, LoadedDriver):
        drv = source
        # Automatically resolve MH_OBJECT relocations if source_path is an on-disk Mach-O object
        if drv.fmt == "MACHO" and drv.arch == "arm64" and drv.source_path and os.path.isfile(drv.source_path):
            raw_disk = Path(drv.source_path).read_bytes()
            if len(raw_disk) >= 16:
                m, ct, _, ft = struct.unpack_from("<4I", raw_disk, 0)
                if m == MH_MAGIC_64 and ct == CPU_TYPE_ARM64 and ft == MH_OBJECT:
                    drv = load_macho_arm64_with_relocs(raw_disk, name=drv.name, source_path=drv.source_path)

        if drv.arch == "arm64":
            c_src = lift_arm64_driver(drv, strict=False).c_source
        elif drv.arch == "mos6502":
            c_src = lift_6502_driver(drv, strict=False).c_source
        else:
            c_src = f"/* Portable JANUS-AOT C source placeholder for {drv.name} ({drv.arch}) */\n"
        return drv, drv.arch, drv.name, c_src, max(drv.raw_size, len(drv.image))

    raw_drv = getattr(source, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, source.c_source, max(raw_drv.raw_size, len(raw_drv.image))
    img_sz = int(getattr(source, "image_size", len(source.c_source)))
    return None, source.arch, source.driver_name, source.c_source, img_sz


def build_apple2_6502_target(
    source: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> Apple2Audit:
    """Recompile a compiled Apple Silicon M-series ARM64 driver into a 1977 Apple II (MOS 6502) target.

    Emits:
      1. ``<prefix>_apple2.bin``: Authentic Apple II DOS 3.3 / ProDOS ``B``-file
         (4-byte ``<HH`` header ``0x0800, len(code)`` + assembled native MOS 6502 code).
      2. ``<prefix>_slot3.rom``: Authentic 256-byte Apple II Slot 3 (``$C300``)
         Peripheral Card ROM with Pascal 1.1 signature (``$38/$18/$01/$20``) and
         ``JSR $0800; RTS`` bootstrap.
      3. ``<prefix>_apple2.c``: Portable lifted C translation unit.
      4. ``<prefix>_apple2.s``: Readable MOS 6502 assembly listing.
    """
    _ = opt_level  # retained for unified JANUS-AOT builder API compatibility
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    drv, src_arch, drv_name, c_source, src_size = _extract_source_driver_and_c(source)
    pfx = _sanitize_ident(drv_name)
    bin_path = od / f"{pfx}_apple2.bin"
    rom_path = od / f"{pfx}_slot3.rom"
    c_path = od / f"{pfx}_apple2.c"
    asm_path = od / f"{pfx}_apple2.s"

    c_path.write_text(c_source, encoding="utf-8")

    native_recompiled = False
    fits_64kb = src_size <= APPLE2_MAX_CODE_SIZE
    reason = ""
    errors: List[str] = []
    asm_src = ""
    code_bytes = b""

    if drv is not None and drv.arch == "arm64":
        try:
            asm_src = _translate_arm64_to_6502_asm(drv, load_addr=APPLE2_LOAD_ADDR)
            code_bytes, _labels = assemble_6502(asm_src, origin=APPLE2_LOAD_ADDR)
            if len(code_bytes) > APPLE2_MAX_CODE_SIZE:
                raise _Unsupported6502Op(
                    f"Assembled 6502 image ({len(code_bytes)} B) exceeds Apple II 64 KB RAM limit (${APPLE2_MAX_CODE_SIZE:04X})"
                )
            native_recompiled = True
            fits_64kb = len(code_bytes) <= APPLE2_MAX_CODE_SIZE
        except _Unsupported6502Op as exc:
            reason = str(exc)
    else:
        reason = (
            f"source arch {src_arch!r} is outside direct AArch64->6502 recompiler scope"
            if drv is not None
            else "LiftResult did not carry raw LoadedDriver bytes for direct AArch64->6502 recompilation"
        )

    if not native_recompiled:
        asm_src = _build_apple2_stub_asm(APPLE2_LOAD_ADDR, reason)
        code_bytes, _labels = assemble_6502(asm_src, origin=APPLE2_LOAD_ADDR)
        fits_64kb = (src_size <= APPLE2_MAX_CODE_SIZE) and (len(code_bytes) <= APPLE2_MAX_CODE_SIZE)

    dos33_bin = package_apple2_dos33_bin(code_bytes, load_addr=APPLE2_LOAD_ADDR)
    slot_rom = _build_apple2_slot3_bootstrap_rom(load_addr=APPLE2_LOAD_ADDR)

    asm_path.write_text(asm_src, encoding="utf-8")
    bin_path.write_bytes(dos33_bin)
    rom_path.write_bytes(slot_rom)

    pascal_sig_valid = (
        len(slot_rom) == 256
        and slot_rom[0x05] == 0x38
        and slot_rom[0x07] == 0x18
        and slot_rom[0x0B] == 0x01
        and slot_rom[0x0C] == 0x20
        and _looks_like_apple2_slot_rom(slot_rom)
    )
    if not pascal_sig_valid:
        errors.append("Apple II Slot 3 Pascal 1.1 ROM signature validation failed")
    if not _looks_like_apple2_bin(dos33_bin):
        errors.append("Apple II DOS 3.3 B-file header/length validation failed")

    activation_note = (
        f"Native MOS 6502 machine code recompiled directly from {src_arch} Mach-O into 1977 Apple II "
        f"DOS 3.3 B-file ({len(code_bytes)} B @ ${APPLE2_LOAD_ADDR:04X}) + 256 B Slot 3 Pascal 1.1 ROM ($C300)."
        if native_recompiled
        else f"Structural Apple II DOS 3.3 B-file stub + 256 B Slot 3 ROM + portable lifted C emitted ({reason})."
    )

    return Apple2Audit(
        path=str(bin_path),
        slot_rom_path=str(rom_path),
        target="apple2_6502",
        source_arch=src_arch,
        format="APPLE2_6502",
        load_addr=APPLE2_LOAD_ADDR,
        size_bytes=len(dos33_bin),
        slot_rom_size_bytes=len(slot_rom),
        sha256=hashlib.sha256(dos33_bin).hexdigest(),
        native_6502_recompiled=native_recompiled,
        fits_64kb_ram=fits_64kb,
        pascal_sig_valid=pascal_sig_valid,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=activation_note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 4. Apple II Slot 3 ($C0B0..$C0BF) DP8390 Hardware Model & Live Runners
# ============================================================================

class Apple2Slot3Dp8390Model:
    """Clean-room Apple II Slot 3 ($C0B0..$C0BF) DP8390/Uthernet NIC hardware model."""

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

    def io_read(self, addr: int) -> Optional[int]:
        if not (APPLE2_SLOT3_IO_BASE <= addr <= APPLE2_SLOT3_IO_BASE + 0x0F):
            return None
        self.io_reads += 1
        if not self.card_present:
            return 0xFF
        return self.regs[addr - APPLE2_SLOT3_IO_BASE] & 0xFF

    def io_write(self, addr: int, val: int) -> Optional[bool]:
        if not (APPLE2_SLOT3_IO_BASE <= addr <= APPLE2_SLOT3_IO_BASE + 0x0F):
            return None
        self.io_writes += 1
        if not self.card_present:
            return True
        reg = addr - APPLE2_SLOT3_IO_BASE
        val &= 0xFF
        if reg == 0x07:  # ISR write-1-to-clear
            self.regs[0x07] &= (~val) & 0xFF
            return True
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
            return True
        self.regs[reg] = val
        if reg == 0x00:  # CR command register
            rd_cmd = (val >> 3) & 0x07
            if rd_cmd == 0x02:  # Remote Write
                self.dma_addr = self.regs[0x08] | (self.regs[0x09] << 8)
                self.dma_rem = self.regs[0x0A] | (self.regs[0x0B] << 8)
                self.dma_write_active = self.dma_rem > 0
            elif rd_cmd == 0x04:  # Abort DMA
                self.dma_write_active = False
            # Packet Transmit requires START (bit 1) + TXP (bit 2) and NOT STOP (bit 0)
            if (val & 0x07) == 0x06:
                tx_start = self.regs[0x04] << 8
                tx_len = self.regs[0x05] | (self.regs[0x06] << 8)
                if tx_len > 0 and tx_start + tx_len <= len(self.sram):
                    self.tx_frames.append(bytes(self.sram[tx_start : tx_start + tx_len]))
                    self.tx_kicked = True
                    self.regs[0x07] |= 0x02  # PTX
        return True

    def init_regs_match(self) -> bool:
        return (
            self.regs[0x0E] == 0x48
            and self.regs[0x01] == 0x46
            and self.regs[0x02] == 0x80
            and self.regs[0x03] == 0x46
            and self.regs[0x0C] == 0x04
            and self.regs[0x0D] == 0x00
        )


def _run_apple2_6502_on_interpreter(
    dos33_bin: bytes,
    *,
    card_present: bool = True,
    slot_rom: Optional[bytes] = None,
    boot_via_slot_rom: bool = False,
) -> Dict[str, Any]:
    """Execute an Apple II DOS 3.3 B-file (or Slot 3 ROM bootstrap) on `run_6502_cpu`."""
    load_addr, body_len = struct.unpack_from("<HH", dos33_bin, 0)
    code = dos33_bin[4 : 4 + body_len]
    mem = bytearray(0x10000)
    mem[load_addr : load_addr + len(code)] = code
    if slot_rom is not None:
        mem[APPLE2_SLOT3_ROM_BASE : APPLE2_SLOT3_ROM_BASE + len(slot_rom)] = slot_rom

    entry_pc = APPLE2_SLOT3_ROM_BASE if (boot_via_slot_rom and slot_rom is not None) else load_addr
    nic = Apple2Slot3Dp8390Model(card_present=card_present)
    trace = run_6502_cpu(
        mem,
        entry_pc,
        load_addr=0,
        io_read=nic.io_read,
        io_write=nic.io_write,
        max_steps=500_000,
    )
    return {
        "a": trace.a,
        "carry": bool(trace.p & M6502_C),
        "halted": trace.halted,
        "insns_executed": trace.insns_executed,
        "card_present": card_present,
        "init_regs_match": nic.init_regs_match(),
        "dma_bytes_written": nic.dma_bytes_written,
        "tx_kicked": nic.tx_kicked,
        "tx_frame_count": len(nic.tx_frames),
        "tx_frames": [fr.hex() for fr in nic.tx_frames],
        "tx_frames_raw": nic.tx_frames,
        "regs": {f"0x{k:02x}": v for k, v in sorted(nic.regs.items())},
    }


def _run_lifted_6502_live_arm64(
    lift: LiftResult,
    *,
    card_present: bool = True,
    opt_level: str = "-O2",
) -> Dict[str, Any]:
    """Compile a lifted MOS 6502 driver natively for Apple Silicon ARM64 and run it live."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct a2_dp8390 {{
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
}} a2_dp8390_t;

static uint32_t a2_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)width;
    a2_dp8390_t *nic = (a2_dp8390_t *)bus->user_ctx;
    if (addr < 0xC0B0u || addr > 0xC0BFu) return 0xFFu;
    if (!nic->card_present) return 0xFFu;
    return (uint32_t)nic->regs[addr - 0xC0B0u];
}}

static void a2_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)width;
    a2_dp8390_t *nic = (a2_dp8390_t *)bus->user_ctx;
    if (addr < 0xC0B0u || addr > 0xC0BFu) return;
    if (!nic->card_present) return;
    uint32_t reg = addr - 0xC0B0u;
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

static uint8_t g_ram[0x10000];
static a2_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = a2_mmio_read;
    bus.mmio_write = a2_mmio_write;
    janus_bus_map(&bus, 0x0000u, 0xC000u, g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xC000u, 0x0100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, 0xC100u, 0x3F00u, &g_ram[0xC100], JANUS_MEM_RAM);

    janus_6502_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = 0xFDu;
    cpu.p = 0x24u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"a\\":%u,\\"carry\\":%s,\\"halted\\":%s,\\"block_count\\":%llu,"
           "\\"fault_count\\":%u,\\"trap_count\\":%u,\\"dma_bytes_written\\":%u,"
           "\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,\\"dcr\\":%u,"
           "\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           (unsigned)cpu.a,
           (cpu.p & M6502_C) ? "true" : "false",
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
    with tempfile.TemporaryDirectory(prefix="janus_a2_arm64_run_") as td:
        c_path = Path(td) / "harness.c"
        exe_path = Path(td) / "harness_arm64"
        c_path.write_text(harness_c, encoding="utf-8")
        cmd = [
            "xcrun",
            "--sdk",
            "macosx",
            "clang",
            "-arch",
            "arm64",
            opt_level,
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            str(c_path),
            "-o",
            str(exe_path),
        ]
        _run_tool(cmd, "xcrun clang live Apple Silicon ARM64 6502 runner")
        proc = _run_tool([str(exe_path)], "live Apple Silicon ARM64 execution")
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
# 5. Full Bidirectional Reversibility Proof
# ============================================================================

def verify_mseries_apple2_reversibility() -> Dict[str, Any]:
    """Prove all 4 bidirectional legs end-to-end (M-series ARM64 <-> 1977 Apple II 6502).

    Honors ``JANUS_NO_ROSETTA=1`` (100% native Apple Silicon ARM64 + pure-Python
    independent MOS 6502 reference interpreter, zero external 6502 toolchains).
    """
    exp_mseries_frame = expected_mseries_arp_frame()
    exp_apple2_frame = expected_apple2_arp_frame()

    with tempfile.TemporaryDirectory(prefix="janus_a2_verify_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # LEG 1: Forward (M-series Apple Silicon ARM64 -> 1977 Apple II 6502)
        #        + Slot 3 ROM bootstrap + absent-card + mutation control
        #        + MH_OBJECT relocation proof
        # ------------------------------------------------------------------
        mseries_raw = build_mseries_arm64_ne2000_driver(mutate_break_io=False)
        mseries_drv = load_driver_bytes(mseries_raw, name="mseries_ne2k_arm64")
        leg1_audit = build_apple2_6502_target(mseries_drv, out_dir=od / "leg1")
        leg1_bin = Path(leg1_audit.path).read_bytes()
        leg1_rom = Path(leg1_audit.slot_rom_path).read_bytes()

        leg1_6502_live = _run_apple2_6502_on_interpreter(leg1_bin, card_present=True)
        leg1_6502_slot_boot = _run_apple2_6502_on_interpreter(
            leg1_bin, card_present=True, slot_rom=leg1_rom, boot_via_slot_rom=True
        )
        leg1_6502_absent = _run_apple2_6502_on_interpreter(leg1_bin, card_present=False)

        # Mutation control: corrupt TX trigger (0x26 -> 0x21 STOP) in M-series C source
        mseries_mut_raw = build_mseries_arm64_ne2000_driver(mutate_break_io=True)
        mseries_mut_drv = load_driver_bytes(mseries_mut_raw, name="mseries_ne2k_arm64_mut")
        leg1_mut_audit = build_apple2_6502_target(mseries_mut_drv, out_dir=od / "leg1_mut")
        leg1_mut_bin = Path(leg1_mut_audit.path).read_bytes()
        leg1_6502_mut = _run_apple2_6502_on_interpreter(leg1_mut_bin, card_present=True)

        # Also verify unlinked Mach-O MH_OBJECT relocation path (ARM64_RELOC_PAGE21/PAGEOFF12/BRANCH26)
        mseries_obj_raw = build_mseries_arm64_ne2000_object(mutate_break_io=False)
        mseries_obj_drv = load_macho_arm64_with_relocs(mseries_obj_raw, name="mseries_ne2k_obj")
        leg1_obj_audit = build_apple2_6502_target(mseries_obj_drv, out_dir=od / "leg1_obj")
        leg1_obj_run = _run_apple2_6502_on_interpreter(Path(leg1_obj_audit.path).read_bytes(), card_present=True)

        leg1_ok = (
            mseries_drv.fmt == "MACHO"
            and mseries_drv.arch == "arm64"
            and "DriverEntry" in mseries_drv.exports
            and "mseries_ne2k_run" in mseries_drv.exports
            and leg1_audit.valid
            and leg1_audit.native_6502_recompiled
            and leg1_audit.fits_64kb_ram
            and leg1_audit.pascal_sig_valid
            and leg1_audit.slot_rom_size_bytes == 256
            and not leg1_6502_live["halted"]
            and leg1_6502_live["a"] == 60
            and not leg1_6502_live["carry"]
            and leg1_6502_live["init_regs_match"]
            and leg1_6502_live["tx_kicked"]
            and leg1_6502_live["tx_frames_raw"] == [exp_mseries_frame]
            and SENTINEL_MSERIES_TO_APPLE2 in leg1_6502_live["tx_frames_raw"][0]
            and not leg1_6502_slot_boot["halted"]
            and leg1_6502_slot_boot["tx_frames_raw"] == [exp_mseries_frame]
            and not leg1_6502_absent["halted"]
            and leg1_6502_absent["a"] == 0xFF
            and leg1_6502_absent["carry"]
            and not leg1_6502_absent["tx_kicked"]
            and leg1_6502_absent["tx_frame_count"] == 0
            and leg1_mut_audit.native_6502_recompiled
            and not leg1_6502_mut["halted"]
            and not leg1_6502_mut["tx_kicked"]
            and leg1_6502_mut["tx_frame_count"] == 0
            and leg1_obj_audit.native_6502_recompiled
            and not leg1_obj_run["halted"]
            and leg1_obj_run["tx_frames_raw"] == [exp_mseries_frame]
        )

        # ------------------------------------------------------------------
        # LEG 2: Round-Trip Return (Emitted Apple II 6502 B-file -> M-series ARM64)
        # ------------------------------------------------------------------
        rt_a2_drv = load_driver_bytes(leg1_bin, name="rt_mseries_apple2_bin")
        rt_a2_lift = lift_6502_driver(rt_a2_drv, prefix="rt_a2_6502", strict=True)
        rt_arm64_live = _run_lifted_6502_live_arm64(rt_a2_lift, card_present=True)
        rt_arm64_absent = _run_lifted_6502_live_arm64(rt_a2_lift, card_present=False)

        leg2_bit_exact = (
            rt_arm64_live["tx_frame_raw"] == exp_mseries_frame
            and rt_arm64_live["tx_frame_raw"] == leg1_6502_live["tx_frames_raw"][0]
        )
        leg2_ok = (
            rt_a2_drv.fmt == "APPLE2_6502"
            and rt_a2_drv.arch == "mos6502"
            and rt_a2_lift.block_count > 0
            and rt_a2_lift.insn_count > 0
            and len(rt_a2_lift.unsupported) == 0
            and not rt_arm64_live["halted"]
            and rt_arm64_live["fault_count"] == 0
            and rt_arm64_live["trap_count"] == 0
            and rt_arm64_live["a"] == 60
            and not rt_arm64_live["carry"]
            and rt_arm64_live["init_regs_match"]
            and rt_arm64_live["tx_kicked"]
            and leg2_bit_exact
            and not rt_arm64_absent["halted"]
            and rt_arm64_absent["a"] == 0xFF
            and rt_arm64_absent["carry"]
            and not rt_arm64_absent["tx_kicked"]
            and rt_arm64_absent["tx_count"] == 0
        )

        # ------------------------------------------------------------------
        # LEG 3: Reverse Live (Authentic 1977 Apple II Slot 3 6502 ROM
        #        -> Current Apple Silicon ARM64 native execution + differential)
        # ------------------------------------------------------------------
        orig_rom = build_apple2_6502_ne2000_rom()
        orig_drv = load_driver_bytes(orig_rom, name="apple2_1977_slot3_rom")
        orig_lift = lift_6502_driver(orig_drv, prefix="orig_a2_slot3", strict=True)

        orig_arm64_live = _run_lifted_6502_live_arm64(orig_lift, card_present=True)
        orig_arm64_absent = _run_lifted_6502_live_arm64(orig_lift, card_present=False)

        # Independent 6502 reference differential check on the 1977 ROM
        orig_nic = Apple2Slot3Dp8390Model(card_present=True)
        orig_ref_trace = run_6502_cpu(
            orig_rom,
            orig_drv.entry_va,
            load_addr=APPLE2_SLOT3_ROM_BASE,
            io_read=orig_nic.io_read,
            io_write=orig_nic.io_write,
        )

        leg3_ok = (
            len(orig_rom) == 256
            and orig_drv.fmt == "APPLE2_6502"
            and orig_drv.arch == "mos6502"
            and orig_lift.block_count > 0
            and orig_lift.insn_count > 0
            and len(orig_lift.unsupported) == 0
            and not orig_arm64_live["halted"]
            and orig_arm64_live["fault_count"] == 0
            and orig_arm64_live["trap_count"] == 0
            and orig_arm64_live["a"] == 60
            and orig_arm64_live["a"] == orig_ref_trace.a
            and orig_arm64_live["init_regs_match"]
            and orig_arm64_live["tx_kicked"]
            and orig_arm64_live["tx_frame_raw"] == exp_apple2_frame
            and orig_nic.tx_frames == [exp_apple2_frame]
            and b"JANUS-APPLE2-6502-SLOT3!" in orig_arm64_live["tx_frame_raw"]
            and not orig_arm64_absent["halted"]
            and orig_arm64_absent["a"] == 0xFF
            and orig_arm64_absent["carry"]
            and not orig_arm64_absent["tx_kicked"]
            and orig_arm64_absent["tx_count"] == 0
        )

        # ------------------------------------------------------------------
        # LEG 4: Reverse Packaging (Authentic 1977 Apple II Slot 3 6502 ROM
        #        -> Current Apple Silicon ARM64 .kext, .dext, and .dylib)
        # ------------------------------------------------------------------
        kext_arm64 = build_macos_legacy_driver(
            orig_lift,
            target="macos_kext_arm64",
            framework="network",
            out_dir=od / "leg4_kext",
        )
        dext_arm64 = build_macos_driverkit_dext(
            orig_lift,
            framework="network",
            out_dir=od / "leg4_dext",
            target="macos_arm64",
        )
        dylib_arm64 = build_macos_driver_artifact(
            orig_lift,
            out_dir=od / "leg4_dylib",
            target="macos_arm64",
        )

        leg4_ok = (
            kext_arm64.valid
            and kext_arm64.wx_clean
            and kext_arm64.archs == ["arm64"]
            and dext_arm64.valid
            and dext_arm64.wx_clean
            and dext_arm64.archs == ["arm64"]
            and dylib_arm64.valid
            and dylib_arm64.wx_clean
            and dylib_arm64.archs == ["arm64"]
        )

        return {
            "all_passed": bool(leg1_ok and leg2_ok and leg3_ok and leg4_ok),
            "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
            "leg1_forward_mseries_to_apple2": {
                "passed": leg1_ok,
                "mseries_macho_size": len(mseries_raw),
                "emitted_dos33_bin_size": leg1_audit.size_bytes,
                "emitted_6502_code_size": leg1_audit.size_bytes - 4,
                "emitted_slot3_rom_size": leg1_audit.slot_rom_size_bytes,
                "emitted_dos33_sha256": leg1_audit.sha256,
                "native_6502_recompiled": leg1_audit.native_6502_recompiled,
                "fits_64kb_ram": leg1_audit.fits_64kb_ram,
                "pascal_sig_valid": leg1_audit.pascal_sig_valid,
                "live_6502_ret_a": leg1_6502_live["a"],
                "live_6502_insns": leg1_6502_live["insns_executed"],
                "live_6502_init_regs_match": leg1_6502_live["init_regs_match"],
                "live_6502_tx_kicked": leg1_6502_live["tx_kicked"],
                "live_6502_frame_len": len(leg1_6502_live["tx_frames_raw"][0]) if leg1_6502_live["tx_frames_raw"] else 0,
                "live_6502_sentinel_found": (
                    bool(leg1_6502_live["tx_frames_raw"])
                    and SENTINEL_MSERIES_TO_APPLE2 in leg1_6502_live["tx_frames_raw"][0]
                ),
                "slot3_rom_bootstrap_matched": leg1_6502_slot_boot["tx_frames_raw"] == [exp_mseries_frame],
                "absent_card_ret_a": leg1_6502_absent["a"],
                "absent_card_tx_frames": leg1_6502_absent["tx_frame_count"],
                "mutation_break_io_tx_kicked": leg1_6502_mut["tx_kicked"],
                "mutation_break_io_tx_frames": leg1_6502_mut["tx_frame_count"],
                "mh_object_reloc_matched": leg1_obj_run["tx_frames_raw"] == [exp_mseries_frame],
            },
            "leg2_roundtrip_apple2_to_mseries": {
                "passed": leg2_ok,
                "reloaded_fmt": rt_a2_drv.fmt,
                "reloaded_arch": rt_a2_drv.arch,
                "blocks_lifted": rt_a2_lift.block_count,
                "insns_lifted": rt_a2_lift.insn_count,
                "unsupported_count": len(rt_a2_lift.unsupported),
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
            "leg3_reverse_1977_rom_to_mseries_live": {
                "passed": leg3_ok,
                "rom_size": len(orig_rom),
                "blocks_lifted": orig_lift.block_count,
                "insns_lifted": orig_lift.insn_count,
                "unsupported_count": len(orig_lift.unsupported),
                "live_arm64_ret_a": orig_arm64_live["a"],
                "ref_6502_ret_a": orig_ref_trace.a,
                "live_arm64_tx_kicked": orig_arm64_live["tx_kicked"],
                "live_arm64_frame_len": orig_arm64_live["tx_len"],
                "sentinel_found": b"JANUS-APPLE2-6502-SLOT3!" in orig_arm64_live["tx_frame_raw"],
                "diff_bit_exact_vs_6502_ref": (orig_arm64_live["tx_frame_raw"] == exp_apple2_frame),
                "absent_card_ret_a": orig_arm64_absent["a"],
                "absent_card_tx_count": orig_arm64_absent["tx_count"],
            },
            "leg4_reverse_1977_rom_to_mseries_kext_dext": {
                "passed": leg4_ok,
                "kext_arm64_valid": kext_arm64.valid,
                "kext_arm64_wx_clean": kext_arm64.wx_clean,
                "kext_arm64_size": kext_arm64.size_bytes,
                "dext_arm64_valid": dext_arm64.valid,
                "dext_arm64_wx_clean": dext_arm64.wx_clean,
                "dext_arm64_size": dext_arm64.macho_audit.size_bytes,
                "dylib_arm64_valid": dylib_arm64.valid,
                "dylib_arm64_wx_clean": dylib_arm64.wx_clean,
                "dylib_arm64_size": dylib_arm64.size_bytes,
            },
        }


__all__ = [
    "APPLE2_LOAD_ADDR",
    "APPLE2_MAX_CODE_SIZE",
    "MSERIES_ARP_MAC",
    "MSERIES_ARP_MAC_STR",
    "SENTINEL_MSERIES_TO_APPLE2",
    "Apple2Audit",
    "Apple2Slot3Dp8390Model",
    "expected_mseries_arp_frame",
    "build_mseries_arm64_ne2000_driver",
    "build_mseries_arm64_ne2000_object",
    "load_macho_arm64_with_relocs",
    "build_apple2_6502_target",
    "verify_mseries_apple2_reversibility",
]
