"""Clean-room Native AArch64 -> Motorola 68000 & DEC Alpha AXP 64-bit Recompilers
for JANUS-AOT (Apache-2.0, 100% Rosetta-free on Apple Silicon ARM64).

Closes the native machine-code emitter gaps for both Motorola 68000 (`m68k`) and
DEC Alpha AXP (`alpha_le`) targets with zero external retro toolchains:

  1. Native AArch64 -> Motorola 68000 Recompiler
     (`recompile_arm64_to_m68k_code` + `build_native_m68k_target`):
     - Decodes compiled AArch64 machine code via Capstone (`CS_ARCH_ARM64`), embeds
       the driver's `.rodata`/`.data` sections, and emits authentic big-endian
       Motorola 68000 machine code using a RAM-backed virtual register file anchored
       at `A6` plus real 68000 ALU, shift, branch, and MMIO instructions.
     - Packages directly into all three 68000 driver formats:
         * Classic Mac OS System 7 `DRVR` (`macos_classic_68k`, `MAC_DRVR`)
         * Atari ST GEMDOS `.PRG` (`gem_atari_68k`, `0x601A`, `GEMDOS_PRG`)
         * Commodore AmigaOS `Hunk` `.device` (`amiga_hunk_68k`, `0x000003F3`, `AMIGA_HUNK`)
  2. Native AArch64 -> DEC Alpha AXP 64-bit Recompiler
     (`recompile_arm64_to_alpha_code` + `build_native_alpha_ecoff_target`):
     - Decodes compiled AArch64 machine code via Capstone (`CS_ARCH_ARM64`), embeds
       the driver's `.rodata`/`.data` sections, and emits authentic 64-bit
       little-endian DEC Alpha AXP machine code (`ldah`, `lda`, `ldq`, `stq`, `ldl`,
       `stl`, `ldwu`, `stw`, `ldbu`, `stb`, `addq`, `subq`, `and`, `bic`, `bis`,
       `xor`, `sll`, `srl`, `sra`, `mulq`, `cmpeq`, `cmplt`, `cmpult`, `beq`, `bne`,
       `br`, `bsr`, `ret`) packaged as `0x0183` DEC Tru64 Alpha ECOFF.
  3. Unified End-to-End Live Verifier (`verify_native_68k_and_alpha_recompilers`):
     - Recompiles real compiled ARM64 NE2000 drivers (`build_modern_arm64_unix_ne2000_drv`
       and `build_mseries_arm64_ne2000_driver`), reloads every emitted binary via
       `formats.load_driver_bytes`, lifts strictly (`strict=True`, `0` unsupported)
       via `lift_m68k_driver` and `lift_alpha_driver`, and executes LIVE natively on
       Apple Silicon ARM64 verifying bit-exact 60-byte ARP frames plus absent-card
       and source-level mutation controls.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple, Union

import capstone
from capstone import arm64_const as A64

from .apple2_reversible import (
    SENTINEL_MSERIES_TO_APPLE2,
    build_mseries_arm64_ne2000_driver,
    expected_mseries_arp_frame,
)
from .dec_gem_shims import (
    DEC_TRU64_ALPHA_BASE_VA,
    ECOFF_MAGIC_ALPHA_LE,
    GEMDOS_PRG_MAGIC,
    _STYP_DATA,
    _STYP_TEXT,
    _find_host_clang,
    _pack_alpha_ecoff,
    _pack_gemdos_prg,
)
from .formats import (
    LoadedDriver,
    _looks_like_amiga_hunk,
    _looks_like_ecoff,
    _looks_like_gemdos_prg,
    _looks_like_mac_drvr,
    load_driver_bytes,
)
from .lift_alpha import lift_alpha_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import lift_m68k_driver
from .lift_x86 import LiftResult
from .pdp11_unix_reversible import (
    SENTINEL_MODERN_TO_PDP11V7,
    _A64_BRANCH_CC,
    _A64_CC_CONST_TO_NAME,
    _A64_REG_INFO,
    _discover_arm64_blocks,
    build_modern_arm64_unix_ne2000_drv,
    expected_modern_arm64_arp_frame,
)


# ============================================================================
# Constants & Audit Dataclasses
# ============================================================================

DP8390_MMIO_BASE = 0xE0000000
VSTACK_SIZE = 1024
RET_SENTINEL32 = 0xFFFFFFF0
RET_SENTINEL64 = 0x00000000FFFFFFF0

AMIGA_HUNK_HEADER = 0x000003F3
AMIGA_HUNK_CODE = 0x000003E9
AMIGA_HUNK_DATA = 0x000003EA
AMIGA_HUNK_RELOC32 = 0x000003EC
AMIGA_HUNK_SYMBOL = 0x000003F0
AMIGA_HUNK_END = 0x000003F2

M68K_NATIVE_TARGETS = (
    "macos_classic_68k",
    "gem_atari_68k",
    "amiga_hunk_68k",
)


@dataclass
class NativeM68kAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_68k_recompiled: bool
    code_bytes: int
    data_bytes: int
    source_insns: int
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


@dataclass
class NativeAlphaAudit:
    path: str
    target: str
    source_arch: str
    format: str
    magic: int
    size_bytes: int
    sha256: str
    native_alpha_recompiled: bool
    code_bytes: int
    data_bytes: int
    source_insns: int
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


class _UnsupportedRetroOp(Exception):
    """Raised when an input AArch64 driver exceeds the clean-room native emitter."""


def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def _sanitize_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = "drv_" + cleaned
    return cleaned


def _a64_reg_info(reg_id: int) -> Tuple[Optional[int], int]:
    info = _A64_REG_INFO.get(reg_id)
    if info is None:
        raise _UnsupportedRetroOp(f"Unsupported ARM64 register id {reg_id}")
    return info


def _collect_embedded_sections(drv: LoadedDriver, mask_32: bool = False) -> List[Tuple[int, bytes]]:
    """Collect non-empty data/rodata (and small executable) sections for target RAM embedding."""
    out: List[Tuple[int, bytes]] = []
    total = 0
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        if sec.vsize > 0x10000:
            raise _UnsupportedRetroOp(f"Section {sec.name!r} ({sec.vsize} B) exceeds retro RAM budget")
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        va = (sec.vaddr & 0xFFFFFFFF) if mask_32 else (sec.vaddr & 0xFFFFFFFFFFFFFFFF)
        out.append((va, raw))
        total += len(raw)

    for sec in drv.sections:
        if not sec.executable or sec.vsize <= 0 or sec.vsize > 4096:
            continue
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image) and total + sec.vsize <= 0x10000:
            raw = bytes(drv.image[off : off + sec.vsize])
            va = (sec.vaddr & 0xFFFFFFFF) if mask_32 else (sec.vaddr & 0xFFFFFFFFFFFFFFFF)
            out.append((va, raw))
            total += len(raw)

    return out


def _extract_source_for_retro(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], str, str, str]:
    if isinstance(source, LoadedDriver):
        drv = source
        if drv.arch == "arm64":
            c_src = lift_arm64_driver(drv, strict=False).c_source
        else:
            c_src = f"/* Portable C source placeholder for {drv.name} ({drv.arch}) */\n"
        return drv, drv.arch, drv.name, c_src
    raw_drv = getattr(source, "raw_driver", None)
    drv = raw_drv if isinstance(raw_drv, LoadedDriver) else None
    return drv, source.arch, source.driver_name, source.c_source


# ============================================================================
# 1. Clean-Room Big-Endian Motorola 68000 Machine-Code Assembler & Recompiler
# ============================================================================

# Data-area offsets relative to A6:
#   +0x000..+0x07C : vregs[0..31] (32 x 32-bit big-endian words; vregs[31] = virtual SP)
#   +0x080         : vflags (32-bit: N=0x08, Z=0x04, V=0x02, C=0x01)
#   +0x084         : vtmp_a (32-bit)
#   +0x088         : vtmp_b (32-bit)
#   +0x08C         : vtmp_r (32-bit)
#   +0x090         : vtmp_s (32-bit)
#   +0x094         : vsec_table (entries of 12 B: va32, size32, off_from_a6; 0-terminated)
_M68K_OFF_VREGS = 0x000
_M68K_OFF_VFLAGS = 0x080
_M68K_OFF_VTMPA = 0x084
_M68K_OFF_VTMPB = 0x088
_M68K_OFF_VTMPR = 0x08C
_M68K_OFF_VTMPS = 0x090
_M68K_OFF_VSECTAB = 0x094

# M68K branch condition codes
_M68K_CC_T = 0x0
_M68K_CC_HI = 0x2
_M68K_CC_LS = 0x3
_M68K_CC_CC = 0x4
_M68K_CC_CS = 0x5
_M68K_CC_NE = 0x6
_M68K_CC_EQ = 0x7
_M68K_CC_PL = 0xA
_M68K_CC_MI = 0xB
_M68K_CC_GE = 0xC
_M68K_CC_LT = 0xD


class _M68kEmitter:
    """Clean-room deterministic Motorola 68000 big-endian machine-code emitter."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, int, str, str]] = []  # (patch_off, pc_base, label, kind)
        self.data_reloc_offsets: List[int] = []  # offsets of 32-bit imm pointing to data_start

    def pos(self) -> int:
        return len(self.buf)

    def align2(self) -> None:
        if len(self.buf) & 1:
            self.buf.append(0)

    def label(self, name: str) -> None:
        self.align2()
        self.labels[name] = len(self.buf)

    def w16(self, val: int) -> int:
        off = len(self.buf)
        self.buf.extend(struct.pack(">H", val & 0xFFFF))
        return off

    def w32(self, val: int) -> int:
        off = len(self.buf)
        self.buf.extend(struct.pack(">I", val & 0xFFFFFFFF))
        return off

    def nop(self) -> None:
        self.w16(0x4E71)

    def rts(self) -> None:
        self.w16(0x4E75)

    def movem_l_save_sp(self, predec_mask: int) -> None:
        # MOVEM.L <list>, -(a7)
        self.w16(0x48E7)
        self.w16(predec_mask & 0xFFFF)

    def movem_l_restore_sp(self, postinc_mask: int) -> None:
        # MOVEM.L (a7)+, <list>
        self.w16(0x4CDF)
        self.w16(postinc_mask & 0xFFFF)

    def moveq(self, imm8: int, dn: int) -> None:
        self.w16(0x7000 | ((dn & 7) << 9) | (imm8 & 0xFF))

    def move_l_imm_dn(self, imm32: int, dn: int) -> None:
        v = imm32 & 0xFFFFFFFF
        if -128 <= (v - 0x100000000 if v >= 0x80000000 else v) <= 127:
            self.moveq(v & 0xFF, dn)
        else:
            # MOVE.L #imm32, Dn: 0010 ddd 000 111 100
            self.w16(0x203C | ((dn & 7) << 9))
            self.w32(v)

    def move_l_dn_dn(self, src: int, dst: int) -> None:
        self.w16(0x2000 | ((dst & 7) << 9) | (src & 7))

    def move_l_an_dn(self, an: int, dn: int) -> None:
        self.w16(0x2008 | ((dn & 7) << 9) | (an & 7))

    def movea_l_dn_an(self, dn: int, an: int) -> None:
        # MOVEA.L Dn, An: 0010 aaa 001 000 ddd
        self.w16(0x2040 | ((an & 7) << 9) | (dn & 7))

    def movea_l_imm_an_reloc(self, an: int, offset_in_data: int = 0) -> None:
        # MOVEA.L #imm32, An: 0010 aaa 001 111 100 (recorded for HUNK_RELOC32)
        self.w16(0x207C | ((an & 7) << 9))
        imm_off = self.w32(offset_in_data)
        self.data_reloc_offsets.append(imm_off)

    def move_l_a6disp_dn(self, disp16: int, dn: int) -> None:
        # MOVE.L d16(A6), Dn: 0010 ddd 000 101 110
        self.w16(0x202E | ((dn & 7) << 9))
        self.w16(disp16 & 0xFFFF)

    def move_l_dn_a6disp(self, dn: int, disp16: int) -> None:
        # MOVE.L Dn, d16(A6): 0010 110 101 000 ddd
        self.w16(0x2D40 | (dn & 7))
        self.w16(disp16 & 0xFFFF)

    def move_l_an_a6disp(self, an: int, disp16: int) -> None:
        # MOVE.L An, d16(A6): 0010 110 101 001 aaa
        self.w16(0x2D48 | (an & 7))
        self.w16(disp16 & 0xFFFF)

    def clr_l_dn(self, dn: int) -> None:
        self.w16(0x4280 | (dn & 7))

    def clr_l_a6disp(self, disp16: int) -> None:
        # CLR.L d16(A6): 0100 0010 10 101 110 = 0x42AE
        self.w16(0x42AE)
        self.w16(disp16 & 0xFFFF)

    def clr_l_postinc(self, an: int) -> None:
        # CLR.L (An)+: 0100 0010 10 011 aaa = 0x4298 | an
        self.w16(0x4298 | (an & 7))

    def lea_pc(self, target: str, an: int) -> None:
        # LEA d16(PC), An: 0100 aaa 111 111 010
        self.w16(0x41FA | ((an & 7) << 9))
        p_off = self.w16(0)
        self.fixups.append((p_off, p_off, target, "rel16"))

    def lea_a6disp(self, disp16: int, an: int) -> None:
        # LEA d16(A6), An: 0100 aaa 111 101 110
        self.w16(0x41EE | ((an & 7) << 9))
        self.w16(disp16 & 0xFFFF)

    def add_l_dn_dn(self, src: int, dst: int) -> None:
        # ADD.L src, dst -> dst += src: 1101 ddd 010 000 sss
        self.w16(0xD080 | ((dst & 7) << 9) | (src & 7))

    def sub_l_dn_dn(self, src: int, dst: int) -> None:
        # SUB.L src, dst -> dst -= src: 1001 ddd 010 000 sss
        self.w16(0x9080 | ((dst & 7) << 9) | (src & 7))

    def addi_l_dn(self, imm32: int, dn: int) -> None:
        self.w16(0x0680 | (dn & 7))
        self.w32(imm32)

    def and_l_dn_dn(self, src: int, dst: int) -> None:
        # AND.L src, dst -> dst &= src: 1100 ddd 010 000 sss
        self.w16(0xC080 | ((dst & 7) << 9) | (src & 7))

    def andi_l_dn(self, imm32: int, dn: int) -> None:
        self.w16(0x0280 | (dn & 7))
        self.w32(imm32)

    def or_l_dn_dn(self, src: int, dst: int) -> None:
        # OR.L src, dst -> dst |= src: 1000 ddd 010 000 sss
        self.w16(0x8080 | ((dst & 7) << 9) | (src & 7))

    def ori_l_dn(self, imm32: int, dn: int) -> None:
        self.w16(0x0080 | (dn & 7))
        self.w32(imm32)

    def eor_l_dn_dn(self, src: int, dst: int) -> None:
        # EOR.L src, dst -> dst ^= src: 1011 sss 110 000 ddd
        self.w16(0xB180 | ((src & 7) << 9) | (dst & 7))

    def eori_l_dn(self, imm32: int, dn: int) -> None:
        self.w16(0x0A80 | (dn & 7))
        self.w32(imm32)

    def not_l_dn(self, dn: int) -> None:
        self.w16(0x4680 | (dn & 7))

    def neg_l_dn(self, dn: int) -> None:
        self.w16(0x4480 | (dn & 7))

    def tst_l_dn(self, dn: int) -> None:
        self.w16(0x4A80 | (dn & 7))

    def cmp_l_dn_dn(self, src: int, dst: int) -> None:
        # CMP.L src, dst (computes dst - src): 1011 ddd 010 000 sss
        self.w16(0xB080 | ((dst & 7) << 9) | (src & 7))

    def cmpi_l_dn(self, imm32: int, dn: int) -> None:
        self.w16(0x0C80 | (dn & 7))
        self.w32(imm32)

    def btst_imm_dn(self, bit: int, dn: int) -> None:
        self.w16(0x0800 | (dn & 7))
        self.w16(bit & 31)

    def ext_w(self, dn: int) -> None:
        self.w16(0x4880 | (dn & 7))

    def ext_l(self, dn: int) -> None:
        self.w16(0x48C0 | (dn & 7))

    def swap(self, dn: int) -> None:
        self.w16(0x4840 | (dn & 7))

    def lsl_l_reg(self, cnt_dn: int, dst_dn: int) -> None:
        self.w16(0xE1A8 | ((cnt_dn & 7) << 9) | (dst_dn & 7))

    def lsr_l_reg(self, cnt_dn: int, dst_dn: int) -> None:
        self.w16(0xE0A8 | ((cnt_dn & 7) << 9) | (dst_dn & 7))

    def asr_l_reg(self, cnt_dn: int, dst_dn: int) -> None:
        self.w16(0xE0A0 | ((cnt_dn & 7) << 9) | (dst_dn & 7))

    def ror_l_reg(self, cnt_dn: int, dst_dn: int) -> None:
        self.w16(0xE0B8 | ((cnt_dn & 7) << 9) | (dst_dn & 7))

    def rol_w_8(self, dn: int) -> None:
        # ROL.W #8, Dn (byte-swap low 16 bits)
        self.w16(0xE158 | (dn & 7))

    def lsr_l_imm(self, cnt: int, dn: int) -> None:
        # LSR.L #cnt, Dn (cnt in 1..8)
        cf = 0 if cnt == 8 else (cnt & 7)
        self.w16(0xE088 | (cf << 9) | (dn & 7))

    def mulu_l_dn_dn(self, src_dn: int, dst_dn: int) -> None:
        # 68020+ MULU.L src_dn, dst_dn (supported by lift_m68k.py)
        self.w16(0x4C00 | (src_dn & 7))
        self.w16((dst_dn & 7) << 12)

    def move_ccr_dn(self, dn: int) -> None:
        # MOVE CCR, Dn (0x42C0 | dn): low 5 bits = XNZVC
        self.w16(0x42C0 | (dn & 7))

    def move_b_ind_dn(self, an: int, dn: int) -> None:
        self.w16(0x1010 | ((dn & 7) << 9) | (an & 7))

    def move_w_ind_dn(self, an: int, dn: int) -> None:
        self.w16(0x3010 | ((dn & 7) << 9) | (an & 7))

    def move_l_ind_dn(self, an: int, dn: int) -> None:
        self.w16(0x2010 | ((dn & 7) << 9) | (an & 7))

    def move_l_postinc_dn(self, an: int, dn: int) -> None:
        self.w16(0x2018 | ((dn & 7) << 9) | (an & 7))

    def move_b_dn_ind(self, dn: int, an: int) -> None:
        self.w16(0x1080 | ((an & 7) << 9) | (dn & 7))

    def move_w_dn_ind(self, dn: int, an: int) -> None:
        self.w16(0x3080 | ((an & 7) << 9) | (dn & 7))

    def move_l_dn_ind(self, dn: int, an: int) -> None:
        self.w16(0x2080 | ((an & 7) << 9) | (dn & 7))

    def move_l_dn_postinc(self, dn: int, an: int) -> None:
        self.w16(0x20C0 | ((an & 7) << 9) | (dn & 7))

    def bra_w(self, target: str) -> None:
        self.w16(0x6000)
        p_off = self.w16(0)
        self.fixups.append((p_off, p_off, target, "rel16"))

    def bsr_w(self, target: str) -> None:
        self.w16(0x6100)
        p_off = self.w16(0)
        self.fixups.append((p_off, p_off, target, "rel16"))

    def bcc_w(self, cc: int, target: str) -> None:
        self.w16(0x6000 | ((cc & 0xF) << 8))
        p_off = self.w16(0)
        self.fixups.append((p_off, p_off, target, "rel16"))

    def dbra(self, dn: int, target: str) -> None:
        self.w16(0x51C8 | (dn & 7))
        p_off = self.w16(0)
        self.fixups.append((p_off, p_off, target, "rel16"))

    def finalize(self) -> bytes:
        for patch_off, pc_base, target, kind in self.fixups:
            if target not in self.labels:
                raise KeyError(f"Undefined M68K label {target!r}")
            delta = self.labels[target] - pc_base
            if kind == "rel16":
                if not (-32768 <= delta <= 32767):
                    raise ValueError(f"M68K rel16 displacement out of range for {target}: {delta}")
                struct.pack_into(">h", self.buf, patch_off, delta)
            else:
                raise ValueError(f"Unknown M68K fixup kind {kind!r}")
        return bytes(self.buf)


def _build_m68k_data_blob(
    embedded_secs: List[Tuple[int, bytes]],
) -> Tuple[bytes, int]:
    """Construct the M68K writable data segment (vregs, vflags, temps, vsec_table, sections, vstack).

    Returns `(data_bytes, vstack_top_off_from_a6)`.
    """
    # Header: vregs(128) + vflags(4) + 4*vtmp(16) = 148 bytes (0x94)
    sec_table_size = (len(embedded_secs) + 1) * 12
    blob_cursor = _align_up(_M68K_OFF_VSECTAB + sec_table_size, 4)

    table_entries = bytearray()
    blobs = bytearray()
    cur_off = blob_cursor
    for va32, raw in embedded_secs:
        table_entries.extend(struct.pack(">III", va32 & 0xFFFFFFFF, len(raw), cur_off))
        padded = raw + (b"\x00" * (_align_up(len(raw), 4) - len(raw)))
        blobs.extend(padded)
        cur_off += len(padded)
    # Terminator entry (size == 0)
    table_entries.extend(struct.pack(">III", 0, 0, 0))

    buf = bytearray(_M68K_OFF_VSECTAB)
    buf.extend(table_entries)
    if len(buf) < blob_cursor:
        buf.extend(b"\x00" * (blob_cursor - len(buf)))
    buf.extend(blobs)
    # Append virtual ARM64 stack inside data area
    vstack_base_off = _align_up(len(buf), 4)
    if len(buf) < vstack_base_off:
        buf.extend(b"\x00" * (vstack_base_off - len(buf)))
    buf.extend(b"\x00" * VSTACK_SIZE)
    vstack_top_off = vstack_base_off + VSTACK_SIZE
    return bytes(buf), vstack_top_off


def _m68k_vreg_off(idx: int) -> int:
    return _M68K_OFF_VREGS + idx * 4


def _m68k_read_vreg(e: _M68kEmitter, reg_idx: Optional[int], dn: int) -> None:
    if reg_idx is None:
        e.clr_l_dn(dn)
    else:
        e.move_l_a6disp_dn(_m68k_vreg_off(reg_idx), dn)


def _m68k_write_vreg(e: _M68kEmitter, reg_idx: Optional[int], dn: int) -> None:
    if reg_idx is None:
        return
    e.move_l_dn_a6disp(dn, _m68k_vreg_off(reg_idx))


def _m68k_apply_shift_ext(e: _M68kEmitter, dn: int, op: Any, scratch_dn: int = 3) -> None:
    ext = getattr(op, "ext", 0)
    if ext == A64.ARM64_EXT_UXTB:
        e.andi_l_dn(0xFF, dn)
    elif ext == A64.ARM64_EXT_UXTH:
        e.andi_l_dn(0xFFFF, dn)
    elif ext == A64.ARM64_EXT_SXTB:
        e.ext_w(dn)
        e.ext_l(dn)
    elif ext == A64.ARM64_EXT_SXTH:
        e.ext_l(dn)
    elif ext in (0, A64.ARM64_EXT_UXTW, A64.ARM64_EXT_SXTW, A64.ARM64_EXT_UXTX, A64.ARM64_EXT_SXTX):
        pass
    else:
        raise _UnsupportedRetroOp(f"Unsupported ARM64 extend type {ext}")

    sh_type = op.shift.type
    sh_val = op.shift.value
    if sh_type == A64.ARM64_SFT_INVALID or sh_val == 0:
        return
    if sh_val >= 32:
        if sh_type == A64.ARM64_SFT_ASR:
            e.moveq(31, scratch_dn)
            e.asr_l_reg(scratch_dn, dn)
        else:
            e.clr_l_dn(dn)
        return
    e.moveq(sh_val & 31, scratch_dn)
    if sh_type == A64.ARM64_SFT_LSL:
        e.lsl_l_reg(scratch_dn, dn)
    elif sh_type == A64.ARM64_SFT_LSR:
        e.lsr_l_reg(scratch_dn, dn)
    elif sh_type == A64.ARM64_SFT_ASR:
        e.asr_l_reg(scratch_dn, dn)
    elif sh_type == A64.ARM64_SFT_ROR:
        e.ror_l_reg(scratch_dn, dn)
    else:
        raise _UnsupportedRetroOp(f"Unsupported ARM64 shift type {sh_type}")


def _m68k_load_operand(e: _M68kEmitter, op: Any, dn: int, scratch_dn: int = 3) -> None:
    if op.type == A64.ARM64_OP_IMM:
        val = op.imm & 0xFFFFFFFF
        if op.shift.type == A64.ARM64_SFT_LSL and op.shift.value:
            val = (val << op.shift.value) & 0xFFFFFFFF
        e.move_l_imm_dn(val, dn)
    elif op.type == A64.ARM64_OP_REG:
        r_idx, _ = _a64_reg_info(op.reg)
        _m68k_read_vreg(e, r_idx, dn)
        _m68k_apply_shift_ext(e, dn, op, scratch_dn=scratch_dn)
    else:
        raise _UnsupportedRetroOp(f"Unsupported ARM64 operand type {op.type}")


def _m68k_compute_mem_ea(
    e: _M68kEmitter,
    ins: capstone.CsInsn,
    mem_op: Any,
    post_imm_op: Any = None,
) -> Tuple[Optional[int], int]:
    """Compute effective address into D0; return `(post_wb_base, post_disp)`."""
    m = mem_op.mem
    base_idx, _ = _a64_reg_info(m.base)
    _m68k_read_vreg(e, base_idx, 0)
    if m.index != 0:
        idx_r, _ = _a64_reg_info(m.index)
        _m68k_read_vreg(e, idx_r, 1)
        _m68k_apply_shift_ext(e, 1, mem_op, scratch_dn=3)
        e.add_l_dn_dn(1, 0)
    elif m.disp != 0:
        e.addi_l_dn(m.disp & 0xFFFFFFFF, 0)
    if ins.writeback and post_imm_op is None and base_idx is not None:
        _m68k_write_vreg(e, base_idx, 0)
    if post_imm_op is not None and post_imm_op.type == A64.ARM64_OP_IMM and base_idx is not None:
        return base_idx, int(post_imm_op.imm)
    return None, 0


def _m68k_post_writeback(e: _M68kEmitter, wb_base: Optional[int], wb_disp: int) -> None:
    if wb_base is None or wb_disp == 0:
        return
    _m68k_read_vreg(e, wb_base, 4)
    e.addi_l_dn(wb_disp & 0xFFFFFFFF, 4)
    _m68k_write_vreg(e, wb_base, 4)


def _emit_m68k_runtime_helpers(e: _M68kEmitter) -> None:
    """Emit compact native 68000 runtime helpers for EA translation, LE mem ops, and NZCV conds."""
    # rt_xlat_ea: input D0 = 32-bit ARM64 EA -> output A1 = translated 68k address
    e.label("rt_xlat_ea")
    e.lea_a6disp(_M68K_OFF_VSECTAB, 2)  # A2 = &vsec_table
    e.label("rt_xlat_lp")
    e.move_l_postinc_dn(2, 3)           # D3 = va32
    e.move_l_postinc_dn(2, 4)           # D4 = size32
    e.move_l_postinc_dn(2, 5)           # D5 = off_from_a6
    e.tst_l_dn(4)
    e.bcc_w(_M68K_CC_EQ, "rt_xlat_direct")
    e.move_l_dn_dn(0, 2)                # D2 = ea
    e.sub_l_dn_dn(3, 2)                 # D2 = ea - va32
    e.bcc_w(_M68K_CC_CS, "rt_xlat_lp")  # unsigned ea < va32 -> next
    e.cmp_l_dn_dn(4, 2)                 # D2 - size32
    e.bcc_w(_M68K_CC_CC, "rt_xlat_lp")  # unsigned delta >= size32 -> next
    # Match! addr = A6 + off_from_a6 + delta
    e.move_l_an_dn(6, 3)
    e.add_l_dn_dn(5, 3)
    e.add_l_dn_dn(2, 3)
    e.movea_l_dn_an(3, 1)
    e.rts()
    e.label("rt_xlat_direct")
    e.movea_l_dn_an(0, 1)
    e.rts()

    # Byte / LE-halfword / LE-word loads: EA in D0 -> result in D0
    e.label("rt_ldrb")
    e.bsr_w("rt_xlat_ea")
    e.clr_l_dn(0)
    e.move_b_ind_dn(1, 0)
    e.rts()

    e.label("rt_ldrsb")
    e.bsr_w("rt_xlat_ea")
    e.clr_l_dn(0)
    e.move_b_ind_dn(1, 0)
    e.ext_w(0)
    e.ext_l(0)
    e.rts()

    e.label("rt_ldrh")
    e.bsr_w("rt_xlat_ea")
    e.clr_l_dn(0)
    e.move_w_ind_dn(1, 0)
    e.rol_w_8(0)  # BE -> LE 16-bit
    e.rts()

    e.label("rt_ldrsh")
    e.bsr_w("rt_xlat_ea")
    e.clr_l_dn(0)
    e.move_w_ind_dn(1, 0)
    e.rol_w_8(0)
    e.ext_l(0)
    e.rts()

    e.label("rt_ldr32")
    e.bsr_w("rt_xlat_ea")
    e.move_l_ind_dn(1, 0)
    e.rol_w_8(0)
    e.swap(0)
    e.rol_w_8(0)  # BE -> LE 32-bit
    e.rts()

    # Byte / LE-halfword / LE-word / LE-64 stores: EA in D0, value in D1
    e.label("rt_strb")
    e.bsr_w("rt_xlat_ea")
    e.move_b_dn_ind(1, 1)
    e.rts()

    e.label("rt_strh")
    e.bsr_w("rt_xlat_ea")
    e.move_l_dn_dn(1, 2)
    e.rol_w_8(2)
    e.move_w_dn_ind(2, 1)
    e.rts()

    e.label("rt_str32")
    e.bsr_w("rt_xlat_ea")
    e.move_l_dn_dn(1, 2)
    e.rol_w_8(2)
    e.swap(2)
    e.rol_w_8(2)
    e.move_l_dn_ind(2, 1)
    e.rts()

    e.label("rt_str64")
    e.bsr_w("rt_xlat_ea")
    e.move_l_dn_dn(1, 2)
    e.rol_w_8(2)
    e.swap(2)
    e.rol_w_8(2)
    e.move_l_dn_postinc(2, 1)
    e.clr_l_dn(2)
    e.move_l_dn_ind(2, 1)
    e.rts()

    # ARM64 condition evaluators: vflags has N=8, Z=4, V=2, C=1; returns D0=1 (true) or 0 (false) + Z reflects D0
    def _emit_cond_ret() -> None:
        e.label("rt_cond_false")
        e.moveq(0, 0)
        e.rts()
        e.label("rt_cond_true")
        e.moveq(1, 0)
        e.rts()

    _emit_cond_ret()

    # eq: Z == 1
    e.label("rt_cond_eq")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(2, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # ne: Z == 0
    e.label("rt_cond_ne")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(2, 1)
    e.bcc_w(_M68K_CC_EQ, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # cs: C == 1
    e.label("rt_cond_cs")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(0, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # cc: C == 0
    e.label("rt_cond_cc")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(0, 1)
    e.bcc_w(_M68K_CC_EQ, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # mi: N == 1
    e.label("rt_cond_mi")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(3, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # pl: N == 0
    e.label("rt_cond_pl")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(3, 1)
    e.bcc_w(_M68K_CC_EQ, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # vs: V == 1
    e.label("rt_cond_vs")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(1, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # vc: V == 0
    e.label("rt_cond_vc")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(1, 1)
    e.bcc_w(_M68K_CC_EQ, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # hi: C == 1 && Z == 0 -> (vflags & 5) == 1
    e.label("rt_cond_hi")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.andi_l_dn(5, 1)
    e.cmpi_l_dn(1, 1)
    e.bcc_w(_M68K_CC_EQ, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # ls: C == 0 || Z == 1 -> (vflags & 5) != 1
    e.label("rt_cond_ls")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.andi_l_dn(5, 1)
    e.cmpi_l_dn(1, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # ge: N == V -> (((vflags >> 2) ^ vflags) & 2) == 0
    e.label("rt_cond_ge")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.move_l_dn_dn(1, 2)
    e.lsr_l_imm(2, 2)
    e.eor_l_dn_dn(2, 1)
    e.btst_imm_dn(1, 1)
    e.bcc_w(_M68K_CC_EQ, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # lt: N != V
    e.label("rt_cond_lt")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.move_l_dn_dn(1, 2)
    e.lsr_l_imm(2, 2)
    e.eor_l_dn_dn(2, 1)
    e.btst_imm_dn(1, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_false")

    # gt: Z == 0 && N == V
    e.label("rt_cond_gt")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(2, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_false")
    e.bra_w("rt_cond_ge")

    # le: Z == 1 || N != V
    e.label("rt_cond_le")
    e.move_l_a6disp_dn(_M68K_OFF_VFLAGS, 1)
    e.btst_imm_dn(2, 1)
    e.bcc_w(_M68K_CC_NE, "rt_cond_true")
    e.bra_w("rt_cond_lt")

    # al: always true
    e.label("rt_cond_al")
    e.bra_w("rt_cond_true")


def recompile_arm64_to_m68k_code(
    drv: LoadedDriver,
    *,
    data_via_reloc: bool = False,
) -> Tuple[bytes, bytes, List[int], int]:
    """Recompile a compiled ARM64 driver directly into native big-endian Motorola 68000 machine code.

    Args:
      drv: Loaded ARM64 `LoadedDriver` (ELF64 or Mach-O).
      data_via_reloc: If False, locate data area via PIC `LEA data_start(PC), A6` (for `MAC_DRVR`
        and `GEMDOS_PRG` where DATA immediately follows TEXT). If True, locate data area via
        `MOVEA.L #0, A6` and return its 32-bit relocation offset for AmigaOS `HUNK_RELOC32`.

    Returns:
      `(text_bytes, data_bytes, data_reloc_offsets, source_insn_count)`
    """
    if drv.arch != "arm64":
        raise _UnsupportedRetroOp(f"Native 68k recompiler requires arch='arm64', got {drv.arch!r}")
    if drv.imports:
        imp_names = ", ".join(ie.full_name for ie in drv.imports[:4])
        raise _UnsupportedRetroOp(f"Input ARM64 driver has unresolved external imports ({imp_names})")

    embedded_secs = _collect_embedded_sections(drv, mask_32=True)
    insns, _leaders, call_returns = _discover_arm64_blocks(drv)
    data_bytes, vstack_top_off = _build_m68k_data_blob(embedded_secs)

    e = _M68kEmitter()
    seq = 0

    def next_lbl(pfx: str) -> str:
        nonlocal seq
        seq += 1
        return f"{pfx}_{seq}"

    # Entry prologue: save D1-D7/A1-A6 on hardware A7 stack; incoming A0 = DP8390 MMIO base
    e.label("m68k_entry")
    e.movem_l_save_sp(0x7F7E)  # D1-D7, A1-A6
    if data_via_reloc:
        e.movea_l_imm_an_reloc(6, 0)
    else:
        e.lea_pc("data_start", 6)

    # Zero 32 virtual registers + vflags + temps (37 x 32-bit words)
    e.lea_a6disp(_M68K_OFF_VREGS, 1)
    e.moveq(36, 1)
    e.label("m68k_zloop")
    e.clr_l_postinc(1)
    e.dbra(1, "m68k_zloop")

    # Initialize vregs[0] = A0 (MMIO base), vregs[31] = A6 + vstack_top_off, vregs[30] = RET_SENTINEL32
    e.move_l_an_a6disp(0, _m68k_vreg_off(0))
    e.lea_a6disp(vstack_top_off, 1)
    e.move_l_an_a6disp(1, _m68k_vreg_off(31))
    e.move_l_imm_dn(RET_SENTINEL32, 0)
    e.move_l_dn_a6disp(0, _m68k_vreg_off(30))
    e.bra_w(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic
        ops = ins.operands
        e.label(f"a64_{va:x}")

        if mn in ("nop", "dmb", "dsb", "isb", "hint", "bti", "pacibsp", "autibsp"):
            e.nop()
            continue

        if mn == "ret":
            e.bra_w("m68k_ret_dispatch")
            continue

        if mn == "b":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            e.bra_w(f"a64_{tgt:x}")
            continue

        if mn == "bl":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            ret_va = (va + 4) & 0xFFFFFFFF
            e.move_l_imm_dn(ret_va, 0)
            _m68k_write_vreg(e, 30, 0)
            e.bra_w(f"a64_{tgt:x}")
            continue

        if mn in _A64_BRANCH_CC:
            cc = _A64_BRANCH_CC[mn]
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            e.bsr_w(f"rt_cond_{cc}")
            e.tst_l_dn(0)
            e.bcc_w(_M68K_CC_NE, f"a64_{tgt:x}")
            continue

        if mn in ("cbz", "cbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
            _m68k_read_vreg(e, r_idx, 0)
            e.tst_l_dn(0)
            e.bcc_w(_M68K_CC_EQ if mn == "cbz" else _M68K_CC_NE, f"a64_{tgt:x}")
            continue

        if mn in ("tbz", "tbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            bit_pos = int(ops[1].imm)
            tgt = ops[2].imm & 0xFFFFFFFFFFFFFFFF
            if bit_pos >= 32:
                if mn == "tbz":
                    e.bra_w(f"a64_{tgt:x}")
            else:
                _m68k_read_vreg(e, r_idx, 0)
                e.btst_imm_dn(bit_pos, 0)
                e.bcc_w(_M68K_CC_EQ if mn == "tbz" else _M68K_CC_NE, f"a64_{tgt:x}")
            continue

        if mn in ("adr", "adrp"):
            rd, _ = _a64_reg_info(ops[0].reg)
            e.move_l_imm_dn(ops[1].imm & 0xFFFFFFFF, 0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("mov", "movz"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("movn", "mvn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            e.not_l_dn(0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn == "movk":
            rd, _ = _a64_reg_info(ops[0].reg)
            imm16 = ops[1].imm & 0xFFFF
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if rd is not None and sh in (0, 16):
                _m68k_read_vreg(e, rd, 0)
                if sh == 0:
                    e.andi_l_dn(0xFFFF0000, 0)
                    e.ori_l_dn(imm16, 0)
                else:
                    e.andi_l_dn(0x0000FFFF, 0)
                    e.ori_l_dn(imm16 << 16, 0)
                _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            if mn == "uxtb":
                e.andi_l_dn(0xFF, 0)
            elif mn == "uxth":
                e.andi_l_dn(0xFFFF, 0)
            elif mn == "sxtb":
                e.ext_w(0)
                e.ext_l(0)
            elif mn == "sxth":
                e.ext_l(0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            _m68k_load_operand(e, ops[2], 1)
            if mn in ("add", "adds"):
                e.add_l_dn_dn(1, 0)
                if mn == "adds":
                    e.move_ccr_dn(2)
                    e.andi_l_dn(0x0F, 2)
                    e.move_l_dn_a6disp(2, _M68K_OFF_VFLAGS)
            else:
                e.sub_l_dn_dn(1, 0)
                if mn == "subs":
                    e.move_ccr_dn(2)
                    e.andi_l_dn(0x0F, 2)
                    e.eori_l_dn(0x01, 2)  # Invert 68k borrow -> ARM64 C=!borrow
                    e.move_l_dn_a6disp(2, _M68K_OFF_VFLAGS)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("cmp", "cmn"):
            _m68k_load_operand(e, ops[0], 0)
            _m68k_load_operand(e, ops[1], 1)
            if mn == "cmp":
                e.sub_l_dn_dn(1, 0)
                e.move_ccr_dn(2)
                e.andi_l_dn(0x0F, 2)
                e.eori_l_dn(0x01, 2)
            else:
                e.add_l_dn_dn(1, 0)
                e.move_ccr_dn(2)
                e.andi_l_dn(0x0F, 2)
            e.move_l_dn_a6disp(2, _M68K_OFF_VFLAGS)
            continue

        if mn in ("neg", "negs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            e.clr_l_dn(0)
            _m68k_load_operand(e, ops[1], 1)
            e.sub_l_dn_dn(1, 0)
            if mn == "negs":
                e.move_ccr_dn(2)
                e.andi_l_dn(0x0F, 2)
                e.eori_l_dn(0x01, 2)
                e.move_l_dn_a6disp(2, _M68K_OFF_VFLAGS)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("and", "ands", "bic", "bics", "orr", "orn", "eor", "eon"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            _m68k_load_operand(e, ops[2], 1)
            if mn in ("bic", "bics", "orn", "eon"):
                e.not_l_dn(1)
            if mn in ("and", "ands", "bic", "bics"):
                e.and_l_dn_dn(1, 0)
            elif mn in ("orr", "orn"):
                e.or_l_dn_dn(1, 0)
            else:
                e.eor_l_dn_dn(1, 0)
            if mn in ("ands", "bics"):
                e.move_ccr_dn(2)
                e.andi_l_dn(0x0C, 2)  # N, Z; C=0, V=0
                e.move_l_dn_a6disp(2, _M68K_OFF_VFLAGS)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn == "tst":
            _m68k_load_operand(e, ops[0], 0)
            _m68k_load_operand(e, ops[1], 1)
            e.and_l_dn_dn(1, 0)
            e.move_ccr_dn(2)
            e.andi_l_dn(0x0C, 2)
            e.move_l_dn_a6disp(2, _M68K_OFF_VFLAGS)
            continue

        if mn in ("lsl", "lsr", "asr", "ror"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            if ops[2].type == A64.ARM64_OP_IMM:
                e.moveq(ops[2].imm & 31, 1)
            else:
                _m68k_load_operand(e, ops[2], 1)
                e.andi_l_dn(31, 1)
            if mn == "lsl":
                e.lsl_l_reg(1, 0)
            elif mn == "lsr":
                e.lsr_l_reg(1, 0)
            elif mn == "asr":
                e.asr_l_reg(1, 0)
            else:
                e.ror_l_reg(1, 0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("ubfx", "sbfx"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            lsb = int(ops[2].imm) & 31
            width = int(ops[3].imm)
            if mn == "ubfx":
                if lsb > 0:
                    e.moveq(lsb, 1)
                    e.lsr_l_reg(1, 0)
                if width < 32:
                    e.andi_l_dn((1 << width) - 1, 0)
            else:
                lsh = 32 - (lsb + width)
                rsh = 32 - width
                if lsh > 0:
                    e.moveq(lsh, 1)
                    e.lsl_l_reg(1, 0)
                if rsh > 0:
                    e.moveq(rsh, 1)
                    e.asr_l_reg(1, 0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("mul", "madd", "msub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            _m68k_load_operand(e, ops[1], 0)
            _m68k_load_operand(e, ops[2], 1)
            e.mulu_l_dn_dn(1, 0)
            if mn in ("madd", "msub"):
                _m68k_load_operand(e, ops[3], 2)
                if mn == "madd":
                    e.add_l_dn_dn(2, 0)
                else:
                    e.sub_l_dn_dn(0, 2)
                    e.move_l_dn_dn(2, 0)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
            cc = _A64_CC_CONST_TO_NAME.get(ins.cc, "al")
            rd, _ = _a64_reg_info(ops[0].reg)
            lbl_f = next_lbl("csel_f")
            lbl_d = next_lbl("csel_d")
            e.bsr_w(f"rt_cond_{cc}")
            e.tst_l_dn(0)
            e.bcc_w(_M68K_CC_EQ, lbl_f)
            if mn == "cset":
                e.moveq(1, 0)
            elif mn == "csetm":
                e.moveq(-1, 0)
            elif mn in ("cinc", "cinv", "cneg"):
                _m68k_load_operand(e, ops[1], 0)
                if mn == "cinc":
                    e.addi_l_dn(1, 0)
                elif mn == "cinv":
                    e.not_l_dn(0)
                else:
                    e.neg_l_dn(0)
            else:
                _m68k_load_operand(e, ops[1], 0)
            e.bra_w(lbl_d)
            e.label(lbl_f)
            if mn in ("cset", "csetm"):
                e.moveq(0, 0)
            elif mn in ("cinc", "cinv", "cneg"):
                _m68k_load_operand(e, ops[1], 0)
            elif mn == "csel":
                _m68k_load_operand(e, ops[2], 0)
            elif mn == "csinc":
                _m68k_load_operand(e, ops[2], 0)
                e.addi_l_dn(1, 0)
            elif mn == "csinv":
                _m68k_load_operand(e, ops[2], 0)
                e.not_l_dn(0)
            elif mn == "csneg":
                _m68k_load_operand(e, ops[2], 0)
                e.neg_l_dn(0)
            e.label(lbl_d)
            _m68k_write_vreg(e, rd, 0)
            continue

        if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw"):
            rt, _ = _a64_reg_info(ops[0].reg)
            if ops[1].type == A64.ARM64_OP_IMM:
                e.move_l_imm_dn(ops[1].imm & 0xFFFFFFFF, 0)
                wb_base, wb_disp = None, 0
            else:
                post_op = ops[2] if len(ops) >= 3 else None
                wb_base, wb_disp = _m68k_compute_mem_ea(e, ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                e.bsr_w("rt_ldrb")
            elif mn in ("ldrsb", "ldursb"):
                e.bsr_w("rt_ldrsb")
            elif mn in ("ldrh", "ldurh"):
                e.bsr_w("rt_ldrh")
            elif mn in ("ldrsh", "ldursh"):
                e.bsr_w("rt_ldrsh")
            else:
                e.bsr_w("rt_ldr32")
            _m68k_write_vreg(e, rt, 0)
            _m68k_post_writeback(e, wb_base, wb_disp)
            continue

        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, rw = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_base, wb_disp = _m68k_compute_mem_ea(e, ins, ops[1], post_op)
            _m68k_read_vreg(e, rt, 1)
            if mn in ("strb", "sturb"):
                e.bsr_w("rt_strb")
            elif mn in ("strh", "sturh"):
                e.bsr_w("rt_strh")
            elif rw == 64:
                e.bsr_w("rt_str64")
            else:
                e.bsr_w("rt_str32")
            _m68k_post_writeback(e, wb_base, wb_disp)
            continue

        if mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_base, wb_disp = _m68k_compute_mem_ea(e, ins, ops[2], post_op)
            e.move_l_dn_a6disp(0, _M68K_OFF_VTMPS)
            if mn == "ldp":
                e.bsr_w("rt_ldr32")
                _m68k_write_vreg(e, r1, 0)
                e.move_l_a6disp_dn(_M68K_OFF_VTMPS, 0)
                e.addi_l_dn(step, 0)
                e.bsr_w("rt_ldr32")
                _m68k_write_vreg(e, r2, 0)
            else:
                _m68k_read_vreg(e, r1, 1)
                e.bsr_w("rt_str64" if rw == 64 else "rt_str32")
                e.move_l_a6disp_dn(_M68K_OFF_VTMPS, 0)
                e.addi_l_dn(step, 0)
                _m68k_read_vreg(e, r2, 1)
                e.bsr_w("rt_str64" if rw == 64 else "rt_str32")
            _m68k_post_writeback(e, wb_base, wb_disp)
            continue

        raise _UnsupportedRetroOp(f"Unsupported ARM64 instruction for M68K emitter at 0x{va:x}: {mn} {ins.op_str}")

    # Return dispatcher: checks lr (vregs[30]) against call_returns, else returns vregs[0] in D0
    e.label("m68k_ret_dispatch")
    _m68k_read_vreg(e, 30, 0)
    for rva in sorted(call_returns):
        e.cmpi_l_dn(rva & 0xFFFFFFFF, 0)
        e.bcc_w(_M68K_CC_EQ, f"a64_{rva:x}")
    _m68k_read_vreg(e, 0, 0)
    e.movem_l_restore_sp(0x7EFE)
    e.rts()

    _emit_m68k_runtime_helpers(e)

    # Mark exact end of TEXT = start of contiguous DATA (for PC-relative targets)
    e.label("data_start")
    text_bytes = e.finalize()
    return text_bytes, data_bytes, list(e.data_reloc_offsets), len(insns)


def _pack_mac_drvr_from_recompiled(
    text_bytes: bytes,
    data_bytes: bytes,
    drvr_name: str = ".JanusM68k",
) -> bytes:
    """Package recompiled 68000 code+data as a Classic Mac OS System 7 `DRVR` resource."""
    pname = drvr_name.encode("ascii", errors="replace")[:31]
    if not pname.startswith(b"."):
        pname = b"." + pname[:30]

    hdr = bytearray(18)
    hdr.append(len(pname))
    hdr.extend(pname)
    if len(hdr) & 1:
        hdr.append(0)
    while len(hdr) < 0x20:
        hdr.extend(b"\x00\x00")

    # Emit 4 tiny stubs (Prime/Control/Status/Close) BEFORE recompiled entry so
    # `drvrOpen` points straight to `text_bytes` and `LEA data_start(PC), A6` lands
    # on `data_bytes` immediately after `text_bytes`!
    stub_prime = len(hdr)
    hdr.extend(struct.pack(">HH", 0x7000, 0x4E75))  # moveq #0, d0 ; rts
    stub_ctrl = len(hdr)
    hdr.extend(struct.pack(">HH", 0x7000, 0x4E75))
    stub_stat = len(hdr)
    hdr.extend(struct.pack(">HH", 0x7000, 0x4E75))
    stub_close = len(hdr)
    hdr.extend(struct.pack(">HH", 0x7000, 0x4E75))

    open_off = len(hdr)
    body = bytearray(hdr)
    body.extend(text_bytes)
    body.extend(data_bytes)
    if len(body) & 1:
        body.append(0)

    struct.pack_into(
        ">HHHH5H",
        body,
        0,
        0x4F00,      # drvrFlags: dNeedLock | dStat | dCtl | dWrit | dRead
        0x0000,
        0x0000,
        0x0000,
        open_off,    # drvrOpen -> recompiled ARM64->68k entry!
        stub_prime,
        stub_ctrl,
        stub_stat,
        stub_close,
    )
    return bytes(body)


def _pack_amiga_hunk_from_recompiled(
    text_bytes: bytes,
    data_bytes: bytes,
    reloc_offsets: List[int],
    entry_symbol: str = "DriverEntry",
) -> bytes:
    """Package recompiled 68000 code + data as an authentic Commodore AmigaOS Hunk (0x000003F3)."""
    tpad = text_bytes + (b"\x00" * (_align_up(len(text_bytes), 4) - len(text_bytes)))
    dpad = data_bytes + (b"\x00" * (_align_up(len(data_bytes), 4) - len(data_bytes)))
    tlongs = len(tpad) // 4
    dlongs = len(dpad) // 4

    out = bytearray()
    # HUNK_HEADER: magic, empty resident-lib list (0), num_hunks=2, first=0, last=1, sizes
    out.extend(struct.pack(">7I", AMIGA_HUNK_HEADER, 0, 2, 0, 1, tlongs, dlongs))

    # Hunk 0: HUNK_CODE
    out.extend(struct.pack(">II", AMIGA_HUNK_CODE, tlongs))
    out.extend(tpad)

    # HUNK_RELOC32: relocate references in Hunk 0 to Hunk 1 (DATA)
    if reloc_offsets:
        out.extend(struct.pack(">III", AMIGA_HUNK_RELOC32, len(reloc_offsets), 1))
        for roff in reloc_offsets:
            out.extend(struct.pack(">I", roff))
        out.extend(struct.pack(">I", 0))

    # HUNK_SYMBOL: export DriverEntry at offset 0 of Hunk 0
    sname_b = entry_symbol.encode("ascii", errors="replace") + b"\x00"
    sname_pad = sname_b + (b"\x00" * (_align_up(len(sname_b), 4) - len(sname_b)))
    out.extend(struct.pack(">II", AMIGA_HUNK_SYMBOL, len(sname_pad) // 4))
    out.extend(sname_pad)
    out.extend(struct.pack(">II", 0, 0))  # offset=0, end-of-symbols=0
    out.extend(struct.pack(">I", AMIGA_HUNK_END))

    # Hunk 1: HUNK_DATA
    out.extend(struct.pack(">II", AMIGA_HUNK_DATA, dlongs))
    out.extend(dpad)
    out.extend(struct.pack(">I", AMIGA_HUNK_END))
    return bytes(out)


def build_native_m68k_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "macos_classic_68k",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> NativeM68kAudit:
    """Recompile a compiled ARM64 driver natively to Motorola 68000 machine code and package.

    Supported targets:
      - `macos_classic_68k` -> Classic Mac OS System 7 `DRVR` (`MAC_DRVR`)
      - `gem_atari_68k`     -> Atari ST GEMDOS `.PRG` (`0x601A`, `GEMDOS_PRG`)
      - `amiga_hunk_68k`    -> Commodore AmigaOS `Hunk` `.device` (`0x000003F3`, `AMIGA_HUNK`)
    """
    _ = opt_level
    if target not in M68K_NATIVE_TARGETS:
        raise ValueError(f"Unsupported M68K target {target!r}; choose from {M68K_NATIVE_TARGETS}")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_src = _extract_source_for_retro(source)
    stem = f"{_sanitize_ident(drv_name)}_{target}"
    c_path = od / f"{stem}.c"
    c_path.write_text(c_src, encoding="utf-8")

    ext_map = {
        "macos_classic_68k": (".drvr", "MAC_DRVR"),
        "gem_atari_68k": (".prg", "GEMDOS_PRG"),
        "amiga_hunk_68k": (".device", "AMIGA_HUNK"),
    }
    ext, expected_fmt = ext_map[target]
    out_path = od / f"{stem}{ext}"

    errors: List[str] = []
    if drv is None or drv.arch != "arm64":
        raise _UnsupportedRetroOp(f"build_native_m68k_target requires an ARM64 LoadedDriver, got {src_arch!r}")

    data_via_reloc = (target == "amiga_hunk_68k")
    text_bytes, data_bytes, reloc_offs, src_insns = recompile_arm64_to_m68k_code(
        drv, data_via_reloc=data_via_reloc
    )

    if target == "macos_classic_68k":
        raw_bin = _pack_mac_drvr_from_recompiled(text_bytes, data_bytes, drvr_name=f".J{drv_name[:12]}")
        if not _looks_like_mac_drvr(raw_bin):
            errors.append("Packaged MAC_DRVR failed _looks_like_mac_drvr validation")
    elif target == "gem_atari_68k":
        dri_syms = [
            ("DriverEn", 0xA200, 0),
            ("vstate", 0xA400, 0),
        ]
        raw_bin = _pack_gemdos_prg(text_bytes, data_bytes=data_bytes, bss_len=0, dri_symbols=dri_syms)
        if not _looks_like_gemdos_prg(raw_bin):
            errors.append("Packaged GEMDOS_PRG failed _looks_like_gemdos_prg validation")
    else:
        raw_bin = _pack_amiga_hunk_from_recompiled(text_bytes, data_bytes, reloc_offs)
        if not _looks_like_amiga_hunk(raw_bin):
            errors.append("Packaged AMIGA_HUNK failed _looks_like_amiga_hunk validation")

    out_path.write_bytes(raw_bin)

    try:
        reloaded = load_driver_bytes(raw_bin, name=stem, source_path=str(out_path))
        if reloaded.fmt != expected_fmt:
            errors.append(f"Reloaded format {reloaded.fmt!r} != {expected_fmt!r}")
        if reloaded.arch != "m68k":
            errors.append(f"Reloaded arch {reloaded.arch!r} != 'm68k'")
    except Exception as exc:
        errors.append(f"formats.load_driver_bytes failed: {exc}")

    return NativeM68kAudit(
        path=str(out_path),
        target=target,
        source_arch=src_arch,
        format=expected_fmt,
        size_bytes=len(raw_bin),
        sha256=hashlib.sha256(raw_bin).hexdigest(),
        native_68k_recompiled=True,
        code_bytes=len(text_bytes),
        data_bytes=len(data_bytes),
        source_insns=src_insns,
        c_source_path=str(c_path),
        activation_note=(
            f"Natively recompiled {src_insns} ARM64 instructions into {len(text_bytes)} B big-endian "
            f"Motorola 68000 machine code + {len(data_bytes)} B data packaged as {expected_fmt}."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 2. Clean-Room DEC Alpha AXP 64-bit Little-Endian Assembler & Recompiler
# ============================================================================

# Data-area offsets relative to S0 ($9):
#   +0x000..+0x0F8 : vregs[0..31] (32 x 64-bit LE words; vregs[31] = virtual SP)
#   +0x100         : vflags (64-bit: N=8, Z=4, V=2, C=1)
#   +0x108         : vtmp_s (64-bit scratch)
#   +0x110         : vsec_table (entries of 24 B: va64, size64, off_from_s0; 0-terminated)
_ALPHA_OFF_VREGS = 0x000
_ALPHA_OFF_VFLAGS = 0x100
_ALPHA_OFF_VTMPS = 0x108
_ALPHA_OFF_VSECTAB = 0x110


class _AlphaEmitter:
    """Clean-room 64-bit little-endian DEC Alpha AXP machine-code emitter."""

    V0 = 0
    T0 = 1
    T1 = 2
    T2 = 3
    T3 = 4
    T4 = 5
    T5 = 6
    T6 = 7
    T7 = 8
    S0 = 9    # Base pointer to .data (vstate)
    S1 = 10   # Saved caller RA
    S2 = 11
    S3 = 12
    A0 = 16
    T8 = 22
    T9 = 23
    T10 = 24
    T11 = 25
    RA = 26
    AT = 28
    SP = 30
    ZERO = 31

    def __init__(self, base_va: int = DEC_TRU64_ALPHA_BASE_VA) -> None:
        self.base_va = base_va
        self.words: List[int] = []
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, int, int, str]] = []  # (word_idx, op, ra, label)

    def pos(self) -> int:
        return len(self.words) * 4

    def label(self, name: str) -> None:
        self.labels[name] = len(self.words)

    def _mem(self, op: int, ra: int, rb: int, disp16: int) -> None:
        self.words.append(((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (disp16 & 0xFFFF))

    def _op_reg(self, op: int, ra: int, rb: int, fn: int, rc: int) -> None:
        self.words.append(
            ((op & 0x3F) << 26)
            | ((ra & 0x1F) << 21)
            | ((rb & 0x1F) << 16)
            | ((fn & 0x7F) << 5)
            | (rc & 0x1F)
        )

    def _op_lit(self, op: int, ra: int, lit8: int, fn: int, rc: int) -> None:
        self.words.append(
            ((op & 0x3F) << 26)
            | ((ra & 0x1F) << 21)
            | ((lit8 & 0xFF) << 13)
            | (1 << 12)
            | ((fn & 0x7F) << 5)
            | (rc & 0x1F)
        )

    def _branch(self, op: int, ra: int, label: str) -> None:
        idx = len(self.words)
        self.words.append(0)
        self.fixups.append((idx, op, ra, label))

    # Memory ops
    def lda(self, ra: int, disp16: int, rb: int = ZERO) -> None:
        self._mem(0x08, ra, rb, disp16)

    def ldah(self, ra: int, disp16: int, rb: int = ZERO) -> None:
        self._mem(0x09, ra, rb, disp16)

    def ldbu(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x0A, ra, rb, disp16)

    def ldwu(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x0C, ra, rb, disp16)

    def stw(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x0D, ra, rb, disp16)

    def stb(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x0E, ra, rb, disp16)

    def ldl(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x28, ra, rb, disp16)

    def ldq(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x29, ra, rb, disp16)

    def stl(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x2C, ra, rb, disp16)

    def stq(self, ra: int, disp16: int, rb: int) -> None:
        self._mem(0x2D, ra, rb, disp16)

    # INTA (0x10)
    def addq(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x10, ra, rb, 0x20, rc)

    def addq_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._op_lit(0x10, ra, lit8, 0x20, rc)

    def subq(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x10, ra, rb, 0x29, rc)

    def subq_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._op_lit(0x10, ra, lit8, 0x29, rc)

    def cmpeq(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x10, ra, rb, 0x2D, rc)

    def cmpeq_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._op_lit(0x10, ra, lit8, 0x2D, rc)

    def cmplt(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x10, ra, rb, 0x4D, rc)

    def cmpult(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x10, ra, rb, 0x1D, rc)

    def cmpule(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x10, ra, rb, 0x3D, rc)

    # INTL (0x11)
    def and_(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x11, ra, rb, 0x00, rc)

    def and_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._op_lit(0x11, ra, lit8, 0x00, rc)

    def bic(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x11, ra, rb, 0x08, rc)

    def bis(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x11, ra, rb, 0x20, rc)

    def bis_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._op_lit(0x11, ra, lit8, 0x20, rc)

    def ornot(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x11, ra, rb, 0x28, rc)

    def xor(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x11, ra, rb, 0x40, rc)

    def xor_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._op_lit(0x11, ra, lit8, 0x40, rc)

    def eqv(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x11, ra, rb, 0x48, rc)

    def mov(self, ra: int, rc: int) -> None:
        self.bis(self.ZERO, ra, rc)

    def nop(self) -> None:
        self.bis(self.ZERO, self.ZERO, self.ZERO)

    # INTS (0x12)
    def zapnot_lit(self, ra: int, mask8: int, rc: int) -> None:
        self._op_lit(0x12, ra, mask8, 0x31, rc)

    def srl(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x12, ra, rb, 0x34, rc)

    def srl_lit(self, ra: int, sh: int, rc: int) -> None:
        self._op_lit(0x12, ra, sh, 0x34, rc)

    def sll(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x12, ra, rb, 0x39, rc)

    def sll_lit(self, ra: int, sh: int, rc: int) -> None:
        self._op_lit(0x12, ra, sh, 0x39, rc)

    def sra(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x12, ra, rb, 0x3C, rc)

    def sra_lit(self, ra: int, sh: int, rc: int) -> None:
        self._op_lit(0x12, ra, sh, 0x3C, rc)

    # INTM (0x13)
    def mulq(self, ra: int, rb: int, rc: int) -> None:
        self._op_reg(0x13, ra, rb, 0x20, rc)

    # Branches & Ret
    def br(self, label: str, ra: int = ZERO) -> None:
        self._branch(0x30, ra, label)

    def bsr(self, label: str, ra: int = RA) -> None:
        self._branch(0x34, ra, label)

    def beq(self, ra: int, label: str) -> None:
        self._branch(0x39, ra, label)

    def bne(self, ra: int, label: str) -> None:
        self._branch(0x3D, ra, label)

    def ret(self, rb: int = RA, ra: int = ZERO) -> None:
        self.words.append((0x1A << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (2 << 14))

    def load_imm64(self, dst: int, val: int, tmp: int = AT) -> None:
        """Materialize an arbitrary 64-bit unsigned integer into `dst`."""
        v = val & 0xFFFFFFFFFFFFFFFF
        if v == 0:
            self.bis(self.ZERO, self.ZERO, dst)
            return
        if v <= 0x7FFF:
            self.lda(dst, v, self.ZERO)
            return
        if v <= 0xFFFFFFFF:
            lo = v & 0xFFFF
            hi = ((v + 0x8000) >> 16) & 0xFFFF
            if hi != 0:
                self.ldah(dst, hi, self.ZERO)
                if lo != 0:
                    self.lda(dst, lo, dst)
            else:
                self.lda(dst, lo, self.ZERO)
            # Clear sign-extension in upper 32 bits if bit 31 was set
            if v & 0x80000000:
                self.zapnot_lit(dst, 0x0F, dst)
            return
        # Full 64-bit immediate: build hi32 and lo32
        hi32 = (v >> 32) & 0xFFFFFFFF
        lo32 = v & 0xFFFFFFFF
        self.load_imm64(dst, hi32, tmp=tmp)
        self.sll_lit(dst, 32, dst)
        if lo32 != 0:
            self.load_imm64(tmp, lo32, tmp=self.T11)
            self.bis(dst, tmp, dst)

    def finalize(self) -> bytes:
        for idx, op, ra, label in self.fixups:
            if label not in self.labels:
                raise KeyError(f"Undefined Alpha label {label!r}")
            disp = self.labels[label] - (idx + 1)
            if not (-(1 << 20) <= disp < (1 << 20)):
                raise ValueError(f"Alpha branch displacement out of range for {label}: {disp}")
            self.words[idx] = ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | (disp & 0x1FFFFF)
        return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in self.words)


def _build_alpha_data_blob(
    embedded_secs: List[Tuple[int, bytes]],
) -> Tuple[bytes, int]:
    """Construct the DEC Alpha `.data` segment (vregs, vflags, vsec_table, sections, vstack)."""
    sec_table_size = (len(embedded_secs) + 1) * 24
    blob_cursor = _align_up(_ALPHA_OFF_VSECTAB + sec_table_size, 8)

    table_entries = bytearray()
    blobs = bytearray()
    cur_off = blob_cursor
    for va64, raw in embedded_secs:
        table_entries.extend(struct.pack("<QQQ", va64 & 0xFFFFFFFFFFFFFFFF, len(raw), cur_off))
        padded = raw + (b"\x00" * (_align_up(len(raw), 8) - len(raw)))
        blobs.extend(padded)
        cur_off += len(padded)
    table_entries.extend(struct.pack("<QQQ", 0, 0, 0))

    buf = bytearray(_ALPHA_OFF_VSECTAB)
    buf.extend(table_entries)
    if len(buf) < blob_cursor:
        buf.extend(b"\x00" * (blob_cursor - len(buf)))
    buf.extend(blobs)
    vstack_base_off = _align_up(len(buf), 8)
    if len(buf) < vstack_base_off:
        buf.extend(b"\x00" * (vstack_base_off - len(buf)))
    buf.extend(b"\x00" * VSTACK_SIZE)
    vstack_top_off = vstack_base_off + VSTACK_SIZE
    return bytes(buf), vstack_top_off


def _alpha_vreg_off(idx: int) -> int:
    return _ALPHA_OFF_VREGS + idx * 8


def _alpha_read_vreg(a: _AlphaEmitter, reg_idx: Optional[int], dst: int, width: int = 64) -> None:
    if reg_idx is None:
        a.bis(a.ZERO, a.ZERO, dst)
    else:
        a.ldq(dst, _alpha_vreg_off(reg_idx), a.S0)
        if width == 32:
            a.zapnot_lit(dst, 0x0F, dst)


def _alpha_write_vreg(a: _AlphaEmitter, reg_idx: Optional[int], src: int, width: int = 64) -> None:
    if reg_idx is None:
        return
    if width == 32:
        a.zapnot_lit(src, 0x0F, a.AT)
        a.stq(a.AT, _alpha_vreg_off(reg_idx), a.S0)
    else:
        a.stq(src, _alpha_vreg_off(reg_idx), a.S0)


def _alpha_apply_shift_ext(a: _AlphaEmitter, reg: int, op: Any, width: int = 64) -> None:
    ext = getattr(op, "ext", 0)
    if ext == A64.ARM64_EXT_UXTB:
        a.zapnot_lit(reg, 0x01, reg)
    elif ext == A64.ARM64_EXT_UXTH:
        a.zapnot_lit(reg, 0x03, reg)
    elif ext == A64.ARM64_EXT_UXTW:
        a.zapnot_lit(reg, 0x0F, reg)
    elif ext == A64.ARM64_EXT_SXTB:
        a.sll_lit(reg, 56, reg)
        a.sra_lit(reg, 56, reg)
    elif ext == A64.ARM64_EXT_SXTH:
        a.sll_lit(reg, 48, reg)
        a.sra_lit(reg, 48, reg)
    elif ext == A64.ARM64_EXT_SXTW:
        a.sll_lit(reg, 32, reg)
        a.sra_lit(reg, 32, reg)
    elif ext in (0, A64.ARM64_EXT_UXTX, A64.ARM64_EXT_SXTX):
        pass
    else:
        raise _UnsupportedRetroOp(f"Unsupported ARM64 extend type {ext}")

    sh_type = op.shift.type
    sh_val = op.shift.value
    if sh_type == A64.ARM64_SFT_INVALID or sh_val == 0:
        return
    if width == 32:
        a.zapnot_lit(reg, 0x0F, reg)
        if sh_type == A64.ARM64_SFT_LSL:
            a.sll_lit(reg, sh_val & 31, reg)
            a.zapnot_lit(reg, 0x0F, reg)
        elif sh_type == A64.ARM64_SFT_LSR:
            a.srl_lit(reg, sh_val & 31, reg)
        elif sh_type == A64.ARM64_SFT_ASR:
            a.sll_lit(reg, 32, reg)
            a.sra_lit(reg, 32 + (sh_val & 31), reg)
            a.zapnot_lit(reg, 0x0F, reg)
        elif sh_type == A64.ARM64_SFT_ROR:
            sv = sh_val & 31
            a.srl_lit(reg, sv, a.AT)
            a.sll_lit(reg, (32 - sv) & 31, reg)
            a.bis(reg, a.AT, reg)
            a.zapnot_lit(reg, 0x0F, reg)
        else:
            raise _UnsupportedRetroOp(f"Unsupported ARM64 shift type {sh_type}")
    else:
        sv = sh_val & 63
        if sh_type == A64.ARM64_SFT_LSL:
            a.sll_lit(reg, sv, reg)
        elif sh_type == A64.ARM64_SFT_LSR:
            a.srl_lit(reg, sv, reg)
        elif sh_type == A64.ARM64_SFT_ASR:
            a.sra_lit(reg, sv, reg)
        elif sh_type == A64.ARM64_SFT_ROR:
            a.srl_lit(reg, sv, a.AT)
            a.sll_lit(reg, (64 - sv) & 63, reg)
            a.bis(reg, a.AT, reg)
        else:
            raise _UnsupportedRetroOp(f"Unsupported ARM64 shift type {sh_type}")


def _alpha_load_operand(a: _AlphaEmitter, op: Any, dst: int, width: int = 64) -> None:
    if op.type == A64.ARM64_OP_IMM:
        val = op.imm & (0xFFFFFFFF if width == 32 else 0xFFFFFFFFFFFFFFFF)
        if op.shift.type == A64.ARM64_SFT_LSL and op.shift.value:
            val = (val << op.shift.value) & (0xFFFFFFFF if width == 32 else 0xFFFFFFFFFFFFFFFF)
        a.load_imm64(dst, val)
    elif op.type == A64.ARM64_OP_REG:
        r_idx, rw = _a64_reg_info(op.reg)
        _alpha_read_vreg(a, r_idx, dst, width=min(width, rw))
        _alpha_apply_shift_ext(a, dst, op, width=width)
    else:
        raise _UnsupportedRetroOp(f"Unsupported ARM64 operand type {op.type}")


def _alpha_compute_mem_ea(
    a: _AlphaEmitter,
    ins: capstone.CsInsn,
    mem_op: Any,
    post_imm_op: Any = None,
) -> Tuple[Optional[int], int]:
    """Compute effective address into T0; return `(post_wb_base, post_disp)`."""
    m = mem_op.mem
    base_idx, _ = _a64_reg_info(m.base)
    _alpha_read_vreg(a, base_idx, a.T0, width=64)
    if m.index != 0:
        idx_r, rw = _a64_reg_info(m.index)
        _alpha_read_vreg(a, idx_r, a.T1, width=rw)
        _alpha_apply_shift_ext(a, a.T1, mem_op, width=64)
        a.addq(a.T0, a.T1, a.T0)
    elif m.disp != 0:
        if -32768 <= m.disp <= 32767:
            a.lda(a.T0, m.disp, a.T0)
        else:
            a.load_imm64(a.T1, m.disp & 0xFFFFFFFFFFFFFFFF)
            a.addq(a.T0, a.T1, a.T0)
    if ins.writeback and post_imm_op is None and base_idx is not None:
        _alpha_write_vreg(a, base_idx, a.T0, width=64)
    if post_imm_op is not None and post_imm_op.type == A64.ARM64_OP_IMM and base_idx is not None:
        return base_idx, int(post_imm_op.imm)
    return None, 0


def _alpha_post_writeback(a: _AlphaEmitter, wb_base: Optional[int], wb_disp: int) -> None:
    if wb_base is None or wb_disp == 0:
        return
    _alpha_read_vreg(a, wb_base, a.T4, width=64)
    if -32768 <= wb_disp <= 32767:
        a.lda(a.T4, wb_disp, a.T4)
    else:
        a.load_imm64(a.T5, wb_disp & 0xFFFFFFFFFFFFFFFF)
        a.addq(a.T4, a.T5, a.T4)
    _alpha_write_vreg(a, wb_base, a.T4, width=64)


def _emit_alpha_runtime_helpers(a: _AlphaEmitter) -> None:
    """Emit native 64-bit DEC Alpha AXP helpers for EA translation, NZCV flags, and conditions."""
    # rt_xlat_ea: input T0 = 64-bit ARM64 EA -> output T0 = translated Alpha address
    a.label("rt_xlat_ea")
    a.lda(a.T2, _ALPHA_OFF_VSECTAB, a.S0)
    a.label("rt_xlat_lp")
    a.ldq(a.T3, 0, a.T2)      # va64
    a.ldq(a.T4, 8, a.T2)      # size64
    a.ldq(a.T5, 16, a.T2)     # off_from_s0
    a.beq(a.T4, "rt_xlat_done")
    a.cmpult(a.T0, a.T3, a.T6)
    a.bne(a.T6, "rt_xlat_next")
    a.subq(a.T0, a.T3, a.T6)  # delta = ea - va64
    a.cmpult(a.T6, a.T4, a.T7)
    a.beq(a.T7, "rt_xlat_next")
    a.addq(a.S0, a.T5, a.T0)
    a.addq(a.T0, a.T6, a.T0)
    a.ret()
    a.label("rt_xlat_next")
    a.addq_lit(a.T2, 24, a.T2)
    a.br("rt_xlat_lp")
    a.label("rt_xlat_done")
    a.ret()

    # rt_adds64: T0 + T1 -> T2, sets ARM64 NZCV in vflags (N=8, Z=4, V=2, C=1)
    a.label("rt_adds64")
    a.addq(a.T0, a.T1, a.T2)
    a.bis(a.ZERO, a.ZERO, a.T3)
    # N: bit 63 of T2
    a.srl_lit(a.T2, 63, a.T4)
    a.sll_lit(a.T4, 3, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # Z: T2 == 0
    a.cmpeq(a.T2, a.ZERO, a.T4)
    a.sll_lit(a.T4, 2, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # C: unsigned T2 < T0
    a.cmpult(a.T2, a.T0, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # V: (~(T0 ^ T1) & (T0 ^ T2)) >> 63
    a.xor(a.T0, a.T1, a.T4)
    a.ornot(a.ZERO, a.T4, a.T4)
    a.xor(a.T0, a.T2, a.T5)
    a.and_(a.T4, a.T5, a.T4)
    a.srl_lit(a.T4, 63, a.T4)
    a.sll_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    a.stq(a.T3, _ALPHA_OFF_VFLAGS, a.S0)
    a.ret()

    # rt_adds32: (uint32)T0 + (uint32)T1 -> T2 (zero-extended 32-bit), sets 32-bit NZCV
    a.label("rt_adds32")
    a.zapnot_lit(a.T0, 0x0F, a.T0)
    a.zapnot_lit(a.T1, 0x0F, a.T1)
    a.addq(a.T0, a.T1, a.T6)        # full 33-bit sum in T6
    a.zapnot_lit(a.T6, 0x0F, a.T2)  # 32-bit result
    a.bis(a.ZERO, a.ZERO, a.T3)
    # N: bit 31
    a.srl_lit(a.T2, 31, a.T4)
    a.and_lit(a.T4, 1, a.T4)
    a.sll_lit(a.T4, 3, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # Z
    a.cmpeq(a.T2, a.ZERO, a.T4)
    a.sll_lit(a.T4, 2, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # C: bit 32 of T6
    a.srl_lit(a.T6, 32, a.T4)
    a.and_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # V: ((~(T0 ^ T1) & (T0 ^ T2)) >> 31) & 1
    a.xor(a.T0, a.T1, a.T4)
    a.ornot(a.ZERO, a.T4, a.T4)
    a.xor(a.T0, a.T2, a.T5)
    a.and_(a.T4, a.T5, a.T4)
    a.srl_lit(a.T4, 31, a.T4)
    a.and_lit(a.T4, 1, a.T4)
    a.sll_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    a.stq(a.T3, _ALPHA_OFF_VFLAGS, a.S0)
    a.ret()

    # rt_subs64: T0 - T1 -> T2, sets ARM64 NZCV (C = (T0 >= T1) unsigned)
    a.label("rt_subs64")
    a.subq(a.T0, a.T1, a.T2)
    a.bis(a.ZERO, a.ZERO, a.T3)
    # N: bit 63
    a.srl_lit(a.T2, 63, a.T4)
    a.sll_lit(a.T4, 3, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # Z
    a.cmpeq(a.T2, a.ZERO, a.T4)
    a.sll_lit(a.T4, 2, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # C: !(T0 < T1) unsigned
    a.cmpult(a.T0, a.T1, a.T4)
    a.xor_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # V: ((T0 ^ T1) & (T0 ^ T2)) >> 63
    a.xor(a.T0, a.T1, a.T4)
    a.xor(a.T0, a.T2, a.T5)
    a.and_(a.T4, a.T5, a.T4)
    a.srl_lit(a.T4, 63, a.T4)
    a.sll_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    a.stq(a.T3, _ALPHA_OFF_VFLAGS, a.S0)
    a.ret()

    # rt_subs32: (uint32)T0 - (uint32)T1 -> T2, sets 32-bit NZCV
    a.label("rt_subs32")
    a.zapnot_lit(a.T0, 0x0F, a.T0)
    a.zapnot_lit(a.T1, 0x0F, a.T1)
    a.subq(a.T0, a.T1, a.T2)
    a.zapnot_lit(a.T2, 0x0F, a.T2)
    a.bis(a.ZERO, a.ZERO, a.T3)
    # N: bit 31
    a.srl_lit(a.T2, 31, a.T4)
    a.and_lit(a.T4, 1, a.T4)
    a.sll_lit(a.T4, 3, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # Z
    a.cmpeq(a.T2, a.ZERO, a.T4)
    a.sll_lit(a.T4, 2, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # C: !(T0 < T1) unsigned
    a.cmpult(a.T0, a.T1, a.T4)
    a.xor_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    # V: (((T0 ^ T1) & (T0 ^ T2)) >> 31) & 1
    a.xor(a.T0, a.T1, a.T4)
    a.xor(a.T0, a.T2, a.T5)
    a.and_(a.T4, a.T5, a.T4)
    a.srl_lit(a.T4, 31, a.T4)
    a.and_lit(a.T4, 1, a.T4)
    a.sll_lit(a.T4, 1, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    a.stq(a.T3, _ALPHA_OFF_VFLAGS, a.S0)
    a.ret()

    # rt_set_nz64 / rt_set_nz32: input in T2
    a.label("rt_set_nz64")
    a.srl_lit(a.T2, 63, a.T3)
    a.sll_lit(a.T3, 3, a.T3)
    a.cmpeq(a.T2, a.ZERO, a.T4)
    a.sll_lit(a.T4, 2, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    a.stq(a.T3, _ALPHA_OFF_VFLAGS, a.S0)
    a.ret()

    a.label("rt_set_nz32")
    a.zapnot_lit(a.T2, 0x0F, a.T2)
    a.srl_lit(a.T2, 31, a.T3)
    a.and_lit(a.T3, 1, a.T3)
    a.sll_lit(a.T3, 3, a.T3)
    a.cmpeq(a.T2, a.ZERO, a.T4)
    a.sll_lit(a.T4, 2, a.T4)
    a.bis(a.T3, a.T4, a.T3)
    a.stq(a.T3, _ALPHA_OFF_VFLAGS, a.S0)
    a.ret()

    # Condition evaluators: return T0 = 1 (true) or 0 (false)
    # vflags bits: N=8(bit3), Z=4(bit2), V=2(bit1), C=1(bit0)
    a.label("rt_cond_eq")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 2, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_ne")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 2, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_cs")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.and_lit(a.T1, 1, a.T0)
    a.ret()

    a.label("rt_cond_cc")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.and_lit(a.T1, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_mi")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 3, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_pl")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 3, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_vs")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 1, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_vc")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 1, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_hi")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.and_lit(a.T1, 5, a.T1)
    a.cmpeq_lit(a.T1, 1, a.T0)
    a.ret()

    a.label("rt_cond_ls")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.and_lit(a.T1, 5, a.T1)
    a.cmpeq_lit(a.T1, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_ge")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 3, a.T2)
    a.srl_lit(a.T1, 1, a.T3)
    a.xor(a.T2, a.T3, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_lt")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 3, a.T2)
    a.srl_lit(a.T1, 1, a.T3)
    a.xor(a.T2, a.T3, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.ret()

    a.label("rt_cond_gt")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 2, a.T4)
    a.and_lit(a.T4, 1, a.T4)
    a.xor_lit(a.T4, 1, a.T4)  # !Z
    a.srl_lit(a.T1, 3, a.T2)
    a.srl_lit(a.T1, 1, a.T3)
    a.xor(a.T2, a.T3, a.T0)
    a.and_lit(a.T0, 1, a.T0)
    a.xor_lit(a.T0, 1, a.T0)  # N == V
    a.and_(a.T0, a.T4, a.T0)
    a.ret()

    a.label("rt_cond_le")
    a.ldq(a.T1, _ALPHA_OFF_VFLAGS, a.S0)
    a.srl_lit(a.T1, 2, a.T4)
    a.and_lit(a.T4, 1, a.T4)  # Z
    a.srl_lit(a.T1, 3, a.T2)
    a.srl_lit(a.T1, 1, a.T3)
    a.xor(a.T2, a.T3, a.T0)
    a.and_lit(a.T0, 1, a.T0)  # N != V
    a.bis(a.T0, a.T4, a.T0)
    a.ret()

    a.label("rt_cond_al")
    a.lda(a.T0, 1, a.ZERO)
    a.ret()


def recompile_arm64_to_alpha_code(
    drv: LoadedDriver,
    *,
    text_base_va: int = DEC_TRU64_ALPHA_BASE_VA,
    data_base_va: int = DEC_TRU64_ALPHA_BASE_VA + 0x10000,
) -> Tuple[bytes, bytes, int, int]:
    """Recompile a compiled ARM64 driver directly into 64-bit DEC Alpha AXP machine code.

    Returns `(text_bytes, data_bytes, actual_data_va, source_insn_count)`.
    """
    if drv.arch != "arm64":
        raise _UnsupportedRetroOp(f"Native Alpha recompiler requires arch='arm64', got {drv.arch!r}")
    if drv.imports:
        imp_names = ", ".join(ie.full_name for ie in drv.imports[:4])
        raise _UnsupportedRetroOp(f"Input ARM64 driver has unresolved external imports ({imp_names})")
    if (data_base_va & 0xFFFF) != 0:
        raise ValueError(f"data_base_va must be 64 KB aligned for single-ldah addressing, got 0x{data_base_va:x}")

    embedded_secs = _collect_embedded_sections(drv, mask_32=False)
    insns, _leaders, call_returns = _discover_arm64_blocks(drv)
    data_bytes, vstack_top_off = _build_alpha_data_blob(embedded_secs)

    a = _AlphaEmitter(base_va=text_base_va)
    seq = 0

    def next_lbl(pfx: str) -> str:
        nonlocal seq
        seq += 1
        return f"{pfx}_{seq}"

    # Entry prologue: save caller RA in S1; point S0 at .data (data_base_va)
    a.label("alpha_entry")
    a.mov(a.RA, a.S1)
    a.ldah(a.S0, (data_base_va >> 16) & 0xFFFF, a.ZERO)

    # Zero 32 x 64-bit virtual registers + vflags + vtmp_s (34 qwords)
    a.mov(a.S0, a.T0)
    a.lda(a.T1, 34, a.ZERO)
    a.label("alpha_zloop")
    a.stq(a.ZERO, 0, a.T0)
    a.addq_lit(a.T0, 8, a.T0)
    a.subq_lit(a.T1, 1, a.T1)
    a.bne(a.T1, "alpha_zloop")

    # Initialize vregs[0] = A0 (MMIO base), vregs[31] = S0 + vstack_top_off, vregs[30] = RET_SENTINEL64
    a.stq(a.A0, _alpha_vreg_off(0), a.S0)
    a.lda(a.T0, vstack_top_off, a.S0)
    a.stq(a.T0, _alpha_vreg_off(31), a.S0)
    a.load_imm64(a.T0, RET_SENTINEL64)
    a.stq(a.T0, _alpha_vreg_off(30), a.S0)
    a.br(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic
        ops = ins.operands
        a.label(f"a64_{va:x}")

        if mn in ("nop", "dmb", "dsb", "isb", "hint", "bti", "pacibsp", "autibsp"):
            a.nop()
            continue

        if mn == "ret":
            a.br("alpha_ret_dispatch")
            continue

        if mn == "b":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            a.br(f"a64_{tgt:x}")
            continue

        if mn == "bl":
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            ret_va = (va + 4) & 0xFFFFFFFFFFFFFFFF
            a.load_imm64(a.T0, ret_va)
            _alpha_write_vreg(a, 30, a.T0, width=64)
            a.br(f"a64_{tgt:x}")
            continue

        if mn in _A64_BRANCH_CC:
            cc = _A64_BRANCH_CC[mn]
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            a.bsr(f"rt_cond_{cc}")
            a.bne(a.T0, f"a64_{tgt:x}")
            continue

        if mn in ("cbz", "cbnz"):
            r_idx, rw = _a64_reg_info(ops[0].reg)
            tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
            _alpha_read_vreg(a, r_idx, a.T0, width=rw)
            if mn == "cbz":
                a.beq(a.T0, f"a64_{tgt:x}")
            else:
                a.bne(a.T0, f"a64_{tgt:x}")
            continue

        if mn in ("tbz", "tbnz"):
            r_idx, _ = _a64_reg_info(ops[0].reg)
            bit_pos = int(ops[1].imm) & 63
            tgt = ops[2].imm & 0xFFFFFFFFFFFFFFFF
            _alpha_read_vreg(a, r_idx, a.T0, width=64)
            if bit_pos > 0:
                a.srl_lit(a.T0, bit_pos, a.T0)
            a.and_lit(a.T0, 1, a.T0)
            if mn == "tbz":
                a.beq(a.T0, f"a64_{tgt:x}")
            else:
                a.bne(a.T0, f"a64_{tgt:x}")
            continue

        if mn in ("adr", "adrp"):
            rd, _ = _a64_reg_info(ops[0].reg)
            a.load_imm64(a.T0, ops[1].imm & 0xFFFFFFFFFFFFFFFF)
            _alpha_write_vreg(a, rd, a.T0, width=64)
            continue

        if mn in ("mov", "movz"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            _alpha_write_vreg(a, rd, a.T0, width=rw)
            continue

        if mn in ("movn", "mvn"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            a.ornot(a.ZERO, a.T0, a.T0)
            _alpha_write_vreg(a, rd, a.T0, width=rw)
            continue

        if mn == "movk":
            rd, rw = _a64_reg_info(ops[0].reg)
            imm16 = ops[1].imm & 0xFFFF
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if rd is not None:
                _alpha_read_vreg(a, rd, a.T0, width=rw)
                mask = (0xFFFF << sh) & 0xFFFFFFFFFFFFFFFF
                a.load_imm64(a.T1, mask)
                a.bic(a.T0, a.T1, a.T0)
                if imm16 != 0:
                    a.load_imm64(a.T1, (imm16 << sh) & 0xFFFFFFFFFFFFFFFF)
                    a.bis(a.T0, a.T1, a.T0)
                _alpha_write_vreg(a, rd, a.T0, width=rw)
            continue

        if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=64)
            if mn == "uxtb":
                a.zapnot_lit(a.T0, 0x01, a.T0)
            elif mn == "uxth":
                a.zapnot_lit(a.T0, 0x03, a.T0)
            elif mn == "sxtb":
                a.sll_lit(a.T0, 56, a.T0)
                a.sra_lit(a.T0, 56, a.T0)
            elif mn == "sxth":
                a.sll_lit(a.T0, 48, a.T0)
                a.sra_lit(a.T0, 48, a.T0)
            elif mn == "sxtw":
                a.sll_lit(a.T0, 32, a.T0)
                a.sra_lit(a.T0, 32, a.T0)
            _alpha_write_vreg(a, rd, a.T0, width=rw)
            continue

        if mn in ("add", "adds", "sub", "subs"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            _alpha_load_operand(a, ops[2], a.T1, width=rw)
            if mn == "add":
                a.addq(a.T0, a.T1, a.T2)
            elif mn == "sub":
                a.subq(a.T0, a.T1, a.T2)
            elif mn == "adds":
                a.bsr("rt_adds32" if rw == 32 else "rt_adds64")
            else:
                a.bsr("rt_subs32" if rw == 32 else "rt_subs64")
            _alpha_write_vreg(a, rd, a.T2, width=rw)
            continue

        if mn in ("cmp", "cmn"):
            _, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[0], a.T0, width=rw)
            _alpha_load_operand(a, ops[1], a.T1, width=rw)
            if mn == "cmp":
                a.bsr("rt_subs32" if rw == 32 else "rt_subs64")
            else:
                a.bsr("rt_adds32" if rw == 32 else "rt_adds64")
            continue

        if mn in ("neg", "negs"):
            rd, rw = _a64_reg_info(ops[0].reg)
            a.bis(a.ZERO, a.ZERO, a.T0)
            _alpha_load_operand(a, ops[1], a.T1, width=rw)
            if mn == "neg":
                a.subq(a.T0, a.T1, a.T2)
            else:
                a.bsr("rt_subs32" if rw == 32 else "rt_subs64")
            _alpha_write_vreg(a, rd, a.T2, width=rw)
            continue

        if mn in ("and", "ands", "bic", "bics", "orr", "orn", "eor", "eon"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            _alpha_load_operand(a, ops[2], a.T1, width=rw)
            if mn in ("and", "ands"):
                a.and_(a.T0, a.T1, a.T2)
            elif mn in ("bic", "bics"):
                a.bic(a.T0, a.T1, a.T2)
            elif mn == "orr":
                a.bis(a.T0, a.T1, a.T2)
            elif mn == "orn":
                a.ornot(a.T0, a.T1, a.T2)
            elif mn == "eor":
                a.xor(a.T0, a.T1, a.T2)
            else:
                a.eqv(a.T0, a.T1, a.T2)
            if mn in ("ands", "bics"):
                a.bsr("rt_set_nz32" if rw == 32 else "rt_set_nz64")
            _alpha_write_vreg(a, rd, a.T2, width=rw)
            continue

        if mn == "tst":
            _, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[0], a.T0, width=rw)
            _alpha_load_operand(a, ops[1], a.T1, width=rw)
            a.and_(a.T0, a.T1, a.T2)
            a.bsr("rt_set_nz32" if rw == 32 else "rt_set_nz64")
            continue

        if mn in ("lsl", "lsr", "asr", "ror"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            _alpha_load_operand(a, ops[2], a.T1, width=rw)
            mask_sh = 31 if rw == 32 else 63
            a.and_lit(a.T1, mask_sh, a.T1)
            if mn == "lsl":
                a.sll(a.T0, a.T1, a.T2)
            elif mn == "lsr":
                a.srl(a.T0, a.T1, a.T2)
            elif mn == "asr":
                if rw == 32:
                    a.sll_lit(a.T0, 32, a.T0)
                    a.sra_lit(a.T0, 32, a.T0)
                a.sra(a.T0, a.T1, a.T2)
            else:
                a.srl(a.T0, a.T1, a.T2)
                a.lda(a.T3, rw, a.ZERO)
                a.subq(a.T3, a.T1, a.T3)
                a.and_lit(a.T3, mask_sh, a.T3)
                a.sll(a.T0, a.T3, a.T4)
                a.bis(a.T2, a.T4, a.T2)
            _alpha_write_vreg(a, rd, a.T2, width=rw)
            continue

        if mn in ("ubfx", "sbfx"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            lsb = int(ops[2].imm)
            width_bits = int(ops[3].imm)
            if mn == "ubfx":
                if lsb > 0:
                    a.srl_lit(a.T0, lsb & 63, a.T0)
                if width_bits < 64:
                    a.load_imm64(a.T1, (1 << width_bits) - 1)
                    a.and_(a.T0, a.T1, a.T0)
            else:
                lsh = 64 - (lsb + width_bits)
                rsh = 64 - width_bits
                if lsh > 0:
                    a.sll_lit(a.T0, lsh & 63, a.T0)
                if rsh > 0:
                    a.sra_lit(a.T0, rsh & 63, a.T0)
            _alpha_write_vreg(a, rd, a.T0, width=rw)
            continue

        if mn in ("mul", "madd", "msub"):
            rd, rw = _a64_reg_info(ops[0].reg)
            _alpha_load_operand(a, ops[1], a.T0, width=rw)
            _alpha_load_operand(a, ops[2], a.T1, width=rw)
            a.mulq(a.T0, a.T1, a.T2)
            if mn in ("madd", "msub"):
                _alpha_load_operand(a, ops[3], a.T3, width=rw)
                if mn == "madd":
                    a.addq(a.T3, a.T2, a.T2)
                else:
                    a.subq(a.T3, a.T2, a.T2)
            _alpha_write_vreg(a, rd, a.T2, width=rw)
            continue

        if mn in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg"):
            cc = _A64_CC_CONST_TO_NAME.get(ins.cc, "al")
            rd, rw = _a64_reg_info(ops[0].reg)
            lbl_f = next_lbl("csel_f")
            lbl_d = next_lbl("csel_d")
            a.bsr(f"rt_cond_{cc}")
            a.beq(a.T0, lbl_f)
            if mn == "cset":
                a.lda(a.T2, 1, a.ZERO)
            elif mn == "csetm":
                a.lda(a.T2, -1, a.ZERO)
            elif mn in ("cinc", "cinv", "cneg"):
                _alpha_load_operand(a, ops[1], a.T2, width=rw)
                if mn == "cinc":
                    a.addq_lit(a.T2, 1, a.T2)
                elif mn == "cinv":
                    a.ornot(a.ZERO, a.T2, a.T2)
                else:
                    a.subq(a.ZERO, a.T2, a.T2)
            else:
                _alpha_load_operand(a, ops[1], a.T2, width=rw)
            a.br(lbl_d)
            a.label(lbl_f)
            if mn in ("cset", "csetm"):
                a.bis(a.ZERO, a.ZERO, a.T2)
            elif mn in ("cinc", "cinv", "cneg"):
                _alpha_load_operand(a, ops[1], a.T2, width=rw)
            elif mn == "csel":
                _alpha_load_operand(a, ops[2], a.T2, width=rw)
            elif mn == "csinc":
                _alpha_load_operand(a, ops[2], a.T2, width=rw)
                a.addq_lit(a.T2, 1, a.T2)
            elif mn == "csinv":
                _alpha_load_operand(a, ops[2], a.T2, width=rw)
                a.ornot(a.ZERO, a.T2, a.T2)
            elif mn == "csneg":
                _alpha_load_operand(a, ops[2], a.T2, width=rw)
                a.subq(a.ZERO, a.T2, a.T2)
            a.label(lbl_d)
            _alpha_write_vreg(a, rd, a.T2, width=rw)
            continue

        if mn in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw"):
            rt, rw = _a64_reg_info(ops[0].reg)
            if ops[1].type == A64.ARM64_OP_IMM:
                a.load_imm64(a.T0, ops[1].imm & 0xFFFFFFFFFFFFFFFF)
                wb_base, wb_disp = None, 0
            else:
                post_op = ops[2] if len(ops) >= 3 else None
                wb_base, wb_disp = _alpha_compute_mem_ea(a, ins, ops[1], post_op)
            a.bsr("rt_xlat_ea")
            if mn in ("ldrb", "ldurb"):
                a.ldbu(a.T1, 0, a.T0)
            elif mn in ("ldrsb", "ldursb"):
                a.ldbu(a.T1, 0, a.T0)
                a.sll_lit(a.T1, 56, a.T1)
                a.sra_lit(a.T1, 56, a.T1)
            elif mn in ("ldrh", "ldurh"):
                a.ldwu(a.T1, 0, a.T0)
            elif mn in ("ldrsh", "ldursh"):
                a.ldwu(a.T1, 0, a.T0)
                a.sll_lit(a.T1, 48, a.T1)
                a.sra_lit(a.T1, 48, a.T1)
            elif mn in ("ldrsw", "ldursw"):
                a.ldl(a.T1, 0, a.T0)
            elif rw == 64:
                a.ldq(a.T1, 0, a.T0)
            else:
                a.ldl(a.T1, 0, a.T0)
                a.zapnot_lit(a.T1, 0x0F, a.T1)
            _alpha_write_vreg(a, rt, a.T1, width=rw)
            _alpha_post_writeback(a, wb_base, wb_disp)
            continue

        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, rw = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_base, wb_disp = _alpha_compute_mem_ea(a, ins, ops[1], post_op)
            a.bsr("rt_xlat_ea")
            _alpha_read_vreg(a, rt, a.T1, width=rw)
            if mn in ("strb", "sturb"):
                a.stb(a.T1, 0, a.T0)
            elif mn in ("strh", "sturh"):
                a.stw(a.T1, 0, a.T0)
            elif rw == 64:
                a.stq(a.T1, 0, a.T0)
            else:
                a.stl(a.T1, 0, a.T0)
            _alpha_post_writeback(a, wb_base, wb_disp)
            continue

        if mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_base, wb_disp = _alpha_compute_mem_ea(a, ins, ops[2], post_op)
            a.stq(a.T0, _ALPHA_OFF_VTMPS, a.S0)
            a.bsr("rt_xlat_ea")
            if mn == "ldp":
                if rw == 64:
                    a.ldq(a.T1, 0, a.T0)
                else:
                    a.ldl(a.T1, 0, a.T0)
                    a.zapnot_lit(a.T1, 0x0F, a.T1)
                _alpha_write_vreg(a, r1, a.T1, width=rw)
                a.ldq(a.T0, _ALPHA_OFF_VTMPS, a.S0)
                a.addq_lit(a.T0, step, a.T0)
                a.bsr("rt_xlat_ea")
                if rw == 64:
                    a.ldq(a.T1, 0, a.T0)
                else:
                    a.ldl(a.T1, 0, a.T0)
                    a.zapnot_lit(a.T1, 0x0F, a.T1)
                _alpha_write_vreg(a, r2, a.T1, width=rw)
            else:
                _alpha_read_vreg(a, r1, a.T1, width=rw)
                if rw == 64:
                    a.stq(a.T1, 0, a.T0)
                else:
                    a.stl(a.T1, 0, a.T0)
                a.ldq(a.T0, _ALPHA_OFF_VTMPS, a.S0)
                a.addq_lit(a.T0, step, a.T0)
                a.bsr("rt_xlat_ea")
                _alpha_read_vreg(a, r2, a.T1, width=rw)
                if rw == 64:
                    a.stq(a.T1, 0, a.T0)
                else:
                    a.stl(a.T1, 0, a.T0)
            _alpha_post_writeback(a, wb_base, wb_disp)
            continue

        raise _UnsupportedRetroOp(f"Unsupported ARM64 instruction for Alpha emitter at 0x{va:x}: {mn} {ins.op_str}")

    # Return dispatcher: checks lr (vregs[30]) against call_returns, else returns vregs[0] in V0
    a.label("alpha_ret_dispatch")
    _alpha_read_vreg(a, 30, a.T0, width=64)
    for rva in sorted(call_returns):
        a.load_imm64(a.T1, rva & 0xFFFFFFFFFFFFFFFF)
        a.cmpeq(a.T0, a.T1, a.T2)
        a.bne(a.T2, f"a64_{rva:x}")
    _alpha_read_vreg(a, 0, a.V0, width=64)
    a.ret(rb=a.S1)

    _emit_alpha_runtime_helpers(a)

    text_bytes = a.finalize()
    if text_base_va + len(text_bytes) > data_base_va:
        # Re-run with higher 64 KB-aligned data_base_va so .text never overlaps .data
        new_data_va = _align_up(text_base_va + len(text_bytes) + 0x1000, 0x10000)
        return recompile_arm64_to_alpha_code(drv, text_base_va=text_base_va, data_base_va=new_data_va)
    return text_bytes, data_bytes, data_base_va, len(insns)


def build_native_alpha_ecoff_target(
    source: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> NativeAlphaAudit:
    """Recompile a compiled ARM64 driver natively into authentic 0x0183 DEC Tru64 Alpha ECOFF."""
    _ = opt_level
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_src = _extract_source_for_retro(source)
    stem = f"{_sanitize_ident(drv_name)}_dec_tru64_alpha"
    c_path = od / f"{stem}.c"
    ecoff_path = od / f"{stem}.ecoff"
    c_path.write_text(c_src, encoding="utf-8")

    if drv is None or drv.arch != "arm64":
        raise _UnsupportedRetroOp(f"build_native_alpha_ecoff_target requires an ARM64 LoadedDriver, got {src_arch!r}")

    text_bytes, data_bytes, data_va, src_insns = recompile_arm64_to_alpha_code(drv)
    raw_ecoff = _pack_alpha_ecoff(
        [
            (".text", DEC_TRU64_ALPHA_BASE_VA, text_bytes, len(text_bytes), _STYP_TEXT),
            (".data", data_va, data_bytes, len(data_bytes), _STYP_DATA),
        ],
        entry_va=DEC_TRU64_ALPHA_BASE_VA,
    )
    ecoff_path.write_bytes(raw_ecoff)

    errors: List[str] = []
    magic_read = struct.unpack_from("<H", raw_ecoff, 0)[0] if len(raw_ecoff) >= 2 else 0
    if magic_read != ECOFF_MAGIC_ALPHA_LE:
        errors.append(f"ECOFF magic 0x{magic_read:04x} != 0x{ECOFF_MAGIC_ALPHA_LE:04x}")
    if not _looks_like_ecoff(raw_ecoff):
        errors.append("Packaged Alpha ECOFF failed _looks_like_ecoff validation")
    else:
        try:
            reloaded = load_driver_bytes(raw_ecoff, name=stem, source_path=str(ecoff_path))
            if reloaded.fmt != "ECOFF":
                errors.append(f"Reloaded format {reloaded.fmt!r} != 'ECOFF'")
            if reloaded.arch != "alpha_le":
                errors.append(f"Reloaded arch {reloaded.arch!r} != 'alpha_le'")
        except Exception as exc:
            errors.append(f"formats.load_driver_bytes failed: {exc}")

    return NativeAlphaAudit(
        path=str(ecoff_path),
        target="dec_tru64_alpha",
        source_arch=src_arch,
        format="ECOFF",
        magic=magic_read,
        size_bytes=len(raw_ecoff),
        sha256=hashlib.sha256(raw_ecoff).hexdigest(),
        native_alpha_recompiled=True,
        code_bytes=len(text_bytes),
        data_bytes=len(data_bytes),
        source_insns=src_insns,
        c_source_path=str(c_path),
        activation_note=(
            f"Natively recompiled {src_insns} ARM64 instructions into {len(text_bytes)} B 64-bit "
            f"DEC Alpha AXP machine code + {len(data_bytes)} B data packaged as 0x0183 Tru64 ECOFF."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 3. Live Native Apple Silicon ARM64 Execution Harness (16-Byte DP8390 Window)
# ============================================================================

_DP8390_WIN16_MODEL_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct dp8390_win16 {
    uint32_t mmio_base;
    int      card_present;
    uint8_t  regs[16];
    uint8_t  sram[0x10000];
    uint16_t dma_addr;
    uint16_t dma_rem;
    int      dma_write_active;
    uint32_t dma_bytes_written;
    uint32_t mmio_reads;
    uint32_t mmio_writes;
    int      tx_kicked;
    uint32_t tx_count;
    uint16_t tx_len;
    uint8_t  tx_frame[256];
} dp8390_win16_t;

static uint32_t dp8390_win16_read(janus_bus_t *bus, uint32_t addr, int width) {
    (void)width;
    dp8390_win16_t *nic = (dp8390_win16_t *)bus->user_ctx;
    nic->mmio_reads++;
    if (!nic->card_present) return 0xFFu;
    if (addr < nic->mmio_base || addr >= nic->mmio_base + 0x10u) return 0xFFu;
    return (uint32_t)nic->regs[addr - nic->mmio_base];
}

static void dp8390_win16_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {
    (void)width;
    dp8390_win16_t *nic = (dp8390_win16_t *)bus->user_ctx;
    nic->mmio_writes++;
    if (!nic->card_present) return;
    if (addr < nic->mmio_base || addr >= nic->mmio_base + 0x10u) return;
    uint32_t reg = addr - nic->mmio_base;
    uint8_t b = (uint8_t)(val & 0xFFu);
    if (reg == 0x07u) {
        nic->regs[0x07] = (uint8_t)(nic->regs[0x07] & (uint8_t)~b);
        return;
    }
    if (reg == 0x0Fu) {
        nic->regs[0x0F] = b;
        if (nic->dma_write_active && nic->dma_rem > 0u) {
            nic->sram[nic->dma_addr] = b;
            nic->dma_addr = (uint16_t)(nic->dma_addr + 1u);
            nic->dma_rem = (uint16_t)(nic->dma_rem - 1u);
            nic->dma_bytes_written++;
            if (nic->dma_rem == 0u) {
                nic->dma_write_active = 0;
                nic->regs[0x07] |= 0x40u;
            }
        }
        return;
    }
    nic->regs[reg] = b;
    if (reg == 0x00u) {
        uint8_t rd_cmd = (uint8_t)((b >> 3) & 0x07u);
        if (rd_cmd == 0x02u) {
            nic->dma_addr = (uint16_t)((uint16_t)nic->regs[0x08] | ((uint16_t)nic->regs[0x09] << 8));
            nic->dma_rem = (uint16_t)((uint16_t)nic->regs[0x0A] | ((uint16_t)nic->regs[0x0B] << 8));
            nic->dma_write_active = (nic->dma_rem > 0u);
        } else if (rd_cmd == 0x04u) {
            nic->dma_write_active = 0;
        }
        if ((b & 0x07u) == 0x06u) {
            uint32_t tx_start = (uint32_t)nic->regs[0x04] << 8;
            uint32_t tx_len = (uint32_t)nic->regs[0x05] | ((uint32_t)nic->regs[0x06] << 8);
            if (tx_len > 0u && tx_len <= sizeof(nic->tx_frame) && tx_start + tx_len <= sizeof(nic->sram)) {
                memcpy(nic->tx_frame, &nic->sram[tx_start], tx_len);
                nic->tx_len = (uint16_t)tx_len;
                nic->tx_kicked = 1;
                nic->tx_count++;
                nic->regs[0x07] |= 0x02u;
            }
        }
    }
}
"""


def _run_lifted_retro_live_arm64(
    lift: LiftResult,
    *,
    card_present: bool,
    expected_frame: bytes,
    expected_sentinel: bytes,
) -> Dict[str, Any]:
    """Compile lifted M68K or Alpha C natively on Apple Silicon ARM64 (`-Wall -Wextra -Werror`) and execute."""
    pfx = lift.prefix
    upfx = pfx.upper()
    if lift.arch == "m68k":
        cpu_decl = "janus_m68k_cpu_t cpu;"
        cpu_init = f"""
    cpu.a[7] = 0x0080F000u;
    cpu.a[0] = 0x{DP8390_MMIO_BASE:08x}u;
"""
        ret_expr = "(uint32_t)cpu.d[0]"
    elif lift.arch == "alpha_le":
        cpu_decl = "janus_alpha_cpu_t cpu;"
        cpu_init = f"""
    cpu.r[30] = 0x0080F000ull;
    cpu.r[16] = 0x{DP8390_MMIO_BASE:08x}ull;
"""
        ret_expr = "(uint32_t)cpu.r[0]"
    else:
        raise ValueError(f"Unsupported arch for retro live runner: {lift.arch!r}")

    main_c = f"""{lift.c_source}

{_DP8390_WIN16_MODEL_C}

static uint8_t g_img_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_stack_ram[0x10000];
static dp8390_win16_t g_nic;

int main(void) {{
    memcpy(g_img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.mmio_base = 0x{DP8390_MMIO_BASE:08x}u;
    g_nic.card_present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = dp8390_win16_read;
    bus.mmio_write = dp8390_win16_write;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x00800000u, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{DP8390_MMIO_BASE:08x}u, 0x1000u, (uint8_t *)0, JANUS_MEM_MMIO);

    {cpu_decl}
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
{cpu_init}
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    uint32_t gret = {ret_expr};
    printf("{{\\"guest_ret\\":%u,\\"blocks_executed\\":%llu,\\"mmio_reads\\":%u,\\"mmio_writes\\":%u,"
           "\\"dma_bytes_written\\":%u,\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"fault_count\\":%u,\\"trap_count\\":%u,\\"halted\\":%d,\\"tx_hex\\":\\"",
           (unsigned)gret, (unsigned long long)cpu.block_count,
           g_nic.mmio_reads, g_nic.mmio_writes, g_nic.dma_bytes_written,
           g_nic.tx_kicked ? "true" : "false", g_nic.tx_count, (unsigned)g_nic.tx_len,
           bus.fault_count, bus.trap_count, cpu.halted);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) {{
        printf("%02x", g_nic.tx_frame[i]);
    }}
    printf("\\"}}\\n");
    return 0;
}}
"""
    clang = _find_host_clang()
    with tempfile.TemporaryDirectory(prefix=f"janus_retro_{lift.arch}_") as td:
        p = Path(td)
        c_path = p / "harness.c"
        exe_path = p / "harness_arm64"
        c_path.write_text(main_c, encoding="utf-8")
        p1 = subprocess.run(
            [
                clang,
                "-arch", "arm64",
                "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                str(c_path),
                "-o", str(exe_path),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"ARM64 runner compile failed ({lift.arch}):\n{p1.stderr}")
        p2 = subprocess.run([str(exe_path)], capture_output=True, text=True, timeout=15)
        if p2.returncode != 0:
            raise RuntimeError(f"ARM64 runner execution failed ({lift.arch}, rc={p2.returncode}):\n{p2.stderr}")
        res = json.loads(p2.stdout.strip())

    tx_raw = bytes.fromhex(res.get("tx_hex", ""))
    res["bit_exact_frame"] = (tx_raw == expected_frame)
    res["sentinel_found"] = (expected_sentinel in tx_raw)
    res["card_present"] = card_present
    return res


# ============================================================================
# 4. Unified End-to-End Verifier (`verify_native_68k_and_alpha_recompilers`)
# ============================================================================

def verify_native_68k_and_alpha_recompilers() -> Dict[str, Any]:
    """Verify native AArch64 -> Motorola 68000 (MAC_DRVR, GEMDOS_PRG, AMIGA_HUNK) and
    native AArch64 -> DEC Alpha AXP (0x0183 ECOFF) recompilers end-to-end with strict
    round-trip lifting, live Apple Silicon execution, absent-card, and mutation controls.
    """
    exp_unix_frame = expected_modern_arm64_arp_frame()
    exp_mseries_frame = expected_mseries_arp_frame()

    unix_drv = load_driver_bytes(build_modern_arm64_unix_ne2000_drv(mutate_break_io=False), name="modern_arm64_unix")
    unix_mut_drv = load_driver_bytes(build_modern_arm64_unix_ne2000_drv(mutate_break_io=True), name="modern_arm64_unix_mut")
    mseries_drv = load_driver_bytes(build_mseries_arm64_ne2000_driver(mutate_break_io=False), name="mseries_arm64_macho")

    results: Dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="janus_native_retro_verify_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # 1..3. Native AArch64 -> Motorola 68000 across MAC_DRVR, GEMDOS_PRG, AMIGA_HUNK
        # ------------------------------------------------------------------
        for tgt in M68K_NATIVE_TARGETS:
            audit = build_native_m68k_target(unix_drv, target=tgt, out_dir=od / tgt)
            mut_audit = build_native_m68k_target(unix_mut_drv, target=tgt, out_dir=od / f"{tgt}_mut")

            raw = Path(audit.path).read_bytes()
            loaded = load_driver_bytes(raw, name=f"rt_{tgt}", source_path=audit.path)
            lifted = lift_m68k_driver(loaded, prefix=f"m68k_{tgt}", strict=True)

            live_ok = _run_lifted_retro_live_arm64(
                lifted,
                card_present=True,
                expected_frame=exp_unix_frame,
                expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
            )
            live_absent = _run_lifted_retro_live_arm64(
                lifted,
                card_present=False,
                expected_frame=exp_unix_frame,
                expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
            )

            mut_loaded = load_driver_bytes(Path(mut_audit.path).read_bytes(), name=f"rt_{tgt}_mut")
            mut_lifted = lift_m68k_driver(mut_loaded, prefix=f"m68k_{tgt}_mut", strict=True)
            live_mut = _run_lifted_retro_live_arm64(
                mut_lifted,
                card_present=True,
                expected_frame=exp_unix_frame,
                expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
            )

            passed = (
                audit.valid
                and audit.native_68k_recompiled
                and mut_audit.valid
                and mut_audit.native_68k_recompiled
                and loaded.fmt == audit.format
                and loaded.arch == "m68k"
                and len(lifted.unsupported) == 0
                and len(mut_lifted.unsupported) == 0
                and live_ok["halted"] == 0
                and live_ok["fault_count"] == 0
                and live_ok["trap_count"] == 0
                and live_ok["guest_ret"] == 60
                and live_ok["tx_count"] == 1
                and live_ok["tx_len"] == 60
                and live_ok["bit_exact_frame"]
                and live_ok["sentinel_found"]
                and live_absent["halted"] == 0
                and live_absent["fault_count"] == 0
                and live_absent["trap_count"] == 0
                and live_absent["guest_ret"] == 0xFFFF
                and live_absent["tx_count"] == 0
                and not live_absent["sentinel_found"]
                and live_mut["halted"] == 0
                and live_mut["fault_count"] == 0
                and live_mut["trap_count"] == 0
                and live_mut["tx_count"] == 0
                and not live_mut["sentinel_found"]
            )
            results[tgt] = {
                "passed": passed,
                "audit": asdict(audit),
                "reloaded_format": loaded.fmt,
                "reloaded_arch": loaded.arch,
                "lifted_blocks": lifted.block_count,
                "lifted_insns": lifted.insn_count,
                "unsupported_count": len(lifted.unsupported),
                "live_present": live_ok,
                "live_absent": live_absent,
                "live_mutated": live_mut,
            }

        # ------------------------------------------------------------------
        # 4. Native AArch64 -> DEC Tru64 Alpha AXP 64-bit ECOFF (0x0183)
        # ------------------------------------------------------------------
        alpha_audit = build_native_alpha_ecoff_target(unix_drv, out_dir=od / "alpha_ecoff")
        alpha_mut_audit = build_native_alpha_ecoff_target(unix_mut_drv, out_dir=od / "alpha_ecoff_mut")

        alpha_loaded = load_driver_bytes(Path(alpha_audit.path).read_bytes(), name="rt_alpha_ecoff")
        alpha_lifted = lift_alpha_driver(alpha_loaded, prefix="axp_recomp", strict=True)

        alpha_live_ok = _run_lifted_retro_live_arm64(
            alpha_lifted,
            card_present=True,
            expected_frame=exp_unix_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        alpha_live_absent = _run_lifted_retro_live_arm64(
            alpha_lifted,
            card_present=False,
            expected_frame=exp_unix_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )

        alpha_mut_loaded = load_driver_bytes(Path(alpha_mut_audit.path).read_bytes(), name="rt_alpha_mut")
        alpha_mut_lifted = lift_alpha_driver(alpha_mut_loaded, prefix="axp_recomp_mut", strict=True)
        alpha_live_mut = _run_lifted_retro_live_arm64(
            alpha_mut_lifted,
            card_present=True,
            expected_frame=exp_unix_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )

        alpha_passed = (
            alpha_audit.valid
            and alpha_audit.native_alpha_recompiled
            and alpha_audit.magic == ECOFF_MAGIC_ALPHA_LE
            and alpha_mut_audit.valid
            and alpha_mut_audit.native_alpha_recompiled
            and alpha_loaded.fmt == "ECOFF"
            and alpha_loaded.arch == "alpha_le"
            and len(alpha_lifted.unsupported) == 0
            and len(alpha_mut_lifted.unsupported) == 0
            and alpha_live_ok["halted"] == 0
            and alpha_live_ok["fault_count"] == 0
            and alpha_live_ok["trap_count"] == 0
            and alpha_live_ok["guest_ret"] == 60
            and alpha_live_ok["tx_count"] == 1
            and alpha_live_ok["tx_len"] == 60
            and alpha_live_ok["bit_exact_frame"]
            and alpha_live_ok["sentinel_found"]
            and alpha_live_absent["halted"] == 0
            and alpha_live_absent["fault_count"] == 0
            and alpha_live_absent["trap_count"] == 0
            and alpha_live_absent["guest_ret"] == 0xFFFF
            and alpha_live_absent["tx_count"] == 0
            and not alpha_live_absent["sentinel_found"]
            and alpha_live_mut["halted"] == 0
            and alpha_live_mut["fault_count"] == 0
            and alpha_live_mut["trap_count"] == 0
            and alpha_live_mut["tx_count"] == 0
            and not alpha_live_mut["sentinel_found"]
        )
        results["dec_tru64_alpha"] = {
            "passed": alpha_passed,
            "audit": asdict(alpha_audit),
            "reloaded_format": alpha_loaded.fmt,
            "reloaded_arch": alpha_loaded.arch,
            "lifted_blocks": alpha_lifted.block_count,
            "lifted_insns": alpha_lifted.insn_count,
            "unsupported_count": len(alpha_lifted.unsupported),
            "live_present": alpha_live_ok,
            "live_absent": alpha_live_absent,
            "live_mutated": alpha_live_mut,
        }

        # ------------------------------------------------------------------
        # 5. Cross-check Apple Silicon Mach-O ARM64 driver -> M68K + Alpha
        # ------------------------------------------------------------------
        ms_m68k_audit = build_native_m68k_target(mseries_drv, target="macos_classic_68k", out_dir=od / "ms_m68k")
        ms_m68k_lifted = lift_m68k_driver(
            load_driver_bytes(Path(ms_m68k_audit.path).read_bytes(), name="ms_m68k_rt"),
            prefix="ms_m68k",
            strict=True,
        )
        ms_m68k_live = _run_lifted_retro_live_arm64(
            ms_m68k_lifted,
            card_present=True,
            expected_frame=exp_mseries_frame,
            expected_sentinel=SENTINEL_MSERIES_TO_APPLE2,
        )

        ms_alpha_audit = build_native_alpha_ecoff_target(mseries_drv, out_dir=od / "ms_alpha")
        ms_alpha_lifted = lift_alpha_driver(
            load_driver_bytes(Path(ms_alpha_audit.path).read_bytes(), name="ms_alpha_rt"),
            prefix="ms_axp",
            strict=True,
        )
        ms_alpha_live = _run_lifted_retro_live_arm64(
            ms_alpha_lifted,
            card_present=True,
            expected_frame=exp_mseries_frame,
            expected_sentinel=SENTINEL_MSERIES_TO_APPLE2,
        )

        ms_ok = (
            ms_m68k_audit.valid
            and ms_m68k_audit.native_68k_recompiled
            and ms_m68k_live["bit_exact_frame"]
            and ms_m68k_live["sentinel_found"]
            and ms_m68k_live["tx_count"] == 1
            and ms_alpha_audit.valid
            and ms_alpha_audit.native_alpha_recompiled
            and ms_alpha_live["bit_exact_frame"]
            and ms_alpha_live["sentinel_found"]
            and ms_alpha_live["tx_count"] == 1
        )
        results["mseries_macho_cross_check"] = {
            "passed": ms_ok,
            "m68k_drvr_bytes": ms_m68k_audit.size_bytes,
            "m68k_bit_exact": ms_m68k_live["bit_exact_frame"],
            "m68k_blocks_executed": ms_m68k_live["blocks_executed"],
            "alpha_ecoff_bytes": ms_alpha_audit.size_bytes,
            "alpha_bit_exact": ms_alpha_live["bit_exact_frame"],
            "alpha_blocks_executed": ms_alpha_live["blocks_executed"],
        }

    all_passed = all(bool(v["passed"]) for v in results.values())
    return {
        "all_passed": all_passed,
        "targets_verified": list(results.keys()),
        "results": results,
    }


__all__ = [
    "AMIGA_HUNK_CODE",
    "AMIGA_HUNK_DATA",
    "AMIGA_HUNK_END",
    "AMIGA_HUNK_HEADER",
    "AMIGA_HUNK_RELOC32",
    "AMIGA_HUNK_SYMBOL",
    "DP8390_MMIO_BASE",
    "M68K_NATIVE_TARGETS",
    "NativeAlphaAudit",
    "NativeM68kAudit",
    "build_native_alpha_ecoff_target",
    "build_native_m68k_target",
    "recompile_arm64_to_alpha_code",
    "recompile_arm64_to_m68k_code",
    "verify_native_68k_and_alpha_recompilers",
]


if __name__ == "__main__":
    report = verify_native_68k_and_alpha_recompilers()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["all_passed"] else 1)
