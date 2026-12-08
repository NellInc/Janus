"""Clean-room DEC (ULTRIX MIPS & Tru64 Alpha ECOFF) and Digital Research GEM (PC 8086 & Atari ST 68k)
Driver Builders, Shims, Packagers, and End-to-End Verifier for JANUS-AOT.

Covers four landmark workstation & GUI driver platforms (100% clean-room Apache-2.0, 100% Rosetta-free):

  1. DEC ULTRIX MIPS ECOFF (`dec_ultrix_mips`, magic `0x0162`):
     - Pure-Python ELF32-MIPS-LE -> authentic DEC ULTRIX MIPS ECOFF (`0x0162`) packager
       (`_elf32_mips_to_ecoff`), applying internal MIPS ELF32 relocations (`R_MIPS_32`,
       `R_MIPS_26`, `R_MIPS_HI16`/`R_MIPS_LO16`, `R_MIPS_PC16`) across `.text`/`.rodata`/`.data`/`.bss`.
     - `build_dec_ultrix_mips_ne2000_ecoff(mutate_break_io=False)`: freestanding MIPS-I DP8390
       driver compiled natively via LLVM `clang -target mipsel-unknown-linux-gnu` and packaged
       as authentic `0x0162` ECOFF, transmitting a valid Ethernet/ARP frame containing
       `JANUS-DEC-ULTRIX-MIPS!!` with absent-card guard.
     - `build_dec_ecoff_target(lift, target="dec_ultrix_mips", ...)`: compiles ANY of the 16
       JANUS-AOT source ISAs natively into authentic `0x0162` DEC ULTRIX MIPS ECOFF.

  2. DEC Tru64 UNIX Alpha ECOFF (`dec_tru64_alpha`, magic `0x0183`):
     - `build_dec_tru64_alpha_ne2000_ecoff(mutate_break_io=False)`: authentic 64-bit DEC Tru64
       Alpha ECOFF (`0x0183`, 24 B filehdr + 80 B aouthdr + 64 B section headers) containing
       real clean-room DEC Alpha AXP 64-bit machine code (`ldah`, `lda`, `ldbu`, `stb`, `cmpeq`,
       `addq`, `subq`, `and`, `bne`, `br`, `ret`) driving DP8390 MMIO to transmit a valid
       Ethernet/ARP frame containing `JANUS-DEC-TRU64-ALPHA!!` with absent-card guard.
     - `build_dec_ecoff_target(lift, target="dec_tru64_alpha", ...)`: emits valid `0x0183`
       Tru64 Alpha ECOFF envelope + portable lifted C, honestly reporting `native_cc_compiled`.

  3. Digital Research PC GEM 8086 (`gem_pc_8086`, 1985):
     - `build_gem_pc_8086_vdi_driver(mutate_break_io=False)`: pure `CPU 8086` NASM-assembled
       1985 PC GEM VDI/NIC driver packaged as MS-DOS `.SYS` (`DEVHEADER` `"GEMVDI$ "` +
       `"GEMVDI"` signature) driving ISA `0x300..0x31F` DP8390 to transmit `JANUS-PC-GEM-8086-VDI!!`.
     - Verified LIVE in 16-bit Real-Mode QEMU `-device ne2k_isa` PCAP capture with absent-NIC
       and mutation controls, plus strict lifting to modern Win11/macOS/Linux.
     - `build_gem_target(source, target="gem_pc_8086", ...)`: genuinely recompiles Win10/11
       `x86_64`/`arm64` drivers into `CPU 8086` PC GEM drivers via `ibm5150_reversible`.

  4. Digital Research Atari ST GEMDOS 68k (`gem_atari_68k`, 1985):
     - `build_gem_atari_68k_prg_driver(mutate_break_io=False)`: authentic 28-byte GEMDOS `.PRG`
       (`0x601A`) with DRI symbol table and real big-endian Motorola 68000 machine code
       invoking `TRAP #2` (GEM AES/VDI) + DP8390 MMIO init + ARP TX (`JANUS-ATARI-ST-GEM-68K!!`)
       + absent-card guard.
     - Verified round-trip through `formats.load_driver_bytes` (`GEMDOS_PRG`/`m68k`), strict
       `lift_m68k_driver(..., strict=True)`, live native Apple Silicon ARM64 execution
       (verifying `TRAP #2`, ARP TX, absent-NIC & mutation controls), and cross-OS conversion.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple, Union

from .builder import build_native_sys
from .formats import (
    LoadedDriver,
    PdataFunc,
    _looks_like_dos_sys,
    _looks_like_ecoff,
    _looks_like_gemdos_prg,
    load_driver_bytes,
)
from .ibm5150_reversible import (
    DEFAULT_MAC_STR,
    SENTINEL_WIN11_X64,
    build_ibm5150_target,
    build_win11_arm64_ne2000_sys,
    build_win11_x64_ne2000_sys,
    run_ibm5150_real_mode_qemu,
)
from .lift_alpha import lift_alpha_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import _Asm68k, lift_m68k_driver
from .lift_mips import lift_mips_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult
from .lift_x86_16 import lift_x86_16_driver
from .linux_shims import build_linux_ko_shim
from .macos_shims import _isa_runtime_spec, build_macos_driver_artifact


# ============================================================================
# Constants, Sentinels & Dataclasses
# ============================================================================

ECOFF_MAGIC_MIPS_LE = 0x0162
ECOFF_MAGIC_ALPHA_LE = 0x0183
GEMDOS_PRG_MAGIC = 0x601A

DEC_ULTRIX_BASE_VA = 0x00400000
DEC_TRU64_ALPHA_BASE_VA = 0x00100000
DEC_TRU64_ALPHA_RODATA_VA = 0x00101000
DP8390_MMIO_BASE = 0xE0000000

SENTINEL_DEC_ULTRIX_MIPS = b"JANUS-DEC-ULTRIX-MIPS!!"
SENTINEL_DEC_TRU64_ALPHA = b"JANUS-DEC-TRU64-ALPHA!!"
SENTINEL_PC_GEM_8086 = b"JANUS-PC-GEM-8086-VDI!!"
SENTINEL_ATARI_GEM_68K = b"JANUS-ATARI-ST-GEM-68K!!"

MAC_DEC_ULTRIX = bytes([0x08, 0x00, 0x2B, 0x30, 0x00, 0x01])   # DEC OUI 08:00:2B
MAC_DEC_ALPHA = bytes([0x08, 0x00, 0x2B, 0xAA, 0x64, 0x01])    # DEC OUI 08:00:2B
MAC_PC_GEM = bytes([0x52, 0x54, 0x00, 0x51, 0x50, 0x88])       # Matches QEMU ne2k_isa MAC
MAC_ATARI_ST = bytes([0x00, 0x00, 0x36, 0x52, 0x00, 0x68])     # Atari OUI 00:00:36

CLANG_LLVM_BIN = "/opt/homebrew/opt/llvm/bin/clang"
CLANG_HOST_BIN = "/usr/bin/clang"
NASM_BIN = "/opt/homebrew/bin/nasm"


@dataclass
class DecEcoffAudit:
    path: str
    target: str
    source_arch: str
    format: str
    magic: int
    size_bytes: int
    sha256: str
    native_cc_compiled: bool
    section_count: int
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


@dataclass
class GemAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    cpu_8086_strict: bool
    native_8088_recompiled: bool
    m68k_native_cc_present: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


# ============================================================================
# Shared Helpers (Tool Discovery, ARP Frames, Alignment, ECOFF pdata)
# ============================================================================

def _find_llvm_clang() -> str:
    if os.path.isfile(CLANG_LLVM_BIN):
        return CLANG_LLVM_BIN
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError(f"LLVM clang not found at {CLANG_LLVM_BIN} or on PATH")


def _find_host_clang() -> str:
    if os.path.isfile(CLANG_HOST_BIN):
        return CLANG_HOST_BIN
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError(f"Host clang not found at {CLANG_HOST_BIN} or on PATH")


def _find_nasm() -> str:
    if os.path.isfile(NASM_BIN):
        return NASM_BIN
    found = shutil.which("nasm")
    if found:
        return found
    raise RuntimeError(f"NASM not found at {NASM_BIN} or on PATH")


def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def _sext16(val: int) -> int:
    v = val & 0xFFFF
    return v - 0x10000 if (v & 0x8000) else v


def _sanitize_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name.lower())
    if not cleaned or cleaned[0].isdigit():
        cleaned = "drv_" + cleaned
    return cleaned


def _build_arp_frame(sentinel: bytes, mac: bytes) -> bytes:
    """Build a valid RFC 826 Ethernet/ARP Request frame (>= 60 bytes, even length) carrying `sentinel`."""
    if len(mac) != 6:
        raise ValueError(f"Expected 6-byte MAC, got {len(mac)}")
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")               # Dest MAC: broadcast
    frame.extend(mac)                                       # Src MAC
    frame.extend(struct.pack(">H", 0x0806))                 # EtherType: ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)) # Eth/IPv4/6/4/Request
    frame.extend(mac)                                       # Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                     # Sender IP: 10.0.2.15
    frame.extend(b"\x00" * 6)                               # Target MAC
    frame.extend(bytes([10, 0, 2, 2]))                      # Target IP: 10.0.2.2
    frame.extend(sentinel)
    if len(frame) < 60:
        frame.extend(b"\x00" * (60 - len(frame)))
    if len(frame) & 1:
        frame.append(0)
    return bytes(frame)


def _format_c_bytes(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}u" for b in data)


def _format_nasm_db(data: bytes, indent: str = "    ") -> str:
    lines: List[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        lines.append(indent + "db " + ", ".join(f"0x{b:02X}" for b in chunk))
    return "\n".join(lines)


def _ensure_ecoff_pdata(drv: LoadedDriver) -> LoadedDriver:
    """Ensure executable ECOFF sections are exposed via `pdata_funcs` for MIPS/Alpha lifters."""
    if not drv.pdata_funcs:
        for sec in drv.sections:
            if sec.executable and sec.vsize > 0:
                end_va = sec.vaddr + (sec.vsize & ~3)
                if end_va > sec.vaddr:
                    drv.pdata_funcs.append(
                        PdataFunc(begin_va=sec.vaddr, end_va=end_va, prolog_end_va=sec.vaddr)
                    )
    return drv


def _assemble_nasm_8086(asm_src: str) -> bytes:
    """Assemble strict 1981/1985 Intel 8086 flat binary with NASM."""
    nasm = _find_nasm()
    if "CPU 8086" not in asm_src.upper():
        raise ValueError("Refusing to assemble PC GEM 8086 binary without explicit 'CPU 8086'")
    with tempfile.TemporaryDirectory(prefix="janus_gem_nasm_") as td:
        asm_path = Path(td) / "gem8086.asm"
        bin_path = Path(td) / "gem8086.bin"
        asm_path.write_text(asm_src, encoding="ascii")
        proc = subprocess.run(
            [nasm, "-f", "bin", "-o", str(bin_path), str(asm_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"NASM (CPU 8086) assembly failed:\n{proc.stderr}\n{proc.stdout}")
        return bin_path.read_bytes()


# ============================================================================
# 1. Pure-Python ELF32-MIPS-LE -> DEC ULTRIX MIPS ECOFF (0x0162) Packager
# ============================================================================

# MIPS ELF32 relocation types
_R_MIPS_NONE = 0
_R_MIPS_16 = 1
_R_MIPS_32 = 2
_R_MIPS_REL32 = 3
_R_MIPS_26 = 4
_R_MIPS_HI16 = 5
_R_MIPS_LO16 = 6
_R_MIPS_GPREL16 = 7
_R_MIPS_PC16 = 10
_R_MIPS_PC32 = 248

# ECOFF section flags
_STYP_TEXT = 0x0020
_STYP_DATA = 0x0040
_STYP_BSS = 0x0080
_STYP_RDATA = 0x0100


def _pack_mips_ecoff(
    sections_in: List[Tuple[str, int, bytes, int, int]],
    entry_va: int,
) -> bytes:
    """Pack canonical DEC ULTRIX MIPS ECOFF (0x0162: 20B filehdr + 56B aouthdr + 40B scnhdrs).

    `sections_in`: list of `(name, vaddr, raw_bytes, vsize, s_flags)`.
    """
    nscns = len(sections_in)
    if not (1 <= nscns <= 32):
        raise ValueError(f"MIPS ECOFF requires 1..32 sections, got {nscns}")

    fhdr_sz = 20
    aout_sz = 56
    scnhdr_sz = 40
    hdr_end = fhdr_sz + aout_sz + nscns * scnhdr_sz
    data_cursor = _align_up(hdr_end, 16)

    tsize = 0
    dsize = 0
    bsize = 0
    text_start = 0
    data_start = 0
    bss_start = 0

    scn_records: List[Tuple[str, int, int, int, int, bytes]] = []
    for name, vaddr, raw_bytes, vsize, s_flags in sections_in:
        is_bss = bool(s_flags & _STYP_BSS)
        if is_bss:
            scnptr = 0
            bsize += vsize
            if bss_start == 0:
                bss_start = vaddr
            scn_records.append((name, vaddr, vsize, scnptr, s_flags, b""))
        else:
            data_cursor = _align_up(data_cursor, 16)
            scnptr = data_cursor
            payload = raw_bytes if len(raw_bytes) >= vsize else (raw_bytes + b"\x00" * (vsize - len(raw_bytes)))
            data_cursor += len(payload)
            if s_flags & _STYP_TEXT:
                tsize += len(payload)
                if text_start == 0:
                    text_start = vaddr
            else:
                dsize += len(payload)
                if data_start == 0:
                    data_start = vaddr
            scn_records.append((name, vaddr, len(payload), scnptr, s_flags, payload))

    filehdr = struct.pack(
        "<HHIIIHH",
        ECOFF_MAGIC_MIPS_LE,  # f_magic = 0x0162 (MIPSELMAGIC)
        nscns,                # f_nscns
        0,                    # f_timdat (deterministic)
        0,                    # f_symptr
        0,                    # f_nsyms
        aout_sz,              # f_opthdr = 56
        0x0002,               # f_flags = F_EXEC
    )
    assert len(filehdr) == 20

    aouthdr = struct.pack(
        "<HH13I",
        0x0107,               # magic = OMAGIC
        0x020A,               # vstamp (DEC ULTRIX 4.x)
        tsize,                # tsize
        dsize,                # dsize
        bsize,                # bsize
        entry_va & 0xFFFFFFFF,  # entry (offset 20+16 = 36)
        text_start & 0xFFFFFFFF,
        data_start & 0xFFFFFFFF,
        bss_start & 0xFFFFFFFF,
        0,                    # gprmask
        0, 0, 0, 0,           # cprmask[4]
        0,                    # gp_value
    )
    assert len(aouthdr) == 56

    out = bytearray(data_cursor)
    out[0:20] = filehdr
    out[20:76] = aouthdr

    for idx, (name, vaddr, size, scnptr, s_flags, payload) in enumerate(scn_records):
        sname_b = name.encode("ascii", errors="replace")[:8].ljust(8, b"\x00")
        sh = struct.pack(
            "<8sIIIIIIHHI",
            sname_b,
            vaddr & 0xFFFFFFFF,   # s_paddr
            vaddr & 0xFFFFFFFF,   # s_vaddr
            size & 0xFFFFFFFF,    # s_size
            scnptr & 0xFFFFFFFF,  # s_scnptr
            0,                    # s_relptr
            0,                    # s_lnnoptr
            0,                    # s_nreloc
            0,                    # s_nlnno
            s_flags & 0xFFFFFFFF, # s_flags
        )
        assert len(sh) == 40
        off = 76 + idx * 40
        out[off : off + 40] = sh
        if scnptr > 0 and payload:
            out[scnptr : scnptr + len(payload)] = payload

    return bytes(out)


def _elf32_mips_to_ecoff(
    elf_bytes: bytes,
    entry_symbol: Optional[str] = None,
    base_va: int = DEC_ULTRIX_BASE_VA,
) -> bytes:
    """Convert an LLVM-compiled ELF32-MIPS-LE relocatable object (.o) into authentic DEC ULTRIX ECOFF (0x0162)."""
    if len(elf_bytes) < 52 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError("Input is not an ELF file")
    if elf_bytes[4] != 1 or elf_bytes[5] != 1:
        raise ValueError(f"Expected ELF32 little-endian, got class={elf_bytes[4]} data={elf_bytes[5]}")

    (
        _e_type,
        e_machine,
        _e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIIIIIHHHHHH", elf_bytes, 16)
    if e_machine != 8:  # EM_MIPS
        raise ValueError(f"Expected EM_MIPS (8), got e_machine={e_machine}")

    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<10I", elf_bytes, off)
        shdrs.append({
            "name_i": sh[0],
            "type": sh[1],
            "flags": sh[2],
            "addr": sh[3],
            "offset": sh[4],
            "size": sh[5],
            "link": sh[6],
            "info": sh[7],
            "align": max(1, sh[8]),
            "entsize": sh[9],
        })

    shstr = b""
    if 0 <= e_shstrndx < len(shdrs):
        ss = shdrs[e_shstrndx]
        shstr = elf_bytes[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        if ni >= len(shstr):
            return ""
        ei = shstr.find(b"\x00", ni)
        return shstr[ni : (ei if ei != -1 else len(shstr))].decode("latin-1", errors="replace")

    # Group SHF_ALLOC sections into canonical ECOFF buckets (.text, .rodata, .data, .bss)
    buckets: Dict[str, List[int]] = {".text": [], ".rodata": [], ".data": [], ".bss": []}
    for i, sh in enumerate(shdrs):
        if not (sh["flags"] & 0x2) or sh["size"] == 0:  # SHF_ALLOC
            continue
        if sh["type"] == 8:  # SHT_NOBITS
            buckets[".bss"].append(i)
        elif sh["flags"] & 0x4:  # SHF_EXECINSTR
            buckets[".text"].append(i)
        elif sh["flags"] & 0x1:  # SHF_WRITE
            buckets[".data"].append(i)
        else:
            buckets[".rodata"].append(i)

    if not buckets[".text"]:
        raise ValueError("ELF32-MIPS object contains no executable .text section")

    # Lay out each bucket on 4 KB page boundaries; record exact VA & buffer location of every ELF section
    cursor_va = base_va
    bucket_bufs: Dict[str, bytearray] = {}
    bucket_vas: Dict[str, int] = {}
    bucket_sizes: Dict[str, int] = {}
    sec_loc: Dict[int, Tuple[str, int, int]] = {}  # shndx -> (bucket_name, offset_in_bucket, va)

    for bname in (".text", ".rodata", ".data", ".bss"):
        idxs = buckets[bname]
        if not idxs:
            continue
        cursor_va = _align_up(cursor_va, 0x1000)
        b_va = cursor_va
        bucket_vas[bname] = b_va
        buf = bytearray()
        b_off = 0
        for idx in idxs:
            sh = shdrs[idx]
            al = max(4, sh["align"])
            b_off = _align_up(b_off, al)
            va = b_va + b_off
            sec_loc[idx] = (bname, b_off, va)
            if bname != ".bss":
                if len(buf) < b_off:
                    buf.extend(b"\x00" * (b_off - len(buf)))
                raw_sec = elf_bytes[sh["offset"] : sh["offset"] + sh["size"]]
                buf.extend(raw_sec)
            b_off += sh["size"]
        if bname == ".text":
            # Ensure .text size is 4-byte aligned
            pad = _align_up(b_off, 4) - b_off
            if pad:
                buf.extend(b"\x00" * pad)
                b_off += pad
        bucket_bufs[bname] = buf
        bucket_sizes[bname] = b_off
        cursor_va = b_va + max(0x1000, _align_up(b_off, 0x1000))

    # Parse SHT_SYMTAB -> resolve every symbol's final VA
    sym_vas: Dict[int, int] = {}
    sym_names: Dict[int, str] = {}
    sym_is_local: Dict[int, bool] = {}
    exports: Dict[str, int] = {}
    undef_syms: Dict[int, str] = {}

    for sh in shdrs:
        if sh["type"] != 2:  # SHT_SYMTAB
            continue
        strtab_sh = shdrs[sh["link"]] if sh["link"] < len(shdrs) else None
        strtab = elf_bytes[strtab_sh["offset"] : strtab_sh["offset"] + strtab_sh["size"]] if strtab_sh else b""
        entsz = sh["entsize"] or 16
        for si in range(sh["size"] // entsz):
            soff = sh["offset"] + si * entsz
            st_name, st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from("<IIIBBH", elf_bytes, soff)
            sname = ""
            if st_name < len(strtab):
                ei = strtab.find(b"\x00", st_name)
                sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            sym_names[si] = sname
            sym_is_local[si] = ((st_info >> 4) == 0)  # STB_LOCAL
            if st_shndx == 0:
                if sname:
                    undef_syms[si] = sname
            elif st_shndx == 0xFFF1:  # SHN_ABS
                sym_vas[si] = st_value
            elif st_shndx in sec_loc:
                _, _, sec_va = sec_loc[st_shndx]
                va = sec_va + st_value
                sym_vas[si] = va
                if sname and (st_info & 0x0F) in (0, 2):  # NOTYPE or FUNC
                    exports[sname] = va

    # Apply MIPS ELF32 SHT_REL (type 9) and SHT_RELA (type 4) internal relocations
    for sh in shdrs:
        if sh["type"] not in (4, 9) or sh["info"] not in sec_loc:
            continue
        is_rela = (sh["type"] == 4)
        bname, sec_off_in_b, target_sec_va = sec_loc[sh["info"]]
        if bname == ".bss":
            continue
        buf = bucket_bufs[bname]
        entsz = sh["entsize"] or (12 if is_rela else 8)
        nrel = sh["size"] // entsz

        # Track pending R_MIPS_HI16 sites per symbol for exact SHT_REL AHL pairing
        pending_hi16: Dict[int, List[Tuple[int, int, int]]] = {}  # sym -> [(buf_off, P, ahi_shifted)]

        for ri in range(nrel):
            roff = sh["offset"] + ri * entsz
            if is_rela:
                r_offset, r_info, r_addend = struct.unpack_from("<IIi", elf_bytes, roff)
            else:
                r_offset, r_info = struct.unpack_from("<II", elf_bytes, roff)
                r_addend = 0
            r_sym = r_info >> 8
            r_type = r_info & 0xFF

            if r_type == _R_MIPS_NONE:
                continue
            if r_sym not in sym_vas:
                missing = undef_syms.get(r_sym, sym_names.get(r_sym, f"sym#{r_sym}"))
                raise RuntimeError(f"Unresolved external MIPS symbol {missing!r} (reloc type {r_type})")

            S = sym_vas[r_sym]
            buf_off = sec_off_in_b + r_offset
            P = target_sec_va + r_offset
            if not (0 <= buf_off <= len(buf) - 4):
                raise RuntimeError(f"MIPS relocation offset 0x{buf_off:x} out of bounds in {bname}")

            word = struct.unpack_from("<I", buf, buf_off)[0]

            if r_type == _R_MIPS_32:
                A = r_addend if is_rela else word
                struct.pack_into("<I", buf, buf_off, (S + A) & 0xFFFFFFFF)
            elif r_type == _R_MIPS_26:
                if is_rela:
                    A = r_addend
                else:
                    A = (word & 0x03FFFFFF) << 2
                target = (S + A) & 0xFFFFFFFF
                new_idx = (target >> 2) & 0x03FFFFFF
                struct.pack_into("<I", buf, buf_off, (word & 0xFC000000) | new_idx)
            elif r_type == _R_MIPS_HI16:
                if is_rela:
                    val = (S + r_addend) & 0xFFFFFFFF
                    hi16 = ((val + 0x8000) >> 16) & 0xFFFF
                    struct.pack_into("<I", buf, buf_off, (word & 0xFFFF0000) | hi16)
                else:
                    ahi = (word & 0xFFFF) << 16
                    pending_hi16.setdefault(r_sym, []).append((buf_off, P, ahi))
            elif r_type == _R_MIPS_LO16:
                if is_rela:
                    val = (S + r_addend) & 0xFFFFFFFF
                    lo16 = val & 0xFFFF
                    struct.pack_into("<I", buf, buf_off, (word & 0xFFFF0000) | lo16)
                else:
                    alo = _sext16(word & 0xFFFF)
                    hi_list = pending_hi16.pop(r_sym, [])
                    for hi_off, _hi_p, ahi in hi_list:
                        ahl = ahi + alo
                        val = (S + ahl) & 0xFFFFFFFF
                        hi16 = ((val + 0x8000) >> 16) & 0xFFFF
                        hi_w = struct.unpack_from("<I", buf, hi_off)[0]
                        struct.pack_into("<I", buf, hi_off, (hi_w & 0xFFFF0000) | hi16)
                    # Note: for LO16 itself, the upper 16 bits of AHL do not affect the low 16 bits!
                    lo_val = (S + alo) & 0xFFFFFFFF
                    struct.pack_into("<I", buf, buf_off, (word & 0xFFFF0000) | (lo_val & 0xFFFF))
            elif r_type == _R_MIPS_PC16:
                A = r_addend if is_rela else (_sext16(word & 0xFFFF) << 2)
                delta = ((S + A) - (P + 4)) >> 2
                struct.pack_into("<I", buf, buf_off, (word & 0xFFFF0000) | (delta & 0xFFFF))
            elif r_type == _R_MIPS_PC32:
                A = r_addend if is_rela else word
                struct.pack_into("<I", buf, buf_off, (S + A - P) & 0xFFFFFFFF)
            else:
                raise RuntimeError(
                    f"Unsupported MIPS ELF32 relocation type {r_type} at {bname}+0x{r_offset:x} for {sym_names.get(r_sym, '')}"
                )

        # Flush any orphan HI16 entries (with alo = 0)
        for r_sym, hi_list in pending_hi16.items():
            S = sym_vas[r_sym]
            for hi_off, _hi_p, ahi in hi_list:
                val = (S + ahi) & 0xFFFFFFFF
                hi16 = ((val + 0x8000) >> 16) & 0xFFFF
                hi_w = struct.unpack_from("<I", buf, hi_off)[0]
                struct.pack_into("<I", buf, hi_off, (hi_w & 0xFFFF0000) | hi16)

    # Determine entry VA
    entry_va = None
    if entry_symbol and entry_symbol in exports:
        entry_va = exports[entry_symbol]
    else:
        for cand in ("ultrix_ne2k_entry", "janus_ultrix_driver_entry", "DriverEntry", "main", "_start"):
            if cand in exports:
                entry_va = exports[cand]
                break
    if entry_va is None:
        entry_va = bucket_vas[".text"]

    ecoff_sections: List[Tuple[str, int, bytes, int, int]] = []
    flag_map = {
        ".text": _STYP_TEXT,
        ".rodata": _STYP_RDATA,
        ".data": _STYP_DATA,
        ".bss": _STYP_BSS,
    }
    for bname in (".text", ".rodata", ".data", ".bss"):
        if bname in bucket_vas:
            ecoff_sections.append((
                bname,
                bucket_vas[bname],
                bytes(bucket_bufs[bname]),
                bucket_sizes[bname],
                flag_map[bname],
            ))

    return _pack_mips_ecoff(ecoff_sections, entry_va=entry_va)


def _compile_c_to_mips_ecoff(
    c_source: str,
    *,
    entry_symbol: Optional[str] = None,
    opt_level: str = "-O2",
    march: str = "mips1",
) -> bytes:
    """Compile freestanding C natively via LLVM `mipsel-unknown-linux-gnu` and package as 0x0162 ECOFF."""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_dec_mips_") as td:
        p = Path(td)
        c_path = p / "driver.c"
        obj_path = p / "driver.o"
        c_path.write_text(c_source, encoding="utf-8")
        cmd = [
            clang,
            "-target", "mipsel-unknown-linux-gnu",
            f"-march={march}",
            "-G", "0",
            opt_level,
            "-ffreestanding",
            "-fno-pic",
            "-fno-pie",
            "-mno-abicalls",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-jump-tables",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-c", str(c_path),
            "-o", str(obj_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"LLVM clang mipsel compile failed:\n{proc.stderr}\n{proc.stdout}")
        elf_bytes = obj_path.read_bytes()
    return _elf32_mips_to_ecoff(elf_bytes, entry_symbol=entry_symbol, base_va=DEC_ULTRIX_BASE_VA)


# ============================================================================
# 2. DEC ULTRIX MIPS ECOFF (0x0162) & Tru64 Alpha ECOFF (0x0183) Drivers
# ============================================================================

def build_dec_ultrix_mips_ne2000_ecoff(mutate_break_io: bool = False) -> bytes:
    """Build a genuine DEC ULTRIX MIPS ECOFF (0x0162) DP8390 driver compiled natively via LLVM mipsel."""
    frame = _build_arp_frame(SENTINEL_DEC_ULTRIX_MIPS, MAC_DEC_ULTRIX)
    tx_cmd = "0x21u" if mutate_break_io else "0x26u"
    c_src = f"""#include <stdint.h>

/* Embedded RFC 826 Ethernet/ARP frame in .rodata (relocated via R_MIPS_HI16/R_MIPS_LO16) */
const uint8_t g_ultrix_arp_frame[{len(frame)}] = {{
    {_format_c_bytes(frame)}
}};

int32_t ultrix_ne2k_entry(uint32_t mmio_base) {{
    volatile uint8_t *regs = (volatile uint8_t *)(uintptr_t)mmio_base;

    /* Absent-card guard: floating TURBOchannel/MMIO bus returns 0xFF */
    if (regs[0x07u] == 0xFFu) {{
        return -1;
    }}

    /* DP8390 Page 0 STOP & configuration */
    regs[0x00u] = 0x21u; /* CR = Page 0, Abort DMA, STOP */
    regs[0x0Eu] = 0x48u; /* DCR = 8-bit DMA, normal, 8B FIFO */
    regs[0x0Au] = 0x00u; /* RBCR0 = 0 */
    regs[0x0Bu] = 0x00u; /* RBCR1 = 0 */
    regs[0x0Cu] = 0x20u; /* RCR = monitor during init */
    regs[0x0Du] = 0x02u; /* TCR = internal loopback */
    regs[0x01u] = 0x46u; /* PSTART = 0x46 */
    regs[0x02u] = 0x80u; /* PSTOP = 0x80 */
    regs[0x03u] = 0x46u; /* BNRY = 0x46 */
    regs[0x07u] = 0xFFu; /* ISR = clear all */
    regs[0x0Fu] = 0x00u; /* IMR = polled mode */

    /* DP8390 Page 1: program DEC OUI MAC 08:00:2B:30:00:01 & CURR=0x47 */
    regs[0x00u] = 0x61u;
    regs[0x01u] = 0x08u;
    regs[0x02u] = 0x00u;
    regs[0x03u] = 0x2Bu;
    regs[0x04u] = 0x30u;
    regs[0x05u] = 0x00u;
    regs[0x06u] = 0x01u;
    regs[0x07u] = 0x47u;

    /* DP8390 Page 0 START + normal TX/RX */
    regs[0x00u] = 0x22u;
    regs[0x0Du] = 0x00u;
    regs[0x0Cu] = 0x04u;

    /* Remote DMA Write of Ethernet/ARP frame to NIC SRAM 0x4000 */
    regs[0x07u] = 0x40u; /* Clear RDC */
    regs[0x0Au] = {len(frame)}u;
    regs[0x0Bu] = 0x00u;
    regs[0x08u] = 0x00u;
    regs[0x09u] = 0x40u;
    regs[0x00u] = 0x12u; /* CR = Page 0, Remote Write, START */

    const volatile uint8_t *fp = g_ultrix_arp_frame;
    for (uint32_t i = 0u; i < {len(frame)}u; ++i) {{
        regs[0x10u] = fp[i];
    }}

    /* Trigger DP8390 Transmit from page 0x40 (or STOP 0x21 when mutate_break_io=True) */
    regs[0x04u] = 0x40u;
    regs[0x05u] = {len(frame)}u;
    regs[0x06u] = 0x00u;
    regs[0x00u] = {tx_cmd};

    /* Poll ISR (0x07) for PTX (0x02), rejecting 0xFF floating bus */
    for (uint32_t t = 0u; t < 256u; ++t) {{
        uint8_t isr = regs[0x07u];
        if (isr == 0xFFu) {{
            return -1;
        }}
        if (isr & 0x02u) {{
            regs[0x07u] = 0x02u; /* ACK PTX */
            return {len(frame)};
        }}
    }}
    return 0;
}}
"""
    raw = _compile_c_to_mips_ecoff(c_src, entry_symbol="ultrix_ne2k_entry", opt_level="-O2", march="mips1")
    if not _looks_like_ecoff(raw):
        raise RuntimeError("Packaged DEC ULTRIX MIPS ECOFF failed format validation")
    return raw


class _AsmAlpha:
    """Minimal clean-room DEC Alpha AXP 64-bit little-endian assembler."""

    V0 = 0
    T0 = 1
    T1 = 2
    T2 = 3
    T3 = 4
    T4 = 5
    A0 = 16
    A1 = 17
    RA = 26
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

    def _emit_mem(self, op: int, ra: int, rb: int, disp16: int) -> None:
        self.words.append(((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (disp16 & 0xFFFF))

    def _emit_op_lit(self, op: int, ra: int, lit8: int, fn: int, rc: int) -> None:
        self.words.append(
            ((op & 0x3F) << 26)
            | ((ra & 0x1F) << 21)
            | ((lit8 & 0xFF) << 13)
            | (1 << 12)
            | ((fn & 0x7F) << 5)
            | (rc & 0x1F)
        )

    def _emit_op_reg(self, op: int, ra: int, rb: int, fn: int, rc: int) -> None:
        self.words.append(
            ((op & 0x3F) << 26)
            | ((ra & 0x1F) << 21)
            | ((rb & 0x1F) << 16)
            | ((fn & 0x7F) << 5)
            | (rc & 0x1F)
        )

    def lda(self, ra: int, disp16: int, rb: int = ZERO) -> None:
        self._emit_mem(0x08, ra, rb, disp16)

    def ldah(self, ra: int, disp16: int, rb: int = ZERO) -> None:
        self._emit_mem(0x09, ra, rb, disp16)

    def ldbu(self, ra: int, disp16: int, rb: int) -> None:
        self._emit_mem(0x0A, ra, rb, disp16)

    def stb(self, ra: int, disp16: int, rb: int) -> None:
        self._emit_mem(0x0E, ra, rb, disp16)

    def addq_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._emit_op_lit(0x10, ra, lit8, 0x20, rc)

    def subq_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._emit_op_lit(0x10, ra, lit8, 0x29, rc)

    def cmpeq_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._emit_op_lit(0x10, ra, lit8, 0x2D, rc)

    def and_lit(self, ra: int, lit8: int, rc: int) -> None:
        self._emit_op_lit(0x11, ra, lit8, 0x00, rc)

    def br(self, ra: int, label: str) -> None:
        idx = len(self.words)
        self.words.append(0)
        self.fixups.append((idx, 0x30, ra, label))

    def beq(self, ra: int, label: str) -> None:
        idx = len(self.words)
        self.words.append(0)
        self.fixups.append((idx, 0x39, ra, label))

    def bne(self, ra: int, label: str) -> None:
        idx = len(self.words)
        self.words.append(0)
        self.fixups.append((idx, 0x3D, ra, label))

    def ret(self, ra: int = ZERO, rb: int = RA) -> None:
        # 0x1A jump format, sub=2 (ret): bits[15:14]=2
        self.words.append((0x1A << 26) | ((ra & 0x1F) << 21) | ((rb & 0x1F) << 16) | (2 << 14))

    def write_reg8(self, reg_off: int, val8: int) -> None:
        if val8 == 0:
            self.stb(self.ZERO, reg_off, self.A0)
        else:
            self.lda(self.T0, val8 & 0xFF, self.ZERO)
            self.stb(self.T0, reg_off, self.A0)

    def finalize(self) -> bytes:
        for idx, op, ra, label in self.fixups:
            if label not in self.labels:
                raise KeyError(f"Undefined Alpha label {label!r}")
            disp = self.labels[label] - (idx + 1)
            if not (-(1 << 20) <= disp < (1 << 20)):
                raise ValueError(f"Alpha branch displacement out of range for {label}: {disp}")
            self.words[idx] = ((op & 0x3F) << 26) | ((ra & 0x1F) << 21) | (disp & 0x1FFFFF)
        return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in self.words)


def _pack_alpha_ecoff(
    sections_in: List[Tuple[str, int, bytes, int, int]],
    entry_va: int,
) -> bytes:
    """Pack authentic 64-bit DEC Tru64 Alpha ECOFF (0x0183: 24B filehdr + 80B aouthdr + 64B scnhdrs)."""
    nscns = len(sections_in)
    if not (1 <= nscns <= 32):
        raise ValueError(f"Alpha ECOFF requires 1..32 sections, got {nscns}")

    fhdr_sz = 24
    aout_sz = 80
    scnhdr_sz = 64
    hdr_end = fhdr_sz + aout_sz + nscns * scnhdr_sz
    data_cursor = _align_up(hdr_end, 16)

    tsize = 0
    dsize = 0
    bsize = 0
    text_start = 0
    data_start = 0
    bss_start = 0

    scn_records: List[Tuple[str, int, int, int, int, bytes]] = []
    for name, vaddr, raw_bytes, vsize, s_flags in sections_in:
        is_bss = bool(s_flags & _STYP_BSS)
        if is_bss:
            scnptr = 0
            bsize += vsize
            if bss_start == 0:
                bss_start = vaddr
            scn_records.append((name, vaddr, vsize, scnptr, s_flags, b""))
        else:
            data_cursor = _align_up(data_cursor, 16)
            scnptr = data_cursor
            payload = raw_bytes if len(raw_bytes) >= vsize else (raw_bytes + b"\x00" * (vsize - len(raw_bytes)))
            data_cursor += len(payload)
            if s_flags & _STYP_TEXT:
                tsize += len(payload)
                if text_start == 0:
                    text_start = vaddr
            else:
                dsize += len(payload)
                if data_start == 0:
                    data_start = vaddr
            scn_records.append((name, vaddr, len(payload), scnptr, s_flags, payload))

    # 24-byte Tru64 Alpha ECOFF filehdr: f_magic(2), f_nscns(2), f_timdat(4), f_symptr(8), f_nsyms(4), f_opthdr(2), f_flags(2)
    filehdr = struct.pack(
        "<HHIQIHH",
        ECOFF_MAGIC_ALPHA_LE,  # 0x0183
        nscns,
        0,                     # f_timdat
        0,                     # f_symptr
        0,                     # f_nsyms
        aout_sz,               # f_opthdr = 80 (offset 20)
        0x0002,                # f_flags = F_EXEC
    )
    assert len(filehdr) == 24

    # 80-byte Tru64 Alpha ECOFF aouthdr: magic(2), vstamp(2), bldrev(4), tsize(8), dsize(8), bsize(8),
    # entry(8 @ +32), text_start(8), data_start(8), bss_start(8), gprmask(4), fprmask(4), gp_value(8)
    aouthdr = struct.pack(
        "<HHI7QIIQ",
        0x0107,                # OMAGIC
        0x030B,                # Tru64 UNIX vstamp
        0,                     # bldrev
        tsize,
        dsize,
        bsize,
        entry_va,              # offset 24+32 = 56
        text_start,
        data_start,
        bss_start,
        0,                     # gprmask
        0,                     # fprmask
        0,                     # gp_value
    )
    assert len(aouthdr) == 80

    out = bytearray(data_cursor)
    out[0:24] = filehdr
    out[24:104] = aouthdr

    for idx, (name, vaddr, size, scnptr, s_flags, payload) in enumerate(scn_records):
        sname_b = name.encode("ascii", errors="replace")[:8].ljust(8, b"\x00")
        # 64-byte Tru64 Alpha scnhdr: s_name(8), s_paddr(8), s_vaddr(8), s_size(8), s_scnptr(8),
        # s_relptr(8), s_lnnoptr(8), s_nreloc(2), s_nlnno(2), s_flags(4)
        sh = struct.pack(
            "<8s6QHHI",
            sname_b,
            vaddr,
            vaddr,
            size,
            scnptr,
            0,                 # s_relptr
            0,                 # s_lnnoptr
            0,                 # s_nreloc
            0,                 # s_nlnno
            s_flags & 0xFFFFFFFF,
        )
        assert len(sh) == 64
        off = 104 + idx * 64
        out[off : off + 64] = sh
        if scnptr > 0 and payload:
            out[scnptr : scnptr + len(payload)] = payload

    return bytes(out)


def build_dec_tru64_alpha_ne2000_ecoff(mutate_break_io: bool = False) -> bytes:
    """Build an authentic DEC Tru64 Alpha ECOFF (0x0183) DP8390 driver in real Alpha AXP 64-bit machine code."""
    frame = _build_arp_frame(SENTINEL_DEC_TRU64_ALPHA, MAC_DEC_ALPHA)
    tx_cmd = 0x21 if mutate_break_io else 0x26

    a = _AsmAlpha(base_va=DEC_TRU64_ALPHA_BASE_VA)

    # Absent-card guard: read DP8390 ISR (0x07(a0)); if 0xFF -> absent_fail
    a.ldbu(a.T0, 0x07, a.A0)
    a.cmpeq_lit(a.T0, 0xFF, a.T2)
    a.bne(a.T2, "absent_fail")

    # DP8390 Page 0 STOP & configuration
    a.write_reg8(0x00, 0x21)  # CR = Page 0, Abort DMA, STOP
    a.write_reg8(0x0E, 0x48)  # DCR = 8-bit DMA, normal, 8B FIFO
    a.write_reg8(0x0A, 0x00)  # RBCR0 = 0
    a.write_reg8(0x0B, 0x00)  # RBCR1 = 0
    a.write_reg8(0x0C, 0x20)  # RCR = monitor mode
    a.write_reg8(0x0D, 0x02)  # TCR = internal loopback
    a.write_reg8(0x01, 0x46)  # PSTART = 0x46
    a.write_reg8(0x02, 0x80)  # PSTOP = 0x80
    a.write_reg8(0x03, 0x46)  # BNRY = 0x46
    a.write_reg8(0x07, 0xFF)  # ISR = clear all
    a.write_reg8(0x0F, 0x00)  # IMR = polled mode

    # DP8390 Page 1: DEC OUI MAC 08:00:2B:AA:64:01 & CURR=0x47
    a.write_reg8(0x00, 0x61)
    for idx_m, mb in enumerate(MAC_DEC_ALPHA):
        a.write_reg8(0x01 + idx_m, mb)
    a.write_reg8(0x07, 0x47)

    # DP8390 Page 0 START + normal TX/RX
    a.write_reg8(0x00, 0x22)
    a.write_reg8(0x0D, 0x00)
    a.write_reg8(0x0C, 0x04)

    # Remote DMA Write of Ethernet/ARP frame to NIC SRAM 0x4000
    a.write_reg8(0x07, 0x40)       # Clear RDC
    a.write_reg8(0x0A, len(frame)) # RBCR0
    a.write_reg8(0x0B, 0x00)       # RBCR1
    a.write_reg8(0x08, 0x00)       # RSAR0
    a.write_reg8(0x09, 0x40)       # RSAR1
    a.write_reg8(0x00, 0x12)       # CR = Remote Write, START

    # Load .rodata ARP frame pointer (0x00101000) via ldah + lda
    ro_hi = (DEC_TRU64_ALPHA_RODATA_VA >> 16) & 0xFFFF
    ro_lo = DEC_TRU64_ALPHA_RODATA_VA & 0xFFFF
    a.ldah(a.T1, ro_hi, a.ZERO)
    a.lda(a.T1, ro_lo, a.T1)
    a.lda(a.T2, len(frame), a.ZERO)

    a.label("rdma_loop")
    a.ldbu(a.T3, 0, a.T1)
    a.stb(a.T3, 0x10, a.A0)
    a.addq_lit(a.T1, 1, a.T1)
    a.subq_lit(a.T2, 1, a.T2)
    a.bne(a.T2, "rdma_loop")

    # Trigger DP8390 Transmit from page 0x40 (or STOP 0x21 when mutated)
    a.write_reg8(0x04, 0x40)       # TPSR
    a.write_reg8(0x05, len(frame)) # TBCR0
    a.write_reg8(0x06, 0x00)       # TBCR1
    a.write_reg8(0x00, tx_cmd)     # CR = TXP|START (or STOP)

    # Poll ISR (0x07) for PTX (bit 1 = 0x02), rejecting 0xFF floating bus
    a.lda(a.T2, 256, a.ZERO)
    a.label("poll_ptx")
    a.ldbu(a.T0, 0x07, a.A0)
    a.cmpeq_lit(a.T0, 0xFF, a.T3)
    a.bne(a.T3, "absent_fail")
    a.and_lit(a.T0, 0x02, a.T3)
    a.bne(a.T3, "tx_ok")
    a.subq_lit(a.T2, 1, a.T2)
    a.bne(a.T2, "poll_ptx")
    a.lda(a.V0, 0, a.ZERO)
    a.ret()

    a.label("tx_ok")
    a.write_reg8(0x07, 0x02)       # ACK PTX
    a.lda(a.V0, len(frame), a.ZERO)
    a.ret()

    a.label("absent_fail")
    a.lda(a.V0, -1, a.ZERO)
    a.ret()

    text_bytes = a.finalize()
    raw = _pack_alpha_ecoff(
        [
            (".text", DEC_TRU64_ALPHA_BASE_VA, text_bytes, len(text_bytes), _STYP_TEXT),
            (".rodata", DEC_TRU64_ALPHA_RODATA_VA, frame, len(frame), _STYP_RDATA),
        ],
        entry_va=DEC_TRU64_ALPHA_BASE_VA,
    )
    if not _looks_like_ecoff(raw):
        raise RuntimeError("Packaged DEC Tru64 Alpha ECOFF failed format validation")
    return raw


# ============================================================================
# 3. Unified DEC ECOFF Target Builder (`dec_ultrix_mips` & `dec_tru64_alpha`)
# ============================================================================

_FREESTANDING_32BIT_RT_C = r"""
/* Clean-room freestanding memory & 64/128-bit integer helpers for 32-bit MIPS / embedded targets */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }
    return dst;
}

#if defined(__mips__) || defined(__powerpc__) || defined(__i386__)
static uint64_t _ja_dec_u64_divmod(uint64_t n, uint64_t d, uint64_t *rem_out) {
    uint64_t q = 0ull, r = 0ull;
    if (d == 0ull) {
        if (rem_out) *rem_out = 0ull;
        return 0ull;
    }
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1ull);
        if (r >= d) {
            r -= d;
            q |= (1ull << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
}

uint64_t __udivdi3(uint64_t n, uint64_t d) { return _ja_dec_u64_divmod(n, d, (uint64_t *)0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r = 0ull; (void)_ja_dec_u64_divmod(n, d, &r); return r; }

int64_t __divdi3(int64_t n, int64_t d) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t q = _ja_dec_u64_divmod(un, ud, (uint64_t *)0);
    return neg ? (int64_t)(0ull - q) : (int64_t)q;
}

int64_t __moddi3(int64_t n, int64_t d) {
    int neg = (n < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t r = 0ull;
    (void)_ja_dec_u64_divmod(un, ud, &r);
    return neg ? (int64_t)(0ull - r) : (int64_t)r;
}

uint64_t __ashldi3(uint64_t a, int b) {
    if (b <= 0) return a;
    if (b >= 64) return 0ull;
    uint32_t lo = (uint32_t)a, hi = (uint32_t)(a >> 32);
    if (b >= 32) return ((uint64_t)(lo << (b - 32))) << 32;
    return (((uint64_t)((hi << b) | (lo >> (32 - b)))) << 32) | (uint64_t)(lo << b);
}

uint64_t __lshrdi3(uint64_t a, int b) {
    if (b <= 0) return a;
    if (b >= 64) return 0ull;
    uint32_t lo = (uint32_t)a, hi = (uint32_t)(a >> 32);
    if (b >= 32) return (uint64_t)(hi >> (b - 32));
    return (((uint64_t)(hi >> b)) << 32) | (uint64_t)((lo >> b) | (hi << (32 - b)));
}

int64_t __ashrdi3(int64_t a, int b) {
    if (b <= 0) return a;
    if (b >= 64) return (a < 0) ? -1ll : 0ll;
    uint32_t lo = (uint32_t)(uint64_t)a;
    int32_t hi = (int32_t)((uint64_t)a >> 32);
    if (b >= 32) return (int64_t)(hi >> (b - 32));
    return (int64_t)((((uint64_t)(uint32_t)(hi >> b)) << 32) | (uint64_t)((lo >> b) | (((uint32_t)hi) << (32 - b))));
}

#if defined(__BITINT_MAXWIDTH__) && (__BITINT_MAXWIDTH__ >= 128)
typedef unsigned _BitInt(128) _ja_dec_u128_t;
typedef signed _BitInt(128) _ja_dec_s128_t;

static _ja_dec_u128_t _ja_dec_u128_divmod(_ja_dec_u128_t n, _ja_dec_u128_t d, _ja_dec_u128_t *rem_out) {
    _ja_dec_u128_t q = 0u, r = 0u;
    if (d == 0u) { if (rem_out) *rem_out = 0u; return 0u; }
    for (int i = 127; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) { r -= d; q |= ((_ja_dec_u128_t)1u << i); }
    }
    if (rem_out) *rem_out = r;
    return q;
}

_ja_dec_u128_t __udivti3(_ja_dec_u128_t n, _ja_dec_u128_t d) { return _ja_dec_u128_divmod(n, d, (_ja_dec_u128_t *)0); }
_ja_dec_u128_t __umodti3(_ja_dec_u128_t n, _ja_dec_u128_t d) { _ja_dec_u128_t r = 0u; (void)_ja_dec_u128_divmod(n, d, &r); return r; }
_ja_dec_s128_t __divti3(_ja_dec_s128_t n, _ja_dec_s128_t d) {
    int neg = (n < 0) ^ (d < 0);
    _ja_dec_u128_t un = (n < 0) ? (0u - (_ja_dec_u128_t)n) : (_ja_dec_u128_t)n;
    _ja_dec_u128_t ud = (d < 0) ? (0u - (_ja_dec_u128_t)d) : (_ja_dec_u128_t)d;
    _ja_dec_u128_t q = _ja_dec_u128_divmod(un, ud, (_ja_dec_u128_t *)0);
    return neg ? (_ja_dec_s128_t)(0u - q) : (_ja_dec_s128_t)q;
}
_ja_dec_s128_t __modti3(_ja_dec_s128_t n, _ja_dec_s128_t d) {
    int neg = (n < 0);
    _ja_dec_u128_t un = (n < 0) ? (0u - (_ja_dec_u128_t)n) : (_ja_dec_u128_t)n;
    _ja_dec_u128_t ud = (d < 0) ? (0u - (_ja_dec_u128_t)d) : (_ja_dec_u128_t)d;
    _ja_dec_u128_t r = 0u;
    (void)_ja_dec_u128_divmod(un, ud, &r);
    return neg ? (_ja_dec_s128_t)(0u - r) : (_ja_dec_s128_t)r;
}
#endif
#endif
"""


def _build_portable_driver_wrapper_c(lift: LiftResult, target_label: str, entry_fn: str) -> str:
    """Wrap any of the 16 JANUS-AOT lifted ISAs with a freestanding C entry harness."""
    pfx = lift.prefix
    upfx = pfx.upper()
    spec = _isa_runtime_spec(lift)
    return f"""{lift.c_source}

{_FREESTANDING_32BIT_RT_C}

/* ============================================================================
 * JANUS-AOT Freestanding Wrapper ({target_label})
 * Source ISA: {lift.arch} | Driver: {lift.driver_name}
 * ============================================================================ */
typedef struct janus_wrap_ctx {{
    void *host_ctx;
    uint32_t import_traps;
}} janus_wrap_ctx_t;

static janus_wrap_ctx_t *g_ctx = (janus_wrap_ctx_t *)0;

static void _janus_wrap_on_import({spec["import_sig"]}) {{
    (void)import_id;
    if (g_ctx) g_ctx->import_traps++;
    {spec["import_body"]}
}}

static uint8_t {pfx}_ram[{upfx}_IMAGE_SIZE];
static uint8_t {pfx}_stack[0x10000];
static uint8_t {pfx}_scratch[0x4000];

int32_t {entry_fn}(void *host_ctx) {{
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) {{
        {pfx}_ram[i] = {pfx}_image_bytes[i];
    }}
    for (size_t i = 0; i < sizeof({pfx}_stack); ++i) {{
        {pfx}_stack[i] = 0u;
    }}
    for (size_t i = 0; i < sizeof({pfx}_scratch); ++i) {{
        {pfx}_scratch[i] = 0u;
    }}

    janus_wrap_ctx_t local_ctx;
    local_ctx.host_ctx = host_ctx;
    local_ctx.import_traps = 0u;
    g_ctx = &local_ctx;

    {spec["bus_type"]} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    bus.user_ctx = host_ctx;
    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, {pfx}_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, {pfx}_stack, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, sizeof({pfx}_scratch), {pfx}_scratch, JANUS_MEM_RAM);

    {spec["cpu_type"]} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
    cpu.on_import = _janus_wrap_on_import;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    g_ctx = (janus_wrap_ctx_t *)0;
    return {spec["ret_expr"]};
}}
"""


def build_dec_ecoff_target(
    lift: LiftResult,
    target: str = "dec_ultrix_mips",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> DecEcoffAudit:
    """Compile or package ANY of the 16 JANUS-AOT source ISAs for DEC ULTRIX MIPS (0x0162) or Tru64 Alpha (0x0183)."""
    if target not in ("dec_ultrix_mips", "dec_tru64_alpha"):
        raise ValueError(f"Unsupported DEC ECOFF target {target!r}; expected 'dec_ultrix_mips' or 'dec_tru64_alpha'")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.driver_name)}_{target}"
    c_path = od / f"{stem}.c"
    ecoff_path = od / f"{stem}.ecoff"
    errors: List[str] = []

    if target == "dec_ultrix_mips":
        wrapped_c = _build_portable_driver_wrapper_c(lift, "DEC ULTRIX MIPS ECOFF 0x0162", "janus_ultrix_driver_entry")
        c_path.write_text(wrapped_c, encoding="utf-8")
        raw_ecoff = _compile_c_to_mips_ecoff(
            wrapped_c,
            entry_symbol="janus_ultrix_driver_entry",
            opt_level=opt_level,
            march="mips2",
        )
        ecoff_path.write_bytes(raw_ecoff)
        native_compiled = True
        expected_magic = ECOFF_MAGIC_MIPS_LE
        expected_arch = "mips_le"
        activation_note = (
            f"Compiled natively via LLVM clang (mipsel-unknown-linux-gnu -march=mips2 {opt_level}) "
            f"from {lift.arch} and packaged into authentic DEC ULTRIX MIPS ECOFF (0x0162)."
        )
    else:
        wrapped_c = _build_portable_driver_wrapper_c(lift, "DEC Tru64 Alpha ECOFF 0x0183", "janus_tru64_alpha_entry")
        c_path.write_text(wrapped_c, encoding="utf-8")
        expected_magic = ECOFF_MAGIC_ALPHA_LE
        expected_arch = "alpha_le"

        raw_drv = getattr(lift, "raw_driver", None)
        alpha_cc = shutil.which("alpha-linux-gnu-gcc") or shutil.which("alpha-dec-osf-gcc")

        if isinstance(raw_drv, LoadedDriver) and raw_drv.arch == "alpha_le" and raw_drv.sections:
            sec_list: List[Tuple[str, int, bytes, int, int]] = []
            for sec in raw_drv.sections:
                off = sec.vaddr - raw_drv.image_base
                data = bytes(raw_drv.image[off : off + sec.vsize])
                if sec.executable:
                    sf, sname = _STYP_TEXT, ".text"
                elif sec.writable:
                    sf, sname = _STYP_DATA, ".data"
                else:
                    sf, sname = _STYP_RDATA, ".rodata"
                sec_list.append((sname, sec.vaddr, data, len(data), sf))
            raw_ecoff = _pack_alpha_ecoff(sec_list, entry_va=raw_drv.entry_va)
            native_compiled = True
            activation_note = (
                "Packaged authentic source DEC Alpha AXP machine code directly into Tru64 Alpha ECOFF (0x0183) "
                "alongside portable lifted C."
            )
        else:
            # Clean-room valid 64-bit DEC Alpha AXP ECOFF (0x0183) stub envelope + portable lifted C
            stub = _AsmAlpha(base_va=DEC_TRU64_ALPHA_BASE_VA)
            stub.lda(stub.V0, 0, stub.ZERO)
            stub.ret()
            stub_text = stub.finalize()
            meta = f"JANUS-AOT TRU64 ALPHA ECOFF|{lift.driver_name}|{lift.arch}\x00".encode("ascii", errors="replace")
            raw_ecoff = _pack_alpha_ecoff(
                [
                    (".text", DEC_TRU64_ALPHA_BASE_VA, stub_text, len(stub_text), _STYP_TEXT),
                    (".rodata", DEC_TRU64_ALPHA_RODATA_VA, meta, len(meta), _STYP_RDATA),
                ],
                entry_va=DEC_TRU64_ALPHA_BASE_VA,
            )
            native_compiled = False
            cc_msg = (
                f"Alpha cross-compiler found at {alpha_cc}"
                if alpha_cc
                else "No DEC Alpha cross-compiler (alpha-linux-gnu-gcc / Tru64 cc) found on host PATH"
            )
            activation_note = (
                f"Valid DEC Tru64 Alpha ECOFF (0x0183) envelope + complete portable lifted C emitted at "
                f"{c_path.name} ({cc_msg}; compile C TU with Tru64 cc or alpha-linux-gnu-gcc for full native Alpha codegen)."
            )
        ecoff_path.write_bytes(raw_ecoff)

    # Audit round-trip through formats.load_driver_bytes
    section_count = 0
    magic_read = struct.unpack_from("<H", raw_ecoff, 0)[0] if len(raw_ecoff) >= 2 else 0
    if magic_read != expected_magic:
        errors.append(f"ECOFF magic 0x{magic_read:04x} != expected 0x{expected_magic:04x}")
    if not _looks_like_ecoff(raw_ecoff):
        errors.append("ECOFF structural validator (_looks_like_ecoff) returned False")
    else:
        try:
            loaded = load_driver_bytes(raw_ecoff, name=stem, source_path=str(ecoff_path))
            section_count = len(loaded.sections)
            if loaded.fmt != "ECOFF":
                errors.append(f"Reloaded format {loaded.fmt!r} != 'ECOFF'")
            if loaded.arch != expected_arch:
                errors.append(f"Reloaded arch {loaded.arch!r} != {expected_arch!r}")
        except Exception as exc:
            errors.append(f"formats.load_driver_bytes failed: {exc}")

    return DecEcoffAudit(
        path=str(ecoff_path),
        target=target,
        source_arch=lift.arch,
        format="ECOFF",
        magic=magic_read,
        size_bytes=len(raw_ecoff),
        sha256=hashlib.sha256(raw_ecoff).hexdigest(),
        native_cc_compiled=native_compiled,
        section_count=section_count,
        c_source_path=str(c_path),
        activation_note=activation_note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 4. Digital Research GEM (1985): PC GEM 8086 & Atari ST GEMDOS 68k Builders
# ============================================================================

def build_gem_pc_8086_vdi_driver(mutate_break_io: bool = False) -> bytes:
    """Build an authentic 1985 PC GEM 8086 VDI/NIC driver as strict CPU 8086 MS-DOS .SYS."""
    frame = _build_arp_frame(SENTINEL_PC_GEM_8086, MAC_PC_GEM)
    tx_cmd = "0x21" if mutate_break_io else "0x26"
    asm = f"""CPU 8086
BITS 16
ORG 0

; 18-byte MS-DOS Device Driver Header (DEVHEADER) for Digital Research PC GEM (1985)
dev_header:
    dd 0xFFFFFFFF           ; +0x00 next device pointer (end of chain)
    dw 0x8000               ; +0x04 attribute: character device
    dw Strategy             ; +0x06 strategy routine offset
    dw Interrupt            ; +0x08 interrupt routine offset
    db 'GEMVDI$ '           ; +0x0A 8-byte device name

; Digital Research GEM VDI signature block
gem_vdi_sig:
    db 'GEMVDI'             ; 6-byte GEM VDI identifier
    dw 0x0100               ; GEM/1 VDI driver revision 1.0

req_off: dw 0
req_seg: dw 0

Strategy:
    mov [cs:req_off], bx
    mov [cs:req_seg], es
    retf

Interrupt:
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    push cs
    pop ds
    push cs
    pop es

    ; Absent-card guard: ISA floating bus returns 0xFF at 0x0307 (DP8390 ISR)
    mov dx, 0x0307
    in al, dx
    cmp al, 0xFF
    jne .nic_present
    jmp .tx_done_fail

.nic_present:
    ; DP8390 Page 0 STOP & configuration
    mov dx, 0x0300
    mov al, 0x21            ; CR = Page 0, Abort DMA, STOP
    out dx, al

    mov dx, 0x030E
    mov al, 0x48            ; DCR = byte-wide DMA, normal, 8B FIFO
    out dx, al

    mov dx, 0x030A
    xor al, al              ; RBCR0 = 0
    out dx, al
    inc dx                  ; 0x030B RBCR1 = 0
    out dx, al

    mov dx, 0x030C
    mov al, 0x20            ; RCR = monitor mode
    out dx, al
    inc dx                  ; 0x030D TCR = internal loopback
    mov al, 0x02
    out dx, al

    mov dx, 0x0301
    mov al, 0x46            ; PSTART = 0x46
    out dx, al
    inc dx                  ; 0x0302 PSTOP = 0x80
    mov al, 0x80
    out dx, al
    inc dx                  ; 0x0303 BNRY = 0x46
    mov al, 0x46
    out dx, al

    mov dx, 0x0307
    mov al, 0xFF            ; ISR = clear all
    out dx, al
    mov dx, 0x030F
    xor al, al              ; IMR = polled mode
    out dx, al

    ; Page 1: program PAR0..PAR5 = 52:54:00:51:50:88 and CURR = 0x47
    mov dx, 0x0300
    mov al, 0x61            ; CR = Page 1, Abort DMA, STOP
    out dx, al
    mov dx, 0x0301
    mov al, 0x52
    out dx, al
    inc dx
    mov al, 0x54
    out dx, al
    inc dx
    xor al, al
    out dx, al
    inc dx
    mov al, 0x51
    out dx, al
    inc dx
    mov al, 0x50
    out dx, al
    inc dx
    mov al, 0x88
    out dx, al
    inc dx                  ; 0x0307 CURR = 0x47
    mov al, 0x47
    out dx, al

    ; Page 0 START + normal TX/RX
    mov dx, 0x0300
    mov al, 0x22            ; CR = Page 0, Abort DMA, START
    out dx, al
    mov dx, 0x030D
    xor al, al              ; TCR = 0x00
    out dx, al
    mov dx, 0x030C
    mov al, 0x04            ; RCR = 0x04 (accept broadcast)
    out dx, al

    ; Remote DMA Write to NIC SRAM 0x4000
    mov dx, 0x0307
    mov al, 0x40            ; Clear RDC
    out dx, al
    mov dx, 0x030A
    mov al, {len(frame)}
    out dx, al
    inc dx
    xor al, al
    out dx, al
    mov dx, 0x0308
    xor al, al
    out dx, al
    inc dx
    mov al, 0x40
    out dx, al
    mov dx, 0x0300
    mov al, 0x12            ; CR = Page 0, Remote Write, START
    out dx, al

    ; Stream Ethernet/ARP frame bytes via pure 8086 lodsb + out dx, al loop
    cld
    mov si, arp_frame
    mov cx, {len(frame)}
    mov dx, 0x0310
.rdma_loop:
    lodsb
    out dx, al
    loop .rdma_loop

    ; Trigger DP8390 Transmit from page 0x40 (or STOP 0x21 when mutate_break_io=True)
    mov dx, 0x0304
    mov al, 0x40
    out dx, al
    inc dx
    mov al, {len(frame)}
    out dx, al
    inc dx
    xor al, al
    out dx, al
    mov dx, 0x0300
    mov al, {tx_cmd}
    out dx, al

    ; Poll ISR (0x0307) for PTX (bit 1 = 0x02), rejecting 0xFF floating bus
    mov dx, 0x0307
    mov cx, 0x0100
.poll_ptx:
    in al, dx
    cmp al, 0xFF
    je .tx_done_fail
    test al, 0x02
    jnz .poll_ok
    loop .poll_ptx
    jmp .tx_done_fail

.poll_ok:
    mov al, 0x02
    out dx, al              ; ACK ISR.PTX

.tx_done_ok:
    mov ax, 0x0100          ; MS-DOS STATUS_DONE
    jmp .write_rh_status

.tx_done_fail:
    mov ax, 0x8102          ; MS-DOS ERROR | DONE | NOT_READY

.write_rh_status:
    mov dx, [req_seg]
    test dx, dx
    jz .skip_rh
    mov es, dx
    mov bx, [req_off]
    mov [es:bx + 3], ax
.skip_rh:
    pop es
    pop ds
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    retf

arp_frame:
{_format_nasm_db(frame)}
"""
    raw = _assemble_nasm_8086(asm)
    if not _looks_like_dos_sys(raw) or b"GEMVDI" not in raw:
        raise RuntimeError("Assembled PC GEM 8086 DOS .SYS failed DEVHEADER/GEMVDI validation")
    return raw


def _pack_gemdos_prg(
    text_bytes: bytes,
    data_bytes: bytes = b"",
    bss_len: int = 0,
    dri_symbols: Optional[List[Tuple[str, int, int]]] = None,
) -> bytes:
    """Pack an authentic 28-byte Atari ST GEMDOS .PRG (0x601A) with DRI symbol table."""
    if len(text_bytes) == 0:
        raise ValueError("GEMDOS .PRG TEXT section must be non-empty")
    if len(text_bytes) & 1:
        text_bytes = text_bytes + b"\x00"
    if len(data_bytes) & 1:
        data_bytes = data_bytes + b"\x00"

    sym_buf = bytearray()
    for sname, stype, sval in (dri_symbols or []):
        sb = sname.encode("ascii", errors="replace")[:8].ljust(8, b"\x00")
        sym_buf.extend(sb)
        sym_buf.extend(struct.pack(">HI", stype & 0xFFFF, sval & 0xFFFFFFFF))

    hdr = struct.pack(
        ">HIIIIIIH",
        GEMDOS_PRG_MAGIC,     # ph_branch = 0x601A
        len(text_bytes),      # ph_tlen
        len(data_bytes),      # ph_dlen
        bss_len,              # ph_blen
        len(sym_buf),         # ph_slen
        0,                    # ph_res1
        0x00000007,           # ph_prgflags (FastLoad | AltRAM)
        0,                    # ph_absflag (reloc table present)
    )
    assert len(hdr) == 28
    # 4-byte 0x00000000 relocation table terminator (PIC 68000 code)
    return hdr + text_bytes + data_bytes + bytes(sym_buf) + b"\x00\x00\x00\x00"


def build_gem_atari_68k_prg_driver(mutate_break_io: bool = False) -> bytes:
    """Build an authentic 1985 Atari ST GEMDOS .PRG (0x601A) Motorola 68000 DP8390 driver.

    Invokes Atari ST GEM VDI/AES `TRAP #2` (`0x4E42`, D0=0x73), checks DP8390 absent-card
    guard (`ISR == 0xFF`), programs DP8390 MMIO at `(A0)`, streams a 66-byte Ethernet/ARP
    frame (`JANUS-ATARI-ST-GEM-68K!!`) from contiguous DATA via PC-relative `LEA` + `DBRA`,
    triggers TX (`0x26`, or `0x21` STOP when mutated), polls `ISR.PTX`, and includes a DRI
    symbol table (`gem_init`, `gem_tx`, `arp_frm`).
    """
    frame = _build_arp_frame(SENTINEL_ATARI_GEM_68K, MAC_ATARI_ST)
    tx_cmd = 0x21 if mutate_break_io else 0x26

    a = _Asm68k()

    # ------------------------------------------------------------------
    # gem_init(A0 = DP8390 MMIO base) -> D0 = len(frame) on TX ok, -1 on absent NIC, 0 on timeout
    # ------------------------------------------------------------------
    a.label("gem_init")
    # Save D1, D2, A1, A2 via MOVEM.L d1-d2/a1-a2, -(a7) (mask 0x6060)
    a.w16(0x48E7)
    a.w16(0x6060)

    # Invoke Atari ST GEM VDI hook: moveq #0x73, d0 ; trap #2 (0x4E42)
    a.moveq(0x73, 0)
    a.w16(0x4E42)                      # TRAP #2 (Atari ST AES/VDI dispatcher)

    # Absent-card guard: read ISR ($07(a0)); if 0xFF -> absent_fail
    a.w16(0x1028)                      # move.b $07(a0), d0
    a.w16(0x0007)
    a.w16(0x0C00)                      # cmpi.b #$ff, d0
    a.w16(0x00FF)
    a.w16(0x6700)                      # beq.w absent_fail (16-bit displacement)
    _beq_patch = a.pos()
    a.w16(0)
    a.fixups.append((_beq_patch, _beq_patch, "absent_fail", "rel16"))

    # DP8390 Page 0 STOP & configuration
    a.move_b_imm_a0_disp(0x21, 0x00)   # CR     = 0x21 (Page 0, Abort DMA, STOP)
    a.move_b_imm_a0_disp(0x48, 0x0E)   # DCR    = 0x48 (8-bit DMA, normal, 8B FIFO)
    a.move_b_imm_a0_disp(0x00, 0x0A)   # RBCR0  = 0x00
    a.move_b_imm_a0_disp(0x00, 0x0B)   # RBCR1  = 0x00
    a.move_b_imm_a0_disp(0x20, 0x0C)   # RCR    = 0x20 (monitor)
    a.move_b_imm_a0_disp(0x02, 0x0D)   # TCR    = 0x02 (loopback)
    a.move_b_imm_a0_disp(0x46, 0x01)   # PSTART = 0x46
    a.move_b_imm_a0_disp(0x80, 0x02)   # PSTOP  = 0x80
    a.move_b_imm_a0_disp(0x46, 0x03)   # BNRY   = 0x46
    a.move_b_imm_a0_disp(0xFF, 0x07)   # ISR    = 0xFF (Clear all)
    a.move_b_imm_a0_disp(0x00, 0x0F)   # IMR    = 0x00 (Polled)

    # Page 1: Atari OUI MAC 00:00:36:52:00:68 & CURR=0x47
    a.move_b_imm_a0_disp(0x61, 0x00)
    for idx_m, mb in enumerate(MAC_ATARI_ST):
        a.move_b_imm_a0_disp(mb, 0x01 + idx_m)
    a.move_b_imm_a0_disp(0x47, 0x07)

    # Page 0 START + normal TX/RX
    a.move_b_imm_a0_disp(0x22, 0x00)   # CR  = 0x22 (START)
    a.move_b_imm_a0_disp(0x00, 0x0D)   # TCR = 0x00
    a.move_b_imm_a0_disp(0x04, 0x0C)   # RCR = 0x04

    a.label("gem_tx")
    # Load PC-relative pointer to arp_frame (which starts at offset 0 of contiguous DATA!)
    a.lea_pc("data_start", 1)          # lea data_start(pc), a1
    a.lea_disp_an(0x10, 0, 2)          # lea $10(a0), a2 (DP8390 Remote DMA Data Port)

    # Program Remote DMA Write of len(frame) bytes to SRAM 0x4000
    a.move_b_imm_a0_disp(0x40, 0x07)          # ISR = 0x40 (Clear RDC)
    a.move_b_imm_a0_disp(len(frame), 0x0A)    # RBCR0
    a.move_b_imm_a0_disp(0x00, 0x0B)          # RBCR1
    a.move_b_imm_a0_disp(0x00, 0x08)          # RSAR0
    a.move_b_imm_a0_disp(0x40, 0x09)          # RSAR1
    a.move_b_imm_a0_disp(0x12, 0x00)          # CR = 0x12 (Remote Write, START)

    # Stream all frame bytes from (a1)+ into (a2) via real 68k DBRA loop
    a.moveq(len(frame) - 1, 1)         # moveq #(len-1), d1
    a.label("dma_loop")
    a.w16(0x1499)                      # move.b (a1)+, (a2)
    a.dbra(1, "dma_loop")

    # Trigger DP8390 Transmit from page 0x40 (or STOP 0x21 when mutated)
    a.move_b_imm_a0_disp(0x40, 0x04)          # TPSR = 0x40
    a.move_b_imm_a0_disp(len(frame), 0x05)    # TBCR0
    a.move_b_imm_a0_disp(0x00, 0x06)          # TBCR1
    a.move_b_imm_a0_disp(tx_cmd, 0x00)        # CR = TXP|START (or STOP)

    # Poll ISR ($07(a0)) for PTX (bit 1 = 0x02), rejecting 0xFF floating bus
    a.move_w_imm_d(0x0100, 2)
    a.label("poll_ptx")
    a.w16(0x1028)                      # move.b $07(a0), d0
    a.w16(0x0007)
    a.w16(0x0C00)                      # cmpi.b #$ff, d0
    a.w16(0x00FF)
    a.bcc_s(7, "absent_fail")          # beq.s absent_fail
    a.w16(0x0800)                      # btst #1, d0
    a.w16(0x0001)
    a.bcc_s(6, "tx_ok")                # bne.s tx_ok
    a.dbra(2, "poll_ptx")

    # Timeout / mutated TX
    a.moveq(0, 0)                      # moveq #0, d0
    a.w16(0x4CDF)                      # movem.l (a7)+, d1-d2/a1-a2
    a.w16(0x0606)
    a.w16(0x4E75)                      # rts

    a.label("tx_ok")
    a.move_b_imm_a0_disp(0x02, 0x07)   # ACK PTX
    a.moveq(len(frame), 0)             # moveq #len, d0
    a.w16(0x4CDF)
    a.w16(0x0606)
    a.w16(0x4E75)                      # rts

    a.label("absent_fail")
    a.moveq(-1, 0)                     # moveq #-1, d0
    a.w16(0x4CDF)
    a.w16(0x0606)
    a.w16(0x4E75)                      # rts

    # Mark exact end of TEXT = start of contiguous DATA in GEMDOS memory image
    a.label("data_start")
    text_bytes = a.finalize()

    dri_syms = [
        ("gem_init", 0xA200, a.labels["gem_init"]),  # defined | global | text
        ("gem_tx", 0xA200, a.labels["gem_tx"]),      # defined | global | text
        ("arp_frm", 0xA400, 0),                      # defined | global | data
    ]
    raw = _pack_gemdos_prg(text_bytes, data_bytes=frame, bss_len=0, dri_symbols=dri_syms)
    if not _looks_like_gemdos_prg(raw):
        raise RuntimeError("Packaged Atari ST GEMDOS .PRG failed 0x601A validation")
    return raw


def _extract_source_for_gem(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], Optional[LiftResult], str, str, str]:
    """Return (LoadedDriver_or_None, LiftResult_or_None, src_arch, drv_name, c_source)."""
    if isinstance(source, LoadedDriver):
        c_src = ""
        lifted: Optional[LiftResult] = None
        if source.arch == "x86_64":
            lifted = lift_x64_driver(source, strict=False)
            c_src = lifted.c_source
        elif source.arch == "arm64":
            lifted = lift_arm64_driver(source, strict=False)
            c_src = lifted.c_source
        elif source.arch == "x86_16":
            lifted = lift_x86_16_driver(source, strict=False)
            c_src = lifted.c_source
        elif source.arch == "m68k":
            lifted = lift_m68k_driver(source, strict=False)
            c_src = lifted.c_source
        elif source.arch == "mips_le":
            lifted = lift_mips_driver(_ensure_ecoff_pdata(source), strict=False)
            c_src = lifted.c_source
        elif source.arch == "alpha_le":
            lifted = lift_alpha_driver(_ensure_ecoff_pdata(source), strict=False)
            c_src = lifted.c_source
        else:
            c_src = f"/* Portable C placeholder for {source.name} ({source.arch}) */\n"
        return source, lifted, source.arch, source.name, c_src

    raw_drv = getattr(source, "raw_driver", None)
    drv = raw_drv if isinstance(raw_drv, LoadedDriver) else None
    return drv, source, source.arch, source.driver_name, source.c_source


def _build_pc_gem_structural_wrapper_8086(dev_label: str, reason: str) -> bytes:
    """Emit a strict CPU 8086 PC GEM DOS .SYS structural wrapper with GEMVDI signature."""
    dname = re.sub(r"[^A-Z0-9$]", "", dev_label.upper())[:7].ljust(7, "$") + " "
    note = f"JANUS-GEM-8086|{reason[:96]}".replace("'", "")
    asm = f"""CPU 8086
BITS 16
ORG 0

dev_header:
    dd 0xFFFFFFFF
    dw 0x8000
    dw Strategy
    dw Interrupt
    db '{dname}'

gem_vdi_sig:
    db 'GEMVDI'
    dw 0x0100

req_off: dw 0
req_seg: dw 0

Strategy:
    mov [cs:req_off], bx
    mov [cs:req_seg], es
    retf

Interrupt:
    push bx
    push dx
    push ds
    push es
    push cs
    pop ds
    mov ax, 0x0100
    mov dx, [req_seg]
    test dx, dx
    jz .done
    mov es, dx
    mov bx, [req_off]
    mov [es:bx + 3], ax
.done:
    pop es
    pop ds
    pop dx
    pop bx
    retf

meta_note:
    db '{note}', 0
"""
    return _assemble_nasm_8086(asm)


def build_gem_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "gem_pc_8086",
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> GemAudit:
    """Build a Digital Research GEM (1985) target: `gem_pc_8086` (DOS .SYS) or `gem_atari_68k` (GEMDOS .PRG)."""
    if target not in ("gem_pc_8086", "gem_atari_68k"):
        raise ValueError(f"Unsupported GEM target {target!r}; expected 'gem_pc_8086' or 'gem_atari_68k'")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, lifted, src_arch, drv_name, c_source = _extract_source_for_gem(source)
    stem = f"{_sanitize_ident(drv_name)}_{target}"
    m68k_cc = bool(shutil.which("m68k-elf-gcc"))
    errors: List[str] = []

    if target == "gem_pc_8086":
        if drv is not None and drv.arch in ("x86_64", "arm64"):
            # Delegate directly to ibm5150_reversible so Win10/11 drivers genuinely recompile to CPU 8086!
            ibm_audit = build_ibm5150_target(drv, target="ibm5150_dos_sys", out_dir=od, opt_level=opt_level)
            errors.extend(ibm_audit.errors)
            note = (
                f"Natively recompiled {src_arch} PE32+ driver into strict CPU 8086 PC GEM / MS-DOS .SYS "
                f"via ibm5150_reversible ({ibm_audit.size_bytes} bytes; ready for PC GEM / DOS / QEMU)."
                if ibm_audit.native_8088_recompiled
                else f"PC GEM CPU 8086 wrapper + portable C emitted ({ibm_audit.activation_note})."
            )
            return GemAudit(
                path=ibm_audit.path,
                target=target,
                source_arch=src_arch,
                format="DOS_SYS",
                size_bytes=ibm_audit.size_bytes,
                sha256=ibm_audit.sha256,
                cpu_8086_strict=ibm_audit.cpu_8086_strict,
                native_8088_recompiled=ibm_audit.native_8088_recompiled,
                m68k_native_cc_present=m68k_cc,
                c_source_path=ibm_audit.c_source_path,
                activation_note=note,
                valid=ibm_audit.valid,
                errors=errors,
            )

        # Other ISAs: emit valid CPU 8086 PC GEM wrapper + portable lifted C
        c_path = od / f"{stem}.c"
        wrapped_c = (
            _build_portable_driver_wrapper_c(lifted, "PC GEM 8086 (1985)", "janus_pc_gem_entry")
            if lifted is not None
            else c_source
        )
        c_path.write_text(wrapped_c, encoding="utf-8")
        sys_path = od / f"{stem}.sys"
        raw_sys = _build_pc_gem_structural_wrapper_8086("GEMVDI$", f"portable wrapper for {src_arch}")
        sys_path.write_bytes(raw_sys)
        if not _looks_like_dos_sys(raw_sys):
            errors.append("PC GEM 8086 DOS .SYS DEVHEADER validation failed")
        return GemAudit(
            path=str(sys_path),
            target=target,
            source_arch=src_arch,
            format="DOS_SYS",
            size_bytes=len(raw_sys),
            sha256=hashlib.sha256(raw_sys).hexdigest(),
            cpu_8086_strict=True,
            native_8088_recompiled=False,
            m68k_native_cc_present=m68k_cc,
            c_source_path=str(c_path),
            activation_note=(
                f"Strict CPU 8086 PC GEM DOS .SYS wrapper (GEMVDI$ ) + portable lifted C emitted for {src_arch} "
                "(direct Win10/11 x86_64/arm64 inputs recompile natively via ibm5150_reversible)."
            ),
            valid=(len(errors) == 0),
            errors=errors,
        )

    # target == "gem_atari_68k"
    c_path = od / f"{stem}.c"
    wrapped_c = (
        _build_portable_driver_wrapper_c(lifted, "Atari ST GEMDOS 68k (1985)", "janus_atari_gem_entry")
        if lifted is not None
        else c_source
    )
    c_path.write_text(wrapped_c, encoding="utf-8")
    prg_path = od / f"{stem}.prg"

    # Build authentic 0x601A Atari ST GEMDOS .PRG stub invoking TRAP #2 + DRI symbol table
    a = _Asm68k()
    a.label("gem_main")
    a.moveq(0x73, 0)       # VDI opcode
    a.w16(0x4E42)          # TRAP #2 (GEM AES/VDI)
    a.moveq(0, 0)          # D0 = 0 (E_OK)
    a.w16(0x4E75)          # RTS
    stub_text = a.finalize()
    meta_data = f"JANUS-ATARI-GEMDOS-68K|{drv_name}|{src_arch}\x00".encode("ascii", errors="replace")
    raw_prg = _pack_gemdos_prg(
        stub_text,
        data_bytes=meta_data,
        bss_len=0,
        dri_symbols=[("gem_main", 0xA200, 0), ("gem_meta", 0xA400, 0)],
    )
    prg_path.write_bytes(raw_prg)

    if not _looks_like_gemdos_prg(raw_prg):
        errors.append("Atari ST GEMDOS .PRG (0x601A) header validation failed")
    else:
        try:
            reloaded = load_driver_bytes(raw_prg, name=stem, source_path=str(prg_path))
            if reloaded.fmt != "GEMDOS_PRG" or reloaded.arch != "m68k":
                errors.append(f"Unexpected GEMDOS reload: fmt={reloaded.fmt!r} arch={reloaded.arch!r}")
        except Exception as exc:
            errors.append(f"formats.load_driver_bytes failed on GEMDOS .PRG: {exc}")

    cc_note = (
        "m68k-elf-gcc detected on PATH"
        if m68k_cc
        else "m68k-elf-gcc not installed on host PATH; emitted authentic 0x601A GEMDOS .PRG stub + portable lifted C"
    )
    return GemAudit(
        path=str(prg_path),
        target=target,
        source_arch=src_arch,
        format="GEMDOS_PRG",
        size_bytes=len(raw_prg),
        sha256=hashlib.sha256(raw_prg).hexdigest(),
        cpu_8086_strict=False,
        native_8088_recompiled=False,
        m68k_native_cc_present=m68k_cc,
        c_source_path=str(c_path),
        activation_note=f"Atari ST GEMDOS 0x601A .PRG ({len(raw_prg)} bytes) + portable C at {c_path.name} ({cc_note}).",
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 5. Live Native Apple Silicon ARM64 DP8390 MMIO Execution Harness
# ============================================================================

_DP8390_MMIO_MODEL_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct dp8390_mmio_hw {
    uint32_t mmio_base;
    int      attached;
    uint8_t  cr;
    uint8_t  pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6];
    uint8_t  mar[8];
    uint8_t  sram[65536];

    uint32_t mmio_reads;
    uint32_t mmio_writes;
    uint32_t rdma_writes;
    uint32_t tx_count;
    uint8_t  tx_frame[2048];
    uint32_t tx_len;
} dp8390_mmio_hw_t;

static void dp8390_init(dp8390_mmio_hw_t *hw, uint32_t mmio_base, int attached) {
    memset(hw, 0, sizeof(*hw));
    hw->mmio_base = mmio_base;
    hw->attached = attached;
    hw->cr = 0x21u;
    hw->isr = 0x80u;
}

static uint32_t dp8390_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {
    (void)width;
    dp8390_mmio_hw_t *hw = (dp8390_mmio_hw_t *)bus->user_ctx;
    hw->mmio_reads++;
    if (!hw->attached) return 0xFFu;
    uint32_t off = addr - hw->mmio_base;
    if (off >= 0x20u) return 0xFFu;
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1Fu) { hw->isr |= 0x80u; return 0xFFu; }
    if (off >= 0x10u && off < 0x18u) {
        uint8_t v = hw->sram[hw->rsar & 0xFFFFu];
        hw->rsar += 1u;
        if (hw->rbcr > 0u) hw->rbcr--;
        if (hw->rbcr == 0u) hw->isr |= 0x40u;
        return v;
    }
    if (off == 0x00u) return hw->cr;
    if (page == 0) {
        switch (off) {
            case 0x03u: return hw->bnry;
            case 0x04u: return 0x01u;
            case 0x07u: return hw->isr;
            case 0x08u: return (uint8_t)(hw->rsar & 0xFFu);
            case 0x09u: return (uint8_t)(hw->rsar >> 8);
            case 0x0Cu: return 0x01u;
            default:    return 0u;
        }
    } else if (page == 1) {
        if (off >= 0x01u && off <= 0x06u) return hw->par[off - 1u];
        if (off == 0x07u) return hw->curr;
        if (off >= 0x08u && off <= 0x0Fu) return hw->mar[off - 8u];
    } else if (page == 2) {
        switch (off) {
            case 0x01u: return hw->pstart;
            case 0x02u: return hw->pstop;
            case 0x0Cu: return hw->rcr;
            case 0x0Du: return hw->tcr;
            case 0x0Eu: return hw->dcr;
            case 0x0Fu: return hw->imr;
            default:    return 0u;
        }
    }
    return 0u;
}

static void dp8390_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {
    (void)width;
    dp8390_mmio_hw_t *hw = (dp8390_mmio_hw_t *)bus->user_ctx;
    hw->mmio_writes++;
    if (!hw->attached) return;
    uint32_t off = addr - hw->mmio_base;
    if (off >= 0x20u) return;
    int page = (hw->cr >> 6) & 3;
    uint8_t v = (uint8_t)(val & 0xFFu);

    if (off == 0x1Fu) { hw->isr |= 0x80u; return; }
    if (off >= 0x10u && off < 0x18u) {
        hw->rdma_writes++;
        hw->sram[hw->rsar & 0xFFFFu] = v;
        hw->rsar += 1u;
        if (hw->rbcr > 0u) hw->rbcr--;
        if (hw->rbcr == 0u) hw->isr |= 0x40u;
        return;
    }
    if (off == 0x00u) {
        hw->cr = v;
        if (v & 0x01u) hw->isr |= 0x80u;
        if (v & 0x02u) hw->isr &= (uint8_t)~0x80u;
        if (v & 0x04u) {
            uint32_t start_addr = ((uint32_t)hw->tpsr) << 8;
            uint32_t len = hw->tbcr;
            if (len > sizeof(hw->tx_frame)) len = (uint32_t)sizeof(hw->tx_frame);
            if (len > 0u && start_addr + len <= sizeof(hw->sram)) {
                memcpy(hw->tx_frame, &hw->sram[start_addr], len);
                hw->tx_len = len;
                hw->tx_count++;
            }
            hw->cr &= (uint8_t)~0x04u;
            hw->isr |= 0x02u; /* PTX */
        }
        return;
    }
    if (page == 0) {
        switch (off) {
            case 0x01u: hw->pstart = v; break;
            case 0x02u: hw->pstop  = v; break;
            case 0x03u: hw->bnry   = v; break;
            case 0x04u: hw->tpsr   = v; break;
            case 0x05u: hw->tbcr   = (uint16_t)((hw->tbcr & 0xFF00u) | v); break;
            case 0x06u: hw->tbcr   = (uint16_t)((hw->tbcr & 0x00FFu) | ((uint16_t)v << 8)); break;
            case 0x07u: hw->isr   &= (uint8_t)~v; break;
            case 0x08u: hw->rsar   = (uint16_t)((hw->rsar & 0xFF00u) | v); break;
            case 0x09u: hw->rsar   = (uint16_t)((hw->rsar & 0x00FFu) | ((uint16_t)v << 8)); break;
            case 0x0Au: hw->rbcr   = (uint16_t)((hw->rbcr & 0xFF00u) | v); break;
            case 0x0Bu: hw->rbcr   = (uint16_t)((hw->rbcr & 0x00FFu) | ((uint16_t)v << 8)); break;
            case 0x0Cu: hw->rcr    = v; break;
            case 0x0Du: hw->tcr    = v; break;
            case 0x0Eu: hw->dcr    = v; break;
            case 0x0Fu: hw->imr    = v; break;
            default: break;
        }
    } else if (page == 1) {
        if (off >= 0x01u && off <= 0x06u) hw->par[off - 1u] = v;
        else if (off == 0x07u) hw->curr = v;
        else if (off >= 0x08u && off <= 0x0Fu) hw->mar[off - 8u] = v;
    }
}
"""


def _run_lifted_mmio_arm64(
    lift: LiftResult,
    *,
    attach_nic: bool,
    expected_sentinel: bytes,
) -> Dict[str, Any]:
    """Compile a lifted MIPS, Alpha, or M68k DP8390 driver natively for Apple Silicon ARM64 and run it."""
    pfx = lift.prefix
    upfx = pfx.upper()
    arch = lift.arch

    if arch == "mips_le":
        cpu_decl = "janus_mips_cpu_t cpu;"
        cpu_init = f"""
    cpu.gpr[29] = 0x0080F000ull; /* $sp */
    cpu.gpr[4]  = 0x{DP8390_MMIO_BASE:08x}ull; /* $a0 = DP8390 MMIO base */
"""
        ret_expr = "(int32_t)(uint32_t)cpu.gpr[2]"
        trap_hook_decl = ""
        trap_hook_bind = ""
        trap_json = r'\"trap2_count\":0,\"trap2_d0\":0'
    elif arch == "alpha_le":
        cpu_decl = "janus_alpha_cpu_t cpu;"
        cpu_init = f"""
    cpu.r[30] = 0x0080F000ull; /* $sp */
    cpu.r[16] = 0x{DP8390_MMIO_BASE:08x}ull; /* $a0 = DP8390 MMIO base */
"""
        ret_expr = "(int32_t)(uint32_t)cpu.r[0]"
        trap_hook_decl = ""
        trap_hook_bind = ""
        trap_json = r'\"trap2_count\":0,\"trap2_d0\":0'
    elif arch == "m68k":
        cpu_decl = "janus_m68k_cpu_t cpu;"
        cpu_init = f"""
    cpu.a[7] = 0x0080F000u; /* A7 = SP */
    cpu.a[0] = 0x{DP8390_MMIO_BASE:08x}u; /* A0 = DP8390 MMIO base */
"""
        ret_expr = "(int32_t)cpu.d[0]"
        trap_hook_decl = """
static uint32_t g_trap2_count = 0u;
static uint32_t g_trap2_d0 = 0u;
static void gem_on_trap(janus_m68k_cpu_t *c, uint16_t op) {
    if (op == 0x4E42u) {
        g_trap2_count++;
        g_trap2_d0 = c->d[0];
        c->d[0] = 0u; /* GEM VDI/AES success */
    }
}
"""
        trap_hook_bind = "    cpu.on_trap = gem_on_trap;\n"
        trap_json = r'\"trap2_count\":%u,\"trap2_d0\":%u'
    else:
        raise ValueError(f"_run_lifted_mmio_arm64 supports mips_le/alpha_le/m68k, got {arch}")

    trap_fmt_args = ", g_trap2_count, g_trap2_d0" if arch == "m68k" else ""
    main_c = f"""{lift.c_source}

{_DP8390_MMIO_MODEL_C}
{trap_hook_decl}

static uint8_t g_img_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_stack_ram[0x10000];

int main(void) {{
    memcpy(g_img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));

    dp8390_mmio_hw_t hw;
    dp8390_init(&hw, 0x{DP8390_MMIO_BASE:08x}u, {1 if attach_nic else 0});

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &hw;
    bus.mmio_read = dp8390_mmio_read;
    bus.mmio_write = dp8390_mmio_write;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x00800000u, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{DP8390_MMIO_BASE:08x}u, 0x1000u, (uint8_t *)0, JANUS_MEM_MMIO);

    {cpu_decl}
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
{trap_hook_bind}{cpu_init}
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    int32_t gret = {ret_expr};
    printf("{{\\"guest_ret\\":%d,\\"blocks_executed\\":%llu,\\"mmio_reads\\":%u,\\"mmio_writes\\":%u,"
           "\\"rdma_writes\\":%u,\\"tx_count\\":%u,\\"tx_len\\":%u,\\"fault_count\\":%u,"
           "\\"trap_count\\":%u,\\"halted\\":%d,{trap_json},\\"tx_hex\\":\\"",
           (int)gret, (unsigned long long)cpu.block_count,
           hw.mmio_reads, hw.mmio_writes, hw.rdma_writes, hw.tx_count, hw.tx_len,
           bus.fault_count, bus.trap_count, cpu.halted{trap_fmt_args});
    for (uint32_t i = 0; i < hw.tx_len; ++i) {{
        printf("%02x", hw.tx_frame[i]);
    }}
    printf("\\"}}\\n");
    return 0;
}}
"""
    clang = _find_host_clang()
    with tempfile.TemporaryDirectory(prefix=f"janus_live_{arch}_") as td:
        p = Path(td)
        c_path = p / "harness.c"
        bin_path = p / "harness_arm64"
        c_path.write_text(main_c, encoding="utf-8")
        p1 = subprocess.run(
            [
                clang,
                "-arch", "arm64",
                "-O2",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                str(c_path),
                "-o", str(bin_path),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"Native ARM64 harness compile failed ({arch}):\n{p1.stderr}")
        p2 = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=15)
        if p2.returncode != 0:
            raise RuntimeError(f"Native ARM64 harness execution failed ({arch}, rc={p2.returncode}):\n{p2.stderr}")
        metrics = json.loads(p2.stdout.strip())

    tx_bytes = bytes.fromhex(metrics.get("tx_hex", ""))
    ethertype = struct.unpack_from(">H", tx_bytes, 12)[0] if len(tx_bytes) >= 14 else 0
    metrics["ethertype_arp"] = (ethertype == 0x0806)
    metrics["sentinel_found"] = (expected_sentinel in tx_bytes)
    metrics["expected_sentinel"] = expected_sentinel.decode("ascii", errors="replace")
    metrics["src_mac"] = ":".join(f"{b:02x}" for b in tx_bytes[6:12]) if len(tx_bytes) >= 12 else ""
    metrics["attach_nic"] = attach_nic
    return metrics


# ============================================================================
# 6. End-to-End Verifier (`verify_dec_and_gem`)
# ============================================================================

def verify_dec_and_gem() -> Dict[str, Any]:
    """Prove all 4 DEC & Digital Research GEM platforms end-to-end under JANUS_NO_ROSETTA=1."""
    with tempfile.TemporaryDirectory(prefix="janus_dec_gem_verify_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # 1. DEC ULTRIX MIPS ECOFF (0x0162)
        # ------------------------------------------------------------------
        ultrix_raw = build_dec_ultrix_mips_ne2000_ecoff(mutate_break_io=False)
        ultrix_drv = _ensure_ecoff_pdata(load_driver_bytes(ultrix_raw, name="dec_ultrix_ne2k"))
        ultrix_lift = lift_mips_driver(ultrix_drv, strict=True)

        ultrix_live = _run_lifted_mmio_arm64(
            ultrix_lift, attach_nic=True, expected_sentinel=SENTINEL_DEC_ULTRIX_MIPS
        )
        ultrix_absent = _run_lifted_mmio_arm64(
            ultrix_lift, attach_nic=False, expected_sentinel=SENTINEL_DEC_ULTRIX_MIPS
        )

        ultrix_mut_raw = build_dec_ultrix_mips_ne2000_ecoff(mutate_break_io=True)
        ultrix_mut_drv = _ensure_ecoff_pdata(load_driver_bytes(ultrix_mut_raw, name="dec_ultrix_ne2k_mut"))
        ultrix_mut_lift = lift_mips_driver(ultrix_mut_drv, strict=True)
        ultrix_mut = _run_lifted_mmio_arm64(
            ultrix_mut_lift, attach_nic=True, expected_sentinel=SENTINEL_DEC_ULTRIX_MIPS
        )

        # Forward conversion of ULTRIX MIPS -> Win11 ARM64 & Linux ARM64
        ultrix_to_win11 = build_native_sys(ultrix_lift, out_dir=od / "ultrix_fwd", target_arch="arm64")
        ultrix_to_linux = build_linux_ko_shim(
            ultrix_lift, framework="network", out_dir=od / "ultrix_fwd", target_arch="linux_arm64"
        )

        # Reverse conversion of x86_64 AND ARM64 Win11 drivers -> DEC ULTRIX MIPS ECOFF (0x0162)
        win11_x64_raw = build_win11_x64_ne2000_sys(mutate_break_io=False)
        win11_x64_drv = load_driver_bytes(win11_x64_raw, name="win11_x64_ne2k")
        win11_x64_lift = lift_x64_driver(win11_x64_drv, strict=True)
        x64_to_ultrix = build_dec_ecoff_target(
            win11_x64_lift, target="dec_ultrix_mips", out_dir=od / "rev_ultrix_x64"
        )

        win11_a64_raw = build_win11_arm64_ne2000_sys(mutate_break_io=False)
        win11_a64_drv = load_driver_bytes(win11_a64_raw, name="win11_arm64_ne2k")
        win11_a64_lift = lift_arm64_driver(win11_a64_drv, strict=True)
        a64_to_ultrix = build_dec_ecoff_target(
            win11_a64_lift, target="dec_ultrix_mips", out_dir=od / "rev_ultrix_a64"
        )

        ultrix_ok = (
            ultrix_drv.fmt == "ECOFF"
            and ultrix_drv.arch == "mips_le"
            and struct.unpack_from("<H", ultrix_raw, 0)[0] == ECOFF_MAGIC_MIPS_LE
            and ultrix_lift.block_count > 0
            and ultrix_lift.insn_count > 0
            and len(ultrix_lift.unsupported) == 0
            and ultrix_live["tx_count"] == 1
            and ultrix_live["ethertype_arp"]
            and ultrix_live["sentinel_found"]
            and ultrix_live["fault_count"] == 0
            and ultrix_live["guest_ret"] == ultrix_live["tx_len"]
            and ultrix_absent["tx_count"] == 0
            and ultrix_absent["guest_ret"] == -1
            and ultrix_mut["tx_count"] == 0
            and ultrix_to_win11.valid
            and ultrix_to_win11.hvci_wx_clean
            and ultrix_to_linux.valid
            and ultrix_to_linux.wx_clean
            and x64_to_ultrix.valid
            and x64_to_ultrix.native_cc_compiled
            and x64_to_ultrix.magic == ECOFF_MAGIC_MIPS_LE
            and a64_to_ultrix.valid
            and a64_to_ultrix.native_cc_compiled
            and a64_to_ultrix.magic == ECOFF_MAGIC_MIPS_LE
        )

        # ------------------------------------------------------------------
        # 2. DEC Tru64 Alpha ECOFF (0x0183)
        # ------------------------------------------------------------------
        alpha_raw = build_dec_tru64_alpha_ne2000_ecoff(mutate_break_io=False)
        alpha_drv = _ensure_ecoff_pdata(load_driver_bytes(alpha_raw, name="dec_tru64_alpha_ne2k"))
        alpha_lift = lift_alpha_driver(alpha_drv, strict=True)

        alpha_live = _run_lifted_mmio_arm64(
            alpha_lift, attach_nic=True, expected_sentinel=SENTINEL_DEC_TRU64_ALPHA
        )
        alpha_absent = _run_lifted_mmio_arm64(
            alpha_lift, attach_nic=False, expected_sentinel=SENTINEL_DEC_TRU64_ALPHA
        )

        alpha_mut_raw = build_dec_tru64_alpha_ne2000_ecoff(mutate_break_io=True)
        alpha_mut_drv = _ensure_ecoff_pdata(load_driver_bytes(alpha_mut_raw, name="dec_tru64_alpha_ne2k_mut"))
        alpha_mut_lift = lift_alpha_driver(alpha_mut_drv, strict=True)
        alpha_mut = _run_lifted_mmio_arm64(
            alpha_mut_lift, attach_nic=True, expected_sentinel=SENTINEL_DEC_TRU64_ALPHA
        )

        # Forward conversion of Tru64 Alpha -> Win11 ARM64 & Linux ARM64
        alpha_to_win11 = build_native_sys(alpha_lift, out_dir=od / "alpha_fwd", target_arch="arm64")
        alpha_to_linux = build_linux_ko_shim(
            alpha_lift, framework="network", out_dir=od / "alpha_fwd", target_arch="linux_arm64"
        )
        # Reverse envelope check for dec_tru64_alpha
        x64_to_alpha = build_dec_ecoff_target(
            win11_x64_lift, target="dec_tru64_alpha", out_dir=od / "rev_alpha"
        )

        alpha_ok = (
            alpha_drv.fmt == "ECOFF"
            and alpha_drv.arch == "alpha_le"
            and struct.unpack_from("<H", alpha_raw, 0)[0] == ECOFF_MAGIC_ALPHA_LE
            and alpha_lift.block_count > 0
            and alpha_lift.insn_count >= 40
            and len(alpha_lift.unsupported) == 0
            and alpha_live["tx_count"] == 1
            and alpha_live["ethertype_arp"]
            and alpha_live["sentinel_found"]
            and alpha_live["fault_count"] == 0
            and alpha_live["guest_ret"] == alpha_live["tx_len"]
            and alpha_absent["tx_count"] == 0
            and alpha_absent["guest_ret"] == -1
            and alpha_mut["tx_count"] == 0
            and alpha_to_win11.valid
            and alpha_to_win11.hvci_wx_clean
            and alpha_to_linux.valid
            and alpha_to_linux.wx_clean
            and x64_to_alpha.valid
            and x64_to_alpha.magic == ECOFF_MAGIC_ALPHA_LE
            and (x64_to_alpha.native_cc_compiled is False)
        )

        # ------------------------------------------------------------------
        # 3. Digital Research PC GEM 8086 (DOS_SYS + GEMVDI)
        # ------------------------------------------------------------------
        gem_pc_raw = build_gem_pc_8086_vdi_driver(mutate_break_io=False)
        gem_pc_mut_raw = build_gem_pc_8086_vdi_driver(mutate_break_io=True)

        gem_pc_qemu_live = run_ibm5150_real_mode_qemu(
            gem_pc_raw, is_option_rom=False, attach_nic=True, expected_sentinel=SENTINEL_PC_GEM_8086
        )
        gem_pc_qemu_absent = run_ibm5150_real_mode_qemu(
            gem_pc_raw, is_option_rom=False, attach_nic=False, expected_sentinel=SENTINEL_PC_GEM_8086
        )
        gem_pc_qemu_mut = run_ibm5150_real_mode_qemu(
            gem_pc_mut_raw, is_option_rom=False, attach_nic=True, expected_sentinel=SENTINEL_PC_GEM_8086
        )

        gem_pc_drv = load_driver_bytes(gem_pc_raw, name="gem_pc_8086_vdi")
        gem_pc_lift = lift_x86_16_driver(gem_pc_drv, strict=True)
        gem_pc_to_win11 = build_native_sys(gem_pc_lift, out_dir=od / "gem_pc_fwd", target_arch="arm64")
        gem_pc_to_macos = build_macos_driver_artifact(
            gem_pc_lift, out_dir=od / "gem_pc_fwd", target="macos_arm64"
        )
        gem_pc_to_linux = build_linux_ko_shim(
            gem_pc_lift, framework="network", out_dir=od / "gem_pc_fwd", target_arch="linux_arm64"
        )

        # Reverse: Win11 x64 PE32+ -> gem_pc_8086 (CPU 8086 DOS .SYS) -> Live QEMU PCAP
        win11_to_gem_pc = build_gem_target(win11_x64_drv, target="gem_pc_8086", out_dir=od / "rev_gem_pc")
        win11_to_gem_pc_qemu = run_ibm5150_real_mode_qemu(
            Path(win11_to_gem_pc.path).read_bytes(),
            is_option_rom=False,
            attach_nic=True,
            expected_sentinel=SENTINEL_WIN11_X64,
        )

        gem_pc_ok = (
            gem_pc_drv.fmt == "DOS_SYS"
            and gem_pc_drv.arch == "x86_16"
            and gem_pc_drv.ddb_name == "GEMVDI$"
            and b"GEMVDI" in gem_pc_raw
            and len(gem_pc_lift.unsupported) == 0
            and gem_pc_qemu_live["boot_ok"]
            and gem_pc_qemu_live["sentinel_found"]
            and gem_pc_qemu_live["arp_frame_count"] >= 1
            and DEFAULT_MAC_STR in gem_pc_qemu_live["src_macs"]
            and gem_pc_qemu_absent["boot_ok"]
            and gem_pc_qemu_absent["arp_frame_count"] == 0
            and gem_pc_qemu_mut["boot_ok"]
            and gem_pc_qemu_mut["arp_frame_count"] == 0
            and gem_pc_to_win11.valid
            and gem_pc_to_win11.hvci_wx_clean
            and gem_pc_to_macos.valid
            and gem_pc_to_macos.wx_clean
            and gem_pc_to_linux.valid
            and gem_pc_to_linux.wx_clean
            and win11_to_gem_pc.valid
            and win11_to_gem_pc.cpu_8086_strict
            and win11_to_gem_pc_qemu["boot_ok"]
            and win11_to_gem_pc_qemu["sentinel_found"]
        )

        # ------------------------------------------------------------------
        # 4. Digital Research Atari ST GEMDOS 68k (0x601A .PRG)
        # ------------------------------------------------------------------
        atari_raw = build_gem_atari_68k_prg_driver(mutate_break_io=False)
        atari_drv = load_driver_bytes(atari_raw, name="atari_st_gem_68k")
        atari_lift = lift_m68k_driver(atari_drv, strict=True)

        atari_live = _run_lifted_mmio_arm64(
            atari_lift, attach_nic=True, expected_sentinel=SENTINEL_ATARI_GEM_68K
        )
        atari_absent = _run_lifted_mmio_arm64(
            atari_lift, attach_nic=False, expected_sentinel=SENTINEL_ATARI_GEM_68K
        )

        atari_mut_raw = build_gem_atari_68k_prg_driver(mutate_break_io=True)
        atari_mut_drv = load_driver_bytes(atari_mut_raw, name="atari_st_gem_68k_mut")
        atari_mut_lift = lift_m68k_driver(atari_mut_drv, strict=True)
        atari_mut = _run_lifted_mmio_arm64(
            atari_mut_lift, attach_nic=True, expected_sentinel=SENTINEL_ATARI_GEM_68K
        )

        # Forward conversion of Atari ST GEMDOS 68k -> Win11 ARM64, Linux ARM64, macOS ARM64
        atari_to_win11 = build_native_sys(atari_lift, out_dir=od / "atari_fwd", target_arch="arm64")
        atari_to_linux = build_linux_ko_shim(
            atari_lift, framework="network", out_dir=od / "atari_fwd", target_arch="linux_arm64"
        )
        atari_to_macos = build_macos_driver_artifact(
            atari_lift, out_dir=od / "atari_fwd", target="macos_arm64"
        )
        # Reverse GEM Atari ST 68k envelope check
        win11_to_atari = build_gem_target(win11_x64_lift, target="gem_atari_68k", out_dir=od / "rev_atari")

        atari_ok = (
            atari_drv.fmt == "GEMDOS_PRG"
            and atari_drv.arch == "m68k"
            and struct.unpack_from(">H", atari_raw, 0)[0] == GEMDOS_PRG_MAGIC
            and "gem_init" in atari_drv.exports
            and "arp_frm" in atari_drv.exports
            and atari_lift.block_count > 0
            and atari_lift.insn_count > 0
            and len(atari_lift.unsupported) == 0
            and atari_live["tx_count"] == 1
            and atari_live["ethertype_arp"]
            and atari_live["sentinel_found"]
            and atari_live["trap2_count"] == 1
            and atari_live["trap2_d0"] == 0x73
            and atari_live["fault_count"] == 0
            and atari_live["guest_ret"] == atari_live["tx_len"]
            and atari_absent["tx_count"] == 0
            and atari_absent["trap2_count"] == 1
            and atari_absent["guest_ret"] == -1
            and atari_mut["tx_count"] == 0
            and atari_mut["trap2_count"] == 1
            and atari_to_win11.valid
            and atari_to_win11.hvci_wx_clean
            and atari_to_linux.valid
            and atari_to_linux.wx_clean
            and atari_to_macos.valid
            and atari_to_macos.wx_clean
            and win11_to_atari.valid
            and win11_to_atari.format == "GEMDOS_PRG"
        )

        return {
            "all_passed": bool(ultrix_ok and alpha_ok and gem_pc_ok and atari_ok),
            "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
            "dec_ultrix_mips": {
                "passed": ultrix_ok,
                "ecoff_size": len(ultrix_raw),
                "fmt": ultrix_drv.fmt,
                "arch": ultrix_drv.arch,
                "blocks_lifted": ultrix_lift.block_count,
                "insns_lifted": ultrix_lift.insn_count,
                "unsupported": len(ultrix_lift.unsupported),
                "live_arm64": ultrix_live,
                "absent_nic": ultrix_absent,
                "mutation_break_io": ultrix_mut,
                "fwd_win11_arm64_valid": ultrix_to_win11.valid and ultrix_to_win11.hvci_wx_clean,
                "fwd_linux_arm64_valid": ultrix_to_linux.valid and ultrix_to_linux.wx_clean,
                "rev_x64_to_ultrix_size": x64_to_ultrix.size_bytes,
                "rev_x64_to_ultrix_native_cc": x64_to_ultrix.native_cc_compiled,
                "rev_arm64_to_ultrix_size": a64_to_ultrix.size_bytes,
                "rev_arm64_to_ultrix_native_cc": a64_to_ultrix.native_cc_compiled,
            },
            "dec_tru64_alpha": {
                "passed": alpha_ok,
                "ecoff_size": len(alpha_raw),
                "fmt": alpha_drv.fmt,
                "arch": alpha_drv.arch,
                "blocks_lifted": alpha_lift.block_count,
                "insns_lifted": alpha_lift.insn_count,
                "unsupported": len(alpha_lift.unsupported),
                "live_arm64": alpha_live,
                "absent_nic": alpha_absent,
                "mutation_break_io": alpha_mut,
                "fwd_win11_arm64_valid": alpha_to_win11.valid and alpha_to_win11.hvci_wx_clean,
                "fwd_linux_arm64_valid": alpha_to_linux.valid and alpha_to_linux.wx_clean,
                "rev_alpha_envelope_valid": x64_to_alpha.valid,
                "rev_alpha_native_cc": x64_to_alpha.native_cc_compiled,
            },
            "gem_pc_8086": {
                "passed": gem_pc_ok,
                "dos_sys_size": len(gem_pc_raw),
                "fmt": gem_pc_drv.fmt,
                "arch": gem_pc_drv.arch,
                "ddb_name": gem_pc_drv.ddb_name,
                "blocks_lifted": gem_pc_lift.block_count,
                "insns_lifted": gem_pc_lift.insn_count,
                "unsupported": len(gem_pc_lift.unsupported),
                "qemu_live": gem_pc_qemu_live,
                "qemu_absent_nic": gem_pc_qemu_absent,
                "qemu_mutation_break_io": gem_pc_qemu_mut,
                "fwd_win11_arm64_valid": gem_pc_to_win11.valid and gem_pc_to_win11.hvci_wx_clean,
                "fwd_macos_arm64_valid": gem_pc_to_macos.valid and gem_pc_to_macos.wx_clean,
                "fwd_linux_arm64_valid": gem_pc_to_linux.valid and gem_pc_to_linux.wx_clean,
                "rev_win11_x64_to_gem_pc_size": win11_to_gem_pc.size_bytes,
                "rev_win11_x64_to_gem_pc_qemu_live": win11_to_gem_pc_qemu,
            },
            "gem_atari_68k": {
                "passed": atari_ok,
                "prg_size": len(atari_raw),
                "fmt": atari_drv.fmt,
                "arch": atari_drv.arch,
                "dri_exports": sorted(atari_drv.exports.keys()),
                "blocks_lifted": atari_lift.block_count,
                "insns_lifted": atari_lift.insn_count,
                "unsupported": len(atari_lift.unsupported),
                "live_arm64": atari_live,
                "absent_nic": atari_absent,
                "mutation_break_io": atari_mut,
                "fwd_win11_arm64_valid": atari_to_win11.valid and atari_to_win11.hvci_wx_clean,
                "fwd_linux_arm64_valid": atari_to_linux.valid and atari_to_linux.wx_clean,
                "fwd_macos_arm64_valid": atari_to_macos.valid and atari_to_macos.wx_clean,
                "rev_atari_envelope_valid": win11_to_atari.valid,
                "rev_atari_m68k_cc_present": win11_to_atari.m68k_native_cc_present,
            },
        }


__all__ = [
    "DecEcoffAudit",
    "GemAudit",
    "ECOFF_MAGIC_MIPS_LE",
    "ECOFF_MAGIC_ALPHA_LE",
    "GEMDOS_PRG_MAGIC",
    "SENTINEL_DEC_ULTRIX_MIPS",
    "SENTINEL_DEC_TRU64_ALPHA",
    "SENTINEL_PC_GEM_8086",
    "SENTINEL_ATARI_GEM_68K",
    "_elf32_mips_to_ecoff",
    "build_dec_ultrix_mips_ne2000_ecoff",
    "build_dec_tru64_alpha_ne2000_ecoff",
    "build_dec_ecoff_target",
    "build_gem_pc_8086_vdi_driver",
    "build_gem_atari_68k_prg_driver",
    "build_gem_target",
    "verify_dec_and_gem",
]
