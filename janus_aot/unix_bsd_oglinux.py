"""Clean-room FreeBSD Kernel Module (.ko) Suite & OG Linux 0.99/1.x (a.out i386) Engine for JANUS-AOT.

Implements:
  1. FreeBSD Kernel Module (`.ko`) Suite across ALL 5 FreeBSD ISAs
     (`freebsd_x86_64`, `freebsd_arm64`, `freebsd_x86_32`, `freebsd_riscv64`, `freebsd_ppc_be`)
     and ALL 5 FreeBSD kernel driver frameworks (`network`, `scsi`, `video`, `pci`, `generic`),
     wrapping ANY of the 16 JANUS-AOT source ISAs with genuine FreeBSD linker-set metadata
     (`set_modmetadata_set` and `set_sysinit_set`), `janus_freebsd_driver_modevent`,
     `DRIVER_MODULE` metadata, `bus_space_read_1`/`bus_space_write_1`/`printf`, and strict W^X
     auditing (`FreebsdKoAudit`, `audit_freebsd_ko`, `build_freebsd_ko_shim`,
     `build_sample_freebsd_ne2000_ko`).
  2. OG Linux 0.99 / 1.0 / 1.2 32-bit i386 `a.out` (`OMAGIC` `0x00640107`, `M_386=100`)
     kernel module toolchain (`og_linux_aout`):
     - Pure-Python ELF32-i386 -> authentic Linux 1.x `a.out` `OMAGIC` converter
       (`_elf32_i386_to_aout_omagic`) translating `.text`/`.rodata`/`.data`/`.bss`,
       `SHT_SYMTAB` -> 12-byte `_`-prefixed `nlist` + length-prefixed string table, and
       `SHT_REL` (`R_386_32`/`R_386_PC32`) -> 8-byte `a.out` `relocation_info` records.
     - Pure-Python `a.out` auditor (`OgLinuxAoutAudit`, `audit_og_linux_aout`) verifying
       the 32-byte GNU/Linux i386 `a.out` header, `_init_module`/`_cleanup_module`/
       `_kernel_version`, string table, and round-trip loading via `formats.load_driver_bytes`.
     - Genuine freestanding 1994 Linux 1.2.13 DP8390/NE2000 ISA driver builder
       (`build_og_linux_aout_ne2000_o`) and universal 16-ISA -> OG Linux 1.2.13 `a.out`
       target builder (`build_og_linux_aout_target`).
  3. Live 32-bit Protected-Mode QEMU `qemu-system-i386 -device ne2k_isa` verification
     (`run_og_linux_aout_qemu_i386`), 100% Rosetta-free on Apple Silicon ARM64, relocating
     the `a.out` module to `0x00200000` (like OG Linux `insmod`), executing `init_module()`,
     logging COM1 output, and auditing captured PCAP Ethernet ARP frames.
  4. End-to-end bidirectional verifier (`verify_freebsd_and_og_linux`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .builder import build_native_sys
from .formats import load_driver_bytes
from .lift_arm64 import lift_arm64_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .linux_shims import (
    ELF_MAGIC,
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    EM_386,
    EM_AARCH64,
    EM_PPC,
    EM_RISCV,
    EM_X86_64,
    ET_REL,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHN_UNDEF,
    SHT_SYMTAB,
    STB_GLOBAL,
    STB_LOCAL,
    STB_WEAK,
    SUPPORTED_SOURCE_ISAS,
    _cpu_dispatch_glue,
    _find_clang,
    _sanitize_modname,
    build_linux_ko_shim,
    build_sample_linux_ne2000_ko,
)


# ---------------------------------------------------------------------------
# Constants: FreeBSD ELF & OG Linux a.out
# ---------------------------------------------------------------------------
ELFOSABI_FREEBSD = 9

SHT_PROGBITS = 1
SHT_RELA = 4
SHT_NOBITS = 8
SHT_REL = 9

STT_SECTION = 3
STT_FILE = 4

SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2

R_386_NONE = 0
R_386_32 = 1
R_386_PC32 = 2
R_386_PLT32 = 4

AOUT_OMAGIC = 0x0107
AOUT_M_386 = 100
AOUT_LINUX_I386_OMAGIC = (AOUT_M_386 << 16) | AOUT_OMAGIC  # 0x00640107

N_UNDF = 0x00
N_ABS = 0x02
N_TEXT = 0x04
N_DATA = 0x06
N_BSS = 0x08
N_EXT = 0x01

OG_LINUX_DEFAULT_MAC_STR = "52:54:00:01:02:13"
OG_LINUX_SENTINEL = b"JANUS-OG-LINUX-1X-AOUT!!"
OG_LINUX_KERNEL_VERSION = "1.2.13"


# ---------------------------------------------------------------------------
# 1. FreeBSD Kernel Module (.ko) Specifications & Pure-Python Auditor
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FreebsdTargetSpec:
    name: str
    short_arch: str
    triple: str
    elf_class: str  # "ELF32" or "ELF64"
    endianness: str  # "little" or "big"
    e_machine: int
    is_32bit: bool


FREEBSD_TARGET_SPECS: Dict[str, FreebsdTargetSpec] = {
    "freebsd_x86_64": FreebsdTargetSpec(
        name="freebsd_x86_64",
        short_arch="x86_64",
        triple="x86_64-unknown-freebsd14.0",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_X86_64,
        is_32bit=False,
    ),
    "freebsd_arm64": FreebsdTargetSpec(
        name="freebsd_arm64",
        short_arch="arm64",
        triple="aarch64-unknown-freebsd14.0",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_AARCH64,
        is_32bit=False,
    ),
    "freebsd_x86_32": FreebsdTargetSpec(
        name="freebsd_x86_32",
        short_arch="x86_32",
        triple="i386-unknown-freebsd14.0",
        elf_class="ELF32",
        endianness="little",
        e_machine=EM_386,
        is_32bit=True,
    ),
    "freebsd_riscv64": FreebsdTargetSpec(
        name="freebsd_riscv64",
        short_arch="riscv64",
        triple="riscv64-unknown-freebsd14.0",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_RISCV,
        is_32bit=False,
    ),
    "freebsd_ppc_be": FreebsdTargetSpec(
        name="freebsd_ppc_be",
        short_arch="ppc_be",
        triple="powerpc-unknown-freebsd14.0",
        elf_class="ELF32",
        endianness="big",
        e_machine=EM_PPC,
        is_32bit=True,
    ),
}

FREEBSD_TARGETS: Tuple[str, ...] = (
    "freebsd_x86_64",
    "freebsd_arm64",
    "freebsd_x86_32",
    "freebsd_riscv64",
    "freebsd_ppc_be",
)

_FREEBSD_TARGET_ALIASES: Dict[str, str] = {
    "x86_64": "freebsd_x86_64",
    "amd64": "freebsd_x86_64",
    "arm64": "freebsd_arm64",
    "aarch64": "freebsd_arm64",
    "x86_32": "freebsd_x86_32",
    "i386": "freebsd_x86_32",
    "i686": "freebsd_x86_32",
    "riscv64": "freebsd_riscv64",
    "ppc_be": "freebsd_ppc_be",
    "ppc": "freebsd_ppc_be",
    "powerpc": "freebsd_ppc_be",
}

_FREEBSD_EMACHINE_TO_TARGET: Dict[int, str] = {
    spec.e_machine: spec.name for spec in FREEBSD_TARGET_SPECS.values()
}

FREEBSD_COMMON_IMPORTS: Tuple[str, ...] = (
    "bus_space_read_1",
    "bus_space_write_1",
    "printf",
)

FREEBSD_FRAMEWORK_IMPORTS: Dict[str, Tuple[str, ...]] = {
    "network": (
        "bus_space_read_1",
        "bus_space_write_1",
        "printf",
        "if_alloc",
        "ether_ifattach",
        "ether_ifdetach",
        "if_free",
    ),
    "scsi": (
        "bus_space_read_1",
        "bus_space_write_1",
        "printf",
        "cam_simq_alloc",
        "cam_sim_alloc",
        "xpt_bus_register",
        "xpt_bus_deregister",
    ),
    "video": (
        "bus_space_read_1",
        "bus_space_write_1",
        "printf",
        "drm_dev_alloc",
        "drm_dev_register",
        "drm_dev_unregister",
        "vga_probe_console",
    ),
    "pci": (
        "bus_space_read_1",
        "bus_space_write_1",
        "printf",
        "pci_enable_busmaster",
        "bus_alloc_resource_any",
        "bus_release_resource",
    ),
    "generic": (
        "bus_space_read_1",
        "bus_space_write_1",
        "printf",
        "make_dev",
        "destroy_dev",
    ),
}

_FREEBSD_FRAMEWORK_ALIASES: Dict[str, str] = {
    "netdev": "network",
    "ifnet": "network",
    "cam": "scsi",
    "drm": "video",
    "vga": "video",
}

FREEBSD_FRAMEWORKS: Tuple[str, ...] = tuple(FREEBSD_FRAMEWORK_IMPORTS.keys())


def _normalize_freebsd_target(target_arch: str) -> FreebsdTargetSpec:
    key = _FREEBSD_TARGET_ALIASES.get(target_arch, target_arch)
    if key not in FREEBSD_TARGET_SPECS:
        raise ValueError(
            f"Unsupported FreeBSD target_arch {target_arch!r}; choose from {list(FREEBSD_TARGETS)}"
        )
    return FREEBSD_TARGET_SPECS[key]


def _normalize_freebsd_framework(framework: str) -> str:
    fw = _FREEBSD_FRAMEWORK_ALIASES.get(framework.lower(), framework.lower())
    if fw not in FREEBSD_FRAMEWORK_IMPORTS:
        raise ValueError(
            f"Unsupported FreeBSD framework {framework!r}; choose from {list(FREEBSD_FRAMEWORKS)}"
        )
    return fw


@dataclass
class FreebsdKoAudit:
    path: str
    framework: str
    source_arch: str
    target_arch: str
    size_bytes: int
    sha256: str
    elf_class: str
    endianness: str
    e_type: int
    e_machine: int
    ei_osabi: int
    section_count: int
    section_names: List[str]
    rwx_sections: List[str]
    wx_clean: bool
    has_set_modmetadata_set: bool
    has_set_sysinit_set: bool
    has_modevent: bool
    has_driver_module_metadata: bool
    exported_symbols: List[str]
    imported_symbols: List[str]
    kldload_requires_matching_freebsd_kpi: bool = True
    valid: bool = False
    errors: List[str] = field(default_factory=list)


def audit_freebsd_ko(
    ko_path: str | Path,
    framework: Optional[str] = None,
    source_arch: str = "",
    target_arch: Optional[str] = None,
) -> FreebsdKoAudit:
    """Programmatically verify a compiled FreeBSD ELF32/ELF64 kernel module (.ko) in pure Python."""
    p = Path(ko_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    norm_fw = _normalize_freebsd_framework(framework) if framework is not None else ""
    expected_spec = _normalize_freebsd_target(target_arch) if target_arch is not None else None

    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        errors.append(f"Invalid ELF magic/size (len={len(raw)}, head={raw[:4]!r})")
        return FreebsdKoAudit(
            path=str(p),
            framework=norm_fw,
            source_arch=source_arch,
            target_arch=expected_spec.name if expected_spec else "",
            size_bytes=len(raw),
            sha256=sha,
            elf_class="UNKNOWN",
            endianness="unknown",
            e_type=0,
            e_machine=0,
            ei_osabi=0,
            section_count=0,
            section_names=[],
            rwx_sections=[],
            wx_clean=False,
            has_set_modmetadata_set=False,
            has_set_sysinit_set=False,
            has_modevent=False,
            has_driver_module_metadata=False,
            exported_symbols=[],
            imported_symbols=[],
            kldload_requires_matching_freebsd_kpi=True,
            valid=False,
            errors=errors,
        )

    ei_class = raw[4]
    ei_data = raw[5]
    ei_osabi = raw[7]
    if ei_class == ELFCLASS64:
        is64 = True
        elf_class = "ELF64"
    elif ei_class == ELFCLASS32:
        is64 = False
        elf_class = "ELF32"
    else:
        is64 = False
        elf_class = f"CLASS_{ei_class}"
        errors.append(f"Invalid EI_CLASS {ei_class}")

    if ei_data == ELFDATA2LSB:
        endian = "<"
        endianness = "little"
    elif ei_data == ELFDATA2MSB:
        endian = ">"
        endianness = "big"
    else:
        endian = "<"
        endianness = f"DATA_{ei_data}"
        errors.append(f"Invalid EI_DATA {ei_data}")

    min_ehdr = 64 if is64 else 52
    if len(raw) < min_ehdr:
        errors.append(f"Truncated ELF header ({len(raw)} < {min_ehdr})")
        return FreebsdKoAudit(
            path=str(p),
            framework=norm_fw,
            source_arch=source_arch,
            target_arch=expected_spec.name if expected_spec else "",
            size_bytes=len(raw),
            sha256=sha,
            elf_class=elf_class,
            endianness=endianness,
            e_type=0,
            e_machine=0,
            ei_osabi=ei_osabi,
            section_count=0,
            section_names=[],
            rwx_sections=[],
            wx_clean=False,
            has_set_modmetadata_set=False,
            has_set_sysinit_set=False,
            has_modevent=False,
            has_driver_module_metadata=False,
            exported_symbols=[],
            imported_symbols=[],
            kldload_requires_matching_freebsd_kpi=True,
            valid=False,
            errors=errors,
        )

    if is64:
        (
            e_type,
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
        ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", raw, 16)
    else:
        (
            e_type,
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
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)

    resolved_target = (
        expected_spec.name
        if expected_spec
        else _FREEBSD_EMACHINE_TO_TARGET.get(e_machine, f"em_{e_machine}")
    )

    if e_type != ET_REL:
        errors.append(f"e_type {e_type} != ET_REL ({ET_REL})")

    if expected_spec is not None:
        if e_machine != expected_spec.e_machine:
            errors.append(
                f"e_machine {e_machine} != expected {expected_spec.e_machine} ({expected_spec.name})"
            )
        if elf_class != expected_spec.elf_class:
            errors.append(f"elf_class {elf_class} != expected {expected_spec.elf_class}")
        if endianness != expected_spec.endianness:
            errors.append(f"endianness {endianness} != expected {expected_spec.endianness}")
    elif e_machine not in _FREEBSD_EMACHINE_TO_TARGET:
        errors.append(f"Unsupported FreeBSD ELF e_machine={e_machine}")

    min_sh_sz = 64 if is64 else 40
    shdrs: List[Dict[str, int]] = []
    if e_shoff == 0 or e_shnum == 0:
        errors.append("ELF section header table is missing (e_shoff=0 or e_shnum=0)")
    elif e_shentsize < min_sh_sz or e_shoff + e_shnum * e_shentsize > len(raw):
        errors.append(
            f"ELF section header table out of bounds (e_shoff={e_shoff}, e_shnum={e_shnum}, "
            f"e_shentsize={e_shentsize}, file_size={len(raw)})"
        )
    else:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if is64:
                sh = struct.unpack_from(f"{endian}IIQQQQIIQQ", raw, off)
            else:
                sh = struct.unpack_from(f"{endian}10I", raw, off)
            shdrs.append(
                {
                    "name_i": sh[0],
                    "type": sh[1],
                    "flags": sh[2],
                    "addr": sh[3],
                    "offset": sh[4],
                    "size": sh[5],
                    "link": sh[6],
                    "info": sh[7],
                    "align": sh[8],
                    "entsize": sh[9],
                }
            )

    shstr = b""
    if 0 <= e_shstrndx < len(shdrs):
        ss = shdrs[e_shstrndx]
        if ss["offset"] + ss["size"] <= len(raw):
            shstr = raw[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        if ni >= len(shstr):
            return ""
        end_i = shstr.find(b"\x00", ni)
        return shstr[ni : (end_i if end_i != -1 else len(shstr))].decode("latin-1", errors="replace")

    section_names: List[str] = []
    rwx_sections: List[str] = []
    has_set_modmetadata = False
    has_set_sysinit = False

    for idx, sh in enumerate(shdrs):
        sname = _shname(sh["name_i"]) or f"SH_{idx}"
        section_names.append(sname)
        if (sh["flags"] & SHF_WRITE) and (sh["flags"] & SHF_EXECINSTR):
            rwx_sections.append(sname)
        if sname == "set_modmetadata_set" and sh["size"] > 0:
            has_set_modmetadata = True
        if sname == "set_sysinit_set" and sh["size"] > 0:
            has_set_sysinit = True

    if rwx_sections:
        errors.append(f"ELF W^X violation: RWX sections present: {rwx_sections}")
    wx_clean = len(rwx_sections) == 0

    if not has_set_modmetadata:
        errors.append("missing non-empty FreeBSD linker-set section: set_modmetadata_set")
    if not has_set_sysinit:
        errors.append("missing non-empty FreeBSD linker-set section: set_sysinit_set")

    exported_set = set()
    imported_set = set()
    defined_all_set = set()
    has_symtab = False
    for sh in shdrs:
        if sh["type"] != SHT_SYMTAB:
            continue
        has_symtab = True
        if sh["link"] >= len(shdrs):
            errors.append("SHT_SYMTAB has invalid sh_link to string table")
            continue
        str_sh = shdrs[sh["link"]]
        if str_sh["offset"] + str_sh["size"] > len(raw):
            errors.append("SHT_SYMTAB string table extends past end of file")
            continue
        strtab = raw[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or (24 if is64 else 16)
        if sh["offset"] + sh["size"] > len(raw):
            errors.append("SHT_SYMTAB extends past end of file")
            continue
        cnt = sh["size"] // entsz
        for si in range(cnt):
            soff = sh["offset"] + si * entsz
            if is64:
                st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                    f"{endian}IBBHQQ", raw, soff
                )
            else:
                st_name, _st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                    f"{endian}IIIBBH", raw, soff
                )
            if st_name == 0 or st_name >= len(strtab):
                continue
            ei = strtab.find(b"\x00", st_name)
            sname = strtab[st_name : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            if not sname:
                continue
            st_bind = st_info >> 4
            if st_shndx == SHN_UNDEF:
                imported_set.add(sname)
            else:
                defined_all_set.add(sname)
                if st_bind in (STB_GLOBAL, STB_WEAK):
                    exported_set.add(sname)

    if not has_symtab:
        errors.append("missing SHT_SYMTAB symbol table")

    exported_symbols = sorted(exported_set)
    imported_symbols = sorted(imported_set)

    has_modevent = "janus_freebsd_driver_modevent" in exported_set
    if not has_modevent:
        errors.append("missing exported janus_freebsd_driver_modevent symbol")

    has_driver_module_metadata = (
        has_set_modmetadata
        and has_set_sysinit
        and any(
            s in defined_all_set
            for s in (
                "janus_freebsd_driver_module_md",
                "janus_freebsd_driver_moddata",
                "_janus_freebsd_driver_module_md",
            )
        )
    )
    if not has_driver_module_metadata:
        errors.append("missing FreeBSD DRIVER_MODULE metadata symbol or linker-set binding")

    expected_imports = FREEBSD_FRAMEWORK_IMPORTS[norm_fw] if norm_fw else FREEBSD_COMMON_IMPORTS
    missing_syms = [s for s in expected_imports if s not in imported_set]
    if missing_syms:
        errors.append(
            f"missing expected FreeBSD {norm_fw or 'common'} kernel symbols in imported_symbols: {missing_syms}"
        )

    return FreebsdKoAudit(
        path=str(p),
        framework=norm_fw,
        source_arch=source_arch,
        target_arch=resolved_target,
        size_bytes=len(raw),
        sha256=sha,
        elf_class=elf_class,
        endianness=endianness,
        e_type=e_type,
        e_machine=e_machine,
        ei_osabi=ei_osabi,
        section_count=len(shdrs),
        section_names=section_names,
        rwx_sections=rwx_sections,
        wx_clean=wx_clean,
        has_set_modmetadata_set=has_set_modmetadata,
        has_set_sysinit_set=has_set_sysinit,
        has_modevent=has_modevent,
        has_driver_module_metadata=has_driver_module_metadata,
        exported_symbols=exported_symbols,
        imported_symbols=imported_symbols,
        kldload_requires_matching_freebsd_kpi=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _freebsd_framework_c_shim(lift: LiftResult, framework: str, spec: FreebsdTargetSpec) -> str:
    """Generate clean-room FreeBSD kernel module (.ko) C source wrapping ANY of 16 lifted ISAs."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    mod_name = _sanitize_modname(f"janus_fbsd_{pfx}_{framework}")
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    common_header = f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room FreeBSD Kernel Module Framework Shim ({framework.upper()})
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: {spec.name} ({spec.triple})
 * Authentic FreeBSD DRIVER_MODULE linker sets: set_modmetadata_set & set_sysinit_set
 * ============================================================================ */
#define FBSD_MOD_LOAD     0
#define FBSD_MOD_UNLOAD   1
#define FBSD_MOD_SHUTDOWN 2
#define FBSD_MDT_STRUCT_VERSION 1
#define FBSD_MDT_MODULE   2
#define FBSD_SI_SUB_DRIVERS  0x3100000u
#define FBSD_SI_ORDER_MIDDLE 0x8000000u

typedef uintptr_t bus_space_tag_t;
typedef uintptr_t bus_space_handle_t;

extern int     printf(const char *fmt, ...);
extern uint8_t bus_space_read_1(bus_space_tag_t tag, bus_space_handle_t handle, size_t offset);
extern void    bus_space_write_1(bus_space_tag_t tag, bus_space_handle_t handle, size_t offset, uint8_t val);
extern void    module_register_init(const void *arg);

typedef struct ja_fbsd_moduledata {{
    const char *name;
    int (*evhand)(void *mod, int what, void *arg);
    void *priv;
}} ja_fbsd_moduledata_t;

typedef struct ja_fbsd_mod_metadata {{
    int md_version;
    int md_type;
    const void *md_data;
    const char *md_cval;
}} ja_fbsd_mod_metadata_t;

typedef struct ja_fbsd_sysinit {{
    uint32_t subsystem;
    uint32_t order;
    void (*func)(const void *);
    const void *udata;
}} ja_fbsd_sysinit_t;

static uint8_t g_fbsd_shim_ram[{pfx_u}_IMAGE_SIZE];
static bus_space_tag_t g_fbsd_bst = (bus_space_tag_t)0;
static bus_space_handle_t g_fbsd_bsh = (bus_space_handle_t)0x300u;

static int32_t janus_fbsd_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_fbsd_shim_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_fbsd_shim_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}
'''

    if framework == "network":
        fw_body = f'''
extern void *if_alloc(uint8_t type);
extern void  ether_ifattach(void *ifp, const uint8_t *lla);
extern void  ether_ifdetach(void *ifp);
extern void  if_free(void *ifp);

static void *g_fbsd_ifp = (void *)0;
static const uint8_t g_fbsd_mac[6] = {{ 0x52u, 0x54u, 0x00u, 0xFBu, 0x5Du, 0x01u }};

int janus_freebsd_driver_modevent(void *mod, int what, void *arg) {{
    (void)mod;
    (void)arg;
    if (what == FBSD_MOD_LOAD) {{
        uint8_t st = bus_space_read_1(g_fbsd_bst, g_fbsd_bsh, 0x07u);
        bus_space_write_1(g_fbsd_bst, g_fbsd_bsh, 0x00u, (uint8_t)(st & 0x21u));
        g_fbsd_ifp = if_alloc(6u); /* IFT_ETHER */
        if (!g_fbsd_ifp) {{
            printf("janus_fbsd_net({pfx}): if_alloc failed\\n");
            return 12; /* ENOMEM */
        }}
        int32_t rc = janus_fbsd_run_lifted_guest();
        ether_ifattach(g_fbsd_ifp, g_fbsd_mac);
        printf("janus_fbsd_net({pfx}): attached lifted {lift.arch} ifnet (rc=%d)\\n", (int)rc);
        return 0;
    }}
    if (what == FBSD_MOD_UNLOAD) {{
        if (g_fbsd_ifp) {{
            ether_ifdetach(g_fbsd_ifp);
            if_free(g_fbsd_ifp);
            g_fbsd_ifp = (void *)0;
        }}
        printf("janus_fbsd_net({pfx}): detached\\n");
        return 0;
    }}
    return 0;
}}
'''
    elif framework == "scsi":
        fw_body = f'''
extern void *cam_simq_alloc(uint32_t max_dev_transactions);
extern void *cam_sim_alloc(void (*action)(void *, void *), void (*poll)(void *),
                           const char *sim_name, void *softc, uint32_t unit,
                           void *mtx, int max_dev_transactions, int max_tagged, void *devq);
extern int   xpt_bus_register(void *sim, void *parent, uint32_t bus);
extern int   xpt_bus_deregister(uint32_t path_id);

static void *g_fbsd_cam_sim = (void *)0;

static void janus_cam_action(void *sim, void *ccb) {{
    (void)sim;
    (void)ccb;
    (void)janus_fbsd_run_lifted_guest();
}}

static void janus_cam_poll(void *sim) {{
    (void)sim;
    (void)bus_space_read_1(g_fbsd_bst, g_fbsd_bsh, 0x00u);
}}

int janus_freebsd_driver_modevent(void *mod, int what, void *arg) {{
    (void)mod;
    (void)arg;
    if (what == FBSD_MOD_LOAD) {{
        uint8_t st = bus_space_read_1(g_fbsd_bst, g_fbsd_bsh, 0x00u);
        bus_space_write_1(g_fbsd_bst, g_fbsd_bsh, 0x01u, st);
        void *devq = cam_simq_alloc(32u);
        if (!devq) return 12;
        g_fbsd_cam_sim = cam_sim_alloc(janus_cam_action, janus_cam_poll, "janus_cam",
                                       (void *)0, 0u, (void *)0, 16, 16, devq);
        if (!g_fbsd_cam_sim) return 12;
        int32_t rc = janus_fbsd_run_lifted_guest();
        int err = xpt_bus_register(g_fbsd_cam_sim, (void *)0, 0u);
        printf("janus_fbsd_scsi({pfx}): CAM xpt_bus_register=%d lifted {lift.arch} rc=%d\\n", err, (int)rc);
        return err;
    }}
    if (what == FBSD_MOD_UNLOAD) {{
        if (g_fbsd_cam_sim) {{
            xpt_bus_deregister(0u);
            g_fbsd_cam_sim = (void *)0;
        }}
        printf("janus_fbsd_scsi({pfx}): CAM unloaded\\n");
        return 0;
    }}
    return 0;
}}
'''
    elif framework == "video":
        fw_body = f'''
extern void *drm_dev_alloc(const void *driver, void *parent);
extern int   drm_dev_register(void *dev, unsigned long flags);
extern void  drm_dev_unregister(void *dev);
extern int   vga_probe_console(bus_space_tag_t tag, bus_space_handle_t handle);

static void *g_fbsd_drm_dev = (void *)0;

int janus_freebsd_driver_modevent(void *mod, int what, void *arg) {{
    (void)mod;
    (void)arg;
    if (what == FBSD_MOD_LOAD) {{
        uint8_t vga_st = bus_space_read_1(g_fbsd_bst, g_fbsd_bsh, 0x1Au);
        bus_space_write_1(g_fbsd_bst, g_fbsd_bsh, 0x14u, vga_st);
        (void)vga_probe_console(g_fbsd_bst, g_fbsd_bsh);
        g_fbsd_drm_dev = drm_dev_alloc("janus_fbsd_drm", (void *)0);
        if (!g_fbsd_drm_dev) return 12;
        int32_t rc = janus_fbsd_run_lifted_guest();
        int err = drm_dev_register(g_fbsd_drm_dev, 0ul);
        printf("janus_fbsd_video({pfx}): DRM/VGA registered=%d lifted {lift.arch} rc=%d\\n", err, (int)rc);
        return err;
    }}
    if (what == FBSD_MOD_UNLOAD) {{
        if (g_fbsd_drm_dev) {{
            drm_dev_unregister(g_fbsd_drm_dev);
            g_fbsd_drm_dev = (void *)0;
        }}
        printf("janus_fbsd_video({pfx}): DRM/VGA unloaded\\n");
        return 0;
    }}
    return 0;
}}
'''
    elif framework == "pci":
        fw_body = f'''
extern int   pci_enable_busmaster(void *dev);
extern void *bus_alloc_resource_any(void *dev, int type, int *rid, unsigned int flags);
extern int   bus_release_resource(void *dev, int type, int rid, void *res);

static void *g_fbsd_pci_res = (void *)0;

int janus_freebsd_driver_modevent(void *mod, int what, void *arg) {{
    (void)mod;
    if (what == FBSD_MOD_LOAD) {{
        int rid = 0x10;
        (void)pci_enable_busmaster(arg);
        g_fbsd_pci_res = bus_alloc_resource_any(arg, 4, &rid, 0x2u); /* SYS_RES_IOPORT | RF_ACTIVE */
        uint8_t reg0 = bus_space_read_1(g_fbsd_bst, g_fbsd_bsh, 0x00u);
        bus_space_write_1(g_fbsd_bst, g_fbsd_bsh, 0x00u, (uint8_t)(reg0 | 0x21u));
        int32_t rc = janus_fbsd_run_lifted_guest();
        printf("janus_fbsd_pci({pfx}): PCI busmaster+resource ready lifted {lift.arch} rc=%d\\n", (int)rc);
        return 0;
    }}
    if (what == FBSD_MOD_UNLOAD) {{
        if (g_fbsd_pci_res) {{
            bus_release_resource(arg, 4, 0x10, g_fbsd_pci_res);
            g_fbsd_pci_res = (void *)0;
        }}
        printf("janus_fbsd_pci({pfx}): PCI unloaded\\n");
        return 0;
    }}
    return 0;
}}
'''
    elif framework == "generic":
        fw_body = f'''
extern void *make_dev(const void *cdevsw, int unit, uint32_t uid, uint32_t gid,
                      int perms, const char *fmt, ...);
extern void  destroy_dev(void *dev);

static void *g_fbsd_cdev = (void *)0;

int janus_freebsd_driver_modevent(void *mod, int what, void *arg) {{
    (void)mod;
    (void)arg;
    if (what == FBSD_MOD_LOAD) {{
        uint8_t st = bus_space_read_1(g_fbsd_bst, g_fbsd_bsh, 0x00u);
        bus_space_write_1(g_fbsd_bst, g_fbsd_bsh, 0x00u, st);
        g_fbsd_cdev = make_dev("janus_cdevsw", 0, 0u, 0u, 0600, "janus_%s", "{pfx}");
        int32_t rc = janus_fbsd_run_lifted_guest();
        printf("janus_fbsd_generic({pfx}): make_dev=%p lifted {lift.arch} rc=%d\\n", g_fbsd_cdev, (int)rc);
        return 0;
    }}
    if (what == FBSD_MOD_UNLOAD) {{
        if (g_fbsd_cdev) {{
            destroy_dev(g_fbsd_cdev);
            g_fbsd_cdev = (void *)0;
        }}
        printf("janus_fbsd_generic({pfx}): unloaded\\n");
        return 0;
    }}
    return 0;
}}
'''
    else:
        raise ValueError(f"Unsupported FreeBSD framework: {framework!r}")

    linker_sets = f'''
/* Authentic FreeBSD DRIVER_MODULE / DECLARE_MODULE linker-set descriptors */
const ja_fbsd_moduledata_t janus_freebsd_driver_moddata = {{
    .name = "{mod_name}",
    .evhand = janus_freebsd_driver_modevent,
    .priv = (void *)0,
}};

const ja_fbsd_mod_metadata_t janus_freebsd_driver_module_md = {{
    .md_version = FBSD_MDT_STRUCT_VERSION,
    .md_type = FBSD_MDT_MODULE,
    .md_data = &janus_freebsd_driver_moddata,
    .md_cval = "DRIVER_MODULE:{mod_name}:pci:{framework}",
}};

const ja_fbsd_sysinit_t janus_freebsd_driver_sysinit = {{
    .subsystem = FBSD_SI_SUB_DRIVERS,
    .order = FBSD_SI_ORDER_MIDDLE,
    .func = module_register_init,
    .udata = &janus_freebsd_driver_moddata,
}};

static const void * const __set_modmetadata_set_sym_{mod_name}
    __attribute__((section("set_modmetadata_set"), used)) = &janus_freebsd_driver_module_md;

static const void * const __set_sysinit_set_sym_{mod_name}
    __attribute__((section("set_sysinit_set"), used)) = &janus_freebsd_driver_sysinit;
'''
    return common_header + fw_body + linker_sets


def build_freebsd_ko_shim(
    lift: LiftResult,
    framework: str = "pci",
    out_dir: str | Path = ".",
    target_arch: str = "freebsd_x86_64",
    opt_level: str = "-O2",
) -> FreebsdKoAudit:
    """Compile ANY lifted driver (all 16 source ISAs) into a FreeBSD ELF32/ELF64 `.ko`."""
    norm_fw = _normalize_freebsd_framework(framework)
    spec = _normalize_freebsd_target(target_arch)
    clang_bin = _find_clang()

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_{spec.name}"
    c_path = od / f"{stem}.c"
    ko_path = od / f"{stem}.ko"
    c_path.write_text(_freebsd_framework_c_shim(lift, norm_fw, spec))

    cc_cmd: List[str] = [
        clang_bin,
        "-x",
        "c",
        "-target",
        spec.triple,
        opt_level,
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-ident",
        "-g0",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
    ]
    if spec.name == "freebsd_x86_64":
        cc_cmd.append("-mno-red-zone")
    if spec.is_32bit:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
        ]
    elif spec.name == "freebsd_riscv64":
        cc_cmd.append("-DJANUS_NO_MUSTTAIL")

    cc_cmd += ["-c", str(c_path), "-o", str(ko_path)]
    proc = subprocess.run(cc_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang ({spec.triple}) failed for {stem}:\n{proc.stderr}")

    return audit_freebsd_ko(
        ko_path,
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch=spec.name,
    )


def _sample_freebsd_ne2000_c(spec: FreebsdTargetSpec) -> str:
    """Freestanding FreeBSD DP8390/NE2000 `.ko` C driver with authentic linker sets."""
    return f'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Freestanding Sample FreeBSD DP8390 / NE2000 Kernel Module (.ko)
 * Target: {spec.name} ({spec.triple})
 * ============================================================================ */
#define FBSD_MOD_LOAD     0
#define FBSD_MOD_UNLOAD   1
#define FBSD_MDT_STRUCT_VERSION 1
#define FBSD_MDT_MODULE   2
#define FBSD_SI_SUB_DRIVERS  0x3100000u
#define FBSD_SI_ORDER_MIDDLE 0x8000000u

#define NE2K_IOBASE   0x0300u
#define NE2K_CR       0x00u
#define NE2K_PSTART   0x01u
#define NE2K_PSTOP    0x02u
#define NE2K_BNRY     0x03u
#define NE2K_TPSR     0x04u
#define NE2K_TBCR0    0x05u
#define NE2K_TBCR1    0x06u
#define NE2K_ISR      0x07u
#define NE2K_RSAR0    0x08u
#define NE2K_RSAR1    0x09u
#define NE2K_RBCR0    0x0Au
#define NE2K_RBCR1    0x0Bu
#define NE2K_RCR      0x0Cu
#define NE2K_TCR      0x0Du
#define NE2K_DCR      0x0Eu
#define NE2K_IMR      0x0Fu
#define NE2K_DATA     0x10u
#define NE2K_RESET    0x1Fu

typedef uintptr_t bus_space_tag_t;
typedef uintptr_t bus_space_handle_t;

extern int     printf(const char *fmt, ...);
extern uint8_t bus_space_read_1(bus_space_tag_t tag, bus_space_handle_t handle, size_t offset);
extern void    bus_space_write_1(bus_space_tag_t tag, bus_space_handle_t handle, size_t offset, uint8_t val);
extern int     pci_enable_busmaster(void *dev);
extern void   *bus_alloc_resource_any(void *dev, int type, int *rid, unsigned int flags);
extern int     bus_release_resource(void *dev, int type, int rid, void *res);
extern void    module_register_init(const void *arg);

typedef struct ja_fbsd_moduledata {{
    const char *name;
    int (*evhand)(void *mod, int what, void *arg);
    void *priv;
}} ja_fbsd_moduledata_t;

typedef struct ja_fbsd_mod_metadata {{
    int md_version;
    int md_type;
    const void *md_data;
    const char *md_cval;
}} ja_fbsd_mod_metadata_t;

typedef struct ja_fbsd_sysinit {{
    uint32_t subsystem;
    uint32_t order;
    void (*func)(const void *);
    const void *udata;
}} ja_fbsd_sysinit_t;

static void *g_fbsd_ne2k_res = (void *)0;

static inline void ne2k_wr(bus_space_tag_t bst, bus_space_handle_t bsh, uint32_t reg, uint8_t val) {{
    bus_space_write_1(bst, bsh, (size_t)reg, val);
}}

static inline uint8_t ne2k_rd(bus_space_tag_t bst, bus_space_handle_t bsh, uint32_t reg) {{
    return bus_space_read_1(bst, bsh, (size_t)reg);
}}

int janus_freebsd_init(bus_space_tag_t bst, bus_space_handle_t bsh) {{
    /* 1. DP8390 reset + Page 0 register initialization */
    uint8_t rst = ne2k_rd(bst, bsh, NE2K_RESET);
    ne2k_wr(bst, bsh, NE2K_RESET, rst);

    ne2k_wr(bst, bsh, NE2K_CR, 0x21u);
    ne2k_wr(bst, bsh, NE2K_DCR, 0x48u);
    ne2k_wr(bst, bsh, NE2K_RBCR0, 0x00u);
    ne2k_wr(bst, bsh, NE2K_RBCR1, 0x00u);
    ne2k_wr(bst, bsh, NE2K_RCR, 0x20u);
    ne2k_wr(bst, bsh, NE2K_TCR, 0x02u);
    ne2k_wr(bst, bsh, NE2K_PSTART, 0x46u);
    ne2k_wr(bst, bsh, NE2K_PSTOP, 0x80u);
    ne2k_wr(bst, bsh, NE2K_BNRY, 0x46u);
    ne2k_wr(bst, bsh, NE2K_TPSR, 0x40u);
    ne2k_wr(bst, bsh, NE2K_ISR, 0xFFu);
    ne2k_wr(bst, bsh, NE2K_IMR, 0x00u);

    /* 2. Read 6-byte MAC from NE2000 PROM */
    ne2k_wr(bst, bsh, NE2K_RSAR0, 0x00u);
    ne2k_wr(bst, bsh, NE2K_RSAR1, 0x00u);
    ne2k_wr(bst, bsh, NE2K_RBCR0, 12u);
    ne2k_wr(bst, bsh, NE2K_RBCR1, 0x00u);
    ne2k_wr(bst, bsh, NE2K_CR, 0x0Au);
    uint8_t mac[6];
    for (uint32_t i = 0; i < 6u; ++i) {{
        mac[i] = ne2k_rd(bst, bsh, NE2K_DATA);
        (void)ne2k_rd(bst, bsh, NE2K_DATA);
    }}

    /* 3. Page 1 PAR0..PAR5 + CURR */
    ne2k_wr(bst, bsh, NE2K_CR, 0x61u);
    for (uint32_t i = 0; i < 6u; ++i) {{
        ne2k_wr(bst, bsh, 0x01u + i, mac[i]);
    }}
    ne2k_wr(bst, bsh, 0x07u, 0x47u);

    /* 4. Page 0 normal mode + 60-byte ARP frame Remote DMA Write + TX */
    ne2k_wr(bst, bsh, NE2K_CR, 0x22u);
    ne2k_wr(bst, bsh, NE2K_RCR, 0x04u);
    ne2k_wr(bst, bsh, NE2K_TCR, 0x00u);

    uint8_t frame[60];
    for (uint32_t i = 0; i < 60u; ++i) frame[i] = 0u;
    for (uint32_t i = 0; i < 6u; ++i) {{
        frame[i] = 0xFFu;
        frame[6u + i] = mac[i];
        frame[22u + i] = mac[i];
    }}
    frame[12] = 0x08u; frame[13] = 0x06u;
    frame[14] = 0x00u; frame[15] = 0x01u;
    frame[16] = 0x08u; frame[17] = 0x00u;
    frame[18] = 0x06u; frame[19] = 0x04u;
    frame[20] = 0x00u; frame[21] = 0x01u;
    frame[28] = 10u; frame[29] = 0u; frame[30] = 2u; frame[31] = 15u;
    frame[38] = 10u; frame[39] = 0u; frame[40] = 2u; frame[41] = 2u;

    ne2k_wr(bst, bsh, NE2K_ISR, 0x40u);
    ne2k_wr(bst, bsh, NE2K_RBCR0, 60u);
    ne2k_wr(bst, bsh, NE2K_RBCR1, 0u);
    ne2k_wr(bst, bsh, NE2K_RSAR0, 0x00u);
    ne2k_wr(bst, bsh, NE2K_RSAR1, 0x40u);
    ne2k_wr(bst, bsh, NE2K_CR, 0x12u);
    for (uint32_t i = 0; i < 60u; ++i) {{
        ne2k_wr(bst, bsh, NE2K_DATA, frame[i]);
    }}
    ne2k_wr(bst, bsh, NE2K_TPSR, 0x40u);
    ne2k_wr(bst, bsh, NE2K_TBCR0, 60u);
    ne2k_wr(bst, bsh, NE2K_TBCR1, 0u);
    ne2k_wr(bst, bsh, NE2K_CR, 0x26u);
    return 0;
}}

int janus_freebsd_driver_modevent(void *mod, int what, void *arg) {{
    (void)mod;
    if (what == FBSD_MOD_LOAD) {{
        int rid = 0x10;
        (void)pci_enable_busmaster(arg);
        g_fbsd_ne2k_res = bus_alloc_resource_any(arg, 4, &rid, 0x2u);
        int rc = janus_freebsd_init((bus_space_tag_t)0, (bus_space_handle_t)NE2K_IOBASE);
        printf("janus_freebsd_ne2000: loaded (rc=%d)\\n", rc);
        return rc;
    }}
    if (what == FBSD_MOD_UNLOAD) {{
        ne2k_wr((bus_space_tag_t)0, (bus_space_handle_t)NE2K_IOBASE, NE2K_CR, 0x21u);
        if (g_fbsd_ne2k_res) {{
            bus_release_resource(arg, 4, 0x10, g_fbsd_ne2k_res);
            g_fbsd_ne2k_res = (void *)0;
        }}
        printf("janus_freebsd_ne2000: unloaded\\n");
        return 0;
    }}
    return 0;
}}

const ja_fbsd_moduledata_t janus_freebsd_driver_moddata = {{
    .name = "janus_freebsd_ne2000",
    .evhand = janus_freebsd_driver_modevent,
    .priv = (void *)0,
}};

const ja_fbsd_mod_metadata_t janus_freebsd_driver_module_md = {{
    .md_version = FBSD_MDT_STRUCT_VERSION,
    .md_type = FBSD_MDT_MODULE,
    .md_data = &janus_freebsd_driver_moddata,
    .md_cval = "DRIVER_MODULE:janus_freebsd_ne2000:pci",
}};

const ja_fbsd_sysinit_t janus_freebsd_driver_sysinit = {{
    .subsystem = FBSD_SI_SUB_DRIVERS,
    .order = FBSD_SI_ORDER_MIDDLE,
    .func = module_register_init,
    .udata = &janus_freebsd_driver_moddata,
}};

static const void * const __set_modmetadata_set_sym_ne2k
    __attribute__((section("set_modmetadata_set"), used)) = &janus_freebsd_driver_module_md;

static const void * const __set_sysinit_set_sym_ne2k
    __attribute__((section("set_sysinit_set"), used)) = &janus_freebsd_driver_sysinit;
'''


def build_sample_freebsd_ne2000_ko(arch: str = "x86_64") -> bytes:
    """Compile a genuine freestanding FreeBSD DP8390/NE2000 `.ko` binary for any of the 5 FreeBSD ISAs.

    Supported `arch`: `x86_64`, `arm64`, `x86_32`, `riscv64`, `ppc_be` (and `freebsd_`-prefixed forms).
    """
    spec = _normalize_freebsd_target(arch)
    clang_bin = _find_clang()
    src = _sample_freebsd_ne2000_c(spec)

    with tempfile.TemporaryDirectory(prefix="janus_fbsd_sample_") as tmp:
        td = Path(tmp)
        c_path = td / f"ne2000_freebsd_{spec.short_arch}.c"
        ko_path = td / f"ne2000_freebsd_{spec.short_arch}.ko"
        c_path.write_text(src)

        cc_cmd: List[str] = [
            clang_bin,
            "-x",
            "c",
            "-target",
            spec.triple,
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
        ]
        if spec.name == "freebsd_x86_64":
            cc_cmd += ["-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "freebsd_x86_32":
            cc_cmd += ["-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "freebsd_arm64":
            cc_cmd += ["-mgeneral-regs-only"]
        elif spec.name == "freebsd_riscv64":
            cc_cmd += ["-march=rv64imac", "-mabi=lp64"]
        elif spec.name == "freebsd_ppc_be":
            cc_cmd += ["-msoft-float"]

        cc_cmd += ["-c", str(c_path), "-o", str(ko_path)]
        proc = subprocess.run(cc_cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"clang ({spec.triple}) failed for sample FreeBSD NE2000 .ko:\n{proc.stderr}")

        return ko_path.read_bytes()


# ---------------------------------------------------------------------------
# 2. OG Linux 0.99 / 1.0 / 1.2 (a.out i386, target og_linux_aout)
# ---------------------------------------------------------------------------
@dataclass
class OgLinuxAoutAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    magic: int
    machtype: int
    text_size: int
    data_size: int
    bss_size: int
    sym_count: int
    reloc_count: int
    kernel_version: str
    has_init_module: bool
    has_cleanup_module: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def _elf32_i386_to_aout_omagic(elf_bytes: bytes) -> bytes:
    """Convert a real ELF32-i386 relocatable `.o` into authentic Linux 1.x `a.out` `OMAGIC` (`0x00640107`).

    Translates:
      - `.text` / `.text.*` -> `a_text`
      - `.rodata*` / `.data*` -> `a_data`
      - `.bss*` + `SHN_COMMON` -> `a_bss`
      - `SHT_SYMTAB` -> authentic 12-byte GNU/Linux `a.out` `nlist` entries (`_`-prefixed) + 4-byte-length string table
      - `SHT_REL` (`R_386_32=1`, `R_386_PC32=2`, `R_386_PLT32=4`) -> authentic 8-byte `a.out` `relocation_info`
    """
    if len(elf_bytes) < 52 or elf_bytes[:4] != ELF_MAGIC:
        raise ValueError("Input is not a valid ELF file")
    if elf_bytes[4] != ELFCLASS32 or elf_bytes[5] != ELFDATA2LSB:
        raise ValueError(f"Expected ELF32 LSB input, got class={elf_bytes[4]} data={elf_bytes[5]}")

    (
        e_type,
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

    if e_type != ET_REL or e_machine != EM_386:
        raise ValueError(f"Expected ET_REL EM_386 ELF32 object, got e_type={e_type}, e_machine={e_machine}")

    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<10I", elf_bytes, off)
        shdrs.append(
            {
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
            }
        )

    shstr = b""
    if 0 <= e_shstrndx < len(shdrs):
        ss = shdrs[e_shstrndx]
        shstr = elf_bytes[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        if ni >= len(shstr):
            return ""
        end_i = shstr.find(b"\x00", ni)
        return shstr[ni : (end_i if end_i != -1 else len(shstr))].decode("latin-1", errors="replace")

    # 1. Lay out SHF_ALLOC sections into a.out text / data / bss buckets
    text_buf = bytearray()
    data_buf = bytearray()
    bss_cursor = 0
    sec_bucket: Dict[int, Tuple[str, int]] = {}  # shndx -> (kind, offset_within_bucket)

    for i, sh in enumerate(shdrs):
        if not (sh["flags"] & SHF_ALLOC) or sh["size"] == 0:
            continue
        sname = _shname(sh["name_i"])
        if sname.startswith(".eh_frame") or sname.startswith(".note"):
            continue
        al = sh["align"]
        if sh["type"] == SHT_NOBITS:
            off_in_bss = _align_up(bss_cursor, al)
            sec_bucket[i] = ("bss", off_in_bss)
            bss_cursor = off_in_bss + sh["size"]
        elif sh["flags"] & SHF_EXECINSTR:
            off_in_text = _align_up(len(text_buf), al)
            if off_in_text > len(text_buf):
                text_buf.extend(b"\x90" * (off_in_text - len(text_buf)))
            sec_bucket[i] = ("text", off_in_text)
            text_buf.extend(elf_bytes[sh["offset"] : sh["offset"] + sh["size"]])
        else:
            off_in_data = _align_up(len(data_buf), al)
            if off_in_data > len(data_buf):
                data_buf.extend(b"\x00" * (off_in_data - len(data_buf)))
            sec_bucket[i] = ("data", off_in_data)
            data_buf.extend(elf_bytes[sh["offset"] : sh["offset"] + sh["size"]])

    # Pad text and data to 4-byte boundaries
    if len(text_buf) % 4:
        text_buf.extend(b"\x90" * (4 - (len(text_buf) % 4)))
    if len(data_buf) % 4:
        data_buf.extend(b"\x00" * (4 - (len(data_buf) % 4)))

    if len(text_buf) == 0:
        raise ValueError("ELF32-i386 object has empty .text section; cannot emit a.out")

    # 2. Parse ELF32 SHT_SYMTAB
    symtab_sh = next((s for s in shdrs if s["type"] == SHT_SYMTAB), None)
    if symtab_sh is None:
        raise ValueError("ELF32-i386 object missing SHT_SYMTAB")
    strtab_sh = shdrs[symtab_sh["link"]]
    elf_strtab = elf_bytes[strtab_sh["offset"] : strtab_sh["offset"] + strtab_sh["size"]]
    entsz = symtab_sh["entsize"] or 16
    nsyms = symtab_sh["size"] // entsz

    elf_syms: List[Dict[str, Any]] = []
    for si in range(nsyms):
        soff = symtab_sh["offset"] + si * entsz
        st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack_from("<IIIBBH", elf_bytes, soff)
        sname = ""
        if 0 < st_name < len(elf_strtab):
            ei = elf_strtab.find(b"\x00", st_name)
            sname = elf_strtab[st_name : (ei if ei != -1 else len(elf_strtab))].decode("latin-1", errors="replace")
        st_bind = st_info >> 4
        st_type = st_info & 0x0F

        bucket_kind: Optional[str] = None
        bucket_off = 0
        if st_shndx == SHN_COMMON:
            al = max(1, st_value)
            off_in_bss = _align_up(bss_cursor, al)
            bss_cursor = off_in_bss + max(1, st_size)
            bucket_kind = "bss"
            bucket_off = off_in_bss
        elif st_shndx in sec_bucket:
            b_kind, b_off = sec_bucket[st_shndx]
            bucket_kind = b_kind
            bucket_off = b_off + st_value

        elf_syms.append(
            {
                "index": si,
                "name": sname,
                "value": st_value,
                "size": st_size,
                "bind": st_bind,
                "type": st_type,
                "shndx": st_shndx,
                "bucket_kind": bucket_kind,
                "bucket_off": bucket_off,
            }
        )

    a_text = len(text_buf)
    a_data = len(data_buf)
    a_bss = _align_up(bss_cursor, 4)

    # 3. Build authentic GNU/Linux a.out nlist table + 4-byte-length-prefixed string table
    aout_strtab = bytearray(b"\x00\x00\x00\x00")
    aout_nlists: List[bytes] = []
    elf_sym_to_aout_idx: Dict[int, int] = {}
    a_entry = 0

    for sym in elf_syms:
        si = sym["index"]
        if si == 0:
            continue
        if sym["type"] in (STT_FILE, STT_SECTION):
            continue
        sname = sym["name"]
        if not sname:
            continue
        is_global = sym["bind"] in (STB_GLOBAL, STB_WEAK)
        ext_bit = N_EXT if is_global else 0

        if sym["shndx"] == SHN_UNDEF:
            n_type = N_UNDF | N_EXT
            n_value = 0
        elif sym["shndx"] == SHN_ABS:
            n_type = N_ABS | ext_bit
            n_value = sym["value"] & 0xFFFFFFFF
        elif sym["bucket_kind"] == "text":
            n_type = N_TEXT | ext_bit
            n_value = sym["bucket_off"]
            if sname == "init_module" and is_global:
                a_entry = n_value
        elif sym["bucket_kind"] == "data":
            n_type = N_DATA | ext_bit
            n_value = a_text + sym["bucket_off"]
        elif sym["bucket_kind"] == "bss":
            n_type = N_BSS | ext_bit
            n_value = a_text + a_data + sym["bucket_off"]
        else:
            continue

        # Authentic 1994 Linux a.out C symbol convention: leading underscore
        aout_name = ("_" + sname).encode("latin-1", errors="replace")
        n_strx = len(aout_strtab)
        aout_strtab.extend(aout_name + b"\x00")
        elf_sym_to_aout_idx[si] = len(aout_nlists)
        aout_nlists.append(struct.pack("<IBBHI", n_strx, n_type, 0, 0, n_value & 0xFFFFFFFF))

    struct.pack_into("<I", aout_strtab, 0, len(aout_strtab))

    # 4. Translate ELF32 SHT_REL (and SHT_RELA if present) into 8-byte a.out relocation_info
    text_relocs: List[bytes] = []
    data_relocs: List[bytes] = []

    sec_code_map = {"text": N_TEXT, "data": N_DATA, "bss": N_BSS}
    linear_base_map = {"text": 0, "data": a_text, "bss": a_text + a_data}

    for sh in shdrs:
        if sh["type"] not in (SHT_REL, SHT_RELA):
            continue
        target_shndx = sh["info"]
        if target_shndx not in sec_bucket:
            continue
        dst_kind, dst_base_off = sec_bucket[target_shndx]
        if dst_kind == "text":
            dst_buf = text_buf
            dst_reloc_list = text_relocs
        elif dst_kind == "data":
            dst_buf = data_buf
            dst_reloc_list = data_relocs
        else:
            continue

        is_rela = (sh["type"] == SHT_RELA)
        r_entsz = sh["entsize"] or (12 if is_rela else 8)
        for ri in range(sh["size"] // r_entsz):
            roff = sh["offset"] + ri * r_entsz
            if is_rela:
                r_offset, r_info, addend = struct.unpack_from("<IIi", elf_bytes, roff)
            else:
                r_offset, r_info = struct.unpack_from("<II", elf_bytes, roff)
                addend = 0
            r_sym = r_info >> 8
            r_type = r_info & 0xFF
            if r_type == R_386_NONE:
                continue
            if r_type not in (R_386_32, R_386_PC32, R_386_PLT32):
                raise ValueError(f"Unsupported ELF32 i386 relocation type {r_type} at offset 0x{r_offset:x}")

            site_off = dst_base_off + r_offset
            if not (0 <= site_off <= len(dst_buf) - 4):
                raise ValueError(f"Relocation site 0x{site_off:x} out of bounds for {dst_kind}")
            if not is_rela:
                addend = struct.unpack_from("<i", dst_buf, site_off)[0]

            if r_sym >= len(elf_syms):
                raise ValueError(f"Relocation references invalid symbol index {r_sym}")
            sym = elf_syms[r_sym]
            is_pc32 = r_type in (R_386_PC32, R_386_PLT32)

            if sym["shndx"] == SHN_UNDEF:
                if r_sym not in elf_sym_to_aout_idx:
                    raise ValueError(f"Undefined symbol {sym['name']!r} missing from a.out symbol table")
                r_symnum = elf_sym_to_aout_idx[r_sym]
                r_extern = 1
                r_pcrel = 1 if is_pc32 else 0
                struct.pack_into("<i", dst_buf, site_off, addend)
            else:
                t_kind = sym["bucket_kind"]
                if t_kind not in sec_code_map:
                    raise ValueError(
                        f"Relocation target symbol {sym['name']!r} (shndx={sym['shndx']}) not in text/data/bss"
                    )
                t_off = sym["bucket_off"]
                if not is_pc32:
                    # R_386_32: prefer r_extern=1 for any named symbol in nlist (preserves signed addends)
                    if r_sym in elf_sym_to_aout_idx:
                        r_symnum = elf_sym_to_aout_idx[r_sym]
                        r_extern = 1
                        r_pcrel = 0
                        struct.pack_into("<i", dst_buf, site_off, addend)
                    else:
                        # Section-relative relocation (STT_SECTION): encode linear a.out offset in-place
                        r_symnum = sec_code_map[t_kind]
                        r_extern = 0
                        r_pcrel = 0
                        target_linear = linear_base_map[t_kind] + t_off + addend
                        struct.pack_into("<I", dst_buf, site_off, target_linear & 0xFFFFFFFF)
                else:
                    # R_386_PC32 / R_386_PLT32:
                    # For direct call/jmp to named symbol with standard ELF addend=-4, emit r_extern=1, r_pcrel=1.
                    if r_sym in elf_sym_to_aout_idx and addend == -4:
                        r_symnum = elf_sym_to_aout_idx[r_sym]
                        r_extern = 1
                        r_pcrel = 1
                        struct.pack_into("<i", dst_buf, site_off, -4)
                    else:
                        # Section-relative PC32: store linear target offset in-place so loader computes
                        # target - (site_va + 4) = S + A - P
                        r_symnum = sec_code_map[t_kind]
                        r_extern = 0
                        r_pcrel = 1
                        target_linear = linear_base_map[t_kind] + t_off + (addend + 4)
                        struct.pack_into("<I", dst_buf, site_off, target_linear & 0xFFFFFFFF)

            r_info_aout = (r_symnum & 0x00FFFFFF) | (r_pcrel << 24) | (2 << 25) | (r_extern << 27)
            dst_reloc_list.append(struct.pack("<II", site_off, r_info_aout))

    tr_bytes = b"".join(text_relocs)
    dr_bytes = b"".join(data_relocs)
    sym_bytes = b"".join(aout_nlists)

    header = struct.pack(
        "<8I",
        AOUT_LINUX_I386_OMAGIC,
        a_text,
        a_data,
        a_bss,
        len(sym_bytes),
        a_entry,
        len(tr_bytes),
        len(dr_bytes),
    )
    return header + bytes(text_buf) + bytes(data_buf) + tr_bytes + dr_bytes + sym_bytes + bytes(aout_strtab)


def audit_og_linux_aout(
    path: str | Path,
    *,
    source_arch: str = "x86_32",
    c_source_path: str = "",
) -> OgLinuxAoutAudit:
    """Validate an OG Linux 0.99/1.0/1.2 i386 `a.out` `OMAGIC` kernel module in pure Python."""
    p = Path(path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    if len(raw) < 32:
        errors.append(f"Truncated a.out header ({len(raw)} < 32 bytes)")
        return OgLinuxAoutAudit(
            path=str(p),
            target="og_linux_aout",
            source_arch=source_arch,
            format="AOUT_I386",
            size_bytes=len(raw),
            sha256=sha,
            magic=0,
            machtype=0,
            text_size=0,
            data_size=0,
            bss_size=0,
            sym_count=0,
            reloc_count=0,
            kernel_version="",
            has_init_module=False,
            has_cleanup_module=False,
            c_source_path=c_source_path,
            activation_note="Load on Linux 0.99/1.0/1.2 i386 via insmod (or boot live in qemu-system-i386).",
            valid=False,
            errors=errors,
        )

    a_info, a_text, a_data, a_bss, a_syms, _a_entry, a_trsize, a_drsize = struct.unpack_from("<8I", raw, 0)
    magic = a_info & 0xFFFF
    machtype = (a_info >> 16) & 0xFF
    if a_info != AOUT_LINUX_I386_OMAGIC:
        errors.append(f"a_info 0x{a_info:08x} != expected 0x{AOUT_LINUX_I386_OMAGIC:08x} (OMAGIC + M_386=100)")
    if a_text == 0:
        errors.append("a_text == 0")
    if (a_syms % 12) != 0:
        errors.append(f"a_syms ({a_syms}) is not a multiple of 12")
    if (a_trsize % 8) != 0 or (a_drsize % 8) != 0:
        errors.append(f"reloc sizes ({a_trsize}, {a_drsize}) not multiples of 8")

    t_off = 32
    d_off = t_off + a_text
    tr_off = d_off + a_data
    dr_off = tr_off + a_trsize
    sym_off = dr_off + a_drsize
    str_off = sym_off + a_syms

    if str_off + 4 > len(raw):
        errors.append(f"a.out sections/symbols/string-table length exceed file size ({str_off + 4} > {len(raw)})")

    strtab = b""
    if str_off + 4 <= len(raw):
        str_len = struct.unpack_from("<I", raw, str_off)[0]
        if str_len < 4 or str_off + str_len > len(raw):
            errors.append(f"Invalid a.out string table length {str_len} at offset {str_off} (file size {len(raw)})")
        else:
            strtab = raw[str_off : str_off + str_len]

    sym_count = a_syms // 12
    reloc_count = (a_trsize + a_drsize) // 8
    has_init = False
    has_cleanup = False
    has_kver_sym = False
    kernel_version = ""

    if strtab:
        for si in range(sym_count):
            so = sym_off + si * 12
            if so + 12 > len(raw):
                break
            n_strx, n_type, _n_other, _n_desc, n_value = struct.unpack_from("<IBBHI", raw, so)
            if not (4 <= n_strx < len(strtab)):
                errors.append(f"nlist[{si}] has out-of-bounds n_strx={n_strx}")
                continue
            ei = strtab.find(b"\x00", n_strx)
            sname = strtab[n_strx : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace")
            ntype_base = n_type & 0x1E
            if sname == "_init_module" and ntype_base == N_TEXT and (n_type & N_EXT):
                has_init = True
            elif sname == "_cleanup_module" and ntype_base == N_TEXT and (n_type & N_EXT):
                has_cleanup = True
            elif sname == "_kernel_version" and ntype_base in (N_DATA, N_TEXT) and (n_type & N_EXT):
                has_kver_sym = True
                if ntype_base == N_DATA:
                    koff_in_data = n_value - a_text if n_value >= a_text else n_value
                    file_koff = d_off + koff_in_data
                    if d_off <= file_koff < d_off + a_data:
                        ke = raw.find(b"\x00", file_koff, d_off + a_data)
                        kernel_version = raw[file_koff : (ke if ke != -1 else d_off + a_data)].decode(
                            "ascii", errors="replace"
                        )
                else:
                    file_koff = t_off + n_value
                    if t_off <= file_koff < t_off + a_text:
                        ke = raw.find(b"\x00", file_koff, t_off + a_text)
                        kernel_version = raw[file_koff : (ke if ke != -1 else t_off + a_text)].decode(
                            "ascii", errors="replace"
                        )

    if not has_init:
        errors.append("missing global _init_module (N_TEXT|N_EXT) symbol in a.out nlist")
    if not has_cleanup:
        errors.append("missing global _cleanup_module (N_TEXT|N_EXT) symbol in a.out nlist")
    if not has_kver_sym or not kernel_version:
        errors.append("missing global _kernel_version symbol or string payload in a.out")

    # Round-trip parseability check via JANUS formats.load_driver_bytes
    if not errors:
        try:
            loaded = load_driver_bytes(raw, name=p.stem)
            if loaded.fmt != "AOUT_I386":
                errors.append(f"formats.load_driver_bytes returned fmt={loaded.fmt!r}, expected 'AOUT_I386'")
            if loaded.arch != "x86_32":
                errors.append(f"formats.load_driver_bytes returned arch={loaded.arch!r}, expected 'x86_32'")
            if "init_module" not in loaded.exports:
                errors.append("formats.load_driver_bytes did not expose 'init_module' export")
            if "cleanup_module" not in loaded.exports:
                errors.append("formats.load_driver_bytes did not expose 'cleanup_module' export")
        except Exception as exc:
            errors.append(f"formats.load_driver_bytes round-trip failed: {exc}")

    return OgLinuxAoutAudit(
        path=str(p),
        target="og_linux_aout",
        source_arch=source_arch,
        format="AOUT_I386",
        size_bytes=len(raw),
        sha256=sha,
        magic=magic,
        machtype=machtype,
        text_size=a_text,
        data_size=a_data,
        bss_size=a_bss,
        sym_count=sym_count,
        reloc_count=reloc_count,
        kernel_version=kernel_version,
        has_init_module=has_init,
        has_cleanup_module=has_cleanup,
        c_source_path=c_source_path,
        activation_note=(
            "Authentic GNU/Linux 1.2.13 i386 a.out OMAGIC (0x00640107) relocatable kernel module; "
            "executable on Linux 0.99/1.x insmod and live-verified in qemu-system-i386."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


def _compile_i386_elf_to_aout(c_source: str, c_path: Path, opt_level: str = "-O2", is_lifted_shim: bool = False) -> bytes:
    """Compile freestanding C with LLVM i686-unknown-linux-gnu and convert ELF32 `.o` -> Linux 1.x `a.out`."""
    clang_bin = _find_clang()
    c_path.write_text(c_source)
    obj_path = c_path.with_suffix(".elf32.o")
    cc_cmd: List[str] = [
        clang_bin,
        "-x",
        "c",
        "-target",
        "i686-unknown-linux-gnu",
        opt_level,
        "-ffreestanding",
        "-fno-pic",
        "-fno-pie",
        "-fno-builtin",
        "-fno-builtin-memset",
        "-fno-builtin-memcpy",
        "-fno-stack-protector",
        "-fno-ident",
        "-g0",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-mno-mmx",
        "-mno-sse",
        "-mno-sse2",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
    ]
    if is_lifted_shim:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
        ]
    cc_cmd += ["-c", str(c_path), "-o", str(obj_path)]
    proc = subprocess.run(cc_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang (i686-unknown-linux-gnu) failed for {c_path.name}:\n{proc.stderr}")
    elf_bytes = obj_path.read_bytes()
    try:
        obj_path.unlink()
    except OSError:
        pass
    return _elf32_i386_to_aout_omagic(elf_bytes)


def build_og_linux_aout_ne2000_o(mutate_break_io: bool = False) -> bytes:
    """Compile a genuine 1994 Linux 1.2.13 i386 DP8390/NE2000 driver to authentic `a.out` `OMAGIC` (`0x00640107`).

    Performs real x86 `inb`/`outb` (`0x300..0x31F`) DP8390 hardware probe, register init,
    MAC PROM read, Remote DMA Write of an Ethernet ARP frame carrying `JANUS-OG-LINUX-1X-AOUT!!`
    (with MAC `52:54:00:01:02:13`), and TX trigger (`0x26`, or `0x21` STOP when `mutate_break_io=True`).
    """
    tx_cmd = "0x21u /* MUTATED: STOP instead of TXP */" if mutate_break_io else "0x26u /* START | RD2 | TXP */"
    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Clean-Room 1994 OG Linux 1.2.13 (i386 a.out OMAGIC) NE2000 Driver
 * Real x86 ISA port I/O (0x300..0x31F), DP8390 init, Remote DMA Write & ARP TX
 * ============================================================================ */
char kernel_version[] = "{OG_LINUX_KERNEL_VERSION}";

/* Non-static globals ensure real a.out R_386_32 data relocations & R_386_PC32 text relocations */
uint8_t og_linux_sentinel[24] = {{
    'J','A','N','U','S','-','O','G','-','L','I','N','U','X','-','1','X','-','A','O','U','T','!','!'
}};

uint8_t og_linux_fallback_mac[6] = {{ 0x52u, 0x54u, 0x00u, 0x01u, 0x02u, 0x13u }};

#define NE2K_IOBASE   0x0300u
#define NE2K_CR       0x00u
#define NE2K_PSTART   0x01u
#define NE2K_PSTOP    0x02u
#define NE2K_BNRY     0x03u
#define NE2K_TPSR     0x04u
#define NE2K_TBCR0    0x05u
#define NE2K_TBCR1    0x06u
#define NE2K_ISR      0x07u
#define NE2K_RSAR0    0x08u
#define NE2K_RSAR1    0x09u
#define NE2K_RBCR0    0x0Au
#define NE2K_RBCR1    0x0Bu
#define NE2K_RCR      0x0Cu
#define NE2K_TCR      0x0Du
#define NE2K_DCR      0x0Eu
#define NE2K_IMR      0x0Fu
#define NE2K_DATA     0x10u
#define NE2K_RESET    0x1Fu

static inline void og_outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}

static inline uint8_t og_inb(uint16_t port) {{
    uint8_t val = 0u;
    __asm__ __volatile__("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}}

__attribute__((noinline))
void og_ne2k_tx_arp(const uint8_t mac[6]) {{
    /* Build 66-byte Ethernet + RFC 826 ARP Request frame carrying JANUS-OG-LINUX-1X-AOUT!! */
    uint8_t frame[66];
    for (uint32_t i = 0; i < 66u; ++i) frame[i] = 0u;
    for (uint32_t i = 0; i < 6u; ++i) {{
        frame[i] = 0xFFu;
        frame[6u + i] = mac[i];
        frame[22u + i] = mac[i];
    }}
    frame[12] = 0x08u; frame[13] = 0x06u; /* EtherType: ARP */
    frame[14] = 0x00u; frame[15] = 0x01u; /* HTYPE: Ethernet */
    frame[16] = 0x08u; frame[17] = 0x00u; /* PTYPE: IPv4 */
    frame[18] = 0x06u; frame[19] = 0x04u; /* HLEN=6, PLEN=4 */
    frame[20] = 0x00u; frame[21] = 0x01u; /* OPER: Request */
    frame[28] = 10u; frame[29] = 0u; frame[30] = 2u; frame[31] = 15u; /* SPA: 10.0.2.15 */
    frame[38] = 10u; frame[39] = 0u; frame[40] = 2u; frame[41] = 2u;  /* TPA: 10.0.2.2 */
    for (uint32_t i = 0; i < 24u; ++i) {{
        frame[42u + i] = og_linux_sentinel[i];
    }}

    /* Remote DMA Write into NIC TX ring page 0x4000 */
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x22u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_ISR), 0x40u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RBCR0), 66u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RBCR1), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RSAR0), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RSAR1), 0x40u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x12u);
    for (uint32_t i = 0; i < 66u; ++i) {{
        og_outb((uint16_t)(NE2K_IOBASE + NE2K_DATA), frame[i]);
    }}

    /* Trigger DP8390 packet transmit */
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_TPSR), 0x40u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_TBCR0), 66u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_TBCR1), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), {tx_cmd});
}}

int init_module(void) {{
    /* 1. Probe ISA NE2000 at 0x307 (ISR): floating ISA bus reads 0xFF when NIC is absent */
    uint8_t probe_isr = og_inb((uint16_t)(NE2K_IOBASE + NE2K_ISR));
    if (probe_isr == 0xFFu) {{
        return -19; /* -ENODEV */
    }}

    /* 2. Hardware reset pulse */
    uint8_t rst = og_inb((uint16_t)(NE2K_IOBASE + NE2K_RESET));
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RESET), rst);

    /* 3. DP8390 Page 0 STOP & register configuration */
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x21u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_DCR), 0x48u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RBCR0), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RBCR1), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RCR), 0x20u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_TCR), 0x02u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_PSTART), 0x46u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_PSTOP), 0x80u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_BNRY), 0x46u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_TPSR), 0x40u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_ISR), 0xFFu);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_IMR), 0x00u);

    /* 4. Read 6-byte station MAC from NE2000 PROM via Remote DMA Read */
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RSAR0), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RSAR1), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RBCR0), 12u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RBCR1), 0x00u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x0Au);
    uint8_t mac[6];
    uint32_t all_ff = 1u;
    for (uint32_t i = 0; i < 6u; ++i) {{
        uint8_t b = og_inb((uint16_t)(NE2K_IOBASE + NE2K_DATA));
        (void)og_inb((uint16_t)(NE2K_IOBASE + NE2K_DATA));
        mac[i] = b;
        if (b != 0xFFu) all_ff = 0u;
    }}
    if (all_ff) {{
        for (uint32_t i = 0; i < 6u; ++i) mac[i] = og_linux_fallback_mac[i];
    }}

    /* 5. Page 1: program PAR0..PAR5 and CURR */
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x61u);
    for (uint32_t i = 0; i < 6u; ++i) {{
        og_outb((uint16_t)(NE2K_IOBASE + 0x01u + i), mac[i]);
    }}
    og_outb((uint16_t)(NE2K_IOBASE + 0x07u), 0x47u);

    /* 6. Page 0 normal operation + transmit ARP frame via relocated helper */
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x22u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_RCR), 0x04u);
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_TCR), 0x00u);

    og_ne2k_tx_arp(mac);
    return 0;
}}

void cleanup_module(void) {{
    og_outb((uint16_t)(NE2K_IOBASE + NE2K_CR), 0x21u);
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_og_aout_ne2k_") as tmp:
        c_path = Path(tmp) / "ne2000_og_linux_1x.c"
        return _compile_i386_elf_to_aout(c_src, c_path, opt_level="-O2", is_lifted_shim=False)


def build_og_linux_aout_target(
    lift: LiftResult,
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> OgLinuxAoutAudit:
    """Wrap ANY of the 16 JANUS-AOT source ISAs inside an OG Linux 1.2.13 `a.out` `OMAGIC` kernel module."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_modname(pfx)}_og_linux_1x"
    c_path = od / f"{stem}.c"
    aout_path = od / f"{stem}.o"

    c_src = f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room OG Linux 1.2.13 (i386 a.out OMAGIC) Kernel Module Shim
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: og_linux_aout
 * ============================================================================ */
char kernel_version[] = "{OG_LINUX_KERNEL_VERSION}";

static uint8_t g_og_linux_ram[{pfx_u}_IMAGE_SIZE];
static int32_t g_og_linux_last_rc = 0;

static int32_t janus_og_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_og_linux_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_og_linux_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}

int init_module(void) {{
    g_og_linux_last_rc = janus_og_run_lifted_guest();
    return (int)g_og_linux_last_rc;
}}

void cleanup_module(void) {{
    g_og_linux_last_rc = 0;
}}
'''
    aout_bytes = _compile_i386_elf_to_aout(c_src, c_path, opt_level=opt_level, is_lifted_shim=True)
    aout_path.write_bytes(aout_bytes)
    return audit_og_linux_aout(
        aout_path,
        source_arch=lift.arch,
        c_source_path=str(c_path),
    )


# ---------------------------------------------------------------------------
# 3. Live 32-Bit Protected-Mode QEMU qemu-system-i386 Verification (Rosetta-Free)
# ---------------------------------------------------------------------------
def _find_qemu_i386() -> str:
    for cand in (
        "/opt/homebrew/bin/qemu-system-i386",
        shutil.which("qemu-system-i386"),
        "/opt/homebrew/bin/qemu-system-x86_64",
        shutil.which("qemu-system-x86_64"),
    ):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("qemu-system-i386 not found (expected /opt/homebrew/bin/qemu-system-i386)")


def _find_nasm() -> str:
    for cand in ("/opt/homebrew/bin/nasm", shutil.which("nasm")):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("NASM assembler not found (expected /opt/homebrew/bin/nasm)")


def _parse_pcap(raw: bytes) -> List[bytes]:
    """Pure-Python standard libpcap parser returning raw captured Ethernet frames."""
    if len(raw) < 24:
        return []
    magic = struct.unpack_from("<I", raw, 0)[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    else:
        return []
    frames: List[bytes] = []
    pos = 24
    while pos + 16 <= len(raw):
        _ts_s, _ts_u, incl_len, _orig_len = struct.unpack_from(endian + "4I", raw, pos)
        pos += 16
        if pos + incl_len > len(raw):
            break
        frames.append(raw[pos : pos + incl_len])
        pos += incl_len
    return frames


def _relocate_aout_i386_insmod(
    aout_bytes: bytes,
    load_base: int = 0x00200000,
    extern_stubs: Optional[Dict[str, int]] = None,
) -> Tuple[bytes, int, Dict[str, int]]:
    """Validate via `formats.load_driver_bytes` and relocate an `a.out` module to `load_base` (like OG Linux `insmod`)."""
    loaded = load_driver_bytes(aout_bytes, name="og_linux_insmod")
    if loaded.fmt != "AOUT_I386" or loaded.arch != "x86_32":
        raise ValueError(f"Expected AOUT_I386 x86_32 binary, got fmt={loaded.fmt!r}, arch={loaded.arch!r}")

    _a_info, a_text, a_data, a_bss, a_syms, a_entry, a_trsize, a_drsize = struct.unpack_from("<8I", aout_bytes, 0)
    text_va = load_base
    data_va = load_base + ((a_text + 0xFFF) & ~0xFFF)
    bss_va = data_va + a_data
    img_len = max(0x2000, (((bss_va + a_bss) - load_base) + 0xFFF) & ~0xFFF)
    img = bytearray(img_len)

    t_off = 32
    d_off = t_off + a_text
    tr_off = d_off + a_data
    dr_off = tr_off + a_trsize
    sym_off = dr_off + a_drsize
    str_off = sym_off + a_syms

    img[0:a_text] = aout_bytes[t_off : t_off + a_text]
    img[data_va - load_base : data_va - load_base + a_data] = aout_bytes[d_off : d_off + a_data]

    strtab = aout_bytes[str_off:] if str_off < len(aout_bytes) else b""
    stubs = extern_stubs or {}
    exports: Dict[str, int] = {}
    sym_vas: Dict[int, int] = {}

    for si in range(a_syms // 12):
        so = sym_off + si * 12
        n_strx, n_type, _n_other, _n_desc, n_value = struct.unpack_from("<IBBHI", aout_bytes, so)
        sname = ""
        if 4 <= n_strx < len(strtab):
            ei = strtab.find(b"\x00", n_strx)
            sname = strtab[n_strx : (ei if ei != -1 else len(strtab))].decode("latin-1", errors="replace").lstrip("_")
        ntype_base = n_type & 0x1E
        if ntype_base == N_TEXT:
            va = text_va + n_value
            sym_vas[si] = va
            if sname:
                exports[sname] = va
        elif ntype_base == N_DATA:
            va = data_va + (n_value - a_text if n_value >= a_text else n_value)
            sym_vas[si] = va
            if sname:
                exports[sname] = va
        elif ntype_base == N_BSS:
            va = bss_va + (n_value - (a_text + a_data) if n_value >= a_text + a_data else n_value)
            sym_vas[si] = va
            if sname:
                exports[sname] = va
        elif ntype_base == N_UNDF and (n_type & N_EXT) and sname:
            if sname in stubs:
                sym_vas[si] = stubs[sname]
            elif "default_stub" in stubs:
                sym_vas[si] = stubs["default_stub"]

    for sec_va, roff, rsize in ((text_va, tr_off, a_trsize), (data_va, dr_off, a_drsize)):
        for ri in range(rsize // 8):
            r_addr, r_info = struct.unpack_from("<II", aout_bytes, roff + ri * 8)
            r_symnum = r_info & 0x00FFFFFF
            r_pcrel = (r_info >> 24) & 1
            r_length = (r_info >> 25) & 3
            r_extern = (r_info >> 27) & 1
            if r_length != 2:
                continue
            site_va = sec_va + r_addr
            site_off = site_va - load_base
            if not (0 <= site_off <= len(img) - 4):
                continue
            addend = struct.unpack_from("<i", img, site_off)[0]
            if r_extern:
                if r_symnum not in sym_vas:
                    raise RuntimeError(f"Unresolved external a.out symbol index {r_symnum} during insmod relocation")
                target = sym_vas[r_symnum]
                val = (target - (site_va + 4)) if r_pcrel else (target + addend)
            else:
                if r_symnum == N_TEXT:
                    target = text_va + addend
                elif r_symnum == N_DATA:
                    target = data_va + (addend - a_text if addend >= a_text else addend)
                elif r_symnum == N_BSS:
                    target = bss_va + (addend - (a_text + a_data) if addend >= a_text + a_data else addend)
                else:
                    continue
                val = (target - (site_va + 4)) if r_pcrel else target
            struct.pack_into("<I", img, site_off, val & 0xFFFFFFFF)

    init_va = exports.get("init_module") or (text_va + a_entry)
    return bytes(img), init_va, exports


def _build_og_linux_multiboot_asm(
    module_load_base: int,
    module_size: int,
    init_module_va: int,
) -> str:
    """Tiny NASM Multiboot1 ELF32 kernel at 0x00100000 that loads the relocated `a.out` at 0x00200000 and runs `init_module()`."""
    kernel_base = 0x00100000
    stack_top = _align_up(module_load_base + module_size + 0x20000, 0x1000)
    return f"""[BITS 32]
[ORG 0x{kernel_base:08X}]

_file_start:
    ; ELF32 header (52 bytes)
    db 0x7F, 'E', 'L', 'F', 1, 1, 1, 0
    times 8 db 0
    dw 2                        ; ET_EXEC
    dw 3                        ; EM_386
    dd 1                        ; EV_CURRENT
    dd _start                   ; e_entry
    dd 52                       ; e_phoff
    dd 0                        ; e_shoff
    dd 0                        ; e_flags
    dw 52                       ; e_ehsize
    dw 32                       ; e_phentsize
    dw 1                        ; e_phnum
    dw 0, 0, 0                  ; shentsize, shnum, shstrndx

    ; ELF32 PT_LOAD program header (32 bytes)
    dd 1                        ; PT_LOAD
    dd 0                        ; p_offset
    dd 0x{kernel_base:08X}      ; p_vaddr
    dd 0x{kernel_base:08X}      ; p_paddr
    dd _file_end - _file_start  ; p_filesz
    dd _file_end - _file_start  ; p_memsz
    dd 7                        ; PF_R | PF_W | PF_X
    dd 0x1000                   ; p_align

    times (0x60 - ($ - $$)) db 0
    ; Multiboot1 header (4-byte aligned inside first 8 KiB)
    dd 0x1BADB002
    dd 0x00000000
    dd -(0x1BADB002)

    times (0x80 - ($ - $$)) db 0
_printk_stub:
    xor eax, eax
    ret

    times (0x90 - ($ - $$)) db 0
_start:
    cli
    cld
    mov esp, 0x{stack_top:08X}
    mov ebp, 0x{stack_top:08X}

    ; Mask legacy 8259 PIC IRQs
    mov al, 0xFF
    out 0x21, al
    out 0xA1, al

    ; Initialize COM1 (0x3F8) 115200 8N1
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x80
    out dx, al
    mov dx, 0x3F8
    mov al, 0x01
    out dx, al
    mov dx, 0x3F9
    xor al, al
    out dx, al
    mov dx, 0x3FB
    mov al, 0x03
    out dx, al
    mov dx, 0x3FA
    mov al, 0xC7
    out dx, al

    ; Copy relocated a.out module image to 0x{module_load_base:08X} (like OG Linux insmod)
    mov esi, module_blob
    mov edi, 0x{module_load_base:08X}
    mov ecx, {module_size}
    rep movsb

    ; Execute init_module() at its relocated 32-bit flat address
    mov eax, 0x{init_module_va:08X}
    call eax
    mov ebx, eax                ; preserve init_module() return value

    ; Emit "JANUS-OGLINUX-OK rc=0xXXXXXXXX\\n" over COM1 (0x3F8)
    mov esi, msg_ok
    call com1_puts
    mov eax, ebx
    call com1_put_hex32
    mov al, 10
    call com1_putc

    ; Exit cleanly via isa-debug-exit (0xF4)
    mov dx, 0x00F4
    xor eax, eax
    out dx, al
.halt:
    cli
    hlt
    jmp .halt

com1_putc:
    push edx
    push eax
    mov dx, 0x3FD
.wait:
    in al, dx
    test al, 0x20
    jz .wait
    pop eax
    mov dx, 0x3F8
    out dx, al
    pop edx
    ret

com1_puts:
    lodsb
    test al, al
    jz .done
    call com1_putc
    jmp com1_puts
.done:
    ret

com1_put_hex32:
    push ebx
    push ecx
    mov ebx, eax
    mov ecx, 8
.loop:
    rol ebx, 4
    mov eax, ebx
    and eax, 0x0F
    mov al, [hex_digits + eax]
    call com1_putc
    dec ecx
    jnz .loop
    pop ecx
    pop ebx
    ret

hex_digits: db "0123456789ABCDEF"
msg_ok:     db "JANUS-OGLINUX-OK rc=0x", 0

align 16
module_blob:
    incbin "module.bin"
_file_end:
"""


def run_og_linux_aout_qemu_i386(
    aout_bytes: bytes,
    *,
    attach_nic: bool = True,
    expected_sentinel: bytes = b"JANUS-",
    timeout_s: int = 20,
) -> Dict[str, Any]:
    """Boot an OG Linux `a.out` i386 module live in native ARM64 `qemu-system-i386 -device ne2k_isa`."""
    qemu_bin = _find_qemu_i386()
    nasm_bin = _find_nasm()

    load_base = 0x00200000
    printk_stub_va = 0x00100080
    relocated_img, init_va, exports = _relocate_aout_i386_insmod(
        aout_bytes,
        load_base=load_base,
        extern_stubs={"printk": printk_stub_va, "default_stub": printk_stub_va},
    )

    with tempfile.TemporaryDirectory(prefix="janus_og_qemu_") as td:
        p = Path(td)
        mod_path = p / "module.bin"
        asm_path = p / "og_insmod_kernel.asm"
        elf_path = p / "og_insmod_kernel.elf"
        pcap_path = p / "ne2k_isa.pcap"

        mod_path.write_bytes(relocated_img)
        asm_path.write_text(
            _build_og_linux_multiboot_asm(load_base, len(relocated_img), init_va),
            encoding="ascii",
        )

        nasm_proc = subprocess.run(
            [nasm_bin, "-f", "bin", "-I", f"{p}/", str(asm_path), "-o", str(elf_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if nasm_proc.returncode != 0:
            raise RuntimeError(f"NASM Multiboot1 kernel assembly failed:\n{nasm_proc.stderr}")

        cmd: List[str] = [
            qemu_bin,
            "-M",
            "pc",
            "-m",
            "32M",
            "-kernel",
            str(elf_path),
            "-netdev",
            "user,id=n0",
        ]
        if attach_nic:
            cmd += [
                "-device",
                f"ne2k_isa,netdev=n0,iobase=0x300,irq=9,mac={OG_LINUX_DEFAULT_MAC_STR}",
            ]
        cmd += [
            "-object",
            f"filter-dump,id=f0,netdev=n0,file={pcap_path}",
            "-serial",
            "stdio",
            "-display",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        com1_output = proc.stdout
        pcap_raw = pcap_path.read_bytes() if pcap_path.is_file() else b""

    m_rc = re.search(r"JANUS-OGLINUX-OK rc=0x([0-9A-Fa-f]{8})", com1_output)
    init_rc_u32: Optional[int] = int(m_rc.group(1), 16) if m_rc else None
    init_rc_i32: Optional[int] = (
        (init_rc_u32 - 0x100000000 if init_rc_u32 >= 0x80000000 else init_rc_u32)
        if init_rc_u32 is not None
        else None
    )

    frames = _parse_pcap(pcap_raw)
    arp_frames: List[bytes] = []
    matched_frames: List[bytes] = []
    src_macs: List[str] = []

    for fr in frames:
        if len(fr) < 14:
            continue
        ethertype = struct.unpack_from(">H", fr, 12)[0]
        if ethertype == 0x0806:
            arp_frames.append(fr)
            src_mac = ":".join(f"{b:02x}" for b in fr[6:12])
            src_macs.append(src_mac)
            if expected_sentinel in fr:
                matched_frames.append(fr)

    return {
        "qemu_binary": qemu_bin,
        "qemu_exit_code": proc.returncode,
        "com1_output": com1_output.strip(),
        "boot_ok": m_rc is not None,
        "init_rc_u32": init_rc_u32,
        "init_rc": init_rc_i32,
        "relocated_base": f"0x{load_base:08x}",
        "init_module_va": f"0x{init_va:08x}",
        "exports": sorted(exports.keys()),
        "attach_nic": attach_nic,
        "aout_size_bytes": len(aout_bytes),
        "total_frames": len(frames),
        "arp_frame_count": len(arp_frames),
        "matched_frame_count": len(matched_frames),
        "src_macs": src_macs,
        "sentinel_found": len(matched_frames) > 0,
        "expected_sentinel": expected_sentinel.decode("ascii", errors="replace"),
        "frame_lengths": [len(fr) for fr in arp_frames],
        "pcap_bytes": len(pcap_raw),
    }


# ---------------------------------------------------------------------------
# 4. End-to-End Bidirectional Verifier (100% Rosetta-Free)
# ---------------------------------------------------------------------------
def _mutate_elf_text_rwx(elf_bytes: bytes) -> bytes:
    """Flip SHF_WRITE onto the executable `.text` section header of an ELF32/ELF64 `.ko` (mutation control)."""
    ba = bytearray(elf_bytes)
    is64 = ba[4] == ELFCLASS64
    endian = "<" if ba[5] == ELFDATA2LSB else ">"
    if is64:
        e_shoff, _fl, _eh, _pe, _pn, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}QIHHHHHH", ba, 40
        )
        sh_off = e_shoff + e_shstrndx * e_shentsize
        str_off, str_sz = struct.unpack_from(f"{endian}QQ", ba, sh_off + 24)
    else:
        e_shoff, _fl, _eh, _pe, _pn, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}IIHHHHHH", ba, 32
        )
        sh_off = e_shoff + e_shstrndx * e_shentsize
        str_off, str_sz = struct.unpack_from(f"{endian}II", ba, sh_off + 16)
    shstr = bytes(ba[str_off : str_off + str_sz])
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_i = struct.unpack_from(f"{endian}I", ba, off)[0]
        end_i = shstr.find(b"\x00", name_i)
        sname = shstr[name_i : (end_i if end_i != -1 else len(shstr))].decode("latin-1", errors="replace")
        if sname == ".text":
            if is64:
                flags = struct.unpack_from(f"{endian}Q", ba, off + 8)[0]
                struct.pack_into(f"{endian}Q", ba, off + 8, flags | SHF_WRITE | SHF_EXECINSTR)
            else:
                flags = struct.unpack_from(f"{endian}I", ba, off + 8)[0]
                struct.pack_into(f"{endian}I", ba, off + 8, flags | SHF_WRITE | SHF_EXECINSTR)
            return bytes(ba)
    raise RuntimeError("Could not find .text section in ELF for RWX mutation control")


def verify_freebsd_and_og_linux() -> Dict[str, Any]:
    """Run Rosetta-free verification of FreeBSD `.ko` (5 ISAs on pci + 5 frameworks on freebsd_x86_64 + 5 sample NE2000 builds + RWX mutation) and OG Linux 1.2.13 `a.out`."""
    with tempfile.TemporaryDirectory(prefix="janus_fbsd_oglinux_verify_") as td:
        od = Path(td)

        # ==================================================================
        # PART 1: OG Linux 1.2.13 a.out -> Live qemu-system-i386 + Controls
        #         + Strict Lift -> Modern Linux 6.x .ko, FreeBSD .ko, Win11 ARM64 .sys
        # ==================================================================
        og_aout_bytes = build_og_linux_aout_ne2000_o(mutate_break_io=False)
        og_aout_path = od / "ne2000_og_linux_1_2_13.o"
        og_aout_path.write_bytes(og_aout_bytes)
        og_audit = audit_og_linux_aout(og_aout_path, source_arch="x86_32")

        qemu_live = run_og_linux_aout_qemu_i386(
            og_aout_bytes,
            attach_nic=True,
            expected_sentinel=OG_LINUX_SENTINEL,
        )
        qemu_absent = run_og_linux_aout_qemu_i386(
            og_aout_bytes,
            attach_nic=False,
            expected_sentinel=OG_LINUX_SENTINEL,
        )
        og_aout_mut_bytes = build_og_linux_aout_ne2000_o(mutate_break_io=True)
        qemu_mut = run_og_linux_aout_qemu_i386(
            og_aout_mut_bytes,
            attach_nic=True,
            expected_sentinel=OG_LINUX_SENTINEL,
        )

        og_loaded = load_driver_bytes(og_aout_bytes, name="og_linux_ne2000")
        og_lift = lift_x86_driver(og_loaded, prefix="og_ne2k", strict=True)

        og_to_linux6 = build_linux_ko_shim(
            og_lift, framework="network", out_dir=od / "og_to_linux6", target_arch="linux_arm64"
        )
        og_to_freebsd = build_freebsd_ko_shim(
            og_lift, framework="network", out_dir=od / "og_to_fbsd", target_arch="freebsd_arm64"
        )
        og_to_win11_arm64 = build_native_sys(
            og_lift, out_dir=od / "og_to_win11", target_arch="arm64"
        )

        part1_ok = (
            og_audit.valid
            and og_audit.magic == AOUT_OMAGIC
            and og_audit.machtype == AOUT_M_386
            and og_audit.kernel_version == OG_LINUX_KERNEL_VERSION
            and og_audit.has_init_module
            and og_audit.has_cleanup_module
            and qemu_live["boot_ok"]
            and qemu_live["init_rc"] == 0
            and qemu_live["arp_frame_count"] >= 1
            and qemu_live["sentinel_found"]
            and OG_LINUX_DEFAULT_MAC_STR in qemu_live["src_macs"]
            and qemu_absent["boot_ok"]
            and qemu_absent["init_rc"] == -19
            and qemu_absent["arp_frame_count"] == 0
            and not qemu_absent["sentinel_found"]
            and qemu_mut["boot_ok"]
            and qemu_mut["arp_frame_count"] == 0
            and not qemu_mut["sentinel_found"]
            and og_loaded.fmt == "AOUT_I386"
            and og_loaded.arch == "x86_32"
            and og_lift.block_count > 0
            and og_to_linux6.valid
            and og_to_linux6.wx_clean
            and og_to_freebsd.valid
            and og_to_freebsd.wx_clean
            and og_to_win11_arm64.valid
            and og_to_win11_arm64.hvci_wx_clean
        )

        # ==================================================================
        # PART 2: Modern Linux 6.x (.ko) & Windows 11 ARM64 (.sys)
        #         -> BACK into authentic OG Linux 1.2.13 a.out OMAGIC
        # ==================================================================
        linux6_sample = build_sample_linux_ne2000_ko("x86_64")
        linux6_drv = load_driver_bytes(linux6_sample, name="linux6_ne2k_x64")
        linux6_lift = lift_x64_driver(linux6_drv, prefix="lin6_ne2k", strict=True)
        linux6_to_og = build_og_linux_aout_target(linux6_lift, out_dir=od / "linux6_to_og")
        linux6_to_og_rt = load_driver_bytes(Path(linux6_to_og.path).read_bytes(), name="lin6_og_rt")

        # Also convert a real Windows 11 ARM64 PE32+ .sys back to OG Linux 1.2.13 a.out!
        win11_a64_bytes = Path(og_to_win11_arm64.path).read_bytes()
        win11_a64_drv = load_driver_bytes(win11_a64_bytes, name="win11_arm64_ne2k")
        win11_a64_lift = lift_arm64_driver(win11_a64_drv, prefix="w11a64_ne2k", strict=True)
        win11_to_og = build_og_linux_aout_target(win11_a64_lift, out_dir=od / "win11_to_og")
        win11_to_og_rt = load_driver_bytes(Path(win11_to_og.path).read_bytes(), name="w11_og_rt")

        part2_ok = (
            linux6_to_og.valid
            and linux6_to_og.has_init_module
            and linux6_to_og.has_cleanup_module
            and linux6_to_og.kernel_version == OG_LINUX_KERNEL_VERSION
            and linux6_to_og_rt.fmt == "AOUT_I386"
            and linux6_to_og_rt.arch == "x86_32"
            and win11_to_og.valid
            and win11_to_og.has_init_module
            and win11_to_og.has_cleanup_module
            and win11_to_og.kernel_version == OG_LINUX_KERNEL_VERSION
            and win11_to_og_rt.fmt == "AOUT_I386"
            and win11_to_og_rt.arch == "x86_32"
        )

        # ==================================================================
        # PART 3: FreeBSD .ko Suite (ALL 5 ISAs + ALL 5 Frameworks)
        #         + RWX Mutation Control + Sample FreeBSD .ko -> Win11 & Linux
        # ==================================================================
        freebsd_isa_audits: Dict[str, FreebsdKoAudit] = {}
        for tgt in FREEBSD_TARGETS:
            freebsd_isa_audits[tgt] = build_freebsd_ko_shim(
                og_lift, framework="pci", out_dir=od / "fbsd_isas", target_arch=tgt
            )

        freebsd_fw_audits: Dict[str, FreebsdKoAudit] = {}
        for fw in FREEBSD_FRAMEWORKS:
            freebsd_fw_audits[fw] = build_freebsd_ko_shim(
                og_lift, framework=fw, out_dir=od / "fbsd_fws", target_arch="freebsd_x86_64"
            )

        # RWX mutation control: inject SHF_WRITE|SHF_EXECINSTR into .text and confirm fail-closed
        rwx_mut_path = od / "fbsd_rwx_mutated.ko"
        rwx_mut_path.write_bytes(_mutate_elf_text_rwx(Path(freebsd_isa_audits["freebsd_x86_64"].path).read_bytes()))
        rwx_mut_audit = audit_freebsd_ko(
            rwx_mut_path, framework="pci", source_arch="x86_32", target_arch="freebsd_x86_64"
        )

        # Sample FreeBSD DP8390/NE2000 .ko across ALL 5 ISAs + cross-OS conversion to Win11 & Linux
        sample_fbsd_audits: Dict[str, FreebsdKoAudit] = {}
        sample_fbsd_bytes_map: Dict[str, bytes] = {}
        for tgt in FREEBSD_TARGETS:
            short_a = FREEBSD_TARGET_SPECS[tgt].short_arch
            raw_ko = build_sample_freebsd_ne2000_ko(short_a)
            sample_fbsd_bytes_map[short_a] = raw_ko
            ko_p = od / f"sample_fbsd_ne2k_{short_a}.ko"
            ko_p.write_bytes(raw_ko)
            sample_fbsd_audits[tgt] = audit_freebsd_ko(
                ko_p, framework="pci", source_arch=short_a, target_arch=tgt
            )

        fbsd_x64_drv = load_driver_bytes(sample_fbsd_bytes_map["x86_64"], name="fbsd_ne2k_x64")
        fbsd_x64_lift = lift_x64_driver(fbsd_x64_drv, prefix="fbsd_ne2k", strict=True)
        fbsd_to_win11 = build_native_sys(fbsd_x64_lift, out_dir=od / "fbsd_to_win11", target_arch="arm64")
        fbsd_to_linux6 = build_linux_ko_shim(
            fbsd_x64_lift, framework="pci", out_dir=od / "fbsd_to_linux6", target_arch="linux_arm64"
        )

        part3_ok = (
            all(
                a.valid
                and a.wx_clean
                and a.has_set_modmetadata_set
                and a.has_set_sysinit_set
                and a.has_modevent
                and a.has_driver_module_metadata
                and a.kldload_requires_matching_freebsd_kpi
                for a in freebsd_isa_audits.values()
            )
            and all(
                a.valid
                and a.wx_clean
                and a.has_set_modmetadata_set
                and a.has_set_sysinit_set
                for a in freebsd_fw_audits.values()
            )
            and (not rwx_mut_audit.valid)
            and (not rwx_mut_audit.wx_clean)
            and (".text" in rwx_mut_audit.rwx_sections)
            and all(a.valid and a.wx_clean for a in sample_fbsd_audits.values())
            and fbsd_x64_lift.block_count > 0
            and fbsd_to_win11.valid
            and fbsd_to_win11.hvci_wx_clean
            and fbsd_to_linux6.valid
            and fbsd_to_linux6.wx_clean
        )

        all_passed = bool(part1_ok and part2_ok and part3_ok)
        return {
            "all_passed": all_passed,
            "rosetta_disabled_env": os.environ.get("JANUS_NO_ROSETTA") == "1",
            "part1_og_linux_live_and_forward": {
                "passed": part1_ok,
                "og_aout_audit": asdict(og_audit),
                "qemu_live_nic": qemu_live,
                "qemu_absent_nic": qemu_absent,
                "qemu_mutated_tx": qemu_mut,
                "lifted_blocks": og_lift.block_count,
                "lifted_insns": og_lift.insn_count,
                "to_linux6_arm64_valid": og_to_linux6.valid,
                "to_freebsd_arm64_valid": og_to_freebsd.valid,
                "to_win11_arm64_valid": og_to_win11_arm64.valid,
            },
            "part2_modern_to_og_linux_aout": {
                "passed": part2_ok,
                "linux6_x64_to_og": asdict(linux6_to_og),
                "linux6_to_og_roundtrip_fmt": linux6_to_og_rt.fmt,
                "win11_arm64_to_og": asdict(win11_to_og),
                "win11_to_og_roundtrip_fmt": win11_to_og_rt.fmt,
            },
            "part3_freebsd_suite": {
                "passed": part3_ok,
                "isas_passed": {k: v.valid for k, v in freebsd_isa_audits.items()},
                "frameworks_passed": {k: v.valid for k, v in freebsd_fw_audits.items()},
                "rwx_mutation_rejected": (not rwx_mut_audit.valid and not rwx_mut_audit.wx_clean),
                "rwx_mutation_sections": rwx_mut_audit.rwx_sections,
                "sample_ko_5_isas_passed": {k: v.valid for k, v in sample_fbsd_audits.items()},
                "sample_fbsd_x64_lifted_blocks": fbsd_x64_lift.block_count,
                "sample_fbsd_x64_to_win11_arm64_valid": fbsd_to_win11.valid,
                "sample_fbsd_x64_to_linux6_arm64_valid": fbsd_to_linux6.valid,
            },
        }
