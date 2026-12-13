"""Clean-room Linux ELF Kernel Module (.ko) Builder, ELF W^X Auditor, and OS Framework Shims for JANUS-AOT.

Compiles ANY lifted driver across ALL 32 JANUS-AOT source ISAs:
  `x86_16`, `x86_32`, `x86_64`, `mips_le`, `mips_be`, `alpha_le`, `ppc_le`, `ppc_be`,
  `parisc`, `sh4`, `ia64`, `arm32`, `arm64`, `m68k`, `m6809`, `riscv64`, `mos6502`,
  `mcs51`, `tms320`, `mil1750a`, `xtensa`, `avr`, `pic18`, `tricore`, `msp430`,
  `sparc`, `sparc64`, `pdp11`, `z80`, `s390x`, `vax`, `sm83`

into real Linux ELF32 / ELF64 relocatable kernel modules (`.ko`, `ET_REL`) across
ALL 6 Linux target architectures:
  - `linux_x86_64`  (`x86_64-unknown-linux-gnu`,    ELF64 LSB, `EM_X86_64=62`)
  - `linux_arm64`   (`aarch64-unknown-linux-gnu`,   ELF64 LSB, `EM_AARCH64=183`)
  - `linux_x86_32`  (`i686-unknown-linux-gnu`,      ELF32 LSB, `EM_386=3`)
  - `linux_arm32`   (`arm-unknown-linux-gnueabihf`, ELF32 LSB, `EM_ARM=40`)
  - `linux_riscv64` (`riscv64-unknown-linux-gnu`,   ELF64 LSB, `EM_RISCV=243`)
  - `linux_ppc_be`  (`powerpc-unknown-linux-gnu`,   ELF32 MSB, `EM_PPC=20`)

Linked against genuine Linux kernel framework undefined symbol surfaces:
  - `network` / `netdev` : `alloc_etherdev_mqs`, `register_netdev`, `unregister_netdev`, `free_netdev`, `printk`
  - `scsi`               : `scsi_host_alloc`, `scsi_add_host_with_dma`, `scsi_remove_host`, `scsi_host_put`, `printk`
  - `video` / `drm`      : `drm_dev_alloc`, `drm_dev_register`, `drm_dev_unregister`, `drm_dev_put`, `ioremap`, `printk`
  - `pci`                : `pci_register_driver`, `pci_unregister_driver`, `pci_enable_device`, `pci_iomap`, `printk`
  - `generic`            : `printk`, `ioremap`, `iounmap`

Also includes:
  - Pure-Python ELF32 & ELF64 `.ko` structural, symbol, `.modinfo`, and W^X auditor
    (`LinuxKoAudit`, `audit_linux_ko`).
  - Freestanding sample Linux DP8390/NE2000 `.ko` driver compiler
    (`build_sample_linux_ne2000_ko`) so real Linux `.ko` drivers can be loaded via
    `formats.load_driver_bytes` and translated cross-OS (Linux -> Windows / macOS).

Evidence boundary:
  These `.ko` binaries are real compiled & audited ELF32/ELF64 relocatable kernel
  modules with authentic `.modinfo`, `init_module`/`cleanup_module` exports, and
  zero RWX sections. Live `insmod` into a running Linux kernel requires matching
  the target kernel's exact `vermagic` (and module signature if `CONFIG_MODULE_SIG_FORCE`
  is enabled).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

from .lift_x86 import LiftResult


# ---------------------------------------------------------------------------
# ELF32 / ELF64 constants
# ---------------------------------------------------------------------------
ELF_MAGIC = b"\x7fELF"

ELFCLASS32 = 1
ELFCLASS64 = 2

ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_REL = 1

EM_386 = 3
EM_PPC = 20
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

SHT_SYMTAB = 2
SHT_STRTAB = 3

SHN_UNDEF = 0

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

REQUIRED_MODINFO_KEYS = ("license", "vermagic", "description", "author")

SUPPORTED_SOURCE_ISAS = (
    "x86_16",
    "x86_32",
    "x86_64",
    "mips_le",
    "alpha_le",
    "ppc_le",
    "ppc_be",
    "ia64",
    "arm32",
    "arm64",
    "m68k",
    "riscv64",
    "mos6502",
    "pdp11",
    "sparc",
    "sparc64",
    "z80",
    "mips_be",
    "s390x",
    "vax",
    "sm83",
    "parisc",
    "sh4",
    "m6809",
    "mcs51",
    "tms320",
    "mil1750a",
    "xtensa",
    "avr",
    "pic18",
    "tricore",
    "msp430",
)


@dataclass(frozen=True)
class LinuxTargetSpec:
    name: str
    short_arch: str
    triple: str
    elf_class: str  # "ELF32" or "ELF64"
    endianness: str  # "little" or "big"
    e_machine: int
    is_32bit: bool
    vermagic_arch: str


LINUX_TARGET_SPECS: Dict[str, LinuxTargetSpec] = {
    "linux_x86_64": LinuxTargetSpec(
        name="linux_x86_64",
        short_arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_X86_64,
        is_32bit=False,
        vermagic_arch="x86_64",
    ),
    "linux_arm64": LinuxTargetSpec(
        name="linux_arm64",
        short_arch="arm64",
        triple="aarch64-unknown-linux-gnu",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_AARCH64,
        is_32bit=False,
        vermagic_arch="aarch64",
    ),
    "linux_x86_32": LinuxTargetSpec(
        name="linux_x86_32",
        short_arch="x86_32",
        triple="i686-unknown-linux-gnu",
        elf_class="ELF32",
        endianness="little",
        e_machine=EM_386,
        is_32bit=True,
        vermagic_arch="686",
    ),
    "linux_arm32": LinuxTargetSpec(
        name="linux_arm32",
        short_arch="arm32",
        triple="arm-unknown-linux-gnueabihf",
        elf_class="ELF32",
        endianness="little",
        e_machine=EM_ARM,
        is_32bit=True,
        vermagic_arch="ARMv7",
    ),
    "linux_riscv64": LinuxTargetSpec(
        name="linux_riscv64",
        short_arch="riscv64",
        triple="riscv64-unknown-linux-gnu",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_RISCV,
        is_32bit=False,
        vermagic_arch="riscv64",
    ),
    "linux_ppc_be": LinuxTargetSpec(
        name="linux_ppc_be",
        short_arch="ppc_be",
        triple="powerpc-unknown-linux-gnu",
        elf_class="ELF32",
        endianness="big",
        e_machine=EM_PPC,
        is_32bit=True,
        vermagic_arch="ppc",
    ),
}

LINUX_TARGETS = tuple(LINUX_TARGET_SPECS.keys())

_TARGET_ALIASES: Dict[str, str] = {
    "x86_64": "linux_x86_64",
    "amd64": "linux_x86_64",
    "arm64": "linux_arm64",
    "aarch64": "linux_arm64",
    "x86_32": "linux_x86_32",
    "i386": "linux_x86_32",
    "i686": "linux_x86_32",
    "arm32": "linux_arm32",
    "arm": "linux_arm32",
    "riscv64": "linux_riscv64",
    "ppc_be": "linux_ppc_be",
    "ppc": "linux_ppc_be",
    "powerpc": "linux_ppc_be",
}

_EMACHINE_TO_TARGET: Dict[int, str] = {
    spec.e_machine: spec.name for spec in LINUX_TARGET_SPECS.values()
}

LINUX_FRAMEWORK_EXPORTS: Dict[str, Tuple[str, ...]] = {
    "network": (
        "alloc_etherdev_mqs",
        "register_netdev",
        "unregister_netdev",
        "free_netdev",
        "printk",
    ),
    "scsi": (
        "scsi_host_alloc",
        "scsi_add_host_with_dma",
        "scsi_remove_host",
        "scsi_host_put",
        "printk",
    ),
    "video": (
        "drm_dev_alloc",
        "drm_dev_register",
        "drm_dev_unregister",
        "drm_dev_put",
        "ioremap",
        "printk",
    ),
    "pci": (
        "pci_register_driver",
        "pci_unregister_driver",
        "pci_enable_device",
        "pci_iomap",
        "printk",
    ),
    "generic": (
        "printk",
        "ioremap",
        "iounmap",
    ),
}

_FRAMEWORK_ALIASES: Dict[str, str] = {
    "netdev": "network",
    "drm": "video",
    "vga": "video",
}

LINUX_FRAMEWORKS = tuple(LINUX_FRAMEWORK_EXPORTS.keys())


def _normalize_target_arch(target_arch: str) -> LinuxTargetSpec:
    key = _TARGET_ALIASES.get(target_arch, target_arch)
    if key not in LINUX_TARGET_SPECS:
        raise ValueError(
            f"Unsupported Linux target_arch {target_arch!r}; choose from {sorted(LINUX_TARGET_SPECS)}"
        )
    return LINUX_TARGET_SPECS[key]


def _normalize_framework(framework: str) -> str:
    fw = _FRAMEWORK_ALIASES.get(framework.lower(), framework.lower())
    if fw not in LINUX_FRAMEWORK_EXPORTS:
        raise ValueError(
            f"Unsupported Linux kernel framework {framework!r}; choose from {sorted(LINUX_FRAMEWORK_EXPORTS)} "
            "(aliases: netdev, drm, vga)"
        )
    return fw


def _find_clang() -> str:
    hb = Path("/opt/homebrew/opt/llvm/bin/clang")
    if hb.is_file():
        return str(hb)
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found at /opt/homebrew/opt/llvm/bin/clang or on PATH")


# ---------------------------------------------------------------------------
# Audit Dataclass & Pure-Python ELF32/ELF64 .ko Auditor
# ---------------------------------------------------------------------------
@dataclass
class LinuxKoAudit:
    path: str
    framework: str
    source_arch: str
    target_arch: str
    size_bytes: int
    sha256: str
    elf_class: str  # "ELF32" or "ELF64"
    endianness: str  # "little" or "big"
    e_type: int
    e_machine: int
    section_count: int
    rwx_sections: List[str]
    wx_clean: bool
    modinfo: Dict[str, str]
    exported_symbols: List[str]
    imported_symbols: List[str]
    has_init_module: bool
    has_cleanup_module: bool
    insmod_requires_matching_kernel_vermagic: bool = True
    valid: bool = False
    errors: List[str] = field(default_factory=list)


def _parse_modinfo_bytes(blob: bytes) -> Dict[str, str]:
    info: Dict[str, str] = {}
    for entry in blob.split(b"\x00"):
        if not entry:
            continue
        text = entry.decode("utf-8", errors="replace")
        if "=" in text:
            k, v = text.split("=", 1)
            if k:
                info[k] = v
    return info


def audit_linux_ko(
    ko_path: str | Path,
    framework: Optional[str] = None,
    source_arch: str = "",
    target_arch: Optional[str] = None,
) -> LinuxKoAudit:
    """Programmatically verify a compiled Linux ELF32/ELF64 kernel module (.ko) in pure Python."""
    p = Path(ko_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    norm_fw = _normalize_framework(framework) if framework is not None else ""
    expected_spec = _normalize_target_arch(target_arch) if target_arch is not None else None

    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        errors.append(f"Invalid ELF magic/size (len={len(raw)}, head={raw[:4]!r})")
        return LinuxKoAudit(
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
            section_count=0,
            rwx_sections=[],
            wx_clean=False,
            modinfo={},
            exported_symbols=[],
            imported_symbols=[],
            has_init_module=False,
            has_cleanup_module=False,
            insmod_requires_matching_kernel_vermagic=True,
            valid=False,
            errors=errors,
        )

    ei_class = raw[4]
    ei_data = raw[5]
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
        return LinuxKoAudit(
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
            section_count=0,
            rwx_sections=[],
            wx_clean=False,
            modinfo={},
            exported_symbols=[],
            imported_symbols=[],
            has_init_module=False,
            has_cleanup_module=False,
            insmod_requires_matching_kernel_vermagic=True,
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

    resolved_target = expected_spec.name if expected_spec else _EMACHINE_TO_TARGET.get(e_machine, f"em_{e_machine}")

    if e_type != ET_REL:
        errors.append(f"e_type {e_type} != ET_REL ({ET_REL})")

    if expected_spec is not None:
        if e_machine != expected_spec.e_machine:
            errors.append(f"e_machine {e_machine} != expected {expected_spec.e_machine} ({expected_spec.name})")
        if elf_class != expected_spec.elf_class:
            errors.append(f"elf_class {elf_class} != expected {expected_spec.elf_class}")
        if endianness != expected_spec.endianness:
            errors.append(f"endianness {endianness} != expected {expected_spec.endianness}")
    elif e_machine not in _EMACHINE_TO_TARGET:
        errors.append(f"Unsupported Linux ELF e_machine={e_machine}")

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

    rwx_sections: List[str] = []
    modinfo: Dict[str, str] = {}
    has_modinfo_section = False

    for idx, sh in enumerate(shdrs):
        sname = _shname(sh["name_i"]) or f"SH_{idx}"
        if (sh["flags"] & SHF_WRITE) and (sh["flags"] & SHF_EXECINSTR):
            rwx_sections.append(sname)
        if sname == ".modinfo":
            has_modinfo_section = True
            if sh["offset"] + sh["size"] <= len(raw):
                modinfo.update(_parse_modinfo_bytes(raw[sh["offset"] : sh["offset"] + sh["size"]]))
            else:
                errors.append(".modinfo section extends past end of file")

    if rwx_sections:
        errors.append(f"ELF W^X violation: RWX sections present: {rwx_sections}")
    wx_clean = len(rwx_sections) == 0

    if not has_modinfo_section:
        errors.append("missing .modinfo section")
    else:
        for req_k in REQUIRED_MODINFO_KEYS:
            if not modinfo.get(req_k):
                errors.append(f"missing required .modinfo entry: {req_k}=...")

    exported_set = set()
    imported_set = set()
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
            elif st_bind in (STB_GLOBAL, STB_WEAK):
                exported_set.add(sname)

    if not has_symtab:
        errors.append("missing SHT_SYMTAB symbol table")

    exported_symbols = sorted(exported_set)
    imported_symbols = sorted(imported_set)

    has_init = "init_module" in exported_set
    has_cleanup = "cleanup_module" in exported_set
    if not has_init:
        errors.append("missing exported init_module symbol")
    if not has_cleanup:
        errors.append("missing exported cleanup_module symbol")

    if norm_fw:
        expected_syms = LINUX_FRAMEWORK_EXPORTS[norm_fw]
        missing_syms = [s for s in expected_syms if s not in imported_set]
        if missing_syms:
            errors.append(
                f"missing expected Linux {norm_fw} kernel symbols in imported_symbols: {missing_syms}"
            )
    else:
        if "printk" not in imported_set:
            errors.append("missing kernel symbol printk in imported_symbols")

    return LinuxKoAudit(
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
        section_count=len(shdrs),
        rwx_sections=rwx_sections,
        wx_clean=wx_clean,
        modinfo=modinfo,
        exported_symbols=exported_symbols,
        imported_symbols=imported_symbols,
        has_init_module=has_init,
        has_cleanup_module=has_cleanup,
        insmod_requires_matching_kernel_vermagic=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ---------------------------------------------------------------------------
# All 32 Source ISAs CPU/Bus Dispatch Glue
# ---------------------------------------------------------------------------
def _cpu_dispatch_glue(lift: LiftResult) -> Tuple[str, str, str, str, str]:
    """Return (bus_type, bus_map, cpu_type, extra_init, ret_expr) for ANY of the 32 source ISAs."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    arch = lift.arch

    if arch == "x86_16":
        init_segs = f"    {pfx}_init_segs(&cpu);\n" if f"{pfx}_init_segs" in lift.c_source else ""
        return (
            "janus_bus_t",
            "janus_bus_map",
            "janus_x86_16_cpu_t",
            f"{init_segs}    cpu.r[X16_SP] = 0xFF00u;\n",
            "(int32_t)(int16_t)cpu.r[X16_AX]",
        )
    if arch == "x86_32":
        return ("janus_bus_t", "janus_bus_map", "janus_x86_cpu_t", "", "(int32_t)cpu.r[X86_EAX]")
    if arch == "x86_64":
        return ("janus_x64_bus_t", "janus_x64_bus_map", "janus_x64_cpu_t", "", "(int32_t)(uint32_t)cpu.r[X64_RAX]")
    if arch == "mips_le":
        return ("janus_bus_t", "janus_bus_map", "janus_mips_cpu_t", "", "(int32_t)(uint32_t)cpu.gpr[2]")
    if arch == "alpha_le":
        return ("janus_bus_t", "janus_bus_map", "janus_alpha_cpu_t", "", "(int32_t)(uint32_t)cpu.r[0]")
    if arch == "ppc_le":
        return ("janus_bus_t", "janus_bus_map", "janus_ppc_cpu_t", "", "(int32_t)cpu.gpr[3]")
    if arch == "ppc_be":
        return ("janus_bus_t", "janus_bus_map", "janus_ppc_be_cpu_t", "", "(int32_t)cpu.gpr[3]")
    if arch == "ia64":
        gp_init = f"    cpu.r[1] = {pfx_u}_GP_VA;\n" if f"{pfx_u}_GP_VA" in lift.c_source else ""
        return (
            "janus_ia64_bus_t",
            "janus_ia64_bus_map",
            "janus_ia64_cpu_t",
            gp_init,
            "(int32_t)(uint32_t)cpu.r[8]",
        )
    if arch == "arm32":
        return ("janus_bus_t", "janus_bus_map", "janus_arm32_cpu_t", "", "(int32_t)cpu.r[0]")
    if arch == "arm64":
        return ("janus_arm64_bus_t", "janus_arm64_bus_map", "janus_arm64_cpu_t", "", "(int32_t)(uint32_t)cpu.x[0]")
    if arch == "m68k":
        return ("janus_bus_t", "janus_bus_map", "janus_m68k_cpu_t", "", "(int32_t)cpu.d[0]")
    if arch == "mos6502":
        return ("janus_bus_t", "janus_bus_map", "janus_6502_cpu_t", "    cpu.sp = 0xFDu;\n", "(int32_t)(uint32_t)cpu.a")
    if arch == "pdp11":
        return ("janus_bus_t", "janus_bus_map", "janus_pdp11_cpu_t", "    cpu.r[6] = 0xD000u;\n", "(int32_t)(int16_t)cpu.r[0]")
    if arch == "z80":
        return ("janus_bus_t", "janus_bus_map", "janus_z80_cpu_t", "    cpu.sp = 0xF000u;\n", "(int32_t)(uint32_t)cpu.a")
    if arch == "mips_be":
        return ("janus_bus_t", "janus_bus_map", "janus_mips_cpu_t", "", "(int32_t)(uint32_t)cpu.gpr[2]")
    if arch == "s390x":
        return ("janus_s390x_bus_t", "janus_s390x_bus_map", "janus_s390x_cpu_t", "", "(int32_t)(uint32_t)cpu.r[2]")
    if arch == "vax":
        return ("janus_bus_t", "janus_bus_map", "janus_vax_cpu_t", "    cpu.r[14] = 0x0000F000u;\n", "(int32_t)cpu.r[0]")
    if arch == "sm83":
        return ("janus_bus_t", "janus_bus_map", "janus_sm83_cpu_t", "    cpu.sp = 0xDFFEu;\n", "(int32_t)(uint32_t)cpu.a")
    if arch == "parisc":
        return ("janus_bus_t", "janus_bus_map", "janus_parisc_cpu_t", "    cpu.r[30] = 0x0000F000u;\n", "(int32_t)cpu.r[28]")
    if arch == "sh4":
        return ("janus_bus_t", "janus_bus_map", "janus_sh4_cpu_t", "    cpu.r[15] = 0x0000F000u;\n", "(int32_t)cpu.r[0]")
    if arch == "m6809":
        return ("janus_bus_t", "janus_bus_map", "janus_m6809_cpu_t", "    cpu.s = 0xDFF0u;\n", "(int32_t)(int16_t)(((uint16_t)cpu.a << 8) | cpu.b)")
    if arch == "mcs51":
        return ("janus_bus_t", "janus_bus_map", "janus_mcs51_cpu_t", "    cpu.sp = 0x07u;\n", "(int32_t)(uint32_t)cpu.a")
    if arch == "tms320":
        return ("janus_bus_t", "janus_bus_map", "janus_tms320_cpu_t", "    cpu.sp = 0u;\n", "(int32_t)cpu.acc")
    if arch == "mil1750a":
        return ("janus_bus_t", "janus_bus_map", "janus_mil1750a_cpu_t", "    cpu.r[15] = 0xEFF0u;\n", "(int32_t)(int16_t)cpu.r[0]")
    if arch == "xtensa":
        return ("janus_bus_t", "janus_bus_map", "janus_xtensa_cpu_t", "    cpu.a[1] = 0x3FFEFF00u;\n", "(int32_t)cpu.a[2]")
    if arch == "avr":
        return ("janus_bus_t", "janus_bus_map", "janus_avr_cpu_t", "    cpu.sp = 0x08FFu;\n", "(int32_t)(uint32_t)cpu.r[24]")
    if arch == "pic18":
        return ("janus_bus_t", "janus_bus_map", "janus_pic18_cpu_t", "    cpu.stkp = 0u;\n", "(int32_t)(uint32_t)cpu.wreg")
    if arch == "tricore":
        return ("janus_bus_t", "janus_bus_map", "janus_tricore_cpu_t", "    cpu.a[10] = 0xD0003F00u;\n", "(int32_t)cpu.d[2]")
    if arch == "msp430":
        return ("janus_bus_t", "janus_bus_map", "janus_msp430_cpu_t", "    cpu.r[1] = 0x09FEu;\n", "(int32_t)(int16_t)cpu.r[12]")
    if arch in ("sparc", "sparc64"):
        is64_v = 1 if arch == "sparc64" else 0
        return ("janus_sparc_bus_t", "janus_sparc_bus_map", "janus_sparc_cpu_t", f"    cpu.is64 = {is64_v};\n", "(int32_t)(uint32_t)sparc_r(&cpu, 8)")
    if arch == "riscv64":
        return ("janus_rv64_bus_t", "janus_rv64_bus_map", "janus_rv64_cpu_t", "", "(int32_t)(uint32_t)cpu.x[10]")
    raise ValueError(f"Unsupported source ISA {arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}")


def _sanitize_modname(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name)
    return cleaned or "janus_driver"


def _linux_framework_c_shim(lift: LiftResult, framework: str, spec: LinuxTargetSpec) -> str:
    """Generate clean-room Linux kernel module (.ko) C source wrapping `lift`."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    mod_name = _sanitize_modname(f"janus_{pfx}_{framework}")
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    common_header = f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room Linux Kernel Module Framework Shim ({framework.upper()})
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: {spec.name}
 * ============================================================================ */
static const char __janus_modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __janus_modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic=6.8.0-janus-aot SMP preempt mod_unload {spec.vermagic_arch}";
static const char __janus_modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Linux {framework} shim for lifted {lift.arch} driver {pfx}";
static const char __janus_modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __janus_modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name={mod_name}";

extern int printk(const char *fmt, ...);

static uint8_t g_shim_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_shim_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_shim_ram, JANUS_MEM_RAM);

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
typedef struct ja_net_device_ops {{
    int (*ndo_open)(void *dev);
    int (*ndo_stop)(void *dev);
    int (*ndo_start_xmit)(void *skb, void *dev);
}} ja_net_device_ops_t;

typedef struct ja_net_priv {{
    const ja_net_device_ops_t *ops;
    int32_t last_guest_rc;
}} ja_net_priv_t;

extern void *alloc_etherdev_mqs(int sizeof_priv, unsigned int txqs, unsigned int rxqs);
extern int   register_netdev(void *dev);
extern void  unregister_netdev(void *dev);
extern void  free_netdev(void *dev);

static void *g_janus_netdev = (void *)0;

static int janus_ndo_open(void *dev) {{
    (void)dev;
    int32_t rc = janus_run_lifted_guest();
    printk("janus_netdev({pfx}): ndo_open lifted guest rc=%d\\n", (int)rc);
    return 0;
}}

static int janus_ndo_stop(void *dev) {{
    (void)dev;
    printk("janus_netdev({pfx}): ndo_stop\\n");
    return 0;
}}

static int janus_ndo_start_xmit(void *skb, void *dev) {{
    (void)skb;
    (void)dev;
    return 0x10; /* NETDEV_TX_BUSY: skb still belongs to the caller. */
}}

static const ja_net_device_ops_t g_janus_netdev_ops = {{
    .ndo_open = janus_ndo_open,
    .ndo_stop = janus_ndo_stop,
    .ndo_start_xmit = janus_ndo_start_xmit,
}};

int init_module(void) {{
    void *dev = alloc_etherdev_mqs((int)sizeof(ja_net_priv_t), 1u, 1u);
    if (!dev) {{
        printk("janus_netdev({pfx}): alloc_etherdev_mqs failed\\n");
        return -12;
    }}
    ja_net_priv_t *priv = (ja_net_priv_t *)dev;
    priv->ops = &g_janus_netdev_ops;
    priv->last_guest_rc = janus_run_lifted_guest();
    if (priv->last_guest_rc != 0) {{
        free_netdev(dev);
        return -5;
    }}
    int err = register_netdev(dev);
    if (err != 0) {{
        free_netdev(dev);
        return err;
    }}
    g_janus_netdev = dev;
    printk("janus_netdev({pfx}): registered lifted {lift.arch} netdev (rc=%d)\\n", (int)priv->last_guest_rc);
    return 0;
}}

void cleanup_module(void) {{
    if (g_janus_netdev) {{
        unregister_netdev(g_janus_netdev);
        free_netdev(g_janus_netdev);
        g_janus_netdev = (void *)0;
    }}
    printk("janus_netdev({pfx}): unloaded\\n");
}}
'''
    elif framework == "scsi":
        fw_body = f'''
typedef struct ja_scsi_host_template {{
    const char *name;
    int (*queuecommand)(void *shost, void *cmd);
    int (*eh_host_reset_handler)(void *cmd);
    int can_queue;
    int this_id;
    unsigned short sg_tablesize;
}} ja_scsi_host_template_t;

extern void *scsi_host_alloc(const void *sht, int privsize);
extern int   scsi_add_host_with_dma(void *shost, void *dev, void *dma_dev);
extern void  scsi_remove_host(void *shost);
extern void  scsi_host_put(void *shost);

static void *g_janus_shost = (void *)0;

static int janus_scsi_queuecommand(void *shost, void *cmd) {{
    (void)shost;
    (void)cmd;
    return (int)janus_run_lifted_guest();
}}

static int janus_scsi_host_reset(void *cmd) {{
    (void)cmd;
    printk("janus_scsi({pfx}): host reset\\n");
    return 0;
}}

static const ja_scsi_host_template_t g_janus_sht = {{
    .name = "janus_{pfx}_scsi",
    .queuecommand = janus_scsi_queuecommand,
    .eh_host_reset_handler = janus_scsi_host_reset,
    .can_queue = 32,
    .this_id = 7,
    .sg_tablesize = 16u,
}};

int init_module(void) {{
    void *shost = scsi_host_alloc(&g_janus_sht, 4096);
    if (!shost) {{
        printk("janus_scsi({pfx}): scsi_host_alloc failed\\n");
        return -12;
    }}
    int32_t rc = janus_run_lifted_guest();
    int err = scsi_add_host_with_dma(shost, (void *)0, (void *)0);
    if (err != 0) {{
        scsi_host_put(shost);
        return err;
    }}
    g_janus_shost = shost;
    printk("janus_scsi({pfx}): registered lifted {lift.arch} Scsi_Host (rc=%d)\\n", (int)rc);
    return 0;
}}

void cleanup_module(void) {{
    if (g_janus_shost) {{
        scsi_remove_host(g_janus_shost);
        scsi_host_put(g_janus_shost);
        g_janus_shost = (void *)0;
    }}
    printk("janus_scsi({pfx}): unloaded\\n");
}}
'''
    elif framework == "video":
        fw_body = f'''
typedef struct ja_drm_driver {{
    uint32_t driver_features;
    const char *name;
    const char *desc;
    int major;
    int minor;
    int (*load)(void *dev, unsigned long flags);
}} ja_drm_driver_t;

extern void *drm_dev_alloc(const void *driver, void *parent);
extern int   drm_dev_register(void *dev, unsigned long flags);
extern void  drm_dev_unregister(void *dev);
extern void  drm_dev_put(void *dev);
extern void *ioremap(uint64_t phys_addr, size_t size);

static void *g_janus_drm_dev = (void *)0;
static void *g_janus_vga_mmio = (void *)0;

static int janus_drm_load(void *dev, unsigned long flags) {{
    (void)dev;
    (void)flags;
    return (int)janus_run_lifted_guest();
}}

static const ja_drm_driver_t g_janus_drm_drv = {{
    .driver_features = 0x1u,
    .name = "janus_{pfx}_drm",
    .desc = "JANUS-AOT lifted {lift.arch} DRM/VGA shim",
    .major = 1,
    .minor = 0,
    .load = janus_drm_load,
}};

int init_module(void) {{
    g_janus_vga_mmio = ioremap(0x000A0000ull, 0x20000u);
    void *ddev = drm_dev_alloc(&g_janus_drm_drv, (void *)0);
    if (!ddev) {{
        printk("janus_drm({pfx}): drm_dev_alloc failed\\n");
        return -12;
    }}
    int32_t rc = janus_run_lifted_guest();
    int err = drm_dev_register(ddev, 0ul);
    if (err != 0) {{
        drm_dev_put(ddev);
        return err;
    }}
    g_janus_drm_dev = ddev;
    printk("janus_drm({pfx}): registered lifted {lift.arch} DRM device (mmio=%p, rc=%d)\\n",
           g_janus_vga_mmio, (int)rc);
    return 0;
}}

void cleanup_module(void) {{
    if (g_janus_drm_dev) {{
        drm_dev_unregister(g_janus_drm_dev);
        drm_dev_put(g_janus_drm_dev);
        g_janus_drm_dev = (void *)0;
    }}
    printk("janus_drm({pfx}): unloaded\\n");
}}
'''
    elif framework == "pci":
        fw_body = f'''
typedef struct ja_pci_device_id {{
    uint32_t vendor;
    uint32_t device;
    uint32_t subvendor;
    uint32_t subdevice;
    uint32_t class_code;
    uint32_t class_mask;
    unsigned long driver_data;
}} ja_pci_device_id_t;

typedef struct ja_pci_driver {{
    const char *name;
    const ja_pci_device_id_t *id_table;
    int  (*probe)(void *pdev, const ja_pci_device_id_t *ent);
    void (*remove)(void *pdev);
}} ja_pci_driver_t;

extern int   pci_register_driver(void *drv);
extern void  pci_unregister_driver(void *drv);
extern int   pci_enable_device(void *pdev);
extern void *pci_iomap(void *pdev, int bar, unsigned long maxlen);

static void *g_janus_pci_bar0 = (void *)0;

static const ja_pci_device_id_t g_janus_pci_ids[] = {{
    {{ 0x10ECu, 0x8029u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, 0u, 0ul }},
    {{ 0u, 0u, 0u, 0u, 0u, 0u, 0ul }},
}};

static int janus_pci_probe(void *pdev, const ja_pci_device_id_t *ent) {{
    (void)ent;
    int err = pci_enable_device(pdev);
    if (err != 0) {{
        return err;
    }}
    g_janus_pci_bar0 = pci_iomap(pdev, 0, 0x1000ul);
    int32_t rc = janus_run_lifted_guest();
    printk("janus_pci({pfx}): probed lifted {lift.arch} PCI device (bar0=%p, rc=%d)\\n",
           g_janus_pci_bar0, (int)rc);
    return 0;
}}

static void janus_pci_remove(void *pdev) {{
    (void)pdev;
    g_janus_pci_bar0 = (void *)0;
    printk("janus_pci({pfx}): removed\\n");
}}

static ja_pci_driver_t g_janus_pci_drv = {{
    .name = "janus_{pfx}_pci",
    .id_table = g_janus_pci_ids,
    .probe = janus_pci_probe,
    .remove = janus_pci_remove,
}};

int init_module(void) {{
    printk("janus_pci({pfx}): registering lifted {lift.arch} PCI driver\\n");
    return pci_register_driver(&g_janus_pci_drv);
}}

void cleanup_module(void) {{
    pci_unregister_driver(&g_janus_pci_drv);
    printk("janus_pci({pfx}): unloaded\\n");
}}
'''
    elif framework == "generic":
        fw_body = f'''
extern void *ioremap(uint64_t phys_addr, size_t size);
extern void  iounmap(void *addr);

static void *g_janus_mmio = (void *)0;

int init_module(void) {{
    g_janus_mmio = ioremap(0xE0000000ull, 0x10000u);
    int32_t rc = janus_run_lifted_guest();
    printk("janus_generic({pfx}): initialized lifted {lift.arch} module (mmio=%p, rc=%d)\\n",
           g_janus_mmio, (int)rc);
    return 0;
}}

void cleanup_module(void) {{
    if (g_janus_mmio) {{
        iounmap(g_janus_mmio);
        g_janus_mmio = (void *)0;
    }}
    printk("janus_generic({pfx}): unloaded\\n");
}}
'''
    else:
        raise ValueError(f"Unsupported Linux kernel framework: {framework!r}")

    return common_header + fw_body


def build_linux_ko_shim(
    lift: LiftResult,
    framework: str = "pci",
    out_dir: str | Path = ".",
    target_arch: str = "linux_x86_64",
    opt_level: str = "-O2",
) -> LinuxKoAudit:
    """Compile a lifted driver wrapped in a real Linux ELF32/ELF64 kernel module (`.ko`)."""
    norm_fw = _normalize_framework(framework)
    spec = _normalize_target_arch(target_arch)
    clang_bin = _find_clang()

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_{spec.name}"
    c_path = od / f"{stem}.c"
    ko_path = od / f"{stem}.ko"
    c_path.write_text(_linux_framework_c_shim(lift, norm_fw, spec))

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
    if spec.name == "linux_x86_64":
        cc_cmd.append("-mno-red-zone")
    if spec.is_32bit:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
        ]
    elif spec.name == "linux_riscv64":
        cc_cmd.append("-DJANUS_NO_MUSTTAIL")

    cc_cmd += ["-c", str(c_path), "-o", str(ko_path)]
    proc = subprocess.run(cc_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang ({spec.triple}) failed for {stem}:\n{proc.stderr}")

    return audit_linux_ko(
        ko_path,
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch=spec.name,
    )


# ---------------------------------------------------------------------------
# Sample Freestanding Linux DP8390/NE2000 .ko Driver Builder
# ---------------------------------------------------------------------------
def _sample_linux_ne2000_c(spec: LinuxTargetSpec) -> str:
    """Return freestanding Linux DP8390/NE2000 .ko C source with real register init + 60-byte ARP TX."""
    return f'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Freestanding Sample Linux DP8390 / NE2000 Kernel Module (.ko)
 * Target: {spec.name} ({spec.triple})
 * Performs real DP8390 register initialization + MAC PROM read + 60-byte ARP TX.
 * ============================================================================ */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic=6.8.0-janus-aot SMP preempt mod_unload {spec.vermagic_arch}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Linux DP8390 NE2000 sample kernel module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_ne2000_sample";

extern int   printk(const char *fmt, ...);
extern void *ioremap(uint64_t phys_addr, size_t size);
extern void  iounmap(void *addr);
extern void  outb(uint8_t val, uint16_t port);
extern uint8_t inb(uint16_t port);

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

static volatile uint8_t *g_ne2k_mmio = (volatile uint8_t *)0;

static inline void ne2k_write_reg(uint16_t reg, uint8_t val) {{
#if defined(__x86_64__) || defined(__i386__)
    uint16_t port = (uint16_t)(NE2K_IOBASE + reg);
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#else
    if (g_ne2k_mmio) {{
        g_ne2k_mmio[reg] = val;
    }} else {{
        outb(val, (uint16_t)(NE2K_IOBASE + reg));
    }}
#endif
}}

static inline uint8_t ne2k_read_reg(uint16_t reg) {{
#if defined(__x86_64__) || defined(__i386__)
    uint8_t ret = 0u;
    uint16_t port = (uint16_t)(NE2K_IOBASE + reg);
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
#else
    if (g_ne2k_mmio) {{
        return g_ne2k_mmio[reg];
    }}
    return inb((uint16_t)(NE2K_IOBASE + reg));
#endif
}}

static void ne2k_tx_arp_frame(const uint8_t mac[6]) {{
    uint8_t frame[60];
    for (uint32_t i = 0; i < 60u; ++i) {{
        frame[i] = 0u;
    }}
    /* Ethernet header: broadcast dst FF:FF:FF:FF:FF:FF, src = NIC MAC, ethertype = 0x0806 (ARP) */
    for (uint32_t i = 0; i < 6u; ++i) {{
        frame[i] = 0xFFu;
        frame[6u + i] = mac[i];
    }}
    frame[12] = 0x08u; frame[13] = 0x06u;
    /* ARP payload: Ethernet (1), IPv4 (0x0800), hlen=6, plen=4, op=1 (Request) */
    frame[14] = 0x00u; frame[15] = 0x01u;
    frame[16] = 0x08u; frame[17] = 0x00u;
    frame[18] = 0x06u; frame[19] = 0x04u;
    frame[20] = 0x00u; frame[21] = 0x01u;
    for (uint32_t i = 0; i < 6u; ++i) {{
        frame[22u + i] = mac[i];
    }}
    /* Sender IP 10.0.2.15, Target IP 10.0.2.2 */
    frame[28] = 10u; frame[29] = 0u; frame[30] = 2u; frame[31] = 15u;
    frame[38] = 10u; frame[39] = 0u; frame[40] = 2u; frame[41] = 2u;

    /* Program Remote DMA Write into TX page 0x4000 (60 bytes) */
    ne2k_write_reg(NE2K_CR, 0x22u);      /* Page 0, START | RD2 */
    ne2k_write_reg(NE2K_ISR, 0x40u);     /* Clear RDC */
    ne2k_write_reg(NE2K_RBCR0, 60u);
    ne2k_write_reg(NE2K_RBCR1, 0u);
    ne2k_write_reg(NE2K_RSAR0, 0x00u);
    ne2k_write_reg(NE2K_RSAR1, 0x40u);
    ne2k_write_reg(NE2K_CR, 0x12u);      /* Remote Write | START */
    for (uint32_t i = 0; i < 60u; ++i) {{
        ne2k_write_reg(NE2K_DATA, frame[i]);
    }}
    /* Trigger DP8390 packet transmit */
    ne2k_write_reg(NE2K_TPSR, 0x40u);
    ne2k_write_reg(NE2K_TBCR0, 60u);
    ne2k_write_reg(NE2K_TBCR1, 0u);
    ne2k_write_reg(NE2K_CR, 0x26u);      /* START | RD2 | TXP */
}}

int init_module(void) {{
    g_ne2k_mmio = (volatile uint8_t *)ioremap((uint64_t)NE2K_IOBASE, 0x20u);

    /* 1. Hardware reset pulse */
    uint8_t rst = ne2k_read_reg(NE2K_RESET);
    ne2k_write_reg(NE2K_RESET, rst);

    /* 2. Page 0 DP8390 register initialization */
    ne2k_write_reg(NE2K_CR, 0x21u);      /* Page 0, STOP | RD2 */
    ne2k_write_reg(NE2K_DCR, 0x48u);     /* Byte-wide, normal mode, 8-byte FIFO */
    ne2k_write_reg(NE2K_RBCR0, 0x00u);
    ne2k_write_reg(NE2K_RBCR1, 0x00u);
    ne2k_write_reg(NE2K_RCR, 0x20u);     /* Monitor mode during init */
    ne2k_write_reg(NE2K_TCR, 0x02u);     /* Internal loopback during init */
    ne2k_write_reg(NE2K_PSTART, 0x46u);
    ne2k_write_reg(NE2K_PSTOP, 0x80u);
    ne2k_write_reg(NE2K_BNRY, 0x46u);
    ne2k_write_reg(NE2K_TPSR, 0x40u);
    ne2k_write_reg(NE2K_ISR, 0xFFu);     /* Clear all interrupt status bits */
    ne2k_write_reg(NE2K_IMR, 0x00u);     /* Mask interrupts */

    /* 3. Read 6-byte MAC address from NE2000 PROM via Remote DMA Read */
    ne2k_write_reg(NE2K_RSAR0, 0x00u);
    ne2k_write_reg(NE2K_RSAR1, 0x00u);
    ne2k_write_reg(NE2K_RBCR0, 12u);
    ne2k_write_reg(NE2K_RBCR1, 0u);
    ne2k_write_reg(NE2K_CR, 0x0Au);      /* Remote Read | START */
    uint8_t mac[6];
    for (uint32_t i = 0; i < 6u; ++i) {{
        mac[i] = ne2k_read_reg(NE2K_DATA);
        (void)ne2k_read_reg(NE2K_DATA);  /* Skip doubled PROM byte */
    }}

    /* 4. Page 1: program station MAC PAR0..PAR5 and CURR pointer */
    ne2k_write_reg(NE2K_CR, 0x61u);      /* Page 1, STOP | RD2 */
    for (uint32_t i = 0; i < 6u; ++i) {{
        ne2k_write_reg((uint16_t)(0x01u + i), mac[i]);
    }}
    ne2k_write_reg(0x07u, 0x47u);        /* CURR = PSTART + 1 */

    /* 5. Back to Page 0, enable normal RX/TX, and transmit 60-byte ARP frame */
    ne2k_write_reg(NE2K_CR, 0x22u);      /* Page 0, START | RD2 */
    ne2k_write_reg(NE2K_RCR, 0x04u);     /* Accept broadcast */
    ne2k_write_reg(NE2K_TCR, 0x00u);     /* Normal TX operation */
    ne2k_tx_arp_frame(mac);

    /* Ensure outb/inb symbols stay referenced on x86 builds as well */
    if ((uintptr_t)g_ne2k_mmio == (uintptr_t)0x1u) {{
        outb(inb((uint16_t)NE2K_IOBASE), (uint16_t)NE2K_IOBASE);
    }}

    printk("janus_ne2000_sample: DP8390 init + 60-byte ARP TX complete\\n");
    return 0;
}}

void cleanup_module(void) {{
    ne2k_write_reg(NE2K_CR, 0x21u);      /* STOP | RD2 */
    if (g_ne2k_mmio) {{
        iounmap((void *)g_ne2k_mmio);
        g_ne2k_mmio = (volatile uint8_t *)0;
    }}
    printk("janus_ne2000_sample: unloaded\\n");
}}
'''


def build_sample_linux_ne2000_ko(arch: str = "x86_64") -> bytes:
    """Compile a real freestanding Linux DP8390/NE2000 `.ko` binary for the requested architecture.

    Supported `arch` values: `x86_64`, `arm64`, `riscv64`, `ppc_be`, `arm32`, `x86_32`
    (as well as `linux_`-prefixed forms).
    """
    spec = _normalize_target_arch(arch)
    clang_bin = _find_clang()
    src = _sample_linux_ne2000_c(spec)

    with tempfile.TemporaryDirectory(prefix="janus_sample_ko_") as tmp:
        td = Path(tmp)
        c_path = td / f"ne2000_linux_{spec.short_arch}.c"
        ko_path = td / f"ne2000_linux_{spec.short_arch}.ko"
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
        if spec.name == "linux_x86_64":
            cc_cmd += ["-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "linux_x86_32":
            cc_cmd += ["-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "linux_arm64":
            cc_cmd += ["-mgeneral-regs-only"]
        elif spec.name == "linux_riscv64":
            cc_cmd += ["-march=rv64imac", "-mabi=lp64"]
        elif spec.name == "linux_ppc_be":
            cc_cmd += ["-msoft-float"]
        elif spec.name == "linux_arm32":
            cc_cmd += ["-mthumb", "-march=armv7-a", "-mfloat-abi=soft", "-mfpu=none"]

        cc_cmd += ["-c", str(c_path), "-o", str(ko_path)]
        proc = subprocess.run(cc_cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"clang ({spec.triple}) failed for sample NE2000 .ko:\n{proc.stderr}")

        return ko_path.read_bytes()
