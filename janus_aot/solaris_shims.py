"""Clean-room Sun Solaris / illumos DDI/DKI Kernel Driver Builder, ELF W^X Auditor,
SPARC V8/V9 Semantic Certifier, and Bilateral Verifier for JANUS-AOT (100% Rosetta-free).

Supports:
  1. Compiling ANY lifted driver across ALL 32 JANUS-AOT source ISAs:
       `x86_16`, `x86_32`, `x86_64`, `mips_le`, `mips_be`, `alpha_le`, `ppc_le`, `ppc_be`,
       `parisc`, `sh4`, `ia64`, `arm32`, `arm64`, `m68k`, `m6809`, `riscv64`, `mos6502`,
       `mcs51`, `tms320`, `mil1750a`, `xtensa`, `avr`, `pic18`, `tricore`, `msp430`,
       `pdp11`, `sparc`, `sparc64`, `z80`, `s390x`, `vax`, `sm83`
     into authentic Solaris / illumos ELF32 / ELF64 relocatable kernel modules (`ET_REL`)
     across ALL 4 Solaris target architectures:
       - `solaris_sparc`   (`sparc-unknown-elf`,        ELF32 MSB, `EM_SPARC=2`)
       - `solaris_sparc64` (`sparcv9-unknown-elf`,      ELF64 MSB, `EM_SPARCV9=43`)
       - `solaris_x86_32`  (`i686-unknown-linux-gnu`,   ELF32 LSB, `EM_386=3`)
       - `solaris_x86_64`  (`x86_64-unknown-linux-gnu`, ELF64 LSB, `EM_X86_64=62`)
     and ALL 5 Solaris DDI/DKI frameworks:
       - `network` (GLDv3: `mac_register`, `mac_unregister`, `cmn_err`)
       - `scsi`    (SCSA: `scsi_hba_tran_alloc`, `scsi_hba_attach_setup`, `scsi_hba_detach`, `scsi_hba_tran_free`, `cmn_err`)
       - `video`   (`ddi_regs_map_setup`, `ddi_regs_map_free`, `cmn_err`)
       - `pci`     (`pci_config_setup`, `pci_config_teardown`, `ddi_get8`, `ddi_put8`, `cmn_err`)
       - `generic` (`ddi_create_minor_node`, `ddi_remove_minor_node`, `cmn_err`)
     plus standard Solaris module entrypoints `_init`, `_info`, `_fini` calling
     `mod_install`, `mod_remove`, `mod_info`.
  2. Pure-Python ELF32/ELF64 Solaris module W^X and DDI/DKI symbol auditor
     (`SolarisModuleAudit`, `audit_solaris_module`).
  3. Genuine freestanding Solaris DP8390/NE2000 sample drivers
     (`build_sample_solaris_ne2000_drv`) for `sparc`, `sparc64`, `x86_32`, and `x86_64`
     with real DP8390 register init, 60-byte ARP TX (`JANUS-SOLARIS-SPARC-DDI!` /
     `JANUS-SOLARIS-X86-DDI!!`), and floating-bus absent-card guard.
  4. 8-case SPARC V8 (32-bit) and UltraSPARC V9 (64-bit) semantic certifier
     (`certify_sparc_semantics`) compiled natively to Apple Silicon ARM64 `-O2`
     with assertion-guarded mutation controls.
  5. End-to-end live bilateral verifier (`verify_solaris_bilateral`) executing lifted
     Solaris SPARC V8 and SPARC V9 NE2000 drivers live on Apple Silicon ARM64 against a
     DP8390 MMIO model (plus absent-card negative control and RWX ELF mutation control).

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
from typing import Any, Dict, List, Optional, Tuple

from .certifier import RiscCertReport
from .formats import load_driver, load_driver_bytes
from .lift_sparc import lift_sparc_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver


# ---------------------------------------------------------------------------
# ELF32 / ELF64 constants
# ---------------------------------------------------------------------------
ELF_MAGIC = b"\x7fELF"

ELFCLASS32 = 1
ELFCLASS64 = 2

ELFDATA2LSB = 1
ELFDATA2MSB = 2

ET_REL = 1

EM_SPARC = 2
EM_386 = 3
EM_SPARC32PLUS = 18
EM_SPARCV9 = 43
EM_X86_64 = 62

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

SHT_SYMTAB = 2
SHN_UNDEF = 0

STB_GLOBAL = 1
STB_WEAK = 2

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

SOLARIS_SPARC_MAC = bytes([0x52, 0x54, 0x00, 0x50, 0xA2, 0xC9])
SOLARIS_X86_MAC = bytes([0x52, 0x54, 0x00, 0x50, 0x86, 0x64])
SOLARIS_SPARC_SENTINEL = b"JANUS-SOLARIS-SPARC-DDI!"  # 24 bytes
SOLARIS_X86_SENTINEL = b"JANUS-SOLARIS-X86-DDI!!"     # 23 bytes (+ NUL = 24)


@dataclass(frozen=True)
class SolarisTargetSpec:
    name: str
    short_arch: str
    triple: str
    elf_class: str   # "ELF32" or "ELF64"
    endianness: str  # "big" or "little"
    e_machine: int
    accepted_machines: Tuple[int, ...]
    is_32bit: bool
    is_sparc: bool


SOLARIS_TARGET_SPECS: Dict[str, SolarisTargetSpec] = {
    "solaris_sparc": SolarisTargetSpec(
        name="solaris_sparc",
        short_arch="sparc",
        triple="sparc-unknown-elf",
        elf_class="ELF32",
        endianness="big",
        e_machine=EM_SPARC,
        accepted_machines=(EM_SPARC, EM_SPARC32PLUS),
        is_32bit=True,
        is_sparc=True,
    ),
    "solaris_sparc64": SolarisTargetSpec(
        name="solaris_sparc64",
        short_arch="sparc64",
        triple="sparcv9-unknown-elf",
        elf_class="ELF64",
        endianness="big",
        e_machine=EM_SPARCV9,
        accepted_machines=(EM_SPARCV9,),
        is_32bit=False,
        is_sparc=True,
    ),
    "solaris_x86_32": SolarisTargetSpec(
        name="solaris_x86_32",
        short_arch="x86_32",
        triple="i686-unknown-linux-gnu",
        elf_class="ELF32",
        endianness="little",
        e_machine=EM_386,
        accepted_machines=(EM_386,),
        is_32bit=True,
        is_sparc=False,
    ),
    "solaris_x86_64": SolarisTargetSpec(
        name="solaris_x86_64",
        short_arch="x86_64",
        triple="x86_64-unknown-linux-gnu",
        elf_class="ELF64",
        endianness="little",
        e_machine=EM_X86_64,
        accepted_machines=(EM_X86_64,),
        is_32bit=False,
        is_sparc=False,
    ),
}

SOLARIS_TARGETS = ("solaris_sparc", "solaris_sparc64", "solaris_x86_32", "solaris_x86_64")

_TARGET_ALIASES: Dict[str, str] = {
    "sparc": "solaris_sparc",
    "sparc32": "solaris_sparc",
    "sparcv8": "solaris_sparc",
    "sparc64": "solaris_sparc64",
    "sparcv9": "solaris_sparc64",
    "x86_32": "solaris_x86_32",
    "i386": "solaris_x86_32",
    "i686": "solaris_x86_32",
    "x86_64": "solaris_x86_64",
    "amd64": "solaris_x86_64",
}

_EMACHINE_TO_TARGET: Dict[int, str] = {
    EM_SPARC: "solaris_sparc",
    EM_SPARC32PLUS: "solaris_sparc",
    EM_SPARCV9: "solaris_sparc64",
    EM_386: "solaris_x86_32",
    EM_X86_64: "solaris_x86_64",
}

SOLARIS_CORE_IMPORTS: Tuple[str, ...] = (
    "mod_install",
    "mod_remove",
    "mod_info",
    "cmn_err",
)

SOLARIS_FRAMEWORK_IMPORTS: Dict[str, Tuple[str, ...]] = {
    "network": ("mac_register", "mac_unregister"),
    "scsi": ("scsi_hba_tran_alloc", "scsi_hba_attach_setup", "scsi_hba_detach", "scsi_hba_tran_free"),
    "video": ("ddi_regs_map_setup", "ddi_regs_map_free"),
    "pci": ("pci_config_setup", "pci_config_teardown", "ddi_get8", "ddi_put8"),
    "generic": ("ddi_create_minor_node", "ddi_remove_minor_node"),
}

_FRAMEWORK_ALIASES: Dict[str, str] = {
    "gldv3": "network",
    "netdev": "network",
    "scsa": "scsi",
    "drm": "video",
    "vga": "video",
}

SOLARIS_FRAMEWORKS = tuple(SOLARIS_FRAMEWORK_IMPORTS.keys())


def _normalize_target_arch(target_arch: str) -> SolarisTargetSpec:
    key = _TARGET_ALIASES.get(target_arch.lower(), target_arch.lower())
    if key not in SOLARIS_TARGET_SPECS:
        raise ValueError(
            f"Unsupported Solaris target_arch {target_arch!r}; choose from {list(SOLARIS_TARGETS)}"
        )
    return SOLARIS_TARGET_SPECS[key]


def _normalize_framework(framework: str) -> str:
    fw = _FRAMEWORK_ALIASES.get(framework.lower(), framework.lower())
    if fw not in SOLARIS_FRAMEWORK_IMPORTS:
        raise ValueError(
            f"Unsupported Solaris DDI framework {framework!r}; choose from {list(SOLARIS_FRAMEWORKS)} "
            "(aliases: gldv3, netdev, scsa, drm, vga)"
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


def _sanitize_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if cleaned and cleaned[0].isdigit():
        cleaned = "_" + cleaned
    return cleaned or "janus_solaris_drv"


# ---------------------------------------------------------------------------
# Audit Dataclass & Pure-Python ELF32/ELF64 Solaris Module Auditor
# ---------------------------------------------------------------------------
@dataclass
class SolarisModuleAudit:
    path: str
    framework: str
    source_arch: str
    target_arch: str
    size_bytes: int
    sha256: str
    elf_class: str  # "ELF32" or "ELF64"
    endianness: str  # "big" or "little"
    e_type: int
    e_machine: int
    section_count: int
    rwx_sections: List[str]
    wx_clean: bool
    exported_symbols: List[str]
    imported_symbols: List[str]
    has_init: bool
    has_info: bool
    has_fini: bool
    requires_solaris_ddi_abi: bool = True
    valid: bool = False
    errors: List[str] = field(default_factory=list)


def audit_solaris_module(
    mod_path: str | Path,
    framework: Optional[str] = None,
    source_arch: str = "",
    target_arch: Optional[str] = None,
) -> SolarisModuleAudit:
    """Programmatically verify a compiled Solaris/illumos ELF32/ELF64 kernel driver module in pure Python."""
    p = Path(mod_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    norm_fw = _normalize_framework(framework) if framework is not None else ""
    expected_spec = _normalize_target_arch(target_arch) if target_arch is not None else None

    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        errors.append(f"Invalid ELF magic/size (len={len(raw)}, head={raw[:4]!r})")
        return SolarisModuleAudit(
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
            exported_symbols=[],
            imported_symbols=[],
            has_init=False,
            has_info=False,
            has_fini=False,
            requires_solaris_ddi_abi=True,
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
        endian = ">"
        endianness = f"DATA_{ei_data}"
        errors.append(f"Invalid EI_DATA {ei_data}")

    min_ehdr = 64 if is64 else 52
    if len(raw) < min_ehdr:
        errors.append(f"Truncated ELF header ({len(raw)} < {min_ehdr})")
        return SolarisModuleAudit(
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
            exported_symbols=[],
            imported_symbols=[],
            has_init=False,
            has_info=False,
            has_fini=False,
            requires_solaris_ddi_abi=True,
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
        if e_machine not in expected_spec.accepted_machines:
            errors.append(
                f"e_machine {e_machine} not in expected {expected_spec.accepted_machines} ({expected_spec.name})"
            )
        if elf_class != expected_spec.elf_class:
            errors.append(f"elf_class {elf_class} != expected {expected_spec.elf_class}")
        if endianness != expected_spec.endianness:
            errors.append(f"endianness {endianness} != expected {expected_spec.endianness}")
    elif e_machine not in _EMACHINE_TO_TARGET:
        errors.append(f"Unsupported Solaris ELF e_machine={e_machine}")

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
    for idx, sh in enumerate(shdrs):
        sname = _shname(sh["name_i"]) or f"SH_{idx}"
        if (sh["flags"] & SHF_WRITE) and (sh["flags"] & SHF_EXECINSTR):
            rwx_sections.append(sname)

    if rwx_sections:
        errors.append(f"ELF W^X violation: RWX sections present: {rwx_sections}")
    wx_clean = len(rwx_sections) == 0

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

    has_init = "_init" in exported_set
    has_info = "_info" in exported_set
    has_fini = "_fini" in exported_set
    if not has_init:
        errors.append("missing exported Solaris _init symbol")
    if not has_info:
        errors.append("missing exported Solaris _info symbol")
    if not has_fini:
        errors.append("missing exported Solaris _fini symbol")

    missing_core = [s for s in SOLARIS_CORE_IMPORTS if s not in imported_set]
    if missing_core:
        errors.append(f"missing core Solaris kernel imports: {missing_core}")

    if norm_fw:
        expected_fw_syms = SOLARIS_FRAMEWORK_IMPORTS[norm_fw]
        missing_fw = [s for s in expected_fw_syms if s not in imported_set]
        if missing_fw:
            errors.append(
                f"missing Solaris {norm_fw} DDI/DKI imports: {missing_fw}"
            )

    return SolarisModuleAudit(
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
        exported_symbols=exported_symbols,
        imported_symbols=imported_symbols,
        has_init=has_init,
        has_info=has_info,
        has_fini=has_fini,
        requires_solaris_ddi_abi=True,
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
    if arch == "riscv64":
        return ("janus_rv64_bus_t", "janus_rv64_bus_map", "janus_rv64_cpu_t", "", "(int32_t)(uint32_t)cpu.x[10]")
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
        return (
            "janus_sparc_bus_t",
            "janus_sparc_bus_map",
            "janus_sparc_cpu_t",
            f"    cpu.is64 = {is64_v};\n",
            "(int32_t)(uint32_t)sparc_r(&cpu, 8)",
        )
    raise ValueError(f"Unsupported source ISA {arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}")


def _solaris_framework_c_shim(lift: LiftResult, framework: str, spec: SolarisTargetSpec) -> str:
    """Generate clean-room Solaris / illumos DDI/DKI kernel driver C source wrapping `lift`."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    drv_name = _sanitize_ident(f"janus_{pfx}_{framework}")
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    common_header = f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room Sun Solaris / illumos DDI/DKI Framework Shim ({framework.upper()})
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: {spec.name}
 * ============================================================================ */
#define CE_NOTE 1

typedef struct ja_modinfo ja_modinfo_t;
typedef struct ja_dev_info ja_dev_info_t;
typedef struct ja_ddi_device_acc_attr {{
    uint16_t devacc_attr_version;
    uint8_t  devacc_attr_endian_flags;
    uint8_t  devacc_attr_dataorder;
    uint8_t  devacc_attr_access;
}} ja_ddi_device_acc_attr_t;

typedef struct ja_dev_ops {{
    int rev;
    int refcnt;
    int (*getinfo)(ja_dev_info_t *dip, int cmd, void *arg, void **result);
    int (*identify)(ja_dev_info_t *dip);
    int (*probe)(ja_dev_info_t *dip);
    int (*attach)(ja_dev_info_t *dip, int cmd);
    int (*detach)(ja_dev_info_t *dip, int cmd);
    int (*reset)(ja_dev_info_t *dip, int cmd);
    void *cb_ops;
    void *bus_ops;
}} ja_dev_ops_t;

typedef struct ja_modldrv {{
    void *drv_modops;
    const char *drv_linkinfo;
    ja_dev_ops_t *drv_dev_ops;
}} ja_modldrv_t;

typedef struct ja_modlinkage {{
    int ml_rev;
    void *ml_linkage[4];
}} ja_modlinkage_t;

extern int  mod_install(ja_modlinkage_t *modlp);
extern int  mod_remove(ja_modlinkage_t *modlp);
extern int  mod_info(ja_modlinkage_t *modlp, ja_modinfo_t *modinfop);
extern void cmn_err(int level, const char *fmt, ...);

static uint8_t g_solaris_shim_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_solaris_shim_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_solaris_shim_ram, JANUS_MEM_RAM);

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
/* GLDv3 MAC Driver Framework */
typedef struct ja_mac_register {{
    unsigned int m_version;
    const char  *m_type_ident;
    void        *m_driver;
    ja_dev_info_t *m_dip;
    unsigned int m_instance;
    uint8_t     *m_src_addr;
    void        *m_callbacks;
}} ja_mac_register_t;

extern int mac_register(ja_mac_register_t *regp, void **mhp);
extern int mac_unregister(void *mh);

static void *g_janus_mac_handle = (void *)0;
static uint8_t g_janus_mac_addr[6] = {{ 0x52u, 0x54u, 0x00u, 0x50u, 0xA2u, 0xC9u }};

static int janus_solaris_attach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    ja_mac_register_t reg;
    uint8_t *rp = (uint8_t *)&reg;
    for (size_t i = 0; i < sizeof(reg); ++i) rp[i] = 0;
    reg.m_version = 1u;
    reg.m_type_ident = "mac_ether";
    reg.m_dip = dip;
    reg.m_src_addr = g_janus_mac_addr;
    int32_t rc = janus_run_lifted_guest();
    int err = mac_register(&reg, &g_janus_mac_handle);
    cmn_err(CE_NOTE, "{drv_name}: GLDv3 attach lifted {lift.arch} rc=%d err=%d", (int)rc, err);
    return err;
}}

static int janus_solaris_detach(ja_dev_info_t *dip, int cmd) {{
    (void)dip; (void)cmd;
    if (g_janus_mac_handle) {{
        (void)mac_unregister(g_janus_mac_handle);
        g_janus_mac_handle = (void *)0;
    }}
    cmn_err(CE_NOTE, "{drv_name}: GLDv3 detached");
    return 0;
}}
'''
    elif framework == "scsi":
        fw_body = f'''
/* SCSA SCSI HBA Framework */
extern void *scsi_hba_tran_alloc(ja_dev_info_t *dip, int flags);
extern int   scsi_hba_attach_setup(ja_dev_info_t *dip, void *dma_attr, void *hba_tran, int flags);
extern int   scsi_hba_detach(ja_dev_info_t *dip);
extern void  scsi_hba_tran_free(void *hba_tran);

static void *g_janus_scsi_tran = (void *)0;

static int janus_solaris_attach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    g_janus_scsi_tran = scsi_hba_tran_alloc(dip, 1);
    if (!g_janus_scsi_tran) {{
        cmn_err(CE_NOTE, "{drv_name}: scsi_hba_tran_alloc failed");
        return -1;
    }}
    int32_t rc = janus_run_lifted_guest();
    int err = scsi_hba_attach_setup(dip, (void *)0, g_janus_scsi_tran, 0);
    cmn_err(CE_NOTE, "{drv_name}: SCSA attach lifted {lift.arch} rc=%d err=%d", (int)rc, err);
    return err;
}}

static int janus_solaris_detach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    (void)scsi_hba_detach(dip);
    if (g_janus_scsi_tran) {{
        scsi_hba_tran_free(g_janus_scsi_tran);
        g_janus_scsi_tran = (void *)0;
    }}
    cmn_err(CE_NOTE, "{drv_name}: SCSA detached");
    return 0;
}}
'''
    elif framework == "video":
        fw_body = f'''
/* Solaris DDI Framebuffer / MMIO Video Framework */
extern int  ddi_regs_map_setup(ja_dev_info_t *dip, unsigned int rnumber, void **addrp,
                               int64_t offset, int64_t len, const ja_ddi_device_acc_attr_t *accattrp,
                               void **handlep);
extern void ddi_regs_map_free(void **handlep);

static void *g_janus_vga_regs = (void *)0;
static void *g_janus_vga_hdl = (void *)0;

static int janus_solaris_attach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    ja_ddi_device_acc_attr_t attr = {{ 1u, 0u, 0u, 0u }};
    int err = ddi_regs_map_setup(dip, 0u, &g_janus_vga_regs, 0, 0x20000, &attr, &g_janus_vga_hdl);
    int32_t rc = janus_run_lifted_guest();
    cmn_err(CE_NOTE, "{drv_name}: video attach lifted {lift.arch} regs=%p rc=%d err=%d",
            g_janus_vga_regs, (int)rc, err);
    return err;
}}

static int janus_solaris_detach(ja_dev_info_t *dip, int cmd) {{
    (void)dip; (void)cmd;
    if (g_janus_vga_hdl) {{
        ddi_regs_map_free(&g_janus_vga_hdl);
        g_janus_vga_hdl = (void *)0;
    }}
    cmn_err(CE_NOTE, "{drv_name}: video detached");
    return 0;
}}
'''
    elif framework == "pci":
        fw_body = f'''
/* Solaris DDI PCI Configuration & Register Access Framework */
extern int     pci_config_setup(ja_dev_info_t *dip, void **handlep);
extern void    pci_config_teardown(void **handlep);
extern uint8_t ddi_get8(void *handle, uint8_t *dev_addr);
extern void    ddi_put8(void *handle, uint8_t *dev_addr, uint8_t value);

static void *g_janus_pci_cfg = (void *)0;

static int janus_solaris_attach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    int err = pci_config_setup(dip, &g_janus_pci_cfg);
    if (err != 0) {{
        cmn_err(CE_NOTE, "{drv_name}: pci_config_setup failed");
        return err;
    }}
    uint8_t rev = ddi_get8(g_janus_pci_cfg, (uint8_t *)0x08u);
    ddi_put8(g_janus_pci_cfg, (uint8_t *)0x04u, (uint8_t)(rev | 0x03u));
    int32_t rc = janus_run_lifted_guest();
    cmn_err(CE_NOTE, "{drv_name}: PCI attach lifted {lift.arch} rev=0x%x rc=%d", (unsigned)rev, (int)rc);
    return 0;
}}

static int janus_solaris_detach(ja_dev_info_t *dip, int cmd) {{
    (void)dip; (void)cmd;
    if (g_janus_pci_cfg) {{
        pci_config_teardown(&g_janus_pci_cfg);
        g_janus_pci_cfg = (void *)0;
    }}
    cmn_err(CE_NOTE, "{drv_name}: PCI detached");
    return 0;
}}
'''
    elif framework == "generic":
        fw_body = f'''
/* Solaris DDI Generic Minor Node Driver Framework */
extern int  ddi_create_minor_node(ja_dev_info_t *dip, const char *name, int spec_type,
                                  unsigned int minor_num, const char *node_type, int flag);
extern void ddi_remove_minor_node(ja_dev_info_t *dip, const char *name);

static int janus_solaris_attach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    int err = ddi_create_minor_node(dip, "{drv_name}", 0, 0u, "ddi_pseudo", 0);
    int32_t rc = janus_run_lifted_guest();
    cmn_err(CE_NOTE, "{drv_name}: generic attach lifted {lift.arch} rc=%d err=%d", (int)rc, err);
    return err;
}}

static int janus_solaris_detach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    ddi_remove_minor_node(dip, "{drv_name}");
    cmn_err(CE_NOTE, "{drv_name}: generic detached");
    return 0;
}}
'''
    else:
        raise ValueError(f"Unsupported Solaris framework: {framework!r}")

    linkage_tail = f'''
static ja_dev_ops_t g_janus_dev_ops = {{
    .rev = 1,
    .refcnt = 0,
    .getinfo = (int (*)(ja_dev_info_t *, int, void *, void **))0,
    .identify = (int (*)(ja_dev_info_t *))0,
    .probe = (int (*)(ja_dev_info_t *))0,
    .attach = janus_solaris_attach,
    .detach = janus_solaris_detach,
    .reset = (int (*)(ja_dev_info_t *, int))0,
    .cb_ops = (void *)0,
    .bus_ops = (void *)0,
}};

static ja_modldrv_t g_janus_modldrv = {{
    .drv_modops = (void *)0,
    .drv_linkinfo = "JANUS-AOT Solaris {framework} driver ({lift.arch} -> {spec.name})",
    .drv_dev_ops = &g_janus_dev_ops,
}};

static ja_modlinkage_t g_janus_modlinkage = {{
    .ml_rev = 1,
    .ml_linkage = {{ &g_janus_modldrv, (void *)0, (void *)0, (void *)0 }},
}};

int _init(void) {{
    return mod_install(&g_janus_modlinkage);
}}

int _fini(void) {{
    return mod_remove(&g_janus_modlinkage);
}}

int _info(ja_modinfo_t *modinfop) {{
    return mod_info(&g_janus_modlinkage, modinfop);
}}
'''
    return common_header + fw_body + linkage_tail


def build_solaris_driver_shim(
    lift: LiftResult,
    framework: str = "pci",
    out_dir: str | Path = ".",
    target_arch: str = "solaris_sparc64",
    opt_level: str = "-O2",
) -> SolarisModuleAudit:
    """Compile a lifted driver (any of 32 source ISAs) into a Solaris/illumos ELF32/ELF64 driver module."""
    norm_fw = _normalize_framework(framework)
    spec = _normalize_target_arch(target_arch)
    clang_bin = _find_clang()

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{norm_fw}_{spec.name}"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"
    c_path.write_text(_solaris_framework_c_shim(lift, norm_fw, spec))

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
        "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
    ]
    if spec.name == "solaris_sparc":
        cc_cmd.append("-mcpu=v8")
    elif spec.name == "solaris_sparc64":
        cc_cmd.append("-mcpu=v9")
    elif spec.name == "solaris_x86_64":
        cc_cmd.append("-mno-red-zone")

    if spec.is_32bit:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
        ]

    cc_cmd += ["-c", str(c_path), "-o", str(o_path)]
    proc = subprocess.run(cc_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang ({spec.triple}) failed for {stem}:\n{proc.stderr}")

    return audit_solaris_module(
        o_path,
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch=spec.name,
    )


# ---------------------------------------------------------------------------
# Sample Freestanding Solaris DP8390/NE2000 Drivers (SPARC V8/V9 + x86_32/x86_64)
# ---------------------------------------------------------------------------
def expected_solaris_arp_frame(arch: str = "sparc64") -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the sample Solaris NE2000 driver."""
    spec = _normalize_target_arch(arch)
    mac = SOLARIS_SPARC_MAC if spec.is_sparc else SOLARIS_X86_MAC
    marker = SOLARIS_SPARC_SENTINEL if spec.is_sparc else (SOLARIS_X86_SENTINEL + b"\x00")
    assert len(marker) == 24
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(mac)                                          # 6..11:  Src MAC
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(mac)                                          # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(marker)                                       # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


def _sample_solaris_ne2000_c(spec: SolarisTargetSpec) -> str:
    """Return freestanding Solaris GLDv3 DP8390/NE2000 driver C source."""
    frame = expected_solaris_arp_frame(spec.name)
    frame_rows: List[str] = []
    for i in range(0, len(frame), 12):
        chunk = frame[i : i + 12]
        frame_rows.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    frame_init = "\n".join(frame_rows)

    return f'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Freestanding Sun Solaris / illumos GLDv3 DP8390/NE2000 Driver
 * Target: {spec.name} ({spec.triple})
 * Real DP8390 register init + 60-byte ARP TX + floating-bus absent-card guard.
 * ============================================================================ */
#define CE_NOTE 1

typedef struct ja_modinfo ja_modinfo_t;
typedef struct ja_dev_info ja_dev_info_t;
typedef struct ja_mac_register {{
    unsigned int m_version;
    const char  *m_type_ident;
    void        *m_driver;
    ja_dev_info_t *m_dip;
}} ja_mac_register_t;

typedef struct ja_dev_ops {{
    int rev;
    int refcnt;
    int (*attach)(ja_dev_info_t *dip, int cmd);
    int (*detach)(ja_dev_info_t *dip, int cmd);
}} ja_dev_ops_t;

typedef struct ja_modldrv {{
    void *drv_modops;
    const char *drv_linkinfo;
    ja_dev_ops_t *drv_dev_ops;
}} ja_modldrv_t;

typedef struct ja_modlinkage {{
    int ml_rev;
    void *ml_linkage[4];
}} ja_modlinkage_t;

extern int  mod_install(ja_modlinkage_t *modlp);
extern int  mod_remove(ja_modlinkage_t *modlp);
extern int  mod_info(ja_modlinkage_t *modlp, ja_modinfo_t *modinfop);
extern void cmn_err(int level, const char *fmt, ...);
extern int  mac_register(ja_mac_register_t *regp, void **mhp);
extern int  mac_unregister(void *mh);

static const uint8_t k_solaris_arp_frame[60] = {{
{frame_init}
}};

__attribute__((noinline))
uint32_t solaris_ne2k_probe_tx(volatile uint8_t *mmio) {{
    /* 1. Absent-card guard: floating bus returns 0xFF at ISR (+0x07) */
    if (mmio[0x07u] == 0xFFu) {{
        return 0xFFu;
    }}

    /* 2. Configure DP8390 Page 0 registers */
    mmio[0x00u] = 0x21u;  /* CR: Page 0, Abort DMA, STOP */
    mmio[0x0Eu] = 0x48u;  /* DCR: 8-bit DMA, normal mode, 8-byte FIFO */
    mmio[0x01u] = 0x46u;  /* PSTART = 0x46 */
    mmio[0x02u] = 0x80u;  /* PSTOP  = 0x80 */
    mmio[0x03u] = 0x46u;  /* BNRY   = 0x46 */
    mmio[0x07u] = 0xFFu;  /* ISR: clear pending interrupts */
    mmio[0x00u] = 0x22u;  /* CR: Page 0, Abort DMA, START */
    mmio[0x0Cu] = 0x04u;  /* RCR: accept broadcast packets */
    mmio[0x0Du] = 0x00u;  /* TCR: normal TX */

    /* 3. Program Remote DMA Write into TX page 0x4000 (60 bytes) */
    mmio[0x08u] = 0x00u;  /* RSAR0 */
    mmio[0x09u] = 0x40u;  /* RSAR1 */
    mmio[0x0Au] = 60u;    /* RBCR0 */
    mmio[0x0Bu] = 0x00u;  /* RBCR1 */
    mmio[0x00u] = 0x12u;  /* CR: Page 0, Remote Write, START */

    const uint8_t * volatile p = k_solaris_arp_frame;
    const uint8_t *src = p;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    /* 4. Trigger DP8390 packet transmit */
    mmio[0x04u] = 0x40u;  /* TPSR  = 0x40 */
    mmio[0x05u] = 60u;    /* TBCR0 = 60 */
    mmio[0x06u] = 0x00u;  /* TBCR1 = 0 */
    mmio[0x00u] = 0x26u;  /* CR: START | RD2 | TXP */
    return 60u;
}}

uint32_t DriverEntry(volatile uint8_t *mmio) {{
    return solaris_ne2k_probe_tx(mmio);
}}

static void *g_solaris_mac_hdl = (void *)0;

static int solaris_ne2k_attach(ja_dev_info_t *dip, int cmd) {{
    (void)cmd;
    ja_mac_register_t reg;
    reg.m_version = 1u;
    reg.m_type_ident = "mac_ether";
    reg.m_driver = (void *)0;
    reg.m_dip = dip;
    int err = mac_register(&reg, &g_solaris_mac_hdl);
    cmn_err(CE_NOTE, "janus_solaris_ne2k({spec.short_arch}): attached err=%d", err);
    return err;
}}

static int solaris_ne2k_detach(ja_dev_info_t *dip, int cmd) {{
    (void)dip; (void)cmd;
    if (g_solaris_mac_hdl) {{
        (void)mac_unregister(g_solaris_mac_hdl);
        g_solaris_mac_hdl = (void *)0;
    }}
    cmn_err(CE_NOTE, "janus_solaris_ne2k({spec.short_arch}): detached");
    return 0;
}}

static ja_dev_ops_t g_ne2k_ops = {{
    .rev = 1,
    .refcnt = 0,
    .attach = solaris_ne2k_attach,
    .detach = solaris_ne2k_detach,
}};

static ja_modldrv_t g_ne2k_modldrv = {{
    .drv_modops = (void *)0,
    .drv_linkinfo = "JANUS-AOT Solaris DP8390 NE2000 Sample ({spec.short_arch})",
    .drv_dev_ops = &g_ne2k_ops,
}};

static ja_modlinkage_t g_ne2k_modlinkage = {{
    .ml_rev = 1,
    .ml_linkage = {{ &g_ne2k_modldrv, (void *)0, (void *)0, (void *)0 }},
}};

int _init(void) {{
    return mod_install(&g_ne2k_modlinkage);
}}

int _fini(void) {{
    return mod_remove(&g_ne2k_modlinkage);
}}

int _info(ja_modinfo_t *modinfop) {{
    return mod_info(&g_ne2k_modlinkage, modinfop);
}}
'''


def build_sample_solaris_ne2000_drv(arch: str = "sparc64") -> bytes:
    """Compile a genuine freestanding Solaris DP8390/NE2000 ELF driver for `sparc`, `sparc64`, `x86_32`, or `x86_64`."""
    spec = _normalize_target_arch(arch)
    clang_bin = _find_clang()
    src = _sample_solaris_ne2000_c(spec)

    with tempfile.TemporaryDirectory(prefix="janus_sample_solaris_") as tmp:
        td = Path(tmp)
        c_path = td / f"ne2000_solaris_{spec.short_arch}.c"
        o_path = td / f"ne2000_solaris_{spec.short_arch}.o"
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
            "-fno-jump-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
        ]
        if spec.name == "solaris_sparc":
            cc_cmd += ["-mcpu=v8", "-msoft-float"]
        elif spec.name == "solaris_sparc64":
            cc_cmd += ["-mcpu=v9", "-msoft-float"]
        elif spec.name == "solaris_x86_64":
            cc_cmd += ["-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "solaris_x86_32":
            cc_cmd += ["-mno-mmx", "-mno-sse", "-mno-sse2"]

        cc_cmd += ["-c", str(c_path), "-o", str(o_path)]
        proc = subprocess.run(cc_cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"clang ({spec.triple}) failed for sample Solaris NE2000:\n{proc.stderr}")

        return o_path.read_bytes()


# ---------------------------------------------------------------------------
# SPARC V8 (32-bit) & UltraSPARC V9 (64-bit) 8-Case Semantic Certifier
# ---------------------------------------------------------------------------
def certify_sparc_semantics(is64: bool = False, inject_mutation: bool = False) -> RiscCertReport:
    """Certify SPARC V8 (32-bit) or UltraSPARC V9 (64-bit) lifted semantics on native ARM64 (-O2)."""
    arch_name = "sparc64" if is64 else "sparc"
    triple = "sparcv9-unknown-elf" if is64 else "sparc-unknown-elf"
    cpu_flag = "-mcpu=v9" if is64 else "-mcpu=v8"
    pfx = "csparc64" if is64 else "csparc32"
    upfx = pfx.upper()
    clang_bin = _find_clang()

    if is64:
        guest_c = r'''
#include <stdint.h>

__attribute__((noinline))
uint64_t sp_alu_cc(uint64_t a, uint64_t b) {
    uint64_t s = a + b;
    uint64_t d = a - b;
    uint64_t carry = (s < a) ? 0x1111ull : 0x2222ull;
    uint64_t borrow = (a < b) ? 0x3333ull : 0x4444ull;
    return (s ^ d) + (a & ~b) + (~(a ^ b)) + carry + borrow;
}

__attribute__((noinline))
uint64_t sp_win_leaf(uint64_t x, uint64_t y) {
    return (x * 7ull) + (y ^ 0x5A5A5A5A5A5A5A5Aull);
}

__attribute__((noinline))
uint64_t sp_reg_windows(uint64_t a, uint64_t b) {
    uint64_t t1 = sp_win_leaf(a + 3ull, b + 5ull);
    uint64_t t2 = sp_win_leaf(t1 ^ a, b * 3ull);
    return t1 + t2 + a - b;
}

__attribute__((noinline))
uint64_t sp_shifts(uint64_t x, uint64_t s) {
    uint32_t sh64 = (uint32_t)(s & 63u);
    uint32_t sh32 = (uint32_t)(s & 31u);
    uint64_t r64 = (x << sh64) ^ (x >> sh64) ^ (uint64_t)((int64_t)x >> sh64);
    uint32_t x32 = (uint32_t)x;
    uint32_t r32 = (x32 << sh32) ^ (x32 >> sh32) ^ (uint32_t)((int32_t)x32 >> sh32);
    return r64 ^ (uint64_t)r32;
}

__attribute__((noinline))
uint64_t sp_mul_div(uint64_t a, uint64_t b) {
    uint64_t p = a * b;
    uint64_t uq = b ? (a / b) : 0ull;
    int64_t sq = (int64_t)b ? ((int64_t)a / (int64_t)b) : 0ll;
    uint32_t d32 = (uint32_t)b ? ((uint32_t)a / (uint32_t)b) : 0u;
    return p ^ uq ^ (uint64_t)sq ^ (uint64_t)d32;
}

__attribute__((noinline))
uint64_t sp_branches_ds(uint64_t a, uint64_t b) {
    uint64_t r = 0x100ull;
    if ((int64_t)a < (int64_t)b) {
        r += (a ^ 0x1234ull);
    } else {
        r += (b ^ 0x5678ull);
    }
    if (a > b) {
        r ^= 0x55AA55AA55AA55AAull;
    }
    if ((int64_t)a != 0) {
        r += 77ull;
    }
    return r;
}

__attribute__((noinline))
uint64_t sp_be_mem_loop(uint8_t *buf, uint64_t n) {
    uint64_t acc = 0x0123456789ABCDEFULL;
    for (uint64_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 17u + 11u);
    }
    for (uint64_t i = 0; i + 4u <= n; i += 4u) {
        uint32_t be_w = ((uint32_t)buf[i] << 24) | ((uint32_t)buf[i + 1u] << 16)
                      | ((uint32_t)buf[i + 2u] << 8) | (uint32_t)buf[i + 3u];
        acc = (acc * 33ull) ^ (uint64_t)be_w;
    }
    return acc;
}

__attribute__((noinline))
uint64_t sp_sext_loads(const uint8_t *buf, uint64_t off) {
    int8_t sb = (int8_t)buf[off];
    uint8_t ub = buf[off + 1u];
    int16_t sh = (int16_t)(((uint16_t)buf[off + 2u] << 8) | (uint16_t)buf[off + 3u]);
    int32_t sw = (int32_t)(((uint32_t)buf[off + 4u] << 24) | ((uint32_t)buf[off + 5u] << 16)
                         | ((uint32_t)buf[off + 6u] << 8) | (uint32_t)buf[off + 7u]);
    return (uint64_t)(int64_t)sb + (uint64_t)ub + (uint64_t)(int64_t)sh + (uint64_t)(int64_t)sw;
}

__attribute__((noinline))
uint64_t sp_nested_calls(uint64_t a, uint64_t b) {
    uint64_t x = sp_alu_cc(a, b);
    uint64_t y = sp_branches_ds(x, b);
    return sp_reg_windows(x, y);
}

uint64_t DriverEntry(uint64_t which, uint64_t a, uint64_t b) {
    if (which == 0ull) return sp_alu_cc(a, b);
    if (which == 1ull) return sp_reg_windows(a, b);
    if (which == 2ull) return sp_shifts(a, b);
    if (which == 3ull) return sp_mul_div(a, b);
    if (which == 4ull) return sp_branches_ds(a, b);
    if (which == 5ull) return sp_be_mem_loop((uint8_t *)(uintptr_t)a, b);
    if (which == 6ull) return sp_sext_loads((const uint8_t *)(uintptr_t)a, b);
    return sp_nested_calls(a, b);
}
'''
    else:
        guest_c = r'''
#include <stdint.h>

__attribute__((noinline))
uint32_t sp_alu_cc(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    uint32_t d = a - b;
    uint32_t carry = (s < a) ? 0x1111u : 0x2222u;
    uint32_t borrow = (a < b) ? 0x3333u : 0x4444u;
    return (s ^ d) + (a & ~b) + (~(a ^ b)) + carry + borrow;
}

__attribute__((noinline))
uint32_t sp_win_leaf(uint32_t x, uint32_t y) {
    return (x * 7u) + (y ^ 0x5A5A5A5Au);
}

__attribute__((noinline))
uint32_t sp_reg_windows(uint32_t a, uint32_t b) {
    uint32_t t1 = sp_win_leaf(a + 3u, b + 5u);
    uint32_t t2 = sp_win_leaf(t1 ^ a, b * 3u);
    return t1 + t2 + a - b;
}

__attribute__((noinline))
uint32_t sp_shifts(uint32_t x, uint32_t s) {
    uint32_t sh = s & 31u;
    return (x << sh) ^ (x >> sh) ^ (uint32_t)((int32_t)x >> sh);
}

__attribute__((noinline))
uint32_t sp_mul_div(uint32_t a, uint32_t b) {
    uint32_t p = a * b;
    uint32_t uq = b ? (a / b) : 0u;
    int32_t sq = (int32_t)b ? ((int32_t)a / (int32_t)b) : 0;
    return p ^ uq ^ (uint32_t)sq;
}

__attribute__((noinline))
uint32_t sp_branches_ds(uint32_t a, uint32_t b) {
    uint32_t r = 0x100u;
    if ((int32_t)a < (int32_t)b) {
        r += (a ^ 0x1234u);
    } else {
        r += (b ^ 0x5678u);
    }
    if (a > b) {
        r ^= 0x55AA55AAu;
    }
    if ((int32_t)a != 0) {
        r += 77u;
    }
    return r;
}

__attribute__((noinline))
uint32_t sp_be_mem_loop(uint8_t *buf, uint32_t n) {
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 17u + 11u);
    }
    for (uint32_t i = 0; i + 4u <= n; i += 4u) {
        uint32_t be_w = ((uint32_t)buf[i] << 24) | ((uint32_t)buf[i + 1u] << 16)
                      | ((uint32_t)buf[i + 2u] << 8) | (uint32_t)buf[i + 3u];
        acc = (acc * 33u) ^ be_w;
    }
    return acc;
}

__attribute__((noinline))
uint32_t sp_sext_loads(const uint8_t *buf, uint32_t off) {
    int8_t sb = (int8_t)buf[off];
    uint8_t ub = buf[off + 1u];
    int16_t sh = (int16_t)(((uint16_t)buf[off + 2u] << 8) | (uint16_t)buf[off + 3u]);
    int32_t sw = (int32_t)(((uint32_t)buf[off + 4u] << 24) | ((uint32_t)buf[off + 5u] << 16)
                         | ((uint32_t)buf[off + 6u] << 8) | (uint32_t)buf[off + 7u]);
    return (uint32_t)((int32_t)sb + (int32_t)ub + (int32_t)sh + sw);
}

__attribute__((noinline))
uint32_t sp_nested_calls(uint32_t a, uint32_t b) {
    uint32_t x = sp_alu_cc(a, b);
    uint32_t y = sp_branches_ds(x, b);
    return sp_reg_windows(x, y);
}

uint32_t DriverEntry(uint32_t which, uint32_t a, uint32_t b) {
    if (which == 0u) return sp_alu_cc(a, b);
    if (which == 1u) return sp_reg_windows(a, b);
    if (which == 2u) return sp_shifts(a, b);
    if (which == 3u) return sp_mul_div(a, b);
    if (which == 4u) return sp_branches_ds(a, b);
    if (which == 5u) return sp_be_mem_loop((uint8_t *)(uintptr_t)a, b);
    if (which == 6u) return sp_sext_loads((const uint8_t *)(uintptr_t)a, b);
    return sp_nested_calls(a, b);
}
'''

    with tempfile.TemporaryDirectory(prefix=f"janus_cert_{arch_name}_") as td:
        od = Path(td)
        c_p, o_p = od / "s.c", od / "s.o"
        c_p.write_text(guest_c)
        p1 = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", triple, cpu_flag, "-msoft-float",
                "-O2", "-fno-jump-tables", "-ffreestanding", "-fno-builtin",
                "-fno-stack-protector", "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"SPARC ({arch_name}) cert compile failed:\n{p1.stderr}")

        drv = load_driver(o_p, name=f"cert_{arch_name}")
        lifted = lift_sparc_driver(drv, prefix=pfx, strict=True)
        c_src = lifted.c_source

        if inject_mutation:
            old_line = "uint32_t r = (u & 0x80000000u) ? ((u >> sh) | (~0u << (32u - sh))) : (u >> sh);"
            new_line = "uint32_t r = (u >> sh);"
            mut = c_src.replace(old_line, new_line, 1)
            assert mut != c_src, f"{arch_name} mutation control replacement did not match!"
            c_src = mut

        ref_c = guest_c.replace("DriverEntry(", "ref_DriverEntry(")
        sp_init = "0x0000000040003000ull - 2047ull" if is64 else "0x40003000ull"
        ret_t = "uint64_t" if is64 else "uint32_t"
        ret_mask = "" if is64 else "& 0xFFFFFFFFull"

        if is64:
            cases_c = '''
    struct { const char *name; uint64_t w, a, b; int mode; } cases[8] = {
        {"alu_cc",        0, 0xF123456789ABCDEFULL, 0x1EDCBA9876543210ULL, 0},
        {"reg_windows",   1, 0x0000123456789ABCULL, 0x0000000000004321ULL, 0},
        {"shifts_sra",    2, 0x80001234FEDCBA98ULL, 13ULL,                 0},
        {"mul_div",       3, 0x00000123456789ABULL, 0x0000000000000037ULL, 0},
        {"branch_ds",     4, 0xFFFFFFFFFFFFFFF0ULL, 0x0000000000000010ULL, 0},
        {"be_mem_loop",   5, 0x0000000050000000ULL, 32ULL,                 1},
        {"sext_loads",    6, 0x0000000050000000ULL, 8ULL,                  2},
        {"nested_calls",  7, 0x0000000000001234ULL, 0x0000000000005678ULL, 0},
    };'''
        else:
            cases_c = '''
    struct { const char *name; uint32_t w, a, b; int mode; } cases[8] = {
        {"alu_cc",        0, 0xF1234567u, 0x1EDCBA98u, 0},
        {"reg_windows",   1, 0x12345678u, 0x00004321u, 0},
        {"shifts_sra",    2, 0x8000FEDC u, 13u,        0},
        {"mul_div",       3, 0x12345678u, 0x00000037u, 0},
        {"branch_ds",     4, 0xFFFFFFF0u, 0x00000010u, 0},
        {"be_mem_loop",   5, 0x50000000u, 32u,         1},
        {"sext_loads",    6, 0x50000000u, 8u,          2},
        {"nested_calls",  7, 0x00001234u, 0x00005678u, 0},
    };'''.replace("0x8000FEDC u", "0x8000FEDCu")

        runner = f'''
#include <stdio.h>
#include <string.h>
{ref_c}

int main(void) {{
    int failed = 0;
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    uint8_t buf_l[64], buf_r[64];
{cases_c}
    for (int i = 0; i < 8; ++i) {{
        memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
        memset(stk_ram, 0, sizeof(stk_ram));
        memset(buf_l, 0, sizeof(buf_l));
        memset(buf_r, 0, sizeof(buf_r));
        if (cases[i].mode == 2) {{
            static const uint8_t pat[8] = {{ 0x85u, 0xF1u, 0x80u, 0x12u, 0xFEu, 0xDCu, 0xBAu, 0x98u }};
            memcpy(buf_l + 8, pat, 8);
            memcpy(buf_r + 8, pat, 8);
        }}
        janus_sparc_bus_t bus;
        memset(&bus, 0, sizeof(bus));
        janus_sparc_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
        janus_sparc_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
        janus_sparc_bus_map(&bus, 0x50000000ull, sizeof(buf_l), buf_l, JANUS_MEM_RAM);

        janus_sparc_cpu_t cpu;
        memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus;
        cpu.is64 = {1 if is64 else 0};
        sparc_w(&cpu, 14, {sp_init});
        sparc_w(&cpu, 8, (uint64_t)cases[i].w);
        sparc_w(&cpu, 9, (uint64_t)cases[i].a);
        sparc_w(&cpu, 10, (uint64_t)cases[i].b);
        {pfx}_call(&cpu, {upfx}_ENTRY_VA);

        {ret_t} got = ({ret_t})(sparc_r(&cpu, 8) {ret_mask});
        {ret_t} exp = 0;
        if (cases[i].mode == 1) exp = sp_be_mem_loop(buf_r, cases[i].b);
        else if (cases[i].mode == 2) exp = sp_sext_loads(buf_r, cases[i].b);
        else exp = ref_DriverEntry(cases[i].w, cases[i].a, cases[i].b);

        int ok = (bus.trap_count == 0u && bus.fault_count == 0u && cpu.halted == 0 && got == exp);
        if (cases[i].mode == 1 && memcmp(buf_l, buf_r, 64) != 0) ok = 0;
        if (!ok) {{
            printf("FAIL:%s got=0x%llx exp=0x%llx traps=%u faults=%u halted=%d\\n",
                   cases[i].name, (unsigned long long)got, (unsigned long long)exp,
                   bus.trap_count, bus.fault_count, cpu.halted);
            failed++;
        }}
    }}
    return failed ? 1 : 0;
}}
'''
        cf, bf = od / f"run_{arch_name}.c", od / f"run_{arch_name}"
        cf.write_text(c_src + "\n" + runner)
        p2 = subprocess.run(
            [
                "clang", "-arch", "arm64", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable",
                str(cf), "-o", str(bf),
            ],
            capture_output=True,
            text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"SPARC ({arch_name}) ARM64 cert runner compile failed:\n{p2.stderr}")

        try:
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            fails = [ln.split()[0][5:] for ln in r.stdout.splitlines() if ln.startswith("FAIL:")]
            if r.returncode != 0 and not fails:
                fails = [f"exit_{r.returncode}"]
        except subprocess.TimeoutExpired:
            fails = ["timeout"]

    return RiscCertReport(
        arch=arch_name,
        cases_tested=8,
        cases_passed=8 - len(fails),
        cases_failed=len(fails),
        failures=fails,
        mutation_caught=bool(inject_mutation and len(fails) > 0),
    )


# ---------------------------------------------------------------------------
# Live End-to-End Solaris SPARC V8/V9 & Bilateral Verifier on ARM64
# ---------------------------------------------------------------------------
def _run_lifted_solaris_sparc_ne2k_live(arch: str) -> Dict[str, Any]:
    """Lift a compiled Solaris SPARC V8 or V9 NE2000 driver and run it live on ARM64 against DP8390 MMIO."""
    is64 = (arch == "sparc64")
    pfx = "sol_ne2k_v9" if is64 else "sol_ne2k_v8"
    upfx = pfx.upper()
    raw = build_sample_solaris_ne2000_drv(arch)
    exp_frame = expected_solaris_arp_frame(arch)

    with tempfile.TemporaryDirectory(prefix=f"janus_sol_live_{arch}_") as td:
        od = Path(td)
        mod_path = od / f"sol_ne2k_{arch}.o"
        mod_path.write_bytes(raw)
        mod_audit = audit_solaris_module(mod_path, framework="network", source_arch=arch, target_arch=f"solaris_{arch}")

        drv = load_driver_bytes(raw, name=f"solaris_ne2k_{arch}.o")
        lifted = lift_sparc_driver(drv, prefix=pfx, strict=True)

        sp_init = "0x40003000ull - 2047ull" if is64 else "0x40003000ull"
        harness = f'''
#include <stdio.h>
#include <string.h>

typedef struct {{
    int present;
    uint8_t regs[16];
    uint8_t sram[0x10000];
    uint16_t rsar;
    uint16_t rbcr;
    int tx_count;
    uint16_t tx_len;
    uint8_t tx_frame[256];
}} dp8390_mmio_t;

static uint64_t dp8390_read(janus_sparc_bus_t *bus, uint64_t addr, int width) {{
    (void)width;
    dp8390_mmio_t *nic = (dp8390_mmio_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(addr - 0x60000000ull) & 0xFu;
    if (!nic->present) return 0xFFull;
    if (reg == 0x07u) return 0x00u; /* ISR present, no fault */
    return nic->regs[reg];
}}

static void dp8390_write(janus_sparc_bus_t *bus, uint64_t addr, uint64_t val, int width) {{
    (void)width;
    dp8390_mmio_t *nic = (dp8390_mmio_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(addr - 0x60000000ull) & 0xFu;
    uint8_t v = (uint8_t)val;
    if (!nic->present) return;
    nic->regs[reg] = v;
    if (reg == 0x08u) nic->rsar = (uint16_t)((nic->rsar & 0xFF00u) | v);
    else if (reg == 0x09u) nic->rsar = (uint16_t)((nic->rsar & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Au) nic->rbcr = (uint16_t)((nic->rbcr & 0xFF00u) | v);
    else if (reg == 0x0Bu) nic->rbcr = (uint16_t)((nic->rbcr & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Fu) {{
        if (nic->rbcr > 0u) {{
            nic->sram[nic->rsar] = v;
            nic->rsar++;
            nic->rbcr--;
        }}
    }} else if (reg == 0x00u && (v & 0x04u)) {{
        uint16_t tpsr = (uint16_t)nic->regs[0x04u] << 8;
        uint16_t tlen = (uint16_t)nic->regs[0x05u] | ((uint16_t)nic->regs[0x06u] << 8);
        if (tlen > sizeof(nic->tx_frame)) tlen = (uint16_t)sizeof(nic->tx_frame);
        memcpy(nic->tx_frame, &nic->sram[tpsr], tlen);
        nic->tx_len = tlen;
        nic->tx_count++;
    }}
}}

static uint32_t run_once(int present, dp8390_mmio_t *nic, uint32_t *out_traps, uint32_t *out_faults) {{
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;

    janus_sparc_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = dp8390_read;
    bus.mmio_write = dp8390_write;
    bus.user_ctx = nic;
    janus_sparc_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_sparc_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_sparc_bus_map(&bus, 0x60000000ull, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_sparc_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.is64 = {1 if is64 else 0};
    sparc_w(&cpu, 14, {sp_init});
    sparc_w(&cpu, 8, 0x60000000ull);
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    *out_traps = bus.trap_count;
    *out_faults = bus.fault_count;
    return (uint32_t)sparc_r(&cpu, 8);
}}

int main(void) {{
    dp8390_mmio_t nic_ok, nic_absent;
    uint32_t t1 = 0, f1 = 0, t2 = 0, f2 = 0;
    uint32_t rc_ok = run_once(1, &nic_ok, &t1, &f1);
    uint32_t rc_ab = run_once(0, &nic_absent, &t2, &f2);
    printf("PRESENT rc=%u tx_count=%d tx_len=%u traps=%u faults=%u\\n",
           rc_ok, nic_ok.tx_count, (unsigned)nic_ok.tx_len, t1, f1);
    printf("FRAME ");
    for (unsigned i = 0; i < nic_ok.tx_len; ++i) printf("%02x", nic_ok.tx_frame[i]);
    printf("\\n");
    printf("ABSENT rc=%u tx_count=%d traps=%u faults=%u\\n",
           rc_ab, nic_absent.tx_count, t2, f2);
    return 0;
}}
'''
        cf, bf = od / f"live_{arch}.c", od / f"live_{arch}"
        cf.write_text(lifted.c_source + "\n" + harness)
        p = subprocess.run(
            [
                "clang", "-arch", "arm64", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable",
                str(cf), "-o", str(bf),
            ],
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"Live Solaris {arch} ARM64 compile failed:\n{p.stderr}")
        run_p = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        if run_p.returncode != 0:
            raise RuntimeError(f"Live Solaris {arch} ARM64 run failed:\n{run_p.stderr}")

        parsed: Dict[str, str] = {}
        for ln in run_p.stdout.splitlines():
            if ln.startswith("PRESENT "):
                parsed["present"] = ln
            elif ln.startswith("FRAME "):
                parsed["frame_hex"] = ln[6:].strip()
            elif ln.startswith("ABSENT "):
                parsed["absent"] = ln

        tx_bytes = bytes.fromhex(parsed.get("frame_hex", ""))
        present_ok = (
            parsed.get("present") == "PRESENT rc=60 tx_count=1 tx_len=60 traps=0 faults=0"
            and tx_bytes == exp_frame
            and SOLARIS_SPARC_SENTINEL in tx_bytes
        )
        absent_ok = parsed.get("absent") == "ABSENT rc=255 tx_count=0 traps=0 faults=0"

        return {
            "arch": arch,
            "module_audit_valid": mod_audit.valid,
            "blocks": lifted.block_count,
            "insns": lifted.insn_count,
            "present_passed": present_ok,
            "absent_guard_passed": absent_ok,
            "tx_len": len(tx_bytes),
            "sentinel_matched": SOLARIS_SPARC_SENTINEL in tx_bytes,
            "passed": bool(mod_audit.valid and present_ok and absent_ok),
        }


def _mutate_elf_text_rwx(raw: bytes) -> bytes:
    """Flip SHF_WRITE onto `.text` in an ELF32 or ELF64 object to verify W^X fail-closed auditing."""
    ba = bytearray(raw)
    is64 = (ba[4] == ELFCLASS64)
    endian = ">" if ba[5] == ELFDATA2MSB else "<"
    if is64:
        e_shoff = struct.unpack_from(f"{endian}Q", ba, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", ba, 58)
        shstr_off = e_shoff + e_shstrndx * e_shentsize
        shstr_foff, shstr_sz = struct.unpack_from(f"{endian}QQ", ba, shstr_off + 24)
    else:
        e_shoff = struct.unpack_from(f"{endian}I", ba, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", ba, 46)
        shstr_off = e_shoff + e_shstrndx * e_shentsize
        shstr_foff, shstr_sz = struct.unpack_from(f"{endian}II", ba, shstr_off + 16)
    shstr = bytes(ba[shstr_foff : shstr_foff + shstr_sz])
    patched = False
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
            patched = True
            break
    assert patched, "Failed to locate .text section for RWX mutation control"
    return bytes(ba)


def verify_solaris_bilateral() -> Dict[str, Any]:
    """Run complete SPARC V8/V9 semantic certification, live ARM64 DP8390 execution,
    cross-architecture Solaris shim builds (SPARC <-> x86), and ELF W^X mutation audits.
    """
    cert_v8 = certify_sparc_semantics(is64=False, inject_mutation=False)
    mut_v8 = certify_sparc_semantics(is64=False, inject_mutation=True)
    cert_v9 = certify_sparc_semantics(is64=True, inject_mutation=False)
    mut_v9 = certify_sparc_semantics(is64=True, inject_mutation=True)

    live_v8 = _run_lifted_solaris_sparc_ne2k_live("sparc")
    live_v9 = _run_lifted_solaris_sparc_ne2k_live("sparc64")

    shim_results: Dict[str, bool] = {}
    rwx_mutation_caught: Dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="janus_solaris_bilateral_") as td:
        od = Path(td)
        # Lift SPARC V9 -> build all 4 Solaris targets across frameworks
        drv_sparc64 = load_driver_bytes(build_sample_solaris_ne2000_drv("sparc64"), name="sol_sparc64.o")
        lift_sparc64 = lift_sparc_driver(drv_sparc64, prefix="sol_v9", strict=True)

        # Lift Solaris x86_32 and x86_64 -> build Solaris SPARC V8 & SPARC V9 shims (true bilateral!)
        drv_x86_32 = load_driver_bytes(build_sample_solaris_ne2000_drv("x86_32"), name="sol_x86_32.o")
        lift_x86_32 = lift_x86_driver(drv_x86_32, prefix="sol_x32", strict=True)

        drv_x86_64 = load_driver_bytes(build_sample_solaris_ne2000_drv("x86_64"), name="sol_x86_64.o")
        lift_x86_64 = lift_x64_driver(drv_x86_64, prefix="sol_x64", strict=True)

        # Audit all 4 targets x frameworks + bilateral crossings
        plan = [
            (lift_sparc64, "network", "solaris_x86_64"),
            (lift_sparc64, "scsi",    "solaris_x86_32"),
            (lift_sparc64, "video",   "solaris_sparc"),
            (lift_sparc64, "pci",     "solaris_sparc64"),
            (lift_sparc64, "generic", "solaris_x86_64"),
            (lift_x86_32,  "network", "solaris_sparc"),
            (lift_x86_64,  "pci",     "solaris_sparc64"),
        ]
        for lift_obj, fw, tgt in plan:
            audit = build_solaris_driver_shim(lift_obj, framework=fw, out_dir=od, target_arch=tgt)
            key = f"{lift_obj.arch}_to_{tgt}_{fw}"
            shim_results[key] = audit.valid

            # Verify RWX mutation control on each of the 4 Solaris ELF targets (once per target)
            if tgt not in rwx_mutation_caught:
                mut_path = od / f"mut_rwx_{tgt}.o"
                mut_path.write_bytes(_mutate_elf_text_rwx(Path(audit.path).read_bytes()))
                mut_audit = audit_solaris_module(mut_path, framework=fw, source_arch=lift_obj.arch, target_arch=tgt)
                rwx_mutation_caught[tgt] = (
                    (not mut_audit.valid)
                    and (not mut_audit.wx_clean)
                    and (".text" in mut_audit.rwx_sections)
                )

    all_passed = (
        cert_v8.cases_passed == 8
        and cert_v8.cases_failed == 0
        and mut_v8.mutation_caught
        and cert_v9.cases_passed == 8
        and cert_v9.cases_failed == 0
        and mut_v9.mutation_caught
        and live_v8["passed"]
        and live_v9["passed"]
        and all(shim_results.values())
        and len(rwx_mutation_caught) == 4
        and all(rwx_mutation_caught.values())
    )

    return {
        "cert_sparc_v8": {
            "passed": cert_v8.cases_passed,
            "tested": cert_v8.cases_tested,
            "failures": cert_v8.failures,
            "mutation_caught": mut_v8.mutation_caught,
        },
        "cert_sparc_v9": {
            "passed": cert_v9.cases_passed,
            "tested": cert_v9.cases_tested,
            "failures": cert_v9.failures,
            "mutation_caught": mut_v9.mutation_caught,
        },
        "live_dp8390_sparc_v8": live_v8,
        "live_dp8390_sparc_v9": live_v9,
        "bilateral_shims": shim_results,
        "rwx_mutation_caught": rwx_mutation_caught,
        "all_passed": all_passed,
    }
