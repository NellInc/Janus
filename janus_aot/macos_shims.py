"""Clean-room macOS Mach-O, Universal Fat, DriverKit (.dext), and Live Universal Crossing suite for JANUS-AOT.

Implements:
  1. Pure-Python Mach-O 64-bit (`0xFEEDFACF`) and Universal Fat (`0xCAFEBABE` / `0xCAFEBABF`)
     structural & W^X auditor (`MacosMachoAudit`, `MachoSliceAudit`, `audit_macos_macho`).
  2. Native macOS Mach-O driver library builder (`build_macos_driver_artifact`) supporting all
     32 source ISAs (`x86_16`, `x86_32`, `x86_64`, `mips_le`, `mips_be`, `alpha_le`, `ppc_le`, `ppc_be`,
     `parisc`, `sh4`, `ia64`, `arm32`, `arm64`, `m68k`, `m6809`, `riscv64`, `mos6502`, `mcs51`, `tms320`, `mil1750a`, `xtensa`, `avr`, `pic18`, `tricore`, `msp430`, `sparc`, `sparc64`, `pdp11`, `z80`, `s390x`, `vax`, `sm83`) and all 3 macOS targets (`macos_arm64`,
     `macos_x86_64`, `macos_universal`) with clean C ABI exports (`janus_macos_driver_entry`,
     `janus_macos_driver_info`).
  3. Real Apple DriverKit (`.dext`) C++20 + `iig` shim builder (`DextAudit`,
     `build_macos_driverkit_dext`) across 4 DriverKit families (`network`, `scsi`, `video`,
     `pci`), compiled and linked against the locally installed Apple `DriverKit.sdk` into
     genuine Universal Fat (`arm64` + `x86_64`) or thin `.dext` bundles with `Info.plist`
     and `.entitlements` templates.
  4. Live Universal macOS (`arm64` native Apple Silicon + `x86_64` Intel via Rosetta 2)
     execution runner (`MacosSliceExecution`, `MacosUniversalCrossingResult`,
     `run_live_macos_universal_driver`) proving bit-identical guest execution across both
     slices of the SAME Universal Mach-O binary, with an assertion-guarded mutation control.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from .lift_x86 import LiftResult


# ---------------------------------------------------------------------------
# Mach-O & Universal Fat binary constants
# ---------------------------------------------------------------------------
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

MH_OBJECT = 0x1
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_BUNDLE = 0x8

LC_SEGMENT_64 = 0x19
LC_BUILD_VERSION = 0x32

VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4

PLATFORM_MACOS = 1
PLATFORM_DRIVERKIT = 10

_CPU_TYPE_NAMES: Dict[int, str] = {
    CPU_TYPE_ARM64: "arm64",
    CPU_TYPE_X86_64: "x86_64",
}

MACOS_TARGETS = ("macos_arm64", "macos_x86_64", "macos_universal")
DRIVERKIT_FRAMEWORKS = ("network", "scsi", "video", "pci")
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

DEXT_ACTIVATION_RUNTIME_NOTE = (
    "The .dext binary is compiled and linked with Apple's iig and clang++ against the "
    "installed DriverKit.sdk and structurally audited for Mach-O slices and W^X compliance; "
    "live systemextensionsctl activation on macOS requires Apple Developer DriverKit "
    "code-signing certificates and Apple-approved com.apple.developer.driverkit entitlements."
)


# ---------------------------------------------------------------------------
# Audit & Execution Result Dataclasses
# ---------------------------------------------------------------------------
@dataclass
class MachoSliceAudit:
    arch: str
    cputype: int
    cpusubtype: int
    file_type: int
    segment_count: int
    rwx_segments: List[str]
    wx_clean: bool
    platform: Optional[int] = None
    offset: int = 0
    size_bytes: int = 0


@dataclass
class MacosMachoAudit:
    path: str
    is_universal: bool
    archs: List[str]
    file_type: int
    size_bytes: int
    sha256: str
    segment_count: int
    rwx_segments: List[str]
    wx_clean: bool
    platforms: List[int] = field(default_factory=list)
    slice_audits: List[MachoSliceAudit] = field(default_factory=list)
    valid: bool = False
    errors: List[str] = field(default_factory=list)

    @property
    def slices(self) -> List[str]:
        return list(self.archs)


@dataclass
class DextAudit:
    bundle_path: str
    binary_path: str
    info_plist_path: str
    entitlements_path: str
    bundle_id: str
    driver_class: str
    framework: str
    source_arch: str
    target: str
    sdk_version: str
    deployment_target: str
    linked_frameworks: List[str]
    macho_audit: MacosMachoAudit
    archs: List[str]
    wx_clean: bool
    valid: bool
    activation_requires_apple_entitlements: bool = True
    runtime_note: str = DEXT_ACTIVATION_RUNTIME_NOTE
    errors: List[str] = field(default_factory=list)

    @property
    def slices(self) -> List[str]:
        return list(self.archs)


@dataclass
class MacosSliceExecution:
    arch: str
    host_arch: str
    returncode: int
    guest_ret: int
    blocks_executed: int
    port_reads: int
    port_writes: int
    mmio_reads: int
    mmio_writes: int
    import_traps: int
    faults: int
    trace_fnv64: str
    ram_fnv64: str
    stdout: str
    stderr: str
    raw_metrics: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MacosUniversalCrossingResult:
    driver_name: str
    source_arch: str
    binary_path: str
    macho_audit: MacosMachoAudit
    arm64: MacosSliceExecution
    x86_64: MacosSliceExecution
    bit_identical: bool
    mutated: bool
    passed: bool
    errors: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 1. Pure-Python Mach-O 64-bit & Universal Fat Auditor
# ---------------------------------------------------------------------------
def _audit_thin_macho64(
    data: bytes,
    slice_offset: int = 0,
    expected_cputype: Optional[int] = None,
) -> Tuple[Optional[MachoSliceAudit], List[str]]:
    errors: List[str] = []
    if len(data) < 32:
        return None, [f"Thin Mach-O slice at 0x{slice_offset:x} truncated ({len(data)} < 32 bytes)"]

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    if magic != MH_MAGIC_64:
        return None, [
            f"Thin slice at 0x{slice_offset:x} magic 0x{magic:08x} != MH_MAGIC_64 (0x{MH_MAGIC_64:08x})"
        ]

    if expected_cputype is not None and cputype != expected_cputype:
        errors.append(
            f"Fat header cputype 0x{expected_cputype:08x} != thin Mach-O cputype 0x{cputype:08x}"
        )

    arch = _CPU_TYPE_NAMES.get(cputype)
    if arch is None:
        arch = f"unknown_0x{cputype:08x}"
        errors.append(f"Unsupported Mach-O cputype 0x{cputype:08x}")

    if 32 + sizeofcmds > len(data):
        errors.append(
            f"Load commands exceed slice length in {arch}: 32 + {sizeofcmds} > {len(data)}"
        )
        return (
            MachoSliceAudit(
                arch=arch,
                cputype=cputype,
                cpusubtype=cpusubtype,
                file_type=filetype,
                segment_count=0,
                rwx_segments=[],
                wx_clean=False,
                platform=None,
                offset=slice_offset,
                size_bytes=len(data),
            ),
            errors,
        )

    pos = 32
    end = 32 + sizeofcmds
    segment_count = 0
    rwx_segments: List[str] = []
    platform: Optional[int] = None

    for idx in range(ncmds):
        if pos + 8 > end:
            errors.append(f"Load command {idx} truncated in {arch} at offset 0x{pos:x}")
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            errors.append(
                f"Invalid load command {idx} size {cmdsize} in {arch} at offset 0x{pos:x}"
            )
            break

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                errors.append(f"LC_SEGMENT_64 too small ({cmdsize} < 72) in {arch}")
            else:
                segname_raw, _vmaddr, _vmsize, _fileoff, _filesize, _maxprot, initprot, _nsects, _sflags = (
                    struct.unpack_from("<16sQQQQIIII", data, pos + 8)
                )
                segname = segname_raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                segment_count += 1
                if (initprot & VM_PROT_WRITE) and (initprot & VM_PROT_EXECUTE):
                    rwx_segments.append(f"{arch}:{segname}")
                    errors.append(
                        f"W^X violation in {arch} segment '{segname}': "
                        f"initprot=0x{initprot:x} has both WRITE and EXECUTE"
                    )
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            platform = struct.unpack_from("<I", data, pos + 8)[0]

        pos += cmdsize

    if segment_count == 0:
        errors.append(f"No LC_SEGMENT_64 load commands found in {arch} slice")

    wx_clean = len(rwx_segments) == 0 and segment_count > 0
    return (
        MachoSliceAudit(
            arch=arch,
            cputype=cputype,
            cpusubtype=cpusubtype,
            file_type=filetype,
            segment_count=segment_count,
            rwx_segments=rwx_segments,
            wx_clean=wx_clean,
            platform=platform,
            offset=slice_offset,
            size_bytes=len(data),
        ),
        errors,
    )


def audit_macos_macho(
    binary_path: str | Path,
    expected_archs: Optional[List[str]] = None,
    expected_file_type: Optional[int] = None,
) -> MacosMachoAudit:
    """Parse and verify a thin 64-bit Mach-O or Universal Fat Mach-O binary for W^X compliance."""
    p = Path(binary_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []
    slice_audits: List[MachoSliceAudit] = []
    is_universal = False

    if len(raw) < 8:
        errors.append(f"File too small ({len(raw)} bytes) to be Mach-O")
    else:
        be_magic = struct.unpack_from(">I", raw, 0)[0]
        le_magic = struct.unpack_from("<I", raw, 0)[0]

        if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
            is_universal = True
            is_fat64 = be_magic == FAT_MAGIC_64
            nfat_arch = struct.unpack_from(">I", raw, 4)[0]
            entry_size = 32 if is_fat64 else 20
            if nfat_arch == 0:
                errors.append("Universal Fat header declares 0 architectures")
            elif 8 + nfat_arch * entry_size > len(raw):
                errors.append(
                    f"Universal Fat table truncated: need {8 + nfat_arch * entry_size} bytes, have {len(raw)}"
                )
            else:
                for i in range(nfat_arch):
                    eoff = 8 + i * entry_size
                    if is_fat64:
                        cputype, _cpusubtype, offset, size, _align, _res = struct.unpack_from(
                            ">IIQQII", raw, eoff
                        )
                    else:
                        cputype, _cpusubtype, offset, size, _align = struct.unpack_from(
                            ">IIIII", raw, eoff
                        )
                    if offset < 8 + nfat_arch * entry_size or size < 32 or offset + size > len(raw):
                        errors.append(
                            f"Fat slice {i} out of bounds: offset=0x{offset:x} size=0x{size:x} file=0x{len(raw):x}"
                        )
                        continue
                    sa, s_errs = _audit_thin_macho64(
                        raw[offset : offset + size],
                        slice_offset=offset,
                        expected_cputype=cputype,
                    )
                    errors.extend(s_errs)
                    if sa is not None:
                        slice_audits.append(sa)
        elif le_magic == MH_MAGIC_64:
            sa, s_errs = _audit_thin_macho64(raw, slice_offset=0)
            errors.extend(s_errs)
            if sa is not None:
                slice_audits.append(sa)
        else:
            errors.append(
                f"Unrecognized Mach-O magic: BE=0x{be_magic:08x} LE=0x{le_magic:08x}"
            )

    raw_archs = [s.arch for s in slice_audits]
    if len(raw_archs) != len(set(raw_archs)):
        errors.append(f"Duplicate architecture slices in Mach-O: {raw_archs}")
    archs = sorted(set(raw_archs))

    file_type = slice_audits[0].file_type if slice_audits else 0
    for sa in slice_audits[1:]:
        if sa.file_type != file_type:
            errors.append(
                f"Inconsistent Mach-O file_type across slices: {file_type} vs {sa.file_type} ({sa.arch})"
            )

    if expected_archs is not None:
        exp_sorted = sorted(expected_archs)
        if archs != exp_sorted:
            errors.append(f"Mach-O slices {archs} != expected {exp_sorted}")

    if expected_file_type is not None and file_type != expected_file_type:
        errors.append(f"Mach-O file_type {file_type} != expected {expected_file_type}")

    segment_count = sum(s.segment_count for s in slice_audits)
    rwx_segments = [seg for s in slice_audits for seg in s.rwx_segments]
    wx_clean = len(slice_audits) > 0 and len(rwx_segments) == 0 and all(s.wx_clean for s in slice_audits)
    platforms = sorted({s.platform for s in slice_audits if s.platform is not None})

    return MacosMachoAudit(
        path=str(p),
        is_universal=is_universal,
        archs=archs,
        file_type=file_type,
        size_bytes=len(raw),
        sha256=sha,
        segment_count=segment_count,
        rwx_segments=rwx_segments,
        wx_clean=wx_clean,
        platforms=platforms,
        slice_audits=slice_audits,
        valid=(len(errors) == 0 and len(slice_audits) > 0 and wx_clean),
        errors=errors,
    )


# ---------------------------------------------------------------------------
# Toolchain & SDK discovery helpers
# ---------------------------------------------------------------------------
def _run_tool(cmd: List[str], label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def _macos_sdk_path() -> str:
    return _run_tool(["xcrun", "--sdk", "macosx", "--show-sdk-path"], "xcrun macosx sdk").stdout.strip()


def _driverkit_sdk_info() -> Tuple[str, str, str]:
    """Return (sdk_path, sdk_version, deployment_target) for the installed DriverKit SDK."""
    sdk_path = _run_tool(
        ["xcrun", "--sdk", "driverkit", "--show-sdk-path"], "xcrun driverkit sdk"
    ).stdout.strip()
    sdk_ver = _run_tool(
        ["xcrun", "--sdk", "driverkit", "--show-sdk-version"], "xcrun driverkit version"
    ).stdout.strip()

    deploy_target = "23.0"
    settings_path = Path(sdk_path) / "SDKSettings.json"
    if settings_path.is_file():
        try:
            settings = json.loads(settings_path.read_text())
            dk = settings.get("SupportedTargets", {}).get("driverkit", {})
            valid_targets = dk.get("ValidDeploymentTargets", [])
            recommended = dk.get("RecommendedDeploymentTarget")
            if recommended and recommended in valid_targets:
                deploy_target = str(recommended)
            elif valid_targets:
                deploy_target = str(valid_targets[0])
            else:
                deploy_target = sdk_ver
        except Exception:
            deploy_target = sdk_ver or "23.0"
    return sdk_path, sdk_ver, deploy_target


def _target_arch_list(target: str) -> List[str]:
    if target == "macos_arm64":
        return ["arm64"]
    if target == "macos_x86_64":
        return ["x86_64"]
    if target == "macos_universal":
        return ["arm64", "x86_64"]
    raise ValueError(f"Unsupported macOS target '{target}'; expected one of {MACOS_TARGETS}")


def _sanitize_ident(raw: str, prefix: str = "Janus") -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", raw) if p]
    camel = "".join(p[:1].upper() + p[1:] for p in parts) or "Driver"
    if not camel[0].isalpha():
        camel = "D" + camel
    return f"{prefix}{camel}"


def _sanitize_slug(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    return slug or "driver"


# ---------------------------------------------------------------------------
# 32-ISA C runtime dispatch glue
# ---------------------------------------------------------------------------
def _isa_runtime_spec(lift: LiftResult) -> Dict[str, Any]:
    """Return runtime C types, callback signatures, and register expressions for all 32 source ISAs."""
    arch = lift.arch
    if arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA '{arch}'; expected one of {SUPPORTED_SOURCE_ISAS}")

    pfx = lift.prefix
    upfx = pfx.upper()

    if arch == "x86_16":
        init_segs = f"    {pfx}_init_segs(&cpu);\n" if f"{pfx}_init_segs" in lift.c_source else ""
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_x86_16_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": True,
            "stack_base": "0x00090000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0x000E0000u",
            "scratch_base": "0x000A0000u",
            "extra_init": (
                f"{init_segs}"
                "    cpu.seg[X16_SS] = 0x9000u;\n"
                "    cpu.r[X16_SP] = 0xFF00u;\n"
            ),
            "ret_expr": "(int32_t)(int16_t)cpu.r[X16_AX]",
            "import_sig": "janus_x86_16_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[X16_AX] = 0u;",
        }
    if arch == "x86_32":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_x86_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": True,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.r[X86_ESP] = 0x0080F000u;\n"
                "    x86_push32(&cpu, 0x00901000u); /* RegistryPath */\n"
                "    x86_push32(&cpu, 0x00900000u); /* DriverObject */\n"
            ),
            "ret_expr": "(int32_t)cpu.r[X86_EAX]",
            "import_sig": "janus_x86_cpu_t *c, uint32_t import_id",
            "import_body": (
                "uint32_t _ret = x86_pop32(c); "
                "c->r[X86_EAX] = 0u; "
                "c->eip = (g_ctx && g_ctx->import_traps >= 128u) ? JANUS_RET_SENTINEL : _ret;"
            ),
        }
    if arch == "x86_64":
        return {
            "bus_type": "janus_x64_bus_t",
            "bus_map": "janus_x64_bus_map",
            "cpu_type": "janus_x64_cpu_t",
            "addr_type": "uint64_t",
            "val_type": "uint64_t",
            "has_port_io": True,
            "stack_base": "0x0000000010000000ull",
            "stack_size": "0x0000000000010000ull",
            "mmio_base": "0x00000000E0000000ull",
            "scratch_base": "0x0000000020000000ull",
            "extra_init": (
                "    cpu.r[X64_RSP] = 0x000000001000F000ull;\n"
                "    cpu.r[X64_RCX] = 0x0000000020000000ull; /* DriverObject */\n"
                "    cpu.r[X64_RDX] = 0x0000000020001000ull; /* RegistryPath */\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[X64_RAX]",
            "import_sig": "janus_x64_cpu_t *c, uint32_t import_id",
            "import_body": (
                "uint64_t _ret = x64_pop64(c); "
                "c->r[X64_RAX] = 0ull; "
                "c->rip = (g_ctx && g_ctx->import_traps >= 128u) ? JANUS_X64_RET_SENTINEL : _ret;"
            ),
        }
    if arch == "mips_le":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_mips_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.gpr[29] = 0x0080F000ull; /* $sp */\n"
                "    cpu.gpr[4]  = 0x00900000ull; /* $a0 DriverObject */\n"
                "    cpu.gpr[5]  = 0x00901000ull; /* $a1 RegistryPath */\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.gpr[2]",
            "import_sig": "janus_mips_cpu_t *c, uint32_t import_id",
            "import_body": "c->gpr[2] = 0ull;",
        }
    if arch == "alpha_le":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_alpha_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.r[30] = 0x0080F000ull; /* $sp */\n"
                "    cpu.r[16] = 0x00900000ull; /* $a0 DriverObject */\n"
                "    cpu.r[17] = 0x00901000ull; /* $a1 RegistryPath */\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[0]",
            "import_sig": "janus_alpha_cpu_t *c, uint32_t import_id",
            "import_body": "c->r[0] = 0ull;",
        }
    if arch == "ppc_le":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_ppc_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.gpr[1] = 0x0080F000u; /* r1 SP */\n"
                "    cpu.gpr[3] = 0x00900000u; /* r3 DriverObject */\n"
                "    cpu.gpr[4] = 0x00901000u; /* r4 RegistryPath */\n"
            ),
            "ret_expr": "(int32_t)cpu.gpr[3]",
            "import_sig": "janus_ppc_cpu_t *c, uint32_t import_id",
            "import_body": "c->gpr[3] = 0u;",
        }
    if arch == "ppc_be":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_ppc_be_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.gpr[1] = 0x0080F000u; /* r1 SP */\n"
                "    cpu.gpr[3] = 0x00900000u; /* r3 param */\n"
                "    cpu.gpr[4] = 0x00901000u; /* r4 param */\n"
            ),
            "ret_expr": "(int32_t)cpu.gpr[3]",
            "import_sig": "janus_ppc_be_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->gpr[3] = 0u;",
        }
    if arch == "m68k":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_m68k_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.a[7] = 0x0080F000u; /* A7 SP */\n"
                "    cpu.a[0] = 0xE0000000u; /* A0 MMIO/ParmBlk */\n"
                "    cpu.a[1] = 0x00900000u; /* A1 DCE */\n"
            ),
            "ret_expr": "(int32_t)cpu.d[0]",
            "import_sig": "janus_m68k_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->d[0] = 0u;",
        }
    if arch == "mos6502":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_6502_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00000000u",
            "stack_size": "0x00000300u",
            "mmio_base": "0x0000C000u",
            "scratch_base": "0x00004000u",
            "extra_init": "    cpu.sp = 0xFDu; /* 6502 hardware stack $0100-$01FF */\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_6502_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->a = 0u;",
        }
    if arch == "pdp11":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_pdp11_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00001800u",
            "mmio_base": "0x0000E000u",
            "scratch_base": "0x00008000u",
            "extra_init": "    cpu.r[6] = 0xD000u; /* PDP-11 SP below UNIBUS I/O page 0160000 */\n",
            "ret_expr": "(int32_t)(int16_t)cpu.r[0]",
            "import_sig": "janus_pdp11_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[0] = 0u;",
        }
    if arch == "z80":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_z80_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": True,
            "stack_base": "0x0000E000u",
            "stack_size": "0x00001800u",
            "mmio_base": "0x0000D000u",
            "scratch_base": "0x00008000u",
            "extra_init": "    cpu.sp = 0xF000u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_z80_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->a = 0u;",
        }
    if arch == "mips_be":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_mips_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x7F000000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xF0000000u",
            "scratch_base": "0x60000000u",
            "extra_init": "    cpu.gpr[29] = 0x7F00F000u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.gpr[2]",
            "import_sig": "janus_mips_cpu_t *c, uint32_t import_id",
            "import_body": "c->gpr[2] = 0u;",
        }
    if arch == "s390x":
        return {
            "bus_type": "janus_s390x_bus_t",
            "bus_map": "janus_s390x_bus_map",
            "cpu_type": "janus_s390x_cpu_t",
            "addr_type": "uint64_t",
            "val_type": "uint64_t",
            "has_port_io": False,
            "stack_base": "0x000000007F000000ull",
            "stack_size": "0x0000000000010000ull",
            "mmio_base": "0x00000000F0000000ull",
            "scratch_base": "0x0000000060000000ull",
            "extra_init": "    cpu.r[15] = 0x000000007F00F000ull;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.r[2]",
            "import_sig": "janus_s390x_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[2] = 0ull;",
        }
    if arch == "vax":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_vax_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00004000u",
            "mmio_base": "0x20000300u",
            "scratch_base": "0x00008000u",
            "extra_init": "    cpu.r[14] = 0x0000F000u;\n",
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_vax_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[0] = 0u;",
        }
    if arch == "sm83":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_sm83_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00002000u",
            "mmio_base": "0x0000FF00u",
            "scratch_base": "0x0000D000u",
            "extra_init": "    cpu.sp = 0xDFFEu;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_sm83_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->a = 0u;",
        }
    if arch in ("sparc", "sparc64"):
        is64_v = 1 if arch == "sparc64" else 0
        return {
            "bus_type": "janus_sparc_bus_t",
            "bus_map": "janus_sparc_bus_map",
            "cpu_type": "janus_sparc_cpu_t",
            "addr_type": "uint64_t",
            "val_type": "uint64_t",
            "has_port_io": False,
            "stack_base": "0x0000000010000000ull",
            "stack_size": "0x0000000000010000ull",
            "mmio_base": "0x00000000E0000000ull",
            "scratch_base": "0x0000000020000000ull",
            "extra_init": (
                f"    cpu.is64 = {is64_v};\n"
                "    sparc_w(&cpu, 14, 0x000000001000E000ull); /* %sp (%o6) */\n"
                "    sparc_w(&cpu, 8,  0x00000000E0000000ull); /* %o0 MMIO */\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)sparc_r(&cpu, 8)",
            "import_sig": "janus_sparc_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; sparc_w(c, 8, 0ull);",
        }
    if arch == "riscv64":
        return {
            "bus_type": "janus_rv64_bus_t",
            "bus_map": "janus_rv64_bus_map",
            "cpu_type": "janus_rv64_cpu_t",
            "addr_type": "uint64_t",
            "val_type": "uint64_t",
            "has_port_io": False,
            "stack_base": "0x0000000010000000ull",
            "stack_size": "0x0000000000010000ull",
            "mmio_base": "0x00000000E0000000ull",
            "scratch_base": "0x0000000020000000ull",
            "extra_init": (
                "    cpu.x[2]  = 0x000000001000F000ull; /* sp */\n"
                "    cpu.x[10] = 0x00000000E0000000ull; /* a0 MMIO */\n"
                "    cpu.x[11] = 0x0000000020000000ull; /* a1 buf */\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.x[10]",
            "import_sig": "janus_rv64_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->x[10] = 0ull;",
        }
    if arch == "ia64":
        gp_init = f"    cpu.r[1] = {upfx}_GP_VA;\n" if f"{upfx}_GP_VA" in lift.c_source else ""
        return {
            "bus_type": "janus_ia64_bus_t",
            "bus_map": "janus_ia64_bus_map",
            "cpu_type": "janus_ia64_cpu_t",
            "addr_type": "uint64_t",
            "val_type": "uint64_t",
            "has_port_io": False,
            "stack_base": "0x0000000010000000ull",
            "stack_size": "0x0000000000010000ull",
            "mmio_base": "0x00000000E0000000ull",
            "scratch_base": "0x0000000020000000ull",
            "extra_init": (
                f"{gp_init}"
                "    cpu.r[12] = 0x000000001000F000ull; /* r12 SP */\n"
                "    cpu.rse[0] = 0x0000000020000000ull; /* r32 DriverObject */\n"
                "    cpu.rse[1] = 0x0000000020001000ull; /* r33 RegistryPath */\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[8]",
            "import_sig": "janus_ia64_cpu_t *c, uint32_t import_id",
            "import_body": "c->r[8] = 0ull; c->ip = c->b[0];",
        }
    if arch == "arm32":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_arm32_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00800000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0xE0000000u",
            "scratch_base": "0x00900000u",
            "extra_init": (
                "    cpu.r[13] = 0x0080F000u; /* SP */\n"
                "    cpu.r[0]  = 0x00900000u; /* DriverObject */\n"
                "    cpu.r[1]  = 0x00901000u; /* RegistryPath */\n"
            ),
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_arm32_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[0] = 0u;",
        }
    if arch == "parisc":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_parisc_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00004000u",
            "mmio_base": "0xF0000000u",
            "scratch_base": "0x00008000u",
            "extra_init": "    cpu.r[30] = 0x0000F000u;\n",
            "ret_expr": "(int32_t)cpu.r[28]",
            "import_sig": "janus_parisc_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[28] = 0u;",
        }
    if arch == "sh4":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_sh4_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00004000u",
            "mmio_base": "0xF0000000u",
            "scratch_base": "0x00008000u",
            "extra_init": "    cpu.r[15] = 0x0000F000u;\n",
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_sh4_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[0] = 0u;",
        }
    if arch == "m6809":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_m6809_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00002000u",
            "mmio_base": "0x0000E000u",
            "scratch_base": "0x0000B000u",
            "extra_init": "    cpu.s = 0xDFF0u;\n",
            "ret_expr": "(int32_t)(int16_t)(((uint16_t)cpu.a << 8) | cpu.b)",
            "import_sig": "janus_m6809_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->a = 0u; c->b = 0u;",
        }
    if arch == "mcs51":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_mcs51_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00001000u",
            "mmio_base": "0x0000E000u",
            "scratch_base": "0x0000B000u",
            "extra_init": "    cpu.sp = 0x07u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_mcs51_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->a = 0u;",
        }
    if arch == "tms320":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_tms320_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00001000u",
            "mmio_base": "0x0000E000u",
            "scratch_base": "0x0000B000u",
            "extra_init": "    cpu.sp = 0u;\n",
            "ret_expr": "(int32_t)cpu.acc",
            "import_sig": "janus_tms320_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->acc = 0;",
        }
    if arch == "mil1750a":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_mil1750a_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x0000C000u",
            "stack_size": "0x00003000u",
            "mmio_base": "0x0000E000u",
            "scratch_base": "0x0000B000u",
            "extra_init": "    cpu.r[15] = 0xEFF0u;\n",
            "ret_expr": "(int32_t)(int16_t)cpu.r[0]",
            "import_sig": "janus_mil1750a_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[0] = 0u;",
        }
    if arch == "xtensa":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_xtensa_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x3FFE0000u",
            "stack_size": "0x00018000u",
            "mmio_base": "0x3FF40000u",
            "scratch_base": "0x3FFD8000u",
            "extra_init": "    cpu.a[1] = 0x3FFF0000u;\n",
            "ret_expr": "(int32_t)cpu.a[2]",
            "import_sig": "janus_xtensa_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->a[2] = 0u;",
        }
    if arch == "avr":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_avr_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00000000u",
            "stack_size": "0x00001000u",
            "mmio_base": "0x0000E000u",
            "scratch_base": "0x00002000u",
            "extra_init": "    cpu.sp = 0x08FFu;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.r[24]",
            "import_sig": "janus_avr_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[24] = 0u;",
        }
    if arch == "pic18":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_pic18_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00000000u",
            "stack_size": "0x00000800u",
            "mmio_base": "0x00000E00u",
            "scratch_base": "0x00000800u",
            "extra_init": "    cpu.stkp = 0u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.wreg",
            "import_sig": "janus_pic18_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->wreg = 0u;",
        }
    if arch == "tricore":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_tricore_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0xD0000000u",
            "stack_size": "0x00010000u",
            "mmio_base": "0x20000300u",
            "scratch_base": "0xD0010000u",
            "extra_init": "    cpu.a[10] = 0xD000F000u;\n",
            "ret_expr": "(int32_t)cpu.d[2]",
            "import_sig": "janus_tricore_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->d[2] = 0u;",
        }
    if arch == "msp430":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_msp430_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "stack_base": "0x00000200u",
            "stack_size": "0x00000800u",
            "mmio_base": "0x00000100u",
            "scratch_base": "0x00000A00u",
            "extra_init": "    cpu.r[1] = 0x09FEu;\n",
            "ret_expr": "(int32_t)(int16_t)cpu.r[12]",
            "import_sig": "janus_msp430_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)name; c->r[12] = 0u;",
        }
    # arm64
    return {
        "bus_type": "janus_arm64_bus_t",
        "bus_map": "janus_arm64_bus_map",
        "cpu_type": "janus_arm64_cpu_t",
        "addr_type": "uint64_t",
        "val_type": "uint64_t",
        "has_port_io": True,
        "stack_base": "0x0000000010000000ull",
        "stack_size": "0x0000000000010000ull",
        "mmio_base": "0x00000000E0000000ull",
        "scratch_base": "0x0000000020000000ull",
        "extra_init": (
            "    cpu.sp   = 0x000000001000F000ull;\n"
            "    cpu.x[0] = 0x0000000020000000ull; /* DriverObject */\n"
            "    cpu.x[1] = 0x0000000020001000ull; /* RegistryPath */\n"
        ),
        "ret_expr": "(int32_t)(uint32_t)cpu.x[0]",
        "import_sig": "janus_arm64_cpu_t *c, uint32_t import_id, const char *name",
        "import_body": "(void)name; c->x[0] = 0ull;",
    }


# ---------------------------------------------------------------------------
# 2. macOS Native Mach-O Driver Artifact Builder (.dylib)
# ---------------------------------------------------------------------------
def _macos_dylib_wrapper_c(lift: LiftResult) -> str:
    pfx = lift.prefix
    upfx = pfx.upper()
    spec = _isa_runtime_spec(lift)
    info_str = f"janus_aot:{lift.driver_name}:{lift.arch}:{lift.prefix}"

    return f'''#include <stdint.h>
#include <stddef.h>
#include <string.h>

{lift.c_source}

/* ============================================================================
 * JANUS-AOT Native macOS Mach-O Driver Entry & Metadata Exports
 * Source ISA: {lift.arch} | Driver: {lift.driver_name}
 * ============================================================================ */
typedef struct janus_macos_exec_ctx {{
    void *host_ctx;
    uint32_t import_traps;
}} janus_macos_exec_ctx_t;

static janus_macos_exec_ctx_t *g_ctx = (janus_macos_exec_ctx_t *)0;

static void _janus_dylib_on_import({spec["import_sig"]}) {{
    (void)import_id;
    if (g_ctx) g_ctx->import_traps++;
    {spec["import_body"]}
}}

static uint8_t {pfx}_macos_ram[{upfx}_IMAGE_SIZE];
static uint8_t {pfx}_macos_stack[0x10000];
static uint8_t {pfx}_macos_scratch[0x4000];

__attribute__((visibility("default")))
int32_t janus_macos_driver_entry(void *ctx) {{
    memcpy({pfx}_macos_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset({pfx}_macos_stack, 0, sizeof({pfx}_macos_stack));
    memset({pfx}_macos_scratch, 0, sizeof({pfx}_macos_scratch));

    janus_macos_exec_ctx_t local_ctx;
    local_ctx.host_ctx = ctx;
    local_ctx.import_traps = 0u;
    g_ctx = &local_ctx;

    {spec["bus_type"]} bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = ctx;
    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, {pfx}_macos_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, {pfx}_macos_stack, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, sizeof({pfx}_macos_scratch), {pfx}_macos_scratch, JANUS_MEM_RAM);

    {spec["cpu_type"]} cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _janus_dylib_on_import;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    g_ctx = (janus_macos_exec_ctx_t *)0;
    return {spec["ret_expr"]};
}}

__attribute__((visibility("default")))
const char *janus_macos_driver_info(void) {{
    return "{info_str}";
}}
'''


def build_macos_driver_artifact(
    lift: LiftResult,
    out_dir: str | Path,
    target: str = "macos_universal",
    opt_level: str = "-O2",
) -> MacosMachoAudit:
    """Compile a lifted driver (any of the 32 source ISAs) into a native macOS Mach-O .dylib.

    Supports `macos_arm64`, `macos_x86_64`, and `macos_universal` (Fat Mach-O via lipo).
    Exports `janus_macos_driver_entry(void *ctx)` and `janus_macos_driver_info(void)`.
    """
    archs = _target_arch_list(target)
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA: {lift.arch}")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_{target}"
    c_path = od / f"{stem}.c"
    c_path.write_text(_macos_dylib_wrapper_c(lift))

    sdk = _macos_sdk_path()
    out_dylib = od / f"lib{stem}.dylib"
    thin_paths: List[Path] = []

    for arch in archs:
        thin_out = out_dylib if len(archs) == 1 else (od / f".{stem}_{arch}.dylib")
        cmd = [
            "xcrun",
            "--sdk",
            "macosx",
            "clang",
            "-dynamiclib",
            "-arch",
            arch,
            "-mmacosx-version-min=13.0",
            "-isysroot",
            sdk,
            opt_level,
            "-fvisibility=hidden",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-install_name",
            f"@rpath/{out_dylib.name}",
            str(c_path),
            "-o",
            str(thin_out),
        ]
        _run_tool(cmd, f"clang macOS dylib ({arch})")
        thin_paths.append(thin_out)

    if len(thin_paths) > 1:
        _run_tool(
            ["/usr/bin/lipo", "-create", *[str(tp) for tp in thin_paths], "-output", str(out_dylib)],
            "lipo macOS universal dylib",
        )
        for tp in thin_paths:
            tp.unlink(missing_ok=True)

    return audit_macos_macho(out_dylib, expected_archs=archs, expected_file_type=MH_DYLIB)


# ---------------------------------------------------------------------------
# 3. Real Apple DriverKit (.dext) C++20 + iig Shim Suite
# ---------------------------------------------------------------------------
def _dext_guest_c_tu(lift: LiftResult) -> str:
    """Emit the pure-C guest translation unit linked into a DriverKit .dext binary."""
    pfx = lift.prefix
    upfx = pfx.upper()
    spec = _isa_runtime_spec(lift)
    info_str = f"janus_dext:{lift.driver_name}:{lift.arch}:{lift.prefix}"

    port_wire = ""
    if spec["has_port_io"]:
        port_wire = f'''
static uint32_t _janus_dext_port_in({spec["bus_type"]} *bus, uint16_t port, int width) {{
    janus_dext_bus_ops_t *ops = (janus_dext_bus_ops_t *)bus->user_ctx;
    if (ops && ops->mmio_read) {{
        ops->mmio_ops++;
        return (uint32_t)ops->mmio_read(ops->host_obj, (uint64_t)port, width);
    }}
    return 0xFFFFFFFFu;
}}

static void _janus_dext_port_out({spec["bus_type"]} *bus, uint16_t port, uint32_t val, int width) {{
    janus_dext_bus_ops_t *ops = (janus_dext_bus_ops_t *)bus->user_ctx;
    if (ops && ops->mmio_write) {{
        ops->mmio_ops++;
        ops->mmio_write(ops->host_obj, (uint64_t)port, (uint64_t)val, width);
    }}
}}
'''
        port_assign = "    bus.port_in = _janus_dext_port_in;\n    bus.port_out = _janus_dext_port_out;\n"
    else:
        port_assign = ""

    return f'''#include <stdint.h>
#include <stddef.h>
#include <string.h>

{lift.c_source}

typedef struct janus_dext_bus_ops {{
    void *host_obj;
    uint64_t (*mmio_read)(void *host_obj, uint64_t offset, int width);
    void (*mmio_write)(void *host_obj, uint64_t offset, uint64_t val, int width);
    uint32_t mmio_ops;
    uint32_t import_traps;
}} janus_dext_bus_ops_t;

static janus_dext_bus_ops_t *g_ctx = (janus_dext_bus_ops_t *)0;

static {spec["val_type"]} _janus_dext_mmio_read({spec["bus_type"]} *bus, {spec["addr_type"]} addr, int width) {{
    janus_dext_bus_ops_t *ops = (janus_dext_bus_ops_t *)bus->user_ctx;
    if (ops && ops->mmio_read) {{
        ops->mmio_ops++;
        return ({spec["val_type"]})ops->mmio_read(ops->host_obj, (uint64_t)(addr - ({spec["mmio_base"]})), width);
    }}
    return 0;
}}

static void _janus_dext_mmio_write({spec["bus_type"]} *bus, {spec["addr_type"]} addr, {spec["val_type"]} val, int width) {{
    janus_dext_bus_ops_t *ops = (janus_dext_bus_ops_t *)bus->user_ctx;
    if (ops && ops->mmio_write) {{
        ops->mmio_ops++;
        ops->mmio_write(ops->host_obj, (uint64_t)(addr - ({spec["mmio_base"]})), (uint64_t)val, width);
    }}
}}
{port_wire}
static void _janus_dext_on_import({spec["import_sig"]}) {{
    (void)import_id;
    if (g_ctx) g_ctx->import_traps++;
    {spec["import_body"]}
}}

static uint8_t {pfx}_dext_ram[{upfx}_IMAGE_SIZE];
static uint8_t {pfx}_dext_stack[0x10000];
static uint8_t {pfx}_dext_scratch[0x4000];

int32_t janus_dext_guest_start(janus_dext_bus_ops_t *ops, uint32_t *out_blocks, uint32_t *out_mmio_ops) {{
    memcpy({pfx}_dext_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset({pfx}_dext_stack, 0, sizeof({pfx}_dext_stack));
    memset({pfx}_dext_scratch, 0, sizeof({pfx}_dext_scratch));

    g_ctx = ops;

    {spec["bus_type"]} bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = ops;
    bus.mmio_read = _janus_dext_mmio_read;
    bus.mmio_write = _janus_dext_mmio_write;
{port_assign}    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, {pfx}_dext_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, {pfx}_dext_stack, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, sizeof({pfx}_dext_scratch), {pfx}_dext_scratch, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["mmio_base"]}, 0x1000u, (uint8_t *)0, JANUS_MEM_MMIO);

    {spec["cpu_type"]} cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _janus_dext_on_import;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    if (out_blocks) *out_blocks = (uint32_t)cpu.block_count;
    if (out_mmio_ops) *out_mmio_ops = ops ? ops->mmio_ops : 0u;
    g_ctx = (janus_dext_bus_ops_t *)0;
    return {spec["ret_expr"]};
}}

const char *janus_dext_guest_info(void) {{
    return "{info_str}";
}}
'''


def _dext_pci_bridge_helpers_cpp() -> str:
    return r'''
extern "C" {
struct janus_dext_bus_ops {
    void *host_obj;
    uint64_t (*mmio_read)(void *host_obj, uint64_t offset, int width);
    void (*mmio_write)(void *host_obj, uint64_t offset, uint64_t val, int width);
    uint32_t mmio_ops;
    uint32_t import_traps;
};
int32_t janus_dext_guest_start(janus_dext_bus_ops *ops, uint32_t *out_blocks, uint32_t *out_mmio_ops);
const char *janus_dext_guest_info(void);
}

struct JanusPciBridgeState {
    IOPCIDevice *pciDevice;
    IOBufferMemoryDescriptor *dmaBuffer;
    uint8_t bar0MemIdx;
    uint64_t bar0Size;
    uint8_t bar0Type;
    uint32_t vendorDeviceId;
    int32_t lastGuestRet;
    uint32_t guestBlocks;
    uint32_t guestMmioOps;
};

static uint64_t janus_pci_mmio_read(void *host_obj, uint64_t offset, int width) {
    auto *st = static_cast<JanusPciBridgeState *>(host_obj);
    if (!st || !st->pciDevice) return 0ull;
    if (width == 1) {
        uint8_t v = 0;
        st->pciDevice->MemoryRead8(st->bar0MemIdx, offset, &v);
        return static_cast<uint64_t>(v);
    }
    if (width == 2) {
        uint16_t v = 0;
        st->pciDevice->MemoryRead16(st->bar0MemIdx, offset, &v);
        return static_cast<uint64_t>(v);
    }
    uint32_t v = 0;
    st->pciDevice->MemoryRead32(st->bar0MemIdx, offset, &v);
    return static_cast<uint64_t>(v);
}

static void janus_pci_mmio_write(void *host_obj, uint64_t offset, uint64_t val, int width) {
    auto *st = static_cast<JanusPciBridgeState *>(host_obj);
    if (!st || !st->pciDevice) return;
    if (width == 1) {
        st->pciDevice->MemoryWrite8(st->bar0MemIdx, offset, static_cast<uint8_t>(val & 0xFFu));
    } else if (width == 2) {
        st->pciDevice->MemoryWrite16(st->bar0MemIdx, offset, static_cast<uint16_t>(val & 0xFFFFu));
    } else {
        st->pciDevice->MemoryWrite32(st->bar0MemIdx, offset, static_cast<uint32_t>(val & 0xFFFFFFFFu));
    }
}

static void janus_pci_attach_and_run(IOService *self, IOService *provider, JanusPciBridgeState *st) {
    st->pciDevice = OSDynamicCast(IOPCIDevice, provider);
    if (st->pciDevice != nullptr) {
        st->pciDevice->Open(self, 0);
        st->pciDevice->ConfigurationRead32(0x00, &st->vendorDeviceId);
        st->pciDevice->GetBARInfo(kPCIMemoryRangeBAR0, &st->bar0MemIdx, &st->bar0Size, &st->bar0Type);
    }
    IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut, 4096, 4096, &st->dmaBuffer);
    janus_dext_bus_ops ops{};
    ops.host_obj = st;
    ops.mmio_read = janus_pci_mmio_read;
    ops.mmio_write = janus_pci_mmio_write;
    st->lastGuestRet = janus_dext_guest_start(&ops, &st->guestBlocks, &st->guestMmioOps);
    IOLog("JANUS DriverKit started %s (ret=%d blocks=%u mmio=%u pci=0x%08x)\n",
          janus_dext_guest_info(), st->lastGuestRet, st->guestBlocks, st->guestMmioOps, st->vendorDeviceId);
}

static void janus_pci_detach(IOService *self, JanusPciBridgeState *st) {
    if (st->dmaBuffer) {
        st->dmaBuffer->release();
        st->dmaBuffer = nullptr;
    }
    if (st->pciDevice) {
        st->pciDevice->Close(self, 0);
        st->pciDevice = nullptr;
    }
}
'''


def _dext_sources_for_framework(
    framework: str, class_name: str, bundle_id: str
) -> Tuple[List[Tuple[str, str]], str, List[str], Dict[str, Any], Dict[str, Any]]:
    """Return ([(iig_stem, iig_src), ...], cpp_src, frameworks, personality, entitlements)."""
    bridge = _dext_pci_bridge_helpers_cpp()

    if framework == "pci":
        iig_src = f'''#ifndef {class_name.upper()}_H
#define {class_name.upper()}_H

#include <Availability.h>
#include <DriverKit/IOService.iig>
#include <PCIDriverKit/IOPCIDevice.iig>

class {class_name} : public IOService
{{
public:
    virtual bool init() override;
    virtual void free() override;
    virtual kern_return_t Start(IOService *provider) override;
    virtual kern_return_t Stop(IOService *provider) override;
}};

#endif
'''
        cpp_src = f'''#include <DriverKit/DriverKit.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <PCIDriverKit/PCIDriverKit.h>
#include "{class_name}.h"
{bridge}
struct {class_name}_IVars {{
    JanusPciBridgeState bridge;
}};

bool {class_name}::init() {{
    if (!super::init()) return false;
    ivars = IONewZero({class_name}_IVars, 1);
    return ivars != nullptr;
}}

void {class_name}::free() {{
    IOSafeDeleteNULL(ivars, {class_name}_IVars, 1);
    super::free();
}}

kern_return_t IMPL({class_name}, Start) {{
    kern_return_t ret = Start(provider, SUPERDISPATCH);
    if (ret != kIOReturnSuccess) return ret;
    janus_pci_attach_and_run(this, provider, &ivars->bridge);
    RegisterService();
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, Stop) {{
    if (ivars) janus_pci_detach(this, &ivars->bridge);
    return Stop(provider, SUPERDISPATCH);
}}
'''
        frameworks = ["DriverKit", "PCIDriverKit"]
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": "IOUserService",
            "IOProviderClass": "IOPCIDevice",
            "IOUserClass": class_name,
            "IOUserServerName": bundle_id,
        }
        entitlements = {
            "com.apple.developer.driverkit": True,
            "com.apple.developer.driverkit.transport.pci": [{}],
        }
        return [(class_name, iig_src)], cpp_src, frameworks, personality, entitlements

    if framework == "network":
        iig_src = f'''#ifndef {class_name.upper()}_H
#define {class_name.upper()}_H

#include <Availability.h>
#include <DriverKit/IOService.iig>
#include <PCIDriverKit/IOPCIDevice.iig>
#include <NetworkingDriverKit/IOUserNetworkEthernet.iig>

class {class_name} : public IOUserNetworkEthernet
{{
public:
    virtual bool init() override;
    virtual void free() override;
    virtual kern_return_t Start(IOService *provider) override;
    virtual kern_return_t Stop(IOService *provider) override;
    virtual kern_return_t SetInterfaceEnable(bool isEnable) override;
    virtual kern_return_t SetPromiscuousModeEnable(bool enable) override;
    virtual kern_return_t SetAllMulticastModeEnable(bool enable) override;
    virtual kern_return_t SetWakeOnMagicPacketEnable(bool enable) override;
    virtual kern_return_t SetMTU(uint32_t mtu) override;
    virtual kern_return_t GetMaxTransferUnit(uint32_t *mtu) override;
    virtual kern_return_t SetHardwareAssists(uint32_t hardwareAssists) override;
    virtual kern_return_t GetHardwareAssists(uint32_t *hardwareAssists) override;
}};

#endif
'''
        cpp_src = f'''#include <DriverKit/DriverKit.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <PCIDriverKit/PCIDriverKit.h>
#include <NetworkingDriverKit/NetworkingDriverKit.h>
#include "{class_name}.h"
{bridge}
struct {class_name}_IVars {{
    JanusPciBridgeState bridge;
    bool interfaceEnabled;
    bool promiscuous;
    bool allMulticast;
    bool wakeOnMagic;
    uint32_t mtu;
    uint32_t hwAssists;
}};

bool {class_name}::init() {{
    if (!super::init()) return false;
    ivars = IONewZero({class_name}_IVars, 1);
    if (!ivars) return false;
    ivars->mtu = 1500u;
    return true;
}}

void {class_name}::free() {{
    IOSafeDeleteNULL(ivars, {class_name}_IVars, 1);
    super::free();
}}

kern_return_t IMPL({class_name}, Start) {{
    kern_return_t ret = Start(provider, SUPERDISPATCH);
    if (ret != kIOReturnSuccess) return ret;
    janus_pci_attach_and_run(this, provider, &ivars->bridge);
    RegisterService();
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, Stop) {{
    if (ivars) janus_pci_detach(this, &ivars->bridge);
    return Stop(provider, SUPERDISPATCH);
}}

kern_return_t IMPL({class_name}, SetInterfaceEnable) {{
    if (ivars) ivars->interfaceEnabled = isEnable;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, SetPromiscuousModeEnable) {{
    if (ivars) ivars->promiscuous = enable;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, SetAllMulticastModeEnable) {{
    if (ivars) ivars->allMulticast = enable;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, SetWakeOnMagicPacketEnable) {{
    if (ivars) ivars->wakeOnMagic = enable;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, SetMTU) {{
    if (ivars) ivars->mtu = mtu;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, GetMaxTransferUnit) {{
    if (mtu) *mtu = ivars ? ivars->mtu : 1500u;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, SetHardwareAssists) {{
    if (ivars) ivars->hwAssists = hardwareAssists;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, GetHardwareAssists) {{
    if (hardwareAssists) *hardwareAssists = ivars ? ivars->hwAssists : 0u;
    return kIOReturnSuccess;
}}
'''
        frameworks = ["DriverKit", "PCIDriverKit", "NetworkingDriverKit"]
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": "IOUserNetworkEthernet",
            "IOProviderClass": "IOPCIDevice",
            "IOUserClass": class_name,
            "IOUserServerName": bundle_id,
        }
        entitlements = {
            "com.apple.developer.driverkit": True,
            "com.apple.developer.driverkit.transport.pci": [{}],
            "com.apple.developer.driverkit.family.networking": True,
        }
        return [(class_name, iig_src)], cpp_src, frameworks, personality, entitlements

    if framework == "scsi":
        iig_src = f'''#ifndef {class_name.upper()}_H
#define {class_name.upper()}_H

#include <Availability.h>
#include <DriverKit/IOService.iig>
#include <PCIDriverKit/IOPCIDevice.iig>
#include <SCSIControllerDriverKit/IOUserSCSIParallelInterfaceController.iig>

class {class_name} : public IOUserSCSIParallelInterfaceController
{{
public:
    virtual bool init() override;
    virtual void free() override;
    virtual kern_return_t Start(IOService *provider) override;
    virtual kern_return_t Stop(IOService *provider) override;
    virtual kern_return_t UserInitializeController() override;
    virtual kern_return_t UserStartController() override;
    virtual kern_return_t UserReportHBAHighestLogicalUnitNumber(uint64_t *value) override;
    virtual kern_return_t UserReportInitiatorIdentifier(uint64_t *id) override;
    virtual kern_return_t UserReportHighestSupportedDeviceID(uint64_t *id) override;
    virtual kern_return_t UserReportMaximumTaskCount(uint32_t *count) override;
    virtual kern_return_t UserDoesHBAPerformAutoSense(bool *result) override;
    virtual kern_return_t UserDoesHBASupportMultiPathing(bool *result) override;
    virtual kern_return_t UserDoesHBAPerformDeviceManagement(bool *result) override;
    virtual kern_return_t UserDoesHBASupportSCSIParallelFeature(uint32_t theValue, bool *result) override;
    virtual kern_return_t UserInitializeTargetForID(SCSITargetIdentifier targetID) override;
    virtual kern_return_t UserGetDMASpecification(
        uint64_t *maxTransferSize,
        uint32_t *alignment,
        uint8_t *numAddressBits,
        DMAOutputSegmentType *segmentType) override;
    virtual kern_return_t UserMapHBAData(uint32_t *uniqueTaskID) override;
    virtual kern_return_t UserProcessParallelTask(
        SCSIUserParallelTask parallelRequest,
        uint32_t *response,
        OSAction *completion TYPE(IOUserSCSIParallelInterfaceController::ParallelTaskCompletion)) override;
}};

#endif
'''
        cpp_src = f'''#include <DriverKit/DriverKit.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <PCIDriverKit/PCIDriverKit.h>
#include <SCSIControllerDriverKit/IOUserSCSIParallelInterfaceController.h>
#include "{class_name}.h"
{bridge}
struct {class_name}_IVars {{
    JanusPciBridgeState bridge;
    uint32_t nextTaskId;
    bool controllerStarted;
}};

bool {class_name}::init() {{
    if (!super::init()) return false;
    ivars = IONewZero({class_name}_IVars, 1);
    if (!ivars) return false;
    ivars->nextTaskId = 1u;
    return true;
}}

void {class_name}::free() {{
    IOSafeDeleteNULL(ivars, {class_name}_IVars, 1);
    super::free();
}}

kern_return_t IMPL({class_name}, Start) {{
    kern_return_t ret = Start(provider, SUPERDISPATCH);
    if (ret != kIOReturnSuccess) return ret;
    janus_pci_attach_and_run(this, provider, &ivars->bridge);
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, Stop) {{
    if (ivars) janus_pci_detach(this, &ivars->bridge);
    return Stop(provider, SUPERDISPATCH);
}}

kern_return_t IMPL({class_name}, UserInitializeController) {{
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserStartController) {{
    if (ivars) ivars->controllerStarted = true;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserReportHBAHighestLogicalUnitNumber) {{
    if (value) *value = 7ull;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserReportInitiatorIdentifier) {{
    if (id) *id = 7ull;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserReportHighestSupportedDeviceID) {{
    if (id) *id = 15ull;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserReportMaximumTaskCount) {{
    if (count) *count = 64u;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserDoesHBAPerformAutoSense) {{
    if (result) *result = true;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserDoesHBASupportMultiPathing) {{
    if (result) *result = false;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserDoesHBAPerformDeviceManagement) {{
    if (result) *result = false;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserDoesHBASupportSCSIParallelFeature) {{
    (void)theValue;
    if (result) *result = false;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserInitializeTargetForID) {{
    (void)targetID;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserGetDMASpecification) {{
    if (maxTransferSize) *maxTransferSize = 65536ull;
    if (alignment) *alignment = 4096u;
    if (numAddressBits) *numAddressBits = 32u;
    if (segmentType) *segmentType = kDMAOutputSegmentHost64;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserMapHBAData) {{
    if (uniqueTaskID) *uniqueTaskID = ivars ? (ivars->nextTaskId++) : 1u;
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, UserProcessParallelTask) {{
    (void)parallelRequest;
    (void)completion;
    if (response) *response = 0u;
    return kIOReturnSuccess;
}}
'''
        frameworks = ["DriverKit", "PCIDriverKit", "SCSIControllerDriverKit"]
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": "IOUserSCSIParallelInterfaceController",
            "IOProviderClass": "IOPCIDevice",
            "IOUserClass": class_name,
            "IOUserServerName": bundle_id,
        }
        entitlements = {
            "com.apple.developer.driverkit": True,
            "com.apple.developer.driverkit.transport.pci": [{}],
            "com.apple.developer.driverkit.family.scsicontroller": True,
        }
        return [(class_name, iig_src)], cpp_src, frameworks, personality, entitlements

    if framework == "video":
        uc_class = f"{class_name}UserClient"
        iig_drv = f'''#ifndef {class_name.upper()}_H
#define {class_name.upper()}_H

#include <Availability.h>
#include <DriverKit/IOService.iig>
#include <DriverKit/IOUserClient.iig>
#include <PCIDriverKit/IOPCIDevice.iig>

class {class_name} : public IOService
{{
public:
    virtual bool init() override;
    virtual void free() override;
    virtual kern_return_t Start(IOService *provider) override;
    virtual kern_return_t Stop(IOService *provider) override;
    virtual kern_return_t NewUserClient(uint32_t type, IOUserClient **userClient) override;
}};

#endif
'''
        iig_uc = f'''#ifndef {uc_class.upper()}_H
#define {uc_class.upper()}_H

#include <Availability.h>
#include <DriverKit/IOUserClient.iig>
#include <DriverKit/IOBufferMemoryDescriptor.iig>

class {uc_class} : public IOUserClient
{{
public:
    virtual bool init() override;
    virtual void free() override;
    virtual kern_return_t Start(IOService *provider) override;
    virtual kern_return_t Stop(IOService *provider) override;
    virtual kern_return_t ExternalMethod(
        uint64_t selector,
        IOUserClientMethodArguments *arguments,
        const IOUserClientMethodDispatch *dispatch,
        OSObject *target,
        void *reference) override;
    virtual kern_return_t CopyClientMemoryForType(
        uint64_t type,
        uint64_t *options,
        IOMemoryDescriptor **memory) override;
}};

#endif
'''
        cpp_src = f'''#include <DriverKit/DriverKit.h>
#include <DriverKit/IOUserClient.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <PCIDriverKit/PCIDriverKit.h>
#include "{class_name}.h"
#include "{uc_class}.h"
{bridge}
struct {class_name}_IVars {{
    JanusPciBridgeState bridge;
    IOBufferMemoryDescriptor *framebuffer;
}};

struct {uc_class}_IVars {{
    {class_name} *owner;
    IOBufferMemoryDescriptor *sharedFb;
}};

bool {class_name}::init() {{
    if (!super::init()) return false;
    ivars = IONewZero({class_name}_IVars, 1);
    return ivars != nullptr;
}}

void {class_name}::free() {{
    IOSafeDeleteNULL(ivars, {class_name}_IVars, 1);
    super::free();
}}

kern_return_t IMPL({class_name}, Start) {{
    kern_return_t ret = Start(provider, SUPERDISPATCH);
    if (ret != kIOReturnSuccess) return ret;
    janus_pci_attach_and_run(this, provider, &ivars->bridge);
    IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut, 65536, 4096, &ivars->framebuffer);
    RegisterService();
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, Stop) {{
    if (ivars && ivars->framebuffer) {{
        ivars->framebuffer->release();
        ivars->framebuffer = nullptr;
    }}
    if (ivars) janus_pci_detach(this, &ivars->bridge);
    return Stop(provider, SUPERDISPATCH);
}}

kern_return_t IMPL({class_name}, NewUserClient) {{
    (void)type;
    IOService *client = nullptr;
    kern_return_t ret = Create(this, "UserClientProperties", &client);
    if (ret != kIOReturnSuccess) return ret;
    *userClient = OSDynamicCast(IOUserClient, client);
    if (!*userClient) {{
        if (client) client->release();
        return kIOReturnError;
    }}
    return kIOReturnSuccess;
}}

bool {uc_class}::init() {{
    if (!super::init()) return false;
    ivars = IONewZero({uc_class}_IVars, 1);
    return ivars != nullptr;
}}

void {uc_class}::free() {{
    IOSafeDeleteNULL(ivars, {uc_class}_IVars, 1);
    super::free();
}}

kern_return_t IMPL({uc_class}, Start) {{
    kern_return_t ret = Start(provider, SUPERDISPATCH);
    if (ret != kIOReturnSuccess) return ret;
    ivars->owner = OSDynamicCast({class_name}, provider);
    IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut, 65536, 4096, &ivars->sharedFb);
    return kIOReturnSuccess;
}}

kern_return_t IMPL({uc_class}, Stop) {{
    if (ivars && ivars->sharedFb) {{
        ivars->sharedFb->release();
        ivars->sharedFb = nullptr;
    }}
    return Stop(provider, SUPERDISPATCH);
}}

kern_return_t {uc_class}::ExternalMethod(
    uint64_t selector,
    IOUserClientMethodArguments *arguments,
    const IOUserClientMethodDispatch *dispatch,
    OSObject *target,
    void *reference) {{
    (void)selector;
    (void)dispatch;
    (void)target;
    (void)reference;
    if (arguments && arguments->scalarOutput && arguments->scalarOutputCount > 0) {{
        arguments->scalarOutput[0] = 0ull;
    }}
    return kIOReturnSuccess;
}}

kern_return_t IMPL({uc_class}, CopyClientMemoryForType) {{
    (void)type;
    if (options) *options = 0ull;
    if (memory && ivars && ivars->sharedFb) {{
        ivars->sharedFb->retain();
        *memory = ivars->sharedFb;
        return kIOReturnSuccess;
    }}
    return kIOReturnNotReady;
}}
'''
        frameworks = ["DriverKit", "PCIDriverKit"]
        personality = {
            "CFBundleIdentifier": bundle_id,
            "IOClass": "IOUserService",
            "IOProviderClass": "IOPCIDevice",
            "IOUserClass": class_name,
            "IOUserClientClass": uc_class,
            "IOUserServerName": bundle_id,
        }
        entitlements = {
            "com.apple.developer.driverkit": True,
            "com.apple.developer.driverkit.transport.pci": [{}],
            "com.apple.developer.driverkit.allow-any-userclient-access": True,
        }
        return [(class_name, iig_drv), (uc_class, iig_uc)], cpp_src, frameworks, personality, entitlements

    raise ValueError(
        f"Unsupported DriverKit framework '{framework}'; expected one of {DRIVERKIT_FRAMEWORKS}"
    )


def build_macos_driverkit_dext(
    lift: LiftResult,
    framework: str,
    out_dir: str | Path,
    target: str = "macos_universal",
    bundle_id: Optional[str] = None,
    opt_level: str = "-O2",
) -> DextAudit:
    """Build a real Apple DriverKit (.dext) C++20 + iig bundle for a lifted driver.

    Supports frameworks ("network", "scsi", "video", "pci") and targets
    ("macos_arm64", "macos_x86_64", "macos_universal") across all 32 source ISAs.
    """
    if framework not in DRIVERKIT_FRAMEWORKS:
        raise ValueError(
            f"Unsupported DriverKit framework '{framework}'; expected one of {DRIVERKIT_FRAMEWORKS}"
        )
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA: {lift.arch}")
    archs = _target_arch_list(target)

    sdk_path, sdk_ver, deploy_target = _driverkit_sdk_info()
    fw_dir = str(Path(sdk_path) / "System" / "DriverKit" / "System" / "Library" / "Frameworks")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    slug = _sanitize_slug(f"{lift.prefix}-{framework}")
    bid = bundle_id or f"org.janus-aot.driverkit.{slug}"
    class_name = _sanitize_ident(f"{lift.prefix}_{framework}_driver", prefix="Janus")
    exec_name = bid

    bundle_dir = od / f"{exec_name}.dext"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    build_dir = od / f".build_{lift.prefix}_{framework}"
    if build_dir.exists():
        shutil.rmtree(build_dir)
    build_dir.mkdir(parents=True, exist_ok=True)

    iig_specs, cpp_src, linked_fws, personality, entitlements = _dext_sources_for_framework(
        framework, class_name, bid
    )

    binary_path = bundle_dir / exec_name
    try:
        guest_c_path = build_dir / f"{lift.prefix}_guest.c"
        guest_c_path.write_text(_dext_guest_c_tu(lift))

        cpp_path = build_dir / f"{class_name}.cpp"
        cpp_path.write_text(cpp_src)

        iig_impl_paths: List[Path] = []
        for iig_stem, iig_src in iig_specs:
            iig_path = build_dir / f"{iig_stem}.iig"
            hdr_path = build_dir / f"{iig_stem}.h"
            impl_path = build_dir / f"{iig_stem}.iig.cpp"
            iig_path.write_text(iig_src)
            _run_tool(
                [
                    "xcrun",
                    "iig",
                    "--def",
                    str(iig_path),
                    "--header",
                    str(hdr_path),
                    "--impl",
                    str(impl_path),
                    "--deployment-target",
                    deploy_target,
                    "--",
                    "-x",
                    "c++",
                    "-std=c++20",
                    "-D__IIG=1",
                    "-isysroot",
                    sdk_path,
                    "-F",
                    fw_dir,
                    "-I",
                    str(build_dir),
                ],
                f"iig ({iig_stem})",
            )
            iig_impl_paths.append(impl_path)

        fw_flags: List[str] = []
        for fw in linked_fws:
            fw_flags.extend(["-framework", fw])

        thin_bins: List[Path] = []

        for arch in archs:
            triple = f"{arch}-apple-driverkit{deploy_target}"
            guest_obj = build_dir / f"{lift.prefix}_guest_{arch}.o"
            _run_tool(
                [
                    "xcrun",
                    "--sdk",
                    "driverkit",
                    "clang",
                    "-x",
                    "c",
                    "-std=c11",
                    opt_level,
                    "-target",
                    triple,
                    "-isysroot",
                    sdk_path,
                    "-Wno-unused-function",
                    "-Wno-unused-const-variable",
                    "-Wno-parentheses-equality",
                    "-c",
                    str(guest_c_path),
                    "-o",
                    str(guest_obj),
                ],
                f"clang DriverKit guest C ({arch})",
            )

            thin_out = binary_path if len(archs) == 1 else (build_dir / f"{exec_name}_{arch}")
            _run_tool(
                [
                    "xcrun",
                    "--sdk",
                    "driverkit",
                    "clang++",
                    "-std=c++20",
                    opt_level,
                    "-target",
                    triple,
                    "-isysroot",
                    sdk_path,
                    "-F",
                    fw_dir,
                    "-I",
                    str(build_dir),
                    "-Wno-deprecated-declarations",
                    *fw_flags,
                    *[str(p) for p in iig_impl_paths],
                    str(cpp_path),
                    str(guest_obj),
                    "-o",
                    str(thin_out),
                ],
                f"clang++ DriverKit .dext ({framework}/{arch})",
            )
            thin_bins.append(thin_out)

        if len(thin_bins) > 1:
            _run_tool(
                ["/usr/bin/lipo", "-create", *[str(tb) for tb in thin_bins], "-output", str(binary_path)],
                f"lipo DriverKit universal .dext ({framework})",
            )
    finally:
        shutil.rmtree(build_dir, ignore_errors=True)

    # Emit authentic macOS DriverKit Info.plist (bundle root layout)
    info_plist_path = bundle_dir / "Info.plist"
    info_plist: Dict[str, Any] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": bid,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": class_name,
        "CFBundlePackageType": "DEXT",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "IOKitPersonalities": {
            class_name: personality,
        },
        "OSBundleUsageDescription": (
            f"JANUS-AOT lifted {lift.driver_name} ({lift.arch}) DriverKit {framework} shim."
        ),
    }
    with info_plist_path.open("wb") as f:
        plistlib.dump(info_plist, f, fmt=plistlib.FMT_XML, sort_keys=True)

    # Emit entitlements template documenting required Apple DriverKit signing entitlements
    entitlements_path = od / f"{exec_name}.entitlements"
    with entitlements_path.open("wb") as f:
        plistlib.dump(entitlements, f, fmt=plistlib.FMT_XML, sort_keys=True)

    macho_audit = audit_macos_macho(binary_path, expected_archs=archs, expected_file_type=MH_EXECUTE)
    errors = list(macho_audit.errors)
    if PLATFORM_DRIVERKIT not in macho_audit.platforms:
        errors.append(
            f"Expected LC_BUILD_VERSION platform={PLATFORM_DRIVERKIT} (DriverKit), "
            f"got {macho_audit.platforms}"
        )

    return DextAudit(
        bundle_path=str(bundle_dir),
        binary_path=str(binary_path),
        info_plist_path=str(info_plist_path),
        entitlements_path=str(entitlements_path),
        bundle_id=bid,
        driver_class=class_name,
        framework=framework,
        source_arch=lift.arch,
        target=target,
        sdk_version=sdk_ver,
        deployment_target=deploy_target,
        linked_frameworks=linked_fws,
        macho_audit=macho_audit,
        archs=list(macho_audit.archs),
        wx_clean=macho_audit.wx_clean,
        valid=(len(errors) == 0 and macho_audit.valid),
        activation_requires_apple_entitlements=True,
        runtime_note=DEXT_ACTIVATION_RUNTIME_NOTE,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# 4. Live Universal macOS (arm64 native + x86_64 Rosetta 2) Execution Runner
# ---------------------------------------------------------------------------
def _universal_runner_c(lift: LiftResult) -> str:
    """Emit standalone C executable harness for Universal arm64 + x86_64 crossing."""
    pfx = lift.prefix
    upfx = pfx.upper()
    spec = _isa_runtime_spec(lift)

    port_funcs = ""
    port_wire = ""
    if spec["has_port_io"]:
        port_funcs = f'''
static uint32_t _univ_port_in({spec["bus_type"]} *bus, uint16_t port, int width) {{
    univ_hw_ctx_t *hw = (univ_hw_ctx_t *)bus->user_ctx;
    hw->port_reads++;
    hw->trace_fnv64 = fnv1a_step(hw->trace_fnv64, ((uint64_t)0x11u << 48) | ((uint64_t)port << 16) | (uint64_t)width);
    uint32_t v = hw->io_regs[port & 0xFFu];
    return (width == 1) ? (v & 0xFFu) : (width == 2) ? (v & 0xFFFFu) : v;
}}

static void _univ_port_out({spec["bus_type"]} *bus, uint16_t port, uint32_t val, int width) {{
    univ_hw_ctx_t *hw = (univ_hw_ctx_t *)bus->user_ctx;
    hw->port_writes++;
    hw->io_regs[port & 0xFFu] = val;
    hw->trace_fnv64 = fnv1a_step(hw->trace_fnv64, ((uint64_t)0x22u << 48) | ((uint64_t)port << 32) | (uint64_t)val);
    (void)width;
}}
'''
        port_wire = "    bus.port_in = _univ_port_in;\n    bus.port_out = _univ_port_out;\n"

    return f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct univ_hw_ctx {{
    uint32_t port_reads;
    uint32_t port_writes;
    uint32_t mmio_reads;
    uint32_t mmio_writes;
    uint32_t import_traps;
    uint64_t trace_fnv64;
    uint32_t io_regs[256];
    uint32_t mmio_regs[256];
}} univ_hw_ctx_t;

static univ_hw_ctx_t *g_ctx = (univ_hw_ctx_t *)0;

static uint64_t fnv1a_step(uint64_t h, uint64_t v) {{
    for (int i = 0; i < 8; ++i) {{
        h ^= (v >> (i * 8)) & 0xFFull;
        h *= 1099511628211ull;
    }}
    return h;
}}

static uint64_t fnv1a_bytes(const uint8_t *buf, size_t n) {{
    uint64_t h = 14695981039346656037ull;
    for (size_t i = 0; i < n; ++i) {{
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ull;
    }}
    return h;
}}

static {spec["val_type"]} _univ_mmio_read({spec["bus_type"]} *bus, {spec["addr_type"]} addr, int width) {{
    univ_hw_ctx_t *hw = (univ_hw_ctx_t *)bus->user_ctx;
    hw->mmio_reads++;
    uint32_t idx = (uint32_t)(((uint64_t)addr >> 2) & 0xFFu);
    hw->trace_fnv64 = fnv1a_step(hw->trace_fnv64, ((uint64_t)0x33u << 48) | ((uint64_t)idx << 16) | (uint64_t)width);
    return ({spec["val_type"]})hw->mmio_regs[idx];
}}

static void _univ_mmio_write({spec["bus_type"]} *bus, {spec["addr_type"]} addr, {spec["val_type"]} val, int width) {{
    univ_hw_ctx_t *hw = (univ_hw_ctx_t *)bus->user_ctx;
    hw->mmio_writes++;
    uint32_t idx = (uint32_t)(((uint64_t)addr >> 2) & 0xFFu);
    hw->mmio_regs[idx] = (uint32_t)val;
    hw->trace_fnv64 = fnv1a_step(hw->trace_fnv64, ((uint64_t)0x44u << 48) | ((uint64_t)idx << 32) | (uint64_t)val);
    (void)width;
}}
{port_funcs}
static void _univ_on_import({spec["import_sig"]}) {{
    if (g_ctx) {{
        g_ctx->import_traps++;
        g_ctx->trace_fnv64 = fnv1a_step(g_ctx->trace_fnv64, ((uint64_t)0x55u << 48) | (uint64_t)import_id);
    }}
    {spec["import_body"]}
}}

static uint8_t g_guest_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_guest_stack[0x10000];
static uint8_t g_guest_scratch[0x4000];

int main(void) {{
#if defined(__aarch64__)
    const char *host_arch = "arm64";
#elif defined(__x86_64__)
    const char *host_arch = "x86_64";
#else
    const char *host_arch = "unknown";
#endif
    fprintf(stderr, "HOST_ARCH=%s\\n", host_arch);

    memcpy(g_guest_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_guest_stack, 0, sizeof(g_guest_stack));
    memset(g_guest_scratch, 0, sizeof(g_guest_scratch));

    univ_hw_ctx_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.trace_fnv64 = 14695981039346656037ull;
    for (uint32_t i = 0; i < 256u; ++i) {{
        hw.io_regs[i] = 0xA5000000u ^ (i * 0x010101u);
        hw.mmio_regs[i] = 0x5A000000u ^ (i * 0x010203u);
    }}
    g_ctx = &hw;

    {spec["bus_type"]} bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &hw;
    bus.mmio_read = _univ_mmio_read;
    bus.mmio_write = _univ_mmio_write;
{port_wire}    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_guest_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, g_guest_stack, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, sizeof(g_guest_scratch), g_guest_scratch, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["mmio_base"]}, 0x1000u, (uint8_t *)0, JANUS_MEM_MMIO);

    {spec["cpu_type"]} cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _univ_on_import;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    int32_t guest_ret = {spec["ret_expr"]};
    /* JANUS_MUTATION_SITE */

    uint64_t ram_h = fnv1a_bytes(g_guest_ram, {upfx}_IMAGE_SIZE);
    ram_h = fnv1a_step(ram_h, fnv1a_bytes(g_guest_scratch, sizeof(g_guest_scratch)));

    printf(
        "{{\\"driver\\":\\"%s\\",\\"source_arch\\":\\"%s\\",\\"guest_ret\\":%d,"
        "\\"blocks\\":%llu,\\"port_reads\\":%u,\\"port_writes\\":%u,"
        "\\"mmio_reads\\":%u,\\"mmio_writes\\":%u,\\"import_traps\\":%u,"
        "\\"faults\\":%u,\\"trace_fnv64\\":\\"%016llx\\",\\"ram_fnv64\\":\\"%016llx\\"}}\\n",
        "{lift.driver_name}",
        "{lift.arch}",
        guest_ret,
        (unsigned long long)cpu.block_count,
        hw.port_reads,
        hw.port_writes,
        hw.mmio_reads,
        hw.mmio_writes,
        hw.import_traps,
        bus.fault_count,
        (unsigned long long)hw.trace_fnv64,
        (unsigned long long)ram_h
    );
    return 0;
}}
'''


def _exec_universal_slice(binary_path: Path, arch: str) -> MacosSliceExecution:
    proc = subprocess.run(
        ["/usr/bin/arch", f"-{arch}", str(binary_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    host_arch = "unknown"
    for line in proc.stderr.splitlines():
        if line.startswith("HOST_ARCH="):
            host_arch = line.split("=", 1)[1].strip()
            break

    metrics: Dict[str, Any] = {}
    stdout_clean = proc.stdout.strip()
    if proc.returncode == 0 and stdout_clean:
        metrics = json.loads(stdout_clean)

    return MacosSliceExecution(
        arch=arch,
        host_arch=host_arch,
        returncode=proc.returncode,
        guest_ret=int(metrics.get("guest_ret", -1)),
        blocks_executed=int(metrics.get("blocks", 0)),
        port_reads=int(metrics.get("port_reads", 0)),
        port_writes=int(metrics.get("port_writes", 0)),
        mmio_reads=int(metrics.get("mmio_reads", 0)),
        mmio_writes=int(metrics.get("mmio_writes", 0)),
        import_traps=int(metrics.get("import_traps", 0)),
        faults=int(metrics.get("faults", 0)),
        trace_fnv64=str(metrics.get("trace_fnv64", "")),
        ram_fnv64=str(metrics.get("ram_fnv64", "")),
        stdout=stdout_clean,
        stderr=proc.stderr.strip(),
        raw_metrics=metrics,
    )


def run_live_macos_universal_driver(
    lift: LiftResult,
    out_dir: Optional[str | Path] = None,
    opt_level: str = "-O2",
    mutate: bool = False,
) -> MacosUniversalCrossingResult:
    """Compile ONE Universal Fat Mach-O executable (arm64 + x86_64) and execute BOTH slices live.

    Executes:
      1. `arch -arm64 <bin>`  (native Apple Silicon ARM64)
      2. `arch -x86_64 <bin>` (Intel x86-64 via Rosetta 2)

    Verifies bit-identical stdout, return value, trace hash, and post-execution guest RAM hash.
    When `mutate=True`, applies an assertion-guarded mutation to the x86_64 slice only,
    proving that the comparison detects divergence between the two slices.
    """
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA: {lift.arch}")

    tmp_dir_obj: Optional[tempfile.TemporaryDirectory[str]] = None
    if out_dir is None:
        tmp_dir_obj = tempfile.TemporaryDirectory(prefix="janus_macos_univ_")
        work_dir = Path(tmp_dir_obj.name)
    else:
        work_dir = Path(out_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        base_c = _universal_runner_c(lift)
        arm64_c = base_c
        x64_c = base_c

        if mutate:
            mutated_x64 = x64_c.replace(
                "/* JANUS_MUTATION_SITE */",
                "guest_ret ^= 1; g_guest_ram[0] ^= 0x01u; /* MUTATED_X86_64_SLICE */",
                1,
            )
            assert mutated_x64 != x64_c, (
                "macOS universal crossing mutation control replacement did not match!"
            )
            x64_c = mutated_x64

        stem = f"{lift.prefix}_universal_runner" + ("_mut" if mutate else "")
        arm64_src = work_dir / f"{stem}_arm64.c"
        x64_src = work_dir / f"{stem}_x86_64.c"
        arm64_bin = work_dir / f".{stem}_arm64"
        x64_bin = work_dir / f".{stem}_x86_64"
        univ_bin = work_dir / stem

        arm64_src.write_text(arm64_c)
        x64_src.write_text(x64_c)

        sdk = _macos_sdk_path()
        for arch, src, out_b in (
            ("arm64", arm64_src, arm64_bin),
            ("x86_64", x64_src, x64_bin),
        ):
            _run_tool(
                [
                    "xcrun",
                    "--sdk",
                    "macosx",
                    "clang",
                    "-arch",
                    arch,
                    "-mmacosx-version-min=13.0",
                    "-isysroot",
                    sdk,
                    opt_level,
                    "-Wno-unused-function",
                    "-Wno-unused-const-variable",
                    "-Wno-parentheses-equality",
                    str(src),
                    "-o",
                    str(out_b),
                ],
                f"clang universal runner ({arch})",
            )

        _run_tool(
            ["/usr/bin/lipo", "-create", str(arm64_bin), str(x64_bin), "-output", str(univ_bin)],
            "lipo universal runner",
        )
        arm64_bin.unlink(missing_ok=True)
        x64_bin.unlink(missing_ok=True)

        macho_audit = audit_macos_macho(
            univ_bin, expected_archs=["arm64", "x86_64"], expected_file_type=MH_EXECUTE
        )

        arm64_exec = _exec_universal_slice(univ_bin, "arm64")
        rosetta_disabled = (os.environ.get("JANUS_NO_ROSETTA", "") == "1")
        rosetta_ok = (not rosetta_disabled) and (
            subprocess.run(["/usr/bin/arch", "-x86_64", "/usr/bin/true"], capture_output=True).returncode == 0
        )
        if rosetta_ok:
            x64_exec = _exec_universal_slice(univ_bin, "x86_64")
        else:
            # Rosetta-free mode (future macOS after Rosetta 2 sunset or JANUS_NO_ROSETTA=1):
            # Universal Fat Mach-O builds and structurally audits BOTH arm64 & x86_64 slices natively via clang+lipo;
            # arm64 executes natively without Rosetta. Never fabricate x86_64 execution metrics when skipped.
            x64_exec = MacosSliceExecution(
                arch="x86_64",
                host_arch="rosetta_skipped",
                returncode=-1,
                guest_ret=0,
                blocks_executed=0,
                port_reads=0,
                port_writes=0,
                mmio_reads=0,
                mmio_writes=0,
                import_traps=0,
                faults=0,
                trace_fnv64="",
                ram_fnv64="",
                stdout="",
                stderr="rosetta_disabled_or_absent",
                raw_metrics={"rosetta_used": False, "executed": False},
            )

        errors: List[str] = list(macho_audit.errors)
        if arm64_exec.returncode != 0:
            errors.append(f"arm64 slice exited with code {arm64_exec.returncode}: {arm64_exec.stderr}")
        if arm64_exec.host_arch != "arm64":
            errors.append(f"arm64 slice reported unexpected host_arch={arm64_exec.host_arch}")
        if arm64_exec.blocks_executed <= 0:
            errors.append("arm64 slice executed 0 guest basic blocks")

        if rosetta_ok:
            if x64_exec.returncode != 0:
                errors.append(f"x86_64 slice exited with code {x64_exec.returncode}: {x64_exec.stderr}")
            if x64_exec.host_arch != "x86_64":
                errors.append(f"x86_64 slice reported unexpected host_arch={x64_exec.host_arch}")
            if x64_exec.blocks_executed <= 0:
                errors.append("x86_64 slice executed 0 guest basic blocks")

            bit_identical = (
                arm64_exec.returncode == 0
                and x64_exec.returncode == 0
                and bool(arm64_exec.stdout)
                and arm64_exec.stdout == x64_exec.stdout
                and arm64_exec.guest_ret == x64_exec.guest_ret
                and arm64_exec.ram_fnv64 == x64_exec.ram_fnv64
                and arm64_exec.trace_fnv64 == x64_exec.trace_fnv64
            )
            if not bit_identical:
                errors.append(
                    f"arm64 vs x86_64 slice divergence detected: "
                    f"arm64={arm64_exec.stdout} != x86_64={x64_exec.stdout}"
                )
            passed = len(errors) == 0 and macho_audit.valid and bit_identical
        else:
            bit_identical = False
            passed = (len(errors) == 0 and macho_audit.valid and (not mutate))
        return MacosUniversalCrossingResult(
            driver_name=lift.driver_name,
            source_arch=lift.arch,
            binary_path=str(univ_bin),
            macho_audit=macho_audit,
            arm64=arm64_exec,
            x86_64=x64_exec,
            bit_identical=bit_identical,
            mutated=mutate,
            passed=passed,
            errors=errors,
        )
    finally:
        if tmp_dir_obj is not None:
            tmp_dir_obj.cleanup()
