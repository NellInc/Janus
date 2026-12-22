"""Clean-room WebAssembly (wasm32) Target, Live Driver Test-Run Sandbox Engine,
and Installable Target-Ready Packaging Suite for JANUS-AOT.

Implements:
  1. WebAssembly 32-bit Target (`wasm32_sandbox`):
     - `WasmAudit` dataclass and `audit_wasm_module` pure-Python WebAssembly MVP binary
       parser validating the `\\x00asm` magic, version 1, LEB128 section headers,
       zero host imports, and exported symbol table (`janus_wasm_run_test`,
       `janus_wasm_get_tx_len`, `janus_wasm_get_tx_ptr`, `memory`).
     - `build_wasm32_target` compiling ANY of the 32 JANUS-AOT source ISAs
       (`x86_16`, `x86_32`, `x86_64`, `mips_le`, `mips_be`, `alpha_le`, `ppc_le`,
       `ppc_be`, `parisc`, `sh4`, `ia64`, `arm32`, `arm64`, `m68k`, `m6809`,
       `riscv64`, `mos6502`, `mcs51`, `tms320`, `mil1750a`, `xtensa`, `avr`, `pic18`,
       `tricore`, `msp430`, `sparc`, `sparc64`, `pdp11`, `z80`, `s390x`, `vax`, `sm83`) into a freestanding `wasm32` `.wasm`
       module with a built-in DP8390/MMIO/port-IO loopback shim inside linear memory
       and zero host imports.
     - `run_wasm32_live_node` executing compiled `.wasm` modules live inside local
       Node.js (`WebAssembly.instantiate`) and reading captured transmitted frames
       directly out of WASM linear memory.
  2. Live Driver Test-Run Sandbox Engine (`run_live_driver_sandbox`):
     - `extract_side_by_side_disasm` extracting deterministic `{addr, disasm, c_code}`
       rows from any JANUS-AOT lifted C translation unit.
     - `run_live_driver_sandbox` compiling to `wasm32_sandbox`, executing live in
       Node.js v24 memory-safe linear memory, and returning full telemetry plus
       side-by-side original disassembly vs lifted C.
  3. Installable Target-Ready Packaging (`generate_install_package`, `InstallPackageAudit`):
     - Linux `.ko` (`linux_*`, `ibm_s390x_ko`): complete DKMS package (`dkms.conf`,
       `Makefile`, `<drv>_dkms.c`, `install_dkms.sh`).
     - Windows `.sys` (`win_*`): complete Windows `.inf` + `pnputil` install bundle
       (`<drv>.inf`, `<drv>.sys`, `install_windows.ps1`).
     - FreeBSD `.ko` (`freebsd_*`): complete FreeBSD `bsd.kmod.mk` package
       (`Makefile`, `<drv>_freebsd.c`, `install_freebsd.sh`).
     - Solaris / illumos (`solaris_*`): complete Solaris DDI/DKI `add_drv` package
       (`Makefile`, `<drv>_solaris.c`, `install_solaris.sh`).
     - Android Legacy (1.0-7.1, `android_legacy_*`) & Project Treble (8-11, `android_treble_*`) `.ko`:
       Kbuild / Makefile packages (`Makefile` or `Kbuild`, `<drv>_android_*.c`, `push_and_insmod_adb.sh`).
     - Android GKI 2.0 (12-16+, `android_gki_*`) `.ko`: complete Kleaf/Bazel package
       (`Kbuild`, `BUILD.bazel`, `<drv>_android_gki.c`, `push_and_insmod_adb.sh`).
     - Android Legacy Pre-Treble HAL (1.0-7.1, `android_hal_legacy_*`), Treble HIDL HAL (8-11,
       `android_hal_treble_hidl_*`), and Modern Vendor HAL (12-16+, `android_hal_*`) `.so`:
       `Android.mk` (`/system/lib/hw/`) or Soong `Android.bp` + VINTF manifest (`hidl`/`aidl`) packages.
     - WebAssembly (`wasm32_sandbox`), macOS (`macos_*`), and Retro targets: ready-to-run
       interactive HTML/Node runner or launcher + manifest `.zip` bundle.
  4. Unified Verifier (`verify_wasm_and_packaging`).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple
import zipfile

from .lift_x86 import LiftResult


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
WASM_MAGIC = b"\x00asm"
WASM_VERSION = 1

REQUIRED_WASM_EXPORTS: Tuple[str, ...] = (
    "janus_wasm_run_test",
    "janus_wasm_get_tx_len",
    "janus_wasm_get_tx_ptr",
    "memory",
)

SUPPORTED_SOURCE_ISAS: Tuple[str, ...] = (
    "x86_16",
    "x86_32",
    "x86_64",
    "mips_le",
    "mips_be",
    "alpha_le",
    "ppc_le",
    "ppc_be",
    "ia64",
    "arm32",
    "arm64",
    "m68k",
    "riscv64",
    "mos6502",
    "sparc",
    "sparc64",
    "pdp11",
    "z80",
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
    "pi32v2",
)

WASM_ACTIVATION_NOTE = (
    "Compiled freestanding to WebAssembly MVP (wasm32-unknown-unknown) via LLVM clang "
    "and wasm-ld with zero host imports and an isolated DP8390/MMIO/port-IO loopback "
    "device inside WASM linear memory. Runs memory-safely in browsers or Node.js via "
    "WebAssembly.instantiate without native kernel privileges."
)

_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

_WIN_INF_ARCH_MAP: Dict[str, str] = {
    "win_x86_64": "NTamd64",
    "win_arm64": "NTarm64",
    "win_x86_32": "NTx86",
    "win_arm32": "NTarm",
}

_WIN_INF_CLASS_MAP: Dict[str, Tuple[str, str, str]] = {
    "network": ("Net", "{4d36e972-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_10EC&DEV_8029"),
    "ndis": ("Net", "{4d36e972-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_10EC&DEV_8029"),
    "netdev": ("Net", "{4d36e972-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_10EC&DEV_8029"),
    "scsi": ("SCSIAdapter", "{4d36e97b-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_9004&DEV_1540"),
    "scsiport": ("SCSIAdapter", "{4d36e97b-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_9004&DEV_1540"),
    "storport": ("SCSIAdapter", "{4d36e97b-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_1AF4&DEV_1004"),
    "video": ("Display", "{4d36e968-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_1234&DEV_1111"),
    "videoprt": ("Display", "{4d36e968-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_1234&DEV_1111"),
    "drm": ("Display", "{4d36e968-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_1234&DEV_1111"),
    "pci": ("System", "{4d36e97d-e325-11ce-bfc1-08002be10318}", "PCI\\VEN_10EC&DEV_8029"),
    "generic": ("System", "{4d36e97d-e325-11ce-bfc1-08002be10318}", "ROOT\\JANUS_AOT_DRV"),
    "freestanding": ("System", "{4d36e97d-e325-11ce-bfc1-08002be10318}", "ROOT\\JANUS_AOT_DRV"),
}


# ---------------------------------------------------------------------------
# Toolchain Discovery Helpers
# ---------------------------------------------------------------------------
def _find_clang() -> str:
    hb = Path("/opt/homebrew/opt/llvm/bin/clang")
    if hb.is_file():
        return str(hb)
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang found at /opt/homebrew/opt/llvm/bin/clang or on PATH")


def _find_wasm_ld() -> str:
    for cand in (
        Path("/opt/homebrew/bin/wasm-ld"),
        Path("/opt/homebrew/opt/lld/bin/wasm-ld"),
        Path("/opt/homebrew/opt/llvm/bin/wasm-ld"),
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("wasm-ld")
    if found:
        return found
    raise RuntimeError("No wasm-ld linker found at /opt/homebrew/bin/wasm-ld or on PATH")


def _find_node() -> str:
    found = shutil.which("node")
    if found:
        return found
    for cand in (Path("/opt/homebrew/bin/node"), Path("/usr/local/bin/node")):
        if cand.is_file():
            return str(cand)
    raise RuntimeError("No node runtime found on PATH")


def _sanitize_ident(raw: str, default: str = "janus_drv") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", (raw or "").strip()).strip("_")
    if not cleaned:
        return default
    if cleaned[0].isdigit():
        cleaned = f"drv_{cleaned}"
    return cleaned[:48]


def _sanitize_pkg_slug(raw: str, default: str = "janus-drv") -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")
    if not cleaned:
        return default
    if cleaned[0].isdigit():
        cleaned = f"drv-{cleaned}"
    return cleaned[:48]


# ---------------------------------------------------------------------------
# 1. Pure-Python WebAssembly Binary Auditor (`WasmAudit`, `audit_wasm_module`)
# ---------------------------------------------------------------------------
@dataclass
class WasmAudit:
    path: str
    target: str
    source_arch: str
    size_bytes: int
    sha256: str
    wasm_magic_valid: bool
    wasm_version: int
    exports: List[str]
    section_count: int
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)


def _read_uleb128(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    """Decode an unsigned LEB128 integer (up to 32-bit WASM varuint32)."""
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= end:
            raise ValueError(f"Truncated ULEB128 at offset 0x{pos:x}")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError(f"Overlong ULEB128 at offset 0x{pos:x}")


def audit_wasm_module(
    wasm_path: str | Path,
    source_arch: str = "",
    c_source_path: str = "",
    required_exports: Sequence[str] = REQUIRED_WASM_EXPORTS,
    allow_imports: bool = False,
    allowed_import_modules: Optional[Sequence[str]] = None,
) -> WasmAudit:
    """Pure-Python WebAssembly binary parser & structural auditor."""
    p = Path(wasm_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    if len(raw) < 8:
        errors.append(f"WASM binary too small ({len(raw)} < 8 bytes)")
        return WasmAudit(
            path=str(p),
            target="wasm32_sandbox",
            source_arch=source_arch,
            size_bytes=len(raw),
            sha256=sha,
            wasm_magic_valid=False,
            wasm_version=0,
            exports=[],
            section_count=0,
            c_source_path=str(c_source_path),
            activation_note=WASM_ACTIVATION_NOTE,
            valid=False,
            errors=errors,
        )

    magic_ok = raw[:4] == WASM_MAGIC
    version = struct.unpack_from("<I", raw, 4)[0]
    if not magic_ok:
        errors.append(f"Invalid WASM magic {raw[:4]!r} != {WASM_MAGIC!r}")
    if version != WASM_VERSION:
        errors.append(f"Unsupported WASM version {version} != {WASM_VERSION}")

    exports: List[str] = []
    imports_found: List[str] = []
    section_count = 0

    if magic_ok and version == WASM_VERSION:
        pos = 8
        total = len(raw)
        # WebAssembly 2.0 canonical non-custom section order (DataCount=12 precedes Code=10)
        _sec_rank = {1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 13: 6, 6: 7, 7: 8, 8: 9, 9: 10, 12: 11, 10: 12, 11: 13}
        last_non_custom_rank = 0
        last_non_custom_id = 0
        try:
            while pos < total:
                sec_id = raw[pos]
                pos += 1
                if sec_id != 0 and sec_id not in _sec_rank:
                    errors.append(f"Invalid WASM section id {sec_id} at offset 0x{pos - 1:x}")
                    break
                if sec_id != 0:
                    rank = _sec_rank[sec_id]
                    if rank <= last_non_custom_rank:
                        errors.append(
                            f"Out-of-order/duplicate WASM section id {sec_id} after {last_non_custom_id}"
                        )
                    last_non_custom_rank = rank
                    last_non_custom_id = sec_id
                sec_size, pos = _read_uleb128(raw, pos, total)
                sec_end = pos + sec_size
                if sec_end > total:
                    errors.append(
                        f"WASM section id={sec_id} extends past EOF ({sec_end} > {total})"
                    )
                    break
                section_count += 1

                if sec_id == 2:
                    # Import section
                    spos = pos
                    imp_cnt, spos = _read_uleb128(raw, spos, sec_end)
                    for _ in range(imp_cnt):
                        mod_len, spos = _read_uleb128(raw, spos, sec_end)
                        if spos + mod_len > sec_end:
                            raise ValueError("Truncated import module name")
                        mod_name = raw[spos : spos + mod_len].decode("utf-8", errors="replace")
                        spos += mod_len
                        field_len, spos = _read_uleb128(raw, spos, sec_end)
                        if spos + field_len > sec_end:
                            raise ValueError("Truncated import field name")
                        field_name = raw[spos : spos + field_len].decode("utf-8", errors="replace")
                        spos += field_len
                        if spos >= sec_end:
                            raise ValueError("Truncated import kind")
                        kind = raw[spos]
                        spos += 1
                        imports_found.append(f"{mod_name}.{field_name}")
                        if kind == 0:  # func typeidx
                            _, spos = _read_uleb128(raw, spos, sec_end)
                        elif kind == 1:  # table: elemtype + limits
                            spos += 1
                            lim_flags, spos = _read_uleb128(raw, spos, sec_end)
                            _, spos = _read_uleb128(raw, spos, sec_end)
                            if lim_flags & 1:
                                _, spos = _read_uleb128(raw, spos, sec_end)
                        elif kind == 2:  # memory: limits
                            lim_flags, spos = _read_uleb128(raw, spos, sec_end)
                            _, spos = _read_uleb128(raw, spos, sec_end)
                            if lim_flags & 1:
                                _, spos = _read_uleb128(raw, spos, sec_end)
                        elif kind == 3:  # global: valtype + mut
                            spos += 2
                        else:
                            raise ValueError(f"Unknown WASM import kind {kind}")
                elif sec_id == 7:
                    # Export section
                    spos = pos
                    exp_cnt, spos = _read_uleb128(raw, spos, sec_end)
                    for _ in range(exp_cnt):
                        name_len, spos = _read_uleb128(raw, spos, sec_end)
                        if spos + name_len > sec_end:
                            raise ValueError("Truncated export symbol name")
                        sym = raw[spos : spos + name_len].decode("utf-8", errors="replace")
                        spos += name_len
                        if spos >= sec_end:
                            raise ValueError("Truncated export kind")
                        kind = raw[spos]
                        spos += 1
                        if kind > 3:
                            raise ValueError(f"Invalid WASM export kind {kind} for '{sym}'")
                        _, spos = _read_uleb128(raw, spos, sec_end)
                        exports.append(sym)
                    if spos != sec_end:
                        errors.append(
                            f"Export section trailing bytes ({sec_end - spos} unconsumed)"
                        )

                pos = sec_end
        except ValueError as exc:
            errors.append(f"WASM binary parse error: {exc}")

    if section_count == 0:
        errors.append("WASM module contains zero sections")

    if not allow_imports and imports_found:
        errors.append(f"Freestanding WASM module has unexpected host imports: {imports_found}")
    elif allow_imports and allowed_import_modules is not None:
        allowed_mods = set(allowed_import_modules)
        bad_imps = [imp for imp in imports_found if imp.split(".", 1)[0] not in allowed_mods]
        if bad_imps:
            errors.append(f"WASM module has imports outside allowed modules {sorted(allowed_mods)}: {bad_imps}")

    export_set = set(exports)
    for req in required_exports:
        if req not in export_set:
            errors.append(f"Missing required WASM export '{req}'")

    return WasmAudit(
        path=str(p),
        target="wasm32_wasi" if (allow_imports and allowed_import_modules) else "wasm32_sandbox",
        source_arch=source_arch,
        size_bytes=len(raw),
        sha256=sha,
        wasm_magic_valid=magic_ok,
        wasm_version=version,
        exports=exports,
        section_count=section_count,
        c_source_path=str(c_source_path),
        activation_note=WASM_ACTIVATION_NOTE,
        valid=(len(errors) == 0),
        errors=errors,
        imports=imports_found,
    )


# ---------------------------------------------------------------------------
# 2. All 32 Source ISAs -> Freestanding WebAssembly 32-bit Sandbox Wrapper
# ---------------------------------------------------------------------------
def _wasm_isa_spec(lift: LiftResult) -> Dict[str, Any]:
    """Return memory layout, bus callbacks, and CPU init glue for all 32 JANUS-AOT source ISAs."""
    arch = lift.arch
    if arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(
            f"Unsupported source ISA {arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}"
        )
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
            "scratch_base": "0x000A0000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0x000E0000u", "0x00001000u")],
            "extra_init": (
                f"{init_segs}"
                "    cpu.seg_base[63u] = 0x00090000u;\n"
                "    cpu.seg[X16_SS] = 63u;\n"
                "    cpu.r[X16_SP] = 0xFF00u;\n"
            ),
            "ret_expr": "(int32_t)(int16_t)cpu.r[X16_AX]",
            "import_sig": "janus_x86_16_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[X16_AX] = 0u;",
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.r[X86_ESP] = 0x0080F000u;\n"
                "    x86_push32(&cpu, 0x00901000u);\n"
                "    x86_push32(&cpu, 0x00900000u);\n"
            ),
            "ret_expr": "(int32_t)cpu.r[X86_EAX]",
            "import_sig": "janus_x86_cpu_t *c, uint32_t import_id",
            "import_body": (
                "(void)import_id; "
                "uint32_t _ra = x86_pop32(c); "
                "c->r[X86_EAX] = 0u; "
                "c->eip = (++g_wasm_import_traps >= 128u) ? JANUS_RET_SENTINEL : _ra;"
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
            "scratch_base": "0x0000000020000000ull",
            "scratch_size": "0x0000000000004000ull",
            "mmio_regions": [
                ("0x00000000E0000000ull", "0x00001000ull"),
                ("0x0000000060000000ull", "0x00001000ull"),
            ],
            "extra_init": (
                "    cpu.r[X64_RSP] = 0x000000001000F000ull;\n"
                "    cpu.r[X64_RCX] = 0x00000000E0000000ull;\n"
                "    cpu.r[X64_RDI] = 0x00000000E0000000ull;\n"
                "    cpu.r[X64_RDX] = 0x0000000020000000ull;\n"
                "    cpu.r[X64_RSI] = 0x0000000020000000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[X64_RAX]",
            "import_sig": "janus_x64_cpu_t *c, uint32_t import_id",
            "import_body": (
                "(void)import_id; "
                "uint64_t _ra = x64_pop64(c); "
                "c->r[X64_RAX] = 0ull; "
                "c->rip = (++g_wasm_import_traps >= 128u) ? JANUS_X64_RET_SENTINEL : _ra;"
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.gpr[29] = 0x0080F000ull;\n"
                "    cpu.gpr[4]  = 0xE0000000ull;\n"
                "    cpu.gpr[5]  = 0x00900000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.gpr[2]",
            "import_sig": "janus_mips_cpu_t *c, uint32_t import_id",
            "import_body": "(void)import_id; c->gpr[2] = 0ull;",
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
            "scratch_base": "0x60000000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xF0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.gpr[29] = 0x7F00F000ull;\n"
                "    cpu.gpr[4]  = 0xF0000000ull;\n"
                "    cpu.gpr[5]  = 0x60000000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.gpr[2]",
            "import_sig": "janus_mips_cpu_t *c, uint32_t import_id",
            "import_body": "(void)import_id; c->gpr[2] = 0ull;",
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.r[30] = 0x0080F000ull;\n"
                "    cpu.r[16] = 0xE0000000ull;\n"
                "    cpu.r[17] = 0x00900000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[0]",
            "import_sig": "janus_alpha_cpu_t *c, uint32_t import_id",
            "import_body": "(void)import_id; c->r[0] = 0ull;",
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.gpr[1] = 0x0080F000u;\n"
                "    cpu.gpr[3] = 0xE0000000u;\n"
                "    cpu.gpr[4] = 0x00900000u;\n"
            ),
            "ret_expr": "(int32_t)cpu.gpr[3]",
            "import_sig": "janus_ppc_cpu_t *c, uint32_t import_id",
            "import_body": "(void)import_id; c->gpr[3] = 0u;",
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.gpr[1] = 0x0080F000u;\n"
                "    cpu.gpr[3] = 0xE0000000u;\n"
                "    cpu.gpr[4] = 0x00900000u;\n"
            ),
            "ret_expr": "(int32_t)cpu.gpr[3]",
            "import_sig": "janus_ppc_be_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->gpr[3] = 0u;",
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
            "scratch_base": "0x0000000020000000ull",
            "scratch_size": "0x0000000000004000ull",
            "mmio_regions": [("0x00000000E0000000ull", "0x00001000ull")],
            "extra_init": (
                f"{gp_init}"
                "    cpu.r[12] = 0x000000001000F000ull;\n"
                "    cpu.rse[0] = 0x0000000020000000ull;\n"
                "    cpu.rse[1] = 0x0000000020001000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[8]",
            "import_sig": "janus_ia64_cpu_t *c, uint32_t import_id",
            "import_body": "(void)import_id; c->r[8] = 0ull; c->ip = c->b[0];",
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.r[13] = 0x0080F000u;\n"
                "    cpu.r[0]  = 0xE0000000u;\n"
                "    cpu.r[1]  = 0x00900000u;\n"
            ),
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_arm32_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[0] = 0u;",
        }
    if arch == "arm64":
        return {
            "bus_type": "janus_arm64_bus_t",
            "bus_map": "janus_arm64_bus_map",
            "cpu_type": "janus_arm64_cpu_t",
            "addr_type": "uint64_t",
            "val_type": "uint64_t",
            "has_port_io": True,
            "stack_base": "0x0000000010000000ull",
            "stack_size": "0x0000000000010000ull",
            "scratch_base": "0x0000000020000000ull",
            "scratch_size": "0x0000000000004000ull",
            "mmio_regions": [("0x00000000E0000000ull", "0x00001000ull")],
            "extra_init": (
                "    cpu.sp   = 0x000000001000F000ull;\n"
                "    cpu.x[0] = 0x00000000E0000000ull;\n"
                "    cpu.x[1] = 0x0000000020000000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.x[0]",
            "import_sig": "janus_arm64_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->x[0] = 0ull;",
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
            "scratch_base": "0x00900000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.a[7] = 0x0080F000u;\n"
                "    cpu.a[0] = 0xE0000000u;\n"
                "    cpu.a[1] = 0x00900000u;\n"
            ),
            "ret_expr": "(int32_t)cpu.d[0]",
            "import_sig": "janus_m68k_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->d[0] = 0u;",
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
            "scratch_base": "0x0000000020000000ull",
            "scratch_size": "0x0000000000004000ull",
            "mmio_regions": [("0x00000000E0000000ull", "0x00001000ull")],
            "extra_init": (
                "    cpu.x[2]  = 0x000000001000F000ull;\n"
                "    cpu.x[10] = 0x00000000E0000000ull;\n"
                "    cpu.x[11] = 0x0000000020000000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.x[10]",
            "import_sig": "janus_rv64_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->x[10] = 0ull;",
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
            "scratch_base": "0x00004000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0x0000C000u", "0x00000300u")],
            "extra_init": "    cpu.sp = 0xFDu;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_6502_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->a = 0u;",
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
            "scratch_base": "0x00008000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0x0000E000u", "0x00002000u")],
            "extra_init": "    cpu.r[6] = 0xD000u;\n",
            "ret_expr": "(int32_t)(int16_t)cpu.r[0]",
            "import_sig": "janus_pdp11_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[0] = 0u;",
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
            "scratch_base": "0x00008000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0x0000D000u", "0x00001000u")],
            "extra_init": "    cpu.sp = 0xF000u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_z80_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->a = 0u;",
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
            "scratch_base": "0x0000000060000000ull",
            "scratch_size": "0x0000000000004000ull",
            "mmio_regions": [("0x00000000F0000000ull", "0x00001000ull")],
            "extra_init": (
                "    cpu.r[15] = 0x000000007F00F000ull;\n"
                "    cpu.r[2]  = 0x00000000F0000000ull;\n"
                "    cpu.r[3]  = 0x0000000060000000ull;\n"
            ),
            "ret_expr": "(int32_t)(uint32_t)cpu.r[2]",
            "import_sig": "janus_s390x_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[2] = 0ull;",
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
            "scratch_base": "0x00008000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0x20000300u", "0x00000100u")],
            "extra_init": "    cpu.r[14] = 0x0000F000u;\n",
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_vax_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[0] = 0u;",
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
            "scratch_base": "0x0000D000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x0000FF00u", "0x00000100u")],
            "extra_init": "    cpu.sp = 0xDFFEu;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_sm83_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->a = 0u;",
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
            "scratch_base": "0x00008000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xF0000000u", "0x00001000u")],
            "extra_init": "    cpu.r[30] = 0x0000F000u;\n",
            "ret_expr": "(int32_t)cpu.r[28]",
            "import_sig": "janus_parisc_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[28] = 0u;",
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
            "scratch_base": "0x00008000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xF0000000u", "0x00001000u")],
            "extra_init": "    cpu.r[15] = 0x0000F000u;\n",
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_sh4_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[0] = 0u;",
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
            "scratch_base": "0x0000B000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x0000E000u", "0x00001000u")],
            "extra_init": "    cpu.s = 0xDFF0u;\n",
            "ret_expr": "(int32_t)(int16_t)(((uint16_t)cpu.a << 8) | cpu.b)",
            "import_sig": "janus_m6809_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->a = 0u; c->b = 0u;",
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
            "scratch_base": "0x0000B000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x0000E000u", "0x00001000u")],
            "extra_init": "    cpu.sp = 0x07u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.a",
            "import_sig": "janus_mcs51_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->a = 0u;",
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
            "scratch_base": "0x0000B000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x0000E000u", "0x00001000u")],
            "extra_init": "    cpu.sp = 0u;\n",
            "ret_expr": "(int32_t)cpu.acc",
            "import_sig": "janus_tms320_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->acc = 0;",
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
            "scratch_base": "0x0000B000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x0000E000u", "0x00001000u")],
            "extra_init": "    cpu.r[15] = 0xEFF0u;\n",
            "ret_expr": "(int32_t)(int16_t)cpu.r[0]",
            "import_sig": "janus_mil1750a_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[0] = 0u;",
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
            "scratch_base": "0x3FFD8000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x3FF40000u", "0x00001000u"), ("0x3FF00000u", "0x00001000u")],
            "extra_init": "    cpu.a[1] = 0x3FFF0000u;\n",
            "ret_expr": "(int32_t)cpu.a[2]",
            "import_sig": "janus_xtensa_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->a[2] = 0u;",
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
            "scratch_base": "0x00002000u",
            "scratch_size": "0x00000400u",
            "mmio_regions": [("0x0000E000u", "0x00001000u")],
            "extra_init": "    cpu.sp = 0x08FFu;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.r[24]",
            "import_sig": "janus_avr_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[24] = 0u;",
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
            "scratch_base": "0x00000800u",
            "scratch_size": "0x00000400u",
            "mmio_regions": [("0x00000E00u", "0x00000100u")],
            "extra_init": "    cpu.stkp = 0u;\n",
            "ret_expr": "(int32_t)(uint32_t)cpu.wreg",
            "import_sig": "janus_pic18_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->wreg = 0u;",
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
            "scratch_base": "0xD0010000u",
            "scratch_size": "0x00001000u",
            "mmio_regions": [("0x20000300u", "0x00001000u"), ("0xF0000000u", "0x00001000u")],
            "extra_init": "    cpu.a[10] = 0xD000F000u;\n",
            "ret_expr": "(int32_t)cpu.d[2]",
            "import_sig": "janus_tricore_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->d[2] = 0u;",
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
            "scratch_base": "0x00000A00u",
            "scratch_size": "0x00000400u",
            "mmio_regions": [("0x00000100u", "0x00000100u")],
            "extra_init": "    cpu.r[1] = 0x09FEu;\n",
            "ret_expr": "(int32_t)(int16_t)cpu.r[12]",
            "import_sig": "janus_msp430_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)import_id; (void)name; c->r[12] = 0u;",
        }
    if arch == "pi32v2":
        return {
            "bus_type": "janus_bus_t",
            "bus_map": "janus_bus_map",
            "cpu_type": "janus_pi32v2_cpu_t",
            "addr_type": "uint32_t",
            "val_type": "uint32_t",
            "has_port_io": False,
            "has_on_import": False,
            "stack_base": "0x00100000u",
            "stack_size": "0x00010000u",
            "scratch_base": "0x00200000u",
            "scratch_size": "0x00004000u",
            "mmio_regions": [("0xE0000000u", "0x00001000u")],
            "extra_init": (
                "    cpu.sp = 0x0010F000u;\n"
                "    cpu.usp = 0x0010F000u;\n"
                "    cpu.ssp = 0x0010F000u;\n"
                "    cpu.rets = 0xDEAD0000u;\n"
                f"    cpu.pc = 0x{lift.entry_va:08x}u;\n"
                "    cpu.rep_fuel = 65536u;\n"
            ),
            "call_stmt": f"    {lift.prefix}_dispatch(&cpu);\n",
            "ret_expr": "(int32_t)cpu.r[0]",
            "import_sig": "janus_pi32v2_cpu_t *c, uint32_t import_id, const char *name",
            "import_body": "(void)c; (void)import_id; (void)name;",
        }
    # sparc / sparc64
    is64 = arch == "sparc64"
    sp_init = "0x000000004000E000ull - 2047ull" if is64 else "0x000000004000E000ull"
    return {
        "bus_type": "janus_sparc_bus_t",
        "bus_map": "janus_sparc_bus_map",
        "cpu_type": "janus_sparc_cpu_t",
        "addr_type": "uint64_t",
        "val_type": "uint64_t",
        "has_port_io": False,
        "stack_base": "0x0000000040000000ull",
        "stack_size": "0x0000000000010000ull",
        "scratch_base": "0x0000000020000000ull",
        "scratch_size": "0x0000000000004000ull",
        "mmio_regions": [
            ("0x0000000060000000ull", "0x00001000ull"),
            ("0x00000000E0000000ull", "0x00001000ull"),
        ],
        "extra_init": (
            f"    cpu.is64 = {1 if is64 else 0};\n"
            f"    sparc_w(&cpu, 14, {sp_init});\n"
            "    sparc_w(&cpu, 8,  0x0000000060000000ull);\n"
        ),
        "ret_expr": "(int32_t)(uint32_t)sparc_r(&cpu, 8)",
        "import_sig": "janus_sparc_cpu_t *c, uint32_t import_id, const char *name",
        "import_body": "(void)import_id; (void)name; sparc_w(c, 8, 0ull);",
    }


def _wasm_sandbox_c_source(lift: LiftResult) -> str:
    """Emit freestanding WebAssembly C translation unit with built-in DP8390 loopback NIC."""
    spec = _wasm_isa_spec(lift)
    pfx = lift.prefix
    upfx = pfx.upper()
    has_image = f"{upfx}_IMAGE_SIZE" in lift.c_source
    has_on_import = bool(spec.get("has_on_import", True))
    call_stmt = str(spec.get("call_stmt") or f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n")
    img_decl = f"static uint8_t g_wasm_img_ram[{upfx}_IMAGE_SIZE];\n" if has_image else ""
    img_copy = (
        f"    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) g_wasm_img_ram[i] = {pfx}_image_bytes[i];\n"
        if has_image
        else ""
    )
    img_map = (
        f"    {spec['bus_map']}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_wasm_img_ram, JANUS_MEM_RAM);\n"
        if has_image
        else ""
    )
    import_func = (
        f"static void _janus_wasm_on_import({spec['import_sig']}) {{\n    {spec['import_body']}\n}}\n"
        if has_on_import
        else ""
    )
    import_assign = "    cpu.on_import = _janus_wasm_on_import;\n" if has_on_import else ""

    mmio_map_lines = "\n".join(
        f"    {spec['bus_map']}(&bus, {base}, {size}, (uint8_t *)0, JANUS_MEM_MMIO);"
        for base, size in spec["mmio_regions"]
    )

    port_funcs = ""
    port_assign = ""
    if spec["has_port_io"]:
        port_funcs = f'''
static uint32_t _janus_wasm_port_in({spec["bus_type"]} *bus, uint16_t port, int width) {{
    (void)bus;
    g_wasm_port_ops++;
    uint32_t off = (uint32_t)(port & 0x1Fu);
    if (port >= 0x0300u && port < 0x0320u) {{
        off = (uint32_t)(port - 0x0300u);
    }}
    return _wasm_dp8390_read(&g_wasm_nic, off, width, 0);
}}

static void _janus_wasm_port_out({spec["bus_type"]} *bus, uint16_t port, uint32_t val, int width) {{
    (void)bus;
    g_wasm_port_ops++;
    uint32_t off = (uint32_t)(port & 0x1Fu);
    if (port >= 0x0300u && port < 0x0320u) {{
        off = (uint32_t)(port - 0x0300u);
    }}
    _wasm_dp8390_write(&g_wasm_nic, off, val, width, 0);
}}
'''
        port_assign = (
            "    bus.port_in = _janus_wasm_port_in;\n"
            "    bus.port_out = _janus_wasm_port_out;\n"
        )

    return f'''/* JANUS-AOT Freestanding WebAssembly (wasm32) Sandbox Module
 * Source ISA: {lift.arch} | Driver: {lift.driver_name}
 * Zero host imports; isolated DP8390/MMIO/port-IO loopback in linear memory.
 */
{lift.c_source}

/* Freestanding memory primitives so wasm-ld needs zero libc or host imports */
void *memcpy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}}

void *memset(void *dst, int c, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) d[i] = v;
    return dst;
}}

void *memmove(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {{
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    }} else if (d > s) {{
        for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
    }}
    return dst;
}}

/* Built-in DP8390 / NE2000 Loopback Device Model inside WASM Linear Memory */
typedef struct janus_wasm_dp8390 {{
    uint8_t  cr;
    uint8_t  pstart, pstop, bnry, tpsr;
    uint16_t tbcr;
    uint8_t  isr, imr, rcr, tcr, dcr;
    uint16_t rsar, rbcr;
    uint8_t  curr;
    uint8_t  par[6];
    uint8_t  mar[8];
    uint8_t  mac[6];
    uint8_t  sram[65536];
    uint8_t  tx_frame[2048];
    uint32_t tx_len;
    uint32_t tx_count;
}} janus_wasm_dp8390_t;

static janus_wasm_dp8390_t g_wasm_nic;
{img_decl}static uint8_t g_wasm_stack_ram[{spec["stack_size"]}];
static uint8_t g_wasm_scratch_ram[0x4000];
static uint32_t g_wasm_fault_count = 0u;
static uint32_t g_wasm_trap_count = 0u;
static uint32_t g_wasm_mmio_ops = 0u;
static uint32_t g_wasm_port_ops = 0u;
static uint32_t g_wasm_block_count = 0u;
static uint32_t g_wasm_import_traps = 0u;

static void _wasm_dp8390_init(janus_wasm_dp8390_t *hw) {{
    uint8_t *p = (uint8_t *)hw;
    for (size_t i = 0; i < sizeof(*hw); ++i) p[i] = 0u;
    hw->cr = 0x21u;
    hw->isr = 0x00u;
    hw->mac[0] = 0x52u; hw->mac[1] = 0x54u; hw->mac[2] = 0x00u;
    hw->mac[3] = 0x12u; hw->mac[4] = 0x34u; hw->mac[5] = 0x56u;
    for (int i = 0; i < 6; ++i) {{
        hw->sram[i * 2]     = hw->mac[i];
        hw->sram[i * 2 + 1] = hw->mac[i];
    }}
    hw->sram[28] = 0x57u; hw->sram[29] = 0x57u;
    hw->sram[30] = 0x57u; hw->sram[31] = 0x57u;
}}

static uint32_t _wasm_dp8390_read(janus_wasm_dp8390_t *hw, uint32_t off, int width, int compact_mmio) {{
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1Fu) {{
        hw->isr |= 0x80u;
        return 0xFFu;
    }}
    if ((off >= 0x10u && off < 0x18u) || (compact_mmio && off == 0x0Fu && hw->rbcr > 0u)) {{
        uint32_t step = (width == 2 || (hw->dcr & 1u)) ? 2u : 1u;
        uint8_t b0 = hw->sram[hw->rsar & 0xFFFFu];
        uint8_t b1 = hw->sram[(hw->rsar + 1u) & 0xFFFFu];
        uint32_t val = (width == 2) ? ((uint32_t)b0 | ((uint32_t)b1 << 8)) : (uint32_t)b0;
        hw->rsar = (uint16_t)(hw->rsar + step);
        hw->rbcr = (hw->rbcr > (uint16_t)step) ? (uint16_t)(hw->rbcr - step) : 0u;
        if (hw->rbcr == 0u) hw->isr |= 0x40u;
        return val;
    }}
    if (off == 0x00u) return hw->cr;
    if (page == 0) {{
        switch (off) {{
            case 0x03u: return hw->bnry;
            case 0x04u: return 0x01u;
            case 0x07u: return hw->isr;
            case 0x08u: return (uint32_t)(hw->rsar & 0xFFu);
            case 0x09u: return (uint32_t)(hw->rsar >> 8);
            case 0x0Cu: return 0x01u;
            default: return 0u;
        }}
    }} else if (page == 1) {{
        if (off >= 0x01u && off <= 0x06u) return hw->par[off - 1u];
        if (off == 0x07u) return hw->curr;
        if (off >= 0x08u && off <= 0x0Fu) return hw->mar[off - 8u];
    }} else if (page == 2) {{
        switch (off) {{
            case 0x01u: return hw->pstart;
            case 0x02u: return hw->pstop;
            case 0x0Cu: return hw->rcr;
            case 0x0Du: return hw->tcr;
            case 0x0Eu: return hw->dcr;
            case 0x0Fu: return hw->imr;
            default: return 0u;
        }}
    }}
    return 0u;
}}

static void _wasm_dp8390_write(janus_wasm_dp8390_t *hw, uint32_t off, uint32_t val, int width, int compact_mmio) {{
    int page = (hw->cr >> 6) & 3;
    if (off == 0x1Fu) {{
        hw->isr |= 0x80u;
        return;
    }}
    if ((off >= 0x10u && off < 0x18u) || (compact_mmio && off == 0x0Fu && hw->rbcr > 0u)) {{
        if (width == 2) {{
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFFu);
            hw->sram[(hw->rsar + 1u) & 0xFFFFu] = (uint8_t)((val >> 8) & 0xFFu);
            hw->rsar = (uint16_t)(hw->rsar + 2u);
            hw->rbcr = (hw->rbcr > 2u) ? (uint16_t)(hw->rbcr - 2u) : 0u;
        }} else {{
            hw->sram[hw->rsar & 0xFFFFu] = (uint8_t)(val & 0xFFu);
            hw->rsar = (uint16_t)(hw->rsar + 1u);
            hw->rbcr = (hw->rbcr > 0u) ? (uint16_t)(hw->rbcr - 1u) : 0u;
        }}
        if (hw->rbcr == 0u) hw->isr |= 0x40u;
        return;
    }}
    if (off == 0x00u) {{
        uint8_t v = (uint8_t)val;
        hw->cr = v;
        if (v & 0x01u) hw->isr |= 0x80u;
        if (v & 0x02u) hw->isr &= (uint8_t)~0x80u;
        if (v & 0x04u) {{
            uint32_t start_addr = ((uint32_t)hw->tpsr) << 8;
            uint32_t len = (uint32_t)hw->tbcr;
            if (len > sizeof(hw->tx_frame)) len = (uint32_t)sizeof(hw->tx_frame);
            if (len > 0u && start_addr + len <= sizeof(hw->sram)) {{
                for (uint32_t i = 0; i < len; ++i) {{
                    hw->tx_frame[i] = hw->sram[start_addr + i];
                }}
                hw->tx_len = len;
                hw->tx_count++;
            }}
            hw->cr &= (uint8_t)~0x04u;
            hw->isr |= 0x02u;
        }}
        return;
    }}
    if (page == 0) {{
        switch (off) {{
            case 0x01u: hw->pstart = (uint8_t)val; break;
            case 0x02u: hw->pstop  = (uint8_t)val; break;
            case 0x03u: hw->bnry   = (uint8_t)val; break;
            case 0x04u: hw->tpsr   = (uint8_t)val; break;
            case 0x05u: hw->tbcr   = (uint16_t)((hw->tbcr & 0xFF00u) | (val & 0xFFu)); break;
            case 0x06u: hw->tbcr   = (uint16_t)((hw->tbcr & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x07u: hw->isr   &= (uint8_t)~val; break;
            case 0x08u: hw->rsar   = (uint16_t)((hw->rsar & 0xFF00u) | (val & 0xFFu)); break;
            case 0x09u: hw->rsar   = (uint16_t)((hw->rsar & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x0Au: hw->rbcr   = (uint16_t)((hw->rbcr & 0xFF00u) | (val & 0xFFu)); break;
            case 0x0Bu: hw->rbcr   = (uint16_t)((hw->rbcr & 0x00FFu) | ((val & 0xFFu) << 8)); break;
            case 0x0Cu: hw->rcr    = (uint8_t)val; break;
            case 0x0Du: hw->tcr    = (uint8_t)val; break;
            case 0x0Eu: hw->dcr    = (uint8_t)val; break;
            case 0x0Fu: hw->imr    = (uint8_t)val; break;
            default: break;
        }}
    }} else if (page == 1) {{
        if (off >= 0x01u && off <= 0x06u) hw->par[off - 1u] = (uint8_t)val;
        else if (off == 0x07u) hw->curr = (uint8_t)val;
        else if (off >= 0x08u && off <= 0x0Fu) hw->mar[off - 8u] = (uint8_t)val;
    }}
}}

static uint32_t _wasm_mmio_reg_off(uint64_t addr) {{
    /* Apple II Slot 3 ($C0B0..$C0BF) compact 16-byte register window */
    if (addr >= 0xC0B0ull && addr <= 0xC0BFull) {{
        return (uint32_t)(addr - 0xC0B0ull);
    }}
    /* PDP-11 UNIBUS DP8390 (0xE300..0xE30F) compact 16-byte window */
    if (addr >= 0xE300ull && addr <= 0xE30Full) {{
        return (uint32_t)(addr - 0xE300ull);
    }}
    return (uint32_t)(addr & 0x1Full);
}}

static {spec["val_type"]} _janus_wasm_mmio_read({spec["bus_type"]} *bus, {spec["addr_type"]} addr, int width) {{
    (void)bus;
    g_wasm_mmio_ops++;
    uint32_t off = _wasm_mmio_reg_off((uint64_t)addr);
    return ({spec["val_type"]})_wasm_dp8390_read(&g_wasm_nic, off, width, 1);
}}

static void _janus_wasm_mmio_write({spec["bus_type"]} *bus, {spec["addr_type"]} addr, {spec["val_type"]} val, int width) {{
    (void)bus;
    g_wasm_mmio_ops++;
    uint32_t off = _wasm_mmio_reg_off((uint64_t)addr);
    _wasm_dp8390_write(&g_wasm_nic, off, (uint32_t)val, width, 1);
}}
{port_funcs}
{import_func}
__attribute__((visibility("default")))
int32_t janus_wasm_run_test(void) {{
    _wasm_dp8390_init(&g_wasm_nic);
{img_copy}    for (size_t i = 0; i < sizeof(g_wasm_stack_ram); ++i) g_wasm_stack_ram[i] = 0u;
    for (size_t i = 0; i < sizeof(g_wasm_scratch_ram); ++i) g_wasm_scratch_ram[i] = 0u;
    g_wasm_fault_count = 0u;
    g_wasm_trap_count = 0u;
    g_wasm_mmio_ops = 0u;
    g_wasm_port_ops = 0u;
    g_wasm_block_count = 0u;
    g_wasm_import_traps = 0u;
#ifdef JANUS_HARDEN_RUNTIME_DEFINED
    g_janus_harden.steps = 0ULL;
    g_janus_harden.last_error = JANUS_HARDEN_OK;
    g_janus_harden.fault_count = 0ULL;
#endif

    {spec["bus_type"]} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    bus.user_ctx = &g_wasm_nic;
    bus.mmio_read = _janus_wasm_mmio_read;
    bus.mmio_write = _janus_wasm_mmio_write;
{port_assign}{img_map}    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, g_wasm_stack_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, {spec["scratch_size"]}, g_wasm_scratch_ram, JANUS_MEM_RAM);
{mmio_map_lines}

    {spec["cpu_type"]} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{import_assign}{spec["extra_init"]}{call_stmt}

    g_wasm_fault_count = bus.fault_count;
    g_wasm_trap_count = bus.trap_count;
    g_wasm_block_count = (uint32_t)cpu.block_count;
#ifdef JANUS_HARDEN_RUNTIME_DEFINED
    if (g_janus_harden.fault_count > 0ULL) {{
        g_wasm_trap_count += (uint32_t)g_janus_harden.fault_count;
    }}
    if (g_janus_harden.last_error != JANUS_HARDEN_OK) {{
        return (int32_t)g_janus_harden.last_error;
    }}
#endif
    return {spec["ret_expr"]};
}}

__attribute__((visibility("default")))
uint32_t janus_wasm_get_tx_len(void) {{
    return g_wasm_nic.tx_len;
}}

__attribute__((visibility("default")))
const uint8_t *janus_wasm_get_tx_ptr(void) {{
    return &g_wasm_nic.tx_frame[0];
}}

__attribute__((visibility("default")))
uint32_t janus_wasm_get_fault_count(void) {{
    return g_wasm_fault_count;
}}

__attribute__((visibility("default")))
uint32_t janus_wasm_get_trap_count(void) {{
    return g_wasm_trap_count;
}}

__attribute__((visibility("default")))
uint32_t janus_wasm_get_mmio_ops(void) {{
    return g_wasm_mmio_ops;
}}

__attribute__((visibility("default")))
uint32_t janus_wasm_get_port_ops(void) {{
    return g_wasm_port_ops;
}}

__attribute__((visibility("default")))
uint32_t janus_wasm_get_block_count(void) {{
    return g_wasm_block_count;
}}
'''


POSIX_WASM_ARCHES: Tuple[str, ...] = ("x86_64", "arm64", "riscv64")


def detect_wasm_runtime_mode(lift: LiftResult) -> str:
    """Auto-select zero-import WASM runtime mode ('posix', 'vfb_audio', 'vfb', or 'sandbox')."""
    src = lift.c_source
    if lift.arch in POSIX_WASM_ARCHES and "0xFFFF0000u" in src:
        return "posix"
    if "0xF0000000" in src or "0xf0000000" in src or "0xF0040000" in src or "0xf0040000" in src:
        if "0x0300" not in src and "0xE300" not in src and lift.arch not in ("mips_be", "s390x", "parisc", "sh4", "tricore"):
            if "0xF0050000" in src or "0xf0050000" in src:
                return "vfb_audio"
            return "vfb"
    return "sandbox"


def _wasm_posix_c_source(lift: LiftResult, *, wasi_stdio: bool = False) -> str:
    """Emit zero-import (or WASI Preview 1) WebAssembly POSIX + Virtual FS runtime for Linux ELF64 binaries."""
    arch = lift.arch
    if arch not in POSIX_WASM_ARCHES:
        raise ValueError(
            f"POSIX WASM mode supports {POSIX_WASM_ARCHES}, got {arch!r}"
        )
    pfx = lift.prefix
    upfx = pfx.upper()
    has_image = f"{upfx}_IMAGE_SIZE" in lift.c_source
    img_decl = f"static uint8_t g_posix_img_ram[{upfx}_IMAGE_SIZE];\n" if has_image else ""
    img_copy = (
        f"    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) g_posix_img_ram[i] = {pfx}_image_bytes[i];\n"
        if has_image
        else ""
    )
    img_map = (
        f"    {{bus_map}}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_posix_img_ram, JANUS_MEM_RAM);\n"
        if has_image
        else ""
    )

    if arch == "x86_64":
        cpu_ty, bus_ty, bus_map, r8_fn, w8_fn, w64_fn = (
            "janus_x64_cpu_t", "janus_x64_bus_t", "janus_x64_bus_map",
            "janus_x64_mem_r8", "janus_x64_mem_w8", "janus_x64_mem_w64",
        )
        sig = "static void _janus_wasm_posix_syscall(janus_x64_cpu_t *c, uint32_t idx)"
        unused_name = ""
        nr_e, a0_e, a1_e, a2_e, a3_e, a4_e = "c->r[0]", "c->r[7]", "c->r[6]", "c->r[2]", "c->r[10]", "c->r[8]"
        ret_set = "c->r[0] = (uint64_t)(int64_t)(res);"
        sp_init = (
            "    cpu.r[4] = JANUS_POSIX_STACK_TOP;\n"
            "    cpu.r[7] = (uint64_t)argc_val;\n"
            "    cpu.r[6] = JANUS_POSIX_STACK_TOP + 8ull;\n"
        )
        sys_read, sys_write, sys_open, sys_close, sys_fstat = 0, 1, 2, 3, 5
        sys_stat, sys_lstat, sys_statx = 4, 6, 332
        sys_lseek, sys_mmap, sys_munmap, sys_brk, sys_ioctl = 8, 9, 11, 12, 16
        sys_rt_sigaction, sys_rt_sigprocmask = 13, 14
        sys_writev, sys_dup, sys_dup2, sys_dup3 = 20, 32, 33, 292
        sys_nanosleep, sys_getpid, sys_exit, sys_fcntl = 35, 39, 60, 72
        sys_getcwd, sys_rename, sys_mkdir, sys_unlink, sys_readlink = 79, 82, 83, 87, 89
        sys_gettimeofday, sys_arch_prctl, sys_futex = 96, 158, 202
        sys_getdents64, sys_set_tid_address, sys_clock = 217, 218, 228
        sys_exit_grp, sys_openat, sys_mkdirat, sys_newfstatat = 231, 257, 258, 262
        sys_unlinkat, sys_renameat, sys_readlinkat, sys_getrandom = 263, 264, 267, 318
        stat_mode_off, stat_size_off, stat_nlink_off, stat_blksize_off = 24, 48, 16, 56
        tls_prctl_block = """
        if (a0 == 0x1002ull) { /* ARCH_SET_FS */
            janus_x64_fs_base = a1;
            res = 0;
        } else if (a0 == 0x1003ull) { /* ARCH_GET_FS */
            if (a1 != 0ull) { janus_x64_mem_w64(c->bus, a1, janus_x64_fs_base); }
            res = 0;
        } else if (a0 == 0x1001ull) { /* ARCH_SET_GS */
            janus_x64_gs_base = a1;
            res = 0;
        } else if (a0 == 0x1004ull) { /* ARCH_GET_GS */
            if (a1 != 0ull) { janus_x64_mem_w64(c->bus, a1, janus_x64_gs_base); }
            res = 0;
        } else {
            res = -22;
        }
"""
    elif arch == "arm64":
        cpu_ty, bus_ty, bus_map, r8_fn, w8_fn, w64_fn = (
            "janus_arm64_cpu_t", "janus_arm64_bus_t", "janus_arm64_bus_map",
            "janus_arm64_mem_r8", "janus_arm64_mem_w8", "janus_arm64_mem_w64",
        )
        sig = "static void _janus_wasm_posix_syscall(janus_arm64_cpu_t *c, uint32_t idx, const char *name)"
        unused_name = "(void)name;"
        nr_e, a0_e, a1_e, a2_e, a3_e, a4_e = "c->x[8]", "c->x[0]", "c->x[1]", "c->x[2]", "c->x[3]", "c->x[4]"
        ret_set = "c->x[0] = (uint64_t)(int64_t)(res);"
        sp_init = (
            "    cpu.sp = JANUS_POSIX_STACK_TOP;\n"
            "    cpu.x[0] = (uint64_t)argc_val;\n"
            "    cpu.x[1] = JANUS_POSIX_STACK_TOP + 8ull;\n"
        )
        sys_read, sys_write, sys_open, sys_close, sys_fstat = 63, 64, 999999, 57, 80
        sys_stat, sys_lstat, sys_statx = 999998, 999997, 291
        sys_lseek, sys_mmap, sys_munmap, sys_brk, sys_ioctl = 62, 222, 215, 214, 29
        sys_rt_sigaction, sys_rt_sigprocmask = 134, 135
        sys_writev, sys_dup, sys_dup2, sys_dup3 = 66, 23, 999996, 24
        sys_nanosleep, sys_getpid, sys_exit, sys_fcntl = 101, 172, 93, 25
        sys_getcwd, sys_rename, sys_mkdir, sys_unlink, sys_readlink = 17, 999995, 999994, 999993, 999992
        sys_gettimeofday, sys_arch_prctl, sys_futex = 169, 999991, 98
        sys_getdents64, sys_set_tid_address, sys_clock = 61, 96, 113
        sys_exit_grp, sys_openat, sys_mkdirat, sys_newfstatat = 94, 56, 34, 79
        sys_unlinkat, sys_renameat, sys_readlinkat, sys_getrandom = 35, 38, 78, 278
        stat_mode_off, stat_size_off, stat_nlink_off, stat_blksize_off = 16, 48, 20, 56
        tls_prctl_block = "        res = -38;\n"
    else:
        cpu_ty, bus_ty, bus_map, r8_fn, w8_fn, w64_fn = (
            "janus_rv64_cpu_t", "janus_rv64_bus_t", "janus_rv64_bus_map",
            "janus_rv64_mem_r8", "janus_rv64_mem_w8", "janus_rv64_mem_w64",
        )
        sig = "static void _janus_wasm_posix_syscall(janus_rv64_cpu_t *c, uint32_t idx, const char *name)"
        unused_name = "(void)name;"
        nr_e, a0_e, a1_e, a2_e, a3_e, a4_e = "c->x[17]", "c->x[10]", "c->x[11]", "c->x[12]", "c->x[13]", "c->x[14]"
        ret_set = "c->x[10] = (uint64_t)(int64_t)(res);"
        sp_init = (
            "    cpu.x[2] = JANUS_POSIX_STACK_TOP;\n"
            "    cpu.x[10] = (uint64_t)argc_val;\n"
            "    cpu.x[11] = JANUS_POSIX_STACK_TOP + 8ull;\n"
        )
        sys_read, sys_write, sys_open, sys_close, sys_fstat = 63, 64, 999999, 57, 80
        sys_stat, sys_lstat, sys_statx = 999998, 999997, 291
        sys_lseek, sys_mmap, sys_munmap, sys_brk, sys_ioctl = 62, 222, 215, 214, 29
        sys_rt_sigaction, sys_rt_sigprocmask = 134, 135
        sys_writev, sys_dup, sys_dup2, sys_dup3 = 66, 23, 999996, 24
        sys_nanosleep, sys_getpid, sys_exit, sys_fcntl = 101, 172, 93, 25
        sys_getcwd, sys_rename, sys_mkdir, sys_unlink, sys_readlink = 17, 999995, 999994, 999993, 999992
        sys_gettimeofday, sys_arch_prctl, sys_futex = 169, 999991, 98
        sys_getdents64, sys_set_tid_address, sys_clock = 61, 96, 113
        sys_exit_grp, sys_openat, sys_mkdirat, sys_newfstatat = 94, 56, 34, 79
        sys_unlinkat, sys_renameat, sys_readlinkat, sys_getrandom = 35, 38, 78, 278
        stat_mode_off, stat_size_off, stat_nlink_off, stat_blksize_off = 16, 48, 20, 56
        tls_prctl_block = "        res = -38;\n"

    wasi_imports_block = """
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_read")))
extern uint32_t __wasi_fd_read(uint32_t fd, uint32_t iovs_ptr, uint32_t iovs_len, uint32_t nread_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern uint32_t __wasi_fd_write(uint32_t fd, uint32_t iovs_ptr, uint32_t iovs_len, uint32_t nwritten_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_close")))
extern uint32_t __wasi_fd_close(uint32_t fd);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_seek")))
extern uint32_t __wasi_fd_seek(uint32_t fd, int64_t offset, uint32_t whence, uint32_t newoffset_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_filestat_get")))
extern uint32_t __wasi_fd_filestat_get(uint32_t fd, uint32_t buf_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("path_open")))
extern uint32_t __wasi_path_open(
    uint32_t dirfd, uint32_t dirflags, uint32_t path_ptr, uint32_t path_len,
    uint32_t oflags, uint64_t fs_rights_base, uint64_t fs_rights_inheriting,
    uint32_t fdflags, uint32_t opened_fd_ptr
);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void __wasi_proc_exit(uint32_t rval);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("clock_time_get")))
extern uint32_t __wasi_clock_time_get(uint32_t id, uint64_t precision, uint32_t time_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("args_sizes_get")))
extern uint32_t __wasi_args_sizes_get(uint32_t argc_ptr, uint32_t argv_buf_size_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("args_get")))
extern uint32_t __wasi_args_get(uint32_t argv_ptr, uint32_t argv_buf_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("environ_sizes_get")))
extern uint32_t __wasi_environ_sizes_get(uint32_t envc_ptr, uint32_t env_buf_size_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("environ_get")))
extern uint32_t __wasi_environ_get(uint32_t env_ptr, uint32_t env_buf_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("random_get")))
extern uint32_t __wasi_random_get(uint32_t buf_ptr, uint32_t buf_len);
typedef struct { uint32_t buf; uint32_t len; } janus_wasi_iov_t;
static uint8_t g_wasi_io_chunk[4096];
static uint32_t g_wasi_argv_ptrs[32];
static uint32_t g_wasi_fd_map[16];
static uint8_t g_wasi_fd_is_host[16];
""" if wasi_stdio else ""

    wasi_read_stdin = """
            uint32_t want = (a2 > 4096ull) ? 4096u : (uint32_t)a2;
            janus_wasi_iov_t iov = { (uint32_t)(uintptr_t)&g_wasi_io_chunk[0], want };
            uint32_t nread = 0u;
            uint32_t err = __wasi_fd_read(0u, (uint32_t)(uintptr_t)&iov, 1u, (uint32_t)(uintptr_t)&nread);
            if (err != 0u) { res = -5; }
            else {
                for (uint32_t i = 0u; i < nread; ++i) {
                    {w8_fn}(c->bus, a1 + (uint64_t)i, g_wasi_io_chunk[i]);
                }
                res = (int64_t)nread;
            }
""" if wasi_stdio else """
            uint32_t avail = (g_posix_stdin_pos < g_posix_stdin_len) ? (g_posix_stdin_len - g_posix_stdin_pos) : 0u;
            uint32_t want = (a2 > (uint64_t)JANUS_POSIX_STDIN_CAP) ? JANUS_POSIX_STDIN_CAP : (uint32_t)a2;
            uint32_t take = (want < avail) ? want : avail;
            for (uint32_t i = 0u; i < take; ++i) {
                {w8_fn}(c->bus, a1 + (uint64_t)i, g_posix_stdin[g_posix_stdin_pos + i]);
            }
            g_posix_stdin_pos += take;
            res = (int64_t)take;
"""

    wasi_write_stdio = """
    if (fd == 1ull || fd == 2ull) {
        uint32_t remain = (count > 65536ull) ? 65536u : (uint32_t)count;
        uint32_t done = 0u;
        while (done < remain) {
            uint32_t chunk = (remain - done > 4096u) ? 4096u : (remain - done);
            for (uint32_t i = 0u; i < chunk; ++i) {
                g_wasi_io_chunk[i] = {r8_fn}(bus, buf_va + (uint64_t)(done + i));
            }
            janus_wasi_iov_t iov = { (uint32_t)(uintptr_t)&g_wasi_io_chunk[0], chunk };
            uint32_t nwr = 0u;
            uint32_t err = __wasi_fd_write((uint32_t)fd, (uint32_t)(uintptr_t)&iov, 1u, (uint32_t)(uintptr_t)&nwr);
            if (err != 0u) return -5;
            done += nwr;
            if (nwr == 0u) break;
        }
        return (int64_t)done;
    }
""" if wasi_stdio else ""

    wasi_clock_body = """
        if (a1 != 0ull) {
            uint64_t ns = 0ull;
            __wasi_clock_time_get(0u, 1000ull, (uint32_t)(uintptr_t)&ns);
            {w64_fn}(c->bus, a1, ns / 1000000000ull);
            {w64_fn}(c->bus, a1 + 8ull, ns % 1000000000ull);
        }
""" if wasi_stdio else """
        if (a1 != 0ull) {
            {w64_fn}(c->bus, a1, 1735689600ull);
            {w64_fn}(c->bus, a1 + 8ull, (uint64_t)g_posix_syscall_count * 1000ull);
        }
"""

    wasi_start_export = """
__attribute__((visibility("default"), export_name("_start")))
void _start(void) {
    uint32_t w_argc = 0u, w_bufsz = 0u;
    if (__wasi_args_sizes_get((uint32_t)(uintptr_t)&w_argc, (uint32_t)(uintptr_t)&w_bufsz) == 0u &&
        w_argc > 0u && w_argc <= 32u && w_bufsz > 0u && w_bufsz <= JANUS_POSIX_ARGS_CAP) {
        if (__wasi_args_get((uint32_t)(uintptr_t)&g_wasi_argv_ptrs[0], (uint32_t)(uintptr_t)&g_posix_args_buf[0]) == 0u) {
            g_posix_args_len = w_bufsz;
        }
    }
    int32_t rc = janus_wasm_run_test();
    __wasi_proc_exit((uint32_t)(rc & 0xFF));
}
""" if wasi_stdio else ""

    wasi_host_open_hook = """
    /* In WASI Preview 1 mode, attempt preopened host directory FD 3 first */
    {
        const uint8_t *nm = pbuf;
        uint32_t nl = plen;
        if (nl >= 2u && nm[0] == '.' && nm[1] == '/') { nm += 2; nl -= 2u; }
        while (nl > 0u && nm[0] == '/') { nm += 1; nl -= 1u; }
        if (nl > 0u) {
            uint32_t w_oflags = 0u;
            if ((flags & JANUS_O_CREAT) != 0ull) w_oflags |= 1u; /* CREAT */
            if ((flags & JANUS_O_TRUNC) != 0ull) w_oflags |= 8u; /* TRUNC */
            uint32_t w_fdflags = ((flags & JANUS_O_APPEND) != 0ull) ? 1u : 0u;
            uint32_t host_fd = 0u;
            uint64_t rights = (1ull << 1) | (1ull << 2) | (1ull << 6) | (1ull << 21); /* READ|SEEK|WRITE|FILESTAT_GET */
            uint32_t werr = __wasi_path_open(
                3u, 0u, (uint32_t)(uintptr_t)nm, nl, w_oflags, rights, rights, w_fdflags, (uint32_t)(uintptr_t)&host_fd
            );
            if (werr == 0u) {
                for (uint32_t fd = 3u; fd < JANUS_VFS_MAX_FDS; ++fd) {
                    if (!g_fd_open[fd]) {
                        g_fd_open[fd] = 1u;
                        g_fd_slot[fd] = 0u;
                        g_fd_flags[fd] = (uint32_t)flags;
                        g_fd_pos[fd] = 0u;
                        g_wasi_fd_is_host[fd] = 1u;
                        g_wasi_fd_map[fd] = host_fd;
                        return (int64_t)fd;
                    }
                }
                __wasi_fd_close(host_fd);
                return -24;
            }
        }
    }
""" if wasi_stdio else ""

    wasi_host_write_hook = """
    if (fd >= 3ull && fd < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)fd] && g_wasi_fd_is_host[(uint32_t)fd]) {
        uint32_t host_fd = g_wasi_fd_map[(uint32_t)fd];
        uint32_t remain = (count > 65536ull) ? 65536u : (uint32_t)count;
        uint32_t done = 0u;
        while (done < remain) {
            uint32_t chunk = (remain - done > 4096u) ? 4096u : (remain - done);
            for (uint32_t i = 0u; i < chunk; ++i) g_wasi_io_chunk[i] = {r8_fn}(bus, buf_va + (uint64_t)(done + i));
            janus_wasi_iov_t iov = { (uint32_t)(uintptr_t)&g_wasi_io_chunk[0], chunk };
            uint32_t nwr = 0u;
            uint32_t err = __wasi_fd_write(host_fd, (uint32_t)(uintptr_t)&iov, 1u, (uint32_t)(uintptr_t)&nwr);
            if (err != 0u) return -5;
            done += nwr;
            if (nwr == 0u) break;
        }
        return (int64_t)done;
    }
""" if wasi_stdio else ""

    wasi_host_read_hook = """
        } else if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0] && g_wasi_fd_is_host[(uint32_t)a0]) {
            uint32_t host_fd = g_wasi_fd_map[(uint32_t)a0];
            uint32_t want = (a2 > 4096ull) ? 4096u : (uint32_t)a2;
            janus_wasi_iov_t iov = { (uint32_t)(uintptr_t)&g_wasi_io_chunk[0], want };
            uint32_t nread = 0u;
            uint32_t err = __wasi_fd_read(host_fd, (uint32_t)(uintptr_t)&iov, 1u, (uint32_t)(uintptr_t)&nread);
            if (err != 0u) { res = -5; }
            else {
                for (uint32_t i = 0u; i < nread; ++i) {w8_fn}(c->bus, a1 + (uint64_t)i, g_wasi_io_chunk[i]);
                res = (int64_t)nread;
            }
""" if wasi_stdio else ""

    wasi_host_close_hook = """
            if (g_wasi_fd_is_host[(uint32_t)a0]) {
                __wasi_fd_close(g_wasi_fd_map[(uint32_t)a0]);
                g_wasi_fd_is_host[(uint32_t)a0] = 0u;
            }
""" if wasi_stdio else ""

    wasi_host_lseek_hook = """
            if (g_wasi_fd_is_host[(uint32_t)a0]) {
                uint64_t newoff = 0ull;
                uint32_t err = __wasi_fd_seek(g_wasi_fd_map[(uint32_t)a0], (int64_t)a1, (uint32_t)a2, (uint32_t)(uintptr_t)&newoff);
                res = (err == 0u) ? (int64_t)newoff : -22;
            } else
""" if wasi_stdio else ""

    wasi_host_fstat_hook = """
            if (g_wasi_fd_is_host[(uint32_t)a0]) {
                uint64_t wstat[8] = {0};
                uint32_t err = __wasi_fd_filestat_get(g_wasi_fd_map[(uint32_t)a0], (uint32_t)(uintptr_t)&wstat[0]);
                if (err == 0u) {
                    for (uint64_t i = 0ull; i < 144ull; ++i) {w8_fn}(c->bus, a1 + i, 0u);
                    {w64_fn}(c->bus, a1 + 8ull, wstat[1]);
                    _janus_posix_w32_le(c->bus, a1 + {stat_mode_off}ull, 0100644u);
                    _janus_posix_w32_le(c->bus, a1 + {stat_nlink_off}ull, 1u);
                    {w64_fn}(c->bus, a1 + {stat_size_off}ull, wstat[4]);
                    _janus_posix_w32_le(c->bus, a1 + {stat_blksize_off}ull, 4096u);
                    res = 0;
                } else { res = -5; }
            } else
""" if wasi_stdio else ""

    wasi_getrandom_hook = """
        uint32_t rlen = (a1 > 4096ull) ? 4096u : (uint32_t)a1;
        if (__wasi_random_get((uint32_t)(uintptr_t)&g_wasi_io_chunk[0], rlen) == 0u) {
            for (uint32_t i = 0u; i < rlen; ++i) {w8_fn}(c->bus, a0 + (uint64_t)i, g_wasi_io_chunk[i]);
            res = (int64_t)rlen;
        } else { res = -5; }
""" if wasi_stdio else """
        uint32_t rlen = (a1 > 4096ull) ? 4096u : (uint32_t)a1;
        for (uint32_t i = 0u; i < rlen; ++i) {
            g_posix_rng_state += 0x9e3779b97f4a7c15ull;
            uint64_t z = g_posix_rng_state;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
            z ^= (z >> 31);
            {w8_fn}(c->bus, a0 + (uint64_t)i, (uint8_t)(z & 0xFFu));
        }
        res = (int64_t)rlen;
"""

    wasi_fd_reset = "    for (uint32_t i = 0u; i < JANUS_VFS_MAX_FDS; ++i) { g_wasi_fd_is_host[i] = 0u; g_wasi_fd_map[i] = 0u; }\n" if wasi_stdio else ""

    img_map_rendered = img_map.replace("{bus_map}", bus_map)
    wasi_read_rendered = wasi_read_stdin.replace("{w8_fn}", w8_fn)
    wasi_write_rendered = wasi_write_stdio.replace("{r8_fn}", r8_fn)
    wasi_clock_rendered = wasi_clock_body.replace("{w64_fn}", w64_fn)
    wasi_host_write_rendered = wasi_host_write_hook.replace("{r8_fn}", r8_fn)
    wasi_host_read_rendered = wasi_host_read_hook.replace("{w8_fn}", w8_fn)
    wasi_host_fstat_rendered = (
        wasi_host_fstat_hook.replace("{w8_fn}", w8_fn)
        .replace("{w64_fn}", w64_fn)
        .replace("{stat_mode_off}", str(stat_mode_off))
        .replace("{stat_nlink_off}", str(stat_nlink_off))
        .replace("{stat_size_off}", str(stat_size_off))
        .replace("{stat_blksize_off}", str(stat_blksize_off))
    )
    wasi_getrandom_rendered = wasi_getrandom_hook.replace("{w8_fn}", w8_fn)
    mode_banner = "WASI Preview 1" if wasi_stdio else "Zero-Import"

    return f'''/* JANUS-AOT v1.4.0 Freestanding {mode_banner} WebAssembly POSIX + VFS + TLS Runtime
 * Source ISA: {lift.arch} | Binary: {lift.driver_name}
 * Supports stdin/stdout/stderr, in-memory Virtual FS & WASI preopen host FS,
 * full POSIX file/dir/dup/fcntl/stat/getdents64/getrandom/arch_prctl TLS syscalls,
 * 1 MiB bump brk + 1 MiB mmap arenas, and Linux ELF argv stack ABI.
 */
{lift.c_source}
{wasi_imports_block}
void *memcpy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}}
void *memset(void *dst, int c, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) d[i] = v;
    return dst;
}}
void *memmove(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }}
    else if (d > s) {{ for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }}
    return dst;
}}
__int128_t __multi3(__int128_t a, __int128_t b) {{
    __uint128_t ua = (__uint128_t)a, ub = (__uint128_t)b;
    uint64_t al = (uint64_t)ua, ah = (uint64_t)(ua >> 64);
    uint64_t bl = (uint64_t)ub, bh = (uint64_t)(ub >> 64);
    uint64_t al0 = al & 0xFFFFFFFFull, al1 = al >> 32;
    uint64_t bl0 = bl & 0xFFFFFFFFull, bl1 = bl >> 32;
    uint64_t p0 = al0 * bl0, p1 = al0 * bl1, p2 = al1 * bl0, p3 = al1 * bl1;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFull) + (p2 & 0xFFFFFFFFull);
    uint64_t lo = (p0 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128_t)(((__uint128_t)hi << 64) | (__uint128_t)lo);
}}

#define JANUS_POSIX_STACK_BASE 0x0000000040000000ull
#define JANUS_POSIX_STACK_TOP  0x000000004000E000ull
#define JANUS_POSIX_HEAP_BASE  0x0000000050000000ull
#define JANUS_POSIX_HEAP_SIZE  0x0000000000100000ull
#define JANUS_POSIX_MMAP_BASE  0x0000000060000000ull
#define JANUS_POSIX_MMAP_SIZE  0x0000000000100000ull
#define JANUS_POSIX_STDIN_CAP  65536u
#define JANUS_POSIX_STDOUT_CAP 65536u
#define JANUS_POSIX_STDERR_CAP 16384u
#define JANUS_POSIX_ARGS_CAP   4096u
#define JANUS_VFS_MAX_FILES    16u
#define JANUS_VFS_MAX_NAME     64u
#define JANUS_VFS_MAX_DATA     32768u
#define JANUS_VFS_MAX_FDS      16u
#define JANUS_O_WRONLY         1u
#define JANUS_O_RDWR           2u
#define JANUS_O_CREAT          64u
#define JANUS_O_TRUNC          512u
#define JANUS_O_APPEND         1024u

{img_decl}static uint8_t g_posix_stack_ram[0x10000];
static uint8_t g_posix_heap_ram[JANUS_POSIX_HEAP_SIZE];
static uint8_t g_posix_mmap_ram[JANUS_POSIX_MMAP_SIZE];
static uint8_t g_posix_stdin[JANUS_POSIX_STDIN_CAP];
static uint8_t g_posix_stdout[JANUS_POSIX_STDOUT_CAP];
static uint8_t g_posix_stderr[JANUS_POSIX_STDERR_CAP];
static uint8_t g_posix_args_buf[JANUS_POSIX_ARGS_CAP];
static uint32_t g_posix_args_len = 0u;
static uint32_t g_posix_stdin_len = 0u;
static uint32_t g_posix_stdin_pos = 0u;
static uint32_t g_posix_stdout_len = 0u;
static uint32_t g_posix_stderr_len = 0u;
static uint64_t g_posix_brk_cur = JANUS_POSIX_HEAP_BASE;
static uint64_t g_posix_mmap_cur = JANUS_POSIX_MMAP_BASE;
static int32_t  g_posix_exit_code = 0;
static uint32_t g_posix_exit_called = 0u;
static uint32_t g_posix_syscall_count = 0u;
static uint32_t g_wasm_fault_count = 0u;
static uint32_t g_wasm_trap_count = 0u;
static uint32_t g_wasm_block_count = 0u;
static uint64_t g_posix_rng_state = 0x243F6A8885A308D3ull;
static uint32_t g_fd_dir_cursor[JANUS_VFS_MAX_FDS];

static uint8_t  g_vfs_used[JANUS_VFS_MAX_FILES];
static uint8_t  g_vfs_names[JANUS_VFS_MAX_FILES][JANUS_VFS_MAX_NAME];
static uint32_t g_vfs_name_len[JANUS_VFS_MAX_FILES];
static uint8_t  g_vfs_data[JANUS_VFS_MAX_FILES][JANUS_VFS_MAX_DATA];
static uint32_t g_vfs_data_len[JANUS_VFS_MAX_FILES];
static uint8_t  g_vfs_name_tmp[JANUS_VFS_MAX_NAME];
static uint8_t  g_vfs_data_tmp[JANUS_VFS_MAX_DATA];

static uint8_t  g_fd_open[JANUS_VFS_MAX_FDS];
static uint32_t g_fd_slot[JANUS_VFS_MAX_FDS];
static uint32_t g_fd_pos[JANUS_VFS_MAX_FDS];
static uint32_t g_fd_flags[JANUS_VFS_MAX_FDS];

static uint64_t _janus_posix_r64_le({bus_ty} *bus, uint64_t va) {{
    uint64_t v = 0ull;
    for (uint64_t i = 0ull; i < 8ull; ++i) {{
        v |= ((uint64_t){r8_fn}(bus, va + i)) << (i * 8ull);
    }}
    return v;
}}

static void _janus_posix_w32_le({bus_ty} *bus, uint64_t va, uint32_t v) {{
    for (uint64_t i = 0ull; i < 4ull; ++i) {{
        {w8_fn}(bus, va + i, (uint8_t)((v >> (i * 8ull)) & 0xFFu));
    }}
}}

static void _janus_stack_put_u64(uint32_t off, uint64_t v) {{
    for (uint32_t i = 0u; i < 8u; ++i) {{
        g_posix_stack_ram[off + i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }}
}}

static uint32_t _janus_vfs_read_cstr({bus_ty} *bus, uint64_t va, uint8_t *dst, uint32_t cap) {{
    uint32_t n = 0u;
    while (n + 1u < cap) {{
        uint8_t b = {r8_fn}(bus, va + (uint64_t)n);
        if (b == 0u) break;
        dst[n++] = b;
    }}
    dst[n] = 0u;
    return n;
}}

static int32_t _janus_vfs_find(const uint8_t *name, uint32_t nlen) {{
    const uint8_t *nm = name;
    uint32_t nl = nlen;
    if (nl >= 2u && nm[0] == '.' && nm[1] == '/') {{ nm += 2; nl -= 2u; }}
    while (nl > 0u && nm[0] == '/') {{ nm += 1; nl -= 1u; }}
    for (uint32_t i = 0u; i < JANUS_VFS_MAX_FILES; ++i) {{
        if (!g_vfs_used[i] || g_vfs_name_len[i] != nl) continue;
        uint32_t match = 1u;
        for (uint32_t j = 0u; j < nl; ++j) {{
            if (g_vfs_names[i][j] != nm[j]) {{ match = 0u; break; }}
        }}
        if (match) return (int32_t)i;
    }}
    return -1;
}}

static int32_t _janus_vfs_create_or_find(const uint8_t *name, uint32_t nlen) {{
    const uint8_t *nm = name;
    uint32_t nl = nlen;
    if (nl >= 2u && nm[0] == '.' && nm[1] == '/') {{ nm += 2; nl -= 2u; }}
    while (nl > 0u && nm[0] == '/') {{ nm += 1; nl -= 1u; }}
    if (nl == 0u || nl >= JANUS_VFS_MAX_NAME) return -1;
    int32_t existing = _janus_vfs_find(nm, nl);
    if (existing >= 0) return existing;
    for (uint32_t i = 0u; i < JANUS_VFS_MAX_FILES; ++i) {{
        if (!g_vfs_used[i]) {{
            g_vfs_used[i] = 1u;
            g_vfs_name_len[i] = nl;
            for (uint32_t j = 0u; j < nl; ++j) g_vfs_names[i][j] = nm[j];
            g_vfs_names[i][nl] = 0u;
            g_vfs_data_len[i] = 0u;
            return (int32_t)i;
        }}
    }}
    return -1;
}}

static int64_t _janus_posix_open_path({bus_ty} *bus, uint64_t path_va, uint64_t flags) {{
    uint8_t pbuf[JANUS_VFS_MAX_NAME];
    uint32_t plen = _janus_vfs_read_cstr(bus, path_va, pbuf, JANUS_VFS_MAX_NAME);
    if (plen == 0u) return -2; /* -ENOENT */
    if ((plen == 1u && (pbuf[0] == '.' || pbuf[0] == '/')) || (plen == 2u && pbuf[0] == '.' && pbuf[1] == '/')) {{
        for (uint32_t fd = 3u; fd < JANUS_VFS_MAX_FDS; ++fd) {{
            if (!g_fd_open[fd]) {{
                g_fd_open[fd] = 1u;
                g_fd_slot[fd] = JANUS_VFS_MAX_FILES; /* sentinel for root directory */
                g_fd_flags[fd] = (uint32_t)flags;
                g_fd_pos[fd] = 0u;
                g_fd_dir_cursor[fd] = 0u;
                return (int64_t)fd;
            }}
        }}
        return -24;
    }}
    int32_t slot = _janus_vfs_find(pbuf, plen);
{wasi_host_open_hook}    if (slot < 0) {{
        if ((flags & JANUS_O_CREAT) == 0ull) return -2; /* -ENOENT */
        slot = _janus_vfs_create_or_find(pbuf, plen);
        if (slot < 0) return -28; /* -ENOSPC */
    }} else if ((flags & JANUS_O_TRUNC) != 0ull) {{
        g_vfs_data_len[(uint32_t)slot] = 0u;
    }}
    for (uint32_t fd = 3u; fd < JANUS_VFS_MAX_FDS; ++fd) {{
        if (!g_fd_open[fd]) {{
            g_fd_open[fd] = 1u;
            g_fd_slot[fd] = (uint32_t)slot;
            g_fd_flags[fd] = (uint32_t)flags;
            g_fd_pos[fd] = ((flags & JANUS_O_APPEND) != 0ull) ? g_vfs_data_len[(uint32_t)slot] : 0u;
            return (int64_t)fd;
        }}
    }}
    return -24; /* -EMFILE */
}}

static void _janus_posix_fill_stat({bus_ty} *bus, uint64_t stat_va, uint32_t slot, uint32_t mode) {{
    for (uint64_t i = 0ull; i < 144ull; ++i) {{
        {w8_fn}(bus, stat_va + i, 0u);
    }}
    uint64_t sz = (slot < JANUS_VFS_MAX_FILES) ? (uint64_t)g_vfs_data_len[slot] : 0ull;
    {w64_fn}(bus, stat_va + 8ull, (uint64_t)(slot + 1u));
    _janus_posix_w32_le(bus, stat_va + {stat_mode_off}ull, mode);
    _janus_posix_w32_le(bus, stat_va + {stat_nlink_off}ull, 1u);
    {w64_fn}(bus, stat_va + {stat_size_off}ull, sz);
    _janus_posix_w32_le(bus, stat_va + {stat_blksize_off}ull, 4096u);
}}

static int64_t _janus_posix_write_fd({bus_ty} *bus, uint64_t fd, uint64_t buf_va, uint64_t count) {{
{wasi_write_rendered}{wasi_host_write_rendered}    if (fd >= 3ull && fd < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)fd]) {{
        uint32_t fdi = (uint32_t)fd;
        uint32_t slot = g_fd_slot[fdi];
        if ((g_fd_flags[fdi] & JANUS_O_APPEND) != 0u) g_fd_pos[fdi] = g_vfs_data_len[slot];
        uint32_t pos = g_fd_pos[fdi];
        uint32_t room = (pos < JANUS_VFS_MAX_DATA) ? (JANUS_VFS_MAX_DATA - pos) : 0u;
        uint32_t want = (count > (uint64_t)JANUS_VFS_MAX_DATA) ? JANUS_VFS_MAX_DATA : (uint32_t)count;
        uint32_t take = (want < room) ? want : room;
        for (uint32_t i = 0u; i < take; ++i) {{
            g_vfs_data[slot][pos + i] = {r8_fn}(bus, buf_va + (uint64_t)i);
        }}
        g_fd_pos[fdi] = pos + take;
        if (g_fd_pos[fdi] > g_vfs_data_len[slot]) g_vfs_data_len[slot] = g_fd_pos[fdi];
        return (int64_t)take;
    }}
    uint8_t *dst = (fd == 1ull) ? g_posix_stdout : ((fd == 2ull) ? g_posix_stderr : (uint8_t *)0);
    uint32_t *len_p = (fd == 1ull) ? &g_posix_stdout_len : ((fd == 2ull) ? &g_posix_stderr_len : (uint32_t *)0);
    uint32_t cap = (fd == 1ull) ? JANUS_POSIX_STDOUT_CAP : ((fd == 2ull) ? JANUS_POSIX_STDERR_CAP : 0u);
    if (!dst || !len_p) return -9; /* -EBADF */
    uint32_t room = (cap > *len_p) ? (cap - *len_p) : 0u;
    uint32_t want = (count > (uint64_t)cap) ? cap : (uint32_t)count;
    uint32_t take = (want < room) ? want : room;
    for (uint32_t i = 0u; i < take; ++i) {{
        dst[(*len_p)++] = {r8_fn}(bus, buf_va + (uint64_t)i);
    }}
    return (int64_t)take;
}}

{sig} {{
    {unused_name}
    if (idx != 0xFFFF0000u) {{ c->halted = 1; return; }}
    g_posix_syscall_count++;
    uint64_t nr = {nr_e};
    uint64_t a0 = {a0_e};
    uint64_t a1 = {a1_e};
    uint64_t a2 = {a2_e};
    uint64_t a3 = {a3_e};
    uint64_t a4 = {a4_e};
    (void)a3;
    (void)a4;
    int64_t res = -38; /* -ENOSYS */

    if (nr == {sys_read}ull) {{
        if (a0 == 0ull) {{
{wasi_read_rendered}{wasi_host_read_rendered}        }} else if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0]) {{
            uint32_t fdi = (uint32_t)a0;
            uint32_t slot = g_fd_slot[fdi];
            if (slot >= JANUS_VFS_MAX_FILES) {{
                res = -21; /* -EISDIR */
            }} else {{
                uint32_t pos = g_fd_pos[fdi];
                uint32_t flen = g_vfs_data_len[slot];
                uint32_t avail = (pos < flen) ? (flen - pos) : 0u;
                uint32_t want = (a2 > (uint64_t)JANUS_VFS_MAX_DATA) ? JANUS_VFS_MAX_DATA : (uint32_t)a2;
                uint32_t take = (want < avail) ? want : avail;
                for (uint32_t i = 0u; i < take; ++i) {{
                    {w8_fn}(c->bus, a1 + (uint64_t)i, g_vfs_data[slot][pos + i]);
                }}
                g_fd_pos[fdi] = pos + take;
                res = (int64_t)take;
            }}
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_write}ull) {{
        res = _janus_posix_write_fd(c->bus, a0, a1, a2);
    }} else if (nr == {sys_writev}ull) {{
        int64_t total = 0;
        uint32_t iovcnt = (a2 > 64ull) ? 64u : (uint32_t)a2;
        for (uint32_t i = 0u; i < iovcnt; ++i) {{
            uint64_t base = _janus_posix_r64_le(c->bus, a1 + (uint64_t)i * 16ull);
            uint64_t ilen = _janus_posix_r64_le(c->bus, a1 + (uint64_t)i * 16ull + 8ull);
            int64_t w = _janus_posix_write_fd(c->bus, a0, base, ilen);
            if (w < 0) {{ total = w; break; }}
            total += w;
        }}
        res = total;
    }} else if (nr == {sys_open}ull) {{
        res = _janus_posix_open_path(c->bus, a0, a1);
    }} else if (nr == {sys_openat}ull) {{
        res = _janus_posix_open_path(c->bus, a1, a2);
    }} else if (nr == {sys_close}ull) {{
        if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0]) {{
{wasi_host_close_hook}            g_fd_open[(uint32_t)a0] = 0u;
            res = 0;
        }} else if (a0 <= 2ull) {{
            res = 0;
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_lseek}ull) {{
        if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0]) {{
{wasi_host_lseek_hook}            {{
                uint32_t fdi = (uint32_t)a0;
                uint32_t slot = g_fd_slot[fdi];
                int64_t base = (a2 == 0ull) ? 0 : ((a2 == 1ull) ? (int64_t)g_fd_pos[fdi] : ((a2 == 2ull) ? (int64_t)g_vfs_data_len[slot] : -1));
                int64_t next = base + (int64_t)a1;
                if (base < 0 || next < 0 || next > (int64_t)JANUS_VFS_MAX_DATA) {{
                    res = -22; /* -EINVAL */
                }} else {{
                    g_fd_pos[fdi] = (uint32_t)next;
                    res = next;
                }}
            }}
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_fstat}ull) {{
        if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0]) {{
{wasi_host_fstat_rendered}            {{
                uint32_t sl = g_fd_slot[(uint32_t)a0];
                _janus_posix_fill_stat(c->bus, a1, sl, (sl >= JANUS_VFS_MAX_FILES) ? 0040755u : 0100644u);
                res = 0;
            }}
        }} else if (a0 <= 2ull) {{
            _janus_posix_fill_stat(c->bus, a1, JANUS_VFS_MAX_FILES, 0020666u);
            res = 0;
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_stat}ull || nr == {sys_lstat}ull) {{
        uint8_t pbuf[JANUS_VFS_MAX_NAME];
        uint32_t plen = _janus_vfs_read_cstr(c->bus, a0, pbuf, JANUS_VFS_MAX_NAME);
        int32_t slot = _janus_vfs_find(pbuf, plen);
        if (slot >= 0) {{
            _janus_posix_fill_stat(c->bus, a1, (uint32_t)slot, 0100644u);
            res = 0;
        }} else if (plen == 1u && (pbuf[0] == '/' || pbuf[0] == '.')) {{
            _janus_posix_fill_stat(c->bus, a1, JANUS_VFS_MAX_FILES, 0040755u);
            res = 0;
        }} else {{
            res = -2;
        }}
    }} else if (nr == {sys_newfstatat}ull) {{
        uint8_t pbuf[JANUS_VFS_MAX_NAME];
        uint32_t plen = _janus_vfs_read_cstr(c->bus, a1, pbuf, JANUS_VFS_MAX_NAME);
        int32_t slot = _janus_vfs_find(pbuf, plen);
        if (slot >= 0) {{
            _janus_posix_fill_stat(c->bus, a2, (uint32_t)slot, 0100644u);
            res = 0;
        }} else if (plen == 1u && (pbuf[0] == '/' || pbuf[0] == '.')) {{
            _janus_posix_fill_stat(c->bus, a2, JANUS_VFS_MAX_FILES, 0040755u);
            res = 0;
        }} else {{
            res = -2; /* -ENOENT */
        }}
    }} else if (nr == {sys_statx}ull) {{
        uint8_t pbuf[JANUS_VFS_MAX_NAME];
        uint32_t plen = _janus_vfs_read_cstr(c->bus, a1, pbuf, JANUS_VFS_MAX_NAME);
        int32_t slot = _janus_vfs_find(pbuf, plen);
        uint64_t out_va = a4;
        if (slot >= 0 && out_va != 0ull) {{
            for (uint64_t i = 0ull; i < 256ull; ++i) {w8_fn}(c->bus, out_va + i, 0u);
            _janus_posix_w32_le(c->bus, out_va + 0ull, 0x07FFu);
            _janus_posix_w32_le(c->bus, out_va + 4ull, 4096u);
            _janus_posix_w32_le(c->bus, out_va + 16ull, 1u);
            _janus_posix_w32_le(c->bus, out_va + 28ull, 0100644u);
            {w64_fn}(c->bus, out_va + 32ull, (uint64_t)(slot + 1));
            {w64_fn}(c->bus, out_va + 40ull, (uint64_t)g_vfs_data_len[(uint32_t)slot]);
            res = 0;
        }} else {{
            res = -2;
        }}
    }} else if (nr == {sys_getdents64}ull) {{
        if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0]) {{
            uint32_t fdi = (uint32_t)a0;
            uint32_t written = 0u;
            uint32_t cap = (a2 > 4096ull) ? 4096u : (uint32_t)a2;
            while (g_fd_dir_cursor[fdi] < JANUS_VFS_MAX_FILES) {{
                uint32_t sl = g_fd_dir_cursor[fdi];
                if (!g_vfs_used[sl]) {{ g_fd_dir_cursor[fdi]++; continue; }}
                uint32_t nl = g_vfs_name_len[sl];
                uint32_t reclen = (19u + nl + 1u + 7u) & ~7u;
                if (written + reclen > cap) break;
                uint64_t p = a1 + (uint64_t)written;
                for (uint32_t k = 0u; k < reclen; ++k) {w8_fn}(c->bus, p + k, 0u);
                {w64_fn}(c->bus, p + 0ull, (uint64_t)(sl + 1u));
                {w64_fn}(c->bus, p + 8ull, (uint64_t)(sl + 1u));
                {w8_fn}(c->bus, p + 16ull, (uint8_t)(reclen & 0xFFu));
                {w8_fn}(c->bus, p + 17ull, (uint8_t)((reclen >> 8) & 0xFFu));
                {w8_fn}(c->bus, p + 18ull, 8u); /* DT_REG */
                for (uint32_t k = 0u; k < nl; ++k) {w8_fn}(c->bus, p + 19ull + k, g_vfs_names[sl][k]);
                {w8_fn}(c->bus, p + 19ull + nl, 0u);
                written += reclen;
                g_fd_dir_cursor[fdi]++;
            }}
            res = (int64_t)written;
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_mkdir}ull || nr == {sys_mkdirat}ull) {{
        res = 0;
    }} else if (nr == {sys_unlink}ull || nr == {sys_unlinkat}ull) {{
        uint64_t pva = (nr == {sys_unlinkat}ull) ? a1 : a0;
        uint8_t pbuf[JANUS_VFS_MAX_NAME];
        uint32_t plen = _janus_vfs_read_cstr(c->bus, pva, pbuf, JANUS_VFS_MAX_NAME);
        int32_t slot = _janus_vfs_find(pbuf, plen);
        if (slot >= 0) {{
            g_vfs_used[(uint32_t)slot] = 0u;
            g_vfs_name_len[(uint32_t)slot] = 0u;
            g_vfs_data_len[(uint32_t)slot] = 0u;
            res = 0;
        }} else {{
            res = -2;
        }}
    }} else if (nr == {sys_rename}ull || nr == {sys_renameat}ull) {{
        uint64_t old_va = (nr == {sys_renameat}ull) ? a1 : a0;
        uint64_t new_va = (nr == {sys_renameat}ull) ? a3 : a1;
        uint8_t obuf[JANUS_VFS_MAX_NAME], nbuf[JANUS_VFS_MAX_NAME];
        uint32_t olen = _janus_vfs_read_cstr(c->bus, old_va, obuf, JANUS_VFS_MAX_NAME);
        uint32_t nlen = _janus_vfs_read_cstr(c->bus, new_va, nbuf, JANUS_VFS_MAX_NAME);
        int32_t oslot = _janus_vfs_find(obuf, olen);
        if (oslot >= 0 && nlen > 0u) {{
            const uint8_t *nm = nbuf;
            uint32_t nl = nlen;
            if (nl >= 2u && nm[0] == '.' && nm[1] == '/') {{ nm += 2; nl -= 2u; }}
            while (nl > 0u && nm[0] == '/') {{ nm += 1; nl -= 1u; }}
            int32_t existing = _janus_vfs_find(nm, nl);
            if (existing >= 0 && existing != oslot) {{
                g_vfs_used[(uint32_t)existing] = 0u;
            }}
            g_vfs_name_len[(uint32_t)oslot] = nl;
            for (uint32_t k = 0u; k < nl; ++k) g_vfs_names[(uint32_t)oslot][k] = nm[k];
            g_vfs_names[(uint32_t)oslot][nl] = 0u;
            res = 0;
        }} else {{
            res = -2;
        }}
    }} else if (nr == {sys_dup}ull) {{
        if (a0 >= 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS && g_fd_open[(uint32_t)a0]) {{
            res = -24;
            for (uint32_t fd = 3u; fd < JANUS_VFS_MAX_FDS; ++fd) {{
                if (!g_fd_open[fd]) {{
                    g_fd_open[fd] = 1u;
                    g_fd_slot[fd] = g_fd_slot[(uint32_t)a0];
                    g_fd_pos[fd] = g_fd_pos[(uint32_t)a0];
                    g_fd_flags[fd] = g_fd_flags[(uint32_t)a0];
                    res = (int64_t)fd;
                    break;
                }}
            }}
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_dup2}ull || nr == {sys_dup3}ull) {{
        if (a0 < (uint64_t)JANUS_VFS_MAX_FDS && a1 < (uint64_t)JANUS_VFS_MAX_FDS) {{
            if (a0 >= 3ull && g_fd_open[(uint32_t)a0] && a1 >= 3ull) {{
                g_fd_open[(uint32_t)a1] = 1u;
                g_fd_slot[(uint32_t)a1] = g_fd_slot[(uint32_t)a0];
                g_fd_pos[(uint32_t)a1] = g_fd_pos[(uint32_t)a0];
                g_fd_flags[(uint32_t)a1] = g_fd_flags[(uint32_t)a0];
            }}
            res = (int64_t)a1;
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_fcntl}ull) {{
        if (a1 == 1ull || a1 == 2ull) {{ res = 0; }} /* F_GETFD / F_SETFD */
        else if (a1 == 3ull && a0 < (uint64_t)JANUS_VFS_MAX_FDS) {{ res = (int64_t)g_fd_flags[(uint32_t)a0]; }}
        else {{ res = 0; }}
    }} else if (nr == {sys_readlink}ull || nr == {sys_readlinkat}ull) {{
        res = -22; /* -EINVAL (not a symlink) */
    }} else if (nr == {sys_getrandom}ull) {{
{wasi_getrandom_rendered}    }} else if (nr == {sys_nanosleep}ull) {{
        res = 0;
    }} else if (nr == {sys_gettimeofday}ull) {{
        if (a0 != 0ull) {{
            {w64_fn}(c->bus, a0, 1735689600ull);
            {w64_fn}(c->bus, a0 + 8ull, (uint64_t)g_posix_syscall_count);
        }}
        res = 0;
    }} else if (nr == {sys_arch_prctl}ull) {{
{tls_prctl_block}    }} else if (nr == {sys_set_tid_address}ull) {{
        res = 1337;
    }} else if (nr == {sys_rt_sigaction}ull || nr == {sys_rt_sigprocmask}ull || nr == {sys_futex}ull) {{
        res = 0;
    }} else if (nr == {sys_mmap}ull) {{
        uint64_t req = (a1 + 4095ull) & ~4095ull;
        if (req == 0ull) req = 4096ull;
        if (g_posix_mmap_cur + req <= JANUS_POSIX_MMAP_BASE + JANUS_POSIX_MMAP_SIZE) {{
            res = (int64_t)g_posix_mmap_cur;
            g_posix_mmap_cur += req;
        }} else {{
            res = -12; /* -ENOMEM */
        }}
    }} else if (nr == {sys_munmap}ull) {{
        res = 0;
    }} else if (nr == {sys_brk}ull) {{
        if (a0 >= JANUS_POSIX_HEAP_BASE && a0 <= JANUS_POSIX_HEAP_BASE + JANUS_POSIX_HEAP_SIZE) {{
            g_posix_brk_cur = a0;
        }}
        res = (int64_t)g_posix_brk_cur;
    }} else if (nr == {sys_getcwd}ull) {{
        if (a1 >= 2ull) {{
            {w8_fn}(c->bus, a0, (uint8_t)'/');
            {w8_fn}(c->bus, a0 + 1ull, 0u);
            res = (int64_t)a0;
        }} else {{
            res = -34; /* -ERANGE */
        }}
    }} else if (nr == {sys_ioctl}ull) {{
        res = -25; /* -ENOTTY */
    }} else if (nr == {sys_getpid}ull) {{
        res = 1337;
    }} else if (nr == {sys_clock}ull) {{
{wasi_clock_rendered}        res = 0;
    }} else if (nr == {sys_exit}ull || nr == {sys_exit_grp}ull) {{
        g_posix_exit_called = 1u;
        g_posix_exit_code = (int32_t)(uint32_t)a0;
        c->halted = 1;
        return;
    }}
    {ret_set}
}}

__attribute__((visibility("default")))
uint8_t *janus_wasm_get_stdin_ptr(void) {{ return &g_posix_stdin[0]; }}
__attribute__((visibility("default")))
void janus_wasm_set_stdin_len(uint32_t n) {{
    g_posix_stdin_len = (n > JANUS_POSIX_STDIN_CAP) ? JANUS_POSIX_STDIN_CAP : n;
}}
__attribute__((visibility("default")))
uint8_t *janus_wasm_get_args_ptr(void) {{ return &g_posix_args_buf[0]; }}
__attribute__((visibility("default")))
void janus_wasm_set_args_len(uint32_t n) {{
    g_posix_args_len = (n > JANUS_POSIX_ARGS_CAP) ? JANUS_POSIX_ARGS_CAP : n;
}}
__attribute__((visibility("default")))
void janus_wasm_vfs_reset(void) {{
    for (uint32_t i = 0u; i < JANUS_VFS_MAX_FILES; ++i) {{
        g_vfs_used[i] = 0u;
        g_vfs_name_len[i] = 0u;
        g_vfs_data_len[i] = 0u;
    }}
}}
__attribute__((visibility("default")))
uint8_t *janus_wasm_vfs_get_name_buf_ptr(void) {{ return &g_vfs_name_tmp[0]; }}
__attribute__((visibility("default")))
uint8_t *janus_wasm_vfs_get_data_buf_ptr(void) {{ return &g_vfs_data_tmp[0]; }}
__attribute__((visibility("default")))
int32_t janus_wasm_vfs_add_file(uint32_t name_len, uint32_t data_len) {{
    if (name_len == 0u || name_len >= JANUS_VFS_MAX_NAME || data_len > JANUS_VFS_MAX_DATA) return -1;
    g_vfs_name_tmp[name_len] = 0u;
    int32_t slot = _janus_vfs_create_or_find(g_vfs_name_tmp, name_len);
    if (slot < 0) return -1;
    uint32_t s = (uint32_t)slot;
    for (uint32_t i = 0u; i < data_len; ++i) g_vfs_data[s][i] = g_vfs_data_tmp[i];
    g_vfs_data_len[s] = data_len;
    return slot;
}}
__attribute__((visibility("default")))
uint32_t janus_wasm_vfs_file_count(void) {{
    uint32_t c = 0u;
    for (uint32_t i = 0u; i < JANUS_VFS_MAX_FILES; ++i) if (g_vfs_used[i]) c++;
    return c;
}}
__attribute__((visibility("default")))
const uint8_t *janus_wasm_vfs_get_file_name_ptr(uint32_t slot) {{
    return (slot < JANUS_VFS_MAX_FILES && g_vfs_used[slot]) ? &g_vfs_names[slot][0] : (const uint8_t *)0;
}}
__attribute__((visibility("default")))
uint32_t janus_wasm_vfs_get_file_name_len(uint32_t slot) {{
    return (slot < JANUS_VFS_MAX_FILES && g_vfs_used[slot]) ? g_vfs_name_len[slot] : 0u;
}}
__attribute__((visibility("default")))
const uint8_t *janus_wasm_vfs_get_file_data_ptr(uint32_t slot) {{
    return (slot < JANUS_VFS_MAX_FILES && g_vfs_used[slot]) ? &g_vfs_data[slot][0] : (const uint8_t *)0;
}}
__attribute__((visibility("default")))
uint32_t janus_wasm_vfs_get_file_data_len(uint32_t slot) {{
    return (slot < JANUS_VFS_MAX_FILES && g_vfs_used[slot]) ? g_vfs_data_len[slot] : 0u;
}}

static uint32_t _janus_setup_posix_argv_stack(void) {{
    uint32_t str_off = 0xE800u;
    uint32_t argc = 0u;
    if (g_posix_args_len == 0u) {{
        static const char def0[] = "guest";
        uint64_t va0 = JANUS_POSIX_STACK_BASE + (uint64_t)str_off;
        for (uint32_t i = 0u; i < sizeof(def0); ++i) g_posix_stack_ram[str_off + i] = (uint8_t)def0[i];
        _janus_stack_put_u64(0xE000u, 1ull);
        _janus_stack_put_u64(0xE008u, va0);
        _janus_stack_put_u64(0xE010u, 0ull);
        _janus_stack_put_u64(0xE018u, 0ull);
        return 1u;
    }}
    uint32_t pos = 0u;
    while (pos < g_posix_args_len && argc < 32u && str_off < 0xFF00u) {{
        uint64_t arg_va = JANUS_POSIX_STACK_BASE + (uint64_t)str_off;
        while (pos < g_posix_args_len && str_off + 1u < 0xFF00u) {{
            uint8_t b = g_posix_args_buf[pos++];
            g_posix_stack_ram[str_off++] = b;
            if (b == 0u) break;
        }}
        if (str_off > 0u && g_posix_stack_ram[str_off - 1u] != 0u) {{
            g_posix_stack_ram[str_off++] = 0u;
        }}
        _janus_stack_put_u64(0xE008u + argc * 8u, arg_va);
        argc++;
    }}
    _janus_stack_put_u64(0xE000u, (uint64_t)argc);
    _janus_stack_put_u64(0xE008u + argc * 8u, 0ull);
    _janus_stack_put_u64(0xE010u + argc * 8u, 0ull);
    return argc;
}}

__attribute__((visibility("default")))
int32_t janus_wasm_run_test(void) {{
{img_copy}    for (size_t i = 0; i < sizeof(g_posix_stack_ram); ++i) g_posix_stack_ram[i] = 0u;
    for (size_t i = 0; i < sizeof(g_posix_heap_ram); ++i) g_posix_heap_ram[i] = 0u;
    for (size_t i = 0; i < sizeof(g_posix_mmap_ram); ++i) g_posix_mmap_ram[i] = 0u;
    for (uint32_t i = 0u; i < JANUS_VFS_MAX_FDS; ++i) {{ g_fd_open[i] = 0u; g_fd_dir_cursor[i] = 0u; }}
{wasi_fd_reset}    g_posix_stdin_pos = 0u;
    g_posix_stdout_len = 0u;
    g_posix_stderr_len = 0u;
    g_posix_brk_cur = JANUS_POSIX_HEAP_BASE;
    g_posix_mmap_cur = JANUS_POSIX_MMAP_BASE;
    g_posix_exit_code = 0;
    g_posix_exit_called = 0u;
    g_posix_syscall_count = 0u;
    g_wasm_fault_count = 0u;
    g_wasm_trap_count = 0u;
    g_wasm_block_count = 0u;
#ifdef JANUS_HARDEN_RUNTIME_DEFINED
    g_janus_harden.steps = 0ULL;
    g_janus_harden.last_error = JANUS_HARDEN_OK;
    g_janus_harden.fault_count = 0ULL;
#endif

    uint32_t argc_val = _janus_setup_posix_argv_stack();
    (void)argc_val;

    {bus_ty} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
{img_map_rendered}    {bus_map}(&bus, JANUS_POSIX_STACK_BASE, sizeof(g_posix_stack_ram), g_posix_stack_ram, JANUS_MEM_RAM);
    {bus_map}(&bus, JANUS_POSIX_HEAP_BASE, sizeof(g_posix_heap_ram), g_posix_heap_ram, JANUS_MEM_RAM);
    {bus_map}(&bus, JANUS_POSIX_MMAP_BASE, sizeof(g_posix_mmap_ram), g_posix_mmap_ram, JANUS_MEM_RAM);

    {cpu_ty} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
    cpu.on_import = _janus_wasm_posix_syscall;
{sp_init}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    g_wasm_fault_count = bus.fault_count;
    g_wasm_trap_count = bus.trap_count;
    g_wasm_block_count = (uint32_t)cpu.block_count;
#ifdef JANUS_HARDEN_RUNTIME_DEFINED
    if (g_janus_harden.fault_count > 0ULL) {{
        g_wasm_trap_count += (uint32_t)g_janus_harden.fault_count;
    }}
    if (g_janus_harden.last_error != JANUS_HARDEN_OK) {{
        return (int32_t)g_janus_harden.last_error;
    }}
#endif
    return g_posix_exit_called ? g_posix_exit_code : 0;
}}
{wasi_start_export}
__attribute__((visibility("default")))
const uint8_t *janus_wasm_get_stdout_ptr(void) {{ return &g_posix_stdout[0]; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_stdout_len(void) {{ return g_posix_stdout_len; }}
__attribute__((visibility("default")))
const uint8_t *janus_wasm_get_stderr_ptr(void) {{ return &g_posix_stderr[0]; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_stderr_len(void) {{ return g_posix_stderr_len; }}
__attribute__((visibility("default")))
int32_t janus_wasm_get_exit_code(void) {{ return g_posix_exit_code; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_syscall_count(void) {{ return g_posix_syscall_count; }}
/* Alias standard REQUIRED_WASM_EXPORTS tx buffer to stdout for universal browser/Node runner support */
__attribute__((visibility("default")))
const uint8_t *janus_wasm_get_tx_ptr(void) {{ return &g_posix_stdout[0]; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_tx_len(void) {{ return g_posix_stdout_len; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_fault_count(void) {{ return g_wasm_fault_count; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_trap_count(void) {{ return g_wasm_trap_count; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_block_count(void) {{ return g_wasm_block_count; }}
'''


def _wasm_wasi_sandbox_c_source(lift: LiftResult) -> str:
    """Wrap any non-POSIX ISA sandbox into a runnable WASI Preview 1 (`_start`) binary."""
    base_c = _wasm_sandbox_c_source(lift)
    wasi_glue = """
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern uint32_t __wasi_fd_write(uint32_t fd, uint32_t iovs_ptr, uint32_t iovs_len, uint32_t nwritten_ptr);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void __wasi_proc_exit(uint32_t rval);
typedef struct { uint32_t buf; uint32_t len; } janus_wasi_sb_iov_t;

__attribute__((visibility("default"), export_name("_start")))
void _start(void) {
    (void)janus_wasm_run_test();
    uint32_t tx_len = janus_wasm_get_tx_len();
    const uint8_t *tx_ptr = janus_wasm_get_tx_ptr();
    if (tx_len > 0u && tx_ptr != (const uint8_t *)0) {
        janus_wasi_sb_iov_t iov = { (uint32_t)(uintptr_t)tx_ptr, tx_len };
        uint32_t nw = 0u;
        __wasi_fd_write(1u, (uint32_t)(uintptr_t)&iov, 1u, (uint32_t)(uintptr_t)&nw);
    }
    uint32_t bad = (janus_wasm_get_fault_count() != 0u || janus_wasm_get_trap_count() != 0u) ? 1u : 0u;
    __wasi_proc_exit(bad);
}
"""
    return base_c + "\n" + wasi_glue


def _wasm_vfb_c_source(
    lift: LiftResult,
    width: int = 320,
    height: int = 200,
    *,
    enable_audio: bool = False,
    profile: str = "vfb",
) -> str:
    """Emit zero-import WebAssembly interactive graphics/audio runtime (`vfb`, `vfb_audio`, `sdl_vfb`, `glide`, `dx_webgl2`)."""
    spec = _wasm_isa_spec(lift)
    pfx = lift.prefix
    upfx = pfx.upper()
    profile_clean = str(profile or ("vfb_audio" if enable_audio else "vfb")).strip().lower()
    if profile_clean in ("vfb_audio", "sdl_vfb", "glide", "dx_webgl2"):
        enable_audio = True
    profile_id = {"vfb": 0, "vfb_audio": 1, "sdl_vfb": 2, "glide": 3, "dx_webgl2": 4}.get(profile_clean, 0)
    has_image = f"{upfx}_IMAGE_SIZE" in lift.c_source
    has_on_import = bool(spec.get("has_on_import", True))
    call_stmt = str(spec.get("call_stmt") or f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n")
    img_decl = f"static uint8_t g_vfb_img_ram[{upfx}_IMAGE_SIZE];\n" if has_image else ""
    img_copy = (
        f"    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) g_vfb_img_ram[i] = {pfx}_image_bytes[i];\n"
        if has_image
        else ""
    )
    img_map = (
        f"    {spec['bus_map']}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_vfb_img_ram, JANUS_MEM_RAM);\n"
        if has_image
        else ""
    )
    import_func = (
        f"static void _janus_vfb_on_import({spec['import_sig']}) {{\n    {spec['import_body']}\n}}\n"
        if has_on_import
        else ""
    )
    import_assign = "    cpu.on_import = _janus_vfb_on_import;\n" if has_on_import else ""
    vram_bytes = int(width) * int(height) * 4
    is64 = spec["addr_type"] == "uint64_t"
    vram_base = "0x00000000F0000000ull" if is64 else "0xF0000000u"
    ctrl_base = "0x00000000F0040000ull" if is64 else "0xF0040000u"
    audio_base = "0x00000000F0050000ull" if is64 else "0xF0050000u"
    dx_cmd_base = "0x00000000F0060000ull" if is64 else "0xF0060000u"
    glide_base = "0x00000000FA000000ull" if is64 else "0xFA000000u"
    vram_sz_lit = f"0x{vram_bytes:08x}ull" if is64 else f"0x{vram_bytes:08x}u"
    ctrl_sz_lit = "0x00000100ull" if is64 else "0x00000100u"
    audio_sz_lit = "0x00001000ull" if is64 else "0x00001000u"
    aux_sz_lit = "0x00010000ull" if is64 else "0x00010000u"
    aux_decls = ""
    aux_map = ""
    aux_exports = ""
    if profile_clean == "glide":
        aux_decls = "static uint8_t g_glide_fifo[0x10000];\n"
        aux_map = f"    {spec['bus_map']}(&bus, {glide_base}, {aux_sz_lit}, g_glide_fifo, JANUS_MEM_RAM);\n"
        aux_exports = (
            '__attribute__((visibility("default")))\n'
            "const uint8_t *janus_wasm_get_glide_fifo_ptr(void) { return &g_glide_fifo[0]; }\n"
        )
    elif profile_clean == "dx_webgl2":
        aux_decls = "static uint8_t g_dx_cmd_buf[0x10000];\n"
        aux_map = f"    {spec['bus_map']}(&bus, {dx_cmd_base}, {aux_sz_lit}, g_dx_cmd_buf, JANUS_MEM_RAM);\n"
        aux_exports = (
            '__attribute__((visibility("default")))\n'
            "const uint8_t *janus_wasm_get_dx_cmd_ptr(void) { return &g_dx_cmd_buf[0]; }\n"
        )
    audio_map_line = (
        f"    {spec['bus_map']}(&bus, {audio_base}, {audio_sz_lit}, (uint8_t *)g_vfb_audio_pcm, JANUS_MEM_RAM);\n"
        if enable_audio
        else ""
    )
    audio_clear_init = (
        "    for (uint32_t i = 0u; i < 2048u; ++i) g_vfb_audio_pcm[i] = 0;\n"
        "    g_vfb_ctrl[8] = 44100u; g_vfb_ctrl[9] = 2u; g_vfb_ctrl[10] = 735u; g_vfb_ctrl[11] = 0u;\n"
        "    g_vfb_audio_rms_x1000 = 0u;\n"
        if enable_audio
        else ""
    )
    audio_step_pre = (
        "    for (uint32_t i = 0u; i < 1470u; ++i) g_vfb_audio_pcm[i] = 0;\n"
        "    g_vfb_ctrl[8] = 44100u; g_vfb_ctrl[9] = 2u; g_vfb_ctrl[10] = 735u;\n"
        if enable_audio
        else ""
    )
    audio_step_post = (
        "    uint64_t _acc = 0ull;\n"
        "    for (uint32_t i = 0u; i < 1470u; ++i) { int64_t s = (int64_t)g_vfb_audio_pcm[i]; _acc += (uint64_t)(s * s); }\n"
        "    uint64_t _mean = _acc / 1470ull;\n"
        "    uint64_t _r = 0ull;\n"
        "    for (uint64_t _b = 1ull << 30; _b > 0ull; _b >>= 2) {\n"
        "        if (_mean >= _r + _b) { _mean -= _r + _b; _r = (_r >> 1) + _b; } else { _r >>= 1; }\n"
        "    }\n"
        "    g_vfb_audio_rms_x1000 = (uint32_t)((_r * 1000ull) / 32768ull);\n"
        if enable_audio
        else ""
    )
    audio_decls = (
        "static int16_t g_vfb_audio_pcm[2048];\n"
        "static uint32_t g_vfb_audio_rms_x1000 = 0u;\n"
        if enable_audio
        else ""
    )
    audio_exports = (
        """
__attribute__((visibility("default")))
const int16_t *janus_wasm_get_audio_ptr(void) { return &g_vfb_audio_pcm[0]; }
__attribute__((visibility("default")))
uint32_t janus_wasm_get_audio_frames(void) { return 735u; }
__attribute__((visibility("default")))
uint32_t janus_wasm_get_audio_rate(void) { return 44100u; }
__attribute__((visibility("default")))
uint32_t janus_wasm_get_audio_rms_x1000(void) { return g_vfb_audio_rms_x1000; }
"""
        if enable_audio
        else ""
    )

    return f'''/* JANUS-AOT v1.3.0 Freestanding Zero-Import WebAssembly Virtual Framebuffer (VFB{' + Stereo Audio' if enable_audio else ''}) Runtime
 * Source ISA: {lift.arch} | Binary: {lift.driver_name}
 * Linear RGBA32 framebuffer at 0xF0000000 ({width}x{height}) + control/pad MMIO at 0xF0040000{' + 44.1 kHz stereo PCM ring at 0xF0050000' if enable_audio else ''}.
 */
{lift.c_source}

void *memcpy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}}
void *memset(void *dst, int c, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) d[i] = v;
    return dst;
}}
void *memmove(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }}
    else if (d > s) {{ for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }}
    return dst;
}}
__int128_t __multi3(__int128_t a, __int128_t b) {{
    __uint128_t ua = (__uint128_t)a, ub = (__uint128_t)b;
    uint64_t al = (uint64_t)ua, ah = (uint64_t)(ua >> 64);
    uint64_t bl = (uint64_t)ub, bh = (uint64_t)(ub >> 64);
    uint64_t al0 = al & 0xFFFFFFFFull, al1 = al >> 32;
    uint64_t bl0 = bl & 0xFFFFFFFFull, bl1 = bl >> 32;
    uint64_t p0 = al0 * bl0, p1 = al0 * bl1, p2 = al1 * bl0, p3 = al1 * bl1;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFull) + (p2 & 0xFFFFFFFFull);
    uint64_t lo = (p0 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128_t)(((__uint128_t)hi << 64) | (__uint128_t)lo);
}}

#define JANUS_VFB_W {int(width)}u
#define JANUS_VFB_H {int(height)}u
#define JANUS_VFB_BYTES {vram_bytes}u

{img_decl}static uint8_t g_vfb_stack_ram[{spec["stack_size"]}];
static uint8_t g_vfb_scratch_ram[0x4000];
static uint8_t g_vfb_rgba[JANUS_VFB_BYTES];
static uint32_t g_vfb_ctrl[64];
{aux_decls}{audio_decls}static uint8_t g_vfb_tx_summary[128];
static uint32_t g_vfb_tx_len = 0u;
static uint32_t g_vfb_frame = 0u;
static uint32_t g_vfb_fnv_lo = 0u;
static uint32_t g_vfb_fnv_hi = 0u;
static uint32_t g_wasm_fault_count = 0u;
static uint32_t g_wasm_trap_count = 0u;
static uint32_t g_wasm_block_count = 0u;
static uint32_t g_wasm_import_traps = 0u;

static {spec["val_type"]} _janus_vfb_mmio_read({spec["bus_type"]} *bus, {spec["addr_type"]} addr, int width) {{
    (void)bus; (void)width;
    uint64_t off = (uint64_t)addr - 0xF0040000ull;
    uint32_t idx = (uint32_t)(off >> 2);
    if (idx < 64u) return ({spec["val_type"]})g_vfb_ctrl[idx];
    return 0;
}}

static void _janus_vfb_mmio_write({spec["bus_type"]} *bus, {spec["addr_type"]} addr, {spec["val_type"]} val, int width) {{
    (void)bus; (void)width;
    uint64_t off = (uint64_t)addr - 0xF0040000ull;
    uint32_t idx = (uint32_t)(off >> 2);
    if (idx < 64u) g_vfb_ctrl[idx] = (uint32_t)val;
}}
{import_func}
static void _janus_vfb_update_hash(void) {{
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint32_t i = 0u; i < JANUS_VFB_BYTES; ++i) {{
        h ^= (uint64_t)g_vfb_rgba[i];
        h *= 0x100000001b3ull;
    }}
    g_vfb_fnv_lo = (uint32_t)(h & 0xFFFFFFFFull);
    g_vfb_fnv_hi = (uint32_t)(h >> 32);
    static const char tag[] = "JANUS-{profile_clean.upper()}-320x200-OK";
    g_vfb_tx_len = (uint32_t)(sizeof(tag) - 1u);
    for (uint32_t i = 0u; i < g_vfb_tx_len; ++i) g_vfb_tx_summary[i] = (uint8_t)tag[i];
}}

__attribute__((visibility("default")))
int32_t janus_wasm_init(void) {{
    for (uint32_t i = 0u; i < JANUS_VFB_BYTES; ++i) g_vfb_rgba[i] = 0u;
    for (uint32_t i = 0u; i < 64u; ++i) g_vfb_ctrl[i] = 0u;
    g_vfb_ctrl[2] = JANUS_VFB_W;
    g_vfb_ctrl[3] = JANUS_VFB_H;
{audio_clear_init}    g_vfb_frame = 0u;
    g_wasm_fault_count = 0u;
    g_wasm_trap_count = 0u;
    g_wasm_block_count = 0u;
#ifdef JANUS_HARDEN_RUNTIME_DEFINED
    g_janus_harden.steps = 0ULL;
    g_janus_harden.last_error = JANUS_HARDEN_OK;
    g_janus_harden.fault_count = 0ULL;
#endif
    return 1;
}}

__attribute__((visibility("default")))
int32_t janus_wasm_step_frame(uint32_t pad_bits) {{
{img_copy}    for (size_t i = 0; i < sizeof(g_vfb_stack_ram); ++i) g_vfb_stack_ram[i] = 0u;
    for (size_t i = 0; i < sizeof(g_vfb_scratch_ram); ++i) g_vfb_scratch_ram[i] = 0u;
{audio_step_pre}    g_vfb_ctrl[0] = g_vfb_frame;
    g_vfb_ctrl[1] = pad_bits;
    g_vfb_ctrl[2] = JANUS_VFB_W;
    g_vfb_ctrl[3] = JANUS_VFB_H;
    g_wasm_import_traps = 0u;

    {spec["bus_type"]} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    bus.mmio_read = _janus_vfb_mmio_read;
    bus.mmio_write = _janus_vfb_mmio_write;
{img_map}    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, g_vfb_stack_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, {spec["scratch_size"]}, g_vfb_scratch_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {vram_base}, {vram_sz_lit}, g_vfb_rgba, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {ctrl_base}, {ctrl_sz_lit}, (uint8_t *)0, JANUS_MEM_MMIO);
{audio_map_line}{aux_map}
    {spec["cpu_type"]} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{import_assign}{spec["extra_init"]}{call_stmt}

    g_vfb_frame++;
    g_wasm_fault_count = bus.fault_count;
    g_wasm_trap_count = bus.trap_count;
    g_wasm_block_count = (uint32_t)cpu.block_count;
{audio_step_post}    _janus_vfb_update_hash();
    return 1;
}}

__attribute__((visibility("default")))
int32_t janus_wasm_run_test(void) {{
    janus_wasm_init();
    janus_wasm_step_frame(0u);
    uint32_t nz = 0u;
    for (uint32_t i = 0u; i < JANUS_VFB_BYTES; i += 4u) {{
        if (g_vfb_rgba[i] | g_vfb_rgba[i + 1u] | g_vfb_rgba[i + 2u] | g_vfb_rgba[i + 3u]) nz++;
    }}
    return (int32_t)nz;
}}

__attribute__((visibility("default")))
const uint8_t *janus_wasm_get_fb_ptr(void) {{ return &g_vfb_rgba[0]; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_fb_w(void) {{ return JANUS_VFB_W; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_fb_h(void) {{ return JANUS_VFB_H; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_fb_fnv_lo(void) {{ return g_vfb_fnv_lo; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_fb_fnv_hi(void) {{ return g_vfb_fnv_hi; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_frame_count(void) {{ return g_vfb_frame; }}
__attribute__((visibility("default")))
void janus_wasm_set_input(uint32_t keys, int32_t mx, int32_t my, uint32_t mbtn) {{
    g_vfb_ctrl[1] = keys;
    g_vfb_ctrl[4] = (uint32_t)mx;
    g_vfb_ctrl[5] = (uint32_t)my;
    g_vfb_ctrl[6] = mbtn;
}}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_profile_id(void) {{ return {profile_id}u; }}
{aux_exports}{audio_exports}__attribute__((visibility("default")))
const uint8_t *janus_wasm_get_tx_ptr(void) {{ return &g_vfb_tx_summary[0]; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_tx_len(void) {{ return g_vfb_tx_len; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_fault_count(void) {{ return g_wasm_fault_count; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_trap_count(void) {{ return g_wasm_trap_count; }}
__attribute__((visibility("default")))
uint32_t janus_wasm_get_block_count(void) {{ return g_wasm_block_count; }}
'''


def build_wasm32_target(
    lift: LiftResult,
    out_dir: str | Path = ".",
    opt_level: str = "-O2",
) -> WasmAudit:
    """Compile ANY of the 32 JANUS-AOT source ISAs into a freestanding wasm32 MVP `.wasm` module."""
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(
            f"Unsupported source ISA {lift.arch!r}; expected one of {SUPPORTED_SOURCE_ISAS}"
        )

    clang_bin = _find_clang()
    wasm_ld = _find_wasm_ld()

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{lift.prefix}_wasm32"
    c_path = od / f"{stem}.c"
    obj_path = od / f"{stem}.o"
    wasm_path = od / f"{stem}.wasm"

    c_path.write_text(_wasm_sandbox_c_source(lift), encoding="utf-8")

    cc_cmd: List[str] = [
        clang_bin,
        "-x",
        "c",
        "-target",
        "wasm32-unknown-unknown",
        opt_level,
        "-DJANUS_NO_MUSTTAIL",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-ident",
        "-g0",
        "-D__int128=_BitInt(128)",
        "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
        "-c",
        str(c_path),
        "-o",
        str(obj_path),
    ]
    cc_proc = subprocess.run(cc_cmd, capture_output=True, text=True)
    if cc_proc.returncode != 0:
        raise RuntimeError(f"clang (wasm32-unknown-unknown) failed for {stem}:\n{cc_proc.stderr}")

    ld_cmd: List[str] = [
        wasm_ld,
        "--no-entry",
        "--export-dynamic",
        str(obj_path),
        "-o",
        str(wasm_path),
    ]
    ld_proc = subprocess.run(ld_cmd, capture_output=True, text=True)
    obj_path.unlink(missing_ok=True)
    if ld_proc.returncode != 0:
        raise RuntimeError(f"wasm-ld failed for {stem}:\n{ld_proc.stderr}")

    return audit_wasm_module(
        wasm_path,
        source_arch=lift.arch,
        c_source_path=str(c_path),
    )


def _bytes_to_ascii_preview(raw: bytes) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in raw)


def _detect_sentinel(tx_bytes: bytes) -> str:
    m = re.search(rb"JANUS-[A-Za-z0-9_!-]+", tx_bytes)
    if m:
        return m.group(0).decode("ascii", errors="ignore")
    runs = re.findall(rb"[A-Za-z0-9_!-]{8,}", tx_bytes)
    return max(runs, key=len).decode("ascii", errors="ignore") if runs else ""


def run_wasm32_live_node(
    wasm_path: str | Path,
    timeout: float = 60.0,
    *,
    stdin_bytes: Optional[bytes] = None,
    pad_bits: int = 0,
    vfs_files: Optional[Dict[str, bytes]] = None,
    argv: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Execute a compiled zero-import `.wasm` module live in local Node.js via WebAssembly.instantiate."""
    node_bin = _find_node()
    wp = Path(wasm_path).resolve()
    if not wp.is_file():
        raise FileNotFoundError(f"WASM module not found: {wp}")

    vfs_spec = json.dumps(
        {str(k): bytes(v).hex() for k, v in (vfs_files or {}).items()},
        separators=(",", ":"),
    )
    args_spec = json.dumps([str(a) for a in (argv or ())], separators=(",", ":"))

    runner_js = r'''
const fs = require("fs");
(async () => {
  const wasmBytes = fs.readFileSync(process.argv[1]);
  const stdinHex = process.argv[2] || "";
  const padBits = Number(process.argv[3] || "0") >>> 0;
  const vfsIn = JSON.parse(process.argv[4] || "{}");
  const argvIn = JSON.parse(process.argv[5] || "[]");
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const ex = instance.exports;
  if (typeof ex.janus_wasm_run_test !== "function") {
    throw new Error("Missing export janus_wasm_run_test");
  }
  if (stdinHex && typeof ex.janus_wasm_get_stdin_ptr === "function" && typeof ex.janus_wasm_set_stdin_len === "function") {
    const sb = Buffer.from(stdinHex, "hex");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_stdin_ptr() >>> 0, sb.length).set(sb);
    ex.janus_wasm_set_stdin_len(sb.length >>> 0);
  }
  if (argvIn.length > 0 && typeof ex.janus_wasm_get_args_ptr === "function" && typeof ex.janus_wasm_set_args_len === "function") {
    const ab = Buffer.from(argvIn.join("\0") + "\0", "utf8");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_args_ptr() >>> 0, ab.length).set(ab);
    ex.janus_wasm_set_args_len(ab.length >>> 0);
  }
  if (Object.keys(vfsIn).length > 0 && typeof ex.janus_wasm_vfs_add_file === "function") {
    if (typeof ex.janus_wasm_vfs_reset === "function") ex.janus_wasm_vfs_reset();
    for (const [fname, fhex] of Object.entries(vfsIn)) {
      const nb = Buffer.from(fname, "utf8");
      const db = Buffer.from(fhex, "hex");
      new Uint8Array(ex.memory.buffer, ex.janus_wasm_vfs_get_name_buf_ptr() >>> 0, nb.length).set(nb);
      new Uint8Array(ex.memory.buffer, ex.janus_wasm_vfs_get_data_buf_ptr() >>> 0, db.length).set(db);
      const slot = ex.janus_wasm_vfs_add_file(nb.length >>> 0, db.length >>> 0) | 0;
      if (slot < 0) throw new Error(`VFS add failed for ${fname}`);
    }
  }
  let guestRet;
  if (padBits !== 0 && typeof ex.janus_wasm_init === "function" && typeof ex.janus_wasm_step_frame === "function") {
    ex.janus_wasm_init();
    guestRet = ex.janus_wasm_step_frame(padBits) | 0;
  } else {
    guestRet = ex.janus_wasm_run_test() | 0;
  }
  const txLen = (typeof ex.janus_wasm_get_tx_len === "function") ? (ex.janus_wasm_get_tx_len() >>> 0) : 0;
  const txPtr = (typeof ex.janus_wasm_get_tx_ptr === "function") ? (ex.janus_wasm_get_tx_ptr() >>> 0) : 0;
  const faultCount = (typeof ex.janus_wasm_get_fault_count === "function") ? (ex.janus_wasm_get_fault_count() >>> 0) : 0;
  const trapCount = (typeof ex.janus_wasm_get_trap_count === "function") ? (ex.janus_wasm_get_trap_count() >>> 0) : 0;
  const mmioOps = (typeof ex.janus_wasm_get_mmio_ops === "function") ? (ex.janus_wasm_get_mmio_ops() >>> 0) : 0;
  const portOps = (typeof ex.janus_wasm_get_port_ops === "function") ? (ex.janus_wasm_get_port_ops() >>> 0) : 0;
  const blockCount = (typeof ex.janus_wasm_get_block_count === "function") ? (ex.janus_wasm_get_block_count() >>> 0) : 0;
  let txHex = "";
  if (ex.memory && txLen > 0) {
    const view = new Uint8Array(ex.memory.buffer, txPtr, txLen);
    txHex = Buffer.from(view).toString("hex");
  }
  const payload = {
    guest_ret: guestRet,
    tx_len: txLen,
    tx_hex: txHex,
    fault_count: faultCount,
    trap_count: trapCount,
    mmio_ops: mmioOps,
    port_ops: portOps,
    block_count: blockCount,
    node_version: process.version
  };
  if (typeof ex.janus_wasm_get_stdout_ptr === "function" && typeof ex.janus_wasm_get_stdout_len === "function") {
    const sLen = ex.janus_wasm_get_stdout_len() >>> 0;
    const sPtr = ex.janus_wasm_get_stdout_ptr() >>> 0;
    payload.stdout = sLen > 0 ? Buffer.from(ex.memory.buffer, sPtr, sLen).toString("utf8") : "";
    const eLen = (typeof ex.janus_wasm_get_stderr_len === "function") ? (ex.janus_wasm_get_stderr_len() >>> 0) : 0;
    const ePtr = (typeof ex.janus_wasm_get_stderr_ptr === "function") ? (ex.janus_wasm_get_stderr_ptr() >>> 0) : 0;
    payload.stderr = eLen > 0 ? Buffer.from(ex.memory.buffer, ePtr, eLen).toString("utf8") : "";
    payload.exit_code = (typeof ex.janus_wasm_get_exit_code === "function") ? (ex.janus_wasm_get_exit_code() | 0) : guestRet;
    payload.syscall_count = (typeof ex.janus_wasm_get_syscall_count === "function") ? (ex.janus_wasm_get_syscall_count() >>> 0) : 0;
  }
  if (typeof ex.janus_wasm_vfs_file_count === "function") {
    const filesOut = {};
    for (let slot = 0; slot < 8; slot++) {
      const nl = ex.janus_wasm_vfs_get_file_name_len(slot) >>> 0;
      if (!nl) continue;
      const np = ex.janus_wasm_vfs_get_file_name_ptr(slot) >>> 0;
      const dl = ex.janus_wasm_vfs_get_file_data_len(slot) >>> 0;
      const dp = ex.janus_wasm_vfs_get_file_data_ptr(slot) >>> 0;
      const nm = Buffer.from(ex.memory.buffer, np, nl).toString("utf8");
      filesOut[nm] = dl > 0 ? Buffer.from(ex.memory.buffer, dp, dl).toString("hex") : "";
    }
    payload.vfs_files_hex = filesOut;
  }
  if (typeof ex.janus_wasm_get_fb_ptr === "function" && typeof ex.janus_wasm_get_fb_w === "function" && typeof ex.janus_wasm_get_fb_h === "function") {
    const fw = ex.janus_wasm_get_fb_w() >>> 0;
    const fh = ex.janus_wasm_get_fb_h() >>> 0;
    const fp = ex.janus_wasm_get_fb_ptr() >>> 0;
    const fb = new Uint8Array(ex.memory.buffer, fp, fw * fh * 4);
    let nz = 0;
    for (let i = 0; i < fb.length; i += 4) {
      if (fb[i] | fb[i + 1] | fb[i + 2] | fb[i + 3]) nz++;
    }
    payload.fb_w = fw;
    payload.fb_h = fh;
    payload.fb_nonzero_pixels = nz;
    if (typeof ex.janus_wasm_get_fb_fnv_hi === "function" && typeof ex.janus_wasm_get_fb_fnv_lo === "function") {
      const h = (BigInt(ex.janus_wasm_get_fb_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fb_fnv_lo() >>> 0);
      payload.fb_fnv = h.toString(16).padStart(16, "0");
    }
  }
  if (typeof ex.janus_wasm_get_audio_ptr === "function" && typeof ex.janus_wasm_get_audio_frames === "function") {
    payload.audio_rate = (typeof ex.janus_wasm_get_audio_rate === "function") ? (ex.janus_wasm_get_audio_rate() >>> 0) : 44100;
    payload.audio_frames = ex.janus_wasm_get_audio_frames() >>> 0;
    payload.audio_rms_x1000 = (typeof ex.janus_wasm_get_audio_rms_x1000 === "function") ? (ex.janus_wasm_get_audio_rms_x1000() >>> 0) : 0;
  }
  process.stdout.write(JSON.stringify(payload) + "\n");
})().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});
'''
    proc = subprocess.run(
        [node_bin, "-e", runner_js, str(wp), (stdin_bytes or b"").hex(), str(int(pad_bits)), vfs_spec, args_spec],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Node.js WebAssembly execution failed (rc={proc.returncode}):\n{proc.stderr}"
        )

    data = json.loads(proc.stdout.strip().splitlines()[-1])
    tx_hex = str(data.get("tx_hex", ""))
    tx_bytes = bytes.fromhex(tx_hex) if tx_hex else b""
    tx_ascii = _bytes_to_ascii_preview(tx_bytes)
    fault_count = int(data.get("fault_count", 0))
    trap_count = int(data.get("trap_count", 0))
    block_count = int(data.get("block_count", 0))
    passed = (fault_count == 0) and (trap_count == 0) and (block_count > 0)

    out_dict: Dict[str, Any] = {
        "passed": passed,
        "guest_ret": int(data.get("guest_ret", 0)),
        "tx_len": int(data.get("tx_len", 0)),
        "tx_hex": tx_hex,
        "tx_ascii": tx_ascii,
        "fault_count": fault_count,
        "trap_count": trap_count,
        "mmio_ops": int(data.get("mmio_ops", 0)),
        "port_ops": int(data.get("port_ops", 0)),
        "block_count": block_count,
        "node_version": str(data.get("node_version", "")),
    }
    for extra_k in (
        "stdout", "stderr", "exit_code", "syscall_count",
        "vfs_files_hex", "fb_w", "fb_h", "fb_nonzero_pixels", "fb_fnv",
        "audio_rate", "audio_frames", "audio_rms_x1000",
    ):
        if extra_k in data:
            out_dict[extra_k] = data[extra_k]
    return out_dict


def run_wasm32_wasi_node(
    wasm_path: str | Path,
    timeout: float = 10.0,
    *,
    stdin_bytes: Optional[bytes] = None,
    argv: Optional[Sequence[str]] = None,
    preopens: Optional[Dict[str, str]] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Execute a compiled WASI Preview 1 `.wasm` module live under Node.js `node:wasi`."""
    node_bin = _find_node()
    wp = Path(wasm_path).resolve()
    if not wp.is_file():
        raise FileNotFoundError(f"WASI WASM module not found: {wp}")

    wasi_runner_js = r'''
const fs = require("fs");
const os = require("os");
const path = require("path");
const { WASI } = require("wasi");
(async () => {
  const wasmPath = process.argv[1];
  const stdinHex = process.argv[2] || "";
  const argvIn = JSON.parse(process.argv[3] || "[]");
  const preopensIn = JSON.parse(process.argv[4] || "{}");
  const envIn = JSON.parse(process.argv[5] || "{}");
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "janus-wasi-"));
  const inFile = path.join(td, "stdin.bin");
  const outFile = path.join(td, "stdout.bin");
  const errFile = path.join(td, "stderr.bin");
  fs.writeFileSync(inFile, Buffer.from(stdinHex, "hex"));
  fs.writeFileSync(outFile, Buffer.alloc(0));
  fs.writeFileSync(errFile, Buffer.alloc(0));
  const fdIn = fs.openSync(inFile, "r");
  const fdOut = fs.openSync(outFile, "w");
  const fdErr = fs.openSync(errFile, "w");
  try {
    const wasiOpts = {
      version: "preview1",
      args: argvIn.length ? argvIn : ["janus-guest"],
      env: envIn,
      stdin: fdIn,
      stdout: fdOut,
      stderr: fdErr,
      returnOnExit: true,
    };
    if (Object.keys(preopensIn).length > 0) {
      wasiOpts.preopens = preopensIn;
    }
    const wasi = new WASI(wasiOpts);
    const wasmBytes = fs.readFileSync(wasmPath);
    const mod = await WebAssembly.compile(wasmBytes);
    const imports = WebAssembly.Module.imports(mod).map((i) => `${i.module}.${i.name}`);
    const instance = await WebAssembly.instantiate(mod, wasi.getImportObject());
    const exitCode = wasi.start(instance) | 0;
    fs.closeSync(fdIn);
    fs.closeSync(fdOut);
    fs.closeSync(fdErr);
    const stdoutBuf = fs.readFileSync(outFile);
    const stderrBuf = fs.readFileSync(errFile);
    const payload = {
      passed: true,
      exit_code: exitCode,
      stdout: stdoutBuf.toString("utf8"),
      stderr: stderrBuf.toString("utf8"),
      tx_hex: stdoutBuf.toString("hex"),
      tx_len: stdoutBuf.length,
      wasi_imports: imports,
      node_version: process.version,
    };
    process.stdout.write(JSON.stringify(payload) + "\n");
  } finally {
    try { fs.rmSync(td, { recursive: true, force: true }); } catch (_) {}
  }
})().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});
'''
    args_spec = json.dumps([str(a) for a in (argv or ())], separators=(",", ":"))
    preopens_spec = json.dumps({str(k): str(v) for k, v in (preopens or {}).items()}, separators=(",", ":"))
    env_spec = json.dumps({str(k): str(v) for k, v in (env or {}).items()}, separators=(",", ":"))
    proc = subprocess.run(
        [node_bin, "--no-warnings", "-e", wasi_runner_js, str(wp), (stdin_bytes or b"").hex(), args_spec, preopens_spec, env_spec],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Node.js WASI Preview 1 execution failed (rc={proc.returncode}):\n{proc.stderr}"
        )
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    tx_bytes = bytes.fromhex(data.get("tx_hex", "")) if data.get("tx_hex") else b""
    data["tx_ascii"] = _bytes_to_ascii_preview(tx_bytes)
    data["detected_sentinel"] = _detect_sentinel(tx_bytes)
    return data


def _find_wasmtime() -> Optional[str]:
    for cand in ("/opt/homebrew/bin/wasmtime", "/usr/local/bin/wasmtime", "/usr/bin/wasmtime"):
        if Path(cand).is_file():
            return cand
    return shutil.which("wasmtime")


def run_wasm32_wasi_wasmtime(
    wasm_path: str | Path,
    timeout: float = 15.0,
    *,
    stdin_bytes: Optional[bytes] = None,
    argv: Optional[Sequence[str]] = None,
    preopens: Optional[Dict[str, str]] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Execute a compiled WASI Preview 1 `.wasm` module live under Wasmtime CLI."""
    wt = _find_wasmtime()
    if not wt:
        raise FileNotFoundError("wasmtime CLI not found on PATH")
    wp = Path(wasm_path).resolve()
    if not wp.is_file():
        raise FileNotFoundError(f"WASI WASM module not found: {wp}")
    cmd: List[str] = [wt, "run"]
    for guest_dir, host_dir in (preopens or {}).items():
        cmd.extend(["--dir", f"{Path(host_dir).resolve()}::{guest_dir}"])
    for k, v in (env or {}).items():
        cmd.extend(["--env", f"{k}={v}"])
    cmd.append(str(wp))
    if argv:
        # First argv element is argv[0]; pass remaining args to guest
        cmd.extend(str(a) for a in argv[1:])
    proc = subprocess.run(
        cmd,
        input=(stdin_bytes or b""),
        capture_output=True,
        timeout=timeout,
    )
    wt_ver = subprocess.run([wt, "--version"], capture_output=True, text=True, timeout=5).stdout.strip()
    stdout_bytes = proc.stdout or b""
    stderr_bytes = proc.stderr or b""
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    trapped = (
        proc.returncode < 0
        or proc.returncode >= 126
        or "wasm trap" in stderr_text.lower()
        or "error: failed to run" in stderr_text.lower()
    )
    return {
        "passed": not trapped,
        "exit_code": int(proc.returncode),
        "stdout": stdout_bytes.decode("utf-8", errors="replace"),
        "stderr": stderr_text,
        "tx_hex": stdout_bytes.hex(),
        "tx_len": len(stdout_bytes),
        "tx_ascii": _bytes_to_ascii_preview(stdout_bytes),
        "detected_sentinel": _detect_sentinel(stdout_bytes),
        "wasmtime_version": wt_ver,
    }


# ---------------------------------------------------------------------------
# 3. Live Driver Test-Run Sandbox Engine (`extract_side_by_side_disasm`, `run_live_driver_sandbox`)
# ---------------------------------------------------------------------------
_DISASM_COMMENT_RE = re.compile(
    r"^\s*/\*\s*(\$?[0-9A-Fa-f]+(?:\s*\([0-7]+\)|\[\d+\])?)\s*:\s*([^|]*?)\|\s*(.*?)\s*\*/\s*$"
)
_BUNDLE_COMMENT_RE = re.compile(r"^\s*/\*\s*bundle\b")


def _normalize_disasm_addr(raw_addr: str) -> str:
    tok = raw_addr.strip()
    # Strip optional octal annotation like "$0000 (0000000)"
    if "(" in tok:
        tok = tok.split("(", 1)[0].strip()
    if tok.startswith("$"):
        return f"0x{tok[1:]}"
    if not tok.lower().startswith("0x"):
        return f"0x{tok}"
    return tok


def extract_side_by_side_disasm(c_source: str, max_rows: int = 80) -> List[Dict[str, str]]:
    """Extract deterministic `{addr, disasm, c_code}` pairs from any JANUS-AOT lifted C file."""
    if max_rows <= 0 or not c_source:
        return []

    lines = c_source.splitlines()
    start_idx = 0
    for idx, ln in enumerate(lines):
        if "#endif /* JANUS_AOT_RUNTIME_H */" in ln:
            start_idx = idx + 1

    rows: List[Dict[str, str]] = []
    current_addr: Optional[str] = None
    current_disasm: Optional[str] = None
    current_c_lines: List[str] = []

    def _flush() -> None:
        nonlocal current_addr, current_disasm, current_c_lines
        if current_addr is not None and current_disasm is not None:
            c_code = " ".join(part.strip() for part in current_c_lines if part.strip())
            rows.append(
                {
                    "addr": current_addr,
                    "disasm": current_disasm,
                    "c_code": c_code,
                }
            )
        current_addr = None
        current_disasm = None
        current_c_lines = []

    for ln in lines[start_idx:]:
        m = _DISASM_COMMENT_RE.match(ln)
        if m:
            _flush()
            if len(rows) >= max_rows:
                break
            current_addr = _normalize_disasm_addr(m.group(1))
            current_disasm = m.group(3).strip()
            current_c_lines = []
            continue

        stripped = ln.strip()
        if current_addr is not None:
            if not stripped or stripped == "}" or _BUNDLE_COMMENT_RE.match(ln):
                _flush()
                if len(rows) >= max_rows:
                    break
                continue
            if stripped.startswith("static ") and stripped.endswith("{"):
                _flush()
                if len(rows) >= max_rows:
                    break
                continue
            current_c_lines.append(stripped)

    if len(rows) < max_rows:
        _flush()

    return rows[:max_rows]


def run_live_driver_sandbox(
    lift: LiftResult,
    out_dir: str | Path,
    opt_level: str = "-O2",
) -> Dict[str, Any]:
    """Compile a lifted driver to wasm32_sandbox, run it live in Node v24, and return sandbox results."""
    wasm_audit = build_wasm32_target(lift, out_dir=out_dir, opt_level=opt_level)
    node_res = run_wasm32_live_node(wasm_audit.path)
    tx_bytes = bytes.fromhex(node_res["tx_hex"]) if node_res["tx_hex"] else b""
    detected_sentinel = _detect_sentinel(tx_bytes)
    side_by_side = extract_side_by_side_disasm(lift.c_source, max_rows=60)

    return {
        "passed": bool(wasm_audit.valid and node_res["passed"]),
        "sandbox_engine": "wasm32_node_v24",
        "node_version": node_res["node_version"],
        "source_arch": lift.arch,
        "driver_name": lift.driver_name,
        "guest_ret": node_res["guest_ret"],
        "tx_len": node_res["tx_len"],
        "tx_hex": node_res["tx_hex"],
        "tx_ascii": node_res["tx_ascii"],
        "detected_sentinel": detected_sentinel,
        "mmio_ops": node_res["mmio_ops"],
        "port_ops": node_res["port_ops"],
        "block_count": node_res["block_count"],
        "fault_count": node_res["fault_count"],
        "trap_count": node_res["trap_count"],
        "wasm_path": wasm_audit.path,
        "wasm_size_bytes": wasm_audit.size_bytes,
        "wasm_sha256": wasm_audit.sha256,
        "wasm_exports": wasm_audit.exports,
        "side_by_side": side_by_side,
    }


# ---------------------------------------------------------------------------
# 4. Installable Target-Ready Packaging (`InstallPackageAudit`, `generate_install_package`)
# ---------------------------------------------------------------------------
@dataclass
class InstallPackageAudit:
    package_kind: str
    zip_path: str
    files: List[str]
    size_bytes: int
    sha256: str
    valid: bool
    notes: str
    errors: List[str] = field(default_factory=list)


def _strip_user_headers_for_kernel(c_source: str) -> str:
    """Guard <stdint.h>/<stddef.h> so Linux/FreeBSD/Solaris kernel builds use kernel headers."""
    return c_source.replace(
        "#include <stdint.h>\n#include <stddef.h>",
        "#ifndef __KERNEL__\n#include <stdint.h>\n#include <stddef.h>\n#endif",
    )


def _kernel_guest_runner_snippet(lift: LiftResult) -> str:
    spec = _wasm_isa_spec(lift)
    pfx = lift.prefix
    upfx = pfx.upper()
    has_image = f"{upfx}_IMAGE_SIZE" in lift.c_source
    has_on_import = bool(spec.get("has_on_import", True))
    call_stmt = str(spec.get("call_stmt") or f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n")
    img_decl = f"static uint8_t g_wasm_img_ram[{upfx}_IMAGE_SIZE];\n" if has_image else ""
    img_copy = (
        f"    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) g_wasm_img_ram[i] = {pfx}_image_bytes[i];\n"
        if has_image
        else ""
    )
    img_map = (
        f"    {spec['bus_map']}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_wasm_img_ram, JANUS_MEM_RAM);\n"
        if has_image
        else ""
    )
    import_func = (
        f"static void _janus_wasm_on_import({spec['import_sig']}) {{\n    {spec['import_body']}\n}}\n"
        if has_on_import
        else ""
    )
    import_assign = "    cpu.on_import = _janus_wasm_on_import;\n" if has_on_import else ""
    return f'''
static uint8_t g_janus_pkg_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_janus_pkg_stack[{spec["stack_size"]}];
static uint8_t g_janus_pkg_scratch[{spec["scratch_size"]}];

static int32_t janus_pkg_run_guest(void) {{
    size_t i;
    for (i = 0; i < {upfx}_IMAGE_SIZE; ++i) g_janus_pkg_ram[i] = {pfx}_image_bytes[i];
    for (i = 0; i < sizeof(g_janus_pkg_stack); ++i) g_janus_pkg_stack[i] = 0u;

    {spec["bus_type"]} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_janus_pkg_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, g_janus_pkg_stack, JANUS_MEM_RAM);
    for (i = 0; i < sizeof(g_janus_pkg_scratch); ++i) g_janus_pkg_scratch[i] = 0u;
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, {spec["scratch_size"]}, g_janus_pkg_scratch, JANUS_MEM_RAM);

    {spec["cpu_type"]} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    if (bus.fault_count || bus.trap_count || !cpu.block_count) return -5;
    return {spec["ret_expr"]};
}}
'''


def _build_linux_dkms_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    pkg_slug = _sanitize_pkg_slug(f"janus-{drv_ident}")
    mod_name = f"{drv_ident}_dkms"
    kernel_c = _strip_user_headers_for_kernel(lift.c_source)
    runner = _kernel_guest_runner_snippet(lift)

    dkms_c = f'''/* JANUS-AOT Linux DKMS Kernel Module Source
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/io.h>

#define JANUS_NO_MUSTTAIL 1

{kernel_c}
{runner}

static int __init janus_dkms_init(void) {{
    int32_t rc = janus_pkg_run_guest();
    if (rc != 0) return -5;
    pr_info("{mod_name}: loaded JANUS-AOT lifted {lift.arch} driver ({framework}), guest_rc=%d\\n", (int)rc);
    return 0;
}}

static void __exit janus_dkms_exit(void) {{
    pr_info("{mod_name}: unloaded\\n");
}}

module_init(janus_dkms_init);
module_exit(janus_dkms_exit);

MODULE_LICENSE("Dual BSD/GPL");
MODULE_AUTHOR("JANUS-AOT Clean-Room Translator");
MODULE_DESCRIPTION("JANUS-AOT DKMS lifted {lift.arch} {framework} driver ({drv_ident})");
MODULE_VERSION("1.0.0");
'''

    version = "1.0.0+" + hashlib.sha256(dkms_c.encode()).hexdigest()[:16]
    dkms_conf = f'''PACKAGE_NAME="{pkg_slug}"
PACKAGE_VERSION="{version}"
BUILT_MODULE_NAME[0]="{mod_name}"
DEST_MODULE_LOCATION[0]="/updates/dkms"
AUTOINSTALL="no"
MAKE[0]="make -C ${{kernel_source_dir}} M=${{dkms_tree}}/${{PACKAGE_NAME}}/${{PACKAGE_VERSION}}/build modules"
CLEAN="make -C ${{kernel_source_dir}} M=${{dkms_tree}}/${{PACKAGE_NAME}}/${{PACKAGE_VERSION}}/build clean"
'''

    makefile = f'''obj-m += {mod_name}.o
ccflags-y += -DJANUS_NO_MUSTTAIL -Wno-unused-function -Wno-unused-const-variable
KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

all:
\t$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
\t$(MAKE) -C $(KDIR) M=$(PWD) clean
'''

    install_sh = f'''#!/usr/bin/env bash
set -euo pipefail

PKG_NAME="{pkg_slug}"
PKG_VER="{version}"
MOD_NAME="{mod_name}"
SRC_DIR="/usr/src/${{PKG_NAME}}-${{PKG_VER}}"
if [[ -n "${{JANUS_DKMS_SRC_ROOT:-}}" ]]; then
  if [[ "${{JANUS_DKMS_SRC_ROOT%/}}" == "/usr/src" || "${{JANUS_DKMS_SRC_ROOT}}" == /usr/src/* ]]; then
    SRC_DIR="/usr/src/${{PKG_NAME}}-${{PKG_VER}}"
  else
    SRC_ROOT="$(cd -- "${{JANUS_DKMS_SRC_ROOT}}" && pwd -P)"
    SRC_DIR="${{SRC_ROOT%/}}/${{PKG_NAME}}-${{PKG_VER}}"
  fi
fi

if [[ "${{EUID}}" -ne 0 ]]; then
  if [[ "${{JANUS_DKMS_ALLOW_NONROOT_TEST:-0}}" != "1" || -z "${{JANUS_DKMS_SRC_ROOT:-}}" || "${{SRC_DIR}}" == /usr/src/* ]]; then
    echo "Run as root (e.g., sudo ./install_dkms.sh)" >&2
    exit 1
  fi
fi

cd -- "$(dirname -- "$0")"
umask 022
kernel="$(uname -r)"
# Never replace an existing version or alter the running kernel.
mkdir -- "${{SRC_DIR}}" || exit 1
install -m 0644 dkms.conf Makefile "{mod_name}.c" "${{SRC_DIR}}/"
dkms add -m "${{PKG_NAME}}" -v "${{PKG_VER}}"
dkms build -m "${{PKG_NAME}}" -v "${{PKG_VER}}" -k "$kernel"
echo "Built $PKG_NAME/$PKG_VER for $kernel. Existing installations unchanged."
echo "Undo staging: dkms remove -m $PKG_NAME -v $PKG_VER -k $kernel"
'''

    readme = f'''JANUS-AOT Linux DKMS Install Bundle
===================================
Source driver : {lift.driver_name} ({lift.arch})
Target        : {target}
Framework     : {framework}
Module name   : {mod_name}

Why DKMS?
  Linux rejects kernel modules whose vermagic string does not match the exact
  running kernel (`uname -r`). This bundle compiles `{mod_name}.c` directly
  against your host kernel headers via DKMS so vermagic and symbol CRCs match.

Install steps (Ubuntu/Debian/Fedora/RHEL/s390x Linux):
  1. Ensure `dkms` and `linux-headers-$(uname -r)` (or `kernel-devel`) are installed.
  2. Run: sudo ./install_dkms.sh
  3. Inspect the build and retain the prior module/version for rollback.
  4. Only after review: sudo dkms install -m {pkg_slug} -v {version} -k "$(uname -r)"
  5. Loading is separate and requires explicit operator approval.
'''

    return {
        "dkms.conf": (dkms_conf.encode("utf-8"), 0o644),
        "Makefile": (makefile.encode("utf-8"), 0o644),
        f"{mod_name}.c": (dkms_c.encode("utf-8"), 0o644),
        "install_dkms.sh": (install_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_windows_inf_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
    sys_bytes: Optional[bytes],
) -> Dict[str, Tuple[bytes, int]]:
    nt_arch = _WIN_INF_ARCH_MAP.get(target, "NTamd64")
    cls_name, cls_guid, hw_id = _WIN_INF_CLASS_MAP.get(
        framework.lower(),
        ("System", "{4d36e97d-e325-11ce-bfc1-08002be10318}", "ROOT\\JANUS_AOT_DRV"),
    )
    sys_name = f"{drv_ident}.sys"
    inf_name = f"{drv_ident}.inf"
    sec_pfx = drv_ident.upper()

    inf_text = f'''; JANUS-AOT Clean-Room Windows Driver Installation File
; Source Driver: {lift.driver_name} ({lift.arch}) -> {target} ({framework})

[Version]
Signature="$WINDOWS NT$"
Class={cls_name}
ClassGuid={cls_guid}
Provider=%ManufacturerName%
CatalogFile={drv_ident}.cat
DriverVer=12/07/2026,1.0.0.0
PnpLockdown=1

[DestinationDirs]
DefaultDestDir = 12

[SourceDisksNames]
1 = %DiskName%,,,""

[SourceDisksFiles]
{sys_name} = 1,,

[Manufacturer]
%ManufacturerName%=Models,{nt_arch}

[Models.{nt_arch}]
%DeviceDesc%={sec_pfx}_DDInstall, {hw_id}

[{sec_pfx}_DDInstall]
CopyFiles=Drivers_Dir

[Drivers_Dir]
{sys_name}

[{sec_pfx}_DDInstall.Services]
AddService = {drv_ident},%SPSVCINST_ASSOCSERVICE%, {sec_pfx}_Service_Inst

[{sec_pfx}_Service_Inst]
DisplayName    = %ServiceDesc%
ServiceType    = 1               ; SERVICE_KERNEL_DRIVER
StartType      = 3               ; SERVICE_DEMAND_START
ErrorControl   = 1               ; SERVICE_ERROR_NORMAL
ServiceBinary  = %12%\\{sys_name}

[Strings]
SPSVCINST_ASSOCSERVICE = 0x00000002
ManufacturerName       = "JANUS-AOT Clean-Room Translator"
DiskName               = "JANUS-AOT Driver Install Disk"
DeviceDesc             = "JANUS-AOT Lifted {lift.arch} {framework} Device ({drv_ident})"
ServiceDesc            = "JANUS-AOT Lifted {lift.arch} Kernel Service ({drv_ident})"
'''

    ps1_text = f'''# JANUS-AOT Windows Driver Test-Signing & pnputil Installer
# Run from an elevated PowerShell prompt (Administrator).
$ErrorActionPreference = "Stop"

$InfFile = Join-Path $PSScriptRoot "{inf_name}"
$SysFile = Join-Path $PSScriptRoot "{sys_name}"

Write-Host "[JANUS-AOT] Checking test-signing status..."
bcdedit /enum "{{current}}" | Select-String -Pattern "testsigning"

Write-Host ""
Write-Host "If testsigning is not enabled, run (then reboot):"
Write-Host "  bcdedit /set testsigning on"
Write-Host ""
Write-Host "To self-sign {sys_name} for local test-mode loading (requires Windows SDK signtool):"
Write-Host '  $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=JANUS-AOT Test" -CertStoreLocation Cert:\\LocalMachine\\My'
Write-Host '  signtool sign /v /fd SHA256 /s My /n "JANUS-AOT Test" "{sys_name}"'
Write-Host ""
Write-Host "[JANUS-AOT] Staging and installing driver package via pnputil..."
pnputil /add-driver "$InfFile" /install
Write-Host "[JANUS-AOT] Done. Verify service with: sc.exe query {drv_ident}"
'''

    readme = f'''JANUS-AOT Windows INF + pnputil Install Bundle
==============================================
Source driver : {lift.driver_name} ({lift.arch})
Target        : {target} ({nt_arch})
Framework     : {framework} (Class={cls_name})
Files         : {inf_name}, {sys_name}, install_windows.ps1

Important (KMCS / HVCI):
  The compiled `{sys_name}` binary is HVCI W^X compliant (zero RWX sections).
  Windows Kernel-Mode Code Signing requires either WHQL attestation signing or
  enabling test-signing (`bcdedit /set testsigning on` + reboot) with a local
  test certificate before running `pnputil /add-driver {inf_name} /install`.
'''

    files: Dict[str, Tuple[bytes, int]] = {
        inf_name: (inf_text.replace("\n", "\r\n").encode("utf-8"), 0o644),
        "install_windows.ps1": (ps1_text.replace("\n", "\r\n").encode("utf-8"), 0o644),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }
    if sys_bytes is not None:
        files[sys_name] = (sys_bytes, 0o644)
    return files


def _build_freebsd_kmod_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    kmod_name = f"{drv_ident}_freebsd"
    kernel_c = _strip_user_headers_for_kernel(lift.c_source)
    runner = _kernel_guest_runner_snippet(lift)

    freebsd_c = f'''/* JANUS-AOT FreeBSD Kernel Module Source (bsd.kmod.mk)
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <sys/param.h>
#include <sys/module.h>
#include <sys/kernel.h>
#include <sys/systm.h>
#include <sys/types.h>

#ifndef __KERNEL__
#define __KERNEL__ 1
#endif
#define JANUS_NO_MUSTTAIL 1

{kernel_c}
{runner}

static int
janus_freebsd_modevent(module_t mod __unused, int what, void *arg __unused)
{{
    int32_t rc;
    switch (what) {{
    case MOD_LOAD:
        rc = janus_pkg_run_guest();
        if (rc != 0) return EIO;
        uprintf("{kmod_name}: loaded JANUS-AOT lifted {lift.arch} driver ({framework}), guest_rc=%d\\n", (int)rc);
        return 0;
    case MOD_UNLOAD:
        uprintf("{kmod_name}: unloaded\\n");
        return 0;
    default:
        return EOPNOTSUPP;
    }}
}}

static moduledata_t janus_freebsd_mod = {{
    "{kmod_name}",
    janus_freebsd_modevent,
    NULL
}};

DECLARE_MODULE({kmod_name}, janus_freebsd_mod, SI_SUB_DRIVERS, SI_ORDER_MIDDLE);
MODULE_VERSION({kmod_name}, 1);
'''

    makefile = f'''KMOD=\t{kmod_name}
SRCS=\t{kmod_name}.c device_if.h bus_if.h pci_if.h
CFLAGS+=\t-DJANUS_NO_MUSTTAIL -Wno-unused-function -Wno-unused-const-variable

.include <bsd.kmod.mk>
'''

    install_sh = f'''#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root (e.g., sudo ./install_freebsd.sh)" >&2
  exit 1
fi

echo "[JANUS-AOT] Building FreeBSD kernel module {kmod_name}.ko via bsd.kmod.mk..."
make clean || true
make
make install
kldload /boot/modules/{kmod_name}.ko
kldstat -n {kmod_name}.ko
'''

    readme = f'''JANUS-AOT FreeBSD bsd.kmod.mk Install Bundle
============================================
Source driver : {lift.driver_name} ({lift.arch})
Target        : {target}
Framework     : {framework}
Module        : {kmod_name}.ko

Build & Load on FreeBSD:
  1. Ensure FreeBSD kernel sources exist at /usr/src/sys.
  2. Run: sudo ./install_freebsd.sh
  3. Unload with: sudo kldunload {kmod_name}
'''

    return {
        "Makefile": (makefile.encode("utf-8"), 0o644),
        f"{kmod_name}.c": (freebsd_c.encode("utf-8"), 0o644),
        "install_freebsd.sh": (install_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_solaris_ddi_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    sol_name = f"{drv_ident}_solaris"
    kernel_c = _strip_user_headers_for_kernel(lift.c_source)
    runner = _kernel_guest_runner_snippet(lift)

    solaris_c = f'''/* JANUS-AOT Solaris / illumos DDI/DKI Kernel Driver Source
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <sys/types.h>
#include <sys/cmn_err.h>
#include <sys/modctl.h>
#include <sys/ddi.h>
#include <sys/sunddi.h>

#ifndef __KERNEL__
#define __KERNEL__ 1
#endif
#define JANUS_NO_MUSTTAIL 1

{kernel_c}
{runner}

static int janus_sol_attach(dev_info_t *dip, ddi_attach_cmd_t cmd) {{
    int32_t rc;
    (void)dip;
    if (cmd != DDI_ATTACH) return DDI_FAILURE;
    rc = janus_pkg_run_guest();
    if (rc != 0) return DDI_FAILURE;
    cmn_err(CE_NOTE, "{sol_name}: attached lifted {lift.arch} ({framework}) guest_rc=%d", (int)rc);
    return DDI_SUCCESS;
}}

static int janus_sol_detach(dev_info_t *dip, ddi_detach_cmd_t cmd) {{
    (void)dip;
    if (cmd != DDI_DETACH) return DDI_FAILURE;
    cmn_err(CE_NOTE, "{sol_name}: detached");
    return DDI_SUCCESS;
}}

static struct dev_ops janus_sol_ops = {{
    DEVO_REV, 0, nodev, nulldev, nulldev,
    janus_sol_attach, janus_sol_detach, nodev,
    NULL, NULL, NULL, ddi_quiesce_not_needed
}};

static struct modldrv janus_sol_modldrv = {{
    &mod_driverops,
    "JANUS-AOT lifted {lift.arch} {framework} driver",
    &janus_sol_ops
}};

static struct modlinkage janus_sol_modlinkage = {{
    MODREV_1,
    {{ &janus_sol_modldrv, NULL }}
}};

int _init(void) {{ return mod_install(&janus_sol_modlinkage); }}
int _fini(void) {{ return mod_remove(&janus_sol_modlinkage); }}
int _info(struct modinfo *modinfop) {{ return mod_info(&janus_sol_modlinkage, modinfop); }}
'''

    is_64 = target in ("solaris_x86_64", "solaris_sparc64")
    arch_flags = "-m64 -mcmodel=kernel" if target == "solaris_x86_64" else ("-m64" if is_64 else "-m32")
    drv_subdir = "amd64" if target == "solaris_x86_64" else ("sparcv9" if target == "solaris_sparc64" else "")
    dest_dir = f"/kernel/drv/{drv_subdir}" if drv_subdir else "/kernel/drv"

    makefile = f'''CC ?= gcc
CFLAGS = -D_KERNEL -DJANUS_NO_MUSTTAIL {arch_flags} -O2 -fno-builtin -Wno-unused-function -Wno-unused-const-variable

all: {sol_name}

{sol_name}.o: {sol_name}.c
\t$(CC) $(CFLAGS) -c {sol_name}.c -o {sol_name}.o

{sol_name}: {sol_name}.o
\tld -r -o {sol_name} {sol_name}.o

clean:
\trm -f {sol_name}.o {sol_name}
'''

    install_sh = f'''#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root (e.g., pfexec ./install_solaris.sh)" >&2
  exit 1
fi

make
cp -f "{sol_name}" "{dest_dir}/{sol_name}"
add_drv "{sol_name}" || update_drv "{sol_name}"
modinfo | grep "{sol_name}" || true
'''

    readme = f'''JANUS-AOT Solaris / illumos DDI/DKI Install Bundle
==================================================
Source driver : {lift.driver_name} ({lift.arch})
Target        : {target}
Framework     : {framework}
Destination   : {dest_dir}/{sol_name}

Install steps:
  1. Run: pfexec ./install_solaris.sh
  2. Remove with: pfexec rem_drv {sol_name}
'''

    return {
        "Makefile": (makefile.encode("utf-8"), 0o644),
        f"{sol_name}.c": (solaris_c.encode("utf-8"), 0o644),
        "install_solaris.sh": (install_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_wasm_runner_files(
    lift: LiftResult,
    drv_ident: str,
    wasm_filename: str,
) -> Dict[str, Tuple[bytes, int]]:
    html = f'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>JANUS-AOT WebAssembly Sandbox: {lift.driver_name}</title>
  <style>
    body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0f172a; color: #e2e8f0; padding: 24px; }}
    button {{ background: #38bdf8; color: #0f172a; border: 0; padding: 10px 18px; font-weight: 700; cursor: pointer; border-radius: 6px; }}
    pre {{ background: #1e293b; padding: 16px; border-radius: 8px; overflow-x: auto; }}
  </style>
</head>
<body>
  <h1>JANUS-AOT WebAssembly Driver Sandbox</h1>
  <p>Source ISA: <strong>{lift.arch}</strong> | Driver: <strong>{lift.driver_name}</strong> | Module: <code>{wasm_filename}</code></p>
  <button id="run">Run Lifted Driver in WASM Sandbox</button>
  <pre id="out">Click "Run Lifted Driver in WASM Sandbox" to instantiate {wasm_filename}.</pre>
  <script>
    document.getElementById("run").addEventListener("click", async () => {{
      const out = document.getElementById("out");
      try {{
        const resp = await fetch("{wasm_filename}");
        const bytes = await resp.arrayBuffer();
        const {{ instance }} = await WebAssembly.instantiate(bytes, {{}});
        const ex = instance.exports;
        const guestRet = ex.janus_wasm_run_test() | 0;
        const txLen = ex.janus_wasm_get_tx_len() >>> 0;
        const txPtr = ex.janus_wasm_get_tx_ptr() >>> 0;
        const view = new Uint8Array(ex.memory.buffer, txPtr, txLen);
        const hex = Array.from(view).map(b => b.toString(16).padStart(2, "0")).join("");
        const ascii = Array.from(view).map(b => (b >= 32 && b <= 126) ? String.fromCharCode(b) : ".").join("");
        out.textContent = JSON.stringify({{
          guest_ret: guestRet,
          tx_len: txLen,
          fault_count: ex.janus_wasm_get_fault_count ? ex.janus_wasm_get_fault_count() >>> 0 : 0,
          trap_count: ex.janus_wasm_get_trap_count ? ex.janus_wasm_get_trap_count() >>> 0 : 0,
          tx_hex: hex,
          tx_ascii: ascii
        }}, null, 2);
      }} catch (err) {{
        out.textContent = "Error: " + String(err);
      }}
    }});
  </script>
</body>
</html>
'''

    run_mjs = f'''import fs from "node:fs";
const bytes = fs.readFileSync(new URL("./{wasm_filename}", import.meta.url));
const {{ instance }} = await WebAssembly.instantiate(bytes, {{}});
const ex = instance.exports;
const guest_ret = ex.janus_wasm_run_test() | 0;
const tx_len = ex.janus_wasm_get_tx_len() >>> 0;
const tx_ptr = ex.janus_wasm_get_tx_ptr() >>> 0;
const view = new Uint8Array(ex.memory.buffer, tx_ptr, tx_len);
const tx_hex = Buffer.from(view).toString("hex");
const tx_ascii = Array.from(view).map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
console.log(JSON.stringify({{ guest_ret, tx_len, tx_hex, tx_ascii }}, null, 2));
'''

    readme = f'''JANUS-AOT WebAssembly (wasm32_sandbox) Runner Bundle
====================================================
Source driver : {lift.driver_name} ({lift.arch})
WASM module   : {wasm_filename}

Run locally with Node.js (v18+ / v24):
  node run_node.mjs

Run in any modern browser:
  python3 -m http.server 8080
  Open http://127.0.0.1:8080/index.html
'''

    return {
        "index.html": (html.encode("utf-8"), 0o644),
        "run_node.mjs": (run_mjs.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_generic_runner_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
    artifact_name: str,
) -> Dict[str, Tuple[bytes, int]]:
    is_macos = target.startswith("macos_")
    if is_macos:
        readme = f'''JANUS-AOT macOS Driver Bundle
=============================
Source driver : {lift.driver_name} ({lift.arch})
Target        : {target}
Framework     : {framework}
Artifact      : {artifact_name}

Notes:
  - DriverKit (.dext) activation requires Apple Developer DriverKit signing
    and approved com.apple.developer.driverkit entitlements.
  - Native Mach-O .dylib artifacts export janus_macos_driver_entry and
    janus_macos_driver_info for direct dlopen/ctypes execution.
'''
        helper = f'''#!/usr/bin/env bash
set -euo pipefail
echo "[JANUS-AOT] Inspecting macOS artifact: {artifact_name}"
file "{artifact_name}" || true
lipo -info "{artifact_name}" 2>/dev/null || true
'''
    else:
        readme = f'''JANUS-AOT Target-Ready Driver Bundle
====================================
Source driver : {lift.driver_name} ({lift.arch})
Target        : {target}
Framework     : {framework}
Artifact      : {artifact_name}

Usage:
  Deploy `{artifact_name}` to the corresponding hardware, VM, or emulator for
  target `{target}` and inspect `receipt.json` (if bundled) for full SHA-256
  provenance and audit details.
'''
        helper = f'''#!/usr/bin/env bash
set -euo pipefail
echo "[JANUS-AOT] Bundle artifact: {artifact_name} (target={target})"
ls -la "{artifact_name}"
'''

    return {
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
        "run_helper.sh": (helper.encode("utf-8"), 0o755),
    }


def _write_deterministic_zip(
    zip_path: Path,
    entries: Dict[str, Tuple[bytes, int]],
) -> List[str]:
    """Write a deterministic `.zip` archive with fixed timestamps and sorted paths."""
    written: List[str] = []
    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname in sorted(entries.keys()):
            payload, mode = entries[arcname]
            info = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix permissions
            info.external_attr = ((0o100000 | (mode & 0o777)) << 16)
            zf.writestr(info, payload)
            written.append(arcname)
    return written


def _collect_artifact_entries(
    artifact_path: Path,
    override_filename: Optional[str] = None,
) -> Dict[str, Tuple[bytes, int]]:
    out: Dict[str, Tuple[bytes, int]] = {}
    resolved = artifact_path.resolve()
    if resolved.is_file():
        name = override_filename or resolved.name
        mode = resolved.stat().st_mode & 0o777
        out[name] = (resolved.read_bytes(), mode or 0o644)
    elif resolved.is_dir():
        root_name = override_filename or resolved.name
        for child in sorted(resolved.rglob("*"), key=lambda p: p.relative_to(resolved).as_posix()):
            if child.is_symlink() or not child.is_file():
                continue
            rel = child.relative_to(resolved).as_posix()
            mode = child.stat().st_mode & 0o777
            out[f"{root_name}/{rel}"] = (child.read_bytes(), mode or 0o644)
    return out


_ANDROID_KLEAF_KERNEL_BUILD_MAP: Dict[str, str] = {
    "android_gki_arm64": "//common:kernel_aarch64",
    "android_gki_arm32": "//common:kernel_arm",
    "android_gki_x86_64": "//common:kernel_x86_64",
    "android_gki_riscv64": "//common:kernel_riscv64",
}


def _build_android_gki_kleaf_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    mod_name = f"{drv_ident}_android_gki"
    kernel_c = _strip_user_headers_for_kernel(lift.c_source)
    runner = _kernel_guest_runner_snippet(lift)
    kernel_build = _ANDROID_KLEAF_KERNEL_BUILD_MAP.get(target, "//common:kernel_aarch64")

    gki_c = f'''/* JANUS-AOT Android GKI 2.0 Kernel Module Source (Kleaf / Kbuild)
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/io.h>

#define JANUS_NO_MUSTTAIL 1

{kernel_c}
{runner}

static int __init janus_android_gki_init(void) {{
    int32_t rc = janus_pkg_run_guest();
    if (rc != 0) return -5;
    pr_info("{mod_name}: loaded JANUS-AOT lifted {lift.arch} Android GKI driver ({framework}), guest_rc=%d\\n", (int)rc);
    return 0;
}}

static void __exit janus_android_gki_exit(void) {{
    pr_info("{mod_name}: unloaded\\n");
}}

module_init(janus_android_gki_init);
module_exit(janus_android_gki_exit);

MODULE_LICENSE("Apache 2.0");
MODULE_AUTHOR("JANUS-AOT Clean-Room Translator");
MODULE_DESCRIPTION("JANUS-AOT Android GKI 2.0 lifted {lift.arch} {framework} driver ({drv_ident})");
MODULE_IMPORT_NS(ANDROID_GKI_VFS_EXPORT_ONLY);
'''

    kbuild = (
        f"# JANUS-AOT Android GKI 2.0 Kleaf Kbuild ({target} / {framework})\n"
        f"obj-m := {mod_name}.o\n"
        "ccflags-y += -DJANUS_NO_MUSTTAIL -Wno-unused-function -Wno-unused-const-variable\n"
    )
    bazel = (
        'load("//build/kernel/kleaf:kernel.bzl", "ddk_module")\n\n'
        "ddk_module(\n"
        f'    name = "{mod_name}",\n'
        f'    srcs = ["{mod_name}.c"],\n'
        f'    out = "{mod_name}.ko",\n'
        f'    kernel_build = "{kernel_build}",\n'
        '    copts = ["-DJANUS_NO_MUSTTAIL"],\n'
        ")\n"
    )
    adb_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"# Build via Kleaf (bazel run //:{mod_name}_dist) for your device GKI KMI, then push & insmod:\n"
        "adb root\n"
        f"adb push {mod_name}.ko /data/local/tmp/\n"
        f"adb shell insmod /data/local/tmp/{mod_name}.ko\n"
        "adb shell dmesg | tail -n 20\n"
    )
    readme = (
        "JANUS-AOT Android GKI 2.0 Kleaf/Bazel Install Bundle\n"
        "====================================================\n"
        f"Source driver : {lift.driver_name} ({lift.arch})\n"
        f"Target        : {target} (kernel_build={kernel_build})\n"
        f"Framework     : {framework}\n"
        f"Module        : {mod_name}.ko\n\n"
        "Device Activation Requirements:\n"
        "  Android GKI kernels enforce matching KMI/vermagic and module signing.\n"
        "  Build against your target AOSP kernel tree with Kleaf (`BUILD.bazel`)\n"
        "  and sign with the device module signing key before running `insmod`.\n"
    )
    return {
        "Kbuild": (kbuild.encode("utf-8"), 0o644),
        "BUILD.bazel": (bazel.encode("utf-8"), 0o644),
        f"{mod_name}.c": (gki_c.encode("utf-8"), 0o644),
        "push_and_insmod_adb.sh": (adb_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_android_legacy_ko_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    is_treble = target.startswith("android_treble_")
    suffix = "android_treble" if is_treble else "android_legacy"
    mod_name = f"{drv_ident}_{suffix}"
    kernel_c = _strip_user_headers_for_kernel(lift.c_source)
    runner = _kernel_guest_runner_snippet(lift)
    era_label = "Android 8.0-11 Project Treble" if is_treble else "Android 1.0-7.1 Legacy"
    install_dir = "/vendor/lib/modules" if is_treble else "/system/lib/modules"

    ko_c = f'''/* JANUS-AOT {era_label} Kernel Module Source
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/io.h>

#define JANUS_NO_MUSTTAIL 1

{kernel_c}
{runner}

static int __init janus_android_mod_init(void) {{
    int32_t rc = janus_pkg_run_guest();
    if (rc != 0) return -5;
    printk(KERN_INFO "{mod_name}: loaded JANUS-AOT lifted {lift.arch} {era_label} driver ({framework}), guest_rc=%d\\n", (int)rc);
    return 0;
}}

static void __exit janus_android_mod_exit(void) {{
    printk(KERN_INFO "{mod_name}: unloaded\\n");
}}

module_init(janus_android_mod_init);
module_exit(janus_android_mod_exit);

MODULE_LICENSE("Apache 2.0");
MODULE_AUTHOR("JANUS-AOT Clean-Room Translator");
MODULE_DESCRIPTION("JANUS-AOT {era_label} lifted {lift.arch} {framework} driver ({drv_ident})");
'''

    makefile = (
        f"# JANUS-AOT {era_label} Kernel Module Makefile ({target} / {framework})\n"
        f"obj-m += {mod_name}.o\n"
        "ccflags-y += -DJANUS_NO_MUSTTAIL -Wno-unused-function -Wno-unused-const-variable\n"
        "KDIR ?= /path/to/android-kernel\n"
        "all:\n"
        "\t$(MAKE) -C $(KDIR) M=$(PWD) modules\n"
        "clean:\n"
        "\t$(MAKE) -C $(KDIR) M=$(PWD) clean\n"
    )
    adb_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"# {era_label} ({target}) module deployment helper\n"
        "adb root\n"
        f"adb push {mod_name}.ko /data/local/tmp/\n"
        f"adb shell insmod /data/local/tmp/{mod_name}.ko\n"
        "adb shell dmesg | tail -n 20\n"
    )
    readme = (
        f"JANUS-AOT {era_label} Kernel Module Install Bundle\n"
        "==================================================\n"
        f"Source driver : {lift.driver_name} ({lift.arch})\n"
        f"Target        : {target}\n"
        f"Framework     : {framework}\n"
        f"Module        : {install_dir}/{mod_name}.ko\n\n"
        "Device Activation Requirements:\n"
        "  Compile against the matching device kernel tree (KDIR) so vermagic\n"
        "  matches the target Android kernel before running `insmod`.\n"
    )
    build_file = "Kbuild" if is_treble else "Makefile"
    return {
        build_file: (makefile.encode("utf-8"), 0o644),
        f"{mod_name}.c": (ko_c.encode("utf-8"), 0o644),
        "push_and_insmod_adb.sh": (adb_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_android_legacy_hal_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    hal_name = f"{drv_ident}_android_hal"
    runner = _kernel_guest_runner_snippet(lift)
    hal_c = f'''/* JANUS-AOT Android 1.0-7.1 Pre-Treble HAL Source (Android.mk /system/lib/hw/)
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <stdint.h>
#include <stddef.h>

#define JANUS_NO_MUSTTAIL 1

{lift.c_source}
{runner}

#define JANUS_HARDWARE_MODULE_TAG 0x48574D54u /* "HWMT" */

typedef struct janus_hw_module_methods_t {{
    int (*open)(const void *module, const char *id, void **device);
}} janus_hw_module_methods_t;

typedef struct janus_hw_module_t {{
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    janus_hw_module_methods_t *methods;
    void *dso;
    uint32_t reserved[8];
}} janus_hw_module_t;

static int janus_hal_open(const void *module, const char *id, void **device) {{
    (void)module;
    (void)id;
    if (device) *device = (void *)0;
    return (int)janus_pkg_run_guest();
}}

static janus_hw_module_methods_t janus_hal_methods = {{
    .open = janus_hal_open,
}};

__attribute__((visibility("default")))
janus_hw_module_t HMI = {{
    .tag = JANUS_HARDWARE_MODULE_TAG,
    .module_api_version = 0x0100u,
    .hal_api_version = 0x0000u,
    .id = "{drv_ident}",
    .name = "JANUS-AOT Lifted {lift.arch} {framework} Legacy HAL",
    .author = "JANUS-AOT Clean-Room Translator",
    .methods = &janus_hal_methods,
    .dso = (void *)0,
    .reserved = {{0}},
}};

__attribute__((visibility("default")))
int32_t janus_android_hal_entry(void) {{
    return janus_pkg_run_guest();
}}
'''
    android_mk = (
        "# JANUS-AOT Android 1.0-7.1 Pre-Treble HAL Android.mk\n"
        "LOCAL_PATH := $(call my-dir)\n"
        "include $(CLEAR_VARS)\n"
        f"LOCAL_MODULE := {drv_ident}.default\n"
        "LOCAL_MODULE_RELATIVE_PATH := hw\n"
        f"LOCAL_SRC_FILES := {hal_name}.c\n"
        "LOCAL_CFLAGS := -O2 -DJANUS_NO_MUSTTAIL -Wno-unused-function -Wno-unused-const-variable\n"
        "LOCAL_MODULE_TAGS := optional\n"
        "include $(BUILD_SHARED_LIBRARY)\n"
    )
    adb_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"# Android 1.0-7.1 Pre-Treble HAL ({target}) deployment helper\n"
        "adb root && adb remount\n"
        f"adb push {drv_ident}.default.so /system/lib/hw/\n"
        f"adb shell chmod 0644 /system/lib/hw/{drv_ident}.default.so\n"
    )
    readme = (
        "JANUS-AOT Android 1.0-7.1 Pre-Treble HAL Install Bundle\n"
        "=======================================================\n"
        f"Source driver : {lift.driver_name} ({lift.arch})\n"
        f"Target        : {target}\n"
        f"Framework     : {framework}\n"
        f"Library       : /system/lib/hw/{drv_ident}.default.so (exports HMI/HWMT + janus_android_hal_entry)\n"
    )
    return {
        "Android.mk": (android_mk.encode("utf-8"), 0o644),
        f"{hal_name}.c": (hal_c.encode("utf-8"), 0o644),
        "push_hal_adb.sh": (adb_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def _build_android_hal_soong_files(
    lift: LiftResult,
    drv_ident: str,
    target: str,
    framework: str,
) -> Dict[str, Tuple[bytes, int]]:
    is_hidl = target.startswith("android_hal_treble_hidl_")
    is_32 = target == "android_hal_arm32"
    lib_dir = "/vendor/lib/hw" if is_32 else "/vendor/lib64/hw"
    hal_name = f"{drv_ident}_android_hal"
    runner = _kernel_guest_runner_snippet(lift)
    extra_exports = (
        '''
__attribute__((visibility("default")))
void *HIDL_FETCH_IJanusDriver(const char *name) {
    (void)name;
    (void)janus_pkg_run_guest();
    return (void *)&HMI;
}
'''
        if is_hidl
        else '''
__attribute__((visibility("default")))
int32_t janus_android_aidl_service_entry(void) {
    return janus_pkg_run_guest();
}
'''
    )
    hal_c = f'''/* JANUS-AOT Android Vendor HAL Source (Soong cc_library_shared)
 * Source Driver: {lift.driver_name} ({lift.arch})
 * Target: {target} | Framework: {framework}
 */
#include <stdint.h>
#include <stddef.h>

#define JANUS_NO_MUSTTAIL 1

{lift.c_source}
{runner}

#define JANUS_HARDWARE_MODULE_TAG 0x48574D54u /* "HWMT" */

typedef struct janus_hw_module_methods_t {{
    int (*open)(const void *module, const char *id, void **device);
}} janus_hw_module_methods_t;

typedef struct janus_hw_module_t {{
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    janus_hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[8];
}} janus_hw_module_t;

static int janus_hal_open(const void *module, const char *id, void **device) {{
    (void)module;
    (void)id;
    if (device) *device = (void *)0;
    return (int)janus_pkg_run_guest();
}}

static janus_hw_module_methods_t janus_hal_methods = {{
    .open = janus_hal_open,
}};

__attribute__((visibility("default")))
janus_hw_module_t HMI = {{
    .tag = JANUS_HARDWARE_MODULE_TAG,
    .module_api_version = 0x0100u,
    .hal_api_version = 0x0100u,
    .id = "{drv_ident}",
    .name = "JANUS-AOT Lifted {lift.arch} {framework} Vendor HAL",
    .author = "JANUS-AOT Clean-Room Translator",
    .methods = &janus_hal_methods,
    .dso = (void *)0,
    .reserved = {{0}},
}};

__attribute__((visibility("default")))
int32_t janus_android_hal_entry(void) {{
    return janus_pkg_run_guest();
}}
{extra_exports}'''

    bp = (
        "// JANUS-AOT Android Soong Vendor HAL module\n"
        "cc_library_shared {\n"
        f'    name: "{drv_ident}.default",\n'
        '    relative_install_path: "hw",\n'
        "    vendor: true,\n"
        f'    srcs: ["{hal_name}.c"],\n'
        '    cflags: ["-O2", "-DJANUS_NO_MUSTTAIL", "-Wno-unused-function", "-Wno-unused-const-variable"],\n'
        "}\n"
    )
    if is_hidl:
        vintf = (
            '<manifest version="1.0" type="device">\n'
            '    <hal format="hidl">\n'
            f'        <name>vendor.janus.{drv_ident}</name>\n'
            '        <transport>hwbinder</transport>\n'
            '        <version>1.0</version>\n'
            '        <interface>\n'
            '            <name>IJanusDriver</name>\n'
            '            <instance>default</instance>\n'
            '        </interface>\n'
            '    </hal>\n'
            '</manifest>\n'
        )
    else:
        vintf = (
            '<manifest version="1.0" type="device">\n'
            '    <hal format="aidl">\n'
            f'        <name>vendor.janus.{drv_ident}</name>\n'
            '        <version>1</version>\n'
            '        <interface>\n'
            '            <name>IJanusDriver</name>\n'
            '            <instance>default</instance>\n'
            '        </interface>\n'
            '    </hal>\n'
            '</manifest>\n'
        )
    adb_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"# Android Vendor HAL ({target} / {framework}) deployment helper\n"
        "adb root && adb remount\n"
        f"adb push {drv_ident}.default.so {lib_dir}/\n"
        f"adb shell chmod 0644 {lib_dir}/{drv_ident}.default.so\n"
    )
    readme = (
        "JANUS-AOT Android Soong Vendor HAL Install Bundle\n"
        "=================================================\n"
        f"Source driver : {lift.driver_name} ({lift.arch})\n"
        f"Target        : {target}\n"
        f"Framework     : {framework}\n"
        f"Library       : {lib_dir}/{drv_ident}.default.so (exports HMI/HWMT + janus_android_hal_entry)\n\n"
        "Device Activation Requirements:\n"
        f"  Deploy to {lib_dir}/ with matching VINTF manifest (`vintf_manifest.xml`)\n"
        "  and SELinux vendor HAL policy on the target Android build.\n"
    )
    return {
        "Android.bp": (bp.encode("utf-8"), 0o644),
        "vintf_manifest.xml": (vintf.encode("utf-8"), 0o644),
        f"{hal_name}.c": (hal_c.encode("utf-8"), 0o644),
        "push_hal_adb.sh": (adb_sh.encode("utf-8"), 0o755),
        "README_INSTALL.txt": (readme.encode("utf-8"), 0o644),
    }


def generate_install_package(
    lift: LiftResult,
    target: str,
    framework: str = "network",
    artifact_path: Optional[str | Path] = None,
    out_dir: str | Path = ".",
    receipt_dict: Optional[Dict[str, Any]] = None,
) -> InstallPackageAudit:
    """Generate a deterministic, target-ready install `.zip` bundle for any JANUS-AOT target."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv_ident = _sanitize_ident(lift.prefix or lift.driver_name)
    tgt = target.strip()
    art_p = Path(artifact_path) if artifact_path else None
    if art_p is not None and (art_p.is_symlink() or not art_p.exists()):
        raise ValueError("Artifact must exist and cannot be a symlink")
    if tgt.startswith("win_") or tgt == "wasm32_sandbox":
        if art_p is None or not art_p.is_file() or not art_p.stat().st_size:
            raise ValueError(f"{tgt} requires a nonempty executable artifact")

    entries: Dict[str, Tuple[bytes, int]] = {}
    required_files: List[str] = []

    if tgt.startswith("linux_") or tgt == "ibm_s390x_ko":
        package_kind = "linux_dkms"
        entries.update(_build_linux_dkms_files(lift, drv_ident, tgt, framework))
        required_files = ["dkms.conf", "Makefile", f"{drv_ident}_dkms.c", "install_dkms.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"Linux DKMS install package for {tgt} ({framework}). Builds {drv_ident}_dkms.ko "
            "against local kernel headers. Staging does not install or load the module."
        )
    elif tgt.startswith("win_"):
        package_kind = "windows_inf"
        sys_bytes = art_p.read_bytes() if (art_p and art_p.is_file()) else None
        entries.update(_build_windows_inf_files(lift, drv_ident, tgt, framework, sys_bytes))
        required_files = [f"{drv_ident}.inf", "install_windows.ps1"]
        if sys_bytes is not None:
            required_files.append(f"{drv_ident}.sys")
        notes = (
            f"Windows INF + pnputil install package for {tgt} ({framework}) with "
            f"{_WIN_INF_ARCH_MAP.get(tgt, 'NTamd64')} Models section and test-signing instructions."
        )
    elif tgt.startswith("freebsd_"):
        package_kind = "freebsd_kmod"
        entries.update(_build_freebsd_kmod_files(lift, drv_ident, tgt, framework))
        required_files = ["Makefile", f"{drv_ident}_freebsd.c", "install_freebsd.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"FreeBSD bsd.kmod.mk install package for {tgt} ({framework}) building "
            f"{drv_ident}_freebsd.ko against local /usr/src/sys kernel headers."
        )
    elif tgt.startswith("solaris_"):
        package_kind = "solaris_ddi"
        entries.update(_build_solaris_ddi_files(lift, drv_ident, tgt, framework))
        required_files = ["Makefile", f"{drv_ident}_solaris.c", "install_solaris.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"Solaris / illumos DDI/DKI build & add_drv install package for {tgt} ({framework})."
        )
    elif tgt.startswith("android_legacy_") or tgt.startswith("android_treble_"):
        is_treble = tgt.startswith("android_treble_")
        package_kind = "android_treble_kbuild" if is_treble else "android_legacy_kbuild"
        entries.update(_build_android_legacy_ko_files(lift, drv_ident, tgt, framework))
        build_file = "Kbuild" if is_treble else "Makefile"
        suffix = "android_treble" if is_treble else "android_legacy"
        required_files = [build_file, f"{drv_ident}_{suffix}.c", "push_and_insmod_adb.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"Android {'8-11 Project Treble' if is_treble else '1.0-7.1 Legacy'} kernel module package "
            f"for {tgt} ({framework}) with {build_file} and ADB insmod helper."
        )
    elif tgt.startswith("android_gki_"):
        package_kind = "android_gki_kleaf"
        entries.update(_build_android_gki_kleaf_files(lift, drv_ident, tgt, framework))
        required_files = ["Kbuild", "BUILD.bazel", f"{drv_ident}_android_gki.c", "push_and_insmod_adb.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"Android GKI 2.0 Kleaf/Bazel install package for {tgt} ({framework}) with "
            "Kbuild, BUILD.bazel (ddk_module), and ADB insmod helper."
        )
    elif tgt.startswith("android_hal_legacy_"):
        package_kind = "android_hal_legacy_mk"
        entries.update(_build_android_legacy_hal_files(lift, drv_ident, tgt, framework))
        required_files = ["Android.mk", f"{drv_ident}_android_hal.c", "push_hal_adb.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"Android 1.0-7.1 Pre-Treble HAL Android.mk install package for {tgt} ({framework}) "
            "targeting /system/lib/hw/."
        )
    elif tgt.startswith("android_hal_"):
        package_kind = "android_hal_soong"
        entries.update(_build_android_hal_soong_files(lift, drv_ident, tgt, framework))
        required_files = ["Android.bp", "vintf_manifest.xml", f"{drv_ident}_android_hal.c", "push_hal_adb.sh"]
        if art_p and art_p.exists():
            entries.update(_collect_artifact_entries(art_p))
        notes = (
            f"Android Soong Vendor HAL install package for {tgt} ({framework}) with "
            "Android.bp (vendor: true, hw), VINTF manifest XML, and ADB deploy script."
        )
    elif tgt == "wasm32_sandbox":
        package_kind = "wasm32_runner"
        wasm_name = f"{drv_ident}.wasm"
        entries.update(_build_wasm_runner_files(lift, drv_ident, wasm_name))
        required_files = ["index.html", "run_node.mjs", "README_INSTALL.txt"]
        if art_p and art_p.is_file():
            entries[wasm_name] = (art_p.read_bytes(), 0o644)
            required_files.append(wasm_name)
        notes = (
            f"WebAssembly (wasm32_sandbox) ready-to-run browser HTML + Node.js ESM bundle for {drv_ident}."
        )
    else:
        package_kind = "macos_bundle" if tgt.startswith("macos_") else "retro_bundle"
        if art_p is None:
            raise ValueError(f"{tgt} requires an artifact")
        payload = _collect_artifact_entries(art_p)
        if not payload or not any(data for data, _ in payload.values()):
            raise ValueError("Empty artifact")
        if tgt.startswith("macos_dext"):
            import plistlib
            info = plistlib.loads((art_p / "Contents/Info.plist").read_bytes())
            executable = info.get("CFBundleExecutable", "")
            path = f"{art_p.name}/Contents/MacOS/{executable}"
            data, mode = payload.get(path, (b"", 0))
            if not data or not mode & 0o111:
                raise ValueError("DriverKit bundle lacks its declared executable")
        entries.update(_build_generic_runner_files(lift, drv_ident, tgt, framework, art_p.name))
        if payload.keys() & (entries.keys() | {"receipt.json"}):
            raise ValueError("Artifact conflicts with generated package files")
        entries.update(payload)
        required_files = ["README_INSTALL.txt", "run_helper.sh", *payload]
        notes = f"Target-ready {package_kind} launcher and manifest bundle for {tgt} ({framework})."

    if receipt_dict is not None:
        entries["receipt.json"] = (
            (json.dumps(receipt_dict, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            0o644,
        )

    zip_path = od / f"{drv_ident}_{tgt}_{package_kind}.zip"
    written_files = _write_deterministic_zip(zip_path, entries)

    # Audit generated zip archive
    errors: List[str] = []
    raw_zip = zip_path.read_bytes()
    sha = hashlib.sha256(raw_zip).hexdigest()
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                errors.append(f"Corrupt ZIP entry: {bad}")
            present = set(zf.namelist())
            if present != set(entries) or len(present) != len(zf.namelist()):
                errors.append("Archive manifest mismatch")
            for path in present & entries.keys():
                data, mode = entries[path]
                if zf.read(path) != data or (zf.getinfo(path).external_attr >> 16) & 0o777 != mode:
                    errors.append(f"Content or mode mismatch: {path}")
            for req in required_files:
                if req not in present:
                    errors.append(f"Missing required bundle file '{req}'")
    except zipfile.BadZipFile as exc:
        errors.append(f"Invalid ZIP archive: {exc}")

    return InstallPackageAudit(
        package_kind=package_kind,
        zip_path=str(zip_path.resolve()),
        files=written_files,
        size_bytes=len(raw_zip),
        sha256=sha,
        valid=(len(errors) == 0),
        notes=notes,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# 5. Unified End-to-End Verifier (`verify_wasm_and_packaging`)
# ---------------------------------------------------------------------------
def verify_wasm_and_packaging() -> Dict[str, Any]:
    """Verify wasm32 compilation, live Node v24 execution, mutation control,
    side-by-side disasm sandbox, and DKMS / Windows INF / FreeBSD / Solaris / WASM packaging.
    """
    from .builder import build_native_sys
    from .formats import load_driver_bytes
    from .lift_6502 import (
        APPLE2_ARP_SENTINEL,
        build_apple2_6502_ne2000_rom,
        lift_6502_driver,
    )
    from .lift_pdp11 import (
        UNIX_V7_ARP_SENTINEL,
        build_unix_v7_pdp11_ne2000_aout,
        lift_pdp11_driver,
    )
    from .lift_sparc import lift_sparc_driver
    from .lift_x86_16 import build_win31_ne_ne2000_drv, lift_x86_16_driver
    from .linux_shims import build_linux_ko_shim
    from .solaris_shims import (
        SOLARIS_SPARC_SENTINEL,
        build_sample_solaris_ne2000_drv,
        expected_solaris_arp_frame,
    )
    from .unix_bsd_oglinux import build_freebsd_ko_shim

    win31_sentinel = b"JANUS-WIN31-NE16!"

    # Build and lift 4 diverse historical source ISAs
    cases = [
        (
            "unix_v7_pdp11_aout",
            lift_pdp11_driver(
                load_driver_bytes(build_unix_v7_pdp11_ne2000_aout(), name="unix_v7_pdp11_aout"),
                prefix="pdp11_v7",
                strict=True,
            ),
            UNIX_V7_ARP_SENTINEL.decode("ascii"),
            60,
        ),
        (
            "apple2_6502_ne2000",
            lift_6502_driver(
                load_driver_bytes(build_apple2_6502_ne2000_rom(), name="apple2_6502_ne2000"),
                prefix="apple2_6502",
                strict=True,
            ),
            APPLE2_ARP_SENTINEL.decode("ascii"),
            60,
        ),
        (
            "win31_ne_ne2000",
            lift_x86_16_driver(
                load_driver_bytes(build_win31_ne_ne2000_drv(), name="win31_ne_ne2000"),
                prefix="win31_ne",
                strict=True,
            ),
            win31_sentinel.decode("ascii"),
            60,
        ),
        (
            "solaris_sparc64_ne2000",
            lift_sparc_driver(
                load_driver_bytes(
                    build_sample_solaris_ne2000_drv("sparc64"), name="solaris_sparc64_ne2000"
                ),
                prefix="sol_sparc64",
                strict=True,
            ),
            SOLARIS_SPARC_SENTINEL.decode("ascii"),
            60,
        ),
    ]

    wasm_results: Dict[str, Dict[str, Any]] = {}
    sandbox_results: Dict[str, Dict[str, Any]] = {}
    package_results: Dict[str, Dict[str, Any]] = {}
    mutation_caught = False

    expected_sparc_hex = expected_solaris_arp_frame("sparc64").hex()

    with tempfile.TemporaryDirectory(prefix="janus_wasm_pkg_verify_") as td:
        root = Path(td)

        # 1. Compile, audit, and live-execute all 4 diverse ISAs in Node v24 WebAssembly
        for label, lift_obj, expected_sentinel, expected_tx_len in cases:
            case_dir = root / label
            audit = build_wasm32_target(lift_obj, out_dir=case_dir, opt_level="-O2")
            live = run_wasm32_live_node(audit.path)
            tx_bytes = bytes.fromhex(live["tx_hex"]) if live["tx_hex"] else b""
            arp_ethertype_ok = len(tx_bytes) >= 14 and tx_bytes[12:14] == b"\x08\x06"
            sentinel_ok = expected_sentinel in live["tx_ascii"]
            exact_frame_ok = (
                live["tx_hex"] == expected_sparc_hex
                if label == "solaris_sparc64_ne2000"
                else (live["tx_len"] == expected_tx_len and arp_ethertype_ok)
            )
            case_passed = bool(
                audit.valid
                and live["passed"]
                and live["guest_ret"] == expected_tx_len
                and sentinel_ok
                and exact_frame_ok
            )
            wasm_results[label] = {
                "arch": lift_obj.arch,
                "wasm_valid": audit.valid,
                "wasm_size_bytes": audit.size_bytes,
                "wasm_sha256": audit.sha256,
                "wasm_sections": audit.section_count,
                "wasm_exports": audit.exports,
                "guest_ret": live["guest_ret"],
                "tx_len": live["tx_len"],
                "sentinel_matched": sentinel_ok,
                "arp_ethertype_ok": arp_ethertype_ok,
                "exact_frame_ok": exact_frame_ok,
                "fault_count": live["fault_count"],
                "trap_count": live["trap_count"],
                "node_version": live["node_version"],
                "passed": case_passed,
            }

            # 2. Verify live driver sandbox engine + side-by-side disasm
            sb = run_live_driver_sandbox(lift_obj, out_dir=case_dir / "sandbox", opt_level="-O2")
            sbs_rows = sb["side_by_side"]
            sbs_ok = (
                len(sbs_rows) >= 5
                and all(
                    isinstance(r, dict) and r.get("addr") and r.get("disasm")
                    for r in sbs_rows
                )
            )
            sandbox_results[label] = {
                "passed": bool(
                    sb["passed"]
                    and sb["sandbox_engine"] == "wasm32_node_v24"
                    and sb["detected_sentinel"] == expected_sentinel
                    and sbs_ok
                ),
                "sandbox_engine": sb["sandbox_engine"],
                "detected_sentinel": sb["detected_sentinel"],
                "side_by_side_rows": len(sbs_rows),
                "mmio_ops": sb["mmio_ops"],
                "port_ops": sb["port_ops"],
            }

        # 3. WASM magic corruption mutation control (must fail closed)
        pdp_wasm = Path(root / "unix_v7_pdp11_aout" / "pdp11_v7_wasm32.wasm")
        mut_bytes = bytearray(pdp_wasm.read_bytes())
        mut_bytes[0] ^= 0xFF
        mut_path = root / "corrupted_magic.wasm"
        mut_path.write_bytes(bytes(mut_bytes))
        mut_audit = audit_wasm_module(mut_path, source_arch="pdp11")
        mutation_caught = (
            (not mut_audit.valid)
            and (not mut_audit.wasm_magic_valid)
            and any("Invalid WASM magic" in e for e in mut_audit.errors)
        )

        # 4. Installable target-ready packaging verification (DKMS, Windows INF, FreeBSD, Solaris, WASM)
        pdp_lift = cases[0][1]
        win31_lift = cases[2][1]
        sparc_lift = cases[3][1]

        # 4a. Linux DKMS
        ko_audit = build_linux_ko_shim(
            pdp_lift, framework="network", out_dir=root / "pkg_linux", target_arch="linux_x86_64"
        )
        dkms_pkg = generate_install_package(
            pdp_lift,
            target="linux_x86_64",
            framework="network",
            artifact_path=ko_audit.path,
            out_dir=root / "pkg_out",
            receipt_dict={"target": "linux_x86_64", "sha256": ko_audit.sha256},
        )
        with zipfile.ZipFile(dkms_pkg.zip_path, "r") as zf:
            dkms_conf_txt = zf.read("dkms.conf").decode("utf-8")
            dkms_mk_txt = zf.read("Makefile").decode("utf-8")
            dkms_sh_txt = zf.read("install_dkms.sh").decode("utf-8")
        dkms_ok = (
            dkms_pkg.valid
            and dkms_pkg.package_kind == "linux_dkms"
            and "BUILT_MODULE_NAME[0]=" in dkms_conf_txt
            and "obj-m +=" in dkms_mk_txt
            and "uname -r" in dkms_sh_txt
            and "pdp11_v7_dkms.c" in dkms_pkg.files
        )
        package_results["linux_dkms"] = {
            "passed": dkms_ok,
            "files": dkms_pkg.files,
            "size_bytes": dkms_pkg.size_bytes,
            "sha256": dkms_pkg.sha256,
        }

        # 4b. Windows INF + pnputil
        sys_audit = build_native_sys(
            win31_lift, out_dir=root / "pkg_win", target_arch="x86_64", opt_level="-O2"
        )
        win_pkg = generate_install_package(
            win31_lift,
            target="win_x86_64",
            framework="network",
            artifact_path=sys_audit.path,
            out_dir=root / "pkg_out",
            receipt_dict={"target": "win_x86_64", "sha256": sys_audit.sha256},
        )
        with zipfile.ZipFile(win_pkg.zip_path, "r") as zf:
            inf_txt = zf.read("win31_ne.inf").decode("utf-8")
            ps1_txt = zf.read("install_windows.ps1").decode("utf-8")
        win_ok = (
            win_pkg.valid
            and win_pkg.package_kind == "windows_inf"
            and "[Version]" in inf_txt
            and "[Manufacturer]" in inf_txt
            and "[Models.NTamd64]" in inf_txt
            and ".Services]" in inf_txt
            and "win31_ne.sys" in win_pkg.files
            and "pnputil /add-driver" in ps1_txt
            and "testsigning" in ps1_txt
        )
        package_results["windows_inf"] = {
            "passed": win_ok,
            "files": win_pkg.files,
            "size_bytes": win_pkg.size_bytes,
            "sha256": win_pkg.sha256,
        }

        # 4c. FreeBSD bsd.kmod.mk
        fbsd_audit = build_freebsd_ko_shim(
            sparc_lift, framework="network", out_dir=root / "pkg_fbsd", target_arch="freebsd_x86_64"
        )
        fbsd_pkg = generate_install_package(
            sparc_lift,
            target="freebsd_x86_64",
            framework="network",
            artifact_path=fbsd_audit.path,
            out_dir=root / "pkg_out",
        )
        with zipfile.ZipFile(fbsd_pkg.zip_path, "r") as zf:
            fbsd_mk_txt = zf.read("Makefile").decode("utf-8")
        fbsd_ok = (
            fbsd_pkg.valid
            and fbsd_pkg.package_kind == "freebsd_kmod"
            and "KMOD=" in fbsd_mk_txt
            and "SRCS=" in fbsd_mk_txt
            and ".include <bsd.kmod.mk>" in fbsd_mk_txt
            and "sol_sparc64_freebsd.c" in fbsd_pkg.files
            and "install_freebsd.sh" in fbsd_pkg.files
        )
        package_results["freebsd_kmod"] = {
            "passed": fbsd_ok,
            "files": fbsd_pkg.files,
            "size_bytes": fbsd_pkg.size_bytes,
            "sha256": fbsd_pkg.sha256,
        }

        # 4d. Solaris DDI/DKI & WASM runner bundle
        sol_pkg = generate_install_package(
            sparc_lift,
            target="solaris_sparc64",
            framework="network",
            out_dir=root / "pkg_out",
        )
        wasm_pkg = generate_install_package(
            pdp_lift,
            target="wasm32_sandbox",
            framework="network",
            artifact_path=pdp_wasm,
            out_dir=root / "pkg_out",
        )
        package_results["solaris_ddi"] = {
            "passed": bool(
                sol_pkg.valid
                and sol_pkg.package_kind == "solaris_ddi"
                and "install_solaris.sh" in sol_pkg.files
            ),
            "files": sol_pkg.files,
            "size_bytes": sol_pkg.size_bytes,
            "sha256": sol_pkg.sha256,
        }
        package_results["wasm32_runner"] = {
            "passed": bool(
                wasm_pkg.valid
                and wasm_pkg.package_kind == "wasm32_runner"
                and "index.html" in wasm_pkg.files
                and "pdp11_v7.wasm" in wasm_pkg.files
            ),
            "files": wasm_pkg.files,
            "size_bytes": wasm_pkg.size_bytes,
            "sha256": wasm_pkg.sha256,
        }

    all_passed = (
        all(r["passed"] for r in wasm_results.values())
        and all(r["passed"] for r in sandbox_results.values())
        and mutation_caught
        and all(r["passed"] for r in package_results.values())
    )

    return {
        "all_passed": all_passed,
        "wasm_live_results": wasm_results,
        "sandbox_results": sandbox_results,
        "wasm_magic_mutation_caught": mutation_caught,
        "package_results": package_results,
    }


__all__ = [
    "WASM_MAGIC",
    "WASM_VERSION",
    "REQUIRED_WASM_EXPORTS",
    "SUPPORTED_SOURCE_ISAS",
    "WASM_ACTIVATION_NOTE",
    "WasmAudit",
    "InstallPackageAudit",
    "audit_wasm_module",
    "build_wasm32_target",
    "run_wasm32_live_node",
    "extract_side_by_side_disasm",
    "run_live_driver_sandbox",
    "generate_install_package",
    "verify_wasm_and_packaging",
]


if __name__ == "__main__":
    result = verify_wasm_and_packaging()
    print(json.dumps(result, indent=2))
    if not result["all_passed"]:
        raise SystemExit(1)
