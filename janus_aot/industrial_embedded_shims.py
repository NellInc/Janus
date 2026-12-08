"""Clean-room Industrial, RTOS, Enterprise, Handheld & Bare-Metal Embedded Target Builders,
Standalone Parsers, Auditors, Sample Drivers, and Live Apple Silicon Verifier for JANUS-AOT.

Covers 14 industrial, RTOS, enterprise, handheld, and bare-metal embedded targets across
7 platform families (100% clean-room Apache-2.0, 100% Rosetta-free on Apple Silicon ARM64):

  1. QNX Neutrino RTOS (2 targets: factory, medical, aerospace, automotive):
     - `qnx_neutrino_x86_64` : ELF64 LSB `ET_DYN` `EM_X86_64`, `.note.qnx` ("QNX\\0"), W^X clean
     - `qnx_neutrino_arm64`  : ELF64 LSB `ET_DYN` `EM_AARCH64`, `.note.qnx` ("QNX\\0"), W^X clean
  2. Wind River VxWorks Downloadable Kernel Module (`.out` DKM, 2 targets):
     - `vxworks_dkm_arm64`   : ELF64 LSB `ET_REL` `EM_AARCH64`, `.vxworks.info`, W^X clean
     - `vxworks_dkm_ppc_be`  : ELF32 MSB `ET_REL` `EM_PPC=20`, `.vxworks.info`, W^X clean
  3. Windows CE / Pocket PC / Windows Mobile (2 targets: industrial scanners, CNC, PDAs):
     - `wince_arm32_dll`     : PE32 `Machine=0x01C4` (ARMNT), `Subsystem=9` (WINDOWSCE), W^X clean
     - `wince_x86_32_dll`    : PE32 `Machine=0x014C` (I386),  `Subsystem=9` (WINDOWSCE), W^X clean
  4. Novell NetWare Loadable Module (1 target: legacy enterprise/banking/POS):
     - `netware_nlm_i386`    : Authentic `NETWARE_NLM` v4 ("NetWare Loadable Module\\x1a"), i386
  5. Enterprise OpenVMS & HP-UX (3 targets: marooned Alpha & Itanium servers):
     - `openvms_alpha_exe`   : OpenVMS Alpha `.EXE` with 512-byte EIHD header + native 64-bit
       DEC Alpha AXP machine code via `retro_native_emitters.build_native_alpha_ecoff_target`
       when given ARM64 (`native_alpha_recompiled=True`), or portable envelope + lifted C
     - `openvms_ia64_elf`    : ELF64 LSB `EM_IA_64=50`, `EI_OSABI=13` (`ELFOSABI_OPENVMS`), W^X clean
     - `hpux_ia64_elf`       : ELF64 MSB `EM_IA_64=50`, `EI_OSABI=1`  (`ELFOSABI_HPUX`), W^X clean
  6. Handheld Marooned Ecosystems (2 targets: PDAs & classic smartphones):
     - `palmos_68k_prc`      : Authentic Palm OS `.PRC` (`PALM_PRC`, 78-byte PDB header,
       `type=b"libr"`, `creator=b"JNUS"`, `code#1` Motorola 68000 natively recompiled from ARM64
       via `retro_native_emitters` when given ARM64, or portable PRC envelope + lifted C)
     - `symbian_arm_e32`     : Authentic Symbian OS `E32Image` (`SYMBIAN_E32`, UID1/UID2/UID3,
       UID CRC checksum, `b"EPOC"` at offset `0x10`, `cpu=0x2000`, native ARM32 Thumb-2)
  7. Bare-Metal Embedded MCUs (2 targets: PLCs, CNCs, oscilloscopes, lab instruments):
     - `embedded_arm_cortex_m` : ELF32 LSB `EM_ARM=40` (`thumbv7em-none-eabi -mcpu=cortex-m4`),
       authentic Cortex-M vector table `[initial_sp, Reset_Handler]`, W^X clean
     - `embedded_riscv32_bare` : ELF32 LSB `EM_RISCV=243` (`riscv32-unknown-elf -march=rv32imac`),
       W^X clean

Also includes:
  - Standalone parsers (`parse_netware_nlm`, `parse_palm_prc`, `parse_symbian_e32`,
    `parse_openvms_alpha_exe`) returning `LoadedDriver`.
  - 7 authentic DP8390/NE2000 source sample builders (`qnx_x64`, `vxworks_arm64`,
    `wince_arm32`, `netware_nlm`, `palmos_68k`, `symbian_e32`, `cortex_m`) with absent-NIC
    `-19` (`-ENODEV`) guards and source mutation controls (`mutate_break_io`).
  - Unified end-to-end live Apple Silicon ARM64 verifier (`verify_industrial_and_embedded`)
    auditing all 14 targets, executing all 7 source samples live on ARM64, live-executing
    natively recompiled Palm OS 68k PRC and OpenVMS Alpha EXE, and testing 4/4 format &
    W^X fail-closed mutation controls.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import pefile

from .formats import (
    IMAGE_FILE_MACHINE_ARMNT,
    IMAGE_FILE_MACHINE_I386,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    PdataFunc,
    SectionInfo,
    load_driver_bytes,
)
from .hw_classes_and_live_ring0 import (
    _build_arp_frame_60,
    _compile_and_run_arm64_harness,
    _find_ld_lld,
    _find_llvm_clang,
    _run_cmd,
)
from .lift_alpha import lift_alpha_driver
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import _Asm68k, lift_m68k_driver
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
    EM_ARM,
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
    STB_WEAK,
    _cpu_dispatch_glue,
    _normalize_framework,
)
from .pdp11_unix_reversible import (
    SENTINEL_MODERN_TO_PDP11V7,
    build_modern_arm64_unix_ne2000_drv,
    expected_modern_arm64_arp_frame,
)
from .retro_native_emitters import (
    DP8390_MMIO_BASE,
    _run_lifted_retro_live_arm64,
    build_native_alpha_ecoff_target,
    recompile_arm64_to_m68k_code,
)


# ============================================================================
# Constants, Target Registry, Magics, MACs & Sentinels
# ============================================================================

INDUSTRIAL_EMBEDDED_TARGETS: Tuple[str, ...] = (
    "qnx_neutrino_x86_64",
    "qnx_neutrino_arm64",
    "vxworks_dkm_arm64",
    "vxworks_dkm_ppc_be",
    "wince_arm32_dll",
    "wince_x86_32_dll",
    "netware_nlm_i386",
    "openvms_alpha_exe",
    "openvms_ia64_elf",
    "hpux_ia64_elf",
    "palmos_68k_prc",
    "symbian_arm_e32",
    "embedded_arm_cortex_m",
    "embedded_riscv32_bare",
)

# ELF constants
ET_EXEC = 2
ET_DYN = 3
EM_IA_64 = 50
ELFOSABI_HPUX = 1
ELFOSABI_OPENVMS = 13

SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_DYNSYM = 11

PT_LOAD = 1
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# Windows CE PE32 constants
IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 9
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

# Novell NetWare NLM constants
NETWARE_NLM_MAGIC = b"NetWare Loadable Module\x1a"
NETWARE_NLM_VERSION = 4
NETWARE_NLM_HDR_SIZE = 0x82  # 130 bytes standard NLM v4 header

# OpenVMS Alpha EIHD constants
OPENVMS_EIHD_MAJOR = 3
OPENVMS_EIHD_MINOR = 0
OPENVMS_EIHD_SIZE = 512
OPENVMS_EIHD_IMGTYPE_EXE = 1
OPENVMS_EIHD_IDENT = 0x00534D56  # "VMS\0"
OPENVMS_EIHD_ISDOFF = 0x100
OPENVMS_EIHD_IMGIDOFF = 0x080
OPENVMS_ISD_READ = 0x01
OPENVMS_ISD_WRITE = 0x02
OPENVMS_ISD_EXEC = 0x04

# Palm OS PRC constants
PALM_PRC_HDR_SIZE = 78
PALM_PRC_ATTR_RESDB = 0x0001
PALM_PRC_TYPE_LIBR = b"libr"
PALM_PRC_CREATOR_JNUS = b"JNUS"

# Symbian OS E32Image constants
SYMBIAN_UID1_DLL = 0x10000079
SYMBIAN_UID2_LDD = 0x100000AF
SYMBIAN_UID3_JANUS = 0x20004A4E
SYMBIAN_EPOC_SIG = b"EPOC"
SYMBIAN_CPU_ARMV4 = 0x2000
SYMBIAN_E32_HDR_SIZE = 0x80

# Required exported symbols per target family
QNX_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_qnx_driver_entry", "janus_qnx_resmgr_init")
VXWORKS_REQUIRED_EXPORTS: Tuple[str, ...] = ("janus_vxworks_init", "janus_vxworks_unload")
WINCE_REQUIRED_EXPORTS: Tuple[str, ...] = ("JAN_Init", "JAN_Deinit", "JAN_Open", "JAN_IOControl")
NETWARE_REQUIRED_EXPORTS: Tuple[str, ...] = ("_Prelude", "_Stop")

# 23-byte sentinels (fit cleanly inside _build_arp_frame_60's 24-byte slot -> exact 60 B ARP frame)
SENTINEL_QNX_X64 = b"JANUS-QNX-NEUTRINO-64!!"
SENTINEL_VXWORKS_ARM64 = b"JANUS-VXWORKS-DKM-A64!!"
SENTINEL_WINCE_ARM32 = b"JANUS-WINCE-ARM32-DLL!!"
SENTINEL_NETWARE_NLM = b"JANUS-NETWARE-NLM-386!!"
SENTINEL_PALMOS_68K = b"JANUS-PALMOS-68K-PRC!!!"
SENTINEL_SYMBIAN_ARM = b"JANUS-SYMBIAN-EPOC-ARM!"
SENTINEL_CORTEX_M = b"JANUS-CORTEXM-MCU-BARE!"

MAC_QNX_X64 = bytes([0x02, 0x51, 0x4E, 0x58, 0x64, 0x01])
MAC_VXWORKS_ARM64 = bytes([0x02, 0x56, 0x58, 0x57, 0x64, 0x02])
MAC_WINCE_ARM32 = bytes([0x02, 0x57, 0x43, 0x45, 0x32, 0x03])
MAC_NETWARE_NLM = bytes([0x02, 0x4E, 0x4C, 0x4D, 0x86, 0x04])
MAC_PALMOS_68K = bytes([0x02, 0x50, 0x41, 0x4C, 0x68, 0x05])
MAC_SYMBIAN_ARM = bytes([0x02, 0x53, 0x59, 0x4D, 0x32, 0x06])
MAC_CORTEX_M = bytes([0x02, 0x43, 0x4D, 0x34, 0x00, 0x07])

SAMPLE_MMIO_BASE = 0x60000000
SAMPLE_PORT_BASE = 0x0300


# ============================================================================
# Audit Dataclass
# ============================================================================

@dataclass
class IndustrialEmbeddedAudit:
    path: str
    target: str
    platform: str
    framework: str
    source_arch: str
    target_arch: str
    fmt: str
    size_bytes: int
    sha256: str
    wx_clean: bool
    rwx_sections: List[str] = field(default_factory=list)
    rwx_segments: List[str] = field(default_factory=list)
    section_count: int = 0
    exported_symbols: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    c_source_path: str = ""
    native_cc_compiled: bool = True
    native_68k_recompiled: bool = False
    native_alpha_recompiled: bool = False
    valid: bool = False
    errors: List[str] = field(default_factory=list)


# ============================================================================
# Shared Helpers (Alignment, Tools, Checksums, Runtime Helpers, ELF Inspector)
# ============================================================================

def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def _sanitize_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = "drv_" + cleaned
    return cleaned


def _find_lld_link() -> str:
    for cand in (
        "/opt/homebrew/bin/lld-link",
        "/opt/homebrew/opt/lld/bin/lld-link",
        "/opt/homebrew/opt/llvm/bin/lld-link",
        shutil.which("lld-link") or "",
    ):
        if cand and Path(cand).is_file():
            return cand
    raise FileNotFoundError("lld-link not found; install Homebrew lld/llvm")


def _extract_source(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], Optional[LiftResult], str, str, str]:
    """Accept either a LiftResult or LoadedDriver and return (drv, lift, arch, name, c_src)."""
    if isinstance(source, LiftResult):
        raw_drv = getattr(source, "raw_driver", None)
        drv = raw_drv if isinstance(raw_drv, LoadedDriver) else None
        return drv, source, source.arch, source.driver_name, source.c_source
    if isinstance(source, LoadedDriver):
        lift: Optional[LiftResult] = None
        if source.arch == "arm64":
            lift = lift_arm64_driver(source, strict=False)
        elif source.arch == "arm32":
            lift = lift_arm32_driver(source, strict=False)
        elif source.arch == "x86_64":
            lift = lift_x64_driver(source, strict=False)
        elif source.arch == "x86_32":
            lift = lift_x86_driver(source, strict=False)
        elif source.arch == "m68k":
            lift = lift_m68k_driver(source, strict=False)
        elif source.arch == "alpha_le":
            lift = lift_alpha_driver(source, strict=False)
        c_src = lift.c_source if lift is not None else f"/* Portable lifted C placeholder for {source.name} ({source.arch}) */\n"
        return source, lift, source.arch, source.name, c_src
    raise TypeError(f"Expected LiftResult or LoadedDriver, got {type(source).__name__}")


def _require_lift(source: Union[LoadedDriver, LiftResult]) -> LiftResult:
    _drv, lift, arch, name, _c_src = _extract_source(source)
    if lift is None:
        raise ValueError(f"Could not lift LoadedDriver {name!r} ({arch}); pass a LiftResult")
    return lift


# Freestanding 32-bit compiler runtime helpers (zero libc/libgcc/compiler-rt dependencies)
_FREESTANDING_32BIT_HELPERS_C = r"""
static void *janus_local_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
static void *janus_local_memset(void *dst, int v, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)v;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) { return janus_local_memcpy(dst, src, n); }
void *memset(void *dst, int v, size_t n) { return janus_local_memset(dst, v, n); }

#if defined(__i386__) || defined(_M_IX86) || defined(__arm__) || defined(_M_ARM) || defined(__powerpc__) || (defined(__riscv) && __riscv_xlen == 32)
static uint64_t ja_u64_divmod(uint64_t n, uint64_t d, uint64_t *rem_out) {
    uint64_t q = 0ull, r = 0ull;
    if (d == 0ull) { if (rem_out) *rem_out = 0ull; return 0ull; }
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1ull);
        if (r >= d) { r -= d; q |= (1ull << i); }
    }
    if (rem_out) *rem_out = r;
    return q;
}
static int64_t ja_s64_div(int64_t n, int64_t d) {
    int neg = (n < 0) ^ (d < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t q = ja_u64_divmod(un, ud, (uint64_t *)0);
    return neg ? (int64_t)(0ull - q) : (int64_t)q;
}
static int64_t ja_s64_rem(int64_t n, int64_t d) {
    int neg = (n < 0);
    uint64_t un = (n < 0) ? (0ull - (uint64_t)n) : (uint64_t)n;
    uint64_t ud = (d < 0) ? (0ull - (uint64_t)d) : (uint64_t)d;
    uint64_t r = 0ull;
    ja_u64_divmod(un, ud, &r);
    return neg ? (int64_t)(0ull - r) : (int64_t)r;
}
#endif

#if defined(_MSC_VER) && defined(_M_IX86)
__attribute__((stdcall)) uint64_t ja_aulldiv(uint64_t n, uint64_t d) __asm__("__aulldiv");
__attribute__((stdcall)) uint64_t ja_aulldiv(uint64_t n, uint64_t d) { return ja_u64_divmod(n, d, 0); }
__attribute__((stdcall)) uint64_t ja_aullrem(uint64_t n, uint64_t d) __asm__("__aullrem");
__attribute__((stdcall)) uint64_t ja_aullrem(uint64_t n, uint64_t d) { uint64_t r = 0; ja_u64_divmod(n, d, &r); return r; }
__attribute__((stdcall)) int64_t ja_alldiv(int64_t n, int64_t d) __asm__("__alldiv");
__attribute__((stdcall)) int64_t ja_alldiv(int64_t n, int64_t d) { return ja_s64_div(n, d); }
__attribute__((stdcall)) int64_t ja_allrem(int64_t n, int64_t d) __asm__("__allrem");
__attribute__((stdcall)) int64_t ja_allrem(int64_t n, int64_t d) { return ja_s64_rem(n, d); }
__attribute__((stdcall)) int64_t ja_allmul(int64_t a, int64_t b) __asm__("__allmul");
__attribute__((stdcall)) int64_t ja_allmul(int64_t a, int64_t b) {
    uint64_t ua = (uint64_t)a, ub = (uint64_t)b;
    uint32_t al = (uint32_t)ua, ah = (uint32_t)(ua >> 32);
    uint32_t bl = (uint32_t)ub, bh = (uint32_t)(ub >> 32);
    uint64_t lo = (uint64_t)al * (uint64_t)bl;
    uint64_t hi = (uint64_t)(al * bh + ah * bl);
    return (int64_t)(lo + (hi << 32));
}
#elif defined(_MSC_VER) && defined(_M_ARM)
uint64_t __rt_udiv64(uint64_t d, uint64_t n) { return ja_u64_divmod(n, d, 0); }
int64_t __rt_sdiv64(int64_t d, int64_t n) { return ja_s64_div(n, d); }
uint32_t __rt_udiv(uint32_t d, uint32_t n) { return (uint32_t)ja_u64_divmod(n, d, 0); }
int32_t __rt_sdiv(int32_t d, int32_t n) { return (int32_t)ja_s64_div(n, d); }
#elif defined(__arm__) && !defined(_MSC_VER)
void __aeabi_memcpy(void *dst, const void *src, size_t n) { janus_local_memcpy(dst, src, n); }
void __aeabi_memcpy4(void *dst, const void *src, size_t n) { janus_local_memcpy(dst, src, n); }
void __aeabi_memcpy8(void *dst, const void *src, size_t n) { janus_local_memcpy(dst, src, n); }
void __aeabi_memset(void *dst, size_t n, int v) { janus_local_memset(dst, v, n); }
void __aeabi_memset4(void *dst, size_t n, int v) { janus_local_memset(dst, v, n); }
void __aeabi_memset8(void *dst, size_t n, int v) { janus_local_memset(dst, v, n); }
void __aeabi_memclr(void *dst, size_t n) { janus_local_memset(dst, 0, n); }
void __aeabi_memclr4(void *dst, size_t n) { janus_local_memset(dst, 0, n); }
void __aeabi_memclr8(void *dst, size_t n) { janus_local_memset(dst, 0, n); }
uint64_t __udivdi3(uint64_t n, uint64_t d) { return ja_u64_divmod(n, d, 0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r = 0; ja_u64_divmod(n, d, &r); return r; }
int64_t __divdi3(int64_t n, int64_t d) { return ja_s64_div(n, d); }
int64_t __moddi3(int64_t n, int64_t d) { return ja_s64_rem(n, d); }
#elif defined(__i386__) || defined(__powerpc__) || (defined(__riscv) && __riscv_xlen == 32)
uint64_t __udivdi3(uint64_t n, uint64_t d) { return ja_u64_divmod(n, d, 0); }
uint64_t __umoddi3(uint64_t n, uint64_t d) { uint64_t r = 0; ja_u64_divmod(n, d, &r); return r; }
int64_t __divdi3(int64_t n, int64_t d) { return ja_s64_div(n, d); }
int64_t __moddi3(int64_t n, int64_t d) { return ja_s64_rem(n, d); }
#endif
"""


def _guest_runner_c(lift: LiftResult) -> str:
    """Wrap any lifted guest into a self-contained freestanding runner function."""
    pfx = lift.prefix
    pfx_u = pfx.upper()
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)
    return f"""{lift.c_source}
{_FREESTANDING_32BIT_HELPERS_C}

static uint8_t g_janus_guest_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_janus_guest_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_janus_guest_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}
"""


def _c_stack_frame_stores(frame: bytes, arr_name: str = "frame") -> str:
    """Emit explicit byte-by-byte C array stores with zero .rodata/memcpy/SIMD synthesis."""
    lines = [f"    volatile uint8_t {arr_name}[{len(frame)}];"]
    for i in range(0, len(frame), 8):
        chunk = " ".join(f"{arr_name}[{i + j}] = 0x{frame[i + j]:02x}u;" for j in range(min(8, len(frame) - i)))
        lines.append(f"    {chunk}")
    return "\n".join(lines)


def _symbian_crc16_ccitt(data: bytes) -> int:
    """Authentic Symbian OS CRC-16-CCITT (poly 0x1021, init 0x0000) used for UID checksums."""
    crc = 0
    for b in data:
        crc ^= (b << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _symbian_uid_checksum(uid1: int, uid2: int, uid3: int) -> int:
    """Compute Symbian OS E32Image 32-bit UID checksum (even-byte CRC16 in low 16, odd-byte CRC16 in high 16)."""
    raw12 = struct.pack("<III", uid1 & 0xFFFFFFFF, uid2 & 0xFFFFFFFF, uid3 & 0xFFFFFFFF)
    even_bytes = bytes(raw12[i] for i in range(0, 12, 2))
    odd_bytes = bytes(raw12[i] for i in range(1, 12, 2))
    lo = _symbian_crc16_ccitt(even_bytes)
    hi = _symbian_crc16_ccitt(odd_bytes)
    return (hi << 16) | lo


def _parse_elf_full(raw: bytes) -> Dict[str, Any]:
    """Pure-Python ELF32/ELF64 inspector covering headers, program headers, sections, W^X, notes, and symbols."""
    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        return {"ok": False, "error": f"Invalid ELF magic or truncated file (len={len(raw)})"}
    ei_class = raw[4]
    ei_data = raw[5]
    ei_osabi = raw[7]
    if ei_class not in (ELFCLASS32, ELFCLASS64) or ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        return {"ok": False, "error": f"Invalid ELF class/data ({ei_class}/{ei_data})"}
    is64 = (ei_class == ELFCLASS64)
    endian = "<" if ei_data == ELFDATA2LSB else ">"
    min_ehdr = 64 if is64 else 52
    if len(raw) < min_ehdr:
        return {"ok": False, "error": f"Truncated ELF header ({len(raw)} < {min_ehdr})"}

    if is64:
        (
            e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff,
            _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", raw, 16)
    else:
        (
            e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff,
            _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)

    # Program headers (segments + W^X + PT_GNU_STACK)
    rwx_segments: List[str] = []
    phdrs: List[Dict[str, int]] = []
    gnu_stack_exec = False
    has_gnu_stack = False
    if e_phoff and e_phnum:
        min_ph = 56 if is64 else 32
        if e_phentsize < min_ph or e_phoff + e_phnum * e_phentsize > len(raw):
            return {"ok": False, "error": "Out-of-bounds ELF program header table"}
        for idx in range(e_phnum):
            poff = e_phoff + idx * e_phentsize
            if is64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                    f"{endian}IIQQQQQQ", raw, poff
                )
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                    f"{endian}8I", raw, poff
                )
            phdrs.append({
                "idx": idx, "type": p_type, "flags": p_flags, "offset": p_offset,
                "vaddr": p_vaddr, "paddr": p_paddr, "filesz": p_filesz, "memsz": p_memsz, "align": p_align,
            })
            if p_type == PT_LOAD and (p_flags & PF_W) and (p_flags & PF_X):
                rwx_segments.append(f"PT_LOAD[{idx}]@0x{p_vaddr:x}")
            if p_type == PT_GNU_STACK:
                has_gnu_stack = True
                if p_flags & PF_X:
                    gnu_stack_exec = True
                    rwx_segments.append(f"PT_GNU_STACK[{idx}]")

    # Section headers
    min_sh = 64 if is64 else 40
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < min_sh or e_shoff + e_shnum * e_shentsize > len(raw):
        return {"ok": False, "error": "Invalid or out-of-bounds ELF section header table"}

    shdrs: List[Dict[str, int]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from(f"{endian}IIQQQQIIQQ" if is64 else f"{endian}10I", raw, off)
        shdrs.append({
            "name_i": sh[0], "type": sh[1], "flags": sh[2], "addr": sh[3],
            "offset": sh[4], "size": sh[5], "link": sh[6], "info": sh[7],
            "align": sh[8], "entsize": sh[9],
        })

    shstr = b""
    if 0 <= e_shstrndx < len(shdrs):
        ss = shdrs[e_shstrndx]
        if ss["offset"] + ss["size"] <= len(raw):
            shstr = raw[ss["offset"] : ss["offset"] + ss["size"]]

    def _shname(ni: int) -> str:
        if ni >= len(shstr):
            return ""
        ei = shstr.find(b"\x00", ni)
        return shstr[ni : (ei if ei != -1 else len(shstr))].decode("latin-1", errors="replace")

    rwx_sections: List[str] = []
    sections_by_name: Dict[str, Dict[str, Any]] = {}
    sec_names: List[str] = []
    for idx, sh in enumerate(shdrs):
        sname = _shname(sh["name_i"]) or f"SH_{idx}"
        sec_names.append(sname)
        payload = b""
        if sh["type"] != SHT_NOBITS and sh["offset"] + sh["size"] <= len(raw):
            payload = raw[sh["offset"] : sh["offset"] + sh["size"]]
        sections_by_name[sname] = {**sh, "name": sname, "bytes": payload}
        if (sh["flags"] & SHF_WRITE) and (sh["flags"] & SHF_EXECINSTR):
            rwx_sections.append(sname)

    exported_set: set[str] = set()
    imported_set: set[str] = set()
    sym_values: Dict[str, int] = {}
    for sh in shdrs:
        if sh["type"] not in (SHT_SYMTAB, SHT_DYNSYM) or sh["link"] >= len(shdrs):
            continue
        str_sh = shdrs[sh["link"]]
        if str_sh["offset"] + str_sh["size"] > len(raw) or sh["offset"] + sh["size"] > len(raw):
            continue
        strtab = raw[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or (24 if is64 else 16)
        for si in range(sh["size"] // entsz):
            soff = sh["offset"] + si * entsz
            if is64:
                st_name, st_info, _so, st_shndx, st_val, _ss = struct.unpack_from(f"{endian}IBBHQQ", raw, soff)
            else:
                st_name, st_val, _ss, st_info, _so, st_shndx = struct.unpack_from(f"{endian}IIIBBH", raw, soff)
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
                sym_values[sname] = st_val

    return {
        "ok": True,
        "elf_class": "ELF64" if is64 else "ELF32",
        "endian": "little" if ei_data == ELFDATA2LSB else "big",
        "ei_class": ei_class,
        "ei_data": ei_data,
        "ei_osabi": ei_osabi,
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "phdrs": phdrs,
        "shdrs": shdrs,
        "section_names": sec_names,
        "sections_by_name": sections_by_name,
        "rwx_sections": rwx_sections,
        "rwx_segments": rwx_segments,
        "has_gnu_stack": has_gnu_stack,
        "gnu_stack_exec": gnu_stack_exec,
        "wx_clean": (len(rwx_sections) == 0 and len(rwx_segments) == 0 and not gnu_stack_exec),
        "exported_symbols": sorted(exported_set),
        "imported_symbols": sorted(imported_set),
        "sym_values": sym_values,
    }


# ============================================================================
# Standalone Parsers (NetWare NLM, Palm OS PRC, Symbian E32, OpenVMS Alpha EXE)
# ============================================================================

def parse_netware_nlm(
    raw: bytes,
    name: str = "driver.nlm",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic Novell NetWare Loadable Module (`.NLM`, v4, i386) into LoadedDriver."""
    if len(raw) < NETWARE_NLM_HDR_SIZE:
        raise ValueError(f"NetWare NLM too short ({len(raw)} < {NETWARE_NLM_HDR_SIZE})")
    if raw[:24] != NETWARE_NLM_MAGIC:
        raise ValueError(f"Invalid NetWare NLM signature: {raw[:24]!r}")

    version = struct.unpack_from("<I", raw, 0x18)[0]
    if version != NETWARE_NLM_VERSION:
        raise ValueError(f"Unsupported NetWare NLM version {version} (expected {NETWARE_NLM_VERSION})")

    mod_name_len = min(raw[0x1C], 13)
    mod_name = raw[0x1D : 0x1D + mod_name_len].decode("ascii", errors="replace")

    (
        code_off, code_sz,
        data_off, data_sz,
        bss_sz,
        _cust_off, _cust_sz,
        _dep_off, _dep_cnt,
        _reloc_off, _reloc_cnt,
        _ext_off, _ext_cnt,
        pub_off, pub_cnt,
        _dbg_off, _dbg_cnt,
        code_start_off, exit_proc_off, _chk_unload_off,
        _mod_type, _flags,
    ) = struct.unpack_from("<22I", raw, 0x2A)

    if code_sz == 0 or code_off < NETWARE_NLM_HDR_SIZE or code_off + code_sz > len(raw):
        raise ValueError(f"Invalid NetWare NLM code bounds: off={code_off}, size={code_sz}, file={len(raw)}")
    if data_sz > 0 and (data_off < NETWARE_NLM_HDR_SIZE or data_off + data_sz > len(raw)):
        raise ValueError(f"Invalid NetWare NLM data bounds: off={data_off}, size={data_sz}, file={len(raw)}")
    if data_sz > 0 and not (code_off + code_sz <= data_off or data_off + data_sz <= code_off):
        raise ValueError("NetWare NLM code and data regions overlap")
    if code_start_off >= code_sz:
        raise ValueError(f"NetWare NLM code_start_offset 0x{code_start_off:x} out of range (code_sz=0x{code_sz:x})")

    code_bytes = raw[code_off : code_off + code_sz]
    data_bytes = raw[data_off : data_off + data_sz] if data_sz > 0 else b""

    code_va = 0x00100000
    data_va = _align_up(code_va + max(code_sz, 1), 0x1000)
    total_data = data_sz + bss_sz
    img_size = _align_up((data_va - code_va) + max(total_data, 0x1000), 0x1000)
    img = bytearray(img_size)
    img[0 : code_sz] = code_bytes
    if data_sz > 0:
        d_rel = data_va - code_va
        img[d_rel : d_rel + data_sz] = data_bytes

    sections = [
        SectionInfo(
            name=".text",
            vaddr=code_va,
            vsize=code_sz,
            raw_size=code_sz,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        SectionInfo(
            name=".data",
            vaddr=data_va,
            vsize=max(total_data, 1),
            raw_size=data_sz,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    ]

    exports: Dict[str, int] = {
        "_Prelude": code_va + code_start_off,
        "_Stop": code_va + exit_proc_off,
    }
    if pub_off and pub_cnt:
        cur = pub_off
        for _ in range(pub_cnt):
            if cur >= len(raw):
                break
            slen = raw[cur]
            cur += 1
            if cur + slen + 4 > len(raw):
                break
            sname = raw[cur : cur + slen].decode("ascii", errors="replace")
            cur += slen
            val = struct.unpack_from("<I", raw, cur)[0]
            cur += 4
            is_code = bool(val & 0x80000000)
            off_val = val & 0x7FFFFFFF
            exports[sname] = (code_va + off_val) if is_code else (data_va + off_val)

    return LoadedDriver(
        name=name or mod_name or "netware.nlm",
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="NETWARE_NLM",
        arch="x86_32",
        image_base=code_va,
        entry_va=code_va + code_start_off,
        image=img,
        sections=sections,
        exports=exports,
    )


def parse_palm_prc(
    raw: bytes,
    name: str = "driver.prc",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic Palm OS `.PRC` (78-byte PDB resource DB, Motorola 68000) into LoadedDriver."""
    if len(raw) < PALM_PRC_HDR_SIZE:
        raise ValueError(f"Palm OS PRC too short ({len(raw)} < {PALM_PRC_HDR_SIZE})")

    db_name = raw[:32].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    attrs, _ver = struct.unpack_from(">HH", raw, 0x20)
    if not (attrs & PALM_PRC_ATTR_RESDB):
        raise ValueError(f"Palm PRC missing dmHdrAttrResDB (0x0001) flag (got 0x{attrs:04x})")

    db_type = raw[0x3C:0x40]
    creator = raw[0x40:0x44]
    num_records = struct.unpack_from(">H", raw, 0x4C)[0]
    if num_records < 1:
        raise ValueError("Palm PRC contains zero resource records")
    table_end = PALM_PRC_HDR_SIZE + num_records * 10
    if table_end > len(raw):
        raise ValueError(f"Palm PRC resource table truncated ({table_end} > {len(raw)})")

    entries: List[Tuple[bytes, int, int]] = []
    for i in range(num_records):
        eoff = PALM_PRC_HDR_SIZE + i * 10
        rtype = raw[eoff : eoff + 4]
        rid, roff = struct.unpack_from(">HI", raw, eoff + 4)
        if roff < table_end or roff > len(raw):
            raise ValueError(f"Palm PRC resource {i} offset 0x{roff:x} out of bounds")
        entries.append((rtype, rid, roff))

    # Extract resource payloads using ascending offsets
    sorted_by_off = sorted(enumerate(entries), key=lambda x: x[1][2])
    resources: Dict[Tuple[bytes, int], bytes] = {}
    for pos, (_orig_idx, (rtype, rid, roff)) in enumerate(sorted_by_off):
        end_off = sorted_by_off[pos + 1][1][2] if pos + 1 < len(sorted_by_off) else len(raw)
        if end_off < roff:
            raise ValueError("Palm PRC resource offsets are not monotonic")
        resources[(rtype, rid)] = raw[roff:end_off]

    if (b"code", 1) not in resources or len(resources[(b"code", 1)]) == 0:
        raise ValueError("Palm PRC missing required non-empty code#1 resource")

    code_bytes = resources[(b"code", 1)]
    data_bytes = resources.get((b"data", 0), b"")

    code_va = 0x00010000
    # Place data#0 immediately contiguous after code#1 so PC-relative LEA data_start(PC), A6 resolves exactly
    data_va = code_va + len(code_bytes)
    img_len = _align_up(len(code_bytes) + len(data_bytes) + 0x100, 0x100)
    img = bytearray(img_len)
    img[0 : len(code_bytes)] = code_bytes
    if data_bytes:
        img[len(code_bytes) : len(code_bytes) + len(data_bytes)] = data_bytes

    sections = [
        SectionInfo(
            name="code#1",
            vaddr=code_va,
            vsize=len(code_bytes),
            raw_size=len(code_bytes),
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
    ]
    if data_bytes:
        sections.append(
            SectionInfo(
                name="data#0",
                vaddr=data_va,
                vsize=len(data_bytes),
                raw_size=len(data_bytes),
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    exports = {
        "code#1": code_va,
        "PalmLibEntry": code_va,
    }

    drv = LoadedDriver(
        name=name or db_name or "palmos.prc",
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="PALM_PRC",
        arch="m68k",
        image_base=code_va,
        entry_va=code_va,
        image=img,
        sections=sections,
        exports=exports,
    )
    drv.palm_meta = {  # type: ignore[attr-defined]
        "db_name": db_name,
        "attributes": attrs,
        "type": db_type.decode("latin-1", errors="replace"),
        "creator": creator.decode("latin-1", errors="replace"),
        "num_records": num_records,
        "resources": [f"{rt.decode('latin-1', errors='replace')}#{rid}" for rt, rid, _ in entries],
    }
    return drv


def parse_symbian_e32(
    raw: bytes,
    name: str = "driver.ldd",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic Symbian OS `E32Image` (`SYMBIAN_E32`, ARM32 Thumb-2) into LoadedDriver."""
    if len(raw) < SYMBIAN_E32_HDR_SIZE:
        raise ValueError(f"Symbian E32Image too short ({len(raw)} < {SYMBIAN_E32_HDR_SIZE})")

    uid1, uid2, uid3, uid_csum = struct.unpack_from("<4I", raw, 0x00)
    sig = raw[0x10:0x14]
    if sig != SYMBIAN_EPOC_SIG:
        raise ValueError(f"Invalid Symbian E32Image EPOC signature at 0x10: {sig!r}")

    exp_csum = _symbian_uid_checksum(uid1, uid2, uid3)
    if uid_csum != exp_csum:
        raise ValueError(f"Symbian E32Image UID checksum mismatch: got 0x{uid_csum:08x}, expected 0x{exp_csum:08x}")

    cpu_id = struct.unpack_from("<I", raw, 0x14)[0]
    if cpu_id != SYMBIAN_CPU_ARMV4:
        raise ValueError(f"Unsupported Symbian E32Image CPU id 0x{cpu_id:04x} (expected 0x{SYMBIAN_CPU_ARMV4:04x})")

    code_size, data_size = struct.unpack_from("<II", raw, 0x34)
    bss_size, entry_off, code_base, data_base = struct.unpack_from("<4I", raw, 0x48)
    _dll_refs, export_off, export_cnt, _text_sz, code_off, data_off = struct.unpack_from("<6I", raw, 0x58)

    if code_size == 0 or code_off < SYMBIAN_E32_HDR_SIZE or code_off + code_size > len(raw):
        raise ValueError(f"Invalid Symbian E32Image code bounds: off={code_off}, size={code_size}, file={len(raw)}")
    if data_size > 0 and (data_off < SYMBIAN_E32_HDR_SIZE or data_off + data_size > len(raw)):
        raise ValueError(f"Invalid Symbian E32Image data bounds: off={data_off}, size={data_size}, file={len(raw)}")
    if data_size > 0 and not (code_off + code_size <= data_off or data_off + data_size <= code_off):
        raise ValueError("Symbian E32Image code and data regions overlap")
    if (entry_off & ~1) >= code_size:
        raise ValueError(f"Symbian E32Image entry offset 0x{entry_off:x} exceeds code_size 0x{code_size:x}")

    code_bytes = raw[code_off : code_off + code_size]
    data_bytes = raw[data_off : data_off + data_size] if data_size > 0 else b""

    if data_base < code_base + code_size:
        data_base = _align_up(code_base + code_size, 0x1000)
    span = (data_base - code_base) + max(data_size + bss_size, 0x1000)
    img_size = _align_up(span, 0x1000)
    img = bytearray(img_size)
    img[0 : code_size] = code_bytes
    if data_size > 0:
        d_rel = data_base - code_base
        img[d_rel : d_rel + data_size] = data_bytes

    entry_va = (code_base + entry_off) & ~1
    sections = [
        SectionInfo(
            name=".text",
            vaddr=code_base,
            vsize=code_size,
            raw_size=code_size,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        ),
        SectionInfo(
            name=".data",
            vaddr=data_base,
            vsize=max(data_size + bss_size, 1),
            raw_size=data_size,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        ),
    ]

    exports: Dict[str, int] = {"E32Dll": entry_va}
    if export_off and export_cnt and export_off + export_cnt * 4 <= len(raw):
        for idx in range(export_cnt):
            eval_va = struct.unpack_from("<I", raw, export_off + idx * 4)[0]
            if code_base <= (eval_va & ~1) < code_base + code_size:
                exports[f"Ordinal_{idx + 1}"] = eval_va & ~1

    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="SYMBIAN_E32",
        arch="arm32",
        image_base=code_base,
        entry_va=entry_va,
        image=img,
        sections=sections,
        exports=exports,
    )
    drv.symbian_meta = {  # type: ignore[attr-defined]
        "uid1": uid1,
        "uid2": uid2,
        "uid3": uid3,
        "uid_checksum": uid_csum,
        "cpu": cpu_id,
        "code_base": code_base,
        "data_base": data_base,
        "export_count": export_cnt,
    }
    return drv


def parse_openvms_alpha_exe(
    raw: bytes,
    name: str = "driver.exe",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic OpenVMS Alpha `.EXE` (512-byte EIHD + ISDs + Alpha AXP code) into LoadedDriver."""
    if len(raw) < OPENVMS_EIHD_SIZE:
        raise ValueError(f"OpenVMS Alpha EXE too short ({len(raw)} < {OPENVMS_EIHD_SIZE})")

    major_id, minor_id, hdr_size, isdoff = struct.unpack_from("<4I", raw, 0x00)
    if major_id != OPENVMS_EIHD_MAJOR:
        raise ValueError(f"Invalid OpenVMS EIHD major ID {major_id} (expected {OPENVMS_EIHD_MAJOR})")
    if hdr_size != OPENVMS_EIHD_SIZE:
        raise ValueError(f"Invalid OpenVMS EIHD size {hdr_size} (expected {OPENVMS_EIHD_SIZE})")
    if isdoff != OPENVMS_EIHD_ISDOFF:
        raise ValueError(f"Invalid OpenVMS EIHD isdoff 0x{isdoff:x} (expected 0x{OPENVMS_EIHD_ISDOFF:x})")

    imgtype = struct.unpack_from("<I", raw, 0x34)[0]
    ident = struct.unpack_from("<I", raw, 0x54)[0]
    if ident != OPENVMS_EIHD_IDENT:
        raise ValueError(f"Invalid OpenVMS EIHD ident 0x{ident:08x} (expected 0x{OPENVMS_EIHD_IDENT:08x})")

    stored_crc = struct.unpack_from("<I", raw, 0x1FC)[0]
    calc_crc = zlib.crc32(raw[:0x1FC]) & 0xFFFFFFFF
    if stored_crc != calc_crc:
        raise ValueError(f"OpenVMS EIHD header CRC mismatch: got 0x{stored_crc:08x}, expected 0x{calc_crc:08x}")

    code_va, entry_va = struct.unpack_from("<QQ", raw, 0x20)
    # Parse ISDs starting at isdoff (each 32 bytes: va64, file_off64, size64, flags32, pad32; 0-terminated)
    isds: List[Dict[str, int]] = []
    cur = isdoff
    while cur + 32 <= 0x1FC:
        va, foff, sz, flg, _pad = struct.unpack_from("<QQQII", raw, cur)
        if sz == 0 and va == 0:
            break
        if foff < OPENVMS_EIHD_SIZE or foff + sz > len(raw):
            raise ValueError(f"OpenVMS ISD out of bounds: off={foff}, size={sz}, file={len(raw)}")
        isds.append({"va": va, "offset": foff, "size": sz, "flags": flg})
        cur += 32

    if not isds:
        raise ValueError("OpenVMS Alpha EXE contains zero Image Section Descriptors")

    min_va = min(d["va"] for d in isds)
    max_end = max(d["va"] + d["size"] for d in isds)
    img_len = _align_up(max(max_end - min_va, 0x1000), 0x1000)
    img = bytearray(img_len)
    sections: List[SectionInfo] = []
    for idx, d in enumerate(isds):
        ch = 0
        if d["flags"] & OPENVMS_ISD_READ:
            ch |= IMAGE_SCN_MEM_READ
        if d["flags"] & OPENVMS_ISD_WRITE:
            ch |= IMAGE_SCN_MEM_WRITE
        if d["flags"] & OPENVMS_ISD_EXEC:
            ch |= IMAGE_SCN_MEM_EXECUTE
        rel = d["va"] - min_va
        img[rel : rel + d["size"]] = raw[d["offset"] : d["offset"] + d["size"]]
        sec_name = ".text" if (d["flags"] & OPENVMS_ISD_EXEC) else f".data{'' if idx == 1 else idx}"
        sections.append(
            SectionInfo(
                name=sec_name,
                vaddr=d["va"],
                vsize=d["size"],
                raw_size=d["size"],
                characteristics=ch,
            )
        )

    img_ident = raw[OPENVMS_EIHD_IMGIDOFF : OPENVMS_EIHD_IMGIDOFF + 64].split(b"\x00", 1)[0].decode(
        "ascii", errors="replace"
    )

    pdata_funcs = [
        PdataFunc(begin_va=s.vaddr, end_va=s.vaddr + s.vsize, prolog_end_va=s.vaddr)
        for s in sections
        if s.executable and s.vsize >= 4
    ]

    drv = LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="OPENVMS_ALPHA_EXE",
        arch="alpha_le",
        image_base=min_va,
        entry_va=entry_va or code_va,
        image=img,
        sections=sections,
        exports={"VMS_Alpha_Entry": entry_va or code_va},
        pdata_funcs=pdata_funcs,
    )
    drv.openvms_meta = {  # type: ignore[attr-defined]
        "major_id": major_id,
        "minor_id": minor_id,
        "hdr_size": hdr_size,
        "imgtype": imgtype,
        "img_ident": img_ident,
        "isd_count": len(isds),
    }
    return drv


# ============================================================================
# 1. QNX Neutrino RTOS (`qnx_neutrino_x86_64`, `qnx_neutrino_arm64`)
# ============================================================================

_QNX_NOTE_C = r"""
/* Authentic QNX Neutrino ELF Note (.note.qnx, name="QNX\0") */
typedef struct {
    uint32_t namesz;
    uint32_t descsz;
    uint32_t type;
    char     name[4];
    uint32_t desc[4];
} janus_qnx_note_t;

__attribute__((section(".note.qnx"), aligned(4), used))
static const janus_qnx_note_t g_janus_qnx_note = {
    4u,
    16u,
    1u, /* QNT_CORE_SYSINFO / QNX Neutrino RTOS driver note */
    {'Q', 'N', 'X', '\0'},
    {0x00070100u, 0x4A414E55u, 0x53414F54u, 0x00000001u}
};
"""


def audit_qnx_neutrino(
    so_path: Union[str, Path],
    target: str = "qnx_neutrino_x86_64",
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit a QNX Neutrino RTOS ELF64 shared driver object."""
    p = Path(so_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    expected_em = EM_X86_64 if target == "qnx_neutrino_x86_64" else EM_AARCH64
    t_arch = "x86_64" if target == "qnx_neutrino_x86_64" else "arm64"

    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return IndustrialEmbeddedAudit(
            path=str(p), target=target, platform="qnx_neutrino", framework=framework,
            source_arch=source_arch, target_arch=t_arch, fmt="ELF64",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(meta.get("error", "ELF parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF64" or meta["endian"] != "little":
        errors.append(f"Expected ELF64 LSB, got {meta['elf_class']} {meta['endian']}")
    if meta["e_type"] != ET_DYN:
        errors.append(f"Expected ET_DYN (3), got {meta['e_type']}")
    if meta["e_machine"] != expected_em:
        errors.append(f"Expected e_machine={expected_em}, got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    note_sec = meta["sections_by_name"].get(".note.qnx")
    has_qnx_note = False
    if note_sec is None:
        errors.append("Missing .note.qnx section")
    elif b"QNX\x00" not in note_sec["bytes"]:
        errors.append(".note.qnx missing QNX\\x00 note identifier")
    else:
        has_qnx_note = True

    exported = set(meta["exported_symbols"])
    for sym in QNX_REQUIRED_EXPORTS:
        if sym not in exported:
            errors.append(f"Missing required QNX export: {sym}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target=target,
        platform="qnx_neutrino",
        framework=framework,
        source_arch=source_arch,
        target_arch=t_arch,
        fmt="ELF64",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]),
        rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]),
        exported_symbols=list(meta["exported_symbols"]),
        metadata={
            "e_machine": meta["e_machine"],
            "e_type": meta["e_type"],
            "has_qnx_note": has_qnx_note,
            "has_gnu_stack": meta["has_gnu_stack"],
            "gnu_stack_exec": meta["gnu_stack_exec"],
        },
        native_cc_compiled=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_qnx_neutrino_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "qnx_neutrino_x86_64",
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into a QNX Neutrino RTOS ELF64 shared object (`.so`)."""
    if target not in ("qnx_neutrino_x86_64", "qnx_neutrino_arm64"):
        raise ValueError(f"Unsupported QNX target {target!r}")
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_{target}"
    c_path = od / f"{stem}.c"
    o_path = od / f"{stem}.o"
    so_path = od / f"{stem}.so"

    c_src = f"""{_guest_runner_c(lift)}
{_QNX_NOTE_C}

__attribute__((visibility("default"), used))
int32_t janus_qnx_resmgr_init(void *dispatch_ctx, const char *dev_path) {{
    (void)dispatch_ctx;
    (void)dev_path;
    return janus_run_lifted_guest();
}}

__attribute__((visibility("default"), used))
int32_t janus_qnx_driver_entry(void *dll_hdl, void *cfg) {{
    (void)dll_hdl;
    (void)cfg;
    return janus_qnx_resmgr_init((void *)0, "/dev/janus0");
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    triple = "x86_64-unknown-linux-gnu" if target == "qnx_neutrino_x86_64" else "aarch64-unknown-linux-gnu"

    cc_cmd = [
        clang, "-x", "c", "-target", triple, opt_level,
        "-fPIC", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(o_path),
    ]
    _run_cmd(cc_cmd, f"QNX clang ({target})")

    ld_cmd = [
        ld_lld, "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "relro", "-z", "now",
        "-e", "janus_qnx_driver_entry",
        "-o", str(so_path), str(o_path),
    ]
    _run_cmd(ld_cmd, f"QNX ld.lld ({target})")

    aud = audit_qnx_neutrino(so_path, target=target, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# 2. Wind River VxWorks DKM (`vxworks_dkm_arm64`, `vxworks_dkm_ppc_be`)
# ============================================================================

def audit_vxworks_dkm(
    out_path: Union[str, Path],
    target: str = "vxworks_dkm_arm64",
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit a Wind River VxWorks Downloadable Kernel Module (`.out`, `ET_REL`)."""
    p = Path(out_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    is_a64 = (target == "vxworks_dkm_arm64")
    exp_cls = "ELF64" if is_a64 else "ELF32"
    exp_end = "little" if is_a64 else "big"
    exp_em = EM_AARCH64 if is_a64 else EM_PPC
    t_arch = "arm64" if is_a64 else "ppc_be"

    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return IndustrialEmbeddedAudit(
            path=str(p), target=target, platform="vxworks_dkm", framework=framework,
            source_arch=source_arch, target_arch=t_arch, fmt=exp_cls,
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(meta.get("error", "ELF parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != exp_cls or meta["endian"] != exp_end:
        errors.append(f"Expected {exp_cls} {exp_end}, got {meta['elf_class']} {meta['endian']}")
    if meta["e_type"] != ET_REL:
        errors.append(f"Expected ET_REL (1), got {meta['e_type']}")
    if meta["e_machine"] != exp_em:
        errors.append(f"Expected e_machine={exp_em}, got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}")

    has_vx_info = ".vxworks.info" in meta["sections_by_name"]
    if not has_vx_info:
        errors.append("Missing .vxworks.info metadata section")

    exported = set(meta["exported_symbols"])
    for sym in VXWORKS_REQUIRED_EXPORTS:
        if sym not in exported:
            errors.append(f"Missing required VxWorks DKM export: {sym}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target=target,
        platform="vxworks_dkm",
        framework=framework,
        source_arch=source_arch,
        target_arch=t_arch,
        fmt=exp_cls,
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]),
        rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]),
        exported_symbols=list(meta["exported_symbols"]),
        metadata={
            "e_machine": meta["e_machine"],
            "e_type": meta["e_type"],
            "endian": meta["endian"],
            "has_vxworks_info": has_vx_info,
        },
        native_cc_compiled=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_vxworks_dkm_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "vxworks_dkm_arm64",
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into a Wind River VxWorks DKM (`.out`, `ET_REL`)."""
    if target not in ("vxworks_dkm_arm64", "vxworks_dkm_ppc_be"):
        raise ValueError(f"Unsupported VxWorks DKM target {target!r}")
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_{target}"
    c_path = od / f"{stem}.c"
    dkm_path = od / f"{stem}.out"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((section(".vxworks.info"), used))
static const char g_janus_vxworks_info[] =
    "VxWorks-DKM;ABI=7.0;JANUS-AOT;target={target};framework={norm_fw};source={lift.arch}";

__attribute__((visibility("default"), used))
int32_t janus_vxworks_init(void *vx_dev) {{
    (void)vx_dev;
    return janus_run_lifted_guest();
}}

__attribute__((visibility("default"), used))
int32_t janus_vxworks_unload(void *vx_dev) {{
    (void)vx_dev;
    return 0;
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    is_ppc = (target == "vxworks_dkm_ppc_be")
    triple = "powerpc-unknown-eabi" if is_ppc else "aarch64-unknown-linux-gnu"
    cc_cmd = [
        clang, "-x", "c", "-target", triple, opt_level,
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
    ]
    if is_ppc:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
        ]
    cc_cmd += ["-c", str(c_path), "-o", str(dkm_path)]
    _run_cmd(cc_cmd, f"VxWorks clang ({target})")

    aud = audit_vxworks_dkm(dkm_path, target=target, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# 3. Windows CE / Pocket PC / Windows Mobile (`wince_arm32_dll`, `wince_x86_32_dll`)
# ============================================================================

def _patch_wince_subsystem_and_checksum(dll_path: Path) -> None:
    """Patch PE32 OptionalHeader.Subsystem to 9 (WINDOWSCE) and recompute authentic PE CheckSum."""
    ba = bytearray(dll_path.read_bytes())
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    # OptionalHeader starts at lfanew + 24; Subsystem is at +0x44 (uint16), CheckSum at +0x40 (uint32)
    struct.pack_into("<H", ba, lfanew + 24 + 0x44, IMAGE_SUBSYSTEM_WINDOWS_CE_GUI)
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, 0)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    csum = pe_tmp.generate_checksum() & 0xFFFFFFFF
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, csum)
    dll_path.write_bytes(bytes(ba))


def audit_wince_dll(
    dll_path: Union[str, Path],
    target: str = "wince_arm32_dll",
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit a Windows CE PE32 stream interface driver DLL (Subsystem=9, valid checksum, W^X clean)."""
    p = Path(dll_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    is_arm = (target == "wince_arm32_dll")
    exp_mach = IMAGE_FILE_MACHINE_ARMNT if is_arm else IMAGE_FILE_MACHINE_I386
    t_arch = "arm32" if is_arm else "x86_32"

    errors: List[str] = []
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return IndustrialEmbeddedAudit(
            path=str(p), target=target, platform="wince_dll", framework=framework,
            source_arch=source_arch, target_arch=t_arch, fmt="PE32",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[f"PE parse failed: {exc}"],
        )

    if pe.FILE_HEADER.Machine != exp_mach:
        errors.append(f"Machine 0x{pe.FILE_HEADER.Machine:04x} != expected 0x{exp_mach:04x}")
    if pe.OPTIONAL_HEADER.Magic != 0x10B:
        errors.append(f"OptionalHeader.Magic 0x{pe.OPTIONAL_HEADER.Magic:x} != PE32 (0x10B)")

    subsys = int(pe.OPTIONAL_HEADER.Subsystem)
    if subsys != IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
        errors.append(f"Subsystem {subsys} != IMAGE_SUBSYSTEM_WINDOWS_CE_GUI (9)")

    csum_ok = bool(pe.verify_checksum())
    if not csum_ok:
        errors.append("PE checksum verification failed")

    rwx_sections = [
        s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE) and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]
    if rwx_sections:
        errors.append(f"W^X violation: RWX PE sections present: {rwx_sections}")

    exported: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exported.append(exp.name.decode("latin-1", errors="replace"))
    exp_set = set(exported)
    for req in WINCE_REQUIRED_EXPORTS:
        if req not in exp_set:
            errors.append(f"Missing required WinCE stream driver export: {req}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target=target,
        platform="wince_dll",
        framework=framework,
        source_arch=source_arch,
        target_arch=t_arch,
        fmt="PE32",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=(len(rwx_sections) == 0),
        rwx_sections=rwx_sections,
        rwx_segments=[],
        section_count=len(pe.sections),
        exported_symbols=sorted(exported),
        metadata={
            "machine": f"0x{pe.FILE_HEADER.Machine:04x}",
            "subsystem": subsys,
            "checksum_valid": csum_ok,
            "nx_compat": bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
            "dynamic_base": bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        },
        native_cc_compiled=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_wince_dll_target(
    source: Union[LoadedDriver, LiftResult],
    target: str = "wince_arm32_dll",
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into a Windows CE PE32 stream interface DLL (`Subsystem=9`)."""
    if target not in ("wince_arm32_dll", "wince_x86_32_dll"):
        raise ValueError(f"Unsupported WinCE target {target!r}")
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_{target}"
    c_path = od / f"{stem}.c"
    obj_path = od / f"{stem}.obj"
    dll_path = od / f"{stem}.dll"

    c_src = f"""{_guest_runner_c(lift)}

/* Windows CE Stream Interface Driver Exports (JAN_ prefix) */
__declspec(dllexport) uint32_t JAN_Init(uint32_t dwContext, uint32_t lpvBusContext) {{
    (void)dwContext; (void)lpvBusContext;
    return (uint32_t)janus_run_lifted_guest();
}}

__declspec(dllexport) int32_t JAN_Deinit(uint32_t hDeviceContext) {{
    (void)hDeviceContext;
    return 1;
}}

__declspec(dllexport) uint32_t JAN_Open(uint32_t hDeviceContext, uint32_t AccessCode, uint32_t ShareMode) {{
    (void)AccessCode; (void)ShareMode;
    return hDeviceContext ? hDeviceContext : 1u;
}}

__declspec(dllexport) int32_t JAN_IOControl(
    uint32_t hOpenContext, uint32_t dwCode,
    const uint8_t *pBufIn, uint32_t dwLenIn,
    uint8_t *pBufOut, uint32_t dwLenOut, uint32_t *pdwActualOut
) {{
    (void)hOpenContext; (void)dwCode; (void)pBufIn; (void)dwLenIn; (void)pBufOut; (void)dwLenOut;
    if (pdwActualOut) *pdwActualOut = 0u;
    return 1;
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    lld_link = _find_lld_link()
    is_arm = (target == "wince_arm32_dll")
    triple = "armv7-pc-windows-msvc" if is_arm else "i686-pc-windows-msvc"
    lld_mach = "arm" if is_arm else "x86"

    cc_cmd = [
        clang, "-x", "c", "-target", triple, opt_level,
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
        "-D__int128=_BitInt(128)",
        "-D__uint128_t=unsigned _BitInt(128)",
        "-D__int128_t=signed _BitInt(128)",
        "-DJANUS_NO_MUSTTAIL",
        "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
        "-c", str(c_path), "-o", str(obj_path),
    ]
    _run_cmd(cc_cmd, f"WinCE clang ({target})")

    # lld-link rejects /SUBSYSTEM:WINDOWSCE directly; link with /SUBSYSTEM:WINDOWS then patch Subsystem=9 + CheckSum.
    ld_cmd = [
        lld_link,
        f"/machine:{lld_mach}",
        "/DLL",
        "/NOENTRY",
        "/SUBSYSTEM:WINDOWS",
        "/NODEFAULTLIB",
        "/DYNAMICBASE",
        "/NXCOMPAT",
        "/TIMESTAMP:0",
        "/BREPRO",
        "/EXPORT:JAN_Init",
        "/EXPORT:JAN_Deinit",
        "/EXPORT:JAN_Open",
        "/EXPORT:JAN_IOControl",
        f"/OUT:{dll_path}",
        str(obj_path),
    ]
    if not is_arm:
        ld_cmd.insert(2, "/SAFESEH:NO")
    _run_cmd(ld_cmd, f"WinCE lld-link ({target})")

    _patch_wince_subsystem_and_checksum(dll_path)

    aud = audit_wince_dll(dll_path, target=target, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# 4. Novell NetWare Loadable Module (`netware_nlm_i386`)
# ============================================================================

def _link_flat_elf32_code_data(
    obj_path: Path,
    work_dir: Path,
    *,
    code_va: int,
    data_va: int,
    entry_sym: str,
    extra_syms: Sequence[str] = (),
) -> Tuple[bytes, bytes, int, Dict[str, int]]:
    """Link an ELF32 relocatable object at fixed VAs via ld.lld and extract contiguous .text and .data blobs."""
    ld_lld = _find_ld_lld()
    lds_path = work_dir / "flat.ld"
    elf_path = work_dir / "linked.elf"
    lds_path.write_text(
        f"""ENTRY({entry_sym})
SECTIONS {{
  . = 0x{code_va:08x};
  .text : {{
    *(.text.entry)
    *(.text*)
    *(.rodata*)
  }}
  . = 0x{data_va:08x};
  .data : {{
    *(.data*)
    *(.bss*)
    *(COMMON)
  }}
}}
""",
        encoding="utf-8",
    )
    _run_cmd(
        [ld_lld, "-nostdlib", "-static", "-T", str(lds_path), "-o", str(elf_path), str(obj_path)],
        f"ld.lld flat link ({entry_sym})",
    )
    raw = elf_path.read_bytes()
    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        raise RuntimeError(f"Failed to parse flat-linked ELF: {meta.get('error')}")

    text_sec = meta["sections_by_name"].get(".text")
    if text_sec is None or len(text_sec["bytes"]) == 0:
        raise RuntimeError("Flat-linked ELF missing .text section")
    code_bytes = bytes(text_sec["bytes"])
    actual_code_va = int(text_sec["addr"])

    data_sec = meta["sections_by_name"].get(".data")
    if data_sec is not None and data_sec["size"] > 0:
        d_raw = bytes(data_sec["bytes"])
        if len(d_raw) < data_sec["size"]:
            d_raw = d_raw + b"\x00" * (data_sec["size"] - len(d_raw))
        data_bytes = d_raw
        actual_data_va = int(data_sec["addr"])
    else:
        data_bytes = b"\x00" * 16
        actual_data_va = data_va

    sym_vals = meta["sym_values"]
    if entry_sym not in sym_vals:
        raise RuntimeError(f"Entry symbol {entry_sym!r} missing from linked ELF")
    entry_off = sym_vals[entry_sym] - actual_code_va
    resolved: Dict[str, int] = {
        entry_sym: sym_vals[entry_sym],
        "__code_va": actual_code_va,
        "__data_va": actual_data_va,
    }
    for s in extra_syms:
        if s in sym_vals:
            resolved[s] = sym_vals[s]
    return code_bytes, data_bytes, entry_off, resolved


def _pack_netware_nlm(
    module_name: str,
    code_bytes: bytes,
    data_bytes: bytes,
    code_start_off: int,
    exit_proc_off: int,
    publics: Sequence[Tuple[str, int, bool]],
) -> bytes:
    """Package compiled i386 code + data + public symbols into an authentic Novell NetWare v4 `.NLM`."""
    mname_b = module_name.encode("ascii", errors="replace")[:13]
    code_off = _align_up(NETWARE_NLM_HDR_SIZE, 16)
    data_off = _align_up(code_off + len(code_bytes), 16)

    pub_blob = bytearray()
    for sym_name, sym_off, is_code in publics:
        sb = sym_name.encode("ascii", errors="replace")[:255]
        pub_blob.append(len(sb))
        pub_blob.extend(sb)
        encoded = (sym_off & 0x7FFFFFFF) | (0x80000000 if is_code else 0)
        pub_blob.extend(struct.pack("<I", encoded))
    pub_off = _align_up(data_off + len(data_bytes), 16) if publics else 0

    hdr = bytearray(NETWARE_NLM_HDR_SIZE)
    hdr[0x00:0x18] = NETWARE_NLM_MAGIC
    struct.pack_into("<I", hdr, 0x18, NETWARE_NLM_VERSION)
    hdr[0x1C] = len(mname_b)
    hdr[0x1D : 0x1D + len(mname_b)] = mname_b

    struct.pack_into(
        "<22I",
        hdr,
        0x2A,
        code_off, len(code_bytes),
        data_off, len(data_bytes),
        0,                  # uninitialized_data_size
        0, 0,               # custom_data
        0, 0,               # module_deps
        0, 0,               # reloc_fixups
        0, 0,               # external_refs
        pub_off, len(publics),
        0, 0,               # debug_info
        code_start_off,
        exit_proc_off,
        exit_proc_off,      # check_unload_offset
        0,                  # module_type (driver/general)
        0,                  # flags
    )

    out = bytearray(hdr)
    out.extend(b"\x00" * (code_off - len(out)))
    out.extend(code_bytes)
    out.extend(b"\x00" * (data_off - len(out)))
    out.extend(data_bytes)
    if publics:
        out.extend(b"\x00" * (pub_off - len(out)))
        out.extend(pub_blob)
    return bytes(out)


def audit_netware_nlm(
    nlm_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit a Novell NetWare v4 Loadable Module (`.NLM`, i386)."""
    p = Path(nlm_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    try:
        drv = parse_netware_nlm(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return IndustrialEmbeddedAudit(
            path=str(p), target="netware_nlm_i386", platform="netware_nlm", framework=framework,
            source_arch=source_arch, target_arch="x86_32", fmt="NETWARE_NLM",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(exc)],
        )

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"NetWare NLM W^X violation: RWX sections {rwx}")
    for req in NETWARE_REQUIRED_EXPORTS:
        if req not in drv.exports:
            errors.append(f"Missing required NetWare NLM export: {req}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target="netware_nlm_i386",
        platform="netware_nlm",
        framework=framework,
        source_arch=source_arch,
        target_arch="x86_32",
        fmt="NETWARE_NLM",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        metadata={
            "nlm_version": NETWARE_NLM_VERSION,
            "entry_va": f"0x{drv.entry_va:08x}",
            "code_bytes": drv.sections[0].raw_size if drv.sections else 0,
            "data_bytes": drv.sections[1].raw_size if len(drv.sections) > 1 else 0,
        },
        native_cc_compiled=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_netware_nlm_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into an authentic Novell NetWare Loadable Module (`.NLM`, i386)."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_netware_nlm_i386"
    c_path = od / f"{stem}.c"
    nlm_path = od / f"{stem}.nlm"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t _Prelude(void *nlm_handle, void *screen_id) {{
    (void)nlm_handle; (void)screen_id;
    return janus_run_lifted_guest();
}}

__attribute__((visibility("default"), used))
void _Stop(void) {{
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_nlm_") as td:
        wd = Path(td)
        obj_p = wd / "nlm.o"
        cc_cmd = [
            clang, "-x", "c", "-target", "i686-unknown-elf", opt_level,
            "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_p),
        ]
        _run_cmd(cc_cmd, "NetWare NLM clang (i686-unknown-elf)")

        # First pass to measure code size so data_va is page-aligned right after code_va
        code_va = 0x00100000
        tmp_code, _tmp_data, _eoff, _syms = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_va, data_va=0x00200000, entry_sym="_Prelude", extra_syms=("_Stop",)
        )
        data_va = _align_up(code_va + max(len(tmp_code), 1), 0x1000)
        code_bytes, data_bytes, prelude_off, syms = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_va, data_va=data_va, entry_sym="_Prelude", extra_syms=("_Stop",)
        )
        actual_code_va = syms["__code_va"]
        stop_off = syms.get("_Stop", actual_code_va) - actual_code_va

    nlm_raw = _pack_netware_nlm(
        module_name=f"{_sanitize_ident(lift.prefix)[:8].upper()}.NLM",
        code_bytes=code_bytes,
        data_bytes=data_bytes,
        code_start_off=prelude_off,
        exit_proc_off=stop_off,
        publics=[
            ("_Prelude", prelude_off, True),
            ("_Stop", stop_off, True),
        ],
    )
    nlm_path.write_bytes(nlm_raw)

    aud = audit_netware_nlm(nlm_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# 5. Enterprise OpenVMS & HP-UX (`openvms_alpha_exe`, `openvms_ia64_elf`, `hpux_ia64_elf`)
# ============================================================================

def _pack_openvms_alpha_exe(
    img_ident: str,
    code_va: int,
    entry_va: int,
    code_bytes: bytes,
    data_va: int,
    data_bytes: bytes,
) -> bytes:
    """Package 64-bit DEC Alpha AXP code + data into an authentic 512-byte EIHD OpenVMS Alpha `.EXE`."""
    code_off = OPENVMS_EIHD_SIZE
    data_off = _align_up(code_off + len(code_bytes), 512)

    hdr = bytearray(OPENVMS_EIHD_SIZE)
    struct.pack_into(
        "<8I",
        hdr,
        0x00,
        OPENVMS_EIHD_MAJOR,
        OPENVMS_EIHD_MINOR,
        OPENVMS_EIHD_SIZE,
        OPENVMS_EIHD_ISDOFF,
        0,  # activoff
        0,  # symdbgoff
        OPENVMS_EIHD_IMGIDOFF,
        0,  # patchoff
    )
    struct.pack_into("<QQ", hdr, 0x20, code_va, entry_va)
    struct.pack_into("<I", hdr, 0x34, OPENVMS_EIHD_IMGTYPE_EXE)
    struct.pack_into("<I", hdr, 0x4C, 1)  # hdrblkcnt = 1 (512-byte block)
    struct.pack_into("<I", hdr, 0x54, OPENVMS_EIHD_IDENT)

    ident_b = img_ident.encode("ascii", errors="replace")[:63]
    hdr[OPENVMS_EIHD_IMGIDOFF : OPENVMS_EIHD_IMGIDOFF + len(ident_b)] = ident_b

    # Two W^X-separated Image Section Descriptors (ISDs) at 0x100
    struct.pack_into(
        "<QQQII",
        hdr,
        OPENVMS_EIHD_ISDOFF,
        code_va,
        code_off,
        len(code_bytes),
        OPENVMS_ISD_READ | OPENVMS_ISD_EXEC,
        0,
    )
    struct.pack_into(
        "<QQQII",
        hdr,
        OPENVMS_EIHD_ISDOFF + 32,
        data_va,
        data_off,
        len(data_bytes),
        OPENVMS_ISD_READ | OPENVMS_ISD_WRITE,
        0,
    )
    # Zero terminator ISD at +64 already zeroed

    crc = zlib.crc32(bytes(hdr[:0x1FC])) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 0x1FC, crc)

    out = bytearray(hdr)
    out.extend(code_bytes)
    out.extend(b"\x00" * (data_off - len(out)))
    out.extend(data_bytes)
    return bytes(out)


def audit_openvms_alpha_exe(
    exe_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
    native_alpha_recompiled: bool = False,
) -> IndustrialEmbeddedAudit:
    """Audit an OpenVMS Alpha `.EXE` image."""
    p = Path(exe_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    try:
        drv = parse_openvms_alpha_exe(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return IndustrialEmbeddedAudit(
            path=str(p), target="openvms_alpha_exe", platform="openvms_alpha", framework=framework,
            source_arch=source_arch, target_arch="alpha_le", fmt="OPENVMS_ALPHA_EXE",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=False, native_alpha_recompiled=native_alpha_recompiled,
            errors=[str(exc)],
        )

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"OpenVMS Alpha W^X violation: RWX sections {rwx}")
    if drv.arch != "alpha_le" or drv.fmt != "OPENVMS_ALPHA_EXE":
        errors.append(f"Unexpected parsed format/arch: {drv.fmt}/{drv.arch}")

    vms_meta = getattr(drv, "openvms_meta", {})
    return IndustrialEmbeddedAudit(
        path=str(p),
        target="openvms_alpha_exe",
        platform="openvms_alpha",
        framework=framework,
        source_arch=source_arch,
        target_arch="alpha_le",
        fmt="OPENVMS_ALPHA_EXE",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        metadata={
            **vms_meta,
            "entry_va": f"0x{drv.entry_va:016x}",
            "code_bytes": drv.sections[0].raw_size if drv.sections else 0,
            "data_bytes": drv.sections[1].raw_size if len(drv.sections) > 1 else 0,
        },
        native_cc_compiled=native_alpha_recompiled,
        native_alpha_recompiled=native_alpha_recompiled,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_openvms_alpha_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Build an OpenVMS Alpha `.EXE` with authentic 512-byte EIHD header.

    When given an ARM64 LoadedDriver (or LiftResult backed by ARM64), natively recompiles
    directly to 64-bit DEC Alpha AXP machine code via `retro_native_emitters.build_native_alpha_ecoff_target`
    (`native_alpha_recompiled=True`). For other source ISAs, emits a valid OpenVMS Alpha EIHD
    envelope + companion lifted C (`native_alpha_recompiled=False`).
    """
    norm_fw = _normalize_framework(framework)
    drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_openvms_alpha"
    c_path = od / f"{stem}.c"
    exe_path = od / f"{stem}.exe"
    c_path.write_text(c_src, encoding="utf-8")

    native_recompiled = False
    if drv is not None and drv.arch == "arm64":
        with tempfile.TemporaryDirectory(prefix="janus_vms_axp_") as td:
            ecoff_aud = build_native_alpha_ecoff_target(drv, out_dir=td, opt_level=opt_level)
            if not ecoff_aud.valid:
                raise RuntimeError(f"Native Alpha ECOFF recompile failed: {ecoff_aud.errors}")
            ecoff_drv = load_driver_bytes(Path(ecoff_aud.path).read_bytes(), name=f"{stem}.ecoff")
            text_sec = next(s for s in ecoff_drv.sections if s.executable)
            data_sec = next(s for s in ecoff_drv.sections if not s.executable)
            t_off = text_sec.vaddr - ecoff_drv.image_base
            d_off = data_sec.vaddr - ecoff_drv.image_base
            code_bytes = bytes(ecoff_drv.image[t_off : t_off + text_sec.vsize])
            data_bytes = bytes(ecoff_drv.image[d_off : d_off + data_sec.vsize])
            code_va = text_sec.vaddr
            entry_va = ecoff_drv.entry_va
            data_va = data_sec.vaddr
        native_recompiled = True
    else:
        # Portable envelope: valid DEC Alpha `lda v0, 0(zero); ret zero, (ra)` + metadata payload
        code_va = 0x0000000120000000
        entry_va = code_va
        data_va = 0x0000000120010000
        code_bytes = struct.pack("<II", 0x201F0000, 0x6BFA8001)
        data_bytes = f"JANUS-AOT OpenVMS Alpha portable envelope;source={src_arch};fw={norm_fw}\0".encode("ascii")

    raw_exe = _pack_openvms_alpha_exe(
        img_ident=f"JANUS-VMS-AXP-{_sanitize_ident(drv_name)[:20].upper()}",
        code_va=code_va,
        entry_va=entry_va,
        code_bytes=code_bytes,
        data_va=data_va,
        data_bytes=data_bytes,
    )
    exe_path.write_bytes(raw_exe)

    aud = audit_openvms_alpha_exe(
        exe_path,
        framework=norm_fw,
        source_arch=src_arch,
        native_alpha_recompiled=native_recompiled,
    )
    aud.c_source_path = str(c_path)
    return aud


def _pack_ia64_elf64(
    *,
    endian: str,
    osabi: int,
    export_sym: str,
    meta_str: str,
) -> bytes:
    """Build an authentic W^X-clean ELF64 `EM_IA_64=50` container (LSB for OpenVMS, MSB for HP-UX)."""
    ei_data = ELFDATA2LSB if endian == "<" else ELFDATA2MSB
    # Valid 16-byte Itanium IA-64 bundle: MFB template (0x10), nop.m 0; nop.f 0; br.ret.sptk.many b0
    # Bundled in little-endian IA-64 instruction encoding (IA-64 code bundles are always LE per Intel SDM)
    ia64_ret_bundle = bytes([
        0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x00, 0x80, 0x08, 0x00, 0x84, 0x00,
    ])
    text_bytes = ia64_ret_bundle
    data_bytes = meta_str.encode("ascii", errors="replace") + b"\x00"

    shstr_items = [b"", b".text", b".data", b".symtab", b".strtab", b".shstrtab"]
    shstrtab = bytearray()
    sh_name_offs: Dict[bytes, int] = {}
    for item in shstr_items:
        sh_name_offs[item] = len(shstrtab)
        shstrtab.extend(item + b"\x00")

    strtab = bytearray(b"\x00")
    sym_name_off = len(strtab)
    strtab.extend(export_sym.encode("ascii") + b"\x00")

    ehdr_sz = 64
    phdr_sz = 56
    phnum = 3  # PT_LOAD (RX .text), PT_LOAD (RW .data), PT_GNU_STACK (RW)
    phoff = ehdr_sz

    text_off = 0x1000
    text_va = 0x4000000000001000
    data_off = 0x2000
    data_va = 0x4000000000002000

    # Two Elf64_Sym entries: NULL + exported entry symbol in section 1 (.text)
    symtab = bytearray()
    symtab.extend(struct.pack(f"{endian}IBBHQQ", 0, 0, 0, 0, 0, 0))
    symtab.extend(struct.pack(f"{endian}IBBHQQ", sym_name_off, (STB_GLOBAL << 4) | 2, 0, 1, text_va, len(text_bytes)))

    sym_off = _align_up(data_off + len(data_bytes), 16)
    str_off = _align_up(sym_off + len(symtab), 16)
    shstr_off = _align_up(str_off + len(strtab), 16)
    shoff = _align_up(shstr_off + len(shstrtab), 16)

    e_ident = bytearray(16)
    e_ident[0:4] = ELF_MAGIC
    e_ident[4] = ELFCLASS64
    e_ident[5] = ei_data
    e_ident[6] = 1  # EV_CURRENT
    e_ident[7] = osabi

    ehdr = bytes(e_ident) + struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        ET_EXEC,
        EM_IA_64,
        1,        # e_version
        text_va,  # e_entry
        phoff,
        shoff,
        0x10,     # EF_IA_64_ABI64
        ehdr_sz,
        phdr_sz,
        phnum,
        64,       # e_shentsize
        6,        # e_shnum
        5,        # e_shstrndx
    )

    phdrs = bytearray()
    # PT_LOAD 0: RX .text
    phdrs.extend(struct.pack(
        f"{endian}IIQQQQQQ", PT_LOAD, PF_R | PF_X, text_off, text_va, text_va, len(text_bytes), len(text_bytes), 0x1000
    ))
    # PT_LOAD 1: RW .data
    phdrs.extend(struct.pack(
        f"{endian}IIQQQQQQ", PT_LOAD, PF_R | PF_W, data_off, data_va, data_va, len(data_bytes), len(data_bytes), 0x1000
    ))
    # PT_GNU_STACK: non-executable stack (RW)
    phdrs.extend(struct.pack(
        f"{endian}IIQQQQQQ", PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 0, 16
    ))

    shdrs = bytearray()
    # 0: NULL
    shdrs.extend(struct.pack(f"{endian}IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    # 1: .text (ALLOC | EXECINSTR)
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_name_offs[b".text"], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_va, text_off, len(text_bytes), 0, 0, 16, 0,
    ))
    # 2: .data (ALLOC | WRITE)
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_name_offs[b".data"], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, data_va, data_off, len(data_bytes), 0, 0, 8, 0,
    ))
    # 3: .symtab (link=4, info=1, entsize=24)
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_name_offs[b".symtab"], SHT_SYMTAB, 0, 0, sym_off, len(symtab), 4, 1, 8, 24,
    ))
    # 4: .strtab
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_name_offs[b".strtab"], SHT_STRTAB, 0, 0, str_off, len(strtab), 0, 0, 1, 0,
    ))
    # 5: .shstrtab
    shdrs.extend(struct.pack(
        f"{endian}IIQQQQIIQQ",
        sh_name_offs[b".shstrtab"], SHT_STRTAB, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0,
    ))

    out = bytearray(ehdr)
    out.extend(phdrs)
    out.extend(b"\x00" * (text_off - len(out)))
    out.extend(text_bytes)
    out.extend(b"\x00" * (data_off - len(out)))
    out.extend(data_bytes)
    out.extend(b"\x00" * (sym_off - len(out)))
    out.extend(symtab)
    out.extend(b"\x00" * (str_off - len(out)))
    out.extend(strtab)
    out.extend(b"\x00" * (shstr_off - len(out)))
    out.extend(shstrtab)
    out.extend(b"\x00" * (shoff - len(out)))
    out.extend(shdrs)
    return bytes(out)


def audit_ia64_elf(
    elf_path: Union[str, Path],
    target: str = "openvms_ia64_elf",
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit an OpenVMS IA-64 (LSB, EI_OSABI=13) or HP-UX IA-64 (MSB, EI_OSABI=1) ELF64 image."""
    p = Path(elf_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    is_vms = (target == "openvms_ia64_elf")
    exp_end = "little" if is_vms else "big"
    exp_osabi = ELFOSABI_OPENVMS if is_vms else ELFOSABI_HPUX
    plat = "openvms_ia64" if is_vms else "hpux_ia64"

    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return IndustrialEmbeddedAudit(
            path=str(p), target=target, platform=plat, framework=framework,
            source_arch=source_arch, target_arch="ia64", fmt="ELF64",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=False, errors=[str(meta.get("error", "ELF parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF64" or meta["endian"] != exp_end:
        errors.append(f"Expected ELF64 {exp_end}, got {meta['elf_class']} {meta['endian']}")
    if meta["e_machine"] != EM_IA_64:
        errors.append(f"Expected EM_IA_64 ({EM_IA_64}), got {meta['e_machine']}")
    if meta["ei_osabi"] != exp_osabi:
        errors.append(f"Expected EI_OSABI={exp_osabi}, got {meta['ei_osabi']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target=target,
        platform=plat,
        framework=framework,
        source_arch=source_arch,
        target_arch="ia64",
        fmt="ELF64",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]),
        rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]),
        exported_symbols=list(meta["exported_symbols"]),
        metadata={
            "e_machine": meta["e_machine"],
            "ei_osabi": meta["ei_osabi"],
            "endian": meta["endian"],
        },
        native_cc_compiled=False,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_openvms_ia64_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Build an OpenVMS IA-64 ELF64 LSB (`EM_IA_64=50`, `EI_OSABI=13`) container + companion lifted C."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    _drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_openvms_ia64"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.exe"
    c_path.write_text(c_src, encoding="utf-8")

    raw = _pack_ia64_elf64(
        endian="<",
        osabi=ELFOSABI_OPENVMS,
        export_sym="janus_openvms_ia64_entry",
        meta_str=f"JANUS-AOT OpenVMS IA-64 ELF64;fw={norm_fw};source={src_arch}",
    )
    elf_path.write_bytes(raw)
    aud = audit_ia64_elf(elf_path, target="openvms_ia64_elf", framework=norm_fw, source_arch=src_arch)
    aud.c_source_path = str(c_path)
    return aud


def build_hpux_ia64_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Build an HP-UX IA-64 ELF64 MSB (`EM_IA_64=50`, `EI_OSABI=1`) container + companion lifted C."""
    del opt_level
    norm_fw = _normalize_framework(framework)
    _drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_hpux_ia64"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.so"
    c_path.write_text(c_src, encoding="utf-8")

    raw = _pack_ia64_elf64(
        endian=">",
        osabi=ELFOSABI_HPUX,
        export_sym="janus_hpux_ia64_entry",
        meta_str=f"JANUS-AOT HP-UX IA-64 ELF64 MSB;fw={norm_fw};source={src_arch}",
    )
    elf_path.write_bytes(raw)
    aud = audit_ia64_elf(elf_path, target="hpux_ia64_elf", framework=norm_fw, source_arch=src_arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# 6. Handheld Marooned Ecosystems (`palmos_68k_prc`, `symbian_arm_e32`)
# ============================================================================

def _pack_palm_prc(
    db_name: str,
    resources: Sequence[Tuple[bytes, int, bytes]],
    *,
    db_type: bytes = PALM_PRC_TYPE_LIBR,
    creator: bytes = PALM_PRC_CREATOR_JNUS,
) -> bytes:
    """Package resources into an authentic Palm OS `.PRC` (78-byte PDB header + 10-byte record entries)."""
    name_b = db_name.encode("ascii", errors="replace")[:31]
    hdr = bytearray(PALM_PRC_HDR_SIZE)
    hdr[0 : len(name_b)] = name_b
    # Palm epoch timestamp (2000-01-01 in Palm seconds since 1904-01-01)
    palm_ts = 0xB492F400
    struct.pack_into(
        ">HHIIIIII",
        hdr,
        0x20,
        PALM_PRC_ATTR_RESDB,  # attributes (resource database)
        1,                    # version
        palm_ts,              # creation_date
        palm_ts,              # modification_date
        0,                    # last_backup_date
        1,                    # modification_number
        0,                    # app_info_id
        0,                    # sort_info_id
    )
    hdr[0x3C:0x40] = db_type[:4].ljust(4, b" ")
    hdr[0x40:0x44] = creator[:4].ljust(4, b" ")
    struct.pack_into(">IIH", hdr, 0x44, 0, 0, len(resources))

    # Resource record directory (10 bytes each) + 2-byte Palm PRC gap
    table_end = PALM_PRC_HDR_SIZE + len(resources) * 10
    data_start = table_end + 2
    cur_off = data_start
    rec_table = bytearray()
    payloads = bytearray()
    for rtype, rid, payload in resources:
        rec_table.extend(rtype[:4].ljust(4, b" "))
        rec_table.extend(struct.pack(">HI", rid & 0xFFFF, cur_off))
        payloads.extend(payload)
        cur_off += len(payload)

    return bytes(hdr) + bytes(rec_table) + b"\x00\x00" + bytes(payloads)


def audit_palmos_68k_prc(
    prc_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
    native_68k_recompiled: bool = False,
) -> IndustrialEmbeddedAudit:
    """Audit a Palm OS `.PRC` (78-byte PDB header, `type=libr`, `creator=JNUS`, `code#1` 68000)."""
    p = Path(prc_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    try:
        drv = parse_palm_prc(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return IndustrialEmbeddedAudit(
            path=str(p), target="palmos_68k_prc", platform="palmos_68k", framework=framework,
            source_arch=source_arch, target_arch="m68k", fmt="PALM_PRC",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            native_cc_compiled=False, native_68k_recompiled=native_68k_recompiled,
            errors=[str(exc)],
        )

    pmeta = getattr(drv, "palm_meta", {})
    if pmeta.get("type") != "libr":
        errors.append(f"Palm PRC type {pmeta.get('type')!r} != 'libr'")
    if pmeta.get("creator") != "JNUS":
        errors.append(f"Palm PRC creator {pmeta.get('creator')!r} != 'JNUS'")
    if "code#1" not in pmeta.get("resources", []):
        errors.append("Palm PRC missing code#1 resource")

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"Palm PRC W^X violation: RWX resources {rwx}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target="palmos_68k_prc",
        platform="palmos_68k",
        framework=framework,
        source_arch=source_arch,
        target_arch="m68k",
        fmt="PALM_PRC",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        metadata={
            **pmeta,
            "code_bytes": drv.sections[0].raw_size if drv.sections else 0,
            "data_bytes": drv.sections[1].raw_size if len(drv.sections) > 1 else 0,
        },
        native_cc_compiled=native_68k_recompiled,
        native_68k_recompiled=native_68k_recompiled,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_palmos_68k_prc_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Build an authentic Palm OS `.PRC` (`PALM_PRC`, `type=b"libr"`, `creator=b"JNUS"`, `code#1`).

    When given an ARM64 LoadedDriver (or LiftResult backed by ARM64), natively recompiles
    directly to big-endian Motorola 68000 machine code via `retro_native_emitters.recompile_arm64_to_m68k_code`
    (`native_68k_recompiled=True`). For other ISAs, emits a valid Palm OS `.PRC` envelope + lifted C.
    """
    del opt_level
    norm_fw = _normalize_framework(framework)
    drv, _lift, src_arch, drv_name, c_src = _extract_source(source)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(drv_name)}_{norm_fw}_palmos_68k"
    c_path = od / f"{stem}.c"
    prc_path = od / f"{stem}.prc"
    c_path.write_text(c_src, encoding="utf-8")

    native_recompiled = False
    if drv is not None and drv.arch == "arm64":
        text_bytes, data_bytes, _relocs, _src_insns = recompile_arm64_to_m68k_code(
            drv, data_via_reloc=False
        )
        native_recompiled = True
    else:
        # Valid 68000 return stub: moveq #0, d0; rts
        text_bytes = struct.pack(">HH", 0x7000, 0x4E75)
        data_bytes = f"JANUS-AOT PalmOS 68k portable envelope;source={src_arch};fw={norm_fw}\0".encode("ascii")

    raw_prc = _pack_palm_prc(
        db_name=f"Janus_{_sanitize_ident(drv_name)[:20]}",
        resources=[
            (b"code", 1, text_bytes),
            (b"data", 0, data_bytes),
        ],
        db_type=PALM_PRC_TYPE_LIBR,
        creator=PALM_PRC_CREATOR_JNUS,
    )
    prc_path.write_bytes(raw_prc)

    aud = audit_palmos_68k_prc(
        prc_path,
        framework=norm_fw,
        source_arch=src_arch,
        native_68k_recompiled=native_recompiled,
    )
    aud.c_source_path = str(c_path)
    return aud


def _pack_symbian_e32(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    code_base: int,
    data_base: int,
    entry_off: int,
    uid1: int = SYMBIAN_UID1_DLL,
    uid2: int = SYMBIAN_UID2_LDD,
    uid3: int = SYMBIAN_UID3_JANUS,
) -> bytes:
    """Package compiled ARM32 Thumb-2 code + data into an authentic Symbian OS `E32Image`."""
    code_off = SYMBIAN_E32_HDR_SIZE
    data_off = _align_up(code_off + len(code_bytes), 16)
    export_off = _align_up(data_off + len(data_bytes), 16)
    export_table = struct.pack("<I", (code_base + (entry_off | 1)) & 0xFFFFFFFF)

    uid_csum = _symbian_uid_checksum(uid1, uid2, uid3)
    hdr = bytearray(SYMBIAN_E32_HDR_SIZE)
    struct.pack_into("<4I", hdr, 0x00, uid1, uid2, uid3, uid_csum)
    hdr[0x10:0x14] = SYMBIAN_EPOC_SIG
    struct.pack_into("<I", hdr, 0x14, SYMBIAN_CPU_ARMV4)
    # 0x18 header_crc filled after building header
    struct.pack_into("<I", hdr, 0x1C, 0x00010000)  # module_version 1.0
    struct.pack_into("<I", hdr, 0x20, 0)           # compression_type = uncompressed
    struct.pack_into("<I", hdr, 0x24, 0x02000000)  # tools_version
    struct.pack_into("<II", hdr, 0x28, 0, 0)       # timestamp
    struct.pack_into("<I", hdr, 0x30, 0x00000001)  # flags: DLL
    struct.pack_into("<II", hdr, 0x34, len(code_bytes), len(data_bytes))
    struct.pack_into("<III", hdr, 0x3C, 0x1000, 0x100000, 0x2000)  # heap_min, heap_max, stack
    struct.pack_into("<4I", hdr, 0x48, 0, entry_off | 1, code_base, data_base)
    struct.pack_into("<6I", hdr, 0x58, 0, export_off, 1, len(code_bytes), code_off, data_off)
    struct.pack_into("<3I", hdr, 0x70, 0, 0, 0)    # import, code_reloc, data_reloc
    struct.pack_into("<HH", hdr, 0x7C, 0x015E, 0)  # priority, cpu_abi

    hdr_crc = zlib.crc32(bytes(hdr)) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 0x18, hdr_crc)

    out = bytearray(hdr)
    out.extend(code_bytes)
    out.extend(b"\x00" * (data_off - len(out)))
    out.extend(data_bytes)
    out.extend(b"\x00" * (export_off - len(out)))
    out.extend(export_table)
    return bytes(out)


def audit_symbian_arm_e32(
    e32_path: Union[str, Path],
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit a Symbian OS `E32Image` ARM32 Thumb-2 LDD/DLL."""
    p = Path(e32_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    try:
        drv = parse_symbian_e32(raw, name=p.name, source_path=str(p))
    except Exception as exc:
        return IndustrialEmbeddedAudit(
            path=str(p), target="symbian_arm_e32", platform="symbian_e32", framework=framework,
            source_arch=source_arch, target_arch="arm32", fmt="SYMBIAN_E32",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(exc)],
        )

    smeta = getattr(drv, "symbian_meta", {})
    if smeta.get("uid1") != SYMBIAN_UID1_DLL:
        errors.append(f"UID1 0x{smeta.get('uid1', 0):08x} != 0x{SYMBIAN_UID1_DLL:08x}")
    if smeta.get("uid2") != SYMBIAN_UID2_LDD:
        errors.append(f"UID2 0x{smeta.get('uid2', 0):08x} != 0x{SYMBIAN_UID2_LDD:08x}")
    if smeta.get("uid3") != SYMBIAN_UID3_JANUS:
        errors.append(f"UID3 0x{smeta.get('uid3', 0):08x} != 0x{SYMBIAN_UID3_JANUS:08x}")

    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"Symbian E32 W^X violation: RWX sections {rwx}")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target="symbian_arm_e32",
        platform="symbian_e32",
        framework=framework,
        source_arch=source_arch,
        target_arch="arm32",
        fmt="SYMBIAN_E32",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        metadata={
            "uid1": f"0x{smeta.get('uid1', 0):08x}",
            "uid2": f"0x{smeta.get('uid2', 0):08x}",
            "uid3": f"0x{smeta.get('uid3', 0):08x}",
            "uid_checksum": f"0x{smeta.get('uid_checksum', 0):08x}",
            "epoc_sig": "EPOC",
            "cpu": f"0x{smeta.get('cpu', 0):04x}",
            "code_bytes": drv.sections[0].raw_size if drv.sections else 0,
            "data_bytes": drv.sections[1].raw_size if len(drv.sections) > 1 else 0,
        },
        native_cc_compiled=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_symbian_arm_e32_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into an authentic Symbian OS `E32Image` (ARM32 Thumb-2)."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_symbian_arm_e32"
    c_path = od / f"{stem}.c"
    e32_path = od / f"{stem}.ldd"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t E32Dll(int32_t reason) {{
    (void)reason;
    return janus_run_lifted_guest();
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_symbian_") as td:
        wd = Path(td)
        obj_p = wd / "symbian.o"
        cc_cmd = [
            clang, "-x", "c", "-target", "armv7a-none-eabi", "-mthumb", "-mfloat-abi=soft",
            opt_level, "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-jump-tables", "-mno-unaligned-access",
            "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_p),
        ]
        _run_cmd(cc_cmd, "Symbian E32 clang (armv7a-none-eabi -mthumb)")

        code_base = 0x10000000
        tmp_code, _td, _eo, _sy = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_base, data_va=0x10100000, entry_sym="E32Dll"
        )
        data_base = _align_up(code_base + max(len(tmp_code), 1), 0x1000)
        code_bytes, data_bytes, entry_off, syms = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_base, data_va=data_base, entry_sym="E32Dll"
        )
        actual_code_base = syms["__code_va"]
        actual_data_base = syms["__data_va"]

    raw_e32 = _pack_symbian_e32(
        code_bytes,
        data_bytes,
        code_base=actual_code_base,
        data_base=actual_data_base,
        entry_off=entry_off & ~1,
    )
    e32_path.write_bytes(raw_e32)

    aud = audit_symbian_arm_e32(e32_path, framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# 7. Bare-Metal Embedded MCUs (`embedded_arm_cortex_m`, `embedded_riscv32_bare`)
# ============================================================================

def audit_embedded_mcu_elf(
    elf_path: Union[str, Path],
    target: str = "embedded_arm_cortex_m",
    framework: str = "network",
    source_arch: str = "",
) -> IndustrialEmbeddedAudit:
    """Audit a bare-metal ARM Cortex-M4 or RISC-V 32 ELF32 firmware image."""
    p = Path(elf_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    is_cm4 = (target == "embedded_arm_cortex_m")
    exp_em = EM_ARM if is_cm4 else EM_RISCV
    t_arch = "arm32" if is_cm4 else "riscv32"

    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return IndustrialEmbeddedAudit(
            path=str(p), target=target, platform=target, framework=framework,
            source_arch=source_arch, target_arch=t_arch, fmt="ELF32",
            size_bytes=len(raw), sha256=sha, wx_clean=False, valid=False,
            errors=[str(meta.get("error", "ELF parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF32" or meta["endian"] != "little":
        errors.append(f"Expected ELF32 LSB, got {meta['elf_class']} {meta['endian']}")
    if meta["e_machine"] != exp_em:
        errors.append(f"Expected e_machine={exp_em}, got {meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(f"W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}")

    extra_meta: Dict[str, Any] = {
        "e_machine": meta["e_machine"],
        "e_entry": f"0x{meta['e_entry']:08x}",
    }

    if is_cm4:
        vec_sec = meta["sections_by_name"].get(".isr_vector")
        if vec_sec is None or len(vec_sec["bytes"]) < 8:
            errors.append("Missing authentic Cortex-M .isr_vector table ([initial_sp, Reset_Handler])")
        else:
            init_sp, reset_vec = struct.unpack_from("<II", vec_sec["bytes"], 0)
            extra_meta["initial_sp"] = f"0x{init_sp:08x}"
            extra_meta["reset_handler"] = f"0x{reset_vec:08x}"
            if init_sp == 0 or (reset_vec & 1) == 0:
                errors.append(
                    f"Invalid Cortex-M vector table: initial_sp=0x{init_sp:08x}, reset_vec=0x{reset_vec:08x}"
                )
        if "Reset_Handler" not in meta["exported_symbols"]:
            errors.append("Missing Reset_Handler export")
    else:
        if "_start" not in meta["exported_symbols"]:
            errors.append("Missing _start export")

    return IndustrialEmbeddedAudit(
        path=str(p),
        target=target,
        platform=target,
        framework=framework,
        source_arch=source_arch,
        target_arch=t_arch,
        fmt="ELF32",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]),
        rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]),
        exported_symbols=list(meta["exported_symbols"]),
        metadata=extra_meta,
        native_cc_compiled=True,
        valid=(len(errors) == 0),
        errors=errors,
    )


def build_embedded_cortex_m_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into a bare-metal ARM Cortex-M4 ELF32 firmware with vector table."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_cortex_m4"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.elf"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((visibility("default"), used))
int32_t Reset_Handler(void) {{
    return janus_run_lifted_guest();
}}

__attribute__((visibility("default"), used))
int32_t Default_Handler(void) {{
    return -1;
}}

/* Authentic ARM Cortex-M4 Vector Table: [initial_sp, Reset_Handler, NMI, HardFault] */
__attribute__((section(".isr_vector"), used))
const uint32_t g_cortex_m_vectors[4] = {{
    0x20020000u,
    (uint32_t)(uintptr_t)&Reset_Handler,
    (uint32_t)(uintptr_t)&Default_Handler,
    (uint32_t)(uintptr_t)&Default_Handler
}};
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_cm4_") as td:
        wd = Path(td)
        obj_p = wd / "cm4.o"
        lds_p = wd / "cm4.ld"
        cc_cmd = [
            clang, "-x", "c", "-target", "thumbv7em-none-eabi", "-mcpu=cortex-m4", "-mfloat-abi=soft",
            opt_level, "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-jump-tables", "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_p),
        ]
        _run_cmd(cc_cmd, "Cortex-M4 clang")

        lds_p.write_text(
            """ENTRY(Reset_Handler)
PHDRS {
  flash PT_LOAD FLAGS(5); /* PF_R | PF_X */
  sram  PT_LOAD FLAGS(6); /* PF_R | PF_W */
}
SECTIONS {
  . = 0x08000000;
  .isr_vector : { KEEP(*(.isr_vector)) } :flash
  .text : { *(.text*) *(.rodata*) } :flash
  . = 0x20000000;
  .data : { *(.data*) } :sram
  .bss  : { *(.bss*) *(COMMON) } :sram
}
""",
            encoding="utf-8",
        )
        _run_cmd(
            [ld_lld, "-nostdlib", "-static", "-z", "noexecstack", "-T", str(lds_p), "-o", str(elf_path), str(obj_p)],
            "Cortex-M4 ld.lld",
        )

    aud = audit_embedded_mcu_elf(elf_path, target="embedded_arm_cortex_m", framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


def build_embedded_riscv32_target(
    source: Union[LoadedDriver, LiftResult],
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Compile any lifted driver into a bare-metal RISC-V 32 (`rv32imac`) ELF32 firmware."""
    lift = _require_lift(source)
    norm_fw = _normalize_framework(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_riscv32_bare"
    c_path = od / f"{stem}.c"
    elf_path = od / f"{stem}.elf"

    c_src = f"""{_guest_runner_c(lift)}

__attribute__((visibility("default"), used))
int32_t _start(void) {{
    return janus_run_lifted_guest();
}}
"""
    c_path.write_text(c_src, encoding="utf-8")

    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_rv32_") as td:
        wd = Path(td)
        obj_p = wd / "rv32.o"
        lds_p = wd / "rv32.ld"
        cc_cmd = [
            clang, "-x", "c", "-target", "riscv32-unknown-elf", "-march=rv32imac", "-mabi=ilp32",
            opt_level, "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-jump-tables", "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            "-c", str(c_path), "-o", str(obj_p),
        ]
        _run_cmd(cc_cmd, "RISC-V 32 clang")

        lds_p.write_text(
            """ENTRY(_start)
PHDRS {
  rom PT_LOAD FLAGS(5); /* PF_R | PF_X */
  ram PT_LOAD FLAGS(6); /* PF_R | PF_W */
}
SECTIONS {
  . = 0x20000000;
  .text : { *(.text*) *(.rodata*) } :rom
  . = 0x80000000;
  .data : { *(.data*) } :ram
  .bss  : { *(.bss*) *(COMMON) } :ram
}
""",
            encoding="utf-8",
        )
        _run_cmd(
            [ld_lld, "-nostdlib", "-static", "-z", "noexecstack", "-T", str(lds_p), "-o", str(elf_path), str(obj_p)],
            "RISC-V 32 ld.lld",
        )

    aud = audit_embedded_mcu_elf(elf_path, target="embedded_riscv32_bare", framework=norm_fw, source_arch=lift.arch)
    aud.c_source_path = str(c_path)
    return aud


# ============================================================================
# Unified Dispatcher (`build_industrial_embedded_target`)
# ============================================================================

def build_industrial_embedded_target(
    source: Union[LoadedDriver, LiftResult],
    target: str,
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IndustrialEmbeddedAudit:
    """Build and audit any of the 14 `INDUSTRIAL_EMBEDDED_TARGETS`."""
    if target in ("qnx_neutrino_x86_64", "qnx_neutrino_arm64"):
        return build_qnx_neutrino_target(source, target=target, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target in ("vxworks_dkm_arm64", "vxworks_dkm_ppc_be"):
        return build_vxworks_dkm_target(source, target=target, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target in ("wince_arm32_dll", "wince_x86_32_dll"):
        return build_wince_dll_target(source, target=target, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "netware_nlm_i386":
        return build_netware_nlm_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "openvms_alpha_exe":
        return build_openvms_alpha_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "openvms_ia64_elf":
        return build_openvms_ia64_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "hpux_ia64_elf":
        return build_hpux_ia64_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "palmos_68k_prc":
        return build_palmos_68k_prc_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "symbian_arm_e32":
        return build_symbian_arm_e32_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "embedded_arm_cortex_m":
        return build_embedded_cortex_m_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    if target == "embedded_riscv32_bare":
        return build_embedded_riscv32_target(source, framework=framework, out_dir=out_dir, opt_level=opt_level)
    raise ValueError(f"Unknown industrial/embedded target {target!r}; choose from {INDUSTRIAL_EMBEDDED_TARGETS}")


# ============================================================================
# Expected 60-Byte ARP Frames & 7 Authentic Source Sample Builders
# ============================================================================

def expected_qnx_x64_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_QNX_X64, MAC_QNX_X64)


def expected_vxworks_arm64_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_VXWORKS_ARM64, MAC_VXWORKS_ARM64)


def expected_wince_arm32_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_WINCE_ARM32, MAC_WINCE_ARM32)


def expected_netware_nlm_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_NETWARE_NLM, MAC_NETWARE_NLM)


def expected_palmos_68k_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_PALMOS_68K, MAC_PALMOS_68K)


def expected_symbian_arm_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_SYMBIAN_ARM, MAC_SYMBIAN_ARM)


def expected_cortex_m_arp_frame() -> bytes:
    return _build_arp_frame_60(SENTINEL_CORTEX_M, MAC_CORTEX_M)


def _sample_portio_dp8390_body_c(frame: bytes, *, mutate_break_io: bool) -> str:
    tx_cmd = "0x22u /* MUTATED: TXP bit omitted */" if mutate_break_io else "0x26u"
    stores = _c_stack_frame_stores(frame, "frame")
    return f"""    uint16_t base = (uint16_t)(iobase_arg ? iobase_arg : 0x{SAMPLE_PORT_BASE:04x}u);
    if (ne2k_inb((uint16_t)(base + 0x07u)) == 0xFFu) {{
        return -19;
    }}
    ne2k_outb((uint16_t)(base + 0x00u), 0x21u);
    ne2k_outb((uint16_t)(base + 0x0Eu), 0x48u);
    ne2k_outb((uint16_t)(base + 0x01u), 0x46u);
    ne2k_outb((uint16_t)(base + 0x02u), 0x80u);
    ne2k_outb((uint16_t)(base + 0x03u), 0x46u);
    ne2k_outb((uint16_t)(base + 0x04u), 0x40u);
    ne2k_outb((uint16_t)(base + 0x07u), 0xFFu);
    ne2k_outb((uint16_t)(base + 0x0Fu), 0x00u);
    ne2k_outb((uint16_t)(base + 0x00u), 0x22u);
    ne2k_outb((uint16_t)(base + 0x0Du), 0x00u);
    ne2k_outb((uint16_t)(base + 0x0Cu), 0x04u);

{stores}

    ne2k_outb((uint16_t)(base + 0x08u), 0x00u);
    ne2k_outb((uint16_t)(base + 0x09u), 0x40u);
    ne2k_outb((uint16_t)(base + 0x0Au), {len(frame)}u);
    ne2k_outb((uint16_t)(base + 0x0Bu), 0x00u);
    ne2k_outb((uint16_t)(base + 0x00u), 0x12u);
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < {len(frame)}u; ++i) {{
        ne2k_outb((uint16_t)(base + 0x10u), frame[i]);
    }}
    ne2k_outb((uint16_t)(base + 0x04u), 0x40u);
    ne2k_outb((uint16_t)(base + 0x05u), {len(frame)}u);
    ne2k_outb((uint16_t)(base + 0x06u), 0x00u);
    ne2k_outb((uint16_t)(base + 0x00u), {tx_cmd});
    return {len(frame)};"""


def _sample_mmio_dp8390_body_c(frame: bytes, *, mutate_break_io: bool) -> str:
    tx_cmd = "0x22u /* MUTATED: TXP bit omitted */" if mutate_break_io else "0x26u"
    stores = _c_stack_frame_stores(frame, "frame")
    return f"""    volatile uint8_t *base = (volatile uint8_t *)(uintptr_t)(mmio_arg ? mmio_arg : 0x{SAMPLE_MMIO_BASE:08x}u);
    if (base[0x07u] == 0xFFu) {{
        return -19;
    }}
    base[0x00u] = 0x21u;
    base[0x0Eu] = 0x48u;
    base[0x01u] = 0x46u;
    base[0x02u] = 0x80u;
    base[0x03u] = 0x46u;
    base[0x04u] = 0x40u;
    base[0x07u] = 0xFFu;
    base[0x0Fu] = 0x00u;
    base[0x00u] = 0x22u;
    base[0x0Du] = 0x00u;
    base[0x0Cu] = 0x04u;

{stores}

    base[0x08u] = 0x00u;
    base[0x09u] = 0x40u;
    base[0x0Au] = {len(frame)}u;
    base[0x0Bu] = 0x00u;
    base[0x00u] = 0x12u;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < {len(frame)}u; ++i) {{
        base[0x10u] = frame[i];
    }}
    base[0x04u] = 0x40u;
    base[0x05u] = {len(frame)}u;
    base[0x06u] = 0x00u;
    base[0x00u] = {tx_cmd};
    return {len(frame)};"""


def build_sample_qnx_x64_drv(mutate_break_io: bool = False) -> bytes:
    """Build an authentic QNX Neutrino RTOS x86_64 ELF64 `.so` DP8390/NE2000 driver."""
    frame = expected_qnx_x64_arp_frame()
    c_src = f"""#include <stdint.h>
{_QNX_NOTE_C}

static inline void ne2k_outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}
static inline uint8_t ne2k_inb(uint16_t port) {{
    uint8_t ret;
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}}

static int32_t qnx_ne2k_run(uint32_t iobase_arg) {{
{_sample_portio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}

__attribute__((visibility("default"), used))
int32_t janus_qnx_resmgr_init(uint32_t iobase_arg) {{
    return qnx_ne2k_run(iobase_arg);
}}

__attribute__((visibility("default"), used))
int32_t janus_qnx_driver_entry(uint32_t iobase_arg) {{
    return qnx_ne2k_run(iobase_arg);
}}
"""
    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_samp_qnx_") as td:
        p = Path(td)
        c_p, o_p, so_p = p / "qnx_ne2k.c", p / "qnx_ne2k.o", p / "qnx_ne2k.so"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "x86_64-unknown-linux-gnu", "-O2",
                "-fPIC", "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            "Sample QNX x64 clang",
        )
        _run_cmd(
            [
                ld_lld, "-shared", "-Bsymbolic", "-z", "noexecstack", "-z", "relro", "-z", "now",
                "-e", "janus_qnx_driver_entry",
                "-o", str(so_p), str(o_p),
            ],
            "Sample QNX x64 ld.lld",
        )
        return so_p.read_bytes()


def build_sample_vxworks_arm64_dkm(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Wind River VxWorks ARM64 DKM (`.out`, ELF64 `ET_REL`) DP8390 driver."""
    frame = expected_vxworks_arm64_arp_frame()
    c_src = f"""#include <stdint.h>

__attribute__((section(".vxworks.info"), used))
static const char g_vxworks_info[] = "VxWorks-DKM;ARM64;JANUS-NE2000";

__attribute__((visibility("default"), used))
int32_t janus_vxworks_init(uint64_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}

__attribute__((visibility("default"), used))
int32_t janus_vxworks_unload(void) {{
    return 0;
}}
"""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_samp_vx_") as td:
        p = Path(td)
        c_p, o_p = p / "vx_ne2k.c", p / "vx_ne2k.out"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "aarch64-unknown-linux-gnu", "-O2",
                "-mgeneral-regs-only", "-fno-jump-tables", "-fno-pic", "-fno-pie",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(o_p),
            ],
            "Sample VxWorks ARM64 clang",
        )
        return o_p.read_bytes()


def build_sample_wince_arm32_dll(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Windows CE PE32 ARM32 (`Subsystem=9`) stream driver DLL."""
    frame = expected_wince_arm32_arp_frame()
    c_src = f"""#include <stdint.h>

__declspec(dllexport) int32_t JAN_Init(uint32_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}

__declspec(dllexport) int32_t JAN_Deinit(uint32_t ctx) {{ (void)ctx; return 1; }}
__declspec(dllexport) uint32_t JAN_Open(uint32_t ctx, uint32_t acc, uint32_t shr) {{ (void)acc; (void)shr; return ctx ? ctx : 1u; }}
__declspec(dllexport) int32_t JAN_IOControl(uint32_t h, uint32_t c, void *i, uint32_t li, void *o, uint32_t lo, uint32_t *a) {{
    (void)h; (void)c; (void)i; (void)li; (void)o; (void)lo;
    if (a) *a = 0u;
    return 1;
}}
"""
    clang = _find_llvm_clang()
    lld_link = _find_lld_link()
    with tempfile.TemporaryDirectory(prefix="janus_samp_wce_") as td:
        p = Path(td)
        c_p, obj_p, dll_p = p / "wce_ne2k.c", p / "wce_ne2k.obj", p / "wce_ne2k.dll"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "armv7-pc-windows-msvc", "-O2",
                "-mcpu=cortex-a15", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
                "-c", str(c_p), "-o", str(obj_p),
            ],
            "Sample WinCE ARM32 clang",
        )
        _run_cmd(
            [
                lld_link, "/machine:arm", "/DLL", "/NOENTRY", "/SUBSYSTEM:WINDOWS",
                "/NODEFAULTLIB", "/DYNAMICBASE", "/NXCOMPAT", "/TIMESTAMP:0", "/BREPRO",
                "/EXPORT:JAN_Init", "/EXPORT:JAN_Deinit", "/EXPORT:JAN_Open", "/EXPORT:JAN_IOControl",
                f"/OUT:{dll_p}", str(obj_p),
            ],
            "Sample WinCE ARM32 lld-link",
        )
        _patch_wince_subsystem_and_checksum(dll_p)
        return dll_p.read_bytes()


def build_sample_netware_nlm_i386(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Novell NetWare v4 `.NLM` (i386) DP8390/NE2000 driver."""
    frame = expected_netware_nlm_arp_frame()
    c_src = f"""#include <stdint.h>

static inline void ne2k_outb(uint16_t port, uint8_t val) {{
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
}}
static inline uint8_t ne2k_inb(uint16_t port) {{
    uint8_t ret;
    __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}}

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t _Prelude(uint32_t iobase_arg) {{
{_sample_portio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}

__attribute__((visibility("default"), used))
void _Stop(void) {{
}}
"""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_samp_nlm_") as td:
        wd = Path(td)
        c_p, obj_p = wd / "nlm_ne2k.c", wd / "nlm_ne2k.o"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "i686-unknown-elf", "-O2",
                "-mno-mmx", "-mno-sse", "-mno-sse2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(obj_p),
            ],
            "Sample NetWare NLM i386 clang",
        )
        code_va = 0x00100000
        tmp_code, _td, _eo, _sy = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_va, data_va=0x00200000, entry_sym="_Prelude", extra_syms=("_Stop",)
        )
        data_va = _align_up(code_va + max(len(tmp_code), 1), 0x1000)
        code_bytes, data_bytes, prelude_off, syms = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_va, data_va=data_va, entry_sym="_Prelude", extra_syms=("_Stop",)
        )
        actual_code_va = syms["__code_va"]
        stop_off = syms.get("_Stop", actual_code_va) - actual_code_va
        return _pack_netware_nlm(
            module_name="NE2K.NLM",
            code_bytes=code_bytes,
            data_bytes=data_bytes,
            code_start_off=prelude_off,
            exit_proc_off=stop_off,
            publics=[("_Prelude", prelude_off, True), ("_Stop", stop_off, True)],
        )


def build_sample_palmos_68k_prc(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Palm OS `.PRC` (Motorola 68000 `code#1`) DP8390/NE2000 driver."""
    frame = expected_palmos_68k_arp_frame()
    a = _Asm68k()

    # Absent-NIC floating-bus guard: move.b 7(a0), d0; cmpi.b #$FF, d0; bne.s card_ok; moveq #-19, d0; rts
    a.w16(0x1028)
    a.w16(0x0007)
    a.w16(0x0C00)
    a.w16(0x00FF)
    a.bcc_s(6, "card_ok")          # bne.s card_ok
    a.moveq((-19) & 0xFF, 0)       # moveq #-19, d0 (0xFFFFFFED = -ENODEV)
    a.w16(0x4E75)                  # rts

    a.label("card_ok")
    a.move_b_imm_a0_disp(0x21, 0x00)
    a.move_b_imm_a0_disp(0x48, 0x0E)
    a.move_b_imm_a0_disp(0x46, 0x01)
    a.move_b_imm_a0_disp(0x80, 0x02)
    a.move_b_imm_a0_disp(0x46, 0x03)
    a.move_b_imm_a0_disp(0x40, 0x04)
    a.move_b_imm_a0_disp(0xFF, 0x07)
    a.move_b_imm_a0_disp(0x00, 0x0F)
    a.move_b_imm_a0_disp(0x22, 0x00)
    a.move_b_imm_a0_disp(0x00, 0x0D)
    a.move_b_imm_a0_disp(0x04, 0x0C)

    # Save D1, A1, A2 via MOVEM.L d1/a1-a2, -(a7)
    a.w16(0x48E7)
    a.w16(0x4060)

    a.lea_pc("arp_frame", 1)       # lea arp_frame(pc), a1
    a.lea_disp_an(0x10, 0, 2)      # lea 0x10(a0), a2

    a.move_b_imm_a0_disp(0x00, 0x08)
    a.move_b_imm_a0_disp(0x40, 0x09)
    a.move_b_imm_a0_disp(len(frame), 0x0A)
    a.move_b_imm_a0_disp(0x00, 0x0B)
    a.move_b_imm_a0_disp(0x12, 0x00)

    a.move_w_imm_d(len(frame) - 1, 1)
    a.label("tx_loop")
    a.w16(0x1499)                  # move.b (a1)+, (a2)
    a.dbra(1, "tx_loop")

    a.move_b_imm_a0_disp(0x40, 0x04)
    a.move_b_imm_a0_disp(len(frame), 0x05)
    a.move_b_imm_a0_disp(0x00, 0x06)
    a.move_b_imm_a0_disp(0x22 if mutate_break_io else 0x26, 0x00)

    # Restore D1, A1, A2 via MOVEM.L (a7)+, d1/a1-a2
    a.w16(0x4CDF)
    a.w16(0x0602)
    a.moveq(len(frame), 0)         # moveq #60, d0
    a.w16(0x4E75)                  # rts

    a.label("arp_frame")
    a.emit_bytes(frame)
    a.align2()

    code_bytes = a.finalize()
    data_bytes = b"JANUS-PALMOS-68K-LIBR\x00"
    return _pack_palm_prc(
        db_name="JanusPalmNE2K",
        resources=[(b"code", 1, code_bytes), (b"data", 0, data_bytes)],
        db_type=PALM_PRC_TYPE_LIBR,
        creator=PALM_PRC_CREATOR_JNUS,
    )


def build_sample_symbian_arm_e32(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Symbian OS `E32Image` (ARM32 Thumb-2) DP8390/NE2000 driver."""
    frame = expected_symbian_arm_arp_frame()
    c_src = f"""#include <stdint.h>

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t E32Dll(uint32_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}
"""
    clang = _find_llvm_clang()
    with tempfile.TemporaryDirectory(prefix="janus_samp_sym_") as td:
        wd = Path(td)
        c_p, obj_p = wd / "sym_ne2k.c", wd / "sym_ne2k.o"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "armv7a-none-eabi", "-mthumb", "-mfloat-abi=soft",
                "-O2", "-fno-jump-tables", "-mno-unaligned-access",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(obj_p),
            ],
            "Sample Symbian E32 clang",
        )
        code_base = 0x10000000
        tmp_code, _td, _eo, _sy = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_base, data_va=0x10100000, entry_sym="E32Dll"
        )
        data_base = _align_up(code_base + max(len(tmp_code), 1), 0x1000)
        code_bytes, data_bytes, entry_off, syms = _link_flat_elf32_code_data(
            obj_p, wd, code_va=code_base, data_va=data_base, entry_sym="E32Dll"
        )
        return _pack_symbian_e32(
            code_bytes,
            data_bytes,
            code_base=syms["__code_va"],
            data_base=syms["__data_va"],
            entry_off=entry_off & ~1,
        )


def build_sample_cortex_m_elf(mutate_break_io: bool = False) -> bytes:
    """Build an authentic bare-metal ARM Cortex-M4 ELF32 DP8390/NE2000 driver."""
    frame = expected_cortex_m_arp_frame()
    c_src = f"""#include <stdint.h>

__attribute__((visibility("default"), used))
int32_t Reset_Handler(uint32_t mmio_arg) {{
{_sample_mmio_dp8390_body_c(frame, mutate_break_io=mutate_break_io)}
}}

__attribute__((visibility("default"), used))
int32_t Default_Handler(void) {{
    return -1;
}}

__attribute__((section(".isr_vector"), used))
const uint32_t g_cm4_vectors[4] = {{
    0x20020000u,
    (uint32_t)(uintptr_t)&Reset_Handler,
    (uint32_t)(uintptr_t)&Default_Handler,
    (uint32_t)(uintptr_t)&Default_Handler
}};

__attribute__((section(".data"), used))
uint32_t g_cm4_state = 0x434D3401u;
"""
    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_samp_cm4_") as td:
        wd = Path(td)
        c_p, obj_p, lds_p, elf_p = wd / "cm4_ne2k.c", wd / "cm4_ne2k.o", wd / "cm4.ld", wd / "cm4_ne2k.elf"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang, "-x", "c", "-target", "thumbv7em-none-eabi", "-mcpu=cortex-m4", "-mfloat-abi=soft",
                "-O2", "-fno-jump-tables",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fno-ident", "-g0", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-c", str(c_p), "-o", str(obj_p),
            ],
            "Sample Cortex-M4 clang",
        )
        # Keep .data page-separated at 0x08010000 in its own RW PT_LOAD segment so load_driver_bytes stays compact
        lds_p.write_text(
            """ENTRY(Reset_Handler)
PHDRS {
  flash PT_LOAD FLAGS(5); /* PF_R | PF_X */
  sram  PT_LOAD FLAGS(6); /* PF_R | PF_W */
}
SECTIONS {
  . = 0x08000000;
  .isr_vector : { KEEP(*(.isr_vector)) } :flash
  .text : { *(.text*) *(.rodata*) } :flash
  . = 0x08010000;
  .data : { *(.data*) } :sram
  .bss  : { *(.bss*) *(COMMON) } :sram
}
""",
            encoding="utf-8",
        )
        _run_cmd(
            [ld_lld, "-nostdlib", "-static", "-z", "noexecstack", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)],
            "Sample Cortex-M4 ld.lld",
        )
        return elf_p.read_bytes()


# ============================================================================
# Live Apple Silicon ARM64 Execution Harness for All 7 Sample Drivers
# ============================================================================

def _dp8390_portio_model_c(bus_type: str) -> str:
    return f"""
typedef struct {{
    int present;
    uint8_t regs[32];
    uint8_t sram[0x10000];
    uint16_t rsar;
    uint16_t rbcr;
    int tx_count;
    uint16_t tx_len;
    uint8_t tx_frame[256];
}} dp8390_dev_t;

static uint32_t dp8390_port_in({bus_type} *bus, uint16_t port, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(port - 0x{SAMPLE_PORT_BASE:04x}u) & 0x1Fu;
    if (!nic->present) return 0xFFu;
    if (reg == 0x07u) return 0x00u;
    return (uint32_t)nic->regs[reg];
}}

static void dp8390_port_out({bus_type} *bus, uint16_t port, uint32_t val, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(port - 0x{SAMPLE_PORT_BASE:04x}u) & 0x1Fu;
    uint8_t v = (uint8_t)val;
    if (!nic->present) return;
    nic->regs[reg] = v;
    if (reg == 0x08u) nic->rsar = (uint16_t)((nic->rsar & 0xFF00u) | v);
    else if (reg == 0x09u) nic->rsar = (uint16_t)((nic->rsar & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Au) nic->rbcr = (uint16_t)((nic->rbcr & 0xFF00u) | v);
    else if (reg == 0x0Bu) nic->rbcr = (uint16_t)((nic->rbcr & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x10u) {{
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
"""


def _dp8390_mmio_model_c(bus_type: str, addr_type: str, ret_type: str, val_type: str) -> str:
    return f"""
typedef struct {{
    int present;
    uint8_t regs[32];
    uint8_t sram[0x10000];
    uint16_t rsar;
    uint16_t rbcr;
    int tx_count;
    uint16_t tx_len;
    uint8_t tx_frame[256];
}} dp8390_dev_t;

static {ret_type} dp8390_mmio_r({bus_type} *bus, {addr_type} addr, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(addr - ({addr_type})0x{SAMPLE_MMIO_BASE:08x}u) & 0x1Fu;
    if (!nic->present) return ({ret_type})0xFFu;
    if (reg == 0x07u) return ({ret_type})0x00u;
    return ({ret_type})nic->regs[reg];
}}

static void dp8390_mmio_w({bus_type} *bus, {addr_type} addr, {val_type} val, int width) {{
    (void)width;
    dp8390_dev_t *nic = (dp8390_dev_t *)bus->user_ctx;
    uint32_t reg = (uint32_t)(addr - ({addr_type})0x{SAMPLE_MMIO_BASE:08x}u) & 0x1Fu;
    uint8_t v = (uint8_t)val;
    if (!nic->present) return;
    nic->regs[reg] = v;
    if (reg == 0x08u) nic->rsar = (uint16_t)((nic->rsar & 0xFF00u) | v);
    else if (reg == 0x09u) nic->rsar = (uint16_t)((nic->rsar & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x0Au) nic->rbcr = (uint16_t)((nic->rbcr & 0xFF00u) | v);
    else if (reg == 0x0Bu) nic->rbcr = (uint16_t)((nic->rbcr & 0x00FFu) | ((uint16_t)v << 8));
    else if (reg == 0x10u) {{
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
"""


def _run_lifted_sample_live_arm64(
    lift: LiftResult,
    *,
    label: str,
    expected_frame: bytes,
    expected_sentinel: bytes,
    entry_va_override: Optional[int] = None,
) -> Dict[str, Any]:
    """Compile a lifted sample driver natively on Apple Silicon ARM64 and run Present + Absent-NIC checks."""
    pfx = lift.prefix
    upfx = pfx.upper()
    call_va = f"0x{entry_va_override:08x}u" if entry_va_override is not None else f"{upfx}_ENTRY_VA"

    if lift.arch == "x86_64":
        model_c = _dp8390_portio_model_c("janus_x64_bus_t")
        bus_decl = "janus_x64_bus_t bus;"
        bus_setup = f"""    bus.port_in = dp8390_port_in;
    bus.port_out = dp8390_port_out;
    bus.user_ctx = nic;
    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);"""
        cpu_decl = "janus_x64_cpu_t cpu;"
        cpu_init = f"""    cpu.r[X64_RSP] = 0x40003800ull;
    cpu.r[X64_RDI] = 0x{SAMPLE_PORT_BASE:04x}ull;"""
        ret_expr = "(int32_t)(uint32_t)cpu.r[X64_RAX]"
    elif lift.arch == "x86_32":
        model_c = _dp8390_portio_model_c("janus_bus_t")
        bus_decl = "janus_bus_t bus;"
        bus_setup = f"""    bus.port_in = dp8390_port_in;
    bus.port_out = dp8390_port_out;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);"""
        cpu_decl = "janus_x86_cpu_t cpu;"
        cpu_init = f"""    cpu.r[X86_ESP] = 0x40003800u;
    x86_push32(&cpu, 0x{SAMPLE_PORT_BASE:04x}u);"""
        ret_expr = "(int32_t)cpu.r[X86_EAX]"
    elif lift.arch == "arm64":
        model_c = _dp8390_mmio_model_c("janus_arm64_bus_t", "uint64_t", "uint64_t", "uint64_t")
        bus_decl = "janus_arm64_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_arm64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}ull, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_arm64_cpu_t cpu;"
        cpu_init = f"""    cpu.sp = 0x40003800ull;
    cpu.x[0] = 0x{SAMPLE_MMIO_BASE:08x}ull;"""
        ret_expr = "(int32_t)(uint32_t)cpu.x[0]"
    elif lift.arch == "arm32":
        model_c = _dp8390_mmio_model_c("janus_bus_t", "uint32_t", "uint32_t", "uint32_t")
        bus_decl = "janus_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_arm32_cpu_t cpu;"
        cpu_init = f"""    cpu.r[13] = 0x40003800u;
    cpu.r[0] = 0x{SAMPLE_MMIO_BASE:08x}u;"""
        ret_expr = "(int32_t)cpu.r[0]"
    elif lift.arch == "m68k":
        model_c = _dp8390_mmio_model_c("janus_bus_t", "uint32_t", "uint32_t", "uint32_t")
        bus_decl = "janus_bus_t bus;"
        bus_setup = f"""    bus.mmio_read = dp8390_mmio_r;
    bus.mmio_write = dp8390_mmio_w;
    bus.user_ctx = nic;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);"""
        cpu_decl = "janus_m68k_cpu_t cpu;"
        cpu_init = f"""    cpu.a[7] = 0x40003800u;
    cpu.a[0] = 0x{SAMPLE_MMIO_BASE:08x}u;"""
        ret_expr = "(int32_t)cpu.d[0]"
    else:
        raise ValueError(f"Unsupported sample runner arch {lift.arch!r}")

    harness_c = f"""#include <stdio.h>
#include <string.h>
#include <stdint.h>

{lift.c_source}
{model_c}

static int32_t run_once(int present, dp8390_dev_t *nic, uint32_t *traps, uint32_t *faults, int *halted, uint64_t *blocks) {{
    static uint8_t img_ram[{upfx}_IMAGE_SIZE];
    static uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(nic, 0, sizeof(*nic));
    nic->present = present;
    {bus_decl}
    memset(&bus, 0, sizeof(bus));
{bus_setup}
    {cpu_decl}
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
{cpu_init}
    {pfx}_call(&cpu, {call_va});
    *traps = bus.trap_count;
    *faults = bus.fault_count;
    *halted = cpu.halted;
    *blocks = cpu.block_count;
    return {ret_expr};
}}

int main(void) {{
    dp8390_dev_t ok, ab;
    uint32_t t1 = 0, f1 = 0, t2 = 0, f2 = 0;
    int h1 = 0, h2 = 0;
    uint64_t b1 = 0, b2 = 0;
    int32_t rc1 = run_once(1, &ok, &t1, &f1, &h1, &b1);
    int32_t rc2 = run_once(0, &ab, &t2, &f2, &h2, &b2);
    printf("{{\\"present_rc\\":%d,\\"present_tx_count\\":%d,\\"present_tx_len\\":%u,"
           "\\"present_traps\\":%u,\\"present_faults\\":%u,\\"present_halted\\":%d,\\"present_blocks\\":%llu,"
           "\\"absent_rc\\":%d,\\"absent_tx_count\\":%d,\\"absent_traps\\":%u,\\"absent_faults\\":%u,"
           "\\"absent_halted\\":%d,\\"tx_hex\\":\\"",
           rc1, ok.tx_count, (unsigned)ok.tx_len, t1, f1, h1, (unsigned long long)b1,
           rc2, ab.tx_count, t2, f2, h2);
    for (uint16_t i = 0; i < ok.tx_len; ++i) printf("%02x", ok.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(harness_c, label)
    tx_bytes = bytes.fromhex(res.get("tx_hex", ""))
    res["bit_exact_frame"] = (tx_bytes == expected_frame)
    res["sentinel_found"] = (expected_sentinel in tx_bytes)
    res["tx_len"] = len(tx_bytes)
    return res


# ============================================================================
# Format & W^X Mutation Helpers (4/4 Fail-Closed Controls)
# ============================================================================

def _mutate_elf64_pt_load_rwx(raw: bytes) -> bytes:
    """Flip PF_W | PF_X | PF_R on the first PT_LOAD program header of an ELF64 LSB binary."""
    ba = bytearray(raw)
    e_phoff = struct.unpack_from("<Q", ba, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", ba, 54)
    for idx in range(e_phnum):
        poff = e_phoff + idx * e_phentsize
        p_type = struct.unpack_from("<I", ba, poff)[0]
        if p_type == PT_LOAD:
            struct.pack_into("<I", ba, poff + 4, PF_R | PF_W | PF_X)
            return bytes(ba)
    raise ValueError("No PT_LOAD program header found to mutate")


def _mutate_pe32_text_rwx(raw: bytes) -> bytes:
    """Add IMAGE_SCN_MEM_WRITE to .text of a PE32 DLL and recompute checksum so W^X alone triggers failure."""
    ba = bytearray(raw)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    num_sec = struct.unpack_from("<H", ba, lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", ba, lfanew + 20)[0]
    sec_off = lfanew + 24 + opt_sz
    mutated = False
    for i in range(num_sec):
        off = sec_off + i * 40
        ch = struct.unpack_from("<I", ba, off + 36)[0]
        if ch & IMAGE_SCN_MEM_EXECUTE:
            struct.pack_into("<I", ba, off + 36, ch | IMAGE_SCN_MEM_WRITE)
            mutated = True
            break
    if not mutated:
        raise ValueError("No executable PE section found to mutate")
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, 0)
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    return bytes(ba)


def _mutate_netware_nlm_bad_sig(raw: bytes) -> bytes:
    ba = bytearray(raw)
    ba[0:4] = b"BAD!"
    return bytes(ba)


def _mutate_symbian_e32_bad_epoc(raw: bytes) -> bytes:
    ba = bytearray(raw)
    ba[0x10:0x14] = b"NOPE"
    return bytes(ba)


# ============================================================================
# Unified End-to-End Verifier (`verify_industrial_and_embedded`)
# ============================================================================

def verify_industrial_and_embedded() -> Dict[str, Any]:
    """Verify all 14 industrial/RTOS/enterprise/handheld/embedded targets, all 7 live ARM64
    source samples (with absent-NIC -19 and source mutation controls), live ARM64 execution of
    natively recompiled Palm OS 68k PRC & OpenVMS Alpha EXE, and 4/4 format & W^X mutation controls.
    """
    # ------------------------------------------------------------------
    # 1. Verify all 7 source samples: parse -> strict lift (0 unsup) -> live ARM64 execution
    #    (present 60 B bit-exact ARP, 0 faults; absent -19 / 0 frames; mutated 0 frames)
    # ------------------------------------------------------------------
    sample_specs = [
        (
            "qnx_x64",
            build_sample_qnx_x64_drv,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_x64_driver(drv, prefix=pfx, strict=True),
            expected_qnx_x64_arp_frame(),
            SENTINEL_QNX_X64,
            None,
        ),
        (
            "vxworks_arm64",
            build_sample_vxworks_arm64_dkm,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_arm64_driver(drv, prefix=pfx, strict=True),
            expected_vxworks_arm64_arp_frame(),
            SENTINEL_VXWORKS_ARM64,
            None,
        ),
        (
            "wince_arm32",
            build_sample_wince_arm32_dll,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_arm32_driver(drv, prefix=pfx, strict=True),
            expected_wince_arm32_arp_frame(),
            SENTINEL_WINCE_ARM32,
            "JAN_Init",
        ),
        (
            "netware_nlm",
            build_sample_netware_nlm_i386,
            lambda raw, nm: parse_netware_nlm(raw, name=nm),
            lambda drv, pfx: lift_x86_driver(drv, prefix=pfx, strict=True),
            expected_netware_nlm_arp_frame(),
            SENTINEL_NETWARE_NLM,
            None,
        ),
        (
            "palmos_68k",
            build_sample_palmos_68k_prc,
            lambda raw, nm: parse_palm_prc(raw, name=nm),
            lambda drv, pfx: lift_m68k_driver(drv, prefix=pfx, strict=True),
            expected_palmos_68k_arp_frame(),
            SENTINEL_PALMOS_68K,
            None,
        ),
        (
            "symbian_e32",
            build_sample_symbian_arm_e32,
            lambda raw, nm: parse_symbian_e32(raw, name=nm),
            lambda drv, pfx: lift_arm32_driver(drv, prefix=pfx, strict=True),
            expected_symbian_arm_arp_frame(),
            SENTINEL_SYMBIAN_ARM,
            None,
        ),
        (
            "cortex_m",
            build_sample_cortex_m_elf,
            lambda raw, nm: load_driver_bytes(raw, name=nm),
            lambda drv, pfx: lift_arm32_driver(drv, prefix=pfx, strict=True),
            expected_cortex_m_arp_frame(),
            SENTINEL_CORTEX_M,
            None,
        ),
    ]

    sample_results: Dict[str, Any] = {}
    lifted_samples: Dict[str, LiftResult] = {}
    raw_samples: Dict[str, bytes] = {}

    for key, builder_fn, parse_fn, lift_fn, exp_frame, sentinel, export_entry in sample_specs:
        raw_ok = builder_fn(mutate_break_io=False)
        raw_mut = builder_fn(mutate_break_io=True)
        raw_samples[key] = raw_ok

        drv_ok = parse_fn(raw_ok, f"sample_{key}")
        drv_mut = parse_fn(raw_mut, f"sample_{key}_mut")
        if export_entry and export_entry in drv_ok.exports:
            drv_ok.entry_va = drv_ok.exports[export_entry]
        if export_entry and export_entry in drv_mut.exports:
            drv_mut.entry_va = drv_mut.exports[export_entry]

        lift_ok = lift_fn(drv_ok, f"ie_{key}")
        lift_mut = lift_fn(drv_mut, f"ie_{key}_mut")
        lifted_samples[key] = lift_ok

        live_ok = _run_lifted_sample_live_arm64(
            lift_ok,
            label=f"ie_live_{key}",
            expected_frame=exp_frame,
            expected_sentinel=sentinel,
        )
        live_mut = _run_lifted_sample_live_arm64(
            lift_mut,
            label=f"ie_live_{key}_mut",
            expected_frame=exp_frame,
            expected_sentinel=sentinel,
        )

        passed = (
            len(lift_ok.unsupported) == 0
            and len(lift_mut.unsupported) == 0
            and live_ok["present_rc"] == 60
            and live_ok["present_tx_count"] == 1
            and live_ok["present_tx_len"] == 60
            and live_ok["present_traps"] == 0
            and live_ok["present_faults"] == 0
            and live_ok["present_halted"] == 0
            and live_ok["bit_exact_frame"]
            and live_ok["sentinel_found"]
            and live_ok["absent_rc"] == -19
            and live_ok["absent_tx_count"] == 0
            and live_ok["absent_traps"] == 0
            and live_ok["absent_faults"] == 0
            and live_ok["absent_halted"] == 0
            and live_mut["present_tx_count"] == 0
            and live_mut["present_traps"] == 0
            and live_mut["present_faults"] == 0
            and live_mut["present_halted"] == 0
        )
        sample_results[key] = {
            "passed": passed,
            "format": drv_ok.fmt,
            "arch": drv_ok.arch,
            "size_bytes": len(raw_ok),
            "lifted_blocks": lift_ok.block_count,
            "lifted_insns": lift_ok.insn_count,
            "unsupported_count": len(lift_ok.unsupported),
            "present_rc": live_ok["present_rc"],
            "present_tx_count": live_ok["present_tx_count"],
            "present_tx_len": live_ok["present_tx_len"],
            "present_faults": live_ok["present_faults"],
            "present_traps": live_ok["present_traps"],
            "bit_exact_frame": live_ok["bit_exact_frame"],
            "sentinel_found": live_ok["sentinel_found"],
            "absent_rc": live_ok["absent_rc"],
            "absent_tx_count": live_ok["absent_tx_count"],
            "mutated_tx_count": live_mut["present_tx_count"],
        }

    # ------------------------------------------------------------------
    # 2. Build & audit ALL 14 targets + native ARM64->68k PRC & ARM64->Alpha EXE live tests
    # ------------------------------------------------------------------
    arm64_recomp_src = load_driver_bytes(
        build_modern_arm64_unix_ne2000_drv(mutate_break_io=False),
        name="modern_arm64_unix",
    )
    exp_recomp_frame = expected_modern_arm64_arp_frame()

    # Cross-ISA source mapping proving every target accepts real lifted drivers (and ARM64 native recomp for 68k/Alpha)
    target_source_map: Dict[str, Union[LoadedDriver, LiftResult]] = {
        "qnx_neutrino_x86_64": lifted_samples["vxworks_arm64"],
        "qnx_neutrino_arm64": lifted_samples["qnx_x64"],
        "vxworks_dkm_arm64": lifted_samples["palmos_68k"],
        "vxworks_dkm_ppc_be": lifted_samples["wince_arm32"],
        "wince_arm32_dll": lifted_samples["netware_nlm"],
        "wince_x86_32_dll": lifted_samples["symbian_e32"],
        "netware_nlm_i386": lifted_samples["cortex_m"],
        "openvms_alpha_exe": arm64_recomp_src,
        "openvms_ia64_elf": lifted_samples["qnx_x64"],
        "hpux_ia64_elf": lifted_samples["vxworks_arm64"],
        "palmos_68k_prc": arm64_recomp_src,
        "symbian_arm_e32": lifted_samples["palmos_68k"],
        "embedded_arm_cortex_m": lifted_samples["netware_nlm"],
        "embedded_riscv32_bare": lifted_samples["qnx_x64"],
    }

    target_results: Dict[str, Any] = {}
    native_recomp_live: Dict[str, Any] = {}
    mutation_controls: Dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="janus_ie_verify_") as td:
        od = Path(td)
        built_paths: Dict[str, Path] = {}

        for tgt in INDUSTRIAL_EMBEDDED_TARGETS:
            src_obj = target_source_map[tgt]
            aud = build_industrial_embedded_target(src_obj, target=tgt, framework="network", out_dir=od / tgt)
            built_paths[tgt] = Path(aud.path)
            ok = bool(aud.valid and aud.wx_clean)
            if tgt == "palmos_68k_prc":
                ok = ok and aud.native_68k_recompiled
            if tgt == "openvms_alpha_exe":
                ok = ok and aud.native_alpha_recompiled
            target_results[tgt] = {
                "passed": ok,
                "valid": aud.valid,
                "wx_clean": aud.wx_clean,
                "fmt": aud.fmt,
                "source_arch": aud.source_arch,
                "target_arch": aud.target_arch,
                "size_bytes": aud.size_bytes,
                "section_count": aud.section_count,
                "exported_symbols": aud.exported_symbols,
                "native_cc_compiled": aud.native_cc_compiled,
                "native_68k_recompiled": aud.native_68k_recompiled,
                "native_alpha_recompiled": aud.native_alpha_recompiled,
                "metadata": aud.metadata,
                "errors": aud.errors,
            }

        # Live ARM64 round-trip proof for natively recompiled Palm OS 68k PRC & OpenVMS Alpha EXE
        prc_drv = parse_palm_prc(built_paths["palmos_68k_prc"].read_bytes(), name="recomp_palm.prc")
        prc_lift = lift_m68k_driver(prc_drv, prefix="rt_palm_recomp", strict=True)
        prc_live = _run_lifted_retro_live_arm64(
            prc_lift,
            card_present=True,
            expected_frame=exp_recomp_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        prc_absent = _run_lifted_retro_live_arm64(
            prc_lift,
            card_present=False,
            expected_frame=exp_recomp_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        native_recomp_live["palmos_68k_prc"] = {
            "passed": bool(
                len(prc_lift.unsupported) == 0
                and prc_live["fault_count"] == 0
                and prc_live["trap_count"] == 0
                and prc_live["halted"] == 0
                and prc_live["tx_count"] == 1
                and prc_live["tx_len"] == 60
                and prc_live["bit_exact_frame"]
                and prc_live["sentinel_found"]
                and prc_absent["tx_count"] == 0
                and prc_absent["fault_count"] == 0
            ),
            "lifted_blocks": prc_lift.block_count,
            "lifted_insns": prc_lift.insn_count,
            "unsupported_count": len(prc_lift.unsupported),
            "present_tx_len": prc_live["tx_len"],
            "bit_exact_frame": prc_live["bit_exact_frame"],
            "absent_tx_count": prc_absent["tx_count"],
        }

        vms_drv = parse_openvms_alpha_exe(built_paths["openvms_alpha_exe"].read_bytes(), name="recomp_vms.exe")
        vms_lift = lift_alpha_driver(vms_drv, prefix="rt_vms_axp_recomp", strict=True)
        vms_live = _run_lifted_retro_live_arm64(
            vms_lift,
            card_present=True,
            expected_frame=exp_recomp_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        vms_absent = _run_lifted_retro_live_arm64(
            vms_lift,
            card_present=False,
            expected_frame=exp_recomp_frame,
            expected_sentinel=SENTINEL_MODERN_TO_PDP11V7,
        )
        native_recomp_live["openvms_alpha_exe"] = {
            "passed": bool(
                len(vms_lift.unsupported) == 0
                and vms_live["fault_count"] == 0
                and vms_live["trap_count"] == 0
                and vms_live["halted"] == 0
                and vms_live["tx_count"] == 1
                and vms_live["tx_len"] == 60
                and vms_live["bit_exact_frame"]
                and vms_live["sentinel_found"]
                and vms_absent["tx_count"] == 0
                and vms_absent["fault_count"] == 0
            ),
            "lifted_blocks": vms_lift.block_count,
            "lifted_insns": vms_lift.insn_count,
            "unsupported_count": len(vms_lift.unsupported),
            "present_tx_len": vms_live["tx_len"],
            "bit_exact_frame": vms_live["bit_exact_frame"],
            "absent_tx_count": vms_absent["tx_count"],
        }

        # ------------------------------------------------------------------
        # 3. 4/4 Format & W^X Fail-Closed Mutation Controls
        # ------------------------------------------------------------------
        # Control 1: QNX ELF64 RWX PT_LOAD
        mut_qnx_p = od / "mut_qnx_rwx.so"
        mut_qnx_p.write_bytes(_mutate_elf64_pt_load_rwx(built_paths["qnx_neutrino_x86_64"].read_bytes()))
        mut_qnx_aud = audit_qnx_neutrino(mut_qnx_p, target="qnx_neutrino_x86_64")
        mutation_controls["qnx_elf64_rwx_pt_load"] = bool(
            (not mut_qnx_aud.valid) and (not mut_qnx_aud.wx_clean) and len(mut_qnx_aud.rwx_segments) > 0
        )

        # Control 2: WinCE PE32 RWX section
        mut_wce_p = od / "mut_wce_rwx.dll"
        mut_wce_p.write_bytes(_mutate_pe32_text_rwx(built_paths["wince_arm32_dll"].read_bytes()))
        mut_wce_aud = audit_wince_dll(mut_wce_p, target="wince_arm32_dll")
        mutation_controls["wince_pe32_rwx_section"] = bool(
            (not mut_wce_aud.valid) and (not mut_wce_aud.wx_clean) and len(mut_wce_aud.rwx_sections) > 0
        )

        # Control 3: NetWare NLM bad signature
        mut_nlm_raw = _mutate_netware_nlm_bad_sig(built_paths["netware_nlm_i386"].read_bytes())
        mut_nlm_p = od / "mut_bad_sig.nlm"
        mut_nlm_p.write_bytes(mut_nlm_raw)
        mut_nlm_aud = audit_netware_nlm(mut_nlm_p)
        nlm_parser_raised = False
        try:
            parse_netware_nlm(mut_nlm_raw)
        except ValueError:
            nlm_parser_raised = True
        mutation_controls["netware_nlm_bad_sig"] = bool((not mut_nlm_aud.valid) and nlm_parser_raised)

        # Control 4: Symbian E32 bad EPOC signature
        mut_sym_raw = _mutate_symbian_e32_bad_epoc(built_paths["symbian_arm_e32"].read_bytes())
        mut_sym_p = od / "mut_bad_epoc.ldd"
        mut_sym_p.write_bytes(mut_sym_raw)
        mut_sym_aud = audit_symbian_arm_e32(mut_sym_p)
        sym_parser_raised = False
        try:
            parse_symbian_e32(mut_sym_raw)
        except ValueError:
            sym_parser_raised = True
        mutation_controls["symbian_e32_bad_epoc_sig"] = bool((not mut_sym_aud.valid) and sym_parser_raised)

    targets_passed = sum(1 for v in target_results.values() if v["passed"])
    samples_passed = sum(1 for v in sample_results.values() if v["passed"])
    recomp_live_passed = sum(1 for v in native_recomp_live.values() if v["passed"])
    mutations_passed = sum(1 for v in mutation_controls.values() if v)

    all_passed = (
        targets_passed == len(INDUSTRIAL_EMBEDDED_TARGETS)
        and samples_passed == len(sample_specs)
        and recomp_live_passed == 2
        and mutations_passed == 4
    )

    return {
        "all_passed": all_passed,
        "targets_total": len(INDUSTRIAL_EMBEDDED_TARGETS),
        "targets_passed": targets_passed,
        "samples_total": len(sample_specs),
        "samples_passed": samples_passed,
        "native_recomp_live_passed": recomp_live_passed,
        "mutation_controls_total": len(mutation_controls),
        "mutation_controls_passed": mutations_passed,
        "targets": target_results,
        "source_samples": sample_results,
        "native_recomp_live": native_recomp_live,
        "mutation_controls": mutation_controls,
    }


__all__ = [
    "ELFOSABI_HPUX",
    "ELFOSABI_OPENVMS",
    "EM_IA_64",
    "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI",
    "INDUSTRIAL_EMBEDDED_TARGETS",
    "IndustrialEmbeddedAudit",
    "NETWARE_NLM_MAGIC",
    "NETWARE_NLM_VERSION",
    "NETWARE_REQUIRED_EXPORTS",
    "OPENVMS_EIHD_IDENT",
    "OPENVMS_EIHD_MAJOR",
    "OPENVMS_EIHD_SIZE",
    "PALM_PRC_ATTR_RESDB",
    "PALM_PRC_CREATOR_JNUS",
    "PALM_PRC_HDR_SIZE",
    "PALM_PRC_TYPE_LIBR",
    "QNX_REQUIRED_EXPORTS",
    "SENTINEL_CORTEX_M",
    "SENTINEL_NETWARE_NLM",
    "SENTINEL_PALMOS_68K",
    "SENTINEL_QNX_X64",
    "SENTINEL_SYMBIAN_ARM",
    "SENTINEL_VXWORKS_ARM64",
    "SENTINEL_WINCE_ARM32",
    "SYMBIAN_CPU_ARMV4",
    "SYMBIAN_EPOC_SIG",
    "SYMBIAN_UID1_DLL",
    "SYMBIAN_UID2_LDD",
    "SYMBIAN_UID3_JANUS",
    "VXWORKS_REQUIRED_EXPORTS",
    "WINCE_REQUIRED_EXPORTS",
    "audit_embedded_mcu_elf",
    "audit_ia64_elf",
    "audit_netware_nlm",
    "audit_openvms_alpha_exe",
    "audit_palmos_68k_prc",
    "audit_qnx_neutrino",
    "audit_symbian_arm_e32",
    "audit_vxworks_dkm",
    "audit_wince_dll",
    "build_embedded_cortex_m_target",
    "build_embedded_riscv32_target",
    "build_hpux_ia64_target",
    "build_industrial_embedded_target",
    "build_netware_nlm_target",
    "build_openvms_alpha_target",
    "build_openvms_ia64_target",
    "build_palmos_68k_prc_target",
    "build_qnx_neutrino_target",
    "build_sample_cortex_m_elf",
    "build_sample_netware_nlm_i386",
    "build_sample_palmos_68k_prc",
    "build_sample_qnx_x64_drv",
    "build_sample_symbian_arm_e32",
    "build_sample_vxworks_arm64_dkm",
    "build_sample_wince_arm32_dll",
    "build_symbian_arm_e32_target",
    "build_vxworks_dkm_target",
    "build_wince_dll_target",
    "expected_cortex_m_arp_frame",
    "expected_netware_nlm_arp_frame",
    "expected_palmos_68k_arp_frame",
    "expected_qnx_x64_arp_frame",
    "expected_symbian_arm_arp_frame",
    "expected_vxworks_arm64_arp_frame",
    "expected_wince_arm32_arp_frame",
    "parse_netware_nlm",
    "parse_openvms_alpha_exe",
    "parse_palm_prc",
    "parse_symbian_e32",
    "verify_industrial_and_embedded",
]


if __name__ == "__main__":
    report = verify_industrial_and_embedded()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["all_passed"] else 1)
