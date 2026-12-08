"""Clean-room All-Versions Android Kernel Module (.ko) & Vendor HAL (.so) Suite for JANUS-AOT.

Implements full bilateral Android driver and HAL support across ALL versions of Android
(Android 1.0 [2008] through Android 16 [2026+], API 1 to API 36, all 5 kernel/HAL eras,
all 6 Android CPU ISAs, 17 Android targets; 100% clean-room Apache-2.0, 100% Rosetta-free
on Apple Silicon ARM64):

  1. Android Version Profile Registry (`AndroidVersionProfile`, `ANDROID_VERSION_PROFILES`,
     `ANDROID_VERSION_IDS`, `resolve_android_version_profile`):
     Covers all 21 major releases from Android 1.0 (API 1, Linux 2.6.25, `/system/lib/hw`)
     through Android 16 Baklava (API 36, Linux 6.12.23, GKI 2.0 + AIDL `/vendor/lib64/hw`).

  2. Android Kernel Modules (`.ko`, ELF32/ELF64 `ET_REL`) across ALL 9 targets:
       - Legacy 2.6/3.x: `android_legacy_armv5`, `android_legacy_armv7`,
         `android_legacy_x86_32`, `android_legacy_mips32`
       - Project Treble: `android_treble_arm64`
       - GKI 2.0 (Android 12-16): `android_gki_arm64`, `android_gki_arm32`,
         `android_gki_x86_64`, `android_gki_riscv64`
     Wraps ANY of the 32 JANUS-AOT source ISAs across ALL 7 Android frameworks
     (`network`, `scsi`, `video`, `pci`, `audio`, `usb`, `generic`) with era-authentic
     `.modinfo` metadata and `init_module`/`cleanup_module` exports.

  3. Android HAL Shared Libraries (`.so`, freestanding Bionic-compatible ELF32/ELF64
     `ET_DYN`) across ALL 8 targets:
       - Legacy `/system/lib/hw/`: `android_hal_legacy_armv5`, `android_hal_legacy_x86_32`,
         `android_hal_legacy_mips32`
       - Project Treble HIDL `/vendor/lib64/hw/`: `android_hal_treble_hidl_arm64`
         (exports `HIDL_FETCH_IJanusDriver`, `HMI`/`HWMT`, `janus_android_hal_entry`)
       - Modern AIDL Vendor HAL: `android_hal_arm32`, `android_hal_arm64`,
         `android_hal_x86_64`, `android_hal_riscv64`
         (exports `HMI`/`HWMT`, `janus_android_hal_entry`, `janus_android_aidl_service_entry`)

  4. Pure-Python ELF32/ELF64 Android Driver & HAL Auditor (`AndroidDriverAudit`,
     `audit_android_driver`) covering all 17 targets and 21 releases, W^X sections/segments,
     non-exec `PT_GNU_STACK`, era-specific `.modinfo`, `HMI`/`HWMT`, and HIDL/AIDL exports.

  5. Authentic Freestanding Sample Drivers across all Android eras plus comprehensive
     bilateral & live Apple Silicon ARM64 + Ring-0 QEMU verification
     (`verify_android_bilateral`, `verify_all_android_versions`).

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
from typing import Any, Dict, List, Optional, Tuple

from .builder import build_native_sys
from .cpm_z80_reversible import build_cpm80_z80_target
from .formats import load_driver, load_driver_bytes
from .hw_classes_and_live_ring0 import (
    _RING0_BOOT64_ASM,
    _RING0_KERNEL_LD,
    _build_arp_frame_60,
    _compile_and_run_arm64_harness,
    _find_ld_lld,
    _find_llvm_clang,
    _find_nasm,
    _find_qemu_x86_64,
    _run_cmd,
    _wrap_flat_bin_as_multiboot_elf32,
    build_pdp11_ring0_ne2000_aout,
)
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import build_system7_68k_ne2000_drvr, lift_m68k_driver
from .lift_mips import lift_mips_driver
from .lift_pdp11 import build_unix_v7_pdp11_ne2000_aout, lift_pdp11_driver
from .lift_riscv64 import lift_riscv64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .lift_z80 import build_cpm80_z80_ne2000_com, lift_z80_driver
from .linux_shims import (
    ELF_MAGIC,
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    EM_386,
    EM_ARM,
    EM_AARCH64,
    EM_RISCV,
    EM_X86_64,
    ET_REL,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHN_UNDEF,
    SHT_SYMTAB,
    STB_GLOBAL,
    STB_WEAK,
    SUPPORTED_SOURCE_ISAS,
    _cpu_dispatch_glue,
    _parse_modinfo_bytes,
    _sanitize_modname,
)
from .macos_shims import build_macos_driverkit_dext
from .pdp11_unix_reversible import build_pdp11_unix_v7_target
from .unix_bsd_oglinux import _parse_pcap, build_freebsd_ko_shim
from .wasm_and_packaging import build_wasm32_target


# ============================================================================
# Constants & Target Specifications
# ============================================================================

ET_DYN = 3

EM_MIPS = 8

SHT_DYNSYM = 11

PT_LOAD = 1
PT_GNU_STACK = 0x6474E551

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

ANDROID_LEGACY_KO_TARGETS: Tuple[str, ...] = (
    "android_legacy_armv5",
    "android_legacy_armv7",
    "android_legacy_x86_32",
    "android_legacy_mips32",
)
ANDROID_TREBLE_KO_TARGETS: Tuple[str, ...] = (
    "android_treble_arm64",
)
ANDROID_GKI_TARGETS: Tuple[str, ...] = (
    "android_gki_arm64",
    "android_gki_arm32",
    "android_gki_x86_64",
    "android_gki_riscv64",
)
ANDROID_KO_TARGETS: Tuple[str, ...] = (
    ANDROID_LEGACY_KO_TARGETS + ANDROID_TREBLE_KO_TARGETS + ANDROID_GKI_TARGETS
)

ANDROID_LEGACY_HAL_TARGETS: Tuple[str, ...] = (
    "android_hal_legacy_armv5",
    "android_hal_legacy_x86_32",
    "android_hal_legacy_mips32",
)
ANDROID_TREBLE_HAL_TARGETS: Tuple[str, ...] = (
    "android_hal_treble_hidl_arm64",
)
ANDROID_MODERN_HAL_TARGETS: Tuple[str, ...] = (
    "android_hal_arm32",
    "android_hal_arm64",
    "android_hal_x86_64",
    "android_hal_riscv64",
)
ANDROID_ALL_HAL_TARGETS: Tuple[str, ...] = (
    ANDROID_LEGACY_HAL_TARGETS + ANDROID_TREBLE_HAL_TARGETS + ANDROID_MODERN_HAL_TARGETS
)
ANDROID_HAL_TARGETS: Tuple[str, ...] = ANDROID_ALL_HAL_TARGETS
ANDROID_TARGETS: Tuple[str, ...] = ANDROID_KO_TARGETS + ANDROID_ALL_HAL_TARGETS

_KO_LAYERS = frozenset({"legacy_ko", "treble_ko", "gki_ko"})
_HAL_LAYERS = frozenset({"legacy_hal_so", "treble_hidl_so", "vendor_hal_so"})

ANDROID_FRAMEWORKS: Tuple[str, ...] = (
    "network",
    "scsi",
    "video",
    "pci",
    "audio",
    "usb",
    "generic",
)

ANDROID_GKI_VERMAGIC_PREFIX = "6.6.30-android15-8-g000000000000"
ANDROID_GKI_SCMVERSION = "android15-6.6"
ANDROID_GKI_IMPORT_NS = "ANDROID_GKI_VFS_EXPORT_ONLY"
ANDROID_HAL_HW_MODULE_TAG = 0x48574D54  # "HWMT"

ANDROID_GKI_SENTINEL = b"JANUS-ANDROID-GKI-KO!!!!"  # 24 bytes
ANDROID_HAL_SENTINEL = b"JANUS-ANDROID-HAL-ARM64!"  # 24 bytes
ANDROID_RING0_SENTINEL = b"JANUS-ANDROID-GKI-RING0!"  # 24 bytes

ANDROID_1_0_ARMV5_SENTINEL = b"JANUS-ANDROID-1.0-ARMV5!"  # 24 bytes
ANDROID_4_4_MIPS32_SENTINEL = b"JANUS-ANDROID-4.4-MIPS!!"  # 24 bytes
ANDROID_4_4_X86_32_SENTINEL = b"JANUS-ANDROID-4.4-I686!!"  # 24 bytes
ANDROID_11_TREBLE_HIDL_SENTINEL = b"JANUS-ANDROID-11-HIDL!!!"  # 24 bytes
ANDROID_16_GKI_RV64_SENTINEL = b"JANUS-ANDROID-16-RV64!!!"  # 24 bytes

ANDROID_GKI_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x15, 0x66])
ANDROID_GKI_MAC_STR = "52:54:00:a1:15:66"
ANDROID_HAL_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x4A, 0x10])
ANDROID_HAL_MAC_STR = "52:54:00:a1:4a:10"
ANDROID_RING0_MAC = bytes([0x52, 0x54, 0x00, 0x11, 0x07, 0x75])
ANDROID_RING0_MAC_STR = "52:54:00:11:07:75"

ANDROID_1_0_ARMV5_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x01, 0x00])
ANDROID_1_0_ARMV5_MAC_STR = "52:54:00:a1:01:00"
ANDROID_4_4_MIPS32_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x04, 0x40])
ANDROID_4_4_MIPS32_MAC_STR = "52:54:00:a1:04:40"
ANDROID_4_4_X86_32_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x04, 0x86])
ANDROID_4_4_X86_32_MAC_STR = "52:54:00:a1:04:86"
ANDROID_11_TREBLE_HIDL_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x11, 0x00])
ANDROID_11_TREBLE_HIDL_MAC_STR = "52:54:00:a1:11:00"
ANDROID_16_GKI_RV64_MAC = bytes([0x52, 0x54, 0x00, 0xA1, 0x16, 0x64])
ANDROID_16_GKI_RV64_MAC_STR = "52:54:00:a1:16:64"

ANDROID_RING0_HARNESS_ID = "janus_cleanroom_ring0_android_gki_qemu_abi"

_NTMINI_ROOT = Path(__file__).resolve().parent.parent
_EMBEDDED_SOURCE_DIR = _NTMINI_ROOT / "source"


# ============================================================================
# Android Version Profile Registry (Android 1.0 [2008] -> Android 16 [2026+])
# ============================================================================

@dataclass(frozen=True)
class AndroidVersionProfile:
    version: str
    api_level: int
    year: int
    codename: str
    kernel_version: str
    era: str  # "legacy_2_6", "legacy_3_x", "pre_treble_64", "treble_hidl", "gki_2_0_aidl"
    hal_dir: str
    hal_abi: str  # "legacy_hw_module", "treble_hidl", "aidl_vendor_hal"
    vermagic_prefix: str
    gki_scmversion: str = ""
    gki_import_ns: str = ""
    supports_64bit: bool = False
    is_smp_default: bool = True


_ANDROID_VERSION_PROFILE_LIST: Tuple[AndroidVersionProfile, ...] = (
    AndroidVersionProfile(
        version="1.0",
        api_level=1,
        year=2008,
        codename="Base/G1",
        kernel_version="2.6.25",
        era="legacy_2_6",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.25-android1.0-g0000000",
        supports_64bit=False,
        is_smp_default=False,
    ),
    AndroidVersionProfile(
        version="1.5",
        api_level=3,
        year=2009,
        codename="Cupcake",
        kernel_version="2.6.27",
        era="legacy_2_6",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.27-android1.5-g0000000",
        supports_64bit=False,
        is_smp_default=False,
    ),
    AndroidVersionProfile(
        version="1.6",
        api_level=4,
        year=2009,
        codename="Donut",
        kernel_version="2.6.29",
        era="legacy_2_6",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.29-android1.6-g0000000",
        supports_64bit=False,
        is_smp_default=False,
    ),
    AndroidVersionProfile(
        version="2.0",
        api_level=5,
        year=2009,
        codename="Eclair",
        kernel_version="2.6.29",
        era="legacy_2_6",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.29-android2.0-g0000000",
        supports_64bit=False,
        is_smp_default=False,
    ),
    AndroidVersionProfile(
        version="2.2",
        api_level=8,
        year=2010,
        codename="Froyo",
        kernel_version="2.6.32",
        era="legacy_2_6",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.32-android2.2-g0000000",
        supports_64bit=False,
        is_smp_default=False,
    ),
    AndroidVersionProfile(
        version="2.3",
        api_level=10,
        year=2010,
        codename="Gingerbread",
        kernel_version="2.6.35.7",
        era="legacy_2_6",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.35.7-android2.3-g0000000",
        supports_64bit=False,
        is_smp_default=False,
    ),
    AndroidVersionProfile(
        version="3.0",
        api_level=11,
        year=2011,
        codename="Honeycomb",
        kernel_version="2.6.36",
        era="legacy_3_x",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="2.6.36-android3.0-g0000000",
        supports_64bit=False,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="4.0",
        api_level=14,
        year=2011,
        codename="Ice Cream Sandwich",
        kernel_version="3.0.8",
        era="legacy_3_x",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="3.0.8-android4.0-g0000000",
        supports_64bit=False,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="4.4",
        api_level=19,
        year=2013,
        codename="KitKat",
        kernel_version="3.10.40",
        era="legacy_3_x",
        hal_dir="/system/lib/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="3.10.40-android4.4-g0000000",
        supports_64bit=False,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="5.0",
        api_level=21,
        year=2014,
        codename="Lollipop",
        kernel_version="3.10.49",
        era="pre_treble_64",
        hal_dir="/system/lib64/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="3.10.49-android5.0-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="6.0",
        api_level=23,
        year=2015,
        codename="Marshmallow",
        kernel_version="3.18.10",
        era="pre_treble_64",
        hal_dir="/system/lib64/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="3.18.10-android6.0-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="7.1",
        api_level=25,
        year=2016,
        codename="Nougat",
        kernel_version="3.18.31",
        era="pre_treble_64",
        hal_dir="/system/lib64/hw",
        hal_abi="legacy_hw_module",
        vermagic_prefix="3.18.31-android7.1-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="8.0",
        api_level=26,
        year=2017,
        codename="Oreo",
        kernel_version="4.4.88",
        era="treble_hidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="treble_hidl",
        vermagic_prefix="4.4.88-android8.0-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="9",
        api_level=28,
        year=2018,
        codename="Pie",
        kernel_version="4.9.112",
        era="treble_hidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="treble_hidl",
        vermagic_prefix="4.9.112-android9-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="10",
        api_level=29,
        year=2019,
        codename="Android 10",
        kernel_version="4.14.111",
        era="treble_hidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="treble_hidl",
        vermagic_prefix="4.14.111-android10-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="11",
        api_level=30,
        year=2020,
        codename="Android 11",
        kernel_version="4.19.157",
        era="treble_hidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="treble_hidl",
        vermagic_prefix="4.19.157-android11-2-g0000000",
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="12",
        api_level=31,
        year=2021,
        codename="Snow Cone",
        kernel_version="5.10.43",
        era="gki_2_0_aidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="aidl_vendor_hal",
        vermagic_prefix="5.10.43-android12-9-g000000000000",
        gki_scmversion="android12-5.10",
        gki_import_ns=ANDROID_GKI_IMPORT_NS,
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="13",
        api_level=33,
        year=2022,
        codename="Tiramisu",
        kernel_version="5.15.41",
        era="gki_2_0_aidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="aidl_vendor_hal",
        vermagic_prefix="5.15.41-android13-8-g000000000000",
        gki_scmversion="android13-5.15",
        gki_import_ns=ANDROID_GKI_IMPORT_NS,
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="14",
        api_level=34,
        year=2023,
        codename="Upside Down Cake",
        kernel_version="6.1.25",
        era="gki_2_0_aidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="aidl_vendor_hal",
        vermagic_prefix="6.1.25-android14-11-g000000000000",
        gki_scmversion="android14-6.1",
        gki_import_ns=ANDROID_GKI_IMPORT_NS,
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="15",
        api_level=35,
        year=2024,
        codename="Vanilla Ice Cream",
        kernel_version="6.6.30",
        era="gki_2_0_aidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="aidl_vendor_hal",
        vermagic_prefix=ANDROID_GKI_VERMAGIC_PREFIX,
        gki_scmversion=ANDROID_GKI_SCMVERSION,
        gki_import_ns=ANDROID_GKI_IMPORT_NS,
        supports_64bit=True,
        is_smp_default=True,
    ),
    AndroidVersionProfile(
        version="16",
        api_level=36,
        year=2025,
        codename="Baklava",
        kernel_version="6.12.23",
        era="gki_2_0_aidl",
        hal_dir="/vendor/lib64/hw",
        hal_abi="aidl_vendor_hal",
        vermagic_prefix="6.12.23-android16-0-g000000000000",
        gki_scmversion="android16-6.12",
        gki_import_ns=ANDROID_GKI_IMPORT_NS,
        supports_64bit=True,
        is_smp_default=True,
    ),
)

ANDROID_VERSION_PROFILES: Dict[str, AndroidVersionProfile] = {
    p.version: p for p in _ANDROID_VERSION_PROFILE_LIST
}
ANDROID_VERSION_IDS: Tuple[str, ...] = tuple(p.version for p in _ANDROID_VERSION_PROFILE_LIST)

_ANDROID_API_TO_VERSION: Dict[int, str] = {
    p.api_level: p.version for p in _ANDROID_VERSION_PROFILE_LIST
}
_ANDROID_CODENAME_TO_VERSION: Dict[str, str] = {
    re.sub(r"[^a-z0-9]+", "", p.codename.lower()): p.version
    for p in _ANDROID_VERSION_PROFILE_LIST
}
_ANDROID_CODENAME_TO_VERSION.update(
    {
        "base": "1.0",
        "g1": "1.0",
        "ics": "4.0",
        "q": "10",
        "r": "11",
        "s": "12",
        "t": "13",
        "u": "14",
        "v": "15",
        "w": "16",
    }
)
_ANDROID_SCMVERSION_TO_VERSION: Dict[str, str] = {
    p.gki_scmversion: p.version for p in _ANDROID_VERSION_PROFILE_LIST if p.gki_scmversion
}


def resolve_android_version_profile(
    version: Optional[str | int] = None,
    *,
    default_version: str = "15",
) -> AndroidVersionProfile:
    """Resolve an Android release string, API level, or codename to its `AndroidVersionProfile`."""
    if version is None or (isinstance(version, str) and not version.strip()):
        return ANDROID_VERSION_PROFILES[default_version]
    if isinstance(version, int):
        if version in _ANDROID_API_TO_VERSION:
            return ANDROID_VERSION_PROFILES[_ANDROID_API_TO_VERSION[version]]
        s_int = str(version)
        if s_int in ANDROID_VERSION_PROFILES:
            return ANDROID_VERSION_PROFILES[s_int]
        raise ValueError(
            f"Unsupported Android API/version {version!r}; valid versions: {list(ANDROID_VERSION_IDS)}"
        )

    raw = version.strip()
    if raw in ANDROID_VERSION_PROFILES:
        return ANDROID_VERSION_PROFILES[raw]

    low = raw.lower()
    for prefix in ("android_", "android-", "android "):
        if low.startswith(prefix):
            low = low[len(prefix) :].strip()
            break
    if low.startswith("android") and len(low) > 7 and low[7].isdigit():
        low = low[7:].strip()

    if low in ANDROID_VERSION_PROFILES:
        return ANDROID_VERSION_PROFILES[low]

    if low.startswith("api"):
        digits = re.sub(r"[^0-9]", "", low)
        if digits and int(digits) in _ANDROID_API_TO_VERSION:
            return ANDROID_VERSION_PROFILES[_ANDROID_API_TO_VERSION[int(digits)]]

    if low in _ANDROID_SCMVERSION_TO_VERSION:
        return ANDROID_VERSION_PROFILES[_ANDROID_SCMVERSION_TO_VERSION[low]]

    slug = re.sub(r"[^a-z0-9]+", "", low)
    if slug in _ANDROID_CODENAME_TO_VERSION:
        return ANDROID_VERSION_PROFILES[_ANDROID_CODENAME_TO_VERSION[slug]]

    raise ValueError(
        f"Unsupported Android version {version!r}; choose from {list(ANDROID_VERSION_IDS)}"
    )


def _format_android_vermagic(profile: AndroidVersionProfile, spec: "AndroidTargetSpec") -> str:
    if profile.is_smp_default:
        return f"{profile.vermagic_prefix} SMP preempt mod_unload {spec.vermagic_arch}"
    return f"{profile.vermagic_prefix} preempt mod_unload {spec.vermagic_arch}"


def _infer_profile_from_modinfo(
    modinfo: Dict[str, str],
    default_version: str,
) -> AndroidVersionProfile:
    scm = modinfo.get("scmversion", "")
    if scm in _ANDROID_SCMVERSION_TO_VERSION:
        return ANDROID_VERSION_PROFILES[_ANDROID_SCMVERSION_TO_VERSION[scm]]
    vm = modinfo.get("vermagic", "")
    m = re.search(r"android([0-9]+(?:\.[0-9]+)?)", vm)
    if m and m.group(1) in ANDROID_VERSION_PROFILES:
        return ANDROID_VERSION_PROFILES[m.group(1)]
    return ANDROID_VERSION_PROFILES[default_version]


@dataclass(frozen=True)
class AndroidTargetSpec:
    name: str
    layer: str  # "legacy_ko", "treble_ko", "gki_ko", "legacy_hal_so", "treble_hidl_so", "vendor_hal_so"
    short_arch: str
    triple: str
    elf_class: str  # "ELF32" or "ELF64"
    endianness: str  # "little"
    e_type: int  # ET_REL or ET_DYN
    e_machine: int
    is_32bit: bool
    vermagic_arch: str
    default_android_version: str = "15"
    extra_cflags: Tuple[str, ...] = ()
    hal_install_dir: str = ""


ANDROID_TARGET_SPECS: Dict[str, AndroidTargetSpec] = {
    # --- 9 Android Kernel Module (.ko) Targets (Android 1.0 -> Android 16) ---
    "android_legacy_armv5": AndroidTargetSpec(
        name="android_legacy_armv5",
        layer="legacy_ko",
        short_arch="armv5",
        triple="armv5te-linux-androideabi16",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_ARM,
        is_32bit=True,
        vermagic_arch="ARMv5",
        default_android_version="2.3",
        extra_cflags=("-march=armv5te", "-mthumb", "-mfloat-abi=soft", "-mfpu=none"),
    ),
    "android_legacy_armv7": AndroidTargetSpec(
        name="android_legacy_armv7",
        layer="legacy_ko",
        short_arch="arm32",
        triple="armv7a-linux-androideabi19",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_ARM,
        is_32bit=True,
        vermagic_arch="ARMv7",
        default_android_version="4.4",
        extra_cflags=("-march=armv7-a", "-mthumb", "-mfloat-abi=soft", "-mfpu=none"),
    ),
    "android_legacy_x86_32": AndroidTargetSpec(
        name="android_legacy_x86_32",
        layer="legacy_ko",
        short_arch="x86_32",
        triple="i686-linux-android19",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_386,
        is_32bit=True,
        vermagic_arch="686",
        default_android_version="4.4",
        extra_cflags=(),
    ),
    "android_legacy_mips32": AndroidTargetSpec(
        name="android_legacy_mips32",
        layer="legacy_ko",
        short_arch="mips_le",
        triple="mipsel-linux-android19",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_MIPS,
        is_32bit=True,
        vermagic_arch="MIPS32_R2",
        default_android_version="4.4",
        extra_cflags=("-mips32r2", "-mabi=32", "-mno-abicalls", "-msoft-float"),
    ),
    "android_treble_arm64": AndroidTargetSpec(
        name="android_treble_arm64",
        layer="treble_ko",
        short_arch="arm64",
        triple="aarch64-linux-android29",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_AARCH64,
        is_32bit=False,
        vermagic_arch="aarch64",
        default_android_version="11",
        extra_cflags=(),
    ),
    "android_gki_arm64": AndroidTargetSpec(
        name="android_gki_arm64",
        layer="gki_ko",
        short_arch="arm64",
        triple="aarch64-linux-android34",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_AARCH64,
        is_32bit=False,
        vermagic_arch="aarch64",
        default_android_version="15",
        extra_cflags=(),
    ),
    "android_gki_arm32": AndroidTargetSpec(
        name="android_gki_arm32",
        layer="gki_ko",
        short_arch="arm32",
        triple="armv7a-linux-androideabi34",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_ARM,
        is_32bit=True,
        vermagic_arch="ARMv7",
        default_android_version="15",
        extra_cflags=("-mthumb", "-march=armv7-a", "-mfloat-abi=soft", "-mfpu=none"),
    ),
    "android_gki_x86_64": AndroidTargetSpec(
        name="android_gki_x86_64",
        layer="gki_ko",
        short_arch="x86_64",
        triple="x86_64-linux-android34",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_X86_64,
        is_32bit=False,
        vermagic_arch="x86_64",
        default_android_version="15",
        extra_cflags=("-mno-red-zone",),
    ),
    "android_gki_riscv64": AndroidTargetSpec(
        name="android_gki_riscv64",
        layer="gki_ko",
        short_arch="riscv64",
        triple="riscv64-linux-android35",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_REL,
        e_machine=EM_RISCV,
        is_32bit=False,
        vermagic_arch="riscv64",
        default_android_version="15",
        extra_cflags=("-march=rv64imac", "-mabi=lp64", "-mcmodel=medany"),
    ),
    # --- 8 Android HAL Shared Library (.so) Targets (Android 1.0 -> Android 16) ---
    "android_hal_legacy_armv5": AndroidTargetSpec(
        name="android_hal_legacy_armv5",
        layer="legacy_hal_so",
        short_arch="armv5",
        triple="armv5te-linux-androideabi16",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_ARM,
        is_32bit=True,
        vermagic_arch="ARMv5",
        default_android_version="2.3",
        extra_cflags=("-march=armv5te", "-marm", "-mfloat-abi=soft", "-mfpu=none"),
        hal_install_dir="/system/lib/hw",
    ),
    "android_hal_legacy_x86_32": AndroidTargetSpec(
        name="android_hal_legacy_x86_32",
        layer="legacy_hal_so",
        short_arch="x86_32",
        triple="i686-linux-android19",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_386,
        is_32bit=True,
        vermagic_arch="686",
        default_android_version="4.4",
        extra_cflags=(),
        hal_install_dir="/system/lib/hw",
    ),
    "android_hal_legacy_mips32": AndroidTargetSpec(
        name="android_hal_legacy_mips32",
        layer="legacy_hal_so",
        short_arch="mips_le",
        triple="mipsel-linux-android19",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_MIPS,
        is_32bit=True,
        vermagic_arch="MIPS32_R2",
        default_android_version="4.4",
        extra_cflags=("-mips32r2", "-mabi=32", "-msoft-float"),
        hal_install_dir="/system/lib/hw",
    ),
    "android_hal_treble_hidl_arm64": AndroidTargetSpec(
        name="android_hal_treble_hidl_arm64",
        layer="treble_hidl_so",
        short_arch="arm64",
        triple="aarch64-linux-android29",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_AARCH64,
        is_32bit=False,
        vermagic_arch="aarch64",
        default_android_version="11",
        extra_cflags=(),
        hal_install_dir="/vendor/lib64/hw",
    ),
    "android_hal_arm32": AndroidTargetSpec(
        name="android_hal_arm32",
        layer="vendor_hal_so",
        short_arch="arm32",
        triple="armv7a-linux-androideabi34",
        elf_class="ELF32",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_ARM,
        is_32bit=True,
        vermagic_arch="ARMv7",
        default_android_version="15",
        extra_cflags=("-march=armv7-a", "-mthumb", "-mfloat-abi=soft", "-mfpu=none"),
        hal_install_dir="/vendor/lib/hw",
    ),
    "android_hal_arm64": AndroidTargetSpec(
        name="android_hal_arm64",
        layer="vendor_hal_so",
        short_arch="arm64",
        triple="aarch64-linux-android34",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_AARCH64,
        is_32bit=False,
        vermagic_arch="aarch64",
        default_android_version="15",
        extra_cflags=(),
        hal_install_dir="/vendor/lib64/hw",
    ),
    "android_hal_x86_64": AndroidTargetSpec(
        name="android_hal_x86_64",
        layer="vendor_hal_so",
        short_arch="x86_64",
        triple="x86_64-linux-android34",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_X86_64,
        is_32bit=False,
        vermagic_arch="x86_64",
        default_android_version="15",
        extra_cflags=("-mno-red-zone",),
        hal_install_dir="/vendor/lib64/hw",
    ),
    "android_hal_riscv64": AndroidTargetSpec(
        name="android_hal_riscv64",
        layer="vendor_hal_so",
        short_arch="riscv64",
        triple="riscv64-linux-android35",
        elf_class="ELF64",
        endianness="little",
        e_type=ET_DYN,
        e_machine=EM_RISCV,
        is_32bit=False,
        vermagic_arch="riscv64",
        default_android_version="16",
        extra_cflags=("-march=rv64imac", "-mabi=lp64"),
        hal_install_dir="/vendor/lib64/hw",
    ),
}

_GKI_ARCH_ALIASES: Dict[str, str] = {
    "arm64": "android_gki_arm64",
    "aarch64": "android_gki_arm64",
    "arm32": "android_gki_arm32",
    "armv7": "android_gki_arm32",
    "armv7a": "android_gki_arm32",
    "x86_64": "android_gki_x86_64",
    "amd64": "android_gki_x86_64",
    "riscv64": "android_gki_riscv64",
    "armv5": "android_legacy_armv5",
    "armv5te": "android_legacy_armv5",
    "x86_32": "android_legacy_x86_32",
    "i686": "android_legacy_x86_32",
    "mips32": "android_legacy_mips32",
    "mipsel": "android_legacy_mips32",
    "mips_le": "android_legacy_mips32",
    "treble_arm64": "android_treble_arm64",
}

_HAL_ARCH_ALIASES: Dict[str, str] = {
    "arm64": "android_hal_arm64",
    "aarch64": "android_hal_arm64",
    "arm32": "android_hal_arm32",
    "armv7": "android_hal_arm32",
    "armv7a": "android_hal_arm32",
    "x86_64": "android_hal_x86_64",
    "amd64": "android_hal_x86_64",
    "riscv64": "android_hal_riscv64",
    "armv5": "android_hal_legacy_armv5",
    "armv5te": "android_hal_legacy_armv5",
    "x86_32": "android_hal_legacy_x86_32",
    "i686": "android_hal_legacy_x86_32",
    "mips32": "android_hal_legacy_mips32",
    "mipsel": "android_hal_legacy_mips32",
    "mips_le": "android_hal_legacy_mips32",
    "treble_hidl_arm64": "android_hal_treble_hidl_arm64",
}

ANDROID_GKI_FRAMEWORK_IMPORTS: Dict[str, Tuple[str, ...]] = {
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
    "audio": (
        "snd_card_new",
        "snd_card_register",
        "snd_card_free",
        "printk",
    ),
    "usb": (
        "usb_register_driver",
        "usb_deregister",
        "printk",
    ),
    "generic": (
        "printk",
        "ioremap",
        "iounmap",
    ),
}

ANDROID_HAL_FRAMEWORK_IDS: Dict[str, str] = {
    "network": "janus.network",
    "scsi": "janus.storage",
    "video": "gralloc.janus",
    "pci": "janus.pci",
    "audio": "audio.primary",
    "usb": "janus.usb",
    "generic": "janus.generic",
}

_FRAMEWORK_ALIASES: Dict[str, str] = {
    "netdev": "network",
    "drm": "video",
    "vga": "video",
    "gralloc": "video",
    "alsa": "audio",
    "asoc": "audio",
    "xhci": "usb",
    "uhci": "usb",
}


def _normalize_android_target(target: str) -> AndroidTargetSpec:
    key = target.strip().lower()
    if key not in ANDROID_TARGET_SPECS:
        raise ValueError(
            f"Unsupported Android target {target!r}; choose from {list(ANDROID_TARGETS)}"
        )
    return ANDROID_TARGET_SPECS[key]


def _normalize_ko_target(target_arch: str) -> AndroidTargetSpec:
    key = target_arch.strip().lower()
    key = _GKI_ARCH_ALIASES.get(key, key)
    if key not in ANDROID_KO_TARGETS:
        raise ValueError(
            f"Unsupported Android .ko target {target_arch!r}; choose from {list(ANDROID_KO_TARGETS)}"
        )
    return ANDROID_TARGET_SPECS[key]


def _normalize_gki_target(target_arch: str) -> AndroidTargetSpec:
    return _normalize_ko_target(target_arch)


def _normalize_hal_target(target_arch: str) -> AndroidTargetSpec:
    key = target_arch.strip().lower()
    key = _HAL_ARCH_ALIASES.get(key, key)
    if key not in ANDROID_ALL_HAL_TARGETS:
        raise ValueError(
            f"Unsupported Android HAL target {target_arch!r}; choose from {list(ANDROID_ALL_HAL_TARGETS)}"
        )
    return ANDROID_TARGET_SPECS[key]


def _normalize_android_framework(framework: str) -> str:
    if not framework:
        return ""
    fw = _FRAMEWORK_ALIASES.get(framework.strip().lower(), framework.strip().lower())
    if fw not in ANDROID_FRAMEWORKS:
        raise ValueError(
            f"Unsupported Android framework {framework!r}; choose from {list(ANDROID_FRAMEWORKS)}"
        )
    return fw


# ============================================================================
# Audit Dataclass & Pure-Python ELF32/ELF64 Android Driver/HAL Auditor
# ============================================================================

@dataclass
class AndroidDriverAudit:
    path: str
    target: str
    layer: str  # "legacy_ko", "treble_ko", "gki_ko", "legacy_hal_so", "treble_hidl_so", "vendor_hal_so"
    framework: str
    source_arch: str
    target_arch: str
    elf_class: str
    endianness: str
    e_type: int
    e_machine: int
    size_bytes: int
    sha256: str
    wx_clean: bool
    rwx_sections: List[str]
    has_gki_scmversion: bool
    has_gki_vermagic: bool
    has_hal_hmi_hwmt: bool
    modinfo: Dict[str, str]
    exported_symbols: List[str]
    imported_symbols: List[str]
    c_source_path: str
    activation_note: str
    valid: bool = False
    errors: List[str] = field(default_factory=list)
    android_version: str = ""
    android_api_level: int = 0
    android_era: str = ""
    has_treble_hidl_fetch: bool = False
    has_aidl_entry: bool = False


def _activation_note_for(
    spec: AndroidTargetSpec,
    framework: str,
    source_arch: str,
    profile: Optional[AndroidVersionProfile] = None,
) -> str:
    src = source_arch or "native"
    fw = framework or "generic"
    prof = profile or ANDROID_VERSION_PROFILES[spec.default_android_version]
    if spec.layer == "gki_ko":
        scm = prof.gki_scmversion or ANDROID_GKI_SCMVERSION
        return (
            f"Android {prof.version} (API {prof.api_level}, {prof.codename}) GKI 2.0 kernel module "
            f"({spec.name}, {spec.triple}, scmversion={scm}, framework={fw}, source={src}); "
            "live device insmod requires matching GKI KMI/vermagic and module signature."
        )
    if spec.layer in ("legacy_ko", "treble_ko"):
        return (
            f"Android {prof.version} (API {prof.api_level}, {prof.codename}, era={prof.era}) kernel module "
            f"({spec.name}, {spec.triple}, kernel={prof.kernel_version}, framework={fw}, source={src}); "
            "live device insmod requires matching kernel vermagic."
        )
    install_dir = spec.hal_install_dir or prof.hal_dir
    if spec.layer == "treble_hidl_so":
        return (
            f"Android {prof.version} (API {prof.api_level}) Project Treble HIDL Vendor HAL "
            f"({spec.name}, {spec.triple}, HMI tag=0x{ANDROID_HAL_HW_MODULE_TAG:08X} HWMT + "
            f"HIDL_FETCH_IJanusDriver, framework={fw}, source={src}); "
            f"deploy to {install_dir}/ with matching VINTF HIDL manifest."
        )
    if spec.layer == "legacy_hal_so":
        return (
            f"Android {prof.version} (API {prof.api_level}, {prof.codename}) Legacy HAL shared library "
            f"({spec.name}, {spec.triple}, HMI tag=0x{ANDROID_HAL_HW_MODULE_TAG:08X} HWMT, "
            f"framework={fw}, source={src}); deploy to {install_dir}/ for libhardware hw_get_module()."
        )
    return (
        f"Android {prof.version} (API {prof.api_level}) Vendor HAL shared library "
        f"({spec.name}, {spec.triple}, HMI tag=0x{ANDROID_HAL_HW_MODULE_TAG:08X} HWMT, "
        f"framework={fw}, source={src}); deploy to {install_dir}/ with matching VINTF manifest and SELinux policy."
    )


def audit_android_driver(
    path: str | Path,
    target: str,
    framework: str = "",
    source_arch: str = "",
    c_source_path: str = "",
    android_version: Optional[str | int] = None,
) -> AndroidDriverAudit:
    """Programmatically verify any Android `.ko` or HAL `.so` (Android 1.0 to 16) in pure Python."""
    p = Path(path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    spec = _normalize_android_target(target)
    norm_fw = _normalize_android_framework(framework) if framework else ""
    explicit_profile = (
        resolve_android_version_profile(android_version, default_version=spec.default_android_version)
        if android_version is not None and str(android_version).strip()
        else None
    )
    prof = explicit_profile or ANDROID_VERSION_PROFILES[spec.default_android_version]
    note = _activation_note_for(spec, norm_fw, source_arch, prof)
    errors: List[str] = []

    if len(raw) < 52 or raw[:4] != ELF_MAGIC:
        errors.append(f"Invalid ELF magic/size (len={len(raw)}, head={raw[:4]!r})")
        return AndroidDriverAudit(
            path=str(p),
            target=spec.name,
            layer=spec.layer,
            framework=norm_fw,
            source_arch=source_arch,
            target_arch=spec.short_arch,
            elf_class="UNKNOWN",
            endianness="unknown",
            e_type=0,
            e_machine=0,
            size_bytes=len(raw),
            sha256=sha,
            wx_clean=False,
            rwx_sections=[],
            has_gki_scmversion=False,
            has_gki_vermagic=False,
            has_hal_hmi_hwmt=False,
            modinfo={},
            exported_symbols=[],
            imported_symbols=[],
            c_source_path=c_source_path,
            activation_note=note,
            valid=False,
            errors=errors,
            android_version=prof.version,
            android_api_level=prof.api_level,
            android_era=prof.era,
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
        return AndroidDriverAudit(
            path=str(p),
            target=spec.name,
            layer=spec.layer,
            framework=norm_fw,
            source_arch=source_arch,
            target_arch=spec.short_arch,
            elf_class=elf_class,
            endianness=endianness,
            e_type=0,
            e_machine=0,
            size_bytes=len(raw),
            sha256=sha,
            wx_clean=False,
            rwx_sections=[],
            has_gki_scmversion=False,
            has_gki_vermagic=False,
            has_hal_hmi_hwmt=False,
            modinfo={},
            exported_symbols=[],
            imported_symbols=[],
            c_source_path=c_source_path,
            activation_note=note,
            valid=False,
            errors=errors,
            android_version=prof.version,
            android_api_level=prof.api_level,
            android_era=prof.era,
        )

    if is64:
        (
            e_type,
            e_machine,
            _e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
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
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", raw, 16)

    if e_type != spec.e_type:
        errors.append(f"e_type {e_type} != expected {spec.e_type} ({spec.layer})")
    if e_machine != spec.e_machine:
        errors.append(f"e_machine {e_machine} != expected {spec.e_machine} ({spec.name})")
    if elf_class != spec.elf_class:
        errors.append(f"elf_class {elf_class} != expected {spec.elf_class}")
    if endianness != spec.endianness:
        errors.append(f"endianness {endianness} != expected {spec.endianness}")

    # Parse Section Headers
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

    # For ET_DYN Android HAL .so (ELF32 and ELF64), also audit Program Headers (PT_LOAD W^X & PT_GNU_STACK NX)
    if spec.layer in _HAL_LAYERS:
        min_ph_sz = 56 if is64 else 32
        if e_phoff == 0 or e_phnum == 0:
            errors.append("ET_DYN HAL .so is missing ELF program headers")
        elif e_phentsize < min_ph_sz or e_phoff + e_phnum * e_phentsize > len(raw):
            errors.append(
                f"ELF program header table out of bounds (e_phoff={e_phoff}, e_phnum={e_phnum}, "
                f"e_phentsize={e_phentsize}, file_size={len(raw)})"
            )
        else:
            has_load = False
            has_gnu_stack = False
            for pidx in range(e_phnum):
                poff = e_phoff + pidx * e_phentsize
                if is64:
                    p_type, p_flags, _p_off, _p_vaddr, _p_paddr, _p_fsz, _p_msz, _p_al = struct.unpack_from(
                        f"{endian}IIQQQQQQ", raw, poff
                    )
                else:
                    p_type, _p_off, _p_vaddr, _p_paddr, _p_fsz, _p_msz, p_flags, _p_al = struct.unpack_from(
                        f"{endian}8I", raw, poff
                    )
                if p_type == PT_LOAD:
                    has_load = True
                    if (p_flags & PF_W) and (p_flags & PF_X):
                        rwx_sections.append(f"PT_LOAD[{pidx}]")
                elif p_type == PT_GNU_STACK:
                    has_gnu_stack = True
                    if p_flags & PF_X:
                        rwx_sections.append("PT_GNU_STACK")
            if not has_load:
                errors.append("ET_DYN HAL .so has no PT_LOAD segments")
            if not has_gnu_stack:
                errors.append("ET_DYN HAL .so is missing non-executable PT_GNU_STACK (-z noexecstack)")

    if rwx_sections:
        errors.append(f"ELF W^X violation: RWX sections/segments present: {rwx_sections}")
    wx_clean = len(rwx_sections) == 0

    # Parse SHT_SYMTAB and SHT_DYNSYM
    exported_set = set()
    imported_set = set()
    sym_records: Dict[str, Tuple[int, int, int]] = {}  # name -> (shndx, value, size)
    has_any_symtab = False

    for sh in shdrs:
        if sh["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        has_any_symtab = True
        if sh["link"] >= len(shdrs):
            errors.append(f"Symbol table (type={sh['type']}) has invalid sh_link")
            continue
        str_sh = shdrs[sh["link"]]
        if str_sh["offset"] + str_sh["size"] > len(raw):
            errors.append("Symbol string table extends past end of file")
            continue
        strtab = raw[str_sh["offset"] : str_sh["offset"] + str_sh["size"]]
        entsz = sh["entsize"] or (24 if is64 else 16)
        if sh["offset"] + sh["size"] > len(raw):
            errors.append("Symbol table extends past end of file")
            continue
        cnt = sh["size"] // entsz
        for si in range(cnt):
            soff = sh["offset"] + si * entsz
            if is64:
                st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    f"{endian}IBBHQQ", raw, soff
                )
            else:
                st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack_from(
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
                if sname not in sym_records or sh["type"] == SHT_DYNSYM:
                    sym_records[sname] = (st_shndx, st_value, st_size)

    if not has_any_symtab:
        errors.append("missing SHT_SYMTAB / SHT_DYNSYM symbol table")

    exported_symbols = sorted(exported_set)
    imported_symbols = sorted(imported_set)

    has_gki_vermagic = False
    has_gki_scmversion = False
    has_hal_hmi_hwmt = False
    has_treble_hidl_fetch = False
    has_aidl_entry = False

    if spec.layer in _KO_LAYERS:
        if explicit_profile is None and modinfo:
            prof = _infer_profile_from_modinfo(modinfo, spec.default_android_version)
            note = _activation_note_for(spec, norm_fw, source_arch, prof)

        if not has_modinfo_section:
            errors.append("missing .modinfo section")
        else:
            vm = modinfo.get("vermagic", "")
            scm = modinfo.get("scmversion", "")
            expected_vm_token = f"android{prof.version}" if explicit_profile is not None else "android"
            if expected_vm_token in vm:
                has_gki_vermagic = True
            else:
                errors.append(
                    f".modinfo vermagic missing {expected_vm_token!r} (got {vm!r})"
                )

            if spec.layer == "gki_ko":
                expected_scm = prof.gki_scmversion or ANDROID_GKI_SCMVERSION
                if explicit_profile is not None and not explicit_profile.gki_scmversion:
                    has_gki_scmversion = bool(scm and scm in _ANDROID_SCMVERSION_TO_VERSION)
                elif scm == expected_scm or (
                    explicit_profile is None and scm in _ANDROID_SCMVERSION_TO_VERSION
                ):
                    has_gki_scmversion = True
                else:
                    errors.append(
                        f".modinfo scmversion mismatch (got {scm!r}, expected {expected_scm!r})"
                    )
            else:
                # Pre-Android-12 kernels (legacy_ko / treble_ko) do not require GKI 2.0 scmversion
                has_gki_scmversion = bool(scm and scm in _ANDROID_SCMVERSION_TO_VERSION)

            for req_k in ("license", "description", "author"):
                if not modinfo.get(req_k):
                    errors.append(f"missing required .modinfo entry: {req_k}=...")

        if "init_module" not in exported_set:
            errors.append("missing exported init_module symbol")
        if "cleanup_module" not in exported_set:
            errors.append("missing exported cleanup_module symbol")

        if norm_fw:
            expected_syms = ANDROID_GKI_FRAMEWORK_IMPORTS[norm_fw]
            missing_syms = [s for s in expected_syms if s not in imported_set]
            if missing_syms:
                errors.append(
                    f"missing expected Android {norm_fw} kernel symbols: {missing_syms}"
                )
        else:
            if "printk" not in imported_set:
                errors.append("missing kernel symbol printk in imported_symbols")

    else:
        # Android HAL .so checks (legacy_hal_so, treble_hidl_so, vendor_hal_so)
        if "HMI" not in exported_set:
            errors.append("missing exported Android HAL hw_module_t symbol: HMI")
        if "janus_android_hal_entry" not in exported_set:
            errors.append("missing exported symbol: janus_android_hal_entry")
        has_treble_hidl_fetch = "HIDL_FETCH_IJanusDriver" in exported_set
        has_aidl_entry = "janus_android_aidl_service_entry" in exported_set
        if spec.layer == "treble_hidl_so" and not has_treble_hidl_fetch:
            errors.append("missing exported Project Treble HIDL symbol: HIDL_FETCH_IJanusDriver")
        if imported_symbols:
            errors.append(
                f"freestanding Android HAL .so has unexpected undefined imports: {imported_symbols}"
            )

        if "HMI" in sym_records:
            hmi_shndx, hmi_val, hmi_sz = sym_records["HMI"]
            if 0 < hmi_shndx < len(shdrs):
                hmi_sh = shdrs[hmi_shndx]
                hmi_sec_name = _shname(hmi_sh["name_i"])
                if not (hmi_sec_name == ".data" or hmi_sec_name.startswith(".data.")):
                    errors.append(f"HMI symbol must reside in .data section (found {hmi_sec_name!r})")
                rel_off = hmi_val - hmi_sh["addr"] if e_type == ET_DYN else hmi_val
                file_off = hmi_sh["offset"] + rel_off
                if rel_off < 0 or file_off + 4 > len(raw) or (hmi_sz and hmi_sz < 4):
                    errors.append(
                        f"HMI symbol payload out of bounds (sec={hmi_sec_name}, file_off={file_off}, size={hmi_sz})"
                    )
                else:
                    tag_val = struct.unpack_from("<I", raw, file_off)[0]
                    if tag_val == ANDROID_HAL_HW_MODULE_TAG and (
                        hmi_sec_name == ".data" or hmi_sec_name.startswith(".data.")
                    ):
                        has_hal_hmi_hwmt = True
                    else:
                        errors.append(
                            f"HMI tag mismatch: got 0x{tag_val:08X}, expected 0x{ANDROID_HAL_HW_MODULE_TAG:08X} (HWMT)"
                        )
            else:
                errors.append(f"HMI symbol has invalid section index {hmi_shndx}")

    return AndroidDriverAudit(
        path=str(p),
        target=spec.name,
        layer=spec.layer,
        framework=norm_fw,
        source_arch=source_arch,
        target_arch=spec.short_arch,
        elf_class=elf_class,
        endianness=endianness,
        e_type=e_type,
        e_machine=e_machine,
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=wx_clean,
        rwx_sections=rwx_sections,
        has_gki_scmversion=has_gki_scmversion,
        has_gki_vermagic=has_gki_vermagic,
        has_hal_hmi_hwmt=has_hal_hmi_hwmt,
        modinfo=modinfo,
        exported_symbols=exported_symbols,
        imported_symbols=imported_symbols,
        c_source_path=c_source_path,
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
        android_version=prof.version,
        android_api_level=prof.api_level,
        android_era=prof.era,
        has_treble_hidl_fetch=has_treble_hidl_fetch,
        has_aidl_entry=has_aidl_entry,
    )


# ============================================================================
# 1. Android Kernel Module (.ko) Builder (32 Source ISAs -> 9 Targets, 1.0..16)
# ============================================================================

def _android_gki_framework_c_shim(
    lift: LiftResult,
    framework: str,
    spec: AndroidTargetSpec,
    profile: Optional[AndroidVersionProfile] = None,
) -> str:
    """Generate clean-room Android `.ko` C source (Android 1.0..16) wrapping any of 32 lifted ISAs."""
    prof = profile or ANDROID_VERSION_PROFILES[spec.default_android_version]
    pfx = lift.prefix
    pfx_u = pfx.upper()
    mod_name = _sanitize_modname(f"janus_android_{pfx}_{framework}")
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)
    vermagic_str = _format_android_vermagic(prof, spec)

    gki_modinfo_lines = ""
    if prof.gki_scmversion:
        gki_modinfo_lines += (
            'static const char __janus_modinfo_scmversion[] __attribute__((section(".modinfo"), used, aligned(1))) =\n'
            f'    "scmversion={prof.gki_scmversion}";\n'
        )
    if prof.gki_import_ns:
        gki_modinfo_lines += (
            'static const char __janus_modinfo_import_ns[] __attribute__((section(".modinfo"), used, aligned(1))) =\n'
            f'    "import_ns={prof.gki_import_ns}";\n'
        )

    common_header = f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room Android {prof.version} (API {prof.api_level}, {prof.era}) Kernel Module Shim ({framework.upper()})
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: {spec.name} ({spec.triple})
 * ============================================================================ */
static const char __janus_modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __janus_modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={vermagic_str}";
{gki_modinfo_lines}static const char __janus_modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Android {prof.version} {framework} shim for lifted {lift.arch} driver {pfx}";
static const char __janus_modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __janus_modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name={mod_name}";

extern int printk(const char *fmt, ...);

static uint8_t g_gki_shim_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_gki_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_gki_shim_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_gki_shim_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}
'''

    if framework == "network":
        fw_body = f'''
extern void *alloc_etherdev_mqs(int sizeof_priv, unsigned int txqs, unsigned int rxqs);
extern int   register_netdev(void *dev);
extern void  unregister_netdev(void *dev);
extern void  free_netdev(void *dev);

static void *g_gki_netdev = (void *)0;

__attribute__((visibility("default"), used))
int init_module(void) {{
    void *dev = alloc_etherdev_mqs(64, 1u, 1u);
    if (!dev) {{
        printk("janus_gki_net({pfx}): alloc_etherdev_mqs failed\\n");
        return -12;
    }}
    int32_t rc = janus_gki_run_lifted_guest();
    int err = register_netdev(dev);
    if (err != 0) {{
        free_netdev(dev);
        return err;
    }}
    g_gki_netdev = dev;
    printk("janus_gki_net({pfx}): registered Android GKI netdev ({lift.arch}, rc=%d)\\n", (int)rc);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_gki_netdev) {{
        unregister_netdev(g_gki_netdev);
        free_netdev(g_gki_netdev);
        g_gki_netdev = (void *)0;
    }}
    printk("janus_gki_net({pfx}): unloaded\\n");
}}
'''
    elif framework == "scsi":
        fw_body = f'''
typedef struct ja_gki_scsi_sht {{
    const char *name;
    int (*queuecommand)(void *shost, void *cmd);
    int can_queue;
}} ja_gki_scsi_sht_t;

extern void *scsi_host_alloc(const void *sht, int privsize);
extern int   scsi_add_host_with_dma(void *shost, void *dev, void *dma_dev);
extern void  scsi_remove_host(void *shost);
extern void  scsi_host_put(void *shost);

static void *g_gki_shost = (void *)0;

static int janus_gki_scsi_qcmd(void *shost, void *cmd) {{
    (void)shost; (void)cmd;
    return (int)janus_gki_run_lifted_guest();
}}

static const ja_gki_scsi_sht_t g_gki_sht = {{
    .name = "janus_gki_{pfx}_scsi",
    .queuecommand = janus_gki_scsi_qcmd,
    .can_queue = 32,
}};

__attribute__((visibility("default"), used))
int init_module(void) {{
    void *shost = scsi_host_alloc(&g_gki_sht, 1024);
    if (!shost) return -12;
    int32_t rc = janus_gki_run_lifted_guest();
    int err = scsi_add_host_with_dma(shost, (void *)0, (void *)0);
    if (err != 0) {{
        scsi_host_put(shost);
        return err;
    }}
    g_gki_shost = shost;
    printk("janus_gki_scsi({pfx}): registered Android GKI Scsi_Host ({lift.arch}, rc=%d)\\n", (int)rc);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_gki_shost) {{
        scsi_remove_host(g_gki_shost);
        scsi_host_put(g_gki_shost);
        g_gki_shost = (void *)0;
    }}
    printk("janus_gki_scsi({pfx}): unloaded\\n");
}}
'''
    elif framework == "video":
        fw_body = f'''
typedef struct ja_gki_drm_drv {{
    const char *name;
    int (*load)(void *dev, unsigned long flags);
}} ja_gki_drm_drv_t;

extern void *drm_dev_alloc(const void *driver, void *parent);
extern int   drm_dev_register(void *dev, unsigned long flags);
extern void  drm_dev_unregister(void *dev);
extern void  drm_dev_put(void *dev);
extern void *ioremap(uint64_t phys_addr, size_t size);

static void *g_gki_drm = (void *)0;
static void *g_gki_fb_mmio = (void *)0;

static int janus_gki_drm_load(void *dev, unsigned long flags) {{
    (void)dev; (void)flags;
    return (int)janus_gki_run_lifted_guest();
}}

static const ja_gki_drm_drv_t g_gki_drm_drv = {{
    .name = "janus_gki_{pfx}_drm",
    .load = janus_gki_drm_load,
}};

__attribute__((visibility("default"), used))
int init_module(void) {{
    g_gki_fb_mmio = ioremap(0x000A0000ull, 0x20000u);
    void *ddev = drm_dev_alloc(&g_gki_drm_drv, (void *)0);
    if (!ddev) return -12;
    int32_t rc = janus_gki_run_lifted_guest();
    int err = drm_dev_register(ddev, 0ul);
    if (err != 0) {{
        drm_dev_put(ddev);
        return err;
    }}
    g_gki_drm = ddev;
    printk("janus_gki_drm({pfx}): registered Android GKI DRM (mmio=%p, rc=%d)\\n", g_gki_fb_mmio, (int)rc);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_gki_drm) {{
        drm_dev_unregister(g_gki_drm);
        drm_dev_put(g_gki_drm);
        g_gki_drm = (void *)0;
    }}
    printk("janus_gki_drm({pfx}): unloaded\\n");
}}
'''
    elif framework == "pci":
        fw_body = f'''
typedef struct ja_gki_pci_id {{
    uint32_t vendor, device, subvendor, subdevice, class_code, class_mask;
    unsigned long driver_data;
}} ja_gki_pci_id_t;

typedef struct ja_gki_pci_drv {{
    const char *name;
    const ja_gki_pci_id_t *id_table;
    int  (*probe)(void *pdev, const ja_gki_pci_id_t *ent);
    void (*remove)(void *pdev);
}} ja_gki_pci_drv_t;

extern int   pci_register_driver(void *drv);
extern void  pci_unregister_driver(void *drv);
extern int   pci_enable_device(void *pdev);
extern void *pci_iomap(void *pdev, int bar, unsigned long maxlen);

static void *g_gki_pci_bar0 = (void *)0;

static const ja_gki_pci_id_t g_gki_pci_ids[] = {{
    {{ 0x10ECu, 0x8029u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, 0u, 0ul }},
    {{ 0u, 0u, 0u, 0u, 0u, 0u, 0ul }},
}};

static int janus_gki_pci_probe(void *pdev, const ja_gki_pci_id_t *ent) {{
    (void)ent;
    int err = pci_enable_device(pdev);
    if (err != 0) return err;
    g_gki_pci_bar0 = pci_iomap(pdev, 0, 0x1000ul);
    int32_t rc = janus_gki_run_lifted_guest();
    printk("janus_gki_pci({pfx}): probed Android GKI PCI (bar0=%p, rc=%d)\\n", g_gki_pci_bar0, (int)rc);
    return 0;
}}

static void janus_gki_pci_remove(void *pdev) {{
    (void)pdev;
    g_gki_pci_bar0 = (void *)0;
    printk("janus_gki_pci({pfx}): removed\\n");
}}

static ja_gki_pci_drv_t g_gki_pci_drv = {{
    .name = "janus_gki_{pfx}_pci",
    .id_table = g_gki_pci_ids,
    .probe = janus_gki_pci_probe,
    .remove = janus_gki_pci_remove,
}};

__attribute__((visibility("default"), used))
int init_module(void) {{
    printk("janus_gki_pci({pfx}): registering Android GKI PCI driver\\n");
    return pci_register_driver(&g_gki_pci_drv);
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    pci_unregister_driver(&g_gki_pci_drv);
    printk("janus_gki_pci({pfx}): unloaded\\n");
}}
'''
    elif framework == "audio":
        fw_body = f'''
extern int snd_card_new(void *parent, int idx, const char *xid, void *module, int extra_size, void **card_ret);
extern int snd_card_register(void *card);
extern int snd_card_free(void *card);

static void *g_gki_snd_card = (void *)0;

__attribute__((visibility("default"), used))
int init_module(void) {{
    void *card = (void *)0;
    int err = snd_card_new((void *)0, -1, "janus_gki_audio", (void *)0, 0, &card);
    if (err != 0 || !card) {{
        printk("janus_gki_audio({pfx}): snd_card_new failed (%d)\\n", err);
        return err ? err : -12;
    }}
    int32_t rc = janus_gki_run_lifted_guest();
    err = snd_card_register(card);
    if (err != 0) {{
        snd_card_free(card);
        return err;
    }}
    g_gki_snd_card = card;
    printk("janus_gki_audio({pfx}): registered Android GKI ALSA card ({lift.arch}, rc=%d)\\n", (int)rc);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_gki_snd_card) {{
        snd_card_free(g_gki_snd_card);
        g_gki_snd_card = (void *)0;
    }}
    printk("janus_gki_audio({pfx}): unloaded\\n");
}}
'''
    elif framework == "usb":
        fw_body = f'''
typedef struct ja_gki_usb_id {{
    uint16_t match_flags, idVendor, idProduct;
}} ja_gki_usb_id_t;

typedef struct ja_gki_usb_drv {{
    const char *name;
    int  (*probe)(void *intf, const ja_gki_usb_id_t *id);
    void (*disconnect)(void *intf);
    const ja_gki_usb_id_t *id_table;
}} ja_gki_usb_drv_t;

extern int  usb_register_driver(void *drv, void *owner, const char *mod_name);
extern void usb_deregister(void *drv);

static const ja_gki_usb_id_t g_gki_usb_ids[] = {{
    {{ 0x0003u, 0x1D6Bu, 0x0104u }},
    {{ 0u, 0u, 0u }},
}};

static int janus_gki_usb_probe(void *intf, const ja_gki_usb_id_t *id) {{
    (void)intf; (void)id;
    int32_t rc = janus_gki_run_lifted_guest();
    printk("janus_gki_usb({pfx}): probed Android GKI USB ({lift.arch}, rc=%d)\\n", (int)rc);
    return 0;
}}

static void janus_gki_usb_disconnect(void *intf) {{
    (void)intf;
    printk("janus_gki_usb({pfx}): disconnected\\n");
}}

static ja_gki_usb_drv_t g_gki_usb_drv = {{
    .name = "janus_gki_{pfx}_usb",
    .probe = janus_gki_usb_probe,
    .disconnect = janus_gki_usb_disconnect,
    .id_table = g_gki_usb_ids,
}};

__attribute__((visibility("default"), used))
int init_module(void) {{
    printk("janus_gki_usb({pfx}): registering Android GKI USB driver\\n");
    return usb_register_driver(&g_gki_usb_drv, (void *)0, "{mod_name}");
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    usb_deregister(&g_gki_usb_drv);
    printk("janus_gki_usb({pfx}): unloaded\\n");
}}
'''
    elif framework == "generic":
        fw_body = f'''
extern void *ioremap(uint64_t phys_addr, size_t size);
extern void  iounmap(void *addr);

static void *g_gki_mmio = (void *)0;

__attribute__((visibility("default"), used))
int init_module(void) {{
    g_gki_mmio = ioremap(0xE0000000ull, 0x10000u);
    int32_t rc = janus_gki_run_lifted_guest();
    printk("janus_gki_generic({pfx}): initialized Android GKI module (mmio=%p, rc=%d)\\n",
           g_gki_mmio, (int)rc);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_gki_mmio) {{
        iounmap(g_gki_mmio);
        g_gki_mmio = (void *)0;
    }}
    printk("janus_gki_generic({pfx}): unloaded\\n");
}}
'''
    else:
        raise ValueError(f"Unsupported Android framework: {framework!r}")

    return common_header + fw_body


def build_android_ko_shim(
    lift: LiftResult,
    framework: str = "pci",
    out_dir: str | Path = ".",
    target_arch: str = "android_gki_arm64",
    opt_level: str = "-O2",
    android_version: Optional[str | int] = None,
) -> AndroidDriverAudit:
    """Compile any of the 32 lifted JANUS-AOT source ISAs into any of the 9 Android `.ko` targets (1.0..16)."""
    norm_fw = _normalize_android_framework(framework)
    spec = _normalize_ko_target(target_arch)
    prof = resolve_android_version_profile(android_version, default_version=spec.default_android_version)
    clang_bin = _find_llvm_clang()

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    ver_tag = f"_v{prof.version.replace('.', '_')}" if android_version is not None else ""
    stem = f"{lift.prefix}_{norm_fw}_{spec.name}{ver_tag}"
    c_path = od / f"{stem}.c"
    ko_path = od / f"{stem}.ko"
    c_path.write_text(_android_gki_framework_c_shim(lift, norm_fw, spec, prof), encoding="utf-8")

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
        "-fno-pic",
        "-fno-pie",
        "-fno-ident",
        "-g0",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        "-Wno-parentheses-equality",
    ]
    if spec.is_32bit:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-DJANUS_NO_MUSTTAIL",
        ]
    elif spec.e_machine == EM_RISCV:
        cc_cmd.append("-DJANUS_NO_MUSTTAIL")
    cc_cmd.extend(spec.extra_cflags)

    cc_cmd += ["-c", str(c_path), "-o", str(ko_path)]
    _run_cmd(cc_cmd, f"clang ({spec.triple}) Android {prof.version} .ko ({stem})")

    return audit_android_driver(
        ko_path,
        target=spec.name,
        framework=norm_fw,
        source_arch=lift.arch,
        c_source_path=str(c_path),
        android_version=prof.version,
    )


def build_android_gki_ko_shim(
    lift: LiftResult,
    framework: str = "pci",
    out_dir: str | Path = ".",
    target_arch: str = "android_gki_arm64",
    opt_level: str = "-O2",
    android_version: Optional[str | int] = None,
) -> AndroidDriverAudit:
    """Compile any of the 32 lifted JANUS-AOT source ISAs into an Android `.ko` (GKI, Treble, or Legacy)."""
    return build_android_ko_shim(
        lift,
        framework=framework,
        out_dir=out_dir,
        target_arch=target_arch,
        opt_level=opt_level,
        android_version=android_version,
    )


# ============================================================================
# 2. Android HAL Shared Library (.so) Builder (32 Source ISAs -> 8 Targets)
# ============================================================================

def _android_hal_framework_c_shim(
    lift: LiftResult,
    framework: str,
    spec: AndroidTargetSpec,
    profile: Optional[AndroidVersionProfile] = None,
) -> str:
    """Generate freestanding Bionic-compatible Android HAL `.so` C source (Legacy, Treble HIDL, or AIDL)."""
    prof = profile or ANDROID_VERSION_PROFILES[spec.default_android_version]
    pfx = lift.prefix
    pfx_u = pfx.upper()
    hal_id = ANDROID_HAL_FRAMEWORK_IDS[framework]
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    extra_exports = ""
    if spec.layer == "treble_hidl_so":
        extra_exports += '''
__attribute__((visibility("default"), used))
void *HIDL_FETCH_IJanusDriver(const char *name) {
    (void)name;
    (void)janus_hal_run_lifted_guest();
    return (void *)&HMI;
}
'''
    elif spec.layer == "vendor_hal_so":
        extra_exports += '''
__attribute__((visibility("default"), used))
int32_t janus_android_aidl_service_entry(void) {
    return janus_hal_run_lifted_guest();
}
'''

    return f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room Android {prof.version} (API {prof.api_level}, {prof.era}) HAL Shared Library ({framework.upper()})
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: {spec.name} ({spec.triple})
 * Exports authentic Android hw_module_t HMI (tag = 0x48574D54 "HWMT") and
 * janus_android_hal_entry with zero external libc dependencies.
 * ============================================================================ */

/* Hidden freestanding memory primitives so ld.lld --no-undefined never pulls libc */
__attribute__((visibility("hidden")))
void *memcpy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}}

__attribute__((visibility("hidden")))
void *memset(void *dst, int c, size_t n) {{
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}}

__attribute__((visibility("hidden")))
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

#if defined(__arm__)
__attribute__((visibility("hidden")))
void __aeabi_memcpy(void *dst, const void *src, size_t n) {{ (void)memcpy(dst, src, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memcpy4(void *dst, const void *src, size_t n) {{ (void)memcpy(dst, src, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memcpy8(void *dst, const void *src, size_t n) {{ (void)memcpy(dst, src, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memmove(void *dst, const void *src, size_t n) {{ (void)memmove(dst, src, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memmove4(void *dst, const void *src, size_t n) {{ (void)memmove(dst, src, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memmove8(void *dst, const void *src, size_t n) {{ (void)memmove(dst, src, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memset(void *dst, size_t n, int c) {{ (void)memset(dst, c, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memset4(void *dst, size_t n, int c) {{ (void)memset(dst, c, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memset8(void *dst, size_t n, int c) {{ (void)memset(dst, c, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memclr(void *dst, size_t n) {{ (void)memset(dst, 0, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memclr4(void *dst, size_t n) {{ (void)memset(dst, 0, n); }}
__attribute__((visibility("hidden")))
void __aeabi_memclr8(void *dst, size_t n) {{ (void)memset(dst, 0, n); }}
#endif

typedef struct ja_hw_module_t ja_hw_module_t;
typedef struct ja_hw_device_t ja_hw_device_t;

typedef struct ja_hw_module_methods_t {{
    int (*open)(const ja_hw_module_t *module, const char *id, ja_hw_device_t **device);
}} ja_hw_module_methods_t;

struct ja_hw_module_t {{
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    ja_hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[8];
}};

struct ja_hw_device_t {{
    uint32_t tag;
    uint32_t version;
    ja_hw_module_t *module;
    uint64_t reserved[4];
    int (*close)(ja_hw_device_t *device);
}};

static uint8_t g_hal_shim_ram[{pfx_u}_IMAGE_SIZE];
static ja_hw_device_t g_hal_device;

static int32_t janus_hal_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_hal_shim_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_hal_shim_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}

static int janus_hal_close(ja_hw_device_t *device) {{
    if (!device) return -22;
    device->module = (ja_hw_module_t *)0;
    return 0;
}}

static int janus_hal_open(const ja_hw_module_t *module, const char *id, ja_hw_device_t **device) {{
    (void)id;
    if (!device) return -22;
    g_hal_device.tag = 0x48574454u; /* "HWDT" */
    g_hal_device.version = 0x0100u;
    g_hal_device.module = (ja_hw_module_t *)module;
    g_hal_device.close = janus_hal_close;
    (void)janus_hal_run_lifted_guest();
    *device = &g_hal_device;
    return 0;
}}

static ja_hw_module_methods_t g_janus_hal_methods = {{
    .open = janus_hal_open,
}};

__attribute__((section(".data"), visibility("default"), used))
ja_hw_module_t HMI = {{
    .tag = 0x48574D54u, /* HARDWARE_MODULE_TAG ("HWMT") */
    .module_api_version = 0x0100u,
    .hal_api_version = 0x0100u,
    .id = "{hal_id}",
    .name = "JANUS-AOT Android {prof.version} HAL ({framework}, lifted {lift.arch})",
    .author = "JANUS-AOT Clean-Room Translator",
    .methods = &g_janus_hal_methods,
    .dso = (void *)0,
    .reserved = {{ 0ull }},
}};

__attribute__((visibility("default"), used))
int32_t janus_android_hal_entry(void) {{
    return janus_hal_run_lifted_guest();
}}
{extra_exports}'''


def build_android_hal_so_shim(
    lift: LiftResult,
    framework: str = "pci",
    out_dir: str | Path = ".",
    target_arch: str = "android_hal_arm64",
    opt_level: str = "-O2",
    android_version: Optional[str | int] = None,
) -> AndroidDriverAudit:
    """Compile any of the 32 lifted JANUS-AOT source ISAs into any of the 8 Android HAL `.so` targets."""
    norm_fw = _normalize_android_framework(framework)
    spec = _normalize_hal_target(target_arch)
    prof = resolve_android_version_profile(android_version, default_version=spec.default_android_version)
    clang_bin = _find_llvm_clang()
    lld_bin = _find_ld_lld()

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    ver_tag = f"_v{prof.version.replace('.', '_')}" if android_version is not None else ""
    stem = f"{lift.prefix}_{norm_fw}_{spec.name}{ver_tag}"
    c_path = od / f"{stem}.c"
    obj_path = od / f"{stem}.o"
    so_path = od / f"{stem}.so"
    c_path.write_text(_android_hal_framework_c_shim(lift, norm_fw, spec, prof), encoding="utf-8")

    cc_cmd: List[str] = [
        clang_bin,
        "-x",
        "c",
        "-target",
        spec.triple,
        opt_level,
        "-fPIC",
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
    if spec.is_32bit:
        cc_cmd += [
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
        ]
    cc_cmd.extend(spec.extra_cflags)
    cc_cmd += ["-c", str(c_path), "-o", str(obj_path)]
    _run_cmd(cc_cmd, f"clang ({spec.triple}) Android {prof.version} HAL .o ({stem})")

    ld_cmd: List[str] = [
        lld_bin,
        "-shared",
        "--no-undefined",
        "-Bsymbolic",
        "-z",
        "noexecstack",
        "-z",
        "relro",
        "-z",
        "now",
        str(obj_path),
        "-o",
        str(so_path),
    ]
    _run_cmd(ld_cmd, f"ld.lld Android {prof.version} HAL .so ({stem})")
    try:
        obj_path.unlink()
    except OSError:
        pass

    return audit_android_driver(
        so_path,
        target=spec.name,
        framework=norm_fw,
        source_arch=lift.arch,
        c_source_path=str(c_path),
        android_version=prof.version,
    )


# ============================================================================
# 3. Authentic Freestanding Android Era Sample Drivers (1.0-16+ .ko & HAL .so)
# ============================================================================

def _format_byte_array(data: bytes) -> str:
    rows: List[str] = []
    for i in range(0, len(data), 12):
        chunk = data[i : i + 12]
        rows.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    return "\n".join(rows)


def build_sample_android_gki_ko(arch: str = "arm64", mutate_break_io: bool = False) -> bytes:
    """Compile an authentic freestanding Android 15 GKI `.ko` DP8390/NE2000 driver.

    Supported `arch`: `"arm64"`, `"arm32"`, `"x86_64"`, `"riscv64"` (or `android_gki_*`).
    Transmits a 60-byte RFC 826 Ethernet ARP frame carrying `JANUS-ANDROID-GKI-KO!!!!`
    (MAC `52:54:00:a1:15:66`) over DP8390 MMIO `mmio[0x00..0x0F]`, with an `ISR == 0xFF`
    absent-NIC guard. When `mutate_break_io=True`, corrupts the TX trigger (`0x26 -> 0x21`).
    """
    spec = _normalize_gki_target(arch)
    clang_bin = _find_llvm_clang()
    frame = _build_arp_frame_60(ANDROID_GKI_SENTINEL, ANDROID_GKI_MAC)
    frame_init = _format_byte_array(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Freestanding Android 15 GKI 2.0 DP8390/NE2000 Sample Module (.ko)
 * Target: {spec.name} ({spec.triple})
 * Register window mmio[0x00..0x0F]:
 *   +0x00 CR    +0x01 PSTART +0x02 PSTOP +0x03 BNRY
 *   +0x04 TPSR  +0x05 TBCR0  +0x06 TBCR1 +0x07 ISR
 *   +0x08 RSAR0 +0x09 RSAR1  +0x0A RBCR0 +0x0B RBCR1
 *   +0x0C RCR   +0x0D TCR    +0x0E DCR   +0x0F DATA
 * ============================================================================ */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={ANDROID_GKI_VERMAGIC_PREFIX} SMP preempt mod_unload {spec.vermagic_arch}";
static const char __modinfo_scmversion[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "scmversion={ANDROID_GKI_SCMVERSION}";
static const char __modinfo_import_ns[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "import_ns={ANDROID_GKI_IMPORT_NS}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Android 15 GKI DP8390 NE2000 sample kernel module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_android_gki_ne2000";

extern int printk(const char *fmt, ...);

static const uint8_t k_android_gki_arp_frame[60] = {{
{frame_init}
}};

__attribute__((visibility("default"), used))
int32_t init_module(volatile uint8_t *mmio) {{
    /* 1. Absent-NIC floating bus guard: ISR (+0x07) == 0xFF -> -ENODEV */
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}

    /* 2. DP8390 Page 0 initialization */
    mmio[0x00u] = 0x21u; /* CR: Page 0, Abort DMA, STOP */
    mmio[0x0Eu] = 0x48u; /* DCR: byte-wide, normal mode, 8B FIFO */
    mmio[0x01u] = 0x46u; /* PSTART = 0x46 */
    mmio[0x02u] = 0x80u; /* PSTOP  = 0x80 */
    mmio[0x03u] = 0x46u; /* BNRY   = 0x46 */
    mmio[0x07u] = 0xFFu; /* ISR: clear interrupts */
    mmio[0x00u] = 0x22u; /* CR: Page 0, Abort DMA, START */
    mmio[0x0Cu] = 0x04u; /* RCR: accept broadcast */
    mmio[0x0Du] = 0x00u; /* TCR: normal TX */

    /* 3. Remote DMA Write: 60-byte ARP frame to NIC SRAM page 0x4000 */
    mmio[0x08u] = 0x00u; /* RSAR0 */
    mmio[0x09u] = 0x40u; /* RSAR1 */
    mmio[0x0Au] = 60u;   /* RBCR0 */
    mmio[0x0Bu] = 0x00u; /* RBCR1 */
    mmio[0x00u] = 0x12u; /* CR: Remote Write | START */

    const uint8_t * volatile frame_ptr = k_android_gki_arp_frame;
    const uint8_t *src = frame_ptr;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    /* 4. Trigger DP8390 transmit */
    mmio[0x04u] = 0x40u; /* TPSR  = 0x40 */
    mmio[0x05u] = 60u;   /* TBCR0 = 60 */
    mmio[0x06u] = 0x00u; /* TBCR1 = 0 */
    mmio[0x00u] = {tx_cr};
    return 60;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    printk("janus_android_gki_ne2000: unloaded\\n");
}}
'''

    with tempfile.TemporaryDirectory(prefix="janus_sample_android_gki_") as td:
        p = Path(td)
        c_path = p / f"android_gki_{spec.short_arch}.c"
        ko_path = p / f"android_gki_{spec.short_arch}.ko"
        c_path.write_text(c_src, encoding="utf-8")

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
            "-fno-pic",
            "-fno-pie",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
        ]
        if spec.name == "android_gki_x86_64":
            cc_cmd += ["-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "android_gki_arm64":
            cc_cmd += ["-mgeneral-regs-only"]
        elif spec.name == "android_gki_arm32":
            cc_cmd += ["-mthumb", "-march=armv7-a", "-mfloat-abi=soft", "-mfpu=none"]
        elif spec.name == "android_gki_riscv64":
            cc_cmd += ["-march=rv64imac", "-mabi=lp64"]

        cc_cmd += ["-c", str(c_path), "-o", str(ko_path)]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android GKI .ko")
        return ko_path.read_bytes()


def build_sample_android_hal_so(arch: str = "arm64", mutate_break_io: bool = False) -> bytes:
    """Compile an authentic freestanding Android Vendor HAL `.so` DP8390/NE2000 library.

    Supported `arch`: `"arm64"`, `"x86_64"` (or `android_hal_*`).
    Exports `HMI` (`HWMT` tag `0x48574D54` in `.data`) and `janus_android_hal_entry`,
    transmitting a 60-byte RFC 826 ARP frame carrying `JANUS-ANDROID-HAL-ARM64!`
    (MAC `52:54:00:a1:4a:10`) with an `ISR == 0xFF` absent-NIC guard.
    """
    spec = _normalize_hal_target(arch)
    clang_bin = _find_llvm_clang()
    lld_bin = _find_ld_lld()
    frame = _build_arp_frame_60(ANDROID_HAL_SENTINEL, ANDROID_HAL_MAC)
    frame_init = _format_byte_array(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Freestanding Android Vendor HAL Shared Library (.so)
 * Target: {spec.name} ({spec.triple})
 * Exports hw_module_t HMI (tag = 0x48574D54 "HWMT") and janus_android_hal_entry.
 * ============================================================================ */

typedef struct ja_hw_module_t ja_hw_module_t;
typedef struct ja_hw_device_t ja_hw_device_t;

typedef struct ja_hw_module_methods_t {{
    int (*open)(const ja_hw_module_t *module, const char *id, ja_hw_device_t **device);
}} ja_hw_module_methods_t;

struct ja_hw_module_t {{
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    ja_hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[8];
}};

struct ja_hw_device_t {{
    uint32_t tag;
    uint32_t version;
    ja_hw_module_t *module;
    uint64_t reserved[4];
    int (*close)(ja_hw_device_t *device);
}};

static const uint8_t k_android_hal_arp_frame[60] = {{
{frame_init}
}};

static ja_hw_device_t g_hal_dev;

static int janus_sample_hal_close(ja_hw_device_t *device) {{
    if (!device) return -22;
    device->module = (ja_hw_module_t *)0;
    return 0;
}}

static int janus_sample_hal_open(const ja_hw_module_t *module, const char *id, ja_hw_device_t **device) {{
    (void)id;
    if (!device) return -22;
    g_hal_dev.tag = 0x48574454u; /* "HWDT" */
    g_hal_dev.version = 0x0100u;
    g_hal_dev.module = (ja_hw_module_t *)module;
    g_hal_dev.close = janus_sample_hal_close;
    *device = &g_hal_dev;
    return 0;
}}

static ja_hw_module_methods_t g_sample_hal_methods = {{
    .open = janus_sample_hal_open,
}};

__attribute__((section(".data"), visibility("default"), used))
ja_hw_module_t HMI = {{
    .tag = 0x48574D54u, /* HARDWARE_MODULE_TAG ("HWMT") */
    .module_api_version = 0x0100u,
    .hal_api_version = 0x0100u,
    .id = "janus.network",
    .name = "JANUS-AOT Android Vendor HAL DP8390/NE2000",
    .author = "JANUS-AOT Clean-Room Translator",
    .methods = &g_sample_hal_methods,
    .dso = (void *)0,
    .reserved = {{ 0ull }},
}};

__attribute__((visibility("default"), used))
int32_t janus_android_hal_entry(volatile uint8_t *mmio) {{
    /* 1. Absent-NIC floating bus guard: ISR (+0x07) == 0xFF -> -ENODEV */
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}

    /* 2. DP8390 Page 0 initialization */
    mmio[0x00u] = 0x21u; /* CR: Page 0, Abort DMA, STOP */
    mmio[0x0Eu] = 0x48u; /* DCR: byte-wide, normal mode, 8B FIFO */
    mmio[0x01u] = 0x46u; /* PSTART = 0x46 */
    mmio[0x02u] = 0x80u; /* PSTOP  = 0x80 */
    mmio[0x03u] = 0x46u; /* BNRY   = 0x46 */
    mmio[0x07u] = 0xFFu; /* ISR: clear interrupts */
    mmio[0x00u] = 0x22u; /* CR: Page 0, Abort DMA, START */
    mmio[0x0Cu] = 0x04u; /* RCR: accept broadcast */
    mmio[0x0Du] = 0x00u; /* TCR: normal TX */

    /* 3. Remote DMA Write: 60-byte ARP frame to NIC SRAM page 0x4000 */
    mmio[0x08u] = 0x00u; /* RSAR0 */
    mmio[0x09u] = 0x40u; /* RSAR1 */
    mmio[0x0Au] = 60u;   /* RBCR0 */
    mmio[0x0Bu] = 0x00u; /* RBCR1 */
    mmio[0x00u] = 0x12u; /* CR: Remote Write | START */

    const uint8_t * volatile frame_ptr = k_android_hal_arp_frame;
    const uint8_t *src = frame_ptr;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    /* 4. Trigger DP8390 transmit */
    mmio[0x04u] = 0x40u; /* TPSR  = 0x40 */
    mmio[0x05u] = 60u;   /* TBCR0 = 60 */
    mmio[0x06u] = 0x00u; /* TBCR1 = 0 */
    mmio[0x00u] = {tx_cr};
    return 60;
}}
'''

    with tempfile.TemporaryDirectory(prefix="janus_sample_android_hal_") as td:
        p = Path(td)
        c_path = p / f"android_hal_{spec.short_arch}.c"
        obj_path = p / f"android_hal_{spec.short_arch}.o"
        so_path = p / f"android_hal_{spec.short_arch}.so"
        c_path.write_text(c_src, encoding="utf-8")

        cc_cmd: List[str] = [
            clang_bin,
            "-x",
            "c",
            "-target",
            spec.triple,
            "-O2",
            "-fPIC",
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
        if spec.name == "android_hal_x86_64":
            cc_cmd += ["-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2"]
        elif spec.name == "android_hal_arm64":
            cc_cmd += ["-mgeneral-regs-only"]

        cc_cmd += ["-c", str(c_path), "-o", str(obj_path)]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android HAL .o")

        ld_cmd: List[str] = [
            lld_bin,
            "-shared",
            "--no-undefined",
            "-Bsymbolic",
            "-z",
            "noexecstack",
            "-z",
            "relro",
            "-z",
            "now",
            str(obj_path),
            "-o",
            str(so_path),
        ]
        _run_cmd(ld_cmd, f"ld.lld ({spec.triple}) sample Android HAL .so")
        return so_path.read_bytes()


def _format_direct_mmio_writes(frame: bytes) -> str:
    return "\n".join(f"    mmio[0x0Fu] = 0x{b:02X}u;" for b in frame)


def _write_optional_sample(raw: bytes, out_dir: Optional[str | Path], filename: str) -> bytes:
    if out_dir is not None:
        od = Path(out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / filename).write_bytes(raw)
    return raw


def build_sample_android_1_0_armv5_ko(
    out_dir: Optional[str | Path] = None,
    *,
    mutate_break_io: bool = False,
) -> bytes:
    """Compile an authentic Android 1.0 (2008) Linux 2.6.25 ARMv5TE Thumb `.ko` DP8390 driver."""
    spec = ANDROID_TARGET_SPECS["android_legacy_armv5"]
    prof = ANDROID_VERSION_PROFILES["1.0"]
    clang_bin = _find_llvm_clang()
    frame = _build_arp_frame_60(ANDROID_1_0_ARMV5_SENTINEL, ANDROID_1_0_ARMV5_MAC)
    mmio_writes = _format_direct_mmio_writes(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"
    vermagic = _format_android_vermagic(prof, spec)

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* JANUS-AOT Freestanding Android 1.0 (2008, API 1, Linux 2.6.25) ARMv5TE DP8390/NE2000 .ko */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={vermagic}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Android 1.0 ARMv5TE DP8390 NE2000 sample kernel module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_android_1_0_armv5_ne2000";

extern int printk(const char *fmt, ...);
static int (*const __janus_a10_printk_ref)(const char *, ...) __attribute__((used)) = printk;

__attribute__((visibility("default"), used))
int32_t init_module(volatile uint8_t *mmio) {{
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}
    mmio[0x00u] = 0x21u;
    mmio[0x0Eu] = 0x48u;
    mmio[0x01u] = 0x46u;
    mmio[0x02u] = 0x80u;
    mmio[0x03u] = 0x46u;
    mmio[0x07u] = 0xFFu;
    mmio[0x00u] = 0x22u;
    mmio[0x0Cu] = 0x04u;
    mmio[0x0Du] = 0x00u;
    mmio[0x08u] = 0x00u;
    mmio[0x09u] = 0x40u;
    mmio[0x0Au] = 60u;
    mmio[0x0Bu] = 0x00u;
    mmio[0x00u] = 0x12u;
{mmio_writes}
    mmio[0x04u] = 0x40u;
    mmio[0x05u] = 60u;
    mmio[0x06u] = 0x00u;
    mmio[0x00u] = {tx_cr};
    return 60;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    (void)__janus_a10_printk_ref;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_android_1_0_") as td:
        p = Path(td)
        c_path = p / "android_1_0_armv5.c"
        ko_path = p / "android_1_0_armv5.ko"
        c_path.write_text(c_src, encoding="utf-8")
        cc_cmd = [
            clang_bin,
            "-x", "c",
            "-target", spec.triple,
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
            *spec.extra_cflags,
            "-c", str(c_path),
            "-o", str(ko_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android 1.0 ARMv5 .ko")
        raw = ko_path.read_bytes()
    return _write_optional_sample(raw, out_dir, "android_1_0_armv5_ne2000.ko")


def build_sample_android_4_4_mips32_ko(
    out_dir: Optional[str | Path] = None,
    *,
    mutate_break_io: bool = False,
) -> bytes:
    """Compile an authentic Android 4.4 KitKat (2013) Linux 3.10.40 MIPS32 LE `.ko` DP8390 driver."""
    spec = ANDROID_TARGET_SPECS["android_legacy_mips32"]
    prof = ANDROID_VERSION_PROFILES["4.4"]
    clang_bin = _find_llvm_clang()
    frame = _build_arp_frame_60(ANDROID_4_4_MIPS32_SENTINEL, ANDROID_4_4_MIPS32_MAC)
    frame_init = _format_byte_array(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"
    vermagic = _format_android_vermagic(prof, spec)

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* JANUS-AOT Freestanding Android 4.4 KitKat (2013, API 19, Linux 3.10.40) MIPS32 LE DP8390 .ko */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={vermagic}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Android 4.4 MIPS32 LE DP8390 NE2000 sample kernel module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_android_4_4_mips32_ne2000";

extern int printk(const char *fmt, ...);

static const uint8_t k_android_4_4_mips_arp[60] = {{
{frame_init}
}};

__attribute__((visibility("default"), used))
int32_t init_module(volatile uint8_t *mmio) {{
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}
    mmio[0x00u] = 0x21u;
    mmio[0x0Eu] = 0x48u;
    mmio[0x01u] = 0x46u;
    mmio[0x02u] = 0x80u;
    mmio[0x03u] = 0x46u;
    mmio[0x07u] = 0xFFu;
    mmio[0x00u] = 0x22u;
    mmio[0x0Cu] = 0x04u;
    mmio[0x0Du] = 0x00u;
    mmio[0x08u] = 0x00u;
    mmio[0x09u] = 0x40u;
    mmio[0x0Au] = 60u;
    mmio[0x0Bu] = 0x00u;
    mmio[0x00u] = 0x12u;

    const uint8_t * volatile frame_ptr = k_android_4_4_mips_arp;
    const uint8_t *src = frame_ptr;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    mmio[0x04u] = 0x40u;
    mmio[0x05u] = 60u;
    mmio[0x06u] = 0x00u;
    mmio[0x00u] = {tx_cr};
    return 60;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    printk("janus_android_4_4_mips32_ne2000: unloaded\\n");
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_android_4_4_mips_") as td:
        p = Path(td)
        c_path = p / "android_4_4_mips32.c"
        ko_path = p / "android_4_4_mips32.ko"
        c_path.write_text(c_src, encoding="utf-8")
        cc_cmd = [
            clang_bin,
            "-x", "c",
            "-target", spec.triple,
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
            *spec.extra_cflags,
            "-c", str(c_path),
            "-o", str(ko_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android 4.4 MIPS32 .ko")
        raw = ko_path.read_bytes()
    return _write_optional_sample(raw, out_dir, "android_4_4_mips32_ne2000.ko")


def build_sample_android_4_4_x86_32_ko(
    out_dir: Optional[str | Path] = None,
    *,
    mutate_break_io: bool = False,
) -> bytes:
    """Compile an authentic Android 4.4 KitKat Android-x86 (2013) Linux 3.10.40 i686 `.ko` DP8390 driver."""
    spec = ANDROID_TARGET_SPECS["android_legacy_x86_32"]
    prof = ANDROID_VERSION_PROFILES["4.4"]
    clang_bin = _find_llvm_clang()
    frame = _build_arp_frame_60(ANDROID_4_4_X86_32_SENTINEL, ANDROID_4_4_X86_32_MAC)
    mmio_writes = _format_direct_mmio_writes(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"
    vermagic = _format_android_vermagic(prof, spec)

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* JANUS-AOT Freestanding Android 4.4 KitKat Android-x86 (2013, API 19, Linux 3.10.40) i686 DP8390 .ko */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={vermagic}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Android 4.4 i686 DP8390 NE2000 sample kernel module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_android_4_4_x86_32_ne2000";

extern int printk(const char *fmt, ...);
static int (*const __janus_a44_i686_printk_ref)(const char *, ...) __attribute__((used)) = printk;

__attribute__((visibility("default"), used))
int32_t init_module(volatile uint8_t *mmio) {{
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}
    mmio[0x00u] = 0x21u;
    mmio[0x0Eu] = 0x48u;
    mmio[0x01u] = 0x46u;
    mmio[0x02u] = 0x80u;
    mmio[0x03u] = 0x46u;
    mmio[0x07u] = 0xFFu;
    mmio[0x00u] = 0x22u;
    mmio[0x0Cu] = 0x04u;
    mmio[0x0Du] = 0x00u;
    mmio[0x08u] = 0x00u;
    mmio[0x09u] = 0x40u;
    mmio[0x0Au] = 60u;
    mmio[0x0Bu] = 0x00u;
    mmio[0x00u] = 0x12u;
{mmio_writes}
    mmio[0x04u] = 0x40u;
    mmio[0x05u] = 60u;
    mmio[0x06u] = 0x00u;
    mmio[0x00u] = {tx_cr};
    return 60;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    (void)__janus_a44_i686_printk_ref;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_android_4_4_i686_") as td:
        p = Path(td)
        c_path = p / "android_4_4_x86_32.c"
        ko_path = p / "android_4_4_x86_32.ko"
        c_path.write_text(c_src, encoding="utf-8")
        cc_cmd = [
            clang_bin,
            "-x", "c",
            "-target", spec.triple,
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
            "-mno-mmx",
            "-mno-sse",
            "-mno-sse2",
            "-c", str(c_path),
            "-o", str(ko_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android 4.4 x86_32 .ko")
        raw = ko_path.read_bytes()
    return _write_optional_sample(raw, out_dir, "android_4_4_x86_32_ne2000.ko")


def build_sample_android_11_treble_hidl_so(
    out_dir: Optional[str | Path] = None,
    *,
    mutate_break_io: bool = False,
) -> bytes:
    """Compile an authentic Android 11 Project Treble HIDL Vendor HAL ARM64 `.so` DP8390 library."""
    spec = ANDROID_TARGET_SPECS["android_hal_treble_hidl_arm64"]
    clang_bin = _find_llvm_clang()
    lld_bin = _find_ld_lld()
    frame = _build_arp_frame_60(ANDROID_11_TREBLE_HIDL_SENTINEL, ANDROID_11_TREBLE_HIDL_MAC)
    frame_init = _format_byte_array(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* JANUS-AOT Freestanding Android 11 (API 30) Project Treble HIDL Vendor HAL ARM64 (.so) */
typedef struct ja_hw_module_t ja_hw_module_t;
typedef struct ja_hw_device_t ja_hw_device_t;

typedef struct ja_hw_module_methods_t {{
    int (*open)(const ja_hw_module_t *module, const char *id, ja_hw_device_t **device);
}} ja_hw_module_methods_t;

struct ja_hw_module_t {{
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    ja_hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[8];
}};

struct ja_hw_device_t {{
    uint32_t tag;
    uint32_t version;
    ja_hw_module_t *module;
    uint64_t reserved[4];
    int (*close)(ja_hw_device_t *device);
}};

static const uint8_t k_android_11_hidl_arp[60] = {{
{frame_init}
}};

static ja_hw_device_t g_hidl_dev;

static int janus_hidl_close(ja_hw_device_t *device) {{
    if (!device) return -22;
    device->module = (ja_hw_module_t *)0;
    return 0;
}}

static int janus_hidl_open(const ja_hw_module_t *module, const char *id, ja_hw_device_t **device) {{
    (void)id;
    if (!device) return -22;
    g_hidl_dev.tag = 0x48574454u;
    g_hidl_dev.version = 0x0100u;
    g_hidl_dev.module = (ja_hw_module_t *)module;
    g_hidl_dev.close = janus_hidl_close;
    *device = &g_hidl_dev;
    return 0;
}}

static ja_hw_module_methods_t g_hidl_methods = {{
    .open = janus_hidl_open,
}};

__attribute__((section(".data"), visibility("default"), used))
ja_hw_module_t HMI = {{
    .tag = 0x48574D54u,
    .module_api_version = 0x0100u,
    .hal_api_version = 0x0100u,
    .id = "janus.network",
    .name = "JANUS-AOT Android 11 Project Treble HIDL HAL DP8390/NE2000",
    .author = "JANUS-AOT Clean-Room Translator",
    .methods = &g_hidl_methods,
    .dso = (void *)0,
    .reserved = {{ 0ull }},
}};

__attribute__((visibility("default"), used))
void *HIDL_FETCH_IJanusDriver(const char *name) {{
    (void)name;
    return (void *)&HMI;
}}

__attribute__((visibility("default"), used))
int32_t janus_android_hal_entry(volatile uint8_t *mmio) {{
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}
    mmio[0x00u] = 0x21u;
    mmio[0x0Eu] = 0x48u;
    mmio[0x01u] = 0x46u;
    mmio[0x02u] = 0x80u;
    mmio[0x03u] = 0x46u;
    mmio[0x07u] = 0xFFu;
    mmio[0x00u] = 0x22u;
    mmio[0x0Cu] = 0x04u;
    mmio[0x0Du] = 0x00u;
    mmio[0x08u] = 0x00u;
    mmio[0x09u] = 0x40u;
    mmio[0x0Au] = 60u;
    mmio[0x0Bu] = 0x00u;
    mmio[0x00u] = 0x12u;

    const uint8_t * volatile frame_ptr = k_android_11_hidl_arp;
    const uint8_t *src = frame_ptr;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    mmio[0x04u] = 0x40u;
    mmio[0x05u] = 60u;
    mmio[0x06u] = 0x00u;
    mmio[0x00u] = {tx_cr};
    return 60;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_android_11_hidl_") as td:
        p = Path(td)
        c_path = p / "android_11_treble_hidl.c"
        obj_path = p / "android_11_treble_hidl.o"
        so_path = p / "android_11_treble_hidl.so"
        c_path.write_text(c_src, encoding="utf-8")
        cc_cmd = [
            clang_bin,
            "-x", "c",
            "-target", spec.triple,
            "-O2",
            "-fPIC",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
            "-mgeneral-regs-only",
            "-c", str(c_path),
            "-o", str(obj_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android 11 Treble HIDL .o")
        ld_cmd = [
            lld_bin,
            "-shared",
            "--no-undefined",
            "-Bsymbolic",
            "-z", "noexecstack",
            "-z", "relro",
            "-z", "now",
            str(obj_path),
            "-o", str(so_path),
        ]
        _run_cmd(ld_cmd, f"ld.lld ({spec.triple}) sample Android 11 Treble HIDL .so")
        raw = so_path.read_bytes()
    return _write_optional_sample(raw, out_dir, "android_11_treble_hidl_arm64_ne2000.so")


def build_sample_android_16_gki_riscv64_ko(
    out_dir: Optional[str | Path] = None,
    *,
    mutate_break_io: bool = False,
) -> bytes:
    """Compile an authentic Android 16 Baklava (API 36) GKI 2.0 Linux 6.12.23 RISC-V 64 `.ko` driver."""
    spec = ANDROID_TARGET_SPECS["android_gki_riscv64"]
    prof = ANDROID_VERSION_PROFILES["16"]
    clang_bin = _find_llvm_clang()
    frame = _build_arp_frame_60(ANDROID_16_GKI_RV64_SENTINEL, ANDROID_16_GKI_RV64_MAC)
    frame_init = _format_byte_array(frame)
    tx_cr = "0x21u /* MUTATED: STOP instead of TXP|START */" if mutate_break_io else "0x26u"
    vermagic = _format_android_vermagic(prof, spec)

    c_src = f'''#include <stdint.h>
#include <stddef.h>

/* JANUS-AOT Freestanding Android 16 Baklava (API 36, GKI 2.0 6.12.23) RISC-V 64 DP8390 .ko */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={vermagic}";
static const char __modinfo_scmversion[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "scmversion={prof.gki_scmversion}";
static const char __modinfo_import_ns[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "import_ns={prof.gki_import_ns}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT clean-room Android 16 GKI 2.0 RISC-V 64 DP8390 NE2000 sample module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_android_16_gki_riscv64_ne2000";

extern int printk(const char *fmt, ...);

static const uint8_t k_android_16_rv64_arp[60] = {{
{frame_init}
}};

__attribute__((visibility("default"), used))
int32_t init_module(volatile uint8_t *mmio) {{
    if (!mmio || mmio[0x07u] == 0xFFu) {{
        return -19;
    }}
    mmio[0x00u] = 0x21u;
    mmio[0x0Eu] = 0x48u;
    mmio[0x01u] = 0x46u;
    mmio[0x02u] = 0x80u;
    mmio[0x03u] = 0x46u;
    mmio[0x07u] = 0xFFu;
    mmio[0x00u] = 0x22u;
    mmio[0x0Cu] = 0x04u;
    mmio[0x0Du] = 0x00u;
    mmio[0x08u] = 0x00u;
    mmio[0x09u] = 0x40u;
    mmio[0x0Au] = 60u;
    mmio[0x0Bu] = 0x00u;
    mmio[0x00u] = 0x12u;

    const uint8_t * volatile frame_ptr = k_android_16_rv64_arp;
    const uint8_t *src = frame_ptr;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < 60u; ++i) {{
        mmio[0x0Fu] = src[i];
    }}

    mmio[0x04u] = 0x40u;
    mmio[0x05u] = 60u;
    mmio[0x06u] = 0x00u;
    mmio[0x00u] = {tx_cr};
    return 60;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    printk("janus_android_16_gki_riscv64_ne2000: unloaded\\n");
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_sample_android_16_rv64_") as td:
        p = Path(td)
        c_path = p / "android_16_gki_riscv64.c"
        ko_path = p / "android_16_gki_riscv64.ko"
        c_path.write_text(c_src, encoding="utf-8")
        cc_cmd = [
            clang_bin,
            "-x", "c",
            "-target", spec.triple,
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-fno-builtin-memset",
            "-fno-builtin-memcpy",
            *spec.extra_cflags,
            "-c", str(c_path),
            "-o", str(ko_path),
        ]
        _run_cmd(cc_cmd, f"clang ({spec.triple}) sample Android 16 GKI RISC-V 64 .ko")
        raw = ko_path.read_bytes()
    return _write_optional_sample(raw, out_dir, "android_16_gki_riscv64_ne2000.ko")


# ============================================================================
# 4. ELF Mutation Helpers (Negative Controls for W^X & HMI Tag Auditing)
# ============================================================================

def _mutate_elf_text_rwx(raw: bytes) -> bytes:
    """Mutate `.text` section header flags in an ELF32/ELF64 binary to RWX."""
    ba = bytearray(raw)
    is64 = ba[4] == ELFCLASS64
    endian = "<" if ba[5] == ELFDATA2LSB else ">"
    if is64:
        e_shoff, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}Q10xHHH", ba, 40)
    else:
        e_shoff, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}I10xHHH", ba, 32)
    str_off = e_shoff + e_shstrndx * e_shentsize
    if is64:
        ss_off, ss_sz = struct.unpack_from(f"{endian}QQ", ba, str_off + 24)
    else:
        ss_off, ss_sz = struct.unpack_from(f"{endian}II", ba, str_off + 16)
    shstr = bytes(ba[ss_off : ss_off + ss_sz])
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
    raise RuntimeError("Failed to locate .text section for RWX mutation")


def _mutate_elf_pt_load_rwx(raw: bytes) -> bytes:
    """Mutate the first executable `PT_LOAD` program header in an ELF32/ELF64 `ET_DYN` to RWX."""
    ba = bytearray(raw)
    is64 = ba[4] == ELFCLASS64
    endian = "<" if ba[5] == ELFDATA2LSB else ">"
    if is64:
        e_phoff = struct.unpack_from(f"{endian}Q", ba, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", ba, 54)
        for i in range(e_phnum):
            poff = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from(f"{endian}II", ba, poff)
            if p_type == PT_LOAD and (p_flags & PF_X):
                struct.pack_into(f"{endian}I", ba, poff + 4, p_flags | PF_W | PF_X)
                return bytes(ba)
    else:
        e_phoff = struct.unpack_from(f"{endian}I", ba, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", ba, 42)
        for i in range(e_phnum):
            poff = e_phoff + i * e_phentsize
            p_type = struct.unpack_from(f"{endian}I", ba, poff)[0]
            p_flags = struct.unpack_from(f"{endian}I", ba, poff + 24)[0]
            if p_type == PT_LOAD and (p_flags & PF_X):
                struct.pack_into(f"{endian}I", ba, poff + 24, p_flags | PF_W | PF_X)
                return bytes(ba)
    raise RuntimeError("Failed to locate executable PT_LOAD segment for RWX mutation")


def _mutate_elf_gnu_stack_exec(raw: bytes) -> bytes:
    """Mutate `PT_GNU_STACK` program header in an ELF32/ELF64 `ET_DYN` to executable (`PF_X`)."""
    ba = bytearray(raw)
    is64 = ba[4] == ELFCLASS64
    endian = "<" if ba[5] == ELFDATA2LSB else ">"
    if is64:
        e_phoff = struct.unpack_from(f"{endian}Q", ba, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", ba, 54)
        for i in range(e_phnum):
            poff = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from(f"{endian}II", ba, poff)
            if p_type == PT_GNU_STACK:
                struct.pack_into(f"{endian}I", ba, poff + 4, p_flags | PF_X)
                return bytes(ba)
    else:
        e_phoff = struct.unpack_from(f"{endian}I", ba, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", ba, 42)
        for i in range(e_phnum):
            poff = e_phoff + i * e_phentsize
            p_type = struct.unpack_from(f"{endian}I", ba, poff)[0]
            p_flags = struct.unpack_from(f"{endian}I", ba, poff + 24)[0]
            if p_type == PT_GNU_STACK:
                struct.pack_into(f"{endian}I", ba, poff + 24, p_flags | PF_X)
                return bytes(ba)
    raise RuntimeError("Failed to locate PT_GNU_STACK segment for executable stack mutation")


def _mutate_hal_hmi_tag(raw: bytes) -> bytes:
    """Corrupt the `HMI` `HWMT` tag (`0x48574D54` -> `0xDEADBEEF`) in an Android HAL `.so`."""
    ba = bytearray(raw)
    needle = struct.pack("<I", ANDROID_HAL_HW_MODULE_TAG)
    idx = ba.find(needle)
    if idx < 0:
        raise RuntimeError("Failed to locate HWMT tag bytes in Android HAL .so")
    ba[idx : idx + 4] = struct.pack("<I", 0xDEADBEEF)
    return bytes(ba)


def _mutate_strip_hidl_fetch(raw: bytes) -> bytes:
    """Corrupt every occurrence of `HIDL_FETCH_IJanusDriver` in `.dynstr`/`.strtab`."""
    needle = b"HIDL_FETCH_IJanusDriver"
    repl = b"XIDL_FETCH_IJanusDriver"
    if needle not in raw:
        raise RuntimeError("Failed to locate HIDL_FETCH_IJanusDriver symbol name in Treble HIDL .so")
    return raw.replace(needle, repl)


# ============================================================================
# 5. Live Apple Silicon ARM64 Execution Harness for Lifted Android Drivers
# ============================================================================

def _run_lifted_android_arm64_live(
    lift: LiftResult,
    *,
    expected_frame: bytes,
    expected_sentinel: bytes,
    attached: bool,
    label: str,
) -> Dict[str, Any]:
    """Execute a lifted ARM64 Android GKI `.ko` or Vendor HAL `.so` LIVE on Apple Silicon ARM64."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f'''#include <stdio.h>
#include <stdint.h>
#include <string.h>

{lift.c_source}

typedef struct dp8390_hw {{
    int attached;
    uint64_t mmio_base;
    uint8_t cr;
    uint8_t dcr;
    uint8_t rcr;
    uint8_t tcr;
    uint8_t pstart;
    uint8_t pstop;
    uint8_t bnry;
    uint8_t tpsr;
    uint16_t tbcr;
    uint16_t rsar;
    uint16_t rbcr;
    uint8_t sram[0x8000];
    uint32_t tx_count;
    uint32_t tx_len;
    uint8_t  tx_frame[256];
}} dp8390_hw_t;

static uint64_t dp8390_mmio_read(janus_arm64_bus_t *bus, uint64_t addr, int width) {{
    (void)width;
    dp8390_hw_t *hw = (dp8390_hw_t *)bus->user_ctx;
    if (!hw->attached) return 0xFFull;
    uint32_t reg = (uint32_t)(addr - hw->mmio_base);
    switch (reg) {{
        case 0x00u: return hw->cr;
        case 0x07u: return 0x00u; /* ISR present, idle */
        default:    return 0x00u;
    }}
}}

static void dp8390_mmio_write(janus_arm64_bus_t *bus, uint64_t addr, uint64_t val, int width) {{
    (void)width;
    dp8390_hw_t *hw = (dp8390_hw_t *)bus->user_ctx;
    if (!hw->attached) return;
    uint32_t reg = (uint32_t)(addr - hw->mmio_base);
    uint8_t b = (uint8_t)(val & 0xFFu);
    switch (reg) {{
        case 0x00u:
            hw->cr = b;
            /* Trigger TX when START (0x02) and TXP (0x04) are both set */
            if ((b & 0x06u) == 0x06u && hw->tbcr > 0u && hw->tbcr <= 256u) {{
                uint32_t start = ((uint32_t)hw->tpsr) << 8;
                if (start + hw->tbcr <= sizeof(hw->sram)) {{
                    memcpy(hw->tx_frame, hw->sram + start, hw->tbcr);
                    hw->tx_len = hw->tbcr;
                    hw->tx_count++;
                }}
            }}
            break;
        case 0x01u: hw->pstart = b; break;
        case 0x02u: hw->pstop  = b; break;
        case 0x03u: hw->bnry   = b; break;
        case 0x04u: hw->tpsr   = b; break;
        case 0x05u: hw->tbcr   = (uint16_t)((hw->tbcr & 0xFF00u) | b); break;
        case 0x06u: hw->tbcr   = (uint16_t)((hw->tbcr & 0x00FFu) | ((uint16_t)b << 8)); break;
        case 0x08u: hw->rsar   = (uint16_t)((hw->rsar & 0xFF00u) | b); break;
        case 0x09u: hw->rsar   = (uint16_t)((hw->rsar & 0x00FFu) | ((uint16_t)b << 8)); break;
        case 0x0Au: hw->rbcr   = (uint16_t)((hw->rbcr & 0xFF00u) | b); break;
        case 0x0Bu: hw->rbcr   = (uint16_t)((hw->rbcr & 0x00FFu) | ((uint16_t)b << 8)); break;
        case 0x0Cu: hw->rcr    = b; break;
        case 0x0Du: hw->tcr    = b; break;
        case 0x0Eu: hw->dcr    = b; break;
        case 0x0Fu:
            if (hw->rbcr > 0u && hw->rsar < sizeof(hw->sram)) {{
                hw->sram[hw->rsar++] = b;
                hw->rbcr--;
            }}
            break;
        default: break;
    }}
}}

static uint8_t g_img[{upfx}_IMAGE_SIZE];
static uint8_t g_stack[0x10000];

int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_stack, 0, sizeof(g_stack));

    dp8390_hw_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.attached  = {1 if attached else 0};
    hw.mmio_base = 0x00000000E0000000ull;

    janus_arm64_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx   = &hw;
    bus.mmio_read  = dp8390_mmio_read;
    bus.mmio_write = dp8390_mmio_write;
    janus_arm64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000000800000ull, sizeof(g_stack), g_stack, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, hw.mmio_base, 0x1000ull, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_arm64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus  = &bus;
    cpu.sp   = 0x000000000080F000ull;
    cpu.x[0] = hw.mmio_base;

    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"ret\\":%d,\\"blocks\\":%llu,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"fault_count\\":%u,\\"trap_count\\":%u,\\"halted\\":%d,\\"tx_hex\\":\\"",
           (int)(int32_t)(uint32_t)cpu.x[0], (unsigned long long)cpu.block_count,
           hw.tx_count, hw.tx_len, bus.fault_count, bus.trap_count, cpu.halted);
    for (uint32_t i = 0u; i < hw.tx_len; ++i) printf("%02x", hw.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    res = _compile_and_run_arm64_harness(harness_c, label)
    tx_raw = bytes.fromhex(res.get("tx_hex", ""))
    res["bit_exact_frame"] = (tx_raw == expected_frame)
    res["sentinel_found"] = (expected_sentinel in tx_raw)
    return res


def _run_lifted_android_any_live(
    lift: LiftResult,
    *,
    expected_frame: bytes,
    expected_sentinel: bytes,
    attached: bool,
    label: str,
) -> Dict[str, Any]:
    """Execute a lifted Android driver (ARM32/ARMv5, MIPS32, x86_32, ARM64, or RISC-V 64) LIVE on Apple Silicon ARM64."""
    if lift.arch == "arm64":
        return _run_lifted_android_arm64_live(
            lift,
            expected_frame=expected_frame,
            expected_sentinel=expected_sentinel,
            attached=attached,
            label=label,
        )

    pfx = lift.prefix
    upfx = pfx.upper()
    if lift.arch == "riscv64":
        bus_type = "janus_rv64_bus_t"
        bus_map = "janus_rv64_bus_map"
        addr_type = "uint64_t"
        val_type = "uint64_t"
        cpu_type = "janus_rv64_cpu_t"
        cpu_setup = (
            "    cpu.x[2] = 0x000000000080F000ull;\n"
            "    cpu.x[10] = hw.mmio_base;\n"
        )
        ret_expr = "(int)(int32_t)(uint32_t)cpu.x[10]"
    elif lift.arch == "arm32":
        bus_type = "janus_bus_t"
        bus_map = "janus_bus_map"
        addr_type = "uint32_t"
        val_type = "uint32_t"
        cpu_type = "janus_arm32_cpu_t"
        cpu_setup = (
            "    cpu.r[13] = 0x0080F000u;\n"
            "    cpu.r[0] = (uint32_t)hw.mmio_base;\n"
        )
        ret_expr = "(int)(int32_t)cpu.r[0]"
    elif lift.arch == "mips_le":
        bus_type = "janus_bus_t"
        bus_map = "janus_bus_map"
        addr_type = "uint32_t"
        val_type = "uint32_t"
        cpu_type = "janus_mips_cpu_t"
        cpu_setup = (
            "    cpu.gpr[29] = 0x0080F000ull;\n"
            "    cpu.gpr[4] = (uint64_t)(uint32_t)hw.mmio_base;\n"
        )
        ret_expr = "(int)(int32_t)(uint32_t)cpu.gpr[2]"
    elif lift.arch == "x86_32":
        bus_type = "janus_bus_t"
        bus_map = "janus_bus_map"
        addr_type = "uint32_t"
        val_type = "uint32_t"
        cpu_type = "janus_x86_cpu_t"
        cpu_setup = (
            "    cpu.r[X86_ESP] = 0x0080F000u;\n"
            "    x86_push32(&cpu, (uint32_t)hw.mmio_base);\n"
        )
        ret_expr = "(int)(int32_t)cpu.r[X86_EAX]"
    else:
        raise ValueError(f"Unsupported Android live harness arch: {lift.arch!r}")

    harness_c = f'''#include <stdio.h>
#include <stdint.h>
#include <string.h>

{lift.c_source}

typedef struct dp8390_hw {{
    int attached;
    uint64_t mmio_base;
    uint8_t cr;
    uint8_t dcr;
    uint8_t rcr;
    uint8_t tcr;
    uint8_t pstart;
    uint8_t pstop;
    uint8_t bnry;
    uint8_t tpsr;
    uint16_t tbcr;
    uint16_t rsar;
    uint16_t rbcr;
    uint8_t sram[0x8000];
    uint32_t tx_count;
    uint32_t tx_len;
    uint8_t  tx_frame[256];
}} dp8390_hw_t;

static {val_type} dp8390_mmio_read({bus_type} *bus, {addr_type} addr, int width) {{
    (void)width;
    dp8390_hw_t *hw = (dp8390_hw_t *)bus->user_ctx;
    if (!hw->attached) return ({val_type})0xFFu;
    uint32_t reg = (uint32_t)((uint64_t)addr - hw->mmio_base);
    switch (reg) {{
        case 0x00u: return ({val_type})hw->cr;
        case 0x07u: return ({val_type})0x00u;
        default:    return ({val_type})0x00u;
    }}
}}

static void dp8390_mmio_write({bus_type} *bus, {addr_type} addr, {val_type} val, int width) {{
    (void)width;
    dp8390_hw_t *hw = (dp8390_hw_t *)bus->user_ctx;
    if (!hw->attached) return;
    uint32_t reg = (uint32_t)((uint64_t)addr - hw->mmio_base);
    uint8_t b = (uint8_t)(val & 0xFFu);
    switch (reg) {{
        case 0x00u:
            hw->cr = b;
            if ((b & 0x06u) == 0x06u && hw->tbcr > 0u && hw->tbcr <= 256u) {{
                uint32_t start = ((uint32_t)hw->tpsr) << 8;
                if (start + hw->tbcr <= sizeof(hw->sram)) {{
                    memcpy(hw->tx_frame, hw->sram + start, hw->tbcr);
                    hw->tx_len = hw->tbcr;
                    hw->tx_count++;
                }}
            }}
            break;
        case 0x01u: hw->pstart = b; break;
        case 0x02u: hw->pstop  = b; break;
        case 0x03u: hw->bnry   = b; break;
        case 0x04u: hw->tpsr   = b; break;
        case 0x05u: hw->tbcr   = (uint16_t)((hw->tbcr & 0xFF00u) | b); break;
        case 0x06u: hw->tbcr   = (uint16_t)((hw->tbcr & 0x00FFu) | ((uint16_t)b << 8)); break;
        case 0x08u: hw->rsar   = (uint16_t)((hw->rsar & 0xFF00u) | b); break;
        case 0x09u: hw->rsar   = (uint16_t)((hw->rsar & 0x00FFu) | ((uint16_t)b << 8)); break;
        case 0x0Au: hw->rbcr   = (uint16_t)((hw->rbcr & 0xFF00u) | b); break;
        case 0x0Bu: hw->rbcr   = (uint16_t)((hw->rbcr & 0x00FFu) | ((uint16_t)b << 8)); break;
        case 0x0Cu: hw->rcr    = b; break;
        case 0x0Du: hw->tcr    = b; break;
        case 0x0Eu: hw->dcr    = b; break;
        case 0x0Fu:
            if (hw->rbcr > 0u && hw->rsar < sizeof(hw->sram)) {{
                hw->sram[hw->rsar++] = b;
                hw->rbcr--;
            }}
            break;
        default: break;
    }}
}}

static uint8_t g_img[{upfx}_IMAGE_SIZE];
static uint8_t g_stack[0x10000];

int main(void) {{
    memcpy(g_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_stack, 0, sizeof(g_stack));

    dp8390_hw_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.attached  = {1 if attached else 0};
    hw.mmio_base = 0x00000000E0000000ull;

    {bus_type} bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx   = &hw;
    bus.mmio_read  = dp8390_mmio_read;
    bus.mmio_write = dp8390_mmio_write;
    {bus_map}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img, JANUS_MEM_RAM);
    {bus_map}(&bus, 0x00800000u, sizeof(g_stack), g_stack, JANUS_MEM_RAM);
    {bus_map}(&bus, ({addr_type})hw.mmio_base, 0x1000u, (uint8_t *)0, JANUS_MEM_MMIO);

    {cpu_type} cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
{cpu_setup}
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"ret\\":%d,\\"blocks\\":%llu,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"fault_count\\":%u,\\"trap_count\\":%u,\\"halted\\":%d,\\"tx_hex\\":\\"",
           {ret_expr}, (unsigned long long)cpu.block_count,
           hw.tx_count, hw.tx_len, bus.fault_count, bus.trap_count, cpu.halted);
    for (uint32_t i = 0u; i < hw.tx_len; ++i) printf("%02x", hw.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
'''
    res = _compile_and_run_arm64_harness(harness_c, label)
    tx_raw = bytes.fromhex(res.get("tx_hex", ""))
    res["bit_exact_frame"] = (tx_raw == expected_frame)
    res["sentinel_found"] = (expected_sentinel in tx_raw)
    return res


# ============================================================================
# 6. Live Ring-0 QEMU Proof for Android GKI x86_64 `.ko`
# ============================================================================

_ANDROID_GKI_RING0_KERNEL64_C = r"""
#include <stdint.h>
#include <stddef.h>

/* ============================================================================
 * JANUS-AOT Clean-Room Ring-0 64-Bit Long-Mode Android GKI 2.0 QEMU Micro-Kernel
 * Parses ELF64 ET_REL android_gki_x86_64 .ko, validates .modinfo vermagic
 * (android15) and scmversion (android15-6.6) in Ring 0, relocates SHT_RELA,
 * resolves GKI kernel symbols, and executes init_module() against live ne2k_pci!
 * ============================================================================ */

typedef struct __attribute__((packed)) mb_info {
    uint32_t flags, mem_lower, mem_upper, boot_device, cmdline, mods_count, mods_addr;
} mb_info_t;

typedef struct __attribute__((packed)) mb_mod {
    uint32_t mod_start, mod_end, string, reserved;
} mb_mod_t;

typedef struct __attribute__((packed)) elf64_ehdr {
    uint8_t  e_ident[16];
    uint16_t e_type, e_machine;
    uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} elf64_ehdr_t;

typedef struct __attribute__((packed)) elf64_shdr {
    uint32_t sh_name, sh_type;
    uint64_t sh_flags, sh_addr, sh_offset, sh_size;
    uint32_t sh_link, sh_info;
    uint64_t sh_addralign, sh_entsize;
} elf64_shdr_t;

typedef struct __attribute__((packed)) elf64_sym {
    uint32_t st_name;
    uint8_t  st_info, st_other;
    uint16_t st_shndx;
    uint64_t st_value, st_size;
} elf64_sym_t;

typedef struct __attribute__((packed)) elf64_rela {
    uint64_t r_offset, r_info;
    int64_t  r_addend;
} elf64_rela_t;

static inline uint8_t io_inb(uint16_t port) {
    uint8_t v;
    __asm__ __volatile__("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void io_outb(uint16_t port, uint8_t v) {
    __asm__ __volatile__("outb %0, %1" : : "a"(v), "Nd"(port));
}
static inline uint32_t io_inl(uint16_t port) {
    uint32_t v;
    __asm__ __volatile__("inl %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void io_outl(uint16_t port, uint32_t v) {
    __asm__ __volatile__("outl %0, %1" : : "a"(v), "Nd"(port));
}

static void com1_init(void) {
    io_outb(0x3F9, 0x00);
    io_outb(0x3FB, 0x80);
    io_outb(0x3F8, 0x01);
    io_outb(0x3F9, 0x00);
    io_outb(0x3FB, 0x03);
    io_outb(0x3FA, 0xC7);
}
static void com1_putc(char ch) {
    while ((io_inb(0x3FD) & 0x20u) == 0u) {}
    io_outb(0x3F8, (uint8_t)ch);
}
static void com1_puts(const char *s) {
    while (s && *s) com1_putc(*s++);
}
static void com1_put_hex64(uint64_t v) {
    static const char hx[] = "0123456789ABCDEF";
    for (int i = 60; i >= 0; i -= 4) com1_putc(hx[(v >> i) & 0xFu]);
}
static void com1_put_dec(int64_t v) {
    if (v < 0) { com1_putc('-'); v = -v; }
    char buf[24];
    int n = 0;
    if (v == 0) { com1_putc('0'); return; }
    while (v > 0 && n < 23) { buf[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n > 0) com1_putc(buf[--n]);
}

void *k_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
void *k_memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)c;
    return dst;
}
void *k_memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) { for (size_t i = 0; i < n; ++i) d[i] = s[i]; }
    else if (d > s) { for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }
    return dst;
}
void *memcpy(void *d, const void *s, size_t n) { return k_memcpy(d, s, n); }
void *memset(void *d, int c, size_t n) { return k_memset(d, c, n); }
void *memmove(void *d, const void *s, size_t n) { return k_memmove(d, s, n); }

static int k_streq(const char *a, const char *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return (*a == *b);
}
static int k_starts_with(const char *s, const char *pfx) {
    while (*pfx) { if (*s != *pfx) return 0; s++; pfx++; }
    return 1;
}
static int k_contains(const char *hay, const char *needle) {
    if (!hay || !needle) return 0;
    for (; *hay; ++hay) {
        if (k_starts_with(hay, needle)) return 1;
    }
    return 0;
}

static uint32_t pci_cfg_r32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t off) {
    uint32_t addr = 0x80000000u | ((uint32_t)bus << 16) | ((uint32_t)slot << 11)
                  | ((uint32_t)func << 8) | (off & 0xFCu);
    io_outl(0xCF8, addr);
    return io_inl(0xCFC);
}
static void pci_cfg_w32(uint8_t bus, uint8_t slot, uint8_t func, uint8_t off, uint32_t val) {
    uint32_t addr = 0x80000000u | ((uint32_t)bus << 16) | ((uint32_t)slot << 11)
                  | ((uint32_t)func << 8) | (off & 0xFCu);
    io_outl(0xCF8, addr);
    io_outl(0xCFC, val);
}
static uint32_t pci_find_ne2k_bar0(int *found_out) {
    *found_out = 0;
    for (uint8_t slot = 0; slot < 32; ++slot) {
        uint32_t id = pci_cfg_r32(0, slot, 0, 0x00);
        if ((id & 0xFFFFu) == 0x10ECu && (id >> 16) == 0x8029u) {
            uint32_t cmd = pci_cfg_r32(0, slot, 0, 0x04);
            pci_cfg_w32(0, slot, 0, 0x04, cmd | 0x0001u);
            *found_out = 1;
            return pci_cfg_r32(0, slot, 0, 0x10);
        }
    }
    return 0u;
}

static uint16_t g_ne2k_iobase = 0u;
static uint8_t  g_netdev_buf[512];

static uint8_t k_janus_kio_read8(uint16_t reg) {
    if (g_ne2k_iobase == 0u) return 0xFFu;
    return io_inb((uint16_t)(g_ne2k_iobase + reg));
}
static void k_janus_kio_write8(uint16_t reg, uint8_t val) {
    if (g_ne2k_iobase == 0u) return;
    io_outb((uint16_t)(g_ne2k_iobase + reg), val);
}
static int k_printk(const char *fmt, ...) {
    com1_puts("[gki-dmesg] ");
    com1_puts(fmt ? fmt : "(null)\n");
    return 0;
}
static void *k_alloc_etherdev_mqs(int sz, unsigned int txq, unsigned int rxq) {
    (void)sz; (void)txq; (void)rxq;
    k_memset(g_netdev_buf, 0, sizeof(g_netdev_buf));
    return (void *)g_netdev_buf;
}
static int k_register_netdev(void *dev) { (void)dev; return 0; }
static void k_unregister_netdev(void *dev) { (void)dev; }
static void k_free_netdev(void *dev) { (void)dev; }

typedef struct ksym { const char *name; uint64_t addr; } ksym_t;
static uint64_t lookup_gki_sym(const char *name) {
    const ksym_t syms[] = {
        { "printk",             (uint64_t)(uintptr_t)k_printk },
        { "alloc_etherdev_mqs", (uint64_t)(uintptr_t)k_alloc_etherdev_mqs },
        { "register_netdev",    (uint64_t)(uintptr_t)k_register_netdev },
        { "unregister_netdev",  (uint64_t)(uintptr_t)k_unregister_netdev },
        { "free_netdev",        (uint64_t)(uintptr_t)k_free_netdev },
        { "janus_kio_read8",    (uint64_t)(uintptr_t)k_janus_kio_read8 },
        { "janus_kio_write8",   (uint64_t)(uintptr_t)k_janus_kio_write8 },
        { "memcpy",             (uint64_t)(uintptr_t)k_memcpy },
        { "memset",             (uint64_t)(uintptr_t)k_memset },
        { "memmove",            (uint64_t)(uintptr_t)k_memmove },
        { (const char *)0,      0ull }
    };
    for (int i = 0; syms[i].name; ++i) {
        if (k_streq(name, syms[i].name)) return syms[i].addr;
    }
    return 0ull;
}

#define MAX_SHDRS 64
#define MAX_SYMS  2048
#define MAX_GOT   64
static uint64_t g_sec_addrs[MAX_SHDRS];
static uint64_t g_sym_addrs[MAX_SYMS];
static uint64_t g_got_table[MAX_GOT];
static uint32_t g_got_count = 0u;

void kernel_main(uint64_t mbi_addr) {
    com1_init();
    const mb_info_t *mbi = (const mb_info_t *)(uintptr_t)mbi_addr;
    if (!mbi || (mbi->flags & 0x08u) == 0u || mbi->mods_count < 1u) {
        com1_puts("[JANUS-ANDROID-GKI-RING0] ERR no initrd\n");
        return;
    }
    const mb_mod_t *mod0 = (const mb_mod_t *)(uintptr_t)mbi->mods_addr;
    const uint8_t *blob = (const uint8_t *)(uintptr_t)mod0->mod_start;
    uint64_t blob_len = (uint64_t)(mod0->mod_end - mod0->mod_start);

    if (blob_len < sizeof(elf64_ehdr_t)) {
        com1_puts("[JANUS-ANDROID-GKI-RING0] ERR truncated\n");
        return;
    }
    const elf64_ehdr_t *eh = (const elf64_ehdr_t *)blob;
    if (eh->e_ident[0] != 0x7Fu || eh->e_ident[1] != 'E' || eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F'
        || eh->e_ident[4] != 2u || eh->e_type != 1u || eh->e_machine != 62u
        || eh->e_shnum == 0u || eh->e_shnum > MAX_SHDRS) {
        com1_puts("[JANUS-ANDROID-GKI-RING0] ERR bad elf64 header\n");
        return;
    }

    const elf64_shdr_t *shdrs = (const elf64_shdr_t *)(blob + eh->e_shoff);
    const char *shstr = (const char *)(blob + shdrs[eh->e_shstrndx].sh_offset);

    uint64_t modinfo_addr = 0ull, modinfo_size = 0ull;
    uint64_t arena = 0x00400000ull;
    g_got_count = 0u;
    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        g_sec_addrs[i] = 0ull;
        const elf64_shdr_t *sh = &shdrs[i];
        const char *sname = shstr + sh->sh_name;
        if (k_streq(sname, ".modinfo") && sh->sh_size > 0u) {
            modinfo_addr = (uint64_t)(uintptr_t)(blob + sh->sh_offset);
            modinfo_size = sh->sh_size;
        }
        if ((sh->sh_flags & 0x2ull) == 0ull || sh->sh_size == 0u) continue;
        uint64_t al = (sh->sh_addralign > 0x1000ull) ? sh->sh_addralign : 0x1000ull;
        arena = (arena + al - 1ull) & ~(al - 1ull);
        g_sec_addrs[i] = arena;
        if (sh->sh_type == 8u) {
            k_memset((void *)(uintptr_t)arena, 0, (size_t)sh->sh_size);
        } else {
            k_memcpy((void *)(uintptr_t)arena, blob + sh->sh_offset, (size_t)sh->sh_size);
        }
        arena += (sh->sh_size + 0xFFFull) & ~0xFFFull;
    }

    /* Validate Android 15 GKI .modinfo vermagic & scmversion in Ring 0 */
    const char *vermagic = "(missing)";
    const char *scmversion = "(missing)";
    const char *import_ns = "(none)";
    if (modinfo_addr && modinfo_size > 0u) {
        const char *p = (const char *)(uintptr_t)modinfo_addr;
        uint64_t pos = 0u;
        while (pos < modinfo_size) {
            const char *s = p + pos;
            if (k_starts_with(s, "vermagic=")) vermagic = s + 9;
            else if (k_starts_with(s, "scmversion=")) scmversion = s + 11;
            else if (k_starts_with(s, "import_ns=")) import_ns = s + 10;
            while (pos < modinfo_size && p[pos] != '\0') pos++;
            pos++;
        }
    }
    if (!k_contains(vermagic, "android15") || !k_streq(scmversion, "android15-6.6")) {
        com1_puts("[JANUS-ANDROID-GKI-RING0] ERR gki modinfo rejected vermagic=");
        com1_puts(vermagic);
        com1_puts(" scmversion=");
        com1_puts(scmversion);
        com1_putc('\n');
        return;
    }

    uint64_t entry_init = 0ull;
    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        if (shdrs[i].sh_type != 2u) continue;
        const elf64_sym_t *syms = (const elf64_sym_t *)(blob + shdrs[i].sh_offset);
        const char *strtab = (const char *)(blob + shdrs[shdrs[i].sh_link].sh_offset);
        uint64_t nsyms = shdrs[i].sh_size / sizeof(elf64_sym_t);
        if (nsyms > MAX_SYMS) nsyms = MAX_SYMS;
        for (uint64_t si = 0; si < nsyms; ++si) {
            g_sym_addrs[si] = 0ull;
            const char *nm = strtab + syms[si].st_name;
            uint16_t shndx = syms[si].st_shndx;
            if (shndx == 0u) {
                if (nm[0]) {
                    uint64_t ka = lookup_gki_sym(nm);
                    if (ka == 0ull) {
                        com1_puts("[JANUS-ANDROID-GKI-RING0] ERR unresolved: ");
                        com1_puts(nm);
                        com1_putc('\n');
                        return;
                    }
                    g_sym_addrs[si] = ka;
                }
            } else if (shndx < eh->e_shnum && g_sec_addrs[shndx] != 0ull) {
                uint64_t va = g_sec_addrs[shndx] + syms[si].st_value;
                g_sym_addrs[si] = va;
                if (k_streq(nm, "init_module")) entry_init = va;
            }
        }
    }

    uint32_t relocs = 0u;
    for (uint16_t i = 0; i < eh->e_shnum; ++i) {
        if (shdrs[i].sh_type != 4u) continue;
        uint32_t tgt_sec = shdrs[i].sh_info;
        if (tgt_sec >= eh->e_shnum || g_sec_addrs[tgt_sec] == 0ull) continue;
        const elf64_rela_t *relas = (const elf64_rela_t *)(blob + shdrs[i].sh_offset);
        uint64_t nrel = shdrs[i].sh_size / sizeof(elf64_rela_t);
        for (uint64_t ri = 0; ri < nrel; ++ri) {
            uint64_t sym_i = relas[ri].r_info >> 32;
            uint32_t rtype = (uint32_t)(relas[ri].r_info & 0xFFFFFFFFu);
            if (rtype == 0u) continue;
            uint64_t P = g_sec_addrs[tgt_sec] + relas[ri].r_offset;
            uint64_t S = (sym_i < MAX_SYMS) ? g_sym_addrs[sym_i] : 0ull;
            int64_t  A = relas[ri].r_addend;
            if (rtype == 1u) {
                *(uint64_t *)(uintptr_t)P = (uint64_t)((int64_t)S + A);
            } else if (rtype == 2u || rtype == 4u) {
                *(int32_t *)(uintptr_t)P = (int32_t)((int64_t)S + A - (int64_t)P);
            } else if (rtype == 10u || rtype == 11u) {
                *(uint32_t *)(uintptr_t)P = (uint32_t)((int64_t)S + A);
            } else if (rtype == 24u) {
                *(uint64_t *)(uintptr_t)P = (uint64_t)((int64_t)S + A - (int64_t)P);
            } else if ((rtype == 9u || rtype == 41u || rtype == 42u) && g_got_count < MAX_GOT) {
                uint64_t got_slot = (uint64_t)(uintptr_t)&g_got_table[g_got_count];
                g_got_table[g_got_count++] = S;
                *(int32_t *)(uintptr_t)P = (int32_t)((int64_t)got_slot + A - (int64_t)P);
            } else {
                com1_puts("[JANUS-ANDROID-GKI-RING0] ERR reloc=");
                com1_put_dec(rtype);
                com1_putc('\n');
                return;
            }
            relocs++;
        }
    }

    int found = 0;
    uint32_t bar0_raw = pci_find_ne2k_bar0(&found);
    g_ne2k_iobase = found ? (uint16_t)(bar0_raw & 0xFFFCu) : 0u;

    typedef int (*init_fn_t)(void);
    int rc = -2;
    if (entry_init) {
        rc = ((init_fn_t)(uintptr_t)entry_init)();
    }

    com1_puts("[JANUS-ANDROID-GKI-RING0] insmod ok rc=");
    com1_put_dec(rc);
    com1_puts(" relocs=");
    com1_put_dec(relocs);
    com1_puts(" ne2k_iobase=0x");
    com1_put_hex64(g_ne2k_iobase);
    com1_puts(" scmversion=");
    com1_puts(scmversion);
    com1_puts(" import_ns=");
    com1_puts(import_ns);
    com1_puts(" vermagic=");
    com1_puts(vermagic);
    com1_putc('\n');
}
"""


def _build_android_gki_ring0_kernel(out_dir: Path) -> Path:
    """Build the clean-room 64-bit Long-Mode Multiboot1 Android GKI Ring-0 micro-kernel."""
    nasm = _find_nasm()
    clang = _find_llvm_clang()
    lld = _find_ld_lld()

    boot_asm = out_dir / "boot64.asm"
    boot_obj = out_dir / "boot64.o"
    kern_c = out_dir / "android_gki_kernel64.c"
    kern_obj = out_dir / "android_gki_kernel64.o"
    ld_scr = out_dir / "kernel.ld"
    flat_bin = out_dir / "android_gki_kernel64.bin"
    elf32_path = out_dir / "android_gki_ring0.elf32"

    boot_asm.write_text(_RING0_BOOT64_ASM, encoding="ascii")
    kern_c.write_text(_ANDROID_GKI_RING0_KERNEL64_C, encoding="utf-8")
    ld_scr.write_text(_RING0_KERNEL_LD, encoding="ascii")

    _run_cmd([nasm, "-f", "elf64", str(boot_asm), "-o", str(boot_obj)], "NASM boot64.asm (Android GKI)")
    _run_cmd(
        [
            clang,
            "-target",
            "x86_64-unknown-none-elf",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-mcmodel=small",
            "-mno-red-zone",
            "-mno-mmx",
            "-mno-sse",
            "-mno-sse2",
            "-c",
            str(kern_c),
            "-o",
            str(kern_obj),
        ],
        "LLVM clang android_gki_kernel64.c",
    )
    _run_cmd(
        [
            lld,
            "-T",
            str(ld_scr),
            "--oformat",
            "binary",
            "-o",
            str(flat_bin),
            str(boot_obj),
            str(kern_obj),
        ],
        "ld.lld Android GKI ring0 micro-kernel",
    )
    raw_flat = flat_bin.read_bytes()
    elf32_path.write_bytes(_wrap_flat_bin_as_multiboot_elf32(raw_flat, load_va=0x00100000, entry_va=0x0010000C))
    return elf32_path


def _build_ring0_android_gki_ko_from_pdp11(
    out_path: Path,
    *,
    mutate_break_io: bool = False,
) -> Tuple[bytes, LiftResult, AndroidDriverAudit]:
    """Lift a 1975 Unix V7 PDP-11 driver strictly into an audited live `android_gki_x86_64` `.ko`."""
    pdp_aout = build_pdp11_ring0_ne2000_aout(ANDROID_RING0_SENTINEL, mutate_break_io=mutate_break_io)
    pdp_drv = load_driver_bytes(pdp_aout, name="unix_v7_pdp11_android_gki_ring0")
    lift = lift_pdp11_driver(pdp_drv, prefix="p11gki", strict=True)
    pfx = lift.prefix
    upfx = pfx.upper()

    c_src = f'''{lift.c_source}

/* ============================================================================
 * JANUS-AOT Live Ring-0 Android 15 GKI x86_64 Kernel Module (.ko)
 * Source: 1975 Research Unix V7 DEC PDP-11 (0407 a.out) -> android_gki_x86_64 .ko
 * Bridges UNIBUS 0xE300..0xE30F directly onto live PCI ne2k_pci hardware!
 * ============================================================================ */
static const char __modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic={ANDROID_GKI_VERMAGIC_PREFIX} SMP preempt mod_unload x86_64";
static const char __modinfo_scmversion[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "scmversion={ANDROID_GKI_SCMVERSION}";
static const char __modinfo_import_ns[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "import_ns={ANDROID_GKI_IMPORT_NS}";
static const char __modinfo_description[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT lifted 1975 Unix V7 PDP-11 NE2000 Android GKI ring-0 module";
static const char __modinfo_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __modinfo_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_pdp11_ne2k_android_gki";

extern int     printk(const char *fmt, ...);
extern void   *alloc_etherdev_mqs(int sizeof_priv, unsigned int txqs, unsigned int rxqs);
extern int     register_netdev(void *dev);
extern void    unregister_netdev(void *dev);
extern void    free_netdev(void *dev);
extern uint8_t janus_kio_read8(uint16_t reg);
extern void    janus_kio_write8(uint16_t reg, uint8_t val);

static uint8_t g_pdp_ram[0xE000];
static void   *g_netdev = (void *)0;

static uint32_t gki_unibus_read(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)bus; (void)width;
    if (addr < 0xE300u || addr > 0xE30Fu) return 0xFFu;
    uint16_t off = (uint16_t)(addr - 0xE300u);
    uint16_t ne2k_reg = (off == 0x0Fu) ? 0x10u : off;
    return (uint32_t)janus_kio_read8(ne2k_reg);
}}

static void gki_unibus_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)bus; (void)width;
    if (addr < 0xE300u || addr > 0xE30Fu) return;
    uint16_t off = (uint16_t)(addr - 0xE300u);
    uint16_t ne2k_reg = (off == 0x0Fu) ? 0x10u : off;
    janus_kio_write8(ne2k_reg, (uint8_t)(val & 0xFFu));
}}

__attribute__((visibility("default"), used))
int init_module(void) {{
    for (size_t i = 0; i < sizeof(g_pdp_ram); ++i) g_pdp_ram[i] = 0u;
    for (size_t i = 0; i < {upfx}_IMAGE_SIZE; ++i) g_pdp_ram[{upfx}_IMAGE_BASE + i] = {pfx}_image_bytes[i];

    void *dev = alloc_etherdev_mqs(64, 1u, 1u);
    if (!dev) return -12;

    janus_bus_t bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    bus.mmio_read = gki_unibus_read;
    bus.mmio_write = gki_unibus_write;
    janus_bus_map(&bus, 0x0000u, 0xE000u, g_pdp_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xE000u, 0x2000u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_pdp11_cpu_t cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
    cpu.r[6] = 0xD000u;

    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    uint16_t r0 = cpu.r[0];
    if (r0 == 0xFFFFu) {{
        free_netdev(dev);
        printk("janus_pdp11_ne2k_android_gki: no ne2k_pci device detected (ENODEV)\\n");
        return -19;
    }}
    int err = register_netdev(dev);
    if (err != 0) {{
        free_netdev(dev);
        return err;
    }}
    g_netdev = dev;
    printk("janus_pdp11_ne2k_android_gki: lifted 1975 PDP-11 TX complete (r0=%u)\\n", (unsigned)r0);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_netdev) {{
        unregister_netdev(g_netdev);
        free_netdev(g_netdev);
        g_netdev = (void *)0;
    }}
    printk("janus_pdp11_ne2k_android_gki: unloaded\\n");
}}
'''
    clang = _find_llvm_clang()
    c_path = out_path.with_suffix(".c")
    c_path.write_text(c_src, encoding="utf-8")
    _run_cmd(
        [
            clang,
            "-target",
            "x86_64-linux-android34",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pic",
            "-fno-pie",
            "-mcmodel=small",
            "-mno-red-zone",
            "-mno-mmx",
            "-mno-sse",
            "-mno-sse2",
            "-fno-ident",
            "-g0",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-c",
            str(c_path),
            "-o",
            str(out_path),
        ],
        "LLVM clang android_gki_x86_64 ring-0 .ko",
    )
    ko_bytes = out_path.read_bytes()
    audit = audit_android_driver(
        out_path,
        target="android_gki_x86_64",
        framework="network",
        source_arch="pdp11",
        c_source_path=str(c_path),
    )
    return ko_bytes, lift, audit


def _run_android_gki_ring0_qemu(
    kernel_elf32: Path,
    ko_path: Path,
    *,
    nic_device: Optional[str],
    expected_sentinel: bytes,
    timeout_s: int = 20,
) -> Dict[str, Any]:
    """Boot the clean-room Android GKI Ring-0 micro-kernel in native ARM64 QEMU."""
    qemu_bin = _find_qemu_x86_64()
    with tempfile.TemporaryDirectory(prefix="janus_android_gki_ring0_") as td:
        pcap_path = Path(td) / "android_gki_ring0.pcap"
        cmd: List[str] = [
            qemu_bin,
            "-M",
            "pc",
            "-m",
            "64M",
            "-kernel",
            str(kernel_elf32),
            "-initrd",
            str(ko_path),
            "-append",
            "mode=android_gki_ko",
            "-netdev",
            "user,id=n0",
        ]
        if nic_device:
            cmd += ["-device", nic_device]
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
        com1 = proc.stdout
        pcap_raw = pcap_path.read_bytes() if pcap_path.is_file() else b""

    frames = _parse_pcap(pcap_raw)
    arp_frames: List[bytes] = []
    matched_frames: List[bytes] = []
    src_macs: List[str] = []
    for fr in frames:
        if len(fr) >= 14 and struct.unpack_from(">H", fr, 12)[0] == 0x0806:
            arp_frames.append(fr)
            src_macs.append(":".join(f"{b:02x}" for b in fr[6:12]))
            if expected_sentinel in fr:
                matched_frames.append(fr)

    return {
        "kernel_harness": ANDROID_RING0_HARNESS_ID,
        "qemu_binary": qemu_bin,
        "qemu_exit_code": proc.returncode,
        "nic_attached": bool(nic_device),
        "com1_output": com1.strip(),
        "total_frames": len(frames),
        "arp_frame_count": len(arp_frames),
        "matched_frame_count": len(matched_frames),
        "sentinel_found": len(matched_frames) > 0,
        "expected_sentinel": expected_sentinel.decode("ascii", errors="replace"),
        "src_macs": src_macs,
        "pcap_bytes": len(pcap_raw),
    }


def _verify_android_gki_ring0_qemu() -> Dict[str, Any]:
    """Run live Ring-0 QEMU proof for `android_gki_x86_64` `.ko` + absent-NIC & mutation controls."""
    with tempfile.TemporaryDirectory(prefix="janus_android_ring0_suite_") as td:
        p = Path(td)
        kern = _build_android_gki_ring0_kernel(p)
        ok_ko = p / "pdp11_android_gki_ok.ko"
        mut_ko = p / "pdp11_android_gki_mut.ko"

        _ok_raw, ok_lift, ok_audit = _build_ring0_android_gki_ko_from_pdp11(ok_ko, mutate_break_io=False)
        _mut_raw, _mut_lift, mut_audit = _build_ring0_android_gki_ko_from_pdp11(mut_ko, mutate_break_io=True)

        qemu_live = _run_android_gki_ring0_qemu(
            kern,
            ok_ko,
            nic_device=f"ne2k_pci,netdev=n0,mac={ANDROID_RING0_MAC_STR}",
            expected_sentinel=ANDROID_RING0_SENTINEL,
        )
        qemu_absent = _run_android_gki_ring0_qemu(
            kern,
            ok_ko,
            nic_device=None,
            expected_sentinel=ANDROID_RING0_SENTINEL,
        )
        qemu_mut = _run_android_gki_ring0_qemu(
            kern,
            mut_ko,
            nic_device=f"ne2k_pci,netdev=n0,mac={ANDROID_RING0_MAC_STR}",
            expected_sentinel=ANDROID_RING0_SENTINEL,
        )

    passed = (
        ok_audit.valid
        and ok_audit.wx_clean
        and ok_audit.has_gki_vermagic
        and ok_audit.has_gki_scmversion
        and mut_audit.valid
        and len(ok_lift.unsupported) == 0
        and "[JANUS-ANDROID-GKI-RING0] insmod ok rc=0" in qemu_live["com1_output"]
        and f"scmversion={ANDROID_GKI_SCMVERSION}" in qemu_live["com1_output"]
        and f"vermagic={ANDROID_GKI_VERMAGIC_PREFIX}" in qemu_live["com1_output"]
        and qemu_live["arp_frame_count"] >= 1
        and qemu_live["sentinel_found"]
        and ANDROID_RING0_MAC_STR in qemu_live["src_macs"]
        and "[JANUS-ANDROID-GKI-RING0] insmod ok rc=-19" in qemu_absent["com1_output"]
        and qemu_absent["arp_frame_count"] == 0
        and not qemu_absent["sentinel_found"]
        and "[JANUS-ANDROID-GKI-RING0] insmod ok rc=0" in qemu_mut["com1_output"]
        and qemu_mut["arp_frame_count"] == 0
        and not qemu_mut["sentinel_found"]
    )
    return {
        "passed": passed,
        "kernel_harness": ANDROID_RING0_HARNESS_ID,
        "source_isa": "pdp11",
        "target": "android_gki_x86_64",
        "ko_audit": asdict(ok_audit),
        "qemu_live": qemu_live,
        "qemu_absent": qemu_absent,
        "qemu_mutated": qemu_mut,
    }


# ============================================================================
# 7. Comprehensive Bilateral & Live Verifier (`verify_android_bilateral`)
# ============================================================================

def verify_android_bilateral() -> Dict[str, Any]:
    """Run complete Android GKI 2.0 `.ko` + Vendor HAL `.so` bilateral & live verification."""
    with tempfile.TemporaryDirectory(prefix="janus_android_bilateral_") as td:
        od = Path(td)

        # ------------------------------------------------------------------
        # 1. Lift 4 Diverse Historical Sources -> 6 GKI/Vendor HAL Android Targets
        #    (1975 Unix V7 PDP-11, WinXP x86-32, 1974 CP/M Z80, Classic Mac 68k)
        # ------------------------------------------------------------------
        pdp11_drv = load_driver_bytes(build_unix_v7_pdp11_ne2000_aout(), name="unix_v7_pdp11_ne2000")
        lift_pdp11 = lift_pdp11_driver(pdp11_drv, prefix="and_p11", strict=True)

        winxp_path = _EMBEDDED_SOURCE_DIR / "NE2000_XP_EMBEDDED.H"
        winxp_drv = load_driver(winxp_path, name="winxp_x86_ne2000")
        lift_winxp = lift_x86_driver(winxp_drv, prefix="and_wxp", strict=True)

        cpm_drv = load_driver_bytes(build_cpm80_z80_ne2000_com(), name="cpm80_z80_ne2000")
        lift_z80 = lift_z80_driver(cpm_drv, prefix="and_z80", strict=True)

        mac68k_drv = load_driver_bytes(build_system7_68k_ne2000_drvr(), name="sys7_68k_ne2000")
        lift_m68k = lift_m68k_driver(mac68k_drv, prefix="and_m68k", strict=True)

        gki_audits: Dict[str, Dict[str, Any]] = {}
        gki_plan = [
            (lift_pdp11, "network", "android_gki_arm64"),
            (lift_winxp, "pci",     "android_gki_arm32"),
            (lift_pdp11, "audio",   "android_gki_x86_64"),
            (lift_winxp, "usb",     "android_gki_riscv64"),
        ]
        gki_arm64_path: Optional[Path] = None
        for lift_obj, fw, tgt in gki_plan:
            aud = build_android_gki_ko_shim(lift_obj, framework=fw, out_dir=od / "gki_shims", target_arch=tgt)
            gki_audits[tgt] = asdict(aud)
            if tgt == "android_gki_arm64":
                gki_arm64_path = Path(aud.path)

        hal_audits: Dict[str, Dict[str, Any]] = {}
        hal_plan = [
            (lift_z80,  "network", "android_hal_arm64"),
            (lift_m68k, "audio",   "android_hal_x86_64"),
        ]
        hal_arm64_path: Optional[Path] = None
        for lift_obj, fw, tgt in hal_plan:
            aud = build_android_hal_so_shim(lift_obj, framework=fw, out_dir=od / "hal_shims", target_arch=tgt)
            hal_audits[tgt] = asdict(aud)
            if tgt == "android_hal_arm64":
                hal_arm64_path = Path(aud.path)

        # Also audit all 4 sample GKI .ko and both sample HAL .so binaries
        sample_audits: Dict[str, Dict[str, Any]] = {}
        for gki_arch in ("arm64", "arm32", "x86_64", "riscv64"):
            raw_s = build_sample_android_gki_ko(arch=gki_arch, mutate_break_io=False)
            sp = od / f"sample_gki_{gki_arch}.ko"
            sp.write_bytes(raw_s)
            sa = audit_android_driver(sp, target=f"android_gki_{gki_arch}", source_arch=gki_arch)
            sample_audits[f"android_gki_{gki_arch}"] = asdict(sa)
        for hal_arch in ("arm64", "x86_64"):
            raw_s = build_sample_android_hal_so(arch=hal_arch, mutate_break_io=False)
            sp = od / f"sample_hal_{hal_arch}.so"
            sp.write_bytes(raw_s)
            sa = audit_android_driver(sp, target=f"android_hal_{hal_arch}", source_arch=hal_arch)
            sample_audits[f"android_hal_{hal_arch}"] = asdict(sa)

        # ------------------------------------------------------------------
        # 2. Fail-Closed ELF W^X & HMI Tag Mutation Controls
        # ------------------------------------------------------------------
        assert gki_arm64_path is not None and hal_arm64_path is not None
        gki_rwx_path = od / "mut_gki_arm64_rwx.ko"
        gki_rwx_path.write_bytes(_mutate_elf_text_rwx(gki_arm64_path.read_bytes()))
        gki_rwx_aud = audit_android_driver(
            gki_rwx_path, target="android_gki_arm64", framework="network", source_arch="pdp11"
        )

        hal_ptload_rwx_path = od / "mut_hal_arm64_ptload_rwx.so"
        hal_ptload_rwx_path.write_bytes(_mutate_elf_pt_load_rwx(hal_arm64_path.read_bytes()))
        hal_ptload_rwx_aud = audit_android_driver(
            hal_ptload_rwx_path, target="android_hal_arm64", framework="network", source_arch="z80"
        )

        hal_gnustack_x_path = od / "mut_hal_arm64_execstack.so"
        hal_gnustack_x_path.write_bytes(_mutate_elf_gnu_stack_exec(hal_arm64_path.read_bytes()))
        hal_gnustack_x_aud = audit_android_driver(
            hal_gnustack_x_path, target="android_hal_arm64", framework="network", source_arch="z80"
        )

        hal_hmi_corrupt_path = od / "mut_hal_arm64_bad_hwmt.so"
        hal_hmi_corrupt_path.write_bytes(_mutate_hal_hmi_tag(hal_arm64_path.read_bytes()))
        hal_hmi_corrupt_aud = audit_android_driver(
            hal_hmi_corrupt_path, target="android_hal_arm64", framework="network", source_arch="z80"
        )

        mutation_controls = {
            "gki_ko_text_rwx_caught": (
                (not gki_rwx_aud.valid)
                and (not gki_rwx_aud.wx_clean)
                and (".text" in gki_rwx_aud.rwx_sections)
            ),
            "hal_so_pt_load_rwx_caught": (
                (not hal_ptload_rwx_aud.valid)
                and (not hal_ptload_rwx_aud.wx_clean)
                and any(s.startswith("PT_LOAD[") for s in hal_ptload_rwx_aud.rwx_sections)
            ),
            "hal_so_gnu_stack_exec_caught": (
                (not hal_gnustack_x_aud.valid)
                and (not hal_gnustack_x_aud.wx_clean)
                and ("PT_GNU_STACK" in hal_gnustack_x_aud.rwx_sections)
            ),
            "hal_so_hmi_hwmt_corrupt_caught": (
                (not hal_hmi_corrupt_aud.valid)
                and (not hal_hmi_corrupt_aud.has_hal_hmi_hwmt)
            ),
        }

        # ------------------------------------------------------------------
        # 3. Live Apple Silicon ARM64 Execution of Lifted Android GKI .ko & HAL .so
        # ------------------------------------------------------------------
        gki_ok_bytes = build_sample_android_gki_ko(arch="arm64", mutate_break_io=False)
        gki_mut_bytes = build_sample_android_gki_ko(arch="arm64", mutate_break_io=True)
        gki_drv_ok = load_driver_bytes(gki_ok_bytes, name="android_gki_arm64_ne2k")
        gki_drv_mut = load_driver_bytes(gki_mut_bytes, name="android_gki_arm64_ne2k_mut")
        lift_gki_ok = lift_arm64_driver(gki_drv_ok, prefix="agki64", strict=True)
        lift_gki_mut = lift_arm64_driver(gki_drv_mut, prefix="agki64m", strict=True)

        exp_gki_frame = _build_arp_frame_60(ANDROID_GKI_SENTINEL, ANDROID_GKI_MAC)
        gki_live_present = _run_lifted_android_arm64_live(
            lift_gki_ok,
            expected_frame=exp_gki_frame,
            expected_sentinel=ANDROID_GKI_SENTINEL,
            attached=True,
            label="android_gki_arm64_present",
        )
        gki_live_absent = _run_lifted_android_arm64_live(
            lift_gki_ok,
            expected_frame=exp_gki_frame,
            expected_sentinel=ANDROID_GKI_SENTINEL,
            attached=False,
            label="android_gki_arm64_absent",
        )
        gki_live_mut = _run_lifted_android_arm64_live(
            lift_gki_mut,
            expected_frame=exp_gki_frame,
            expected_sentinel=ANDROID_GKI_SENTINEL,
            attached=True,
            label="android_gki_arm64_mutated",
        )
        gki_live_ok = (
            len(lift_gki_ok.unsupported) == 0
            and len(lift_gki_mut.unsupported) == 0
            and gki_live_present["halted"] == 0
            and gki_live_present["fault_count"] == 0
            and gki_live_present["trap_count"] == 0
            and gki_live_present["ret"] == 60
            and gki_live_present["tx_count"] == 1
            and gki_live_present["tx_len"] == 60
            and gki_live_present["bit_exact_frame"]
            and gki_live_present["sentinel_found"]
            and gki_live_absent["ret"] == -19
            and gki_live_absent["tx_count"] == 0
            and gki_live_mut["tx_count"] == 0
        )

        hal_ok_bytes = build_sample_android_hal_so(arch="arm64", mutate_break_io=False)
        hal_mut_bytes = build_sample_android_hal_so(arch="arm64", mutate_break_io=True)
        hal_drv_ok = load_driver_bytes(hal_ok_bytes, name="android_hal_arm64_ne2k")
        hal_drv_mut = load_driver_bytes(hal_mut_bytes, name="android_hal_arm64_ne2k_mut")
        lift_hal_ok = lift_arm64_driver(hal_drv_ok, prefix="ahal64", strict=True)
        lift_hal_mut = lift_arm64_driver(hal_drv_mut, prefix="ahal64m", strict=True)

        exp_hal_frame = _build_arp_frame_60(ANDROID_HAL_SENTINEL, ANDROID_HAL_MAC)
        hal_live_present = _run_lifted_android_arm64_live(
            lift_hal_ok,
            expected_frame=exp_hal_frame,
            expected_sentinel=ANDROID_HAL_SENTINEL,
            attached=True,
            label="android_hal_arm64_present",
        )
        hal_live_absent = _run_lifted_android_arm64_live(
            lift_hal_ok,
            expected_frame=exp_hal_frame,
            expected_sentinel=ANDROID_HAL_SENTINEL,
            attached=False,
            label="android_hal_arm64_absent",
        )
        hal_live_mut = _run_lifted_android_arm64_live(
            lift_hal_mut,
            expected_frame=exp_hal_frame,
            expected_sentinel=ANDROID_HAL_SENTINEL,
            attached=True,
            label="android_hal_arm64_mutated",
        )
        hal_live_ok = (
            len(lift_hal_ok.unsupported) == 0
            and len(lift_hal_mut.unsupported) == 0
            and hal_live_present["halted"] == 0
            and hal_live_present["fault_count"] == 0
            and hal_live_present["trap_count"] == 0
            and hal_live_present["ret"] == 60
            and hal_live_present["tx_count"] == 1
            and hal_live_present["tx_len"] == 60
            and hal_live_present["bit_exact_frame"]
            and hal_live_present["sentinel_found"]
            and hal_live_absent["ret"] == -19
            and hal_live_absent["tx_count"] == 0
            and hal_live_mut["tx_count"] == 0
        )

        # ------------------------------------------------------------------
        # 4. Live Ring-0 QEMU Proof for Android GKI x86_64 `.ko`
        # ------------------------------------------------------------------
        ring0_gki = _verify_android_gki_ring0_qemu()

        # ------------------------------------------------------------------
        # 5. Bilateral Android -> Everything Else (Windows, macOS, FreeBSD, PDP-11, CP/M, WASM)
        # ------------------------------------------------------------------
        bilateral_exports: Dict[str, Dict[str, Any]] = {}
        for src_label, src_drv, src_lift in (
            ("android_gki_arm64", gki_drv_ok, lift_gki_ok),
            ("android_hal_arm64", hal_drv_ok, lift_hal_ok),
        ):
            sub_dir = od / f"from_{src_label}"
            sub_dir.mkdir(parents=True, exist_ok=True)

            win11_aud = build_native_sys(src_lift, out_dir=sub_dir / "win_arm64", target_arch="arm64")
            dext_aud = build_macos_driverkit_dext(
                src_lift, framework="network", out_dir=sub_dir / "macos_dext_arm64", target="macos_arm64"
            )
            fbsd_aud = build_freebsd_ko_shim(
                src_lift, framework="network", out_dir=sub_dir / "freebsd_arm64", target_arch="freebsd_arm64"
            )
            pdp11_aud = build_pdp11_unix_v7_target(src_drv, out_dir=sub_dir / "pdp11_unix_v7")
            cpm_aud = build_cpm80_z80_target(src_drv, out_dir=sub_dir / "cpm80_z80")
            wasm_aud = build_wasm32_target(src_lift, out_dir=sub_dir / "wasm32_sandbox")

            bilateral_exports[src_label] = {
                "win11_arm64_sys": {
                    "valid": bool(win11_aud.valid),
                    "wx_clean": bool(win11_aud.hvci_wx_clean),
                    "size_bytes": win11_aud.size_bytes,
                },
                "macos_arm64_dext": {
                    "valid": bool(dext_aud.valid),
                    "wx_clean": bool(dext_aud.wx_clean),
                    "size_bytes": dext_aud.macho_audit.size_bytes,
                },
                "freebsd_arm64_ko": {
                    "valid": bool(fbsd_aud.valid),
                    "wx_clean": bool(fbsd_aud.wx_clean),
                    "size_bytes": fbsd_aud.size_bytes,
                },
                "pdp11_unix_v7_aout": {
                    "valid": bool(pdp11_aud.valid),
                    "native_pdp11_recompiled": bool(pdp11_aud.native_pdp11_recompiled),
                    "size_bytes": pdp11_aud.size_bytes,
                },
                "cpm80_z80_com": {
                    "valid": bool(cpm_aud.valid),
                    "native_z80_recompiled": bool(cpm_aud.native_z80_recompiled),
                    "size_bytes": cpm_aud.size_bytes,
                },
                "wasm32_sandbox": {
                    "valid": bool(wasm_aud.valid),
                    "size_bytes": wasm_aud.size_bytes,
                },
            }

    bilateral_ok = all(
        entry["valid"]
        for src_map in bilateral_exports.values()
        for entry in src_map.values()
    )
    all_passed = (
        len(gki_audits) == 4
        and all(a["valid"] and a["wx_clean"] and a["has_gki_vermagic"] and a["has_gki_scmversion"] for a in gki_audits.values())
        and len(hal_audits) == 2
        and all(a["valid"] and a["wx_clean"] and a["has_hal_hmi_hwmt"] for a in hal_audits.values())
        and len(sample_audits) == 6
        and all(a["valid"] and a["wx_clean"] for a in sample_audits.values())
        and all(mutation_controls.values())
        and gki_live_ok
        and hal_live_ok
        and ring0_gki["passed"]
        and bilateral_ok
    )

    return {
        "all_passed": all_passed,
        "android_gki_targets": list(ANDROID_GKI_TARGETS),
        "android_hal_targets": list(ANDROID_HAL_TARGETS),
        "android_frameworks": list(ANDROID_FRAMEWORKS),
        "gki_ko_audits": gki_audits,
        "hal_so_audits": hal_audits,
        "sample_driver_audits": sample_audits,
        "mutation_controls": mutation_controls,
        "live_arm64_android_gki_ko": {
            "passed": gki_live_ok,
            "lifted_blocks": lift_gki_ok.block_count,
            "lifted_insns": lift_gki_ok.insn_count,
            "unsupported_count": len(lift_gki_ok.unsupported),
            "present": gki_live_present,
            "absent": gki_live_absent,
            "mutated": gki_live_mut,
        },
        "live_arm64_android_hal_so": {
            "passed": hal_live_ok,
            "lifted_blocks": lift_hal_ok.block_count,
            "lifted_insns": lift_hal_ok.insn_count,
            "unsupported_count": len(lift_hal_ok.unsupported),
            "present": hal_live_present,
            "absent": hal_live_absent,
            "mutated": hal_live_mut,
        },
        "live_ring0_android_gki_qemu": ring0_gki,
        "bilateral_android_to_targets": bilateral_exports,
    }


# ============================================================================
# 8. All-Versions Android Verifier (1.0..16, 21 Releases, 17 Targets, 5 Eras)
# ============================================================================

def _default_ko_target_for_version(profile: AndroidVersionProfile) -> str:
    if profile.era == "legacy_2_6":
        return "android_legacy_armv5"
    if profile.era == "legacy_3_x":
        return "android_legacy_armv7"
    if profile.era in ("pre_treble_64", "treble_hidl"):
        return "android_treble_arm64"
    if profile.version == "16":
        return "android_gki_riscv64"
    return "android_gki_arm64"


def verify_all_android_versions() -> Dict[str, Any]:
    """Verify ALL 21 Android releases (1.0..16), ALL 17 Android targets, 5 era live lifts, and cross-era bilateral."""
    with tempfile.TemporaryDirectory(prefix="janus_android_all_versions_") as td:
        od = Path(td)

        # Base lifted historical guests for exercising all 17 targets & all 21 Android versions
        pdp11_drv = load_driver_bytes(build_unix_v7_pdp11_ne2000_aout(), name="unix_v7_pdp11_all_and")
        lift_pdp11 = lift_pdp11_driver(pdp11_drv, prefix="av_p11", strict=True)

        cpm_drv = load_driver_bytes(build_cpm80_z80_ne2000_com(), name="cpm80_z80_all_and")
        lift_z80 = lift_z80_driver(cpm_drv, prefix="av_z80", strict=True)

        # ------------------------------------------------------------------
        # 1. Audit ALL 17 Android Targets (9 .ko + 8 .so)
        # ------------------------------------------------------------------
        target_audits: Dict[str, Dict[str, Any]] = {}
        legacy_hal_armv5_path: Optional[Path] = None
        treble_hidl_path: Optional[Path] = None

        for idx, tgt in enumerate(ANDROID_KO_TARGETS):
            fw = ANDROID_FRAMEWORKS[idx % len(ANDROID_FRAMEWORKS)]
            aud = build_android_ko_shim(
                lift_pdp11,
                framework=fw,
                out_dir=od / "all_17_ko",
                target_arch=tgt,
            )
            target_audits[tgt] = asdict(aud)

        for idx, tgt in enumerate(ANDROID_ALL_HAL_TARGETS):
            fw = ANDROID_FRAMEWORKS[idx % len(ANDROID_FRAMEWORKS)]
            aud = build_android_hal_so_shim(
                lift_z80,
                framework=fw,
                out_dir=od / "all_17_hal",
                target_arch=tgt,
            )
            target_audits[tgt] = asdict(aud)
            if tgt == "android_hal_legacy_armv5":
                legacy_hal_armv5_path = Path(aud.path)
            elif tgt == "android_hal_treble_hidl_arm64":
                treble_hidl_path = Path(aud.path)

        all_17_ok = (
            len(target_audits) == 17
            and all(a["valid"] and a["wx_clean"] for a in target_audits.values())
            and all(target_audits[t]["has_gki_scmversion"] for t in ANDROID_GKI_TARGETS)
            and all(
                not target_audits[t]["has_gki_scmversion"]
                for t in ANDROID_LEGACY_KO_TARGETS + ANDROID_TREBLE_KO_TARGETS
            )
            and all(target_audits[t]["has_hal_hmi_hwmt"] for t in ANDROID_ALL_HAL_TARGETS)
            and target_audits["android_hal_treble_hidl_arm64"]["has_treble_hidl_fetch"]
            and all(target_audits[t]["has_aidl_entry"] for t in ANDROID_MODERN_HAL_TARGETS)
        )

        # ------------------------------------------------------------------
        # 2. Verify ALL 21 Android Releases (1.0 through 16, API 1 to API 36)
        # ------------------------------------------------------------------
        version_matrix: Dict[str, Dict[str, Any]] = {}
        for ver_id in ANDROID_VERSION_IDS:
            prof = ANDROID_VERSION_PROFILES[ver_id]
            ko_tgt = _default_ko_target_for_version(prof)
            spec = ANDROID_TARGET_SPECS[ko_tgt]
            aud = build_android_ko_shim(
                lift_pdp11,
                framework="network",
                out_dir=od / "all_21_versions",
                target_arch=ko_tgt,
                android_version=ver_id,
            )
            expected_vm = _format_android_vermagic(prof, spec)
            expected_scm = prof.gki_scmversion
            actual_vm = aud.modinfo.get("vermagic", "")
            actual_scm = aud.modinfo.get("scmversion", "")
            scm_ok = (actual_scm == expected_scm) if expected_scm else (actual_scm == "")
            ver_ok = (
                aud.valid
                and aud.wx_clean
                and aud.android_version == prof.version
                and aud.android_api_level == prof.api_level
                and aud.android_era == prof.era
                and actual_vm == expected_vm
                and scm_ok
            )
            version_matrix[ver_id] = {
                "passed": ver_ok,
                "version": prof.version,
                "api_level": prof.api_level,
                "year": prof.year,
                "codename": prof.codename,
                "era": prof.era,
                "target": ko_tgt,
                "vermagic": actual_vm,
                "expected_vermagic": expected_vm,
                "scmversion": actual_scm,
                "expected_scmversion": expected_scm,
                "size_bytes": aud.size_bytes,
                "valid": aud.valid,
                "wx_clean": aud.wx_clean,
            }

        all_21_versions_ok = (
            len(version_matrix) == 21
            and all(entry["passed"] for entry in version_matrix.values())
        )

        # ------------------------------------------------------------------
        # 3. Strict 0-Unsupported Lift + LIVE Apple Silicon ARM64 Execution
        #    of ALL 5 New Authentic Era Samples
        # ------------------------------------------------------------------
        era_specs = [
            (
                "android_1_0_armv5",
                "android_legacy_armv5",
                "1.0",
                build_sample_android_1_0_armv5_ko,
                lift_arm32_driver,
                ANDROID_1_0_ARMV5_SENTINEL,
                ANDROID_1_0_ARMV5_MAC,
                "a10arm5",
            ),
            (
                "android_4_4_mips32",
                "android_legacy_mips32",
                "4.4",
                build_sample_android_4_4_mips32_ko,
                lift_mips_driver,
                ANDROID_4_4_MIPS32_SENTINEL,
                ANDROID_4_4_MIPS32_MAC,
                "a44mips",
            ),
            (
                "android_4_4_x86_32",
                "android_legacy_x86_32",
                "4.4",
                build_sample_android_4_4_x86_32_ko,
                lift_x86_driver,
                ANDROID_4_4_X86_32_SENTINEL,
                ANDROID_4_4_X86_32_MAC,
                "a44i686",
            ),
            (
                "android_11_treble_hidl_arm64",
                "android_hal_treble_hidl_arm64",
                "11",
                build_sample_android_11_treble_hidl_so,
                lift_arm64_driver,
                ANDROID_11_TREBLE_HIDL_SENTINEL,
                ANDROID_11_TREBLE_HIDL_MAC,
                "a11hidl",
            ),
            (
                "android_16_gki_riscv64",
                "android_gki_riscv64",
                "16",
                build_sample_android_16_gki_riscv64_ko,
                lift_riscv64_driver,
                ANDROID_16_GKI_RV64_SENTINEL,
                ANDROID_16_GKI_RV64_MAC,
                "a16rv64",
            ),
        ]

        era_live_results: Dict[str, Dict[str, Any]] = {}
        lifted_samples: Dict[str, Tuple[Any, LiftResult]] = {}

        for key, tgt, ver, builder_fn, lifter_fn, sentinel, mac, pfx in era_specs:
            ok_raw = builder_fn(out_dir=od / "era_samples", mutate_break_io=False)
            mut_raw = builder_fn(mutate_break_io=True)

            ext = ".so" if tgt in ANDROID_ALL_HAL_TARGETS else ".ko"
            sample_path = od / f"audit_{key}{ext}"
            sample_path.write_bytes(ok_raw)
            sample_aud = audit_android_driver(sample_path, target=tgt, android_version=ver)

            drv_ok = load_driver_bytes(ok_raw, name=f"{key}_ne2000")
            drv_mut = load_driver_bytes(mut_raw, name=f"{key}_ne2000_mut")
            lift_ok = lifter_fn(drv_ok, prefix=pfx, strict=True)
            lift_mut = lifter_fn(drv_mut, prefix=f"{pfx}m", strict=True)
            lifted_samples[key] = (drv_ok, lift_ok)

            exp_frame = _build_arp_frame_60(sentinel, mac)
            live_present = _run_lifted_android_any_live(
                lift_ok,
                expected_frame=exp_frame,
                expected_sentinel=sentinel,
                attached=True,
                label=f"{key}_present",
            )
            live_absent = _run_lifted_android_any_live(
                lift_ok,
                expected_frame=exp_frame,
                expected_sentinel=sentinel,
                attached=False,
                label=f"{key}_absent",
            )
            live_mut = _run_lifted_android_any_live(
                lift_mut,
                expected_frame=exp_frame,
                expected_sentinel=sentinel,
                attached=True,
                label=f"{key}_mutated",
            )

            passed_era = (
                sample_aud.valid
                and sample_aud.wx_clean
                and len(lift_ok.unsupported) == 0
                and len(lift_mut.unsupported) == 0
                and live_present["halted"] == 0
                and live_present["fault_count"] == 0
                and live_present["trap_count"] == 0
                and live_present["ret"] == 60
                and live_present["tx_count"] == 1
                and live_present["tx_len"] == 60
                and live_present["bit_exact_frame"]
                and live_present["sentinel_found"]
                and live_absent["ret"] == -19
                and live_absent["tx_count"] == 0
                and live_mut["tx_count"] == 0
            )
            era_live_results[key] = {
                "passed": passed_era,
                "target": tgt,
                "android_version": ver,
                "source_arch": drv_ok.arch,
                "audit_valid": sample_aud.valid,
                "audit_wx_clean": sample_aud.wx_clean,
                "lifted_blocks": lift_ok.block_count,
                "lifted_insns": lift_ok.insn_count,
                "unsupported_count": len(lift_ok.unsupported),
                "present": live_present,
                "absent": live_absent,
                "mutated": live_mut,
            }

        all_5_era_live_ok = (
            len(era_live_results) == 5
            and all(entry["passed"] for entry in era_live_results.values())
        )

        # ------------------------------------------------------------------
        # 4. Cross-Era & Cross-OS Bilateral Matrix:
        #    - Android 1.0 (2008 ARMv5TE) -> Android 16 (GKI ARM64, GKI RV64, AIDL HAL)
        #    - Android 16 (2026+ GKI RV64) -> Android 1.0 (ARMv5TE .ko & /system/lib/hw/ .so)
        #    - Android 1.0 / Android 11 / Android 16 -> Win11 ARM64, macOS .dext, PDP-11, CP/M Z80, WASM
        # ------------------------------------------------------------------
        drv_a1, lift_a1 = lifted_samples["android_1_0_armv5"]
        drv_a11, lift_a11 = lifted_samples["android_11_treble_hidl_arm64"]
        drv_a16, lift_a16 = lifted_samples["android_16_gki_riscv64"]

        a1_to_a16_gki_arm64 = build_android_ko_shim(
            lift_a1, framework="network", out_dir=od / "xera", target_arch="android_gki_arm64", android_version="16"
        )
        a1_to_a16_gki_rv64 = build_android_ko_shim(
            lift_a1, framework="network", out_dir=od / "xera", target_arch="android_gki_riscv64", android_version="16"
        )
        a1_to_a16_hal_arm64 = build_android_hal_so_shim(
            lift_a1, framework="network", out_dir=od / "xera", target_arch="android_hal_arm64", android_version="16"
        )
        a1_to_a16_hal_rv64 = build_android_hal_so_shim(
            lift_a1, framework="network", out_dir=od / "xera", target_arch="android_hal_riscv64", android_version="16"
        )

        a16_to_a1_ko = build_android_ko_shim(
            lift_a16, framework="network", out_dir=od / "xera", target_arch="android_legacy_armv5", android_version="1.0"
        )
        a16_to_a1_hal = build_android_hal_so_shim(
            lift_a16, framework="network", out_dir=od / "xera", target_arch="android_hal_legacy_armv5", android_version="1.0"
        )

        cross_era_android = {
            "android_1_0_armv5_to_android_16_gki_arm64": {
                "valid": a1_to_a16_gki_arm64.valid,
                "wx_clean": a1_to_a16_gki_arm64.wx_clean,
                "vermagic": a1_to_a16_gki_arm64.modinfo.get("vermagic", ""),
                "scmversion": a1_to_a16_gki_arm64.modinfo.get("scmversion", ""),
                "size_bytes": a1_to_a16_gki_arm64.size_bytes,
            },
            "android_1_0_armv5_to_android_16_gki_riscv64": {
                "valid": a1_to_a16_gki_rv64.valid,
                "wx_clean": a1_to_a16_gki_rv64.wx_clean,
                "vermagic": a1_to_a16_gki_rv64.modinfo.get("vermagic", ""),
                "scmversion": a1_to_a16_gki_rv64.modinfo.get("scmversion", ""),
                "size_bytes": a1_to_a16_gki_rv64.size_bytes,
            },
            "android_1_0_armv5_to_android_16_aidl_hal_arm64": {
                "valid": a1_to_a16_hal_arm64.valid,
                "wx_clean": a1_to_a16_hal_arm64.wx_clean,
                "has_aidl_entry": a1_to_a16_hal_arm64.has_aidl_entry,
                "size_bytes": a1_to_a16_hal_arm64.size_bytes,
            },
            "android_1_0_armv5_to_android_16_aidl_hal_riscv64": {
                "valid": a1_to_a16_hal_rv64.valid,
                "wx_clean": a1_to_a16_hal_rv64.wx_clean,
                "has_aidl_entry": a1_to_a16_hal_rv64.has_aidl_entry,
                "size_bytes": a1_to_a16_hal_rv64.size_bytes,
            },
            "android_16_rv64_to_android_1_0_armv5_ko": {
                "valid": a16_to_a1_ko.valid,
                "wx_clean": a16_to_a1_ko.wx_clean,
                "vermagic": a16_to_a1_ko.modinfo.get("vermagic", ""),
                "scmversion": a16_to_a1_ko.modinfo.get("scmversion", ""),
                "size_bytes": a16_to_a1_ko.size_bytes,
            },
            "android_16_rv64_to_android_1_0_armv5_hal_so": {
                "valid": a16_to_a1_hal.valid,
                "wx_clean": a16_to_a1_hal.wx_clean,
                "has_hal_hmi_hwmt": a16_to_a1_hal.has_hal_hmi_hwmt,
                "size_bytes": a16_to_a1_hal.size_bytes,
            },
        }
        cross_era_ok = (
            all(e["valid"] and e["wx_clean"] for e in cross_era_android.values())
            and cross_era_android["android_1_0_armv5_to_android_16_gki_arm64"]["scmversion"] == "android16-6.12"
            and cross_era_android["android_1_0_armv5_to_android_16_gki_riscv64"]["scmversion"] == "android16-6.12"
            and cross_era_android["android_1_0_armv5_to_android_16_aidl_hal_arm64"]["has_aidl_entry"]
            and cross_era_android["android_1_0_armv5_to_android_16_aidl_hal_riscv64"]["has_aidl_entry"]
            and cross_era_android["android_16_rv64_to_android_1_0_armv5_ko"]["scmversion"] == ""
            and "android1.0" in cross_era_android["android_16_rv64_to_android_1_0_armv5_ko"]["vermagic"]
        )

        cross_os_exports: Dict[str, Dict[str, Any]] = {}
        for src_label, src_drv, src_lift in (
            ("android_1_0_armv5", drv_a1, lift_a1),
            ("android_11_treble_hidl_arm64", drv_a11, lift_a11),
            ("android_16_gki_riscv64", drv_a16, lift_a16),
        ):
            sub_dir = od / f"xos_{src_label}"
            sub_dir.mkdir(parents=True, exist_ok=True)
            pdp_src = src_drv if src_drv.arch == "arm64" else src_lift
            win11_aud = build_native_sys(src_lift, out_dir=sub_dir / "win_arm64", target_arch="arm64")
            dext_aud = build_macos_driverkit_dext(
                src_lift, framework="network", out_dir=sub_dir / "macos_dext_arm64", target="macos_arm64"
            )
            pdp11_aud = build_pdp11_unix_v7_target(pdp_src, out_dir=sub_dir / "pdp11_unix_v7")
            cpm_aud = build_cpm80_z80_target(pdp_src, out_dir=sub_dir / "cpm80_z80")
            wasm_aud = build_wasm32_target(src_lift, out_dir=sub_dir / "wasm32_sandbox")
            cross_os_exports[src_label] = {
                "win11_arm64_sys": {
                    "valid": bool(win11_aud.valid),
                    "wx_clean": bool(win11_aud.hvci_wx_clean),
                    "size_bytes": win11_aud.size_bytes,
                },
                "macos_arm64_dext": {
                    "valid": bool(dext_aud.valid),
                    "wx_clean": bool(dext_aud.wx_clean),
                    "size_bytes": dext_aud.macho_audit.size_bytes,
                },
                "pdp11_unix_v7_aout": {
                    "valid": bool(pdp11_aud.valid),
                    "native_pdp11_recompiled": bool(pdp11_aud.native_pdp11_recompiled),
                    "size_bytes": pdp11_aud.size_bytes,
                },
                "cpm80_z80_com": {
                    "valid": bool(cpm_aud.valid),
                    "native_z80_recompiled": bool(cpm_aud.native_z80_recompiled),
                    "size_bytes": cpm_aud.size_bytes,
                },
                "wasm32_sandbox": {
                    "valid": bool(wasm_aud.valid),
                    "size_bytes": wasm_aud.size_bytes,
                },
            }

        cross_os_ok = all(
            entry["valid"]
            for src_map in cross_os_exports.values()
            for entry in src_map.values()
        ) and (
            cross_os_exports["android_11_treble_hidl_arm64"]["pdp11_unix_v7_aout"]["native_pdp11_recompiled"]
            and cross_os_exports["android_11_treble_hidl_arm64"]["cpm80_z80_com"]["native_z80_recompiled"]
        )

        # ------------------------------------------------------------------
        # 5. All-Versions Mutation Controls (ELF32 PT_LOAD RWX + Missing HIDL_FETCH)
        # ------------------------------------------------------------------
        assert legacy_hal_armv5_path is not None and treble_hidl_path is not None

        mut_elf32_rwx_path = od / "mut_legacy_hal_armv5_ptload_rwx.so"
        mut_elf32_rwx_path.write_bytes(_mutate_elf_pt_load_rwx(legacy_hal_armv5_path.read_bytes()))
        mut_elf32_rwx_aud = audit_android_driver(
            mut_elf32_rwx_path,
            target="android_hal_legacy_armv5",
            framework="network",
            source_arch="z80",
        )

        mut_hidl_missing_path = od / "mut_treble_hidl_no_fetch.so"
        mut_hidl_missing_path.write_bytes(_mutate_strip_hidl_fetch(treble_hidl_path.read_bytes()))
        mut_hidl_missing_aud = audit_android_driver(
            mut_hidl_missing_path,
            target="android_hal_treble_hidl_arm64",
            framework="pci",
            source_arch="z80",
        )

        all_versions_mutations = {
            "elf32_legacy_hal_pt_load_rwx_caught": (
                (not mut_elf32_rwx_aud.valid)
                and (not mut_elf32_rwx_aud.wx_clean)
                and any(s.startswith("PT_LOAD[") for s in mut_elf32_rwx_aud.rwx_sections)
            ),
            "treble_hidl_missing_fetch_caught": (
                (not mut_hidl_missing_aud.valid)
                and (not mut_hidl_missing_aud.has_treble_hidl_fetch)
            ),
        }

    all_passed = (
        all_17_ok
        and all_21_versions_ok
        and all_5_era_live_ok
        and cross_era_ok
        and cross_os_ok
        and all(all_versions_mutations.values())
    )

    return {
        "all_passed": all_passed,
        "android_version_ids": list(ANDROID_VERSION_IDS),
        "android_version_count": len(ANDROID_VERSION_IDS),
        "android_ko_targets": list(ANDROID_KO_TARGETS),
        "android_all_hal_targets": list(ANDROID_ALL_HAL_TARGETS),
        "android_targets": list(ANDROID_TARGETS),
        "android_target_count": len(ANDROID_TARGETS),
        "all_17_targets_passed": all_17_ok,
        "all_21_versions_passed": all_21_versions_ok,
        "all_5_era_samples_live_passed": all_5_era_live_ok,
        "cross_era_android_passed": cross_era_ok,
        "cross_os_exports_passed": cross_os_ok,
        "mutation_controls": all_versions_mutations,
        "target_audits_summary": {
            k: {
                "layer": v["layer"],
                "elf_class": v["elf_class"],
                "e_machine": v["e_machine"],
                "android_version": v["android_version"],
                "android_api_level": v["android_api_level"],
                "android_era": v["android_era"],
                "size_bytes": v["size_bytes"],
                "valid": v["valid"],
                "wx_clean": v["wx_clean"],
                "has_gki_scmversion": v["has_gki_scmversion"],
                "has_hal_hmi_hwmt": v["has_hal_hmi_hwmt"],
                "has_treble_hidl_fetch": v["has_treble_hidl_fetch"],
                "has_aidl_entry": v["has_aidl_entry"],
            }
            for k, v in target_audits.items()
        },
        "version_matrix": version_matrix,
        "era_samples_live": era_live_results,
        "cross_era_android": cross_era_android,
        "cross_os_exports": cross_os_exports,
    }


__all__ = [
    "ANDROID_1_0_ARMV5_MAC",
    "ANDROID_1_0_ARMV5_MAC_STR",
    "ANDROID_1_0_ARMV5_SENTINEL",
    "ANDROID_4_4_MIPS32_MAC",
    "ANDROID_4_4_MIPS32_MAC_STR",
    "ANDROID_4_4_MIPS32_SENTINEL",
    "ANDROID_4_4_X86_32_MAC",
    "ANDROID_4_4_X86_32_MAC_STR",
    "ANDROID_4_4_X86_32_SENTINEL",
    "ANDROID_11_TREBLE_HIDL_MAC",
    "ANDROID_11_TREBLE_HIDL_MAC_STR",
    "ANDROID_11_TREBLE_HIDL_SENTINEL",
    "ANDROID_16_GKI_RV64_MAC",
    "ANDROID_16_GKI_RV64_MAC_STR",
    "ANDROID_16_GKI_RV64_SENTINEL",
    "ANDROID_ALL_HAL_TARGETS",
    "ANDROID_FRAMEWORKS",
    "ANDROID_GKI_IMPORT_NS",
    "ANDROID_GKI_MAC",
    "ANDROID_GKI_MAC_STR",
    "ANDROID_GKI_SCMVERSION",
    "ANDROID_GKI_SENTINEL",
    "ANDROID_GKI_TARGETS",
    "ANDROID_GKI_VERMAGIC_PREFIX",
    "ANDROID_HAL_HW_MODULE_TAG",
    "ANDROID_HAL_MAC",
    "ANDROID_HAL_MAC_STR",
    "ANDROID_HAL_SENTINEL",
    "ANDROID_HAL_TARGETS",
    "ANDROID_KO_TARGETS",
    "ANDROID_LEGACY_HAL_TARGETS",
    "ANDROID_LEGACY_KO_TARGETS",
    "ANDROID_MODERN_HAL_TARGETS",
    "ANDROID_RING0_HARNESS_ID",
    "ANDROID_RING0_MAC",
    "ANDROID_RING0_MAC_STR",
    "ANDROID_RING0_SENTINEL",
    "ANDROID_TARGET_SPECS",
    "ANDROID_TARGETS",
    "ANDROID_TREBLE_HAL_TARGETS",
    "ANDROID_TREBLE_KO_TARGETS",
    "ANDROID_VERSION_IDS",
    "ANDROID_VERSION_PROFILES",
    "AndroidDriverAudit",
    "AndroidTargetSpec",
    "AndroidVersionProfile",
    "audit_android_driver",
    "build_android_gki_ko_shim",
    "build_android_hal_so_shim",
    "build_android_ko_shim",
    "build_sample_android_1_0_armv5_ko",
    "build_sample_android_4_4_mips32_ko",
    "build_sample_android_4_4_x86_32_ko",
    "build_sample_android_11_treble_hidl_so",
    "build_sample_android_16_gki_riscv64_ko",
    "build_sample_android_gki_ko",
    "build_sample_android_hal_so",
    "resolve_android_version_profile",
    "verify_all_android_versions",
    "verify_android_bilateral",
]


if __name__ == "__main__":
    bilateral_report = verify_android_bilateral()
    all_versions_report = verify_all_android_versions()
    combined = {
        "all_passed": bool(bilateral_report["all_passed"] and all_versions_report["all_passed"]),
        "bilateral": bilateral_report,
        "all_versions": all_versions_report,
    }
    print(json.dumps(combined, indent=2))
    raise SystemExit(0 if combined["all_passed"] else 1)
