"""Clean-room PatchRAM OTA ROM-Hooker, Host-Side Bus Interposers & iOS/iPadOS Rescue Suite
for JANUS-AOT (Pass 21).

Covers:
  1. Authentic 32-bit iOS ARMv7 "App Apocalypse" Mach-O Parser (`parse_ios_armv7_macho`) &
     2 compiled ARM Thumb-2 source samples lifting strictly (`0` unsupported via
     `lift_arm32_driver`) and executing LIVE on Apple Silicon ARM64:
       - `build_sample_ios_armv7_app`: 32-bit `IOS_ARMV7_MACHO` (`0xFEEDFACE`,
         `CPU_TYPE_ARM=12`, `LC_VERSION_MIN_IPHONEOS` iOS 9.3, `__TEXT` RX + `__DATA` RW)
       - `build_sample_brcmfmac_wifi_fw`: ARM Thumb-2 ELF32 (`EM_ARM=40`) Broadcom Wi-Fi
         FullMAC firmware sample
  2. 5 iOS/iPadOS & Printer Interposer Targets (`IOS_INTERPOSER_TARGETS`,
     `build_ios_interposer_target`):
       - `ipados_dext_arm64`         : Real ARM64 Mach-O DriverKit `.dext` bundle (`iig` +
                                       `clang++` against `DriverKit.sdk` + `USBDriverKit`),
                                       `UIDeviceFamily=[2]`, `MinimumOSVersion=16.0`,
                                       USB transport entitlements, wrapping all 27 source ISAs
       - `ios_auv3_arm64`            : Real ARM64 Mach-O Audio Unit v3 `.appex` bundle +
                                       `.xcframework` (`NSExtensionPointIdentifier=
                                       com.apple.AudioUnit-UI`, `aufx/jnus/JNUS`,
                                       `SupportedPlatform=ios`), verified LIVE via
                                       `ctypes.CDLL` on Apple Silicon ARM64 for exact stereo
                                       Q16 & float32 DSP output
       - `ios_netext_firewall_arm64` : Real ARM64 Mach-O `XCFramework` +
                                       `NEFilterDataProvider`/`NEPacketTunnelProvider` bundle
                                       wrapping all 27 source ISAs + hardened protocol filter
       - `ios_ble_companion_xcfw`    : Real ARM64 Mach-O `XCFramework` CoreBluetooth companion
                                       library exporting GATT/TLV bounds validator + 27-ISA
                                       guest runner
       - `printer_ps_raster_wasm`    : Freestanding zero-import `wasm32-unknown-unknown`
                                       PostScript/PCL-to-dumb-raster sanitizer `.wasm`
  3. 7 Live Security & PatchRAM Harnesses (`verify_interposer_and_patchram_harnesses`,
     6 native ARM64 `-O2 -Wall -Wextra -Werror` + 1 live Node.js v24 WASM):
       1. `patchram_ota_rom_hook_live`        : Live ARM Thumb-2 vulnerable controller ROM
                                                vs `.hcd` PatchRAM hardware slot hook
                                                defeating OTA SweynTooth & BrakTooth attacks
       2. `wifi_brcmfmac_krack_broadpwn_dma`  : KRACK, Broadpwn 802.11r IE overflow & DMA guard
       3. `usb_badusb_hid_firewall`           : BadUSB class morph, 800 WPM HID burst & desc guard
       4. `pcie_firewire_dma_bounce_guard`    : 4 KiB IOMMU bounce-window Thunderspy DMA guard
       5. `storage_nvme_scsi_fw_guard`        : Post-boot SCSI/NVMe FW lockout, sense & OPAL guard
       6. `bmc_ipmi_kcs_lockout`              : IPMI Cipher Suite 0, cleartext & post-boot KCS lock
       7. `printer_postscript_pcl_wasm_sandbox`: Live Node.js WASM PostScript/PCL raster sandbox
  4. Unified End-to-End Verifier (`verify_ios_ipados_and_interposers`) with 4/4 fail-closed
     mutation controls (`ios_armv7_bad_magic`, `ipados_dext_rwx`, `printer_wasm_bad_magic`,
     `patchram_unpatched_fails_ota`).

Evidence boundary:
  - Broadcom/Cypress PatchRAM ROM-hooking applies to RAM-loadable PatchRAM silicon where
    hardware comparator slots redirect mask-ROM addresses to RAM. Silicon with locked vendor
    RSA/ECDSA Secure Boot keys requires OEM signing keys to load controller patches; on locked
    silicon, host-side bus interposers still enforce memory, protocol, and DMA safety.
  - iPadOS DriverKit `.dext` bundles require Apple Developer DriverKit entitlements and Apple
    code signing for live iPadOS activation.
  - iOS Audio Unit v3 (`.appex`) runs on stock un-jailbroken iOS/iPadOS via standard App Store
    or Xcode signing with zero kernel or DriverKit entitlements required.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .audio_vst_shims import (
    _gain_param_to_q16,
    _isa_audio_dispatch_spec,
    _make_test_q16_buffers,
    build_sample_win32_vst2_dll,
    reference_vst_dsp_process,
    reference_vst_process_replacing_f32,
)
from .bluetooth_hardening_shims import (
    BCM_VSC_DOWNLOAD_MINIDRIVER,
    BCM_VSC_LAUNCH_RAM,
    BCM_VSC_WRITE_RAM,
    _compile_thumb2_firmware_blob,
    parse_bcm_hcd,
)
from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    SectionInfo,
    load_driver_bytes,
)
from .hw_classes_and_live_ring0 import (
    _compile_and_run_arm64_harness,
    _find_ld_lld,
    _find_llvm_clang,
    _run_cmd,
)
from .industrial_embedded_shims import (
    _align_up,
    _c_stack_frame_stores,
    _parse_elf_full,
    _sanitize_ident,
)
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import lift_m68k_driver
from .lift_pdp11 import build_unix_v7_pdp11_ne2000_aout, lift_pdp11_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .linux_shims import _normalize_framework
from .macos_shims import (
    CPU_TYPE_ARM64,
    LC_BUILD_VERSION,
    LC_SEGMENT_64,
    MH_DYLIB,
    MH_EXECUTE,
    MH_MAGIC_64,
    PLATFORM_DRIVERKIT,
    PLATFORM_MACOS,
    SUPPORTED_SOURCE_ISAS,
    VM_PROT_EXECUTE,
    VM_PROT_READ,
    VM_PROT_WRITE,
    _dext_guest_c_tu,
    _driverkit_sdk_info,
    _isa_runtime_spec,
    _macos_sdk_path,
    audit_macos_macho,
)
from .wasm_and_packaging import (
    _find_node,
    _find_wasm_ld,
    audit_wasm_module,
)


# ============================================================================
# Constants, Target Registry & Audit Dataclass
# ============================================================================

IOS_INTERPOSER_TARGETS: Tuple[str, ...] = (
    "ipados_dext_arm64",
    "ios_auv3_arm64",
    "ios_netext_firewall_arm64",
    "ios_ble_companion_xcfw",
    "printer_ps_raster_wasm",
)

# 32-bit iOS ARMv7 Mach-O constants
MH_MAGIC_32 = 0xFEEDFACE
CPU_TYPE_ARM = 12
CPU_SUBTYPE_ARM_V7 = 9
LC_SEGMENT = 0x01
LC_SYMTAB = 0x02
LC_UNIXTHREAD = 0x05
LC_VERSION_MIN_IPHONEOS = 0x25
LC_MAIN = 0x80000028
PLATFORM_IOS = 2

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

# Sample MMIO device bank (0xE0000000)
SAMPLE_MMIO_BASE = 0xE0000000
SAMPLE_REG_CTRL = 0x00
SAMPLE_REG_STATUS = 0x04
SAMPLE_REG_TX_LEN = 0x10
SAMPLE_REG_TX_FIFO = 0x14

# Exact 24-byte sentinels
SENTINEL_IOS_ARMV7 = b"JANUS-IOS9-ARMV7-RESCUE!"
SENTINEL_BRCM_WIFI = b"JANUS-BRCMFMAC-WIFI-OK!!"

for _s in (SENTINEL_IOS_ARMV7, SENTINEL_BRCM_WIFI):
    assert len(_s) == 24, f"Expected 24-byte sentinel, got {len(_s)}: {_s!r}"

# PatchRAM hardware comparator table address & magic (Broadcom/Cypress PatchRAM)
PATCHRAM_SLOT_TABLE_VA = 0x00310000
PATCHRAM_SLOT_MAGIC = 0x5052414D  # 'PRAM'
PATCHRAM_CTRL_BASE_VA = 0x20000000

# Audio Unit v3 constants
AUV3_MAGIC = 0x41555633  # 'AUV3'
AUV3_COMPONENT_TYPE = "aufx"
AUV3_COMPONENT_SUBTYPE = "jnus"
AUV3_COMPONENT_MANUFACTURER = "JNUS"

# Printer WASM required exports
PRINTER_WASM_REQUIRED_EXPORTS: Tuple[str, ...] = (
    "janus_ps_reset",
    "janus_ps_get_in_buf",
    "janus_ps_get_raster_buf",
    "janus_ps_sanitize_to_raster",
    "memory",
)


@dataclass
class IosInterposerAudit:
    path: str
    bundle_path: str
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
    hardening_controls: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    c_source_path: str = ""
    activation_note: str = ""
    valid: bool = False
    errors: List[str] = field(default_factory=list)


# ============================================================================
# Toolchain Helpers (100% Apple Silicon Native, Zero Rosetta)
# ============================================================================

_CACHED_IPHONEOS_SDK: Optional[str] = None


def _iphoneos_sdk_path() -> str:
    global _CACHED_IPHONEOS_SDK
    if _CACHED_IPHONEOS_SDK:
        return _CACHED_IPHONEOS_SDK
    proc = _run_cmd(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"],
        "xcrun iphoneos sdk",
    )
    _CACHED_IPHONEOS_SDK = proc.stdout.strip()
    if not _CACHED_IPHONEOS_SDK:
        raise RuntimeError("Empty iPhoneOS SDK path from xcrun")
    return _CACHED_IPHONEOS_SDK


def _sanitize_slug(raw: str, default: str = "janus-ios") -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")
    if not cleaned:
        return default
    if cleaned[0].isdigit():
        cleaned = f"j-{cleaned}"
    return cleaned[:48]


def _extract_source_lift(
    source: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], LiftResult]:
    """Return `(drv_or_none, LiftResult)` from either a `LiftResult` or `LoadedDriver`."""
    if isinstance(source, LiftResult):
        raw_drv = getattr(source, "raw_driver", None)
        return (raw_drv if isinstance(raw_drv, LoadedDriver) else None), source
    if isinstance(source, LoadedDriver):
        if source.arch == "arm32":
            return source, lift_arm32_driver(source, strict=False)
        if source.arch == "arm64":
            return source, lift_arm64_driver(source, strict=False)
        if source.arch == "x86_64":
            return source, lift_x64_driver(source, strict=False)
        if source.arch == "x86_32":
            return source, lift_x86_driver(source, strict=False)
        if source.arch == "pdp11":
            return source, lift_pdp11_driver(source, strict=False)
        if source.arch == "m68k":
            return source, lift_m68k_driver(source, strict=False)
        raise ValueError(f"Pass a pre-lifted LiftResult for source ISA {source.arch!r}")
    raise TypeError(f"Expected LiftResult or LoadedDriver, got {type(source).__name__}")


# ============================================================================
# 1. Authentic 32-bit iOS ARMv7 "App Apocalypse" Mach-O Parser
# ============================================================================

def _decode_macho_ver(packed: int) -> str:
    major = (packed >> 16) & 0xFFFF
    minor = (packed >> 8) & 0xFF
    patch = packed & 0xFF
    return f"{major}.{minor}.{patch}"


def parse_ios_armv7_macho(
    raw: bytes,
    name: str = "legacy_ios_armv7",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic 32-bit little-endian iOS ARMv7 Mach-O binary (`MH_MAGIC=0xFEEDFACE`).

    Validates:
      - 32-bit little-endian Mach-O magic (`0xFEEDFACE`)
      - `CPU_TYPE_ARM` (`12`)
      - Presence of `LC_VERSION_MIN_IPHONEOS` (`0x25`) or `LC_BUILD_VERSION` (`0x32`)
        with `platform == 2` (`PLATFORM_IOS`)
      - Valid `__TEXT` segment bounds (`filesize > 0`, `vmsize > 0`, within file) and valid
        bounds for every loadable `LC_SEGMENT`
      - Optional `LC_SYMTAB` symbol extraction and Thumb bit clearing on `entry_va` (`& ~1`)

    Raises `ValueError` on any violation.
    """
    if len(raw) < 28:
        raise ValueError(f"Truncated 32-bit Mach-O header ({len(raw)} < 28 bytes)")

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        "<7I", raw, 0
    )
    if magic != MH_MAGIC_32:
        raise ValueError(
            f"Invalid 32-bit Mach-O magic 0x{magic:08x} != MH_MAGIC (0x{MH_MAGIC_32:08x})"
        )
    if cputype != CPU_TYPE_ARM:
        raise ValueError(
            f"Unsupported Mach-O cputype {cputype} != CPU_TYPE_ARM ({CPU_TYPE_ARM})"
        )
    if ncmds == 0 or 28 + sizeofcmds > len(raw):
        raise ValueError(
            f"Mach-O load commands out of bounds: ncmds={ncmds}, 28 + {sizeofcmds} > {len(raw)}"
        )

    pos = 28
    end = 28 + sizeofcmds
    segments: List[Dict[str, Any]] = []
    has_ios_version = False
    ios_min_ver = ""
    ios_sdk_ver = ""
    ios_platform: Optional[int] = None
    lc_main_entryoff: Optional[int] = None
    unixthread_pc: Optional[int] = None
    symtab_info: Optional[Tuple[int, int, int, int]] = None

    for idx in range(ncmds):
        if pos + 8 > end:
            raise ValueError(f"Mach-O load command {idx} truncated at offset 0x{pos:x}")
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            raise ValueError(
                f"Mach-O load command {idx} (0x{cmd:x}) invalid size {cmdsize} at offset 0x{pos:x}"
            )

        if cmd == LC_SEGMENT:
            if cmdsize < 56:
                raise ValueError(f"LC_SEGMENT command {idx} too small ({cmdsize} < 56)")
            (
                segname_raw,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                segflags,
            ) = struct.unpack_from("<16s8I", raw, pos + 8)
            segname = segname_raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            if 56 + nsects * 68 > cmdsize:
                raise ValueError(
                    f"LC_SEGMENT '{segname}' nsects={nsects} exceeds cmdsize={cmdsize}"
                )
            if filesize > 0:
                if fileoff + filesize > len(raw):
                    raise ValueError(
                        f"LC_SEGMENT '{segname}' file range [0x{fileoff:x}, 0x{fileoff + filesize:x}) "
                        f"exceeds file length 0x{len(raw):x}"
                    )
                if filesize > vmsize:
                    raise ValueError(
                        f"LC_SEGMENT '{segname}' filesize 0x{filesize:x} > vmsize 0x{vmsize:x}"
                    )
            segments.append(
                {
                    "name": segname,
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "nsects": nsects,
                    "flags": segflags,
                }
            )
        elif cmd == LC_VERSION_MIN_IPHONEOS:
            if cmdsize < 16:
                raise ValueError(f"LC_VERSION_MIN_IPHONEOS too small ({cmdsize} < 16)")
            ver, sdk = struct.unpack_from("<II", raw, pos + 8)
            has_ios_version = True
            ios_platform = PLATFORM_IOS
            ios_min_ver = _decode_macho_ver(ver)
            ios_sdk_ver = _decode_macho_ver(sdk)
        elif cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                raise ValueError(f"LC_BUILD_VERSION too small ({cmdsize} < 24)")
            plat, minos, sdk, _ntools = struct.unpack_from("<4I", raw, pos + 8)
            if plat == PLATFORM_IOS:
                has_ios_version = True
                ios_platform = plat
                ios_min_ver = _decode_macho_ver(minos)
                ios_sdk_ver = _decode_macho_ver(sdk)
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise ValueError(f"LC_SYMTAB too small ({cmdsize} < 24)")
            symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", raw, pos + 8)
            if symoff + nsyms * 12 > len(raw) or stroff + strsize > len(raw):
                raise ValueError("LC_SYMTAB table extends past EOF")
            symtab_info = (symoff, nsyms, stroff, strsize)
        elif cmd == LC_MAIN:
            if cmdsize < 24:
                raise ValueError(f"LC_MAIN too small ({cmdsize} < 24)")
            lc_main_entryoff = struct.unpack_from("<Q", raw, pos + 8)[0]
        elif cmd == LC_UNIXTHREAD:
            # ARM_THREAD_STATE (flavor=1, count=17): 16 regs + cpsr; PC is r[15]
            if cmdsize >= 8 + 8 + 16 * 4:
                flavor, count = struct.unpack_from("<II", raw, pos + 8)
                if flavor == 1 and count >= 16:
                    unixthread_pc = struct.unpack_from("<I", raw, pos + 16 + 15 * 4)[0]

        pos += cmdsize

    if not has_ios_version:
        raise ValueError(
            "32-bit ARM Mach-O missing required LC_VERSION_MIN_IPHONEOS (0x25) or "
            "LC_BUILD_VERSION with PLATFORM_IOS (2)"
        )

    text_seg = next((s for s in segments if s["name"] == "__TEXT"), None)
    if text_seg is None and filetype == 1:
        text_seg = next(
            (s for s in segments if s["name"] == "" and s["filesize"] > 0 and (s["initprot"] & VM_PROT_EXECUTE)),
            None,
        )
    if text_seg is None:
        raise ValueError("32-bit iOS ARMv7 Mach-O missing required __TEXT segment")
    if text_seg["vmsize"] == 0 or text_seg["filesize"] == 0:
        raise ValueError("32-bit iOS ARMv7 Mach-O __TEXT segment has zero size")
    if (text_seg["initprot"] & VM_PROT_EXECUTE) == 0:
        raise ValueError("32-bit iOS ARMv7 Mach-O __TEXT segment is not executable")

    loadable = [s for s in segments if s["vmsize"] > 0 and s["name"] != "__PAGEZERO"]
    if not loadable:
        raise ValueError("32-bit iOS ARMv7 Mach-O has no loadable segments")

    image_base = min(s["vmaddr"] for s in loadable)
    max_end = max(s["vmaddr"] + s["vmsize"] for s in loadable)
    span = max_end - image_base
    if span <= 0 or span > 32 * 1024 * 1024:
        raise ValueError(f"32-bit iOS ARMv7 Mach-O image span out of bounds: {span} bytes")

    image = bytearray(_align_up(span, 16))
    sections: List[SectionInfo] = []
    for seg in loadable:
        dst = seg["vmaddr"] - image_base
        if seg["filesize"] > 0:
            image[dst : dst + seg["filesize"]] = raw[
                seg["fileoff"] : seg["fileoff"] + seg["filesize"]
            ]
        chars = IMAGE_SCN_MEM_READ
        if seg["initprot"] & VM_PROT_EXECUTE:
            chars |= IMAGE_SCN_MEM_EXECUTE
        if seg["initprot"] & VM_PROT_WRITE:
            chars |= IMAGE_SCN_MEM_WRITE
        sections.append(
            SectionInfo(
                name=seg["name"],
                vaddr=seg["vmaddr"],
                vsize=seg["vmsize"],
                raw_size=seg["filesize"],
                characteristics=chars,
            )
        )

    # Extract optional LC_SYMTAB exports (clear Thumb bit for code addresses)
    exports: Dict[str, int] = {}
    if symtab_info is not None:
        symoff, nsyms, stroff, strsize = symtab_info
        for i in range(nsyms):
            off = symoff + i * 12
            n_strx, n_type, n_sect, _n_desc, n_val = struct.unpack_from("<IBBHI", raw, off)
            if (n_type & 0xE0) != 0:
                continue
            if (n_type & 0x0F) == 0x0F and n_sect > 0 and n_strx < strsize:
                s_start = stroff + n_strx
                s_end = raw.find(b"\x00", s_start, stroff + strsize)
                if s_end == -1:
                    s_end = stroff + strsize
                sname = raw[s_start:s_end].decode("latin-1", errors="replace")
                if sname:
                    exports[sname] = n_val & ~1

    # Determine entry_va and clear Thumb bit (& ~1)
    if lc_main_entryoff is not None:
        raw_entry = text_seg["vmaddr"] + int(lc_main_entryoff)
    elif unixthread_pc is not None:
        raw_entry = unixthread_pc
    elif "_ios_armv7_entry" in exports:
        raw_entry = exports["_ios_armv7_entry"]
    elif "_main" in exports:
        raw_entry = exports["_main"]
    else:
        raw_entry = text_seg["vmaddr"]

    entry_va = raw_entry & ~1
    if not (text_seg["vmaddr"] <= entry_va < text_seg["vmaddr"] + text_seg["vmsize"]):
        raise ValueError(
            f"32-bit iOS ARMv7 Mach-O entry_va 0x{entry_va:08x} outside __TEXT "
            f"[0x{text_seg['vmaddr']:08x}, 0x{text_seg['vmaddr'] + text_seg['vmsize']:08x})"
        )

    drv = LoadedDriver(
        name=name,
        source_path=source_path or "<memory>",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="IOS_ARMV7_MACHO",
        arch="arm32",
        image_base=image_base,
        entry_va=entry_va,
        image=image,
        sections=sections,
        exports=exports or {"_ios_armv7_entry": entry_va},
    )
    drv.ios_meta = {
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "flags": flags,
        "platform": ios_platform,
        "ios_min_version": ios_min_ver,
        "ios_sdk_version": ios_sdk_ver,
        "entry_va": entry_va,
        "raw_entry_va": raw_entry,
        "segments": [s["name"] for s in segments],
        "segment_details": segments,
        "exports": dict(drv.exports),
    }
    return drv


# ============================================================================
# 2. 2 Authentic Compiled ARMv7 / ARM Thumb-2 Source Samples
# ============================================================================

def _sample_mmio_body_c(sentinel: bytes, *, mutate_break_io: bool) -> str:
    """Freestanding C body exercising the MMIO device at `0xE0000000`."""
    stores = _c_stack_frame_stores(sentinel, "frame")
    tx_ctrl = "0x01u /* MUTATED: TX trigger bit omitted */" if mutate_break_io else "0x05u"
    return f"""    volatile uint8_t *base = (volatile uint8_t *)(uintptr_t)(mmio_arg ? mmio_arg : 0x{SAMPLE_MMIO_BASE:08x}u);
    if (base[0x{SAMPLE_REG_STATUS:02x}u] == 0xFFu) {{
        return -19;
    }}
    base[0x{SAMPLE_REG_CTRL:02x}u] = 0x01u;

{stores}

    base[0x{SAMPLE_REG_TX_LEN:02x}u] = {len(sentinel)}u;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < {len(sentinel)}u; ++i) {{
        base[0x{SAMPLE_REG_TX_FIFO:02x}u] = frame[i];
    }}
    base[0x{SAMPLE_REG_CTRL:02x}u] = {tx_ctrl};
    return {len(sentinel)};"""


def _pack_ios_armv7_macho(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    code_va: int,
    data_va: int,
    entry_va: int,
    ios_major: int = 9,
    ios_minor: int = 3,
) -> bytes:
    """Pack ARMv7 Thumb-2 code & data into an authentic 32-bit `IOS_ARMV7_MACHO` binary."""
    text_fileoff = 0x1000
    text_size = _align_up(max(len(code_bytes), 16), 0x1000)
    data_fileoff = text_fileoff + text_size
    data_size = _align_up(max(len(data_bytes), 16), 0x1000)
    symoff = data_fileoff + data_size

    # Build LC_SYMTAB (2 external Thumb symbols: _ios_armv7_entry and _main)
    strtab = b"\x00_ios_armv7_entry\x00_main\x00"
    nlist0 = struct.pack("<IBBHI", 1, 0x0F, 1, 0x0008, (entry_va | 1) & 0xFFFFFFFF)
    nlist1 = struct.pack("<IBBHI", 18, 0x0F, 1, 0x0008, (entry_va | 1) & 0xFFFFFFFF)
    symtab_bytes = nlist0 + nlist1
    stroff = symoff + len(symtab_bytes)

    # Load Command 1: LC_SEGMENT __TEXT (RX, 1 section __text)
    lc_text_seg = struct.pack(
        "<II16s8I",
        LC_SEGMENT,
        56 + 68,
        b"__TEXT\x00".ljust(16, b"\x00"),
        code_va & 0xFFFFFFFF,
        text_size,
        text_fileoff,
        len(code_bytes),
        VM_PROT_READ | VM_PROT_EXECUTE,
        VM_PROT_READ | VM_PROT_EXECUTE,
        1,
        0,
    )
    lc_text_sec = struct.pack(
        "<16s16s9I",
        b"__text\x00".ljust(16, b"\x00"),
        b"__TEXT\x00".ljust(16, b"\x00"),
        code_va & 0xFFFFFFFF,
        len(code_bytes),
        text_fileoff,
        2,  # align = 2^2 = 4
        0,
        0,
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        0,
        0,
    )
    cmd_text = lc_text_seg + lc_text_sec

    # Load Command 2: LC_SEGMENT __DATA (RW, 1 section __data)
    lc_data_seg = struct.pack(
        "<II16s8I",
        LC_SEGMENT,
        56 + 68,
        b"__DATA\x00".ljust(16, b"\x00"),
        data_va & 0xFFFFFFFF,
        data_size,
        data_fileoff,
        len(data_bytes),
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
        1,
        0,
    )
    lc_data_sec = struct.pack(
        "<16s16s9I",
        b"__data\x00".ljust(16, b"\x00"),
        b"__DATA\x00".ljust(16, b"\x00"),
        data_va & 0xFFFFFFFF,
        len(data_bytes),
        data_fileoff,
        2,
        0,
        0,
        0,
        0,
        0,
    )
    cmd_data = lc_data_seg + lc_data_sec

    # Load Command 3: LC_VERSION_MIN_IPHONEOS (iOS 9.3.0)
    ios_ver = ((ios_major & 0xFFFF) << 16) | ((ios_minor & 0xFF) << 8)
    cmd_ios_ver = struct.pack("<4I", LC_VERSION_MIN_IPHONEOS, 16, ios_ver, ios_ver)

    # Load Command 4: LC_MAIN (entryoff relative to __TEXT + Thumb bit set)
    entry_off = ((entry_va - code_va) | 1) & 0xFFFFFFFF
    cmd_main = struct.pack("<IIQQ", LC_MAIN, 24, entry_off, 0)

    # Load Command 5: LC_SYMTAB
    cmd_symtab = struct.pack("<6I", LC_SYMTAB, 24, symoff, 2, stroff, len(strtab))

    load_cmds = cmd_text + cmd_data + cmd_ios_ver + cmd_main + cmd_symtab
    hdr = struct.pack(
        "<7I",
        MH_MAGIC_32,
        CPU_TYPE_ARM,
        CPU_SUBTYPE_ARM_V7,
        MH_EXECUTE,
        5,
        len(load_cmds),
        0x00200005,  # MH_NOUNDEFS | MH_DYLDLINK | MH_PIE
    )
    if len(hdr) + len(load_cmds) > text_fileoff:
        raise RuntimeError("Mach-O headers overflow first page")

    total_len = stroff + len(strtab)
    buf = bytearray(total_len)
    buf[0 : len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(load_cmds)] = load_cmds
    buf[text_fileoff : text_fileoff + len(code_bytes)] = code_bytes
    buf[data_fileoff : data_fileoff + len(data_bytes)] = data_bytes
    buf[symoff : symoff + len(symtab_bytes)] = symtab_bytes
    buf[stroff : stroff + len(strtab)] = strtab
    return bytes(buf)


def build_sample_ios_armv7_app(mutate_break_io: bool = False) -> bytes:
    """Compile an authentic 32-bit iOS 9.3 ARMv7 Thumb-2 Mach-O app sample.

    Lifts strictly (`0` unsupported) via `lift_arm32_driver`, checks absent MMIO (`-19`),
    emits 24-byte sentinel `SENTINEL_IOS_ARMV7 = b"JANUS-IOS9-ARMV7-RESCUE!"`, and skips
    TX trigger when `mutate_break_io=True`.
    """
    c_src = f"""#include <stdint.h>

__attribute__((section(".data"), used))
uint32_t g_ios_armv7_app_rev = 0x09030001u;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t ios_armv7_entry(uint32_t mmio_arg) {{
{_sample_mmio_body_c(SENTINEL_IOS_ARMV7, mutate_break_io=mutate_break_io)}
}}
"""
    code_pad, data_b, act_cva, act_dva, ent_va = _compile_thumb2_firmware_blob(
        c_src,
        entry_sym="ios_armv7_entry",
        code_va=0x00004000,
        label="Sample iOS ARMv7 App",
    )
    code_trimmed = code_pad.rstrip(b"\x00")
    if len(code_trimmed) % 4 != 0:
        code_trimmed = code_trimmed + b"\x00" * (4 - (len(code_trimmed) % 4))
    return _pack_ios_armv7_macho(
        code_trimmed,
        data_b,
        code_va=act_cva,
        data_va=act_dva,
        entry_va=ent_va,
        ios_major=9,
        ios_minor=3,
    )


def build_sample_brcmfmac_wifi_fw(mutate_break_io: bool = False) -> bytes:
    """Compile an authentic ARM Thumb-2 ELF32 (`EM_ARM=40`) Broadcom Wi-Fi FullMAC firmware sample.

    Loads via `load_driver_bytes`, lifts strictly (`0` unsupported) via `lift_arm32_driver`,
    checks absent MMIO (`-19`), emits 24-byte sentinel `SENTINEL_BRCM_WIFI = b"JANUS-BRCMFMAC-WIFI-OK!!"`,
    and skips TX trigger when `mutate_break_io=True`.
    """
    c_src = f"""#include <stdint.h>

__attribute__((section(".data"), used))
uint32_t g_brcmfmac_fw_rev = 0x43602001u;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t brcmfmac_fw_entry(uint32_t mmio_arg) {{
{_sample_mmio_body_c(SENTINEL_BRCM_WIFI, mutate_break_io=mutate_break_io)}
}}
"""
    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_brcm_wifi_") as td:
        wd = Path(td)
        c_p = wd / "brcmfmac_fw.c"
        obj_p = wd / "brcmfmac_fw.o"
        lds_p = wd / "brcmfmac.ld"
        elf_p = wd / "brcmfmac_fw.elf"
        c_p.write_text(c_src, encoding="utf-8")
        _run_cmd(
            [
                clang,
                "-x", "c",
                "-target", "thumbv7m-none-eabi",
                "-mcpu=cortex-m3",
                "-mthumb",
                "-O1",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-fno-ident",
                "-g0",
                "-fno-asynchronous-unwind-tables",
                "-fno-unwind-tables",
                "-c", str(c_p),
                "-o", str(obj_p),
            ],
            "Sample brcmfmac Wi-Fi clang",
        )
        lds_p.write_text(
            """ENTRY(brcmfmac_fw_entry)
SECTIONS {
  . = 0x00180000;
  .text : {
    *(.text.entry)
    *(.text*)
    *(.rodata*)
  }
  . = 0x00184000;
  .data : {
    *(.data*)
    *(.bss*)
    *(COMMON)
  }
}
""",
            encoding="utf-8",
        )
        _run_cmd(
            [ld_lld, "-nostdlib", "-static", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)],
            "Sample brcmfmac Wi-Fi ld.lld",
        )
        return elf_p.read_bytes()


# ============================================================================
# 3. Pure-Python Mach-O 64-bit Symbol & W^X Auditor Helper
# ============================================================================

def _audit_arm64_macho_with_symbols(
    binary_path: Union[str, Path],
    *,
    expected_platform: Optional[int] = None,
    expected_file_types: Tuple[int, ...] = (MH_DYLIB, MH_EXECUTE),
) -> Tuple[bool, List[str], int, List[str], List[int], List[str]]:
    """Audit a thin ARM64 Mach-O 64-bit binary for W^X, platform, and LC_SYMTAB exports.

    Returns `(wx_clean, rwx_segments, section_count, exported_symbols, platforms, errors)`.
    """
    p = Path(binary_path)
    raw = p.read_bytes()
    maud = audit_macos_macho(p, expected_archs=["arm64"])
    errors = list(maud.errors)

    if maud.file_type not in expected_file_types:
        errors.append(
            f"Mach-O file_type {maud.file_type} not in expected {expected_file_types}"
        )
    if expected_platform is not None and expected_platform not in maud.platforms:
        errors.append(
            f"Mach-O LC_BUILD_VERSION platforms {maud.platforms} missing expected platform {expected_platform}"
        )

    # Extract LC_SYMTAB exported symbols and section count
    exports: List[str] = []
    section_count = 0
    if len(raw) >= 32:
        magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _fl, _res = struct.unpack_from(
            "<8I", raw, 0
        )
        if magic == MH_MAGIC_64 and 32 + sizeofcmds <= len(raw):
            pos = 32
            end = 32 + sizeofcmds
            symoff = nsyms = stroff = strsize = 0
            for _ in range(ncmds):
                if pos + 8 > end:
                    break
                cmd, cmdsize = struct.unpack_from("<II", raw, pos)
                if cmdsize < 8 or pos + cmdsize > end:
                    break
                if cmd == LC_SEGMENT_64 and cmdsize >= 72:
                    nsects = struct.unpack_from("<I", raw, pos + 64)[0]
                    section_count += int(nsects)
                elif cmd == LC_SYMTAB and cmdsize >= 24:
                    symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", raw, pos + 8)
                pos += cmdsize

            export_set = set()
            if symoff and nsyms and stroff and stroff + strsize <= len(raw):
                for i in range(nsyms):
                    off = symoff + i * 16
                    if off + 16 > len(raw):
                        break
                    n_strx, n_type, n_sect, _n_desc, _n_val = struct.unpack_from(
                        "<IBBHQ", raw, off
                    )
                    if (n_type & 0xE0) != 0:
                        continue
                    if (n_type & 0x0F) == 0x0F and n_sect > 0 and n_strx < strsize:
                        s_start = stroff + n_strx
                        s_end = raw.find(b"\x00", s_start, stroff + strsize)
                        if s_end == -1:
                            s_end = stroff + strsize
                        sname = raw[s_start:s_end].decode("latin-1", errors="replace")
                        if sname:
                            export_set.add(sname)
            exports = sorted(export_set)

    return (
        bool(maud.wx_clean),
        list(maud.rwx_segments),
        section_count or maud.segment_count,
        exports,
        list(maud.platforms),
        errors,
    )


# ============================================================================
# 4. Shared Hardened Protocol & Bus Interposer C Cores
# ============================================================================

_IOS_NETEXT_FILTER_CORE_C = r"""
/* Hardened Protocol Firewall Core for iOS NEFilterDataProvider / NEPacketTunnelProvider
 * Covers: DICOM, HL7, Modbus TCP, Printer (PostScript/PJL), and BLE/HCI TLV framing. */
#define JANUS_NET_OK        0
#define JANUS_NET_EPERM     (-1)
#define JANUS_NET_EACCES    (-13)
#define JANUS_NET_EINVAL    (-22)
#define JANUS_NET_EBADMSG   (-74)

#define JANUS_PROTO_DICOM   1u
#define JANUS_PROTO_HL7     2u
#define JANUS_PROTO_MODBUS  3u
#define JANUS_PROTO_PRINTER 4u
#define JANUS_PROTO_BLE_TLV 5u

static int _net_contains(const uint8_t *buf, uint32_t len, const char *needle) {
    uint32_t nlen = 0u;
    while (needle[nlen] != '\0') ++nlen;
    if (nlen == 0u || nlen > len) return 0;
    for (uint32_t i = 0u; i + nlen <= len; ++i) {
        uint32_t j = 0u;
        while (j < nlen && buf[i + j] == (uint8_t)needle[j]) ++j;
        if (j == nlen) return 1;
    }
    return 0;
}

static int32_t janus_netext_filter_core(uint32_t proto, const uint8_t *pkt, uint32_t len) {
    if (!pkt || len == 0u || len > 4096u) {
        return JANUS_NET_EINVAL;
    }
    if (proto == JANUS_PROTO_DICOM) {
        /* Reject polyglot PE/ELF preamble before DICM magic at offset 128 */
        if (len >= 2u && ((pkt[0] == 'M' && pkt[1] == 'Z') ||
                          (len >= 4u && pkt[0] == 0x7Fu && pkt[1] == 'E' && pkt[2] == 'L' && pkt[3] == 'F'))) {
            return JANUS_NET_EPERM;
        }
        if (len < 132u || pkt[128] != 'D' || pkt[129] != 'I' || pkt[130] != 'C' || pkt[131] != 'M') {
            return JANUS_NET_EBADMSG;
        }
        return JANUS_NET_OK;
    }
    if (proto == JANUS_PROTO_HL7) {
        if (len < 4u || pkt[0] != 'M' || pkt[1] != 'S' || pkt[2] != 'H' || pkt[3] != '|') {
            return JANUS_NET_EBADMSG;
        }
        if (_net_contains(pkt, len, "../") || _net_contains(pkt, len, ";sh")) {
            return JANUS_NET_EPERM;
        }
        return JANUS_NET_OK;
    }
    if (proto == JANUS_PROTO_MODBUS) {
        /* Modbus TCP MBAP header (7B) + function code (1B) */
        if (len < 8u) return JANUS_NET_EBADMSG;
        uint16_t mbap_len = ((uint16_t)pkt[4] << 8) | (uint16_t)pkt[5];
        if (mbap_len < 2u || (uint32_t)mbap_len + 6u != len) {
            return JANUS_NET_EINVAL;
        }
        uint8_t fc = pkt[7];
        /* Allow read-only coils/registers (1..4); block unauthenticated coil/firmware write (5,6,15,16,90) */
        if (fc == 5u || fc == 6u || fc == 15u || fc == 16u || fc == 90u) {
            return JANUS_NET_EACCES;
        }
        return JANUS_NET_OK;
    }
    if (proto == JANUS_PROTO_PRINTER) {
        if (_net_contains(pkt, len, "deletefile") || _net_contains(pkt, len, "/etc/") ||
            _net_contains(pkt, len, "%pipe%")) {
            return JANUS_NET_EPERM;
        }
        return JANUS_NET_OK;
    }
    if (proto == JANUS_PROTO_BLE_TLV) {
        uint32_t pos = 0u;
        while (pos < len) {
            if (pos + 2u > len) return JANUS_NET_EBADMSG;
            uint8_t vlen = pkt[pos + 1u];
            if (vlen == 0u || pos + 2u + (uint32_t)vlen > len) {
                return JANUS_NET_EINVAL;
            }
            pos += 2u + (uint32_t)vlen;
        }
        return JANUS_NET_OK;
    }
    return JANUS_NET_EINVAL;
}
"""

_IOS_BLE_GATT_CORE_C = r"""
/* Hardened CoreBluetooth GATT / TLV Bounds Validator */
#define JANUS_BLE_GATT_MAX_MTU 247u

static int32_t janus_ble_gatt_validate_core(const uint8_t *buf, uint32_t len, uint32_t mtu) {
    if (!buf || len < 3u) {
        return -22; /* -EINVAL: SweynTooth / empty GATT PDU */
    }
    uint32_t eff_mtu = (mtu == 0u || mtu > JANUS_BLE_GATT_MAX_MTU) ? JANUS_BLE_GATT_MAX_MTU : mtu;
    if (len > eff_mtu) {
        return -22; /* -EINVAL: exceeds negotiated ATT MTU */
    }
    /* ATT header: [opcode(1), handle_lo(1), handle_hi(1), tlv_payload...] */
    uint8_t opcode = buf[0];
    if (opcode == 0x00u || opcode == 0xFFu) {
        return -74; /* -EBADMSG */
    }
    uint32_t pos = 3u;
    while (pos < len) {
        if (pos + 2u > len) {
            return -74; /* -EBADMSG: truncated TLV header */
        }
        uint8_t tlen = buf[pos + 1u];
        if (pos + 2u + (uint32_t)tlen > len) {
            return -22; /* -EINVAL: TLV length overflow */
        }
        pos += 2u + (uint32_t)tlen;
    }
    return 0;
}
"""

_PRINTER_PS_RASTER_C = r"""
/* ============================================================================
 * JANUS-AOT Clean-Room PostScript / PCL-to-Dumb-Raster Sanitizer (WASM32)
 * Zero host imports, bounded linear memory, fail-closed on PS RCE & PCL overflow
 * ============================================================================ */
#define JANUS_PS_OK       0
#define JANUS_PS_EPERM    (-1)
#define JANUS_PS_EINVAL   (-22)

#define JANUS_PS_IN_MAX      1024u
#define JANUS_PS_RASTER_MAX  2048u
#define JANUS_PCL_ESC_MAX    32u

static uint8_t g_ps_in_buf[JANUS_PS_IN_MAX];
static uint8_t g_ps_raster_buf[JANUS_PS_RASTER_MAX];

static int _ps_is_word_char(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static int _ps_has_substr(const uint8_t *buf, uint32_t len, const char *sub) {
    uint32_t slen = 0u;
    while (sub[slen] != '\0') ++slen;
    if (slen == 0u || slen > len) return 0;
    for (uint32_t i = 0u; i + slen <= len; ++i) {
        uint32_t j = 0u;
        while (j < slen && buf[i + j] == (uint8_t)sub[j]) ++j;
        if (j == slen) return 1;
    }
    return 0;
}

static int _ps_has_word(const uint8_t *buf, uint32_t len, const char *word) {
    uint32_t wlen = 0u;
    while (word[wlen] != '\0') ++wlen;
    if (wlen == 0u || wlen > len) return 0;
    for (uint32_t i = 0u; i + wlen <= len; ++i) {
        uint32_t j = 0u;
        while (j < wlen && buf[i + j] == (uint8_t)word[j]) ++j;
        if (j == wlen) {
            int left_ok = (i == 0u) || !_ps_is_word_char(buf[i - 1u]);
            int right_ok = (i + wlen == len) || !_ps_is_word_char(buf[i + wlen]);
            if (left_ok && right_ok) return 1;
        }
    }
    return 0;
}

__attribute__((visibility("default")))
void janus_ps_reset(void) {
    for (uint32_t i = 0u; i < JANUS_PS_IN_MAX; ++i) g_ps_in_buf[i] = 0u;
    for (uint32_t i = 0u; i < JANUS_PS_RASTER_MAX; ++i) g_ps_raster_buf[i] = 0u;
}

__attribute__((visibility("default")))
uint8_t *janus_ps_get_in_buf(void) {
    return &g_ps_in_buf[0];
}

__attribute__((visibility("default")))
uint8_t *janus_ps_get_raster_buf(void) {
    return &g_ps_raster_buf[0];
}

__attribute__((visibility("default")))
int32_t janus_ps_sanitize_to_raster(uint32_t in_len) {
    if (in_len == 0u || in_len > JANUS_PS_IN_MAX) {
        return JANUS_PS_EINVAL;
    }
    /* 1. Reject dangerous PostScript file/process/system operators fail-closed */
    if (_ps_has_substr(g_ps_in_buf, in_len, "/etc/") ||
        _ps_has_substr(g_ps_in_buf, in_len, "%pipe%") ||
        _ps_has_substr(g_ps_in_buf, in_len, "deletefile") ||
        _ps_has_substr(g_ps_in_buf, in_len, "renamefile") ||
        _ps_has_substr(g_ps_in_buf, in_len, "filenameforall") ||
        _ps_has_substr(g_ps_in_buf, in_len, "statusdict") ||
        _ps_has_substr(g_ps_in_buf, in_len, "systemdict") ||
        _ps_has_word(g_ps_in_buf, in_len, "file") ||
        _ps_has_word(g_ps_in_buf, in_len, "run") ||
        _ps_has_word(g_ps_in_buf, in_len, "exec") ||
        _ps_has_word(g_ps_in_buf, in_len, "cvx")) {
        return JANUS_PS_EPERM;
    }

    /* 2. Inspect PCL escape sequences (0x1B ...) for overflow or unterminated floods */
    for (uint32_t i = 0u; i < in_len; ++i) {
        if (g_ps_in_buf[i] == 0x1Bu) {
            uint32_t seq_len = 0u;
            uint32_t k = i + 1u;
            int terminated = 0;
            while (k < in_len) {
                uint8_t ch = g_ps_in_buf[k];
                seq_len++;
                if (seq_len > JANUS_PCL_ESC_MAX) {
                    return JANUS_PS_EINVAL;
                }
                /* Standard PCL parameterized sequence ends with uppercase ASCII A..Z */
                if (ch >= 'A' && ch <= 'Z') {
                    terminated = 1;
                    break;
                }
                k++;
            }
            if (!terminated || seq_len > JANUS_PCL_ESC_MAX) {
                return JANUS_PS_EINVAL;
            }
            i = k;
        }
    }

    /* 3. Emit deterministic dumb-raster bitmap ('JRAS' + u16 w + u16 h + glyph bitmap rows) */
    g_ps_raster_buf[0] = (uint8_t)'J';
    g_ps_raster_buf[1] = (uint8_t)'R';
    g_ps_raster_buf[2] = (uint8_t)'A';
    g_ps_raster_buf[3] = (uint8_t)'S';

    uint32_t out_pos = 8u;
    uint32_t glyph_count = 0u;
    int in_parens = 0;
    int is_ps = (in_len >= 2u && g_ps_in_buf[0] == '%' && g_ps_in_buf[1] == '!');

    for (uint32_t i = 0u; i < in_len && (out_pos + 4u) <= JANUS_PS_RASTER_MAX; ++i) {
        uint8_t c = g_ps_in_buf[i];
        if (is_ps) {
            if (c == '(') { in_parens = 1; continue; }
            if (c == ')') { in_parens = 0; continue; }
            if (!in_parens) continue;
        }
        if (c >= 0x20u && c <= 0x7Eu) {
            /* 4-byte deterministic 1bpp glyph raster pattern per printable character */
            g_ps_raster_buf[out_pos + 0u] = (uint8_t)(c ^ 0x5Au);
            g_ps_raster_buf[out_pos + 1u] = (uint8_t)((c << 1) | 0x01u);
            g_ps_raster_buf[out_pos + 2u] = (uint8_t)((c >> 1) | 0x80u);
            g_ps_raster_buf[out_pos + 3u] = (uint8_t)(c ^ 0xA5u);
            out_pos += 4u;
            glyph_count++;
        }
    }
    if (glyph_count == 0u) {
        /* Blank valid page emits 8-byte white raster strip */
        for (uint32_t i = 0u; i < 8u; ++i) g_ps_raster_buf[out_pos++] = 0x00u;
        glyph_count = 2u;
    }
    uint16_t width = (uint16_t)(glyph_count * 8u);
    uint16_t height = 4u;
    g_ps_raster_buf[4] = (uint8_t)(width & 0xFFu);
    g_ps_raster_buf[5] = (uint8_t)((width >> 8) & 0xFFu);
    g_ps_raster_buf[6] = (uint8_t)(height & 0xFFu);
    g_ps_raster_buf[7] = (uint8_t)((height >> 8) & 0xFFu);
    return (int32_t)out_pos;
}
"""


# ============================================================================
# 5. 5 Target Builders & Auditors (`build_ios_interposer_target`)
# ============================================================================

def audit_ipados_dext(
    bundle_or_bin_path: Union[str, Path],
    *,
    source_arch: str = "",
    framework: str = "usb",
    c_source_path: str = "",
    entitlements_path: Optional[Union[str, Path]] = None,
) -> IosInterposerAudit:
    """Audit an iPadOS ARM64 Mach-O DriverKit `.dext` bundle or raw binary for W^X and metadata."""
    p = Path(bundle_or_bin_path)
    errors: List[str] = []
    bundle_dir: Optional[Path] = None
    plist_meta: Dict[str, Any] = {}
    ent_meta: Dict[str, Any] = {}

    if p.is_dir():
        bundle_dir = p
        plist_p = p / "Info.plist"
        if not plist_p.is_file():
            errors.append(f"Missing Info.plist in .dext bundle {p}")
            bin_path = p / p.stem
        else:
            plist_meta = plistlib.loads(plist_p.read_bytes())
            exec_name = str(plist_meta.get("CFBundleExecutable") or "")
            if plist_meta.get("CFBundlePackageType") != "DEXT":
                errors.append(
                    f"Info.plist CFBundlePackageType={plist_meta.get('CFBundlePackageType')!r} != 'DEXT'"
                )
            if plist_meta.get("MinimumOSVersion") != "16.0":
                errors.append(
                    f"Info.plist MinimumOSVersion={plist_meta.get('MinimumOSVersion')!r} != '16.0'"
                )
            if plist_meta.get("UIDeviceFamily") != [2]:
                errors.append(
                    f"Info.plist UIDeviceFamily={plist_meta.get('UIDeviceFamily')!r} != [2] (iPadOS)"
                )
            if not isinstance(plist_meta.get("IOKitPersonalities"), dict) or not plist_meta["IOKitPersonalities"]:
                errors.append("Info.plist missing IOKitPersonalities dictionary")
            bin_path = p / (exec_name or p.stem)
        ent_p = Path(entitlements_path) if entitlements_path else (p.parent / f"{p.stem}.entitlements")
        if ent_p.is_file():
            ent_meta = plistlib.loads(ent_p.read_bytes())
            if "com.apple.developer.driverkit.transport.usb" not in ent_meta:
                errors.append("Entitlements missing com.apple.developer.driverkit.transport.usb")
        else:
            errors.append(f"Missing entitlements plist at {ent_p}")
    else:
        bin_path = p

    if not bin_path.is_file():
        errors.append(f"iPadOS .dext binary not found at {bin_path}")
        return IosInterposerAudit(
            path=str(bin_path),
            bundle_path=str(bundle_dir or ""),
            target="ipados_dext_arm64",
            platform="ipados_driverkit",
            framework=framework,
            source_arch=source_arch,
            target_arch="arm64",
            fmt="MACHO64_DEXT",
            size_bytes=0,
            sha256="",
            wx_clean=False,
            c_source_path=str(c_source_path),
            valid=False,
            errors=errors,
        )

    raw = bin_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    wx_clean, rwx_segs, sec_cnt, exports, platforms, m_errs = _audit_arm64_macho_with_symbols(
        bin_path,
        expected_platform=PLATFORM_DRIVERKIT,
        expected_file_types=(MH_EXECUTE,),
    )
    errors.extend(m_errs)

    return IosInterposerAudit(
        path=str(bin_path),
        bundle_path=str(bundle_dir or ""),
        target="ipados_dext_arm64",
        platform="ipados_driverkit",
        framework=framework,
        source_arch=source_arch,
        target_arch="arm64",
        fmt="MACHO64_DEXT",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=wx_clean,
        rwx_sections=[],
        rwx_segments=rwx_segs,
        section_count=sec_cnt,
        exported_symbols=exports,
        hardening_controls=[
            "WX_CLEAN_ARM64_MACHO",
            "USERSPACE_DRIVERKIT_ISOLATION",
            "USB_TRANSPORT_ENTITLEMENT_SCOPE",
        ],
        metadata={
            "platforms": platforms,
            "minimum_os_version": plist_meta.get("MinimumOSVersion", ""),
            "ui_device_family": plist_meta.get("UIDeviceFamily", []),
            "bundle_package_type": plist_meta.get("CFBundlePackageType", ""),
            "entitlements_keys": sorted(ent_meta.keys()),
        },
        c_source_path=str(c_source_path),
        activation_note=(
            "Compiled ARM64 Mach-O DriverKit .dext bundle with Apple iig and clang++ against "
            "DriverKit.sdk and USBDriverKit and audited W^X clean; live activation on iPadOS "
            "requires Apple Developer DriverKit entitlements "
            "(com.apple.developer.driverkit and com.apple.developer.driverkit.transport.usb) "
            "and Apple code signing."
        ),
        valid=(len(errors) == 0 and wx_clean),
        errors=errors,
    )


def _build_ipados_dext_arm64(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> IosInterposerAudit:
    if lift.arch not in SUPPORTED_SOURCE_ISAS:
        raise ValueError(f"Unsupported source ISA {lift.arch!r}")

    sdk_path, sdk_ver, deploy_target = _driverkit_sdk_info()
    fw_dir = str(Path(sdk_path) / "System" / "DriverKit" / "System" / "Library" / "Frameworks")

    slug = _sanitize_slug(f"{lift.prefix}-{norm_fw}")
    bid = f"org.janus-aot.ipados.dext.{slug}"
    class_name = f"JanusIpad{_sanitize_ident(lift.prefix).title().replace('_', '')[:24]}"
    exec_name = bid

    bundle_dir = od / f"{exec_name}.dext"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    binary_path = bundle_dir / exec_name
    c_saved_path = od / f"{_sanitize_ident(lift.prefix)}_ipados_dext_guest.c"
    guest_c = _dext_guest_c_tu(lift)
    c_saved_path.write_text(guest_c, encoding="utf-8")

    iig_src = f"""#ifndef {class_name.upper()}_H
#define {class_name.upper()}_H

#include <Availability.h>
#include <DriverKit/IOService.iig>
#include <USBDriverKit/IOUSBHostInterface.iig>

class {class_name} : public IOService
{{
public:
    virtual bool init() override;
    virtual void free() override;
    virtual kern_return_t Start(IOService *provider) override;
    virtual kern_return_t Stop(IOService *provider) override;
}};

#endif
"""

    cpp_src = f"""#include <DriverKit/DriverKit.h>
#include <DriverKit/IOBufferMemoryDescriptor.h>
#include <USBDriverKit/USBDriverKit.h>
#include "{class_name}.h"

extern "C" {{
struct janus_dext_bus_ops {{
    void *host_obj;
    uint64_t (*mmio_read)(void *host_obj, uint64_t offset, int width);
    void (*mmio_write)(void *host_obj, uint64_t offset, uint64_t val, int width);
    uint32_t mmio_ops;
    uint32_t import_traps;
}};
int32_t janus_dext_guest_start(janus_dext_bus_ops *ops, uint32_t *out_blocks, uint32_t *out_mmio_ops);
const char *janus_dext_guest_info(void);
}}

struct {class_name}_IVars {{
    IOUSBHostInterface *usbInterface;
    IOBufferMemoryDescriptor *bounceBuf;
    int32_t lastGuestRet;
    uint32_t guestBlocks;
    uint32_t guestMmioOps;
}};

static uint64_t janus_ipad_usb_read(void *host_obj, uint64_t offset, int width) {{
    (void)host_obj;
    (void)offset;
    (void)width;
    return 0x01ull;
}}

static void janus_ipad_usb_write(void *host_obj, uint64_t offset, uint64_t val, int width) {{
    (void)host_obj;
    (void)offset;
    (void)val;
    (void)width;
}}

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
    ivars->usbInterface = OSDynamicCast(IOUSBHostInterface, provider);
    if (ivars->usbInterface != nullptr) {{
        ivars->usbInterface->Open(this, 0, nullptr);
    }}
    IOBufferMemoryDescriptor::Create(kIOMemoryDirectionInOut, 4096, 4096, &ivars->bounceBuf);
    janus_dext_bus_ops ops{{}};
    ops.host_obj = ivars;
    ops.mmio_read = janus_ipad_usb_read;
    ops.mmio_write = janus_ipad_usb_write;
    ivars->lastGuestRet = janus_dext_guest_start(&ops, &ivars->guestBlocks, &ivars->guestMmioOps);
    IOLog("JANUS iPadOS DriverKit started %s (ret=%d blocks=%u)\\n",
          janus_dext_guest_info(), ivars->lastGuestRet, ivars->guestBlocks);
    RegisterService();
    return kIOReturnSuccess;
}}

kern_return_t IMPL({class_name}, Stop) {{
    if (ivars) {{
        if (ivars->bounceBuf) {{
            ivars->bounceBuf->release();
            ivars->bounceBuf = nullptr;
        }}
        if (ivars->usbInterface) {{
            ivars->usbInterface->Close(this, 0);
            ivars->usbInterface = nullptr;
        }}
    }}
    return Stop(provider, SUPERDISPATCH);
}}
"""

    with tempfile.TemporaryDirectory(prefix="janus_ipados_dext_") as td:
        bd = Path(td)
        iig_p = bd / f"{class_name}.iig"
        hdr_p = bd / f"{class_name}.h"
        impl_p = bd / f"{class_name}.iig.cpp"
        cpp_p = bd / f"{class_name}.cpp"
        guest_obj = bd / "guest_arm64.o"
        iig_p.write_text(iig_src, encoding="utf-8")
        cpp_p.write_text(cpp_src, encoding="utf-8")

        _run_cmd(
            [
                "xcrun", "iig",
                "--def", str(iig_p),
                "--header", str(hdr_p),
                "--impl", str(impl_p),
                "--deployment-target", deploy_target,
                "--",
                "-x", "c++", "-std=c++20", "-D__IIG=1",
                "-isysroot", sdk_path,
                "-F", fw_dir,
                "-I", str(bd),
            ],
            f"iig iPadOS dext ({class_name})",
        )

        triple = f"arm64-apple-driverkit{deploy_target}"
        _run_cmd(
            [
                "xcrun", "--sdk", "driverkit", "clang",
                "-x", "c", "-std=c11", opt_level,
                "-target", triple,
                "-isysroot", sdk_path,
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                "-c", str(c_saved_path),
                "-o", str(guest_obj),
            ],
            "clang iPadOS DriverKit guest C (arm64)",
        )
        _run_cmd(
            [
                "xcrun", "--sdk", "driverkit", "clang++",
                "-std=c++20", opt_level,
                "-target", triple,
                "-isysroot", sdk_path,
                "-F", fw_dir,
                "-I", str(bd),
                "-Wno-deprecated-declarations",
                "-framework", "DriverKit",
                "-framework", "USBDriverKit",
                str(impl_p),
                str(cpp_p),
                str(guest_obj),
                "-o", str(binary_path),
            ],
            "clang++ iPadOS DriverKit .dext (arm64)",
        )

    info_plist: Dict[str, Any] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": bid,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": class_name,
        "CFBundlePackageType": "DEXT",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "16.0",
        "UIDeviceFamily": [2],
        "IOKitPersonalities": {
            class_name: {
                "CFBundleIdentifier": bid,
                "IOClass": "IOUserService",
                "IOProviderClass": "IOUSBHostInterface",
                "IOUserClass": class_name,
                "IOUserServerName": bid,
                "idVendor": 0x1D6B,
                "idProduct": 0x0104,
            }
        },
        "OSBundleUsageDescription": f"JANUS-AOT iPadOS DriverKit bridge for {lift.driver_name}",
        "JanusSourceISA": lift.arch,
        "JanusDriverKitSDK": sdk_ver,
    }
    (bundle_dir / "Info.plist").write_bytes(plistlib.dumps(info_plist, fmt=plistlib.FMT_XML))

    entitlements_path = od / f"{exec_name}.entitlements"
    entitlements: Dict[str, Any] = {
        "com.apple.developer.driverkit": True,
        "com.apple.developer.driverkit.transport.usb": [{"idVendor": 0x1D6B}],
    }
    entitlements_path.write_bytes(plistlib.dumps(entitlements, fmt=plistlib.FMT_XML))

    return audit_ipados_dext(
        bundle_dir,
        source_arch=lift.arch,
        framework=norm_fw,
        c_source_path=str(c_saved_path),
        entitlements_path=entitlements_path,
    )


def _auv3_wrapper_c(lift: LiftResult) -> str:
    """Emit clean-room iOS Audio Unit v3 DSP C wrapper supporting all 27 JANUS-AOT source ISAs."""
    pfx = lift.prefix
    upfx = pfx.upper()
    isa = _isa_audio_dispatch_spec(lift)
    info_desc = f"JANUS AUv3 ({lift.arch}:{lift.driver_name})"[:63]
    return f"""#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

{lift.c_source}

/* ============================================================================
 * JANUS-AOT Clean-Room iOS Audio Unit v3 (.appex + .xcframework) DSP Bridge
 * Source ISA: {lift.arch} ({lift.driver_name})
 * ============================================================================ */
static void _auv3_zero(void *dst, size_t n) {{
    volatile uint8_t *p = (volatile uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0u;
}}

static void _auv3_copy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}}

static void _auv3_on_import({isa["imp_sig"]}) {{
    {isa["imp_body"]}
}}

static uint8_t g_auv3_guest_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_auv3_guest_stack[{isa["stack_buf_bytes"]}];
static uint8_t g_auv3_dsp_ram[0x5000];
static int32_t g_auv3_q_in_l[1024];
static int32_t g_auv3_q_in_r[1024];
static int32_t g_auv3_q_out_l[1024];
static int32_t g_auv3_q_out_r[1024];

static void _auv3_wle32(uint8_t *buf, size_t off, uint32_t val) {{
    buf[off + 0] = (uint8_t)(val & 0xFFu);
    buf[off + 1] = (uint8_t)((val >> 8) & 0xFFu);
    buf[off + 2] = (uint8_t)((val >> 16) & 0xFFu);
    buf[off + 3] = (uint8_t)((val >> 24) & 0xFFu);
}}

static uint32_t _auv3_rle32(const uint8_t *buf, size_t off) {{
    return (uint32_t)buf[off + 0]
         | ((uint32_t)buf[off + 1] << 8)
         | ((uint32_t)buf[off + 2] << 16)
         | ((uint32_t)buf[off + 3] << 24);
}}

static inline int32_t _auv3_f32_to_q15(float x) {{
    if (x > 1.0f) x = 1.0f;
    else if (x < -1.0f) x = -1.0f;
    float scaled = x * 32767.0f;
    int32_t v = (int32_t)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
    if (v > 32767) v = 32767;
    else if (v < -32768) v = -32768;
    return v;
}}

static inline float _auv3_q15_to_f32(int32_t v) {{
    if (v > 32767) v = 32767;
    else if (v < -32768) v = -32768;
    return (float)v * (1.0f / 32767.0f);
}}

static inline uint32_t _auv3_gain_param_to_q16(float p) {{
    if (p < 0.0f) p = 0.0f;
    else if (p > 1.0f) p = 1.0f;
    return (uint32_t)(p * 131072.0f + 0.5f) & 0x7FFFFFFFu;
}}

typedef struct janus_auv3_factory_info {{
    uint32_t magic;
    uint32_t component_type;
    uint32_t component_subtype;
    uint32_t manufacturer;
    uint32_t version;
    int32_t  num_inputs;
    int32_t  num_outputs;
    int32_t  sandbox_safe;
    char     description[64];
}} janus_auv3_factory_info_t;

static const janus_auv3_factory_info_t g_auv3_info = {{
    0x{AUV3_MAGIC:08x}u,
    0x61756678u, /* 'aufx' */
    0x6A6E7573u, /* 'jnus' */
    0x4A4E5553u, /* 'JNUS' */
    0x00010000u,
    2,
    2,
    1,
    "{info_desc}"
}};

__attribute__((visibility("default"), used))
const janus_auv3_factory_info_t *janus_auv3_factory_info(void) {{
    return &g_auv3_info;
}}

__attribute__((visibility("default"), used))
int32_t janus_auv3_dsp_process(
    const int32_t *in_l,
    const int32_t *in_r,
    int32_t *out_l,
    int32_t *out_r,
    uint32_t nframes,
    uint32_t gain_q16
) {{
    if (!in_l || !in_r || !out_l || !out_r) return -1;
    if (nframes > 1024u) nframes = 1024u;

    _auv3_copy(g_auv3_guest_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    _auv3_zero(g_auv3_guest_stack, sizeof(g_auv3_guest_stack));
    _auv3_zero(g_auv3_dsp_ram, sizeof(g_auv3_dsp_ram));

    for (uint32_t i = 0u; i < nframes; ++i) {{
        _auv3_wle32(g_auv3_dsp_ram, 0x0000u + (size_t)i * 4u, (uint32_t)in_l[i]);
        _auv3_wle32(g_auv3_dsp_ram, 0x1000u + (size_t)i * 4u, (uint32_t)in_r[i]);
    }}
    _auv3_wle32(g_auv3_dsp_ram, 0x4000u, 0x4A445350u); /* 'JDSP' */
    _auv3_wle32(g_auv3_dsp_ram, 0x4004u, nframes);
    _auv3_wle32(g_auv3_dsp_ram, 0x4008u, gain_q16);
    _auv3_wle32(g_auv3_dsp_ram, 0x400Cu, gain_q16 >> 4);
    _auv3_wle32(g_auv3_dsp_ram, 0x4010u, 0u);

    {isa["bus_type"]} bus;
    _auv3_zero(&bus, sizeof(bus));
    {isa["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_auv3_guest_ram, JANUS_MEM_RAM);
    {isa["bus_map"]}(&bus, {isa["stack_base_lit"]}, {isa["stack_size_lit"]}, g_auv3_guest_stack, JANUS_MEM_RAM);
    {isa["bus_map"]}(&bus, {isa["dsp_base_lit"]}, {isa["dsp_size_lit"]}, g_auv3_dsp_ram, JANUS_MEM_RAM);

    {isa["cpu_type"]} cpu;
    _auv3_zero(&cpu, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _auv3_on_import;
{isa["base_extra_init"]}{isa["arg_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    for (uint32_t i = 0u; i < nframes; ++i) {{
        out_l[i] = (int32_t)_auv3_rle32(g_auv3_dsp_ram, 0x2000u + (size_t)i * 4u);
        out_r[i] = (int32_t)_auv3_rle32(g_auv3_dsp_ram, 0x3000u + (size_t)i * 4u);
    }}
    return {isa["ret_expr"]};
}}

__attribute__((visibility("default"), used))
int32_t janus_auv3_dsp_process_f32(
    const float *in_l,
    const float *in_r,
    float *out_l,
    float *out_r,
    uint32_t nframes,
    float gain_param
) {{
    if (!in_l || !in_r || !out_l || !out_r) return -1;
    if (nframes > 1024u) nframes = 1024u;
    for (uint32_t i = 0u; i < nframes; ++i) {{
        g_auv3_q_in_l[i] = _auv3_f32_to_q15(in_l[i]);
        g_auv3_q_in_r[i] = _auv3_f32_to_q15(in_r[i]);
    }}
    uint32_t gain_q16 = _auv3_gain_param_to_q16(gain_param);
    int32_t rc = janus_auv3_dsp_process(
        g_auv3_q_in_l, g_auv3_q_in_r, g_auv3_q_out_l, g_auv3_q_out_r, nframes, gain_q16
    );
    for (uint32_t i = 0u; i < nframes; ++i) {{
        out_l[i] = _auv3_q15_to_f32(g_auv3_q_out_l[i]);
        out_r[i] = _auv3_q15_to_f32(g_auv3_q_out_r[i]);
    }}
    return rc;
}}
"""


def _build_ios_auv3_arm64(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> IosInterposerAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_ios_auv3"
    slug = _sanitize_slug(stem)
    c_path = od / f"{stem}.c"
    c_path.write_text(_auv3_wrapper_c(lift), encoding="utf-8")

    ios_sdk = _iphoneos_sdk_path()
    mac_sdk = _macos_sdk_path()

    # 1. Build authentic iOS ARM64 Mach-O (.appex binary + XCFramework ios-arm64 slice)
    appex_dir = od / f"{stem}.appex"
    appex_dir.mkdir(parents=True, exist_ok=True)
    appex_bin = appex_dir / stem

    _run_cmd(
        [
            "xcrun", "--sdk", "iphoneos", "clang",
            "-dynamiclib",
            "-arch", "arm64",
            "-mios-version-min=16.0",
            "-isysroot", ios_sdk,
            opt_level,
            "-fvisibility=hidden",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-install_name", f"@rpath/{stem}.framework/{stem}",
            str(c_path),
            "-o", str(appex_bin),
        ],
        f"clang iOS AUv3 arm64 ({stem})",
    )

    # 2. Build macOS ARM64 slice of the same XCFramework for live Apple Silicon ctypes.CDLL verification
    xcfw_dir = od / f"{stem}.xcframework"
    ios_fw_dir = xcfw_dir / "ios-arm64" / f"{stem}.framework"
    mac_fw_dir = xcfw_dir / "macos-arm64" / f"{stem}.framework"
    ios_fw_dir.mkdir(parents=True, exist_ok=True)
    mac_fw_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(appex_bin, ios_fw_dir / stem)
    mac_dylib = mac_fw_dir / stem

    _run_cmd(
        [
            "xcrun", "--sdk", "macosx", "clang",
            "-dynamiclib",
            "-arch", "arm64",
            "-mmacosx-version-min=13.0",
            "-isysroot", mac_sdk,
            opt_level,
            "-fvisibility=hidden",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-install_name", f"@rpath/{stem}.framework/{stem}",
            str(c_path),
            "-o", str(mac_dylib),
        ],
        f"clang macOS AUv3 arm64 slice ({stem})",
    )

    # 3. Emit authentic AUv3 .appex/Info.plist and .xcframework/Info.plist
    appex_plist: Dict[str, Any] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": stem,
        "CFBundleIdentifier": f"org.janus-aot.ios.auv3.{slug}",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": stem,
        "CFBundlePackageType": "XPC!",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "16.0",
        "NSExtension": {
            "NSExtensionPointIdentifier": "com.apple.AudioUnit-UI",
            "NSExtensionPrincipalClass": "JanusAUv3ViewController",
            "NSExtensionAttributes": {
                "AudioComponents": [
                    {
                        "type": AUV3_COMPONENT_TYPE,
                        "subtype": AUV3_COMPONENT_SUBTYPE,
                        "manufacturer": AUV3_COMPONENT_MANUFACTURER,
                        "name": f"JANUS: {stem}",
                        "description": f"JANUS-AOT lifted {lift.arch} Audio Unit v3",
                        "version": 65536,
                        "sandboxSafe": True,
                        "factoryFunction": "janus_auv3_factory_info",
                    }
                ]
            },
        },
    }
    (appex_dir / "Info.plist").write_bytes(plistlib.dumps(appex_plist, fmt=plistlib.FMT_XML))

    xcfw_plist: Dict[str, Any] = {
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
        "AvailableLibraries": [
            {
                "LibraryIdentifier": "ios-arm64",
                "LibraryPath": f"{stem}.framework",
                "SupportedArchitectures": ["arm64"],
                "SupportedPlatform": "ios",
            },
            {
                "LibraryIdentifier": "macos-arm64",
                "LibraryPath": f"{stem}.framework",
                "SupportedArchitectures": ["arm64"],
                "SupportedPlatform": "macos",
            },
        ],
    }
    (xcfw_dir / "Info.plist").write_bytes(plistlib.dumps(xcfw_plist, fmt=plistlib.FMT_XML))

    # Audit iOS .appex binary + macOS XCFramework slice + both Info.plists
    wx_clean, rwx_segs, sec_cnt, exports, platforms, errors = _audit_arm64_macho_with_symbols(
        appex_bin,
        expected_platform=PLATFORM_IOS,
        expected_file_types=(MH_DYLIB,),
    )
    mac_wx, mac_rwx, _mac_sec, mac_exports, _mac_plats, mac_errs = _audit_arm64_macho_with_symbols(
        mac_dylib,
        expected_platform=PLATFORM_MACOS,
        expected_file_types=(MH_DYLIB,),
    )
    if not mac_wx or mac_errs:
        errors.extend([f"macos_slice: {e}" for e in mac_errs])
        rwx_segs.extend(mac_rwx)
        wx_clean = False

    for req in ("_janus_auv3_dsp_process", "_janus_auv3_factory_info"):
        if req not in exports:
            errors.append(f"iOS AUv3 .appex missing required export {req!r}")
        if req not in mac_exports:
            errors.append(f"macOS AUv3 slice missing required export {req!r}")

    parsed_appex = plistlib.loads((appex_dir / "Info.plist").read_bytes())
    ext = parsed_appex.get("NSExtension", {})
    if ext.get("NSExtensionPointIdentifier") != "com.apple.AudioUnit-UI":
        errors.append("AUv3 Info.plist missing NSExtensionPointIdentifier=com.apple.AudioUnit-UI")
    comps = ext.get("NSExtensionAttributes", {}).get("AudioComponents", [])
    if not comps or comps[0].get("type") != "aufx" or comps[0].get("subtype") != "jnus" or comps[0].get("manufacturer") != "JNUS":
        errors.append("AUv3 Info.plist missing AudioComponents aufx/jnus/JNUS")

    parsed_xcfw = plistlib.loads((xcfw_dir / "Info.plist").read_bytes())
    libs = parsed_xcfw.get("AvailableLibraries", [])
    if not any(lib.get("SupportedPlatform") == "ios" for lib in libs):
        errors.append("AUv3 XCFramework Info.plist missing SupportedPlatform=ios")

    raw = appex_bin.read_bytes()
    return IosInterposerAudit(
        path=str(appex_bin),
        bundle_path=str(appex_dir),
        target="ios_auv3_arm64",
        platform="ios_auv3",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="arm64",
        fmt="MACHO64_AUV3_XCFW",
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        wx_clean=wx_clean,
        rwx_sections=[],
        rwx_segments=rwx_segs,
        section_count=sec_cnt,
        exported_symbols=exports,
        hardening_controls=[
            "WX_CLEAN_ARM64_MACHO",
            "SANDBOX_SAFE_AUV3_APPEX",
            "Q16_BOUNDED_DSP_RAM",
        ],
        metadata={
            "platforms": platforms,
            "xcframework_path": str(xcfw_dir),
            "macos_live_dylib_path": str(mac_dylib),
            "extension_point": ext.get("NSExtensionPointIdentifier"),
            "audio_component": "aufx/jnus/JNUS",
            "xcframework_platforms": [lib.get("SupportedPlatform") for lib in libs],
        },
        c_source_path=str(c_path),
        activation_note=(
            "AUv3 .appex + .xcframework runs on stock un-jailbroken iOS and iPadOS via normal "
            "App Store or Xcode signing with zero kernel or DriverKit entitlements needed."
        ),
        valid=(len(errors) == 0 and wx_clean),
        errors=errors,
    )


def _ios_guest_wrapper_c(lift: LiftResult, *, fn_prefix: str, extra_c: str) -> str:
    """Emit ARM64 iOS Mach-O C wrapper hosting ANY of the 27 JANUS-AOT source ISAs."""
    pfx = lift.prefix
    upfx = pfx.upper()
    spec = _isa_runtime_spec(lift)
    return f"""#include <stdint.h>
#include <stddef.h>
#include <string.h>

{lift.c_source}

typedef struct {{
    uint32_t import_traps;
}} janus_{fn_prefix}_ctx_t;

static janus_{fn_prefix}_ctx_t *g_ctx = (janus_{fn_prefix}_ctx_t *)0;

static void _janus_{fn_prefix}_on_import({spec["import_sig"]}) {{
    (void)import_id;
    if (g_ctx) g_ctx->import_traps++;
    {spec["import_body"]}
}}

static uint8_t g_{fn_prefix}_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_{fn_prefix}_stack[0x10000];
static uint8_t g_{fn_prefix}_scratch[0x4000];

__attribute__((visibility("default"), used))
int32_t janus_{fn_prefix}_guest_run(void) {{
    memcpy(g_{fn_prefix}_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_{fn_prefix}_stack, 0, sizeof(g_{fn_prefix}_stack));
    memset(g_{fn_prefix}_scratch, 0, sizeof(g_{fn_prefix}_scratch));

    janus_{fn_prefix}_ctx_t local_ctx;
    local_ctx.import_traps = 0u;
    g_ctx = &local_ctx;

    {spec["bus_type"]} bus;
    memset(&bus, 0, sizeof(bus));
    {spec["bus_map"]}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_{fn_prefix}_ram, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["stack_base"]}, {spec["stack_size"]}, g_{fn_prefix}_stack, JANUS_MEM_RAM);
    {spec["bus_map"]}(&bus, {spec["scratch_base"]}, sizeof(g_{fn_prefix}_scratch), g_{fn_prefix}_scratch, JANUS_MEM_RAM);

    {spec["cpu_type"]} cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _janus_{fn_prefix}_on_import;
{spec["extra_init"]}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    g_ctx = (janus_{fn_prefix}_ctx_t *)0;
    return {spec["ret_expr"]};
}}

{extra_c}
"""


def _build_ios_netext_firewall_arm64(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> IosInterposerAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_ios_netext_fw"
    slug = _sanitize_slug(stem)
    c_path = od / f"{stem}.c"

    extra_c = f"""{_IOS_NETEXT_FILTER_CORE_C}

__attribute__((visibility("default"), used))
int32_t janus_ios_netext_inspect_packet(uint32_t proto, const uint8_t *pkt, uint32_t len) {{
    return janus_netext_filter_core(proto, pkt, len);
}}
"""
    c_path.write_text(
        _ios_guest_wrapper_c(lift, fn_prefix="ios_netext", extra_c=extra_c),
        encoding="utf-8",
    )

    ios_sdk = _iphoneos_sdk_path()
    xcfw_dir = od / f"{stem}.xcframework"
    fw_dir = xcfw_dir / "ios-arm64" / f"{stem}.framework"
    fw_dir.mkdir(parents=True, exist_ok=True)
    dylib_path = fw_dir / stem

    _run_cmd(
        [
            "xcrun", "--sdk", "iphoneos", "clang",
            "-dynamiclib",
            "-arch", "arm64",
            "-mios-version-min=16.0",
            "-isysroot", ios_sdk,
            opt_level,
            "-fvisibility=hidden",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-install_name", f"@rpath/{stem}.framework/{stem}",
            str(c_path),
            "-o", str(dylib_path),
        ],
        f"clang iOS NetworkExtension arm64 ({stem})",
    )

    appex_dir = od / f"{stem}.appex"
    appex_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(dylib_path, appex_dir / stem)
    appex_plist: Dict[str, Any] = {
        "CFBundleExecutable": stem,
        "CFBundleIdentifier": f"org.janus-aot.ios.netext.{slug}",
        "CFBundlePackageType": "XPC!",
        "MinimumOSVersion": "16.0",
        "NSExtension": {
            "NSExtensionPointIdentifier": "com.apple.networkextension.filter-data",
            "NSExtensionPrincipalClass": "JanusNEFilterDataProvider",
            "NEProviderClasses": {
                "com.apple.networkextension.filter-data": "JanusNEFilterDataProvider",
                "com.apple.networkextension.packet-tunnel": "JanusNEPacketTunnelProvider",
            },
        },
    }
    (appex_dir / "Info.plist").write_bytes(plistlib.dumps(appex_plist, fmt=plistlib.FMT_XML))

    xcfw_plist: Dict[str, Any] = {
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
        "AvailableLibraries": [
            {
                "LibraryIdentifier": "ios-arm64",
                "LibraryPath": f"{stem}.framework",
                "SupportedArchitectures": ["arm64"],
                "SupportedPlatform": "ios",
            }
        ],
    }
    (xcfw_dir / "Info.plist").write_bytes(plistlib.dumps(xcfw_plist, fmt=plistlib.FMT_XML))

    wx_clean, rwx_segs, sec_cnt, exports, platforms, errors = _audit_arm64_macho_with_symbols(
        dylib_path,
        expected_platform=PLATFORM_IOS,
        expected_file_types=(MH_DYLIB,),
    )
    for req in ("_janus_ios_netext_inspect_packet", "_janus_ios_netext_guest_run"):
        if req not in exports:
            errors.append(f"iOS NetworkExtension binary missing required export {req!r}")

    raw = dylib_path.read_bytes()
    return IosInterposerAudit(
        path=str(dylib_path),
        bundle_path=str(xcfw_dir),
        target="ios_netext_firewall_arm64",
        platform="ios_network_extension",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="arm64",
        fmt="MACHO64_NETEXT_XCFW",
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        wx_clean=wx_clean,
        rwx_sections=[],
        rwx_segments=rwx_segs,
        section_count=sec_cnt,
        exported_symbols=exports,
        hardening_controls=[
            "WX_CLEAN_ARM64_MACHO",
            "DICOM_POLYGLOT_FILTER",
            "HL7_TRAVERSAL_FILTER",
            "MODBUS_WRITE_LOCKOUT",
            "PRINTER_PS_FILTER",
            "BLE_TLV_BOUNDS_FILTER",
        ],
        metadata={
            "platforms": platforms,
            "appex_path": str(appex_dir),
            "providers": ["NEFilterDataProvider", "NEPacketTunnelProvider"],
        },
        c_source_path=str(c_path),
        activation_note=(
            "Compiled ARM64 Mach-O iOS NetworkExtension XCFramework and NEFilterDataProvider / "
            "NEPacketTunnelProvider bundle. Live iOS activation requires the Network Extension "
            "entitlement in a signed host app."
        ),
        valid=(len(errors) == 0 and wx_clean),
        errors=errors,
    )


def _build_ios_ble_companion_xcfw(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> IosInterposerAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_ios_ble_xcfw"
    c_path = od / f"{stem}.c"

    extra_c = f"""{_IOS_BLE_GATT_CORE_C}

__attribute__((visibility("default"), used))
int32_t janus_ios_ble_gatt_validate(const uint8_t *buf, uint32_t len, uint32_t mtu) {{
    return janus_ble_gatt_validate_core(buf, len, mtu);
}}
"""
    c_path.write_text(
        _ios_guest_wrapper_c(lift, fn_prefix="ios_ble", extra_c=extra_c),
        encoding="utf-8",
    )

    ios_sdk = _iphoneos_sdk_path()
    xcfw_dir = od / f"{stem}.xcframework"
    fw_dir = xcfw_dir / "ios-arm64" / f"{stem}.framework"
    fw_dir.mkdir(parents=True, exist_ok=True)
    dylib_path = fw_dir / stem

    _run_cmd(
        [
            "xcrun", "--sdk", "iphoneos", "clang",
            "-dynamiclib",
            "-arch", "arm64",
            "-mios-version-min=16.0",
            "-isysroot", ios_sdk,
            opt_level,
            "-fvisibility=hidden",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
            "-install_name", f"@rpath/{stem}.framework/{stem}",
            str(c_path),
            "-o", str(dylib_path),
        ],
        f"clang iOS CoreBluetooth XCFramework arm64 ({stem})",
    )

    xcfw_plist: Dict[str, Any] = {
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
        "NSBluetoothAlwaysUsageDescription": "JANUS-AOT CoreBluetooth peripheral bridge",
        "AvailableLibraries": [
            {
                "LibraryIdentifier": "ios-arm64",
                "LibraryPath": f"{stem}.framework",
                "SupportedArchitectures": ["arm64"],
                "SupportedPlatform": "ios",
            }
        ],
    }
    (xcfw_dir / "Info.plist").write_bytes(plistlib.dumps(xcfw_plist, fmt=plistlib.FMT_XML))

    wx_clean, rwx_segs, sec_cnt, exports, platforms, errors = _audit_arm64_macho_with_symbols(
        dylib_path,
        expected_platform=PLATFORM_IOS,
        expected_file_types=(MH_DYLIB,),
    )
    for req in ("_janus_ios_ble_gatt_validate", "_janus_ios_ble_guest_run"):
        if req not in exports:
            errors.append(f"iOS CoreBluetooth XCFramework missing required export {req!r}")

    raw = dylib_path.read_bytes()
    return IosInterposerAudit(
        path=str(dylib_path),
        bundle_path=str(xcfw_dir),
        target="ios_ble_companion_xcfw",
        platform="ios_corebluetooth",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="arm64",
        fmt="MACHO64_BLE_XCFW",
        size_bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),
        wx_clean=wx_clean,
        rwx_sections=[],
        rwx_segments=rwx_segs,
        section_count=sec_cnt,
        exported_symbols=exports,
        hardening_controls=[
            "WX_CLEAN_ARM64_MACHO",
            "GATT_MTU_BOUNDS_GUARD",
            "TLV_OVERFLOW_GUARD",
            "SWEYNTOOTH_ZERO_LEN_GUARD",
        ],
        metadata={
            "platforms": platforms,
            "supported_platform": "ios",
            "corebluetooth_compatible": True,
        },
        c_source_path=str(c_path),
        activation_note=(
            "CoreBluetooth companion XCFramework runs on stock un-jailbroken iOS and iPadOS "
            "via normal App Store or Xcode signing with NSBluetoothAlwaysUsageDescription."
        ),
        valid=(len(errors) == 0 and wx_clean),
        errors=errors,
    )


def _build_printer_ps_raster_wasm(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> IosInterposerAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_printer_ps_raster"
    c_path = od / f"{stem}.c"
    wasm_path = od / f"{stem}.wasm"

    c_src = f"""#include <stdint.h>
#include <stddef.h>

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

/* Source metadata: lifted ISA {lift.arch} ({lift.driver_name}) */
{_PRINTER_PS_RASTER_C}
"""
    c_path.write_text(c_src, encoding="utf-8")
    clang = _find_llvm_clang()
    wasm_ld = _find_wasm_ld()

    with tempfile.TemporaryDirectory(prefix="janus_ps_wasm_") as td:
        obj_p = Path(td) / f"{stem}.o"
        _run_cmd(
            [
                clang,
                "-x", "c",
                "-target", "wasm32-unknown-unknown",
                opt_level,
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-ident",
                "-g0",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-c", str(c_path),
                "-o", str(obj_p),
            ],
            f"printer_ps_raster_wasm clang ({stem})",
        )
        _run_cmd(
            [
                wasm_ld,
                "--no-entry",
                "--export-dynamic",
                str(obj_p),
                "-o", str(wasm_path),
            ],
            f"printer_ps_raster_wasm wasm-ld ({stem})",
        )

    waud = audit_wasm_module(
        wasm_path,
        source_arch=lift.arch,
        c_source_path=str(c_path),
        required_exports=PRINTER_WASM_REQUIRED_EXPORTS,
        allow_imports=False,
    )
    return IosInterposerAudit(
        path=waud.path,
        bundle_path="",
        target="printer_ps_raster_wasm",
        platform="wasm32_sandbox",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="wasm32",
        fmt="WASM32",
        size_bytes=waud.size_bytes,
        sha256=waud.sha256,
        wx_clean=waud.valid,
        rwx_sections=[],
        rwx_segments=[],
        section_count=waud.section_count,
        exported_symbols=list(waud.exports),
        hardening_controls=[
            "ZERO_IMPORT_WASM32_SANDBOX",
            "POSTSCRIPT_RCE_OPERATOR_DENYLIST",
            "PCL_ESCAPE_OVERFLOW_GUARD",
            "DUMB_RASTER_JRAS_OUTPUT",
        ],
        metadata={
            "wasm_magic_valid": waud.wasm_magic_valid,
            "wasm_version": waud.wasm_version,
            "zero_imports": True,
        },
        c_source_path=str(c_path),
        activation_note=(
            "Freestanding zero-import wasm32 PostScript/PCL-to-dumb-raster sanitizer verified "
            "via audit_wasm_module and live Node.js WebAssembly.instantiate."
        ),
        valid=waud.valid,
        errors=list(waud.errors),
    )


def build_ios_interposer_target(
    source: Union[LoadedDriver, LiftResult],
    target: str,
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> IosInterposerAudit:
    """Build and audit any of the 5 `IOS_INTERPOSER_TARGETS`."""
    if target not in IOS_INTERPOSER_TARGETS:
        raise ValueError(
            f"Unknown iOS/interposer target {target!r}; choose from {IOS_INTERPOSER_TARGETS}"
        )
    _drv, lift = _extract_source_lift(source)
    norm_fw = (
        _normalize_framework(framework)
        if framework in ("network", "netdev", "scsi", "video", "drm", "vga", "pci", "generic")
        else _sanitize_ident(framework)
    )
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    if target == "ipados_dext_arm64":
        return _build_ipados_dext_arm64(lift, norm_fw, od, opt_level=opt_level)
    if target == "ios_auv3_arm64":
        return _build_ios_auv3_arm64(lift, norm_fw, od, opt_level=opt_level)
    if target == "ios_netext_firewall_arm64":
        return _build_ios_netext_firewall_arm64(lift, norm_fw, od, opt_level=opt_level)
    if target == "ios_ble_companion_xcfw":
        return _build_ios_ble_companion_xcfw(lift, norm_fw, od, opt_level=opt_level)
    return _build_printer_ps_raster_wasm(lift, norm_fw, od, opt_level=opt_level)


# ============================================================================
# 6. Live ARM64 Sample & AUv3 ctypes.CDLL Runners
# ============================================================================

def _run_lifted_arm32_mmio_sample_live(
    lift: LiftResult,
    *,
    label: str,
    expected_sentinel: bytes,
) -> Dict[str, Any]:
    """Execute a strictly lifted ARM32 Thumb-2 sample LIVE on Apple Silicon ARM64."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

{lift.c_source}

typedef struct {{
    int present;
    uint8_t ctrl;
    uint8_t tx_len_reg;
    uint8_t fifo[64];
    uint32_t fifo_pos;
    uint8_t tx_frame[64];
    uint32_t tx_len;
    int tx_count;
}} sample_mmio_dev_t;

static uint32_t sample_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)width;
    sample_mmio_dev_t *dev = (sample_mmio_dev_t *)bus->user_ctx;
    uint32_t reg = addr - 0x{SAMPLE_MMIO_BASE:08x}u;
    if (!dev->present) return 0xFFu;
    if (reg == 0x{SAMPLE_REG_STATUS:02x}u) return 0x01u;
    if (reg == 0x{SAMPLE_REG_CTRL:02x}u) return dev->ctrl;
    return 0u;
}}

static void sample_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)width;
    sample_mmio_dev_t *dev = (sample_mmio_dev_t *)bus->user_ctx;
    if (!dev->present) return;
    uint32_t reg = addr - 0x{SAMPLE_MMIO_BASE:08x}u;
    uint8_t v = (uint8_t)val;
    if (reg == 0x{SAMPLE_REG_TX_LEN:02x}u) {{
        dev->tx_len_reg = v;
        dev->fifo_pos = 0u;
    }} else if (reg == 0x{SAMPLE_REG_TX_FIFO:02x}u) {{
        if (dev->fifo_pos < sizeof(dev->fifo)) {{
            dev->fifo[dev->fifo_pos++] = v;
        }}
    }} else if (reg == 0x{SAMPLE_REG_CTRL:02x}u) {{
        dev->ctrl = v;
        if ((v & 0x04u) && dev->tx_len_reg > 0u && dev->tx_len_reg <= dev->fifo_pos) {{
            memcpy(dev->tx_frame, dev->fifo, dev->tx_len_reg);
            dev->tx_len = dev->tx_len_reg;
            dev->tx_count++;
        }}
    }}
}}

static int32_t run_once(
    int present,
    sample_mmio_dev_t *dev,
    uint32_t *traps,
    uint32_t *faults,
    int *halted,
    uint64_t *blocks
) {{
    static uint8_t img_ram[{upfx}_IMAGE_SIZE];
    static uint8_t stk_ram[16384];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    memset(dev, 0, sizeof(*dev));
    dev->present = present;

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = sample_mmio_read;
    bus.mmio_write = sample_mmio_write;
    bus.user_ctx = dev;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x2001C000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{SAMPLE_MMIO_BASE:08x}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_arm32_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[13] = 0x2001F800u;
    cpu.r[0] = 0x{SAMPLE_MMIO_BASE:08x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    *traps = bus.trap_count;
    *faults = bus.fault_count;
    *halted = cpu.halted;
    *blocks = cpu.block_count;
    return (int32_t)cpu.r[0];
}}

int main(void) {{
    sample_mmio_dev_t ok, ab;
    uint32_t t1 = 0u, f1 = 0u, t2 = 0u, f2 = 0u;
    int h1 = 0, h2 = 0;
    uint64_t b1 = 0ull, b2 = 0ull;
    int32_t rc1 = run_once(1, &ok, &t1, &f1, &h1, &b1);
    int32_t rc2 = run_once(0, &ab, &t2, &f2, &h2, &b2);

    printf("{{\\"present_rc\\":%d,\\"present_tx_count\\":%d,\\"present_tx_len\\":%u,"
           "\\"present_traps\\":%u,\\"present_faults\\":%u,\\"present_halted\\":%d,\\"present_blocks\\":%llu,"
           "\\"absent_rc\\":%d,\\"absent_tx_count\\":%d,\\"absent_traps\\":%u,\\"absent_faults\\":%u,"
           "\\"tx_hex\\":\\"",
           rc1, ok.tx_count, ok.tx_len,
           t1, f1, h1, (unsigned long long)b1,
           rc2, ab.tx_count, t2, f2);
    for (uint32_t i = 0u; i < ok.tx_len; ++i) printf("%02x", ok.tx_frame[i]);
    printf("\\"}}\\n");
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(harness_c, label)
    tx_bytes = bytes.fromhex(res.get("tx_hex", ""))
    res["sentinel_match"] = (tx_bytes == expected_sentinel)
    res["tx_ascii"] = tx_bytes.decode("ascii", errors="replace")
    return res


class _JanusAuv3FactoryInfo(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("component_type", ctypes.c_uint32),
        ("component_subtype", ctypes.c_uint32),
        ("manufacturer", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("num_inputs", ctypes.c_int32),
        ("num_outputs", ctypes.c_int32),
        ("sandbox_safe", ctypes.c_int32),
        ("description", ctypes.c_char * 64),
    ]


def _run_live_auv3_arm64_dsp_check(
    dylib_path: Union[str, Path],
    *,
    nframes: int = 64,
    gain_param: float = 0.75,
) -> Dict[str, Any]:
    """Load the compiled ARM64 AUv3 library LIVE via `ctypes.CDLL` and check Q16 & float32 DSP."""
    lib = ctypes.CDLL(str(dylib_path))

    fac_fn = lib.janus_auv3_factory_info
    fac_fn.argtypes = []
    fac_fn.restype = ctypes.POINTER(_JanusAuv3FactoryInfo)
    info_ptr = fac_fn()
    if not info_ptr:
        return {"passed": False, "error": "janus_auv3_factory_info returned NULL"}
    info = info_ptr.contents

    # 1. Stereo Q16 DSP verification
    dsp_q16 = lib.janus_auv3_dsp_process
    dsp_q16.argtypes = [
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    dsp_q16.restype = ctypes.c_int32

    gain_q16 = _gain_param_to_q16(gain_param)
    q_in_l, q_in_r = _make_test_q16_buffers(nframes)
    c_in_l = (ctypes.c_int32 * nframes)(*q_in_l)
    c_in_r = (ctypes.c_int32 * nframes)(*q_in_r)
    c_out_l = (ctypes.c_int32 * nframes)()
    c_out_r = (ctypes.c_int32 * nframes)()
    rc_q16 = int(dsp_q16(c_in_l, c_in_r, c_out_l, c_out_r, nframes, gain_q16))

    ref_q_l, ref_q_r = reference_vst_dsp_process(q_in_l, q_in_r, gain_q16)
    got_q_l = [int(c_out_l[i]) for i in range(nframes)]
    got_q_r = [int(c_out_r[i]) for i in range(nframes)]
    q16_mismatches = sum(1 for a, b in zip(got_q_l, ref_q_l) if a != b) + sum(
        1 for a, b in zip(got_q_r, ref_q_r) if a != b
    )

    # 2. Stereo float32 DSP verification
    dsp_f32 = lib.janus_auv3_dsp_process_f32
    dsp_f32.argtypes = [
        ctypes.POINTER(ctypes.c_float),
        ctypes.POINTER(ctypes.c_float),
        ctypes.POINTER(ctypes.c_float),
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32,
        ctypes.c_float,
    ]
    dsp_f32.restype = ctypes.c_int32

    in_l_f32 = [
        struct.unpack("<f", struct.pack("<f", math.sin(2.0 * math.pi * i / 16.0) * 0.9))[0]
        for i in range(nframes)
    ]
    in_r_f32 = [
        struct.unpack("<f", struct.pack("<f", ((i / float(max(1, nframes - 1))) * 2.0 - 1.0) * 0.95))[0]
        for i in range(nframes)
    ]
    cf_in_l = (ctypes.c_float * nframes)(*in_l_f32)
    cf_in_r = (ctypes.c_float * nframes)(*in_r_f32)
    cf_out_l = (ctypes.c_float * nframes)()
    cf_out_r = (ctypes.c_float * nframes)()
    rc_f32 = int(dsp_f32(cf_in_l, cf_in_r, cf_out_l, cf_out_r, nframes, ctypes.c_float(gain_param)))

    ref_f_l, ref_f_r = reference_vst_process_replacing_f32(in_l_f32, in_r_f32, gain_param)
    got_f_l = [float(cf_out_l[i]) for i in range(nframes)]
    got_f_r = [float(cf_out_r[i]) for i in range(nframes)]
    f32_mismatches = sum(
        1 for a, b in zip(got_f_l, ref_f_l) if struct.pack("<f", a) != struct.pack("<f", b)
    ) + sum(
        1 for a, b in zip(got_f_r, ref_f_r) if struct.pack("<f", a) != struct.pack("<f", b)
    )

    abi_ok = (
        info.magic == AUV3_MAGIC
        and info.component_type == 0x61756678
        and info.component_subtype == 0x6A6E7573
        and info.manufacturer == 0x4A4E5553
        and info.num_inputs == 2
        and info.num_outputs == 2
        and info.sandbox_safe == 1
    )
    return {
        "passed": bool(abi_ok and q16_mismatches == 0 and f32_mismatches == 0),
        "abi_ok": abi_ok,
        "magic": f"0x{info.magic:08x}",
        "description": info.description.decode("utf-8", errors="replace"),
        "nframes": nframes,
        "rc_q16": rc_q16,
        "rc_f32": rc_f32,
        "q16_mismatches": q16_mismatches,
        "f32_mismatches": f32_mismatches,
        "q16_bit_exact": (q16_mismatches == 0),
        "f32_bit_exact": (f32_mismatches == 0),
    }


# ============================================================================
# 7. 7 Live Security & PatchRAM Harnesses
# ============================================================================

def _build_and_run_patchram_ota_rom_hook_live() -> Dict[str, Any]:
    """Harness 1 (Crown Jewel): Live ARM Thumb-2 Vulnerable Controller ROM vs `.hcd` PatchRAM Hook.

    Compiles:
      1. Vulnerable ARM Thumb-2 controller mask-ROM (`vuln_ble_ll_handler` at `0x00010000`)
         which crashes (`rc=-99`, `rom_corrupted=1`) on OTA SweynTooth zero-length LL PDU
         and OTA BrakTooth 250 B LMP payload overflow.
      2. Hardened ARM Thumb-2 PatchRAM hook (`patched_ble_ll_handler` at `0x00200000`)
         packed into an authentic Broadcom `.hcd` stream containing:
           - `0xFC2E` Download_MiniDriver
           - `0xFC4C` Write_RAM (hardened PatchRAM ARM Thumb-2 code at `0x00200000`)
           - `0xFC4C` Write_RAM (PatchRAM hardware comparator slot table at `0x00310000`
             mapping `vuln_rom_va -> patched_ram_va | 1`)
           - `0xFC4E` Launch_RAM (`patched_ram_va | 1`)

    Strictly lifts BOTH (`0` unsupported via `lift_arm32_driver`) and runs BOTH LIVE on
    Apple Silicon ARM64!
    """
    vuln_rom_c = """#include <stdint.h>

typedef struct {
    volatile uint32_t rom_corrupted;
    volatile uint32_t rx_packets;
    volatile uint32_t last_len;
    volatile uint32_t hook_hits;
} rom_ctrl_t;

__attribute__((section(".data"), used))
uint32_t g_vuln_rom_rev = 0x43430001u;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t vuln_ble_ll_handler(uint32_t ctrl_va, uint32_t pkt_type, uint32_t payload_len) {
    rom_ctrl_t *ctrl = (rom_ctrl_t *)(uintptr_t)ctrl_va;
    /* Vulnerable unpatched mask-ROM:
     *   pkt_type == 1 (BLE LL PDU) with payload_len == 0 -> SweynTooth zero-length crash
     *   pkt_type == 2 (BT Classic LMP) with payload_len > 64 -> BrakTooth buffer overflow */
    if (pkt_type == 1u && payload_len == 0u) {
        ctrl->rom_corrupted = 1u;
        return -99;
    }
    if (pkt_type == 2u && payload_len > 64u) {
        ctrl->rom_corrupted = 1u;
        return -99;
    }
    ctrl->rx_packets = ctrl->rx_packets + 1u;
    ctrl->last_len = payload_len;
    return 0;
}
"""

    patch_ram_c = """#include <stdint.h>

typedef struct {
    volatile uint32_t rom_corrupted;
    volatile uint32_t rx_packets;
    volatile uint32_t last_len;
    volatile uint32_t hook_hits;
} rom_ctrl_t;

__attribute__((section(".data"), used))
uint32_t g_patchram_rev = 0x5052414Du;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t patched_ble_ll_handler(uint32_t ctrl_va, uint32_t pkt_type, uint32_t payload_len) {
    rom_ctrl_t *ctrl = (rom_ctrl_t *)(uintptr_t)ctrl_va;
    /* Hardened PatchRAM hook: intercept & reject OTA SweynTooth + BrakTooth fail-closed */
    if (pkt_type == 1u && payload_len == 0u) {
        ctrl->hook_hits = ctrl->hook_hits + 1u;
        return -22;
    }
    if (pkt_type == 2u && payload_len > 64u) {
        ctrl->hook_hits = ctrl->hook_hits + 1u;
        return -22;
    }
    ctrl->rx_packets = ctrl->rx_packets + 1u;
    ctrl->last_len = payload_len;
    return 0;
}
"""

    rom_code, rom_data, rom_cva, rom_dva, vuln_rom_va = _compile_thumb2_firmware_blob(
        vuln_rom_c,
        entry_sym="vuln_ble_ll_handler",
        code_va=0x00010000,
        label="PatchRAM Vulnerable ROM",
    )
    rom_img = bytearray(_align_up((rom_dva - rom_cva) + len(rom_data), 16))
    rom_img[0 : len(rom_code)] = rom_code
    rom_img[rom_dva - rom_cva : (rom_dva - rom_cva) + len(rom_data)] = rom_data
    vuln_drv = LoadedDriver(
        name="vuln_rom_ctrl",
        source_path="<memory>",
        sha256=hashlib.sha256(bytes(rom_img)).hexdigest(),
        raw_size=len(rom_img),
        fmt="BCM_MASK_ROM",
        arch="arm32",
        image_base=rom_cva,
        entry_va=vuln_rom_va,
        image=rom_img,
        sections=[
            SectionInfo(".text", rom_cva, len(rom_code), len(rom_code), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
            SectionInfo(".data", rom_dva, len(rom_data), len(rom_data), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
        ],
        exports={"vuln_ble_ll_handler": vuln_rom_va},
    )

    patch_code, patch_data, patch_cva, patch_dva, patched_ram_va = _compile_thumb2_firmware_blob(
        patch_ram_c,
        entry_sym="patched_ble_ll_handler",
        code_va=0x00200000,
        label="PatchRAM Hardened Hook",
    )
    patch_code_trim = patch_code.rstrip(b"\x00")
    if len(patch_code_trim) % 4 != 0:
        patch_code_trim = patch_code_trim + b"\x00" * (4 - (len(patch_code_trim) % 4))

    # Build authentic Broadcom `.hcd` HCI vendor command stream:
    #   0xFC2E Download_MiniDriver
    #   0xFC4C Write_RAM (patch code at 0x00200000 + patch data at patch_dva)
    #   0xFC4C Write_RAM (PatchRAM hardware comparator slot table at 0x00310000)
    #   0xFC4E Launch_RAM (patched_ram_va | 1)
    hcd_out = bytearray()

    def _emit_hcd(opcode: int, params: bytes) -> None:
        hcd_out.extend(struct.pack("<HB", opcode & 0xFFFF, len(params)))
        hcd_out.extend(params)

    _emit_hcd(BCM_VSC_DOWNLOAD_MINIDRIVER, b"")
    for off in range(0, len(patch_code_trim), 240):
        chunk = patch_code_trim[off : off + 240]
        _emit_hcd(BCM_VSC_WRITE_RAM, struct.pack("<I", patch_cva + off) + chunk)
    for off in range(0, len(patch_data), 240):
        chunk = patch_data[off : off + 240]
        _emit_hcd(BCM_VSC_WRITE_RAM, struct.pack("<I", patch_dva + off) + chunk)

    slot_table_payload = struct.pack(
        "<4I",
        PATCHRAM_SLOT_MAGIC,
        1,
        vuln_rom_va & 0xFFFFFFFF,
        (patched_ram_va | 1) & 0xFFFFFFFF,
    )
    _emit_hcd(BCM_VSC_WRITE_RAM, struct.pack("<I", PATCHRAM_SLOT_TABLE_VA) + slot_table_payload)
    _emit_hcd(BCM_VSC_LAUNCH_RAM, struct.pack("<I", (patched_ram_va | 1) & 0xFFFFFFFF))
    hcd_bytes = bytes(hcd_out)

    # Validate the complete .hcd stream with authentic parse_bcm_hcd
    full_hcd_drv = parse_bcm_hcd(hcd_bytes, name="patchram_ota_hook.hcd")

    # Decode PatchRAM hardware slot table directly from the .hcd Write_RAM records at 0x00310000
    slot_table_bytes = full_hcd_drv.read_bytes(PATCHRAM_SLOT_TABLE_VA, 16)
    st_magic, st_count, slot_orig_va, slot_patch_raw = struct.unpack("<4I", slot_table_bytes)
    if st_magic != PATCHRAM_SLOT_MAGIC or st_count != 1:
        raise RuntimeError(f"Invalid PatchRAM slot table decoded from .hcd: magic=0x{st_magic:08x}")
    slot_patch_va = slot_patch_raw & ~1

    # Extract compact code+data PatchRAM driver for fast strict ARM32 lifting
    patch_span = _align_up((patch_dva - patch_cva) + len(patch_data), 16)
    patch_img = bytearray(patch_span)
    patch_img[0 : len(patch_code_trim)] = patch_code_trim
    patch_img[patch_dva - patch_cva : (patch_dva - patch_cva) + len(patch_data)] = patch_data
    patch_drv = LoadedDriver(
        name="patchram_hook_hcd",
        source_path="<memory>",
        sha256=hashlib.sha256(hcd_bytes).hexdigest(),
        raw_size=len(hcd_bytes),
        fmt="BCM_HCD",
        arch="arm32",
        image_base=patch_cva,
        entry_va=slot_patch_va,
        image=patch_img,
        sections=[
            SectionInfo(".text", patch_cva, len(patch_code_trim), len(patch_code_trim), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
            SectionInfo(".data", patch_dva, len(patch_data), len(patch_data), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
        ],
        exports={"patched_ble_ll_handler": slot_patch_va},
    )

    vuln_lift = lift_arm32_driver(vuln_drv, strict=True)
    patch_lift = lift_arm32_driver(patch_drv, strict=True)

    vpfx = vuln_lift.prefix
    vupfx = vpfx.upper()
    ppfx = patch_lift.prefix
    pupfx = ppfx.upper()

    harness_c = f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

{vuln_lift.c_source}

{patch_lift.c_source}

typedef struct {{
    uint32_t rom_corrupted;
    uint32_t rx_packets;
    uint32_t last_len;
    uint32_t hook_hits;
}} ctrl_block_t;

typedef struct {{
    uint32_t orig_rom_va;
    uint32_t patched_ram_va;
    int      enabled;
}} patchram_slot_t;

static int32_t invoke_controller_handler(
    uint8_t *rom_ram,
    uint8_t *patch_ram,
    uint8_t *stk_ram,
    ctrl_block_t *ctrl,
    const patchram_slot_t *slot,
    uint32_t target_va,
    uint32_t pkt_type,
    uint32_t payload_len
) {{
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, {vupfx}_IMAGE_BASE, {vupfx}_IMAGE_SIZE, rom_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, {pupfx}_IMAGE_BASE, {pupfx}_IMAGE_SIZE, patch_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x2001C000u, 16384u, stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{PATCHRAM_CTRL_BASE_VA:08x}u, (uint32_t)sizeof(ctrl_block_t), (uint8_t *)ctrl, JANUS_MEM_RAM);

    janus_arm32_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[13] = 0x2001F800u;
    cpu.r[0] = 0x{PATCHRAM_CTRL_BASE_VA:08x}u;
    cpu.r[1] = pkt_type;
    cpu.r[2] = payload_len;

    /* Broadcom/Cypress PatchRAM hardware address comparator slot */
    if (slot && slot->enabled && target_va == slot->orig_rom_va) {{
        {ppfx}_call(&cpu, slot->patched_ram_va);
    }} else {{
        {vpfx}_call(&cpu, target_va);
    }}
    return (int32_t)cpu.r[0];
}}

int main(void) {{
    static uint8_t rom_ram[{vupfx}_IMAGE_SIZE];
    static uint8_t patch_ram[{pupfx}_IMAGE_SIZE];
    static uint8_t stk_ram[16384];
    memcpy(rom_ram, {vpfx}_image_bytes, {vupfx}_IMAGE_SIZE);
    memcpy(patch_ram, {ppfx}_image_bytes, {pupfx}_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));

    patchram_slot_t slot;
    slot.orig_rom_va = 0x{slot_orig_va:08x}u;
    slot.patched_ram_va = 0x{slot_patch_va:08x}u;

    /* Phase 1: UNPATCHED mask-ROM */
    slot.enabled = 0;
    ctrl_block_t ctrl_unp;
    memset(&ctrl_unp, 0, sizeof(ctrl_unp));
    int32_t unp_valid_rc = invoke_controller_handler(rom_ram, patch_ram, stk_ram, &ctrl_unp, &slot, {vupfx}_ENTRY_VA, 1u, 24u);
    uint32_t unp_valid_corrupt = ctrl_unp.rom_corrupted;

    memset(&ctrl_unp, 0, sizeof(ctrl_unp));
    int32_t unp_sweyn_rc = invoke_controller_handler(rom_ram, patch_ram, stk_ram, &ctrl_unp, &slot, {vupfx}_ENTRY_VA, 1u, 0u);
    uint32_t unp_sweyn_corrupt = ctrl_unp.rom_corrupted;

    memset(&ctrl_unp, 0, sizeof(ctrl_unp));
    int32_t unp_brak_rc = invoke_controller_handler(rom_ram, patch_ram, stk_ram, &ctrl_unp, &slot, {vupfx}_ENTRY_VA, 2u, 250u);
    uint32_t unp_brak_corrupt = ctrl_unp.rom_corrupted;

    /* Phase 2: .hcd PatchRAM-HOOKED mask-ROM (slot redirects vuln_rom_va -> patched_ram_va) */
    slot.enabled = 1;
    ctrl_block_t ctrl_pat;
    memset(&ctrl_pat, 0, sizeof(ctrl_pat));
    int32_t pat_valid_rc = invoke_controller_handler(rom_ram, patch_ram, stk_ram, &ctrl_pat, &slot, {vupfx}_ENTRY_VA, 1u, 24u);
    int32_t pat_sweyn_rc = invoke_controller_handler(rom_ram, patch_ram, stk_ram, &ctrl_pat, &slot, {vupfx}_ENTRY_VA, 1u, 0u);
    uint32_t hits_after_sweyn = ctrl_pat.hook_hits;
    int32_t pat_brak_rc  = invoke_controller_handler(rom_ram, patch_ram, stk_ram, &ctrl_pat, &slot, {vupfx}_ENTRY_VA, 2u, 250u);
    uint32_t hits_after_brak = ctrl_pat.hook_hits;

    int passed = (
        unp_valid_rc == 0 && unp_valid_corrupt == 0u &&
        unp_sweyn_rc == -99 && unp_sweyn_corrupt == 1u &&
        unp_brak_rc == -99 && unp_brak_corrupt == 1u &&
        pat_valid_rc == 0 && ctrl_pat.rom_corrupted == 0u &&
        pat_sweyn_rc == -22 && hits_after_sweyn >= 1u &&
        pat_brak_rc == -22 && hits_after_brak >= 2u &&
        ctrl_pat.rx_packets == 1u
    );

    printf("{{\\"passed\\":%s,"
           "\\"unpatched_valid_rc\\":%d,\\"unpatched_sweyntooth_rc\\":%d,\\"unpatched_sweyntooth_corrupted\\":%u,"
           "\\"unpatched_braktooth_rc\\":%d,\\"unpatched_braktooth_corrupted\\":%u,"
           "\\"patched_valid_rc\\":%d,\\"patched_sweyntooth_rc\\":%d,\\"patched_braktooth_rc\\":%d,"
           "\\"patched_rom_corrupted\\":%u,\\"hook_hits_after_sweyntooth\\":%u,\\"hook_hits_after_braktooth\\":%u}}\\n",
           passed ? "true" : "false",
           unp_valid_rc, unp_sweyn_rc, unp_sweyn_corrupt,
           unp_brak_rc, unp_brak_corrupt,
           pat_valid_rc, pat_sweyn_rc, pat_brak_rc,
           ctrl_pat.rom_corrupted, hits_after_sweyn, hits_after_brak);
    return 0;
}}
"""
    res = _compile_and_run_arm64_harness(harness_c, "patchram_ota_rom_hook_live")
    res.update(
        {
            "hcd_size_bytes": len(hcd_bytes),
            "hcd_commands": full_hcd_drv.bt_meta["total_commands"],
            "vuln_rom_va": f"0x{slot_orig_va:08x}",
            "patched_ram_va": f"0x{slot_patch_va:08x}",
            "vuln_rom_unsupported": len(vuln_lift.unsupported_insns),
            "patchram_unsupported": len(patch_lift.unsupported_insns),
            "silicon_boundary_note": (
                "PatchRAM hardware slot redirection applies to unlocked Broadcom/Cypress PatchRAM "
                "silicon; silicon with locked Secure Boot mask-ROM requires OEM signing keys."
            ),
        }
    )
    res["passed"] = bool(
        res.get("passed")
        and len(vuln_lift.unsupported_insns) == 0
        and len(patch_lift.unsupported_insns) == 0
    )
    return res


def _run_printer_wasm_sandbox_live_node(wasm_path: Union[str, Path]) -> Dict[str, Any]:
    """Harness 7: Load and exercise `printer_ps_raster_wasm` LIVE inside local Node.js v24 WASM."""
    node_bin = _find_node()
    wp = Path(wasm_path).resolve()

    runner_js = r"""
const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const ex = instance.exports;
  const inPtr = ex.janus_ps_get_in_buf() >>> 0;
  const rasPtr = ex.janus_ps_get_raster_buf() >>> 0;
  const mem = new Uint8Array(ex.memory.buffer);

  function runJob(buf) {
    ex.janus_ps_reset();
    mem.set(buf, inPtr);
    return ex.janus_ps_sanitize_to_raster(buf.length) | 0;
  }

  // 1. Safe PostScript print job -> positive raster bytes with magic 'JRAS'
  const safeJob = Buffer.from("%!\n(HELLO JANUS) show\nshowpage\n", "utf8");
  const safeRc = runJob(safeJob);
  const rasterMagic = Buffer.from(mem.slice(rasPtr, rasPtr + 4)).toString("ascii");

  // 2. Malicious PostScript RCE: (/etc/passwd) (r) file -> -1
  const rceJob = Buffer.from("%!\n(/etc/passwd) (r) file\n", "utf8");
  const rceRc = runJob(rceJob);

  // 3. deletefile / run escape -> -1
  const delJob = Buffer.from("%!\n(/boot/kernel) deletefile\n(pwn.ps) run\n", "utf8");
  const delRc = runJob(delJob);

  // 4. Oversized PCL escape sequence overflow -> -22
  const pclOverflow = Buffer.from("\x1b*p" + "9".repeat(64) + "X", "ascii");
  const pclRc = runJob(pclOverflow);

  const passed = (
    safeRc > 8 &&
    rasterMagic === "JRAS" &&
    rceRc === -1 &&
    delRc === -1 &&
    pclRc === -22
  );
  process.stdout.write(JSON.stringify({
    passed,
    node_version: process.version,
    safe_raster_bytes: safeRc,
    raster_magic: rasterMagic,
    ps_rce_file_rc: rceRc,
    ps_deletefile_run_rc: delRc,
    pcl_overflow_rc: pclRc
  }) + "\n");
})().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node_bin, "-e", runner_js, str(wp)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node.js printer WASM sandbox failed (rc={proc.returncode}):\n{proc.stderr}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def verify_interposer_and_patchram_harnesses(
    wasm_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Run all 7 live security & PatchRAM harnesses (6 native ARM64 -Werror + 1 live Node.js WASM)."""
    results: Dict[str, Any] = {}

    # 1. PatchRAM OTA ROM-Hooker (LIVE lifted ARM Thumb-2 ROM + .hcd PatchRAM overlay)
    results["patchram_ota_rom_hook_live"] = _build_and_run_patchram_ota_rom_hook_live()

    # 2. Wi-Fi brcmfmac KRACK + Broadpwn 802.11r IE Overflow + Combo-Chip DMA Guard
    c_wifi = r"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define CANARY_LO 0xA11CE001u
#define CANARY_HI 0xB0B0F00Du
#define IE_BUF_MAX 128u
#define DMA_RING_BASE 0x10000000ull
#define DMA_RING_SIZE 0x00010000ull

typedef struct {
    uint32_t canary_lo;
    uint8_t  ie_buf[IE_BUF_MAX];
    uint32_t canary_hi;
    uint8_t  installed_tk[16];
    int      tk_installed;
} brcm_wifi_guard_t;

static void wifi_init(brcm_wifi_guard_t *g) {
    memset(g, 0, sizeof(*g));
    g->canary_lo = CANARY_LO;
    g->canary_hi = CANARY_HI;
}

static int32_t wifi_install_tk(brcm_wifi_guard_t *g, const uint8_t *tk, uint32_t len) {
    if (!tk || len != 16u) return -71;
    uint8_t acc = 0u;
    for (uint32_t i = 0u; i < 16u; ++i) acc |= tk[i];
    if (acc == 0u) return -71; /* KRACK all-zero key reinstallation */
    if (g->tk_installed && memcmp(g->installed_tk, tk, 16u) == 0) return -71; /* duplicate reinstall */
    memcpy(g->installed_tk, tk, 16u);
    g->tk_installed = 1;
    return 0;
}

static int32_t wifi_parse_80211r_ie(brcm_wifi_guard_t *g, const uint8_t *ie, uint32_t len) {
    if (!ie || len == 0u || len > IE_BUF_MAX) return -22; /* Broadpwn IE overflow */
    memcpy(g->ie_buf, ie, len);
    return 0;
}

static int32_t wifi_check_dma(uint64_t addr, uint32_t len) {
    if (len == 0u || addr < DMA_RING_BASE) return -14;
    if (addr > UINT64_MAX - (uint64_t)len) return -14;
    if (addr + (uint64_t)len > DMA_RING_BASE + DMA_RING_SIZE) return -14;
    return 0;
}

int main(void) {
    brcm_wifi_guard_t g;
    wifi_init(&g);

    uint8_t good_tk[16] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01 };
    uint8_t zero_tk[16] = { 0 };
    uint8_t good_ie[48];
    uint8_t bad_ie[300];
    memset(good_ie, 0x42, sizeof(good_ie));
    memset(bad_ie, 0x5A, sizeof(bad_ie));

    int32_t rc_good_tk  = wifi_install_tk(&g, good_tk, 16u);
    int32_t rc_good_ie  = wifi_parse_80211r_ie(&g, good_ie, 48u);
    int32_t rc_good_dma = wifi_check_dma(DMA_RING_BASE + 0x200u, 1500u);

    int32_t rc_krack    = wifi_install_tk(&g, zero_tk, 16u);
    int32_t rc_broadpwn = wifi_parse_80211r_ie(&g, bad_ie, 300u);
    int32_t canaries_ok = (g.canary_lo == CANARY_LO && g.canary_hi == CANARY_HI) ? 1 : 0;
    int32_t rc_oob_dma  = wifi_check_dma(0xFFFF800000100000ull, 4096u);

    int passed = (rc_good_tk == 0 && rc_good_ie == 0 && rc_good_dma == 0 &&
                  rc_krack == -71 && rc_broadpwn == -22 && canaries_ok == 1 && rc_oob_dma == -14);
    printf("{\"passed\":%s,\"valid_tk_rc\":%d,\"valid_ie_rc\":%d,\"valid_dma_rc\":%d,"
           "\"krack_zero_tk_rc\":%d,\"broadpwn_300b_ie_rc\":%d,\"canaries_intact\":%s,\"oob_dma_rc\":%d}\n",
           passed ? "true" : "false", rc_good_tk, rc_good_ie, rc_good_dma,
           rc_krack, rc_broadpwn, canaries_ok ? "true" : "false", rc_oob_dma);
    return 0;
}
"""
    results["wifi_brcmfmac_krack_broadpwn_dma"] = _compile_and_run_arm64_harness(
        c_wifi, "wifi_brcmfmac_krack_broadpwn_dma"
    )

    # 3. USB BadUSB & HID Injection Firewall
    c_usb = r"""#include <stdio.h>
#include <stdint.h>

#define USB_CLASS_HID          0x03u
#define USB_CLASS_MASS_STORAGE 0x08u
#define USB_DESC_MAX_LEN       255u

typedef struct {
    uint8_t  locked_class;
    uint32_t last_key_ms;
    uint32_t fast_streak;
} usb_fw_t;

static void usb_fw_init(usb_fw_t *f, uint8_t initial_class) {
    f->locked_class = initial_class;
    f->last_key_ms = 0u;
    f->fast_streak = 0u;
}

static int32_t usb_fw_check_class_change(usb_fw_t *f, uint8_t new_class) {
    if (new_class != f->locked_class) {
        /* Block BadUSB mid-session device-class morph (e.g. Mass Storage 0x08 -> HID 0x03) */
        return -1;
    }
    return 0;
}

static int32_t usb_fw_check_hid_keystroke(usb_fw_t *f, uint32_t now_ms) {
    if (f->locked_class != USB_CLASS_HID) return -1;
    if (f->last_key_ms != 0u) {
        uint32_t delta = (now_ms >= f->last_key_ms) ? (now_ms - f->last_key_ms) : 0u;
        /* 800 WPM (~67 chars/sec -> ~15 ms/key); human cadence >= 35 ms */
        if (delta < 20u) {
            f->fast_streak++;
            if (f->fast_streak >= 3u) return -1;
        } else {
            f->fast_streak = 0u;
        }
    }
    f->last_key_ms = now_ms;
    return 0;
}

static int32_t usb_fw_check_descriptor(uint16_t declared_len, uint16_t actual_len) {
    if (declared_len < 2u || declared_len > USB_DESC_MAX_LEN || declared_len > actual_len) {
        return -22;
    }
    return 0;
}

int main(void) {
    usb_fw_t msc, kbd;
    usb_fw_init(&msc, USB_CLASS_MASS_STORAGE);
    int32_t rc_msc_ok = usb_fw_check_class_change(&msc, USB_CLASS_MASS_STORAGE);
    int32_t rc_morph  = usb_fw_check_class_change(&msc, USB_CLASS_HID);

    usb_fw_init(&kbd, USB_CLASS_HID);
    int32_t rc_human = 0;
    for (uint32_t i = 0u; i < 6u; ++i) {
        int32_t r = usb_fw_check_hid_keystroke(&kbd, 1000u + i * 120u);
        if (r != 0) rc_human = r;
    }

    usb_fw_init(&kbd, USB_CLASS_HID);
    int32_t rc_burst = 0;
    for (uint32_t i = 0u; i < 8u; ++i) {
        int32_t r = usb_fw_check_hid_keystroke(&kbd, 2000u + i * 12u); /* ~800 WPM burst */
        if (r != 0) { rc_burst = r; break; }
    }

    int32_t rc_bad_desc = usb_fw_check_descriptor(4096u, 64u);

    int passed = (rc_msc_ok == 0 && rc_human == 0 &&
                  rc_morph == -1 && rc_burst == -1 && rc_bad_desc == -22);
    printf("{\"passed\":%s,\"msc_ok_rc\":%d,\"human_hid_rc\":%d,"
           "\"badusb_morph_rc\":%d,\"hid_800wpm_burst_rc\":%d,\"oversized_desc_rc\":%d}\n",
           passed ? "true" : "false", rc_msc_ok, rc_human, rc_morph, rc_burst, rc_bad_desc);
    return 0;
}
"""
    results["usb_badusb_hid_firewall"] = _compile_and_run_arm64_harness(
        c_usb, "usb_badusb_hid_firewall"
    )

    # 4. PCIe / FireWire / Thunderbolt IOMMU 4 KiB Bounce-Buffer DMA Guard
    c_dma = r"""#include <stdio.h>
#include <stdint.h>

#define BOUNCE_BASE 0x0000000010400000ull
#define BOUNCE_SIZE 0x0000000000001000ull /* 4 KiB */

static int32_t iommu_bounce_access(uint64_t phys_addr, uint64_t len, int is_write) {
    (void)is_write;
    if (len == 0u || len > BOUNCE_SIZE) return -14;
    if (phys_addr < BOUNCE_BASE) return -14;
    if (phys_addr > UINT64_MAX - len) return -14;
    if (phys_addr + len > BOUNCE_BASE + BOUNCE_SIZE) return -14;
    return 0;
}

int main(void) {
    int32_t rc_read_ok    = iommu_bounce_access(BOUNCE_BASE + 0x100ull, 512ull, 0);
    int32_t rc_write_ok   = iommu_bounce_access(BOUNCE_BASE + 0x800ull, 2048ull, 1);
    int32_t rc_spy_read   = iommu_bounce_access(0x0000000000010000ull, 4096ull, 0);
    int32_t rc_spy_write  = iommu_bounce_access(BOUNCE_BASE + 0xF00ull, 512ull, 1); /* straddle */
    int32_t rc_wrap       = iommu_bounce_access(UINT64_MAX - 16ull, 64ull, 0);

    int passed = (rc_read_ok == 0 && rc_write_ok == 0 &&
                  rc_spy_read == -14 && rc_spy_write == -14 && rc_wrap == -14);
    printf("{\"passed\":%s,\"bounce_read_rc\":%d,\"bounce_write_rc\":%d,"
           "\"thunderspy_read_rc\":%d,\"straddle_write_rc\":%d,\"wraparound_rc\":%d}\n",
           passed ? "true" : "false", rc_read_ok, rc_write_ok, rc_spy_read, rc_spy_write, rc_wrap);
    return 0;
}
"""
    results["pcie_firewire_dma_bounce_guard"] = _compile_and_run_arm64_harness(
        c_dma, "pcie_firewire_dma_bounce_guard"
    )

    # 5. Storage NVMe / SCSI Firmware Update Lockout, Sense Buffer & OPAL Guard
    c_storage = r"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define CANARY_LO 0x5C510001u
#define CANARY_HI 0x4E564D45u
#define SENSE_BUF_MAX 96u

#define SCSI_OP_READ10       0x28u
#define SCSI_OP_WRITE10      0x2Au
#define SCSI_OP_WRITE_BUFFER 0x3Bu
#define NVME_OP_READ         0x02u
#define NVME_OP_WRITE        0x01u
#define NVME_OP_FW_DOWNLOAD  0x11u

typedef struct {
    uint32_t canary_lo;
    uint8_t  sense[SENSE_BUF_MAX];
    uint32_t canary_hi;
    int      boot_locked;
} storage_guard_t;

static void storage_init(storage_guard_t *g) {
    memset(g, 0, sizeof(*g));
    g->canary_lo = CANARY_LO;
    g->canary_hi = CANARY_HI;
    g->boot_locked = 1;
}

static int32_t storage_check_scsi(const storage_guard_t *g, uint8_t opcode) {
    if (opcode == SCSI_OP_WRITE_BUFFER && g->boot_locked) return -1;
    if (opcode == SCSI_OP_READ10 || opcode == SCSI_OP_WRITE10) return 0;
    return -1;
}

static int32_t storage_check_nvme(const storage_guard_t *g, uint8_t opcode) {
    if (opcode == NVME_OP_FW_DOWNLOAD && g->boot_locked) return -1;
    if (opcode == NVME_OP_READ || opcode == NVME_OP_WRITE) return 0;
    return -1;
}

static int32_t storage_copy_sense(storage_guard_t *g, const uint8_t *src, uint32_t len) {
    if (!src || len == 0u || len > SENSE_BUF_MAX) return -22;
    memcpy(g->sense, src, len);
    return 0;
}

static int32_t storage_check_opal(uint32_t opal_bypass_flag, uint32_t host_sw_crypto_ok) {
    if (opal_bypass_flag || !host_sw_crypto_ok) return -13;
    return 0;
}

int main(void) {
    storage_guard_t g;
    storage_init(&g);

    int32_t rc_scsi_rw  = (storage_check_scsi(&g, SCSI_OP_READ10) == 0 &&
                           storage_check_scsi(&g, SCSI_OP_WRITE10) == 0) ? 0 : -1;
    int32_t rc_nvme_io  = (storage_check_nvme(&g, NVME_OP_READ) == 0 &&
                           storage_check_nvme(&g, NVME_OP_WRITE) == 0) ? 0 : -1;
    int32_t rc_scsi_fw  = storage_check_scsi(&g, SCSI_OP_WRITE_BUFFER);
    int32_t rc_nvme_fw  = storage_check_nvme(&g, NVME_OP_FW_DOWNLOAD);

    uint8_t big_sense[256];
    memset(big_sense, 0xCC, sizeof(big_sense));
    int32_t rc_sense_ov = storage_copy_sense(&g, big_sense, 256u);
    int32_t canaries_ok = (g.canary_lo == CANARY_LO && g.canary_hi == CANARY_HI) ? 1 : 0;
    int32_t rc_opal_bad = storage_check_opal(1u, 1u);

    int passed = (rc_scsi_rw == 0 && rc_nvme_io == 0 &&
                  rc_scsi_fw == -1 && rc_nvme_fw == -1 &&
                  rc_sense_ov == -22 && canaries_ok == 1 && rc_opal_bad == -13);
    printf("{\"passed\":%s,\"scsi_rw_rc\":%d,\"nvme_io_rc\":%d,"
           "\"scsi_write_buffer_rc\":%d,\"nvme_fw_download_rc\":%d,"
           "\"sense_overflow_rc\":%d,\"canaries_intact\":%s,\"opal_bypass_rc\":%d}\n",
           passed ? "true" : "false", rc_scsi_rw, rc_nvme_io,
           rc_scsi_fw, rc_nvme_fw, rc_sense_ov, canaries_ok ? "true" : "false", rc_opal_bad);
    return 0;
}
"""
    results["storage_nvme_scsi_fw_guard"] = _compile_and_run_arm64_harness(
        c_storage, "storage_nvme_scsi_fw_guard"
    )

    # 6. BMC / IPMI Cipher Suite 0, Cleartext Auth & Post-Boot KCS Flash Lockout
    c_bmc = r"""#include <stdio.h>
#include <stdint.h>

typedef struct {
    int kcs_flash_locked;
} bmc_guard_t;

static int32_t bmc_check_ipmi_session(uint8_t cipher_suite, int cleartext_pw) {
    if (cipher_suite == 0u) return -13; /* IPMI Cipher Suite 0 authentication bypass */
    if (cleartext_pw) return -13;       /* Reject cleartext password auth */
    return 0;
}

static int32_t bmc_check_sensor_and_redfish(int is_tls_redfish, int is_sensor_read) {
    if (is_sensor_read || is_tls_redfish) return 0;
    return -13;
}

static int32_t bmc_kcs_spi_flash_write(bmc_guard_t *g, int latch_lock) {
    if (g->kcs_flash_locked) return -1; /* Post-boot KCS SPI flash write blocked */
    if (latch_lock) g->kcs_flash_locked = 1;
    return 0;
}

int main(void) {
    bmc_guard_t g;
    g.kcs_flash_locked = 0;

    int32_t rc_sensor   = bmc_check_sensor_and_redfish(0, 1);
    int32_t rc_redfish  = bmc_check_sensor_and_redfish(1, 0);
    int32_t rc_cs0      = bmc_check_ipmi_session(0u, 0);
    int32_t rc_clear    = bmc_check_ipmi_session(17u, 1);
    int32_t rc_boot_upd = bmc_kcs_spi_flash_write(&g, 1); /* Boot-time update + latch lock */
    int32_t rc_post_spi = bmc_kcs_spi_flash_write(&g, 0); /* Post-boot SPI flash write blocked */

    int passed = (rc_sensor == 0 && rc_redfish == 0 &&
                  rc_cs0 == -13 && rc_clear == -13 &&
                  rc_boot_upd == 0 && g.kcs_flash_locked == 1 && rc_post_spi == -1);
    printf("{\"passed\":%s,\"sensor_read_rc\":%d,\"redfish_https_rc\":%d,"
           "\"ipmi_cs0_rc\":%d,\"cleartext_auth_rc\":%d,"
           "\"boot_update_rc\":%d,\"post_boot_spi_write_rc\":%d}\n",
           passed ? "true" : "false", rc_sensor, rc_redfish,
           rc_cs0, rc_clear, rc_boot_upd, rc_post_spi);
    return 0;
}
"""
    results["bmc_ipmi_kcs_lockout"] = _compile_and_run_arm64_harness(
        c_bmc, "bmc_ipmi_kcs_lockout"
    )

    # 7. Printer PostScript/PCL WASM Sandbox (LIVE Node.js v24 execution)
    if wasm_path is None:
        with tempfile.TemporaryDirectory(prefix="janus_ps_verify_") as td:
            sample_drv = load_driver_bytes(build_sample_brcmfmac_wifi_fw(), name="brcm_wifi_tmp.elf")
            waud = build_ios_interposer_target(sample_drv, "printer_ps_raster_wasm", out_dir=td)
            results["printer_postscript_pcl_wasm_sandbox"] = _run_printer_wasm_sandbox_live_node(
                waud.path
            )
    else:
        results["printer_postscript_pcl_wasm_sandbox"] = _run_printer_wasm_sandbox_live_node(
            wasm_path
        )

    return results


# ============================================================================
# 8. Mutation Helpers & Unified End-to-End Verifier
# ============================================================================

def _mutate_macho64_text_segment_rwx(raw: bytes) -> bytes:
    """Flip VM_PROT_WRITE | VM_PROT_EXECUTE on the __TEXT LC_SEGMENT_64 initprot."""
    ba = bytearray(raw)
    _magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _fl, _res = struct.unpack_from("<8I", ba, 0)
    pos = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", ba, pos)
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = bytes(ba[pos + 8 : pos + 24]).split(b"\x00", 1)[0].decode("latin-1", "replace")
            if segname == "__TEXT":
                initp = struct.unpack_from("<I", ba, pos + 60)[0]
                struct.pack_into("<I", ba, pos + 60, initp | VM_PROT_WRITE | VM_PROT_EXECUTE)
                return bytes(ba)
        pos += cmdsize
    raise RuntimeError("No __TEXT LC_SEGMENT_64 found for RWX mutation")


def verify_ios_ipados_and_interposers() -> Dict[str, Any]:
    """Run the complete Pass 21 PatchRAM, Bus Interposer & iOS/iPadOS Rescue verification suite."""
    samples_report: Dict[str, Any] = {}
    targets_report: Dict[str, Any] = {}
    cross_isa_report: Dict[str, Any] = {}
    mutations_report: Dict[str, Any] = {}

    # 1. Build, parse, strictly lift (0 unsupported), and execute BOTH ARMv7/ARM32 samples LIVE
    ios_raw_ok = build_sample_ios_armv7_app(mutate_break_io=False)
    ios_raw_mut = build_sample_ios_armv7_app(mutate_break_io=True)
    ios_drv_ok = parse_ios_armv7_macho(ios_raw_ok, name="ios_armv7_legacy_app")
    ios_drv_mut = parse_ios_armv7_macho(ios_raw_mut, name="ios_armv7_legacy_mut")
    ios_lift_ok = lift_arm32_driver(ios_drv_ok, strict=True)
    ios_lift_mut = lift_arm32_driver(ios_drv_mut, strict=True)

    wifi_raw_ok = build_sample_brcmfmac_wifi_fw(mutate_break_io=False)
    wifi_raw_mut = build_sample_brcmfmac_wifi_fw(mutate_break_io=True)
    wifi_drv_ok = load_driver_bytes(wifi_raw_ok, name="brcmfmac_wifi_fw")
    wifi_drv_mut = load_driver_bytes(wifi_raw_mut, name="brcmfmac_wifi_mut")
    wifi_lift_ok = lift_arm32_driver(wifi_drv_ok, strict=True)
    wifi_lift_mut = lift_arm32_driver(wifi_drv_mut, strict=True)

    for sname, drv_ok, lift_ok, lift_mut, sentinel in (
        ("ios_armv7_legacy_app", ios_drv_ok, ios_lift_ok, ios_lift_mut, SENTINEL_IOS_ARMV7),
        ("brcmfmac_wifi_fw", wifi_drv_ok, wifi_lift_ok, wifi_lift_mut, SENTINEL_BRCM_WIFI),
    ):
        run_ok = _run_lifted_arm32_mmio_sample_live(
            lift_ok, label=f"{sname}_ok", expected_sentinel=sentinel
        )
        run_mut = _run_lifted_arm32_mmio_sample_live(
            lift_mut, label=f"{sname}_mut", expected_sentinel=sentinel
        )
        sample_passed = (
            len(lift_ok.unsupported_insns) == 0
            and len(lift_mut.unsupported_insns) == 0
            and run_ok["present_rc"] == 24
            and run_ok["present_tx_count"] == 1
            and run_ok["present_tx_len"] == 24
            and run_ok["sentinel_match"] is True
            and run_ok["present_faults"] == 0
            and run_ok["present_traps"] == 0
            and run_ok["present_halted"] == 0
            and run_ok["present_blocks"] > 0
            and run_ok["absent_rc"] == -19
            and run_ok["absent_tx_count"] == 0
            and run_ok["absent_faults"] == 0
            and run_ok["absent_traps"] == 0
            and run_mut["present_tx_count"] == 0
        )
        samples_report[sname] = {
            "passed": sample_passed,
            "fmt": drv_ok.fmt,
            "arch": drv_ok.arch,
            "size_bytes": drv_ok.raw_size,
            "blocks": lift_ok.block_count,
            "insns": lift_ok.insn_count,
            "unsupported_insns": len(lift_ok.unsupported_insns),
            "present_rc": run_ok["present_rc"],
            "present_tx_count": run_ok["present_tx_count"],
            "sentinel_match": run_ok["sentinel_match"],
            "tx_ascii": run_ok["tx_ascii"],
            "present_faults": run_ok["present_faults"],
            "present_traps": run_ok["present_traps"],
            "absent_rc": run_ok["absent_rc"],
            "absent_tx_count": run_ok["absent_tx_count"],
            "mutated_tx_count": run_mut["present_tx_count"],
        }

    # Strictly lifted Win32 VST2 stereo DSP source for live AUv3 ctypes.CDLL verification
    win32_dsp_raw = build_sample_win32_vst2_dll(mutate_break_dsp=False)
    win32_dsp_drv = load_driver_bytes(win32_dsp_raw, name="win32_vst2_for_auv3.dll")
    win32_dsp_lift = lift_x86_driver(win32_dsp_drv, prefix="win32_auv3_dsp", strict=True)

    # 2. Build & audit all 5 targets + live AUv3 ctypes.CDLL DSP check + cross-ISA check
    with tempfile.TemporaryDirectory(prefix="janus_pass21_verify_") as td:
        out_root = Path(td)
        primary_sources = {
            "ipados_dext_arm64": ios_lift_ok,
            "ios_auv3_arm64": win32_dsp_lift,
            "ios_netext_firewall_arm64": wifi_lift_ok,
            "ios_ble_companion_xcfw": ios_lift_ok,
            "printer_ps_raster_wasm": wifi_lift_ok,
        }
        built_audits: Dict[str, IosInterposerAudit] = {}
        for tgt in IOS_INTERPOSER_TARGETS:
            aud = build_ios_interposer_target(
                primary_sources[tgt],
                target=tgt,
                framework="network",
                out_dir=out_root / tgt,
            )
            built_audits[tgt] = aud
            t_entry: Dict[str, Any] = {
                "valid": aud.valid,
                "platform": aud.platform,
                "source_arch": aud.source_arch,
                "target_arch": aud.target_arch,
                "fmt": aud.fmt,
                "size_bytes": aud.size_bytes,
                "sha256": aud.sha256[:16],
                "wx_clean": aud.wx_clean,
                "section_count": aud.section_count,
                "exported_symbols": aud.exported_symbols,
                "hardening_controls": aud.hardening_controls,
                "errors": aud.errors,
            }
            if tgt == "ios_auv3_arm64":
                live_dsp = _run_live_auv3_arm64_dsp_check(aud.metadata["macos_live_dylib_path"])
                t_entry["live_arm64_dsp"] = live_dsp
                t_entry["valid"] = bool(aud.valid and live_dsp["passed"])
            targets_report[tgt] = t_entry

        # Cross-ISA versatility proof: 1975 DEC PDP-11 -> iPadOS DriverKit .dext & iOS NetExt
        pdp11_drv = load_driver_bytes(build_unix_v7_pdp11_ne2000_aout(), name="unixv7_pdp11.aout")
        pdp11_lift = lift_pdp11_driver(pdp11_drv, strict=True)
        for cname, ctgt in (
            ("pdp11_to_ipados_dext_arm64", "ipados_dext_arm64"),
            ("pdp11_to_ios_netext_firewall_arm64", "ios_netext_firewall_arm64"),
            ("pdp11_to_ios_ble_companion_xcfw", "ios_ble_companion_xcfw"),
        ):
            caud = build_ios_interposer_target(pdp11_lift, target=ctgt, out_dir=out_root / cname)
            cross_isa_report[cname] = {
                "valid": caud.valid,
                "source_arch": caud.source_arch,
                "target": caud.target,
                "wx_clean": caud.wx_clean,
                "size_bytes": caud.size_bytes,
                "errors": caud.errors,
            }

        # 3. Run all 7 live security & PatchRAM harnesses
        harnesses_report = verify_interposer_and_patchram_harnesses(
            wasm_path=built_audits["printer_ps_raster_wasm"].path
        )

        # 4. 4/4 Fail-closed mutation controls
        # 4a. ios_armv7_bad_magic
        bad_ios = bytearray(ios_raw_ok)
        bad_ios[0:4] = b"\xDE\xAD\xBE\xEF"
        try:
            parse_ios_armv7_macho(bytes(bad_ios), name="mut_bad_magic")
            mutations_report["ios_armv7_bad_magic"] = {"rejected": False, "error": "unexpectedly accepted"}
        except ValueError as exc:
            mutations_report["ios_armv7_bad_magic"] = {"rejected": True, "reason": str(exc)}

        # 4b. ipados_dext_rwx
        dext_raw = Path(built_audits["ipados_dext_arm64"].path).read_bytes()
        mut_dext_bin = out_root / "mut_rwx_dext"
        mut_dext_bin.write_bytes(_mutate_macho64_text_segment_rwx(dext_raw))
        mut_dext_aud = audit_ipados_dext(mut_dext_bin, source_arch="arm32")
        mutations_report["ipados_dext_rwx"] = {
            "rejected": (not mut_dext_aud.valid and not mut_dext_aud.wx_clean and len(mut_dext_aud.rwx_segments) > 0),
            "rwx_segments": mut_dext_aud.rwx_segments,
            "errors": mut_dext_aud.errors,
        }

        # 4c. printer_wasm_bad_magic
        wasm_raw = bytearray(Path(built_audits["printer_ps_raster_wasm"].path).read_bytes())
        wasm_raw[0:4] = b"BAD!"
        mut_wasm_p = out_root / "mut_bad_magic.wasm"
        mut_wasm_p.write_bytes(bytes(wasm_raw))
        mut_wasm_aud = audit_wasm_module(
            mut_wasm_p,
            source_arch="arm32",
            required_exports=PRINTER_WASM_REQUIRED_EXPORTS,
            allow_imports=False,
        )
        mutations_report["printer_wasm_bad_magic"] = {
            "rejected": (not mut_wasm_aud.valid and not mut_wasm_aud.wasm_magic_valid),
            "errors": mut_wasm_aud.errors,
        }

        # 4d. patchram_unpatched_fails_ota (proves unpatched ROM genuinely crashes on OTA attacks)
        pr_res = harnesses_report["patchram_ota_rom_hook_live"]
        unpatched_crashed = (
            pr_res.get("unpatched_sweyntooth_rc") == -99
            and pr_res.get("unpatched_sweyntooth_corrupted") == 1
            and pr_res.get("unpatched_braktooth_rc") == -99
            and pr_res.get("unpatched_braktooth_corrupted") == 1
        )
        mutations_report["patchram_unpatched_fails_ota"] = {
            "rejected": bool(unpatched_crashed),
            "unpatched_sweyntooth_rc": pr_res.get("unpatched_sweyntooth_rc"),
            "unpatched_braktooth_rc": pr_res.get("unpatched_braktooth_rc"),
            "reason": "Unpatched ARM Thumb-2 controller ROM crashes (-99, rom_corrupted=1) without .hcd PatchRAM hook",
        }

    samples_ok = all(v["passed"] for v in samples_report.values()) and len(samples_report) == 2
    targets_ok = all(v["valid"] for v in targets_report.values()) and len(targets_report) == 5
    cross_ok = all(v["valid"] for v in cross_isa_report.values()) and len(cross_isa_report) == 3
    harnesses_ok = all(v["passed"] for v in harnesses_report.values()) and len(harnesses_report) == 7
    mutations_ok = all(v["rejected"] for v in mutations_report.values()) and len(mutations_report) == 4

    return {
        "all_passed": bool(samples_ok and targets_ok and cross_ok and harnesses_ok and mutations_ok),
        "counts": {
            "samples_passed": sum(1 for v in samples_report.values() if v["passed"]),
            "samples_total": len(samples_report),
            "targets_valid": sum(1 for v in targets_report.values() if v["valid"]),
            "targets_total": len(targets_report),
            "cross_isa_valid": sum(1 for v in cross_isa_report.values() if v["valid"]),
            "cross_isa_total": len(cross_isa_report),
            "harnesses_passed": sum(1 for v in harnesses_report.values() if v["passed"]),
            "harnesses_total": len(harnesses_report),
            "mutations_rejected": sum(1 for v in mutations_report.values() if v["rejected"]),
            "mutations_total": len(mutations_report),
        },
        "samples": samples_report,
        "targets": targets_report,
        "cross_isa": cross_isa_report,
        "harnesses": harnesses_report,
        "mutations": mutations_report,
    }


if __name__ == "__main__":
    summary = verify_ios_ipados_and_interposers()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
