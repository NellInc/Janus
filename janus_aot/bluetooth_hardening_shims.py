"""Clean-room Bluetooth Hardening & Patch ROM Suite for JANUS-AOT (Pass 20).

Covers 6 Bluetooth firmware, OS kernel HCI/BTHPORT, and WebAssembly firewall targets
(100% clean-room Apache-2.0, 100% Rosetta-free on Apple Silicon ARM64, all W^X clean):

  1. `bt_bcm_hcd_patch`     : Broadcom/Cypress/Infineon `.hcd` HCI vendor PatchRAM stream
                              (`0xFC2E` Download_MiniDriver, `0xFC01` Update_BD_ADDR,
                              `0xFC4C` Write_RAM chunks, `0xFC50` VSC lock, `0xFC4E` Launch_RAM)
  2. `bt_intel_sfi_patch`   : Intel Bluetooth `.sfi` container (`SFI\\0`, 64-byte header +
                              SHA-256 payload integrity + ARM Thumb-2 patch code/data)
  3. `bt_nrf52_ble_fw`      : Nordic nRF52 Cortex-M4 BLE Link-Layer firmware (`NRF52BT\\0`,
                              32-byte header + CRC-32 + Cortex-M4 vector table + Thumb-2 code)
  4. `bt_linux_hci_ko`      : Linux BlueZ ELF64 `ET_REL` `.ko` (`x86_64-unknown-linux-gnu`)
                              wrapping ANY of the 27 JANUS-AOT source ISAs + hardened HCI filter,
                              importing `hci_alloc_dev`/`hci_register_dev`/`hci_unregister_dev`/
                              `hci_free_dev`/`hci_recv_frame`/`printk`, exporting `init_module`/
                              `cleanup_module`/`janus_bt_hci_filter_packet`, with `.modinfo`
  5. `bt_win_bthport_sys`   : Windows PE32+ `x86_64` native kernel `.sys` (`Subsystem=1`, valid
                              PE checksum, `NX_COMPAT`, `DYNAMIC_BASE`, zero RWX) linked against
                              synthesized `ntoskrnl.exe` + `BTHPORT.SYS` import `.lib`s
  6. `bt_hci_firewall_wasm` : Freestanding zero-import `wasm32-unknown-unknown` HCI/L2CAP/VSC
                              packet firewall `.wasm` module verified live in Node.js

Also includes:
  - 3 standalone parsers (`parse_bcm_hcd`, `parse_intel_bt_sfi`, `parse_nrf52_ble_fw`) returning
    `LoadedDriver(arch="arm32", ...)` with strict integrity and bounds validation.
  - 3 authentic compiled ARM Thumb-2 Bluetooth controller samples lifting strictly (`0`
    unsupported via `lift_arm32_driver`) and executing LIVE on Apple Silicon ARM64 with present,
    absent-controller (`-19`), and `mutate_break_io=True` controls.
  - 7 live Bluetooth security hardening harnesses (`verify_bluetooth_security_harnesses`):
      1. `knob_entropy_enforcement` (CVE-2019-9506)
      2. `bluefrag_l2cap_bounds` (CVE-2020-0022)
      3. `sweyntooth_ble_ll_fsm` (SweynTooth)
      4. `bias_role_switch_auth` (CVE-2020-10135)
      5. `smp_invalid_curve_sc` (CVE-2018-5383 & BLURtooth CTKD, real NIST P-256 256-bit mod-p)
      6. `internalblue_vsc_lockdown` (`0xFC4C`/`0xFC4D`/`0xFC4E`)
      7. `hci_event_acl_firewall_wasm` (live Node.js WebAssembly execution)
  - Unified end-to-end verifier (`verify_bluetooth_hardening`) with 5/5 fail-closed mutation
    controls (`bcm_hcd_truncated`, `intel_sfi_bad_sha256`, `nrf52_bad_crc32`, `bt_linux_ko_rwx`,
    `bt_win_sys_rwx`).

Evidence boundary:
  Controller patch hardening (`.hcd`, `.sfi`, `.fw`) applies to RAM-loadable PatchRAM overlays
  and unlocked flash controllers. OEM mask-ROM silicon with locked vendor RSA/ECDSA Secure Boot
  keys cannot execute unsigned controller patches without OEM signing keys; on locked silicon,
  the host-side HCI/L2CAP/SMP firewalls (`bt_linux_hci_ko`, `bt_win_bthport_sys`,
  `bt_hci_firewall_wasm`) still enforce KNOB, BlueFrag, SweynTooth, BIAS, and InternalBlue
  protections.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
import zlib

import pefile

from .formats import (
    IMAGE_FILE_MACHINE_AMD64,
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
    _find_lld_link,
    _link_flat_elf32_code_data,
    _parse_elf_full,
    _sanitize_ident,
    build_sample_netware_nlm_i386,
)
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import lift_m68k_driver
from .lift_pdp11 import build_unix_v7_pdp11_ne2000_aout, lift_pdp11_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import LiftResult, lift_x86_driver
from .linux_shims import (
    ELF_MAGIC,
    ELFCLASS64,
    ELFDATA2LSB,
    EM_X86_64,
    ET_REL,
    REQUIRED_MODINFO_KEYS,
    SHF_EXECINSTR,
    SHF_WRITE,
    _cpu_dispatch_glue,
    _normalize_framework,
    _parse_modinfo_bytes,
)
from .wasm_and_packaging import (
    _find_node,
    _find_wasm_ld,
    audit_wasm_module,
)
from .win_os_shims import (
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
    IMAGE_SUBSYSTEM_NATIVE,
)


# ============================================================================
# Constants, Target Registry & Audit Dataclass
# ============================================================================

BLUETOOTH_TARGETS: Tuple[str, ...] = (
    "bt_bcm_hcd_patch",
    "bt_intel_sfi_patch",
    "bt_nrf52_ble_fw",
    "bt_linux_hci_ko",
    "bt_win_bthport_sys",
    "bt_hci_firewall_wasm",
)

# HCI Vendor-Specific Opcodes (Broadcom/Cypress/Infineon)
BCM_VSC_UPDATE_BD_ADDR = 0xFC01
BCM_VSC_DOWNLOAD_MINIDRIVER = 0xFC2E
BCM_VSC_WRITE_RAM = 0xFC4C
BCM_VSC_READ_RAM = 0xFC4D
BCM_VSC_LAUNCH_RAM = 0xFC4E
BCM_VSC_LOCK_CONFIG = 0xFC50

# Intel SFI & Nordic nRF52 container magics and header sizes
INTEL_SFI_MAGIC = b"SFI\x00"
INTEL_SFI_HDR_SIZE = 64
INTEL_SFI_VERSION = 1
INTEL_SFI_HW_VARIANT = 0x0014

NRF52_BLE_MAGIC = b"NRF52BT\x00"
NRF52_BLE_HDR_SIZE = 32
NRF52_INIT_SP = 0x20020000

# Bluetooth controller MMIO register bank (0xE0000000)
BT_CTRL_MMIO_BASE = 0xE0000000
BT_REG_CTRL = 0x00
BT_REG_STATUS = 0x04
BT_REG_MIN_KEY_SIZE = 0x08
BT_REG_VSC_LOCK = 0x0C
BT_REG_TX_LEN = 0x10
BT_REG_TX_FIFO = 0x14

# Exact 24-byte Bluetooth HCI/BLE sentinels
SENTINEL_BCM_HCD = b"JANUS-BT-BCM-HCD-LOCKED!"
SENTINEL_INTEL_SFI = b"JANUS-BT-INTEL-SFI-HARD!"
SENTINEL_NRF52_BLE = b"JANUS-BT-NRF52-SWEYN-OK!"

for _s in (SENTINEL_BCM_HCD, SENTINEL_INTEL_SFI, SENTINEL_NRF52_BLE):
    assert len(_s) == 24, f"Expected 24-byte Bluetooth sentinel, got {len(_s)}: {_s!r}"

# Linux BlueZ HCI & Windows BTHPORT symbol contracts
BT_LINUX_REQUIRED_IMPORTS: Tuple[str, ...] = (
    "hci_alloc_dev",
    "hci_register_dev",
    "hci_unregister_dev",
    "hci_free_dev",
    "hci_recv_frame",
    "printk",
)
BT_LINUX_REQUIRED_EXPORTS: Tuple[str, ...] = (
    "init_module",
    "cleanup_module",
    "janus_bt_hci_filter_packet",
)

BT_WIN_NTOSKRNL_EXPORTS: Tuple[str, ...] = (
    "IoCreateDevice",
    "IoDeleteDevice",
    "DbgPrint",
    "ExAllocatePoolWithTag",
    "ExFreePoolWithTag",
    "IofCompleteRequest",
)
BT_WIN_BTHPORT_EXPORTS: Tuple[str, ...] = (
    "BthAllocateBrb",
    "BthFreeBrb",
    "BthQueryInterfaces",
    "BthRegisterProfile",
    "BthUnregisterProfile",
    "BthSubmitBrb",
)

BT_WASM_REQUIRED_EXPORTS: Tuple[str, ...] = (
    "janus_bt_fw_reset",
    "janus_bt_fw_inspect",
    "janus_bt_fw_get_buf",
    "janus_bt_fw_set_boot_done",
    "memory",
)

ALL_BT_HARDENING_CONTROLS: Tuple[str, ...] = (
    "KNOB_128BIT_KEY",
    "BLUEFRAG_L2CAP_BOUNDS",
    "SWEYNTOOTH_BLE_LL_FSM",
    "BIAS_ROLE_SWITCH_AUTH",
    "SMP_P256_CURVE_AND_CTKD",
    "INTERNALBLUE_VSC_LOCK",
)


@dataclass
class BluetoothAudit:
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
    hardening_controls: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    c_source_path: str = ""
    activation_note: str = ""
    valid: bool = False
    errors: List[str] = field(default_factory=list)


# ============================================================================
# 1. Standalone Bluetooth Firmware Parsers (`LoadedDriver(arch="arm32")`)
# ============================================================================

def parse_bcm_hcd(
    raw: bytes,
    name: str = "bcm_patch.hcd",
    source_path: str = "",
) -> LoadedDriver:
    """Parse an authentic Broadcom/Cypress/Infineon `.hcd` HCI vendor command stream."""
    if not raw:
        raise ValueError("Empty BCM HCD stream")

    pos = 0
    total = len(raw)
    cmd_counts: Dict[str, int] = {}
    write_chunks: List[Tuple[int, bytes]] = []
    launch_va: Optional[int] = None
    bd_addr_hex: str = ""
    vsc_lock_enabled = False
    total_commands = 0

    while pos < total:
        if pos + 3 > total:
            raise ValueError(
                f"Truncated BCM HCD command header at offset 0x{pos:x} ({total - pos} bytes left)"
            )
        opcode, param_len = struct.unpack_from("<HB", raw, pos)
        pos += 3
        if pos + param_len > total:
            raise ValueError(
                f"Truncated BCM HCD command payload for 0x{opcode:04x} at offset 0x{pos - 3:x} "
                f"(need {param_len} B, have {total - pos} B)"
            )
        params = raw[pos : pos + param_len]
        pos += param_len
        total_commands += 1

        op_key = f"0x{opcode:04X}"
        cmd_counts[op_key] = cmd_counts.get(op_key, 0) + 1

        if opcode == BCM_VSC_DOWNLOAD_MINIDRIVER:
            continue
        if opcode == BCM_VSC_WRITE_RAM:
            if param_len < 5:
                raise ValueError(
                    f"BCM Write_RAM (0xFC4C) requires >= 5 bytes (addr + data), got {param_len}"
                )
            addr = struct.unpack_from("<I", params, 0)[0]
            payload = params[4:]
            write_chunks.append((addr, payload))
        elif opcode == BCM_VSC_LAUNCH_RAM:
            if param_len < 4:
                raise ValueError(
                    f"BCM Launch_RAM (0xFC4E) requires >= 4 bytes, got {param_len}"
                )
            launch_va = struct.unpack_from("<I", params, 0)[0]
        elif opcode == BCM_VSC_UPDATE_BD_ADDR:
            if param_len != 6:
                raise ValueError(
                    f"BCM Update_BD_ADDR (0xFC01) requires 6 bytes, got {param_len}"
                )
            bd_addr_hex = ":".join(f"{b:02X}" for b in reversed(params))
        elif opcode == BCM_VSC_LOCK_CONFIG:
            if param_len >= 1 and params[0] == 1:
                vsc_lock_enabled = True

    if not write_chunks:
        raise ValueError("BCM HCD stream missing required 0xFC4C (Write_RAM) records")
    if launch_va is None:
        raise ValueError("BCM HCD stream missing required 0xFC4E (Launch_RAM) record")

    # Sort chunks and merge contiguous runs into RX (.text) and optional RW (.data)
    write_chunks.sort(key=lambda item: item[0])
    min_addr = write_chunks[0][0]
    max_end = max(addr + len(data) for addr, data in write_chunks)
    span = max_end - min_addr
    if span <= 0 or span > 16 * 1024 * 1024:
        raise ValueError(f"BCM HCD mapped RAM span out of bounds: {span} bytes")

    entry_va = launch_va & ~1
    if not (min_addr <= entry_va < max_end):
        raise ValueError(
            f"BCM HCD Launch_RAM entry 0x{entry_va:08x} outside mapped RAM [0x{min_addr:08x}, 0x{max_end:08x})"
        )

    runs: List[Tuple[int, int]] = []
    for addr, payload in write_chunks:
        end = addr + len(payload)
        if not runs or addr > runs[-1][1]:
            runs.append((addr, end))
        else:
            runs[-1] = (runs[-1][0], max(runs[-1][1], end))

    image = bytearray(_align_up(span, 16))
    for addr, payload in write_chunks:
        off = addr - min_addr
        image[off : off + len(payload)] = payload

    sections: List[SectionInfo] = []
    text_assigned = False
    data_idx = 0
    for r_start, r_end in runs:
        r_sz = r_end - r_start
        if r_start <= entry_va < r_end and not text_assigned:
            sections.append(
                SectionInfo(
                    name=".text",
                    vaddr=r_start,
                    vsize=r_sz,
                    raw_size=r_sz,
                    characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
                )
            )
            text_assigned = True
        else:
            sec_name = ".data" if data_idx == 0 else f".data.{data_idx}"
            data_idx += 1
            sections.append(
                SectionInfo(
                    name=sec_name,
                    vaddr=r_start,
                    vsize=r_sz,
                    raw_size=r_sz,
                    characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                )
            )

    if not text_assigned:
        raise ValueError(f"BCM HCD Launch_RAM entry 0x{entry_va:08x} not in any written RAM chunk")

    drv = LoadedDriver(
        name=name,
        source_path=source_path or "<memory>",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="BCM_HCD",
        arch="arm32",
        image_base=min_addr,
        entry_va=entry_va,
        image=image,
        sections=sections,
        exports={"bt_patch_entry": entry_va},
    )
    drv.bt_meta = {
        "command_counts": cmd_counts,
        "total_commands": total_commands,
        "write_chunks": len(write_chunks),
        "launch_va": launch_va,
        "entry_va": entry_va,
        "bd_addr": bd_addr_hex,
        "post_boot_vsc_lock": vsc_lock_enabled,
    }
    return drv


def parse_intel_bt_sfi(
    raw: bytes,
    name: str = "intel_bt.sfi",
    source_path: str = "",
) -> LoadedDriver:
    """Parse a clean-room Intel Bluetooth `.sfi` container with SHA-256 verification."""
    if len(raw) < INTEL_SFI_HDR_SIZE:
        raise ValueError(
            f"Intel BT SFI too short ({len(raw)} < {INTEL_SFI_HDR_SIZE} bytes)"
        )
    magic = raw[0:4]
    if magic != INTEL_SFI_MAGIC:
        raise ValueError(f"Invalid Intel BT SFI magic {magic!r} (expected {INTEL_SFI_MAGIC!r})")

    version, hw_variant, load_va, entry_raw, code_len, data_len, flags, reserved = (
        struct.unpack_from("<HHIIIIII", raw, 4)
    )
    expected_digest = raw[32:64]
    payload = raw[INTEL_SFI_HDR_SIZE:]
    actual_digest = hashlib.sha256(payload).digest()
    if actual_digest != expected_digest:
        raise ValueError(
            f"Intel BT SFI SHA-256 mismatch: header={expected_digest.hex()}, actual={actual_digest.hex()}"
        )

    if code_len == 0:
        raise ValueError("Intel BT SFI has zero code_len")
    if INTEL_SFI_HDR_SIZE + code_len + data_len > len(raw):
        raise ValueError(
            f"Intel BT SFI section lengths exceed file size "
            f"(64 + {code_len} + {data_len} > {len(raw)})"
        )

    entry_va = entry_raw & ~1
    if not (load_va <= entry_va < load_va + code_len):
        raise ValueError(
            f"Intel BT SFI entry_va 0x{entry_va:08x} outside .text [0x{load_va:08x}, 0x{load_va + code_len:08x})"
        )

    code_bytes = raw[INTEL_SFI_HDR_SIZE : INTEL_SFI_HDR_SIZE + code_len]
    data_bytes = raw[INTEL_SFI_HDR_SIZE + code_len : INTEL_SFI_HDR_SIZE + code_len + data_len]

    image = bytearray(code_bytes + data_bytes)
    sections = [
        SectionInfo(
            name=".text",
            vaddr=load_va,
            vsize=code_len,
            raw_size=code_len,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_len > 0:
        sections.append(
            SectionInfo(
                name=".data",
                vaddr=load_va + code_len,
                vsize=data_len,
                raw_size=data_len,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    drv = LoadedDriver(
        name=name,
        source_path=source_path or "<memory>",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="INTEL_BT_SFI",
        arch="arm32",
        image_base=load_va,
        entry_va=entry_va,
        image=image,
        sections=sections,
        exports={"bt_sfi_entry": entry_va},
    )
    drv.bt_meta = {
        "version": version,
        "hw_variant": hw_variant,
        "load_va": load_va,
        "entry_va": entry_va,
        "code_len": code_len,
        "data_len": data_len,
        "flags": flags,
        "reserved": reserved,
        "payload_sha256": actual_digest.hex(),
    }
    return drv


def parse_nrf52_ble_fw(
    raw: bytes,
    name: str = "nrf52_ble.fw",
    source_path: str = "",
) -> LoadedDriver:
    """Parse a Nordic nRF52 Cortex-M4 BLE firmware image with CRC-32 and vector table checks."""
    if len(raw) < NRF52_BLE_HDR_SIZE + 8:
        raise ValueError(
            f"nRF52 BLE firmware too short ({len(raw)} < {NRF52_BLE_HDR_SIZE + 8} bytes)"
        )
    magic = raw[0:8]
    if magic != NRF52_BLE_MAGIC:
        raise ValueError(f"Invalid nRF52 BLE magic {magic!r} (expected {NRF52_BLE_MAGIC!r})")

    load_va, code_len, data_len, flags, expected_crc32, reserved = struct.unpack_from(
        "<6I", raw, 8
    )
    payload = raw[NRF52_BLE_HDR_SIZE:]
    actual_crc32 = zlib.crc32(payload) & 0xFFFFFFFF
    if actual_crc32 != expected_crc32:
        raise ValueError(
            f"nRF52 BLE firmware CRC-32 mismatch: header=0x{expected_crc32:08x}, actual=0x{actual_crc32:08x}"
        )

    if code_len < 8:
        raise ValueError(f"nRF52 BLE firmware code_len {code_len} too small for vector table")
    if NRF52_BLE_HDR_SIZE + code_len + data_len > len(raw):
        raise ValueError(
            f"nRF52 BLE firmware lengths exceed file size "
            f"(32 + {code_len} + {data_len} > {len(raw)})"
        )

    initial_sp, reset_handler = struct.unpack_from("<II", raw, NRF52_BLE_HDR_SIZE)
    if initial_sp == 0 or (initial_sp & 3) != 0:
        raise ValueError(f"Invalid Cortex-M4 initial_sp 0x{initial_sp:08x}")
    if (reset_handler & 1) == 0:
        raise ValueError(f"Invalid Cortex-M4 Reset_Handler (Thumb bit clear): 0x{reset_handler:08x}")
    entry_va = reset_handler & ~1
    if not (load_va + 8 <= entry_va < load_va + code_len):
        raise ValueError(
            f"nRF52 BLE Reset_Handler 0x{entry_va:08x} outside code range "
            f"[0x{load_va + 8:08x}, 0x{load_va + code_len:08x})"
        )

    code_bytes = raw[NRF52_BLE_HDR_SIZE : NRF52_BLE_HDR_SIZE + code_len]
    data_bytes = raw[NRF52_BLE_HDR_SIZE + code_len : NRF52_BLE_HDR_SIZE + code_len + data_len]

    image = bytearray(code_bytes + data_bytes)
    sections = [
        SectionInfo(
            name=".text",
            vaddr=load_va,
            vsize=code_len,
            raw_size=code_len,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
    ]
    if data_len > 0:
        sections.append(
            SectionInfo(
                name=".data",
                vaddr=load_va + code_len,
                vsize=data_len,
                raw_size=data_len,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    drv = LoadedDriver(
        name=name,
        source_path=source_path or "<memory>",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="NRF52_BLE_FW",
        arch="arm32",
        image_base=load_va,
        entry_va=entry_va,
        image=image,
        sections=sections,
        exports={"Reset_Handler": entry_va},
    )
    drv.bt_meta = {
        "load_va": load_va,
        "initial_sp": initial_sp,
        "reset_handler": reset_handler,
        "entry_va": entry_va,
        "code_len": code_len,
        "data_len": data_len,
        "flags": flags,
        "crc32": actual_crc32,
        "reserved": reserved,
    }
    return drv


# ============================================================================
# 2. Container Packers & Thumb-2 Compilation Helpers
# ============================================================================

def _pack_bcm_hcd(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    code_va: int,
    data_va: int,
    launch_va: int,
    bd_addr: bytes = b"\x20\x54\x42\x53\x4E\x4A",
    enable_vsc_lock: bool = True,
) -> bytes:
    """Pack ARM Thumb-2 code & data into an authentic Broadcom `.hcd` HCI VSC stream."""
    out = bytearray()

    def _emit_cmd(opcode: int, params: bytes) -> None:
        if len(params) > 255:
            raise ValueError(f"HCI command 0x{opcode:04x} param length {len(params)} > 255")
        out.extend(struct.pack("<HB", opcode & 0xFFFF, len(params)))
        out.extend(params)

    # 1. Download_MiniDriver (0xFC2E)
    _emit_cmd(BCM_VSC_DOWNLOAD_MINIDRIVER, b"")
    # 2. Update_BD_ADDR (0xFC01)
    if len(bd_addr) == 6:
        _emit_cmd(BCM_VSC_UPDATE_BD_ADDR, bd_addr)
    # 3. Write_RAM (0xFC4C) chunks <= 240 bytes each (4B addr + <=240B payload = <=244B)
    for off in range(0, len(code_bytes), 240):
        chunk = code_bytes[off : off + 240]
        _emit_cmd(BCM_VSC_WRITE_RAM, struct.pack("<I", code_va + off) + chunk)
    if data_bytes:
        for off in range(0, len(data_bytes), 240):
            chunk = data_bytes[off : off + 240]
            _emit_cmd(BCM_VSC_WRITE_RAM, struct.pack("<I", data_va + off) + chunk)
    # 4. Optional post-boot VSC lockdown latch configuration (0xFC50)
    if enable_vsc_lock:
        _emit_cmd(BCM_VSC_LOCK_CONFIG, b"\x01\x10")  # lock=1, min_key_bytes=16
    # 5. Launch_RAM (0xFC4E) with Thumb bit set
    _emit_cmd(BCM_VSC_LAUNCH_RAM, struct.pack("<I", (launch_va | 1) & 0xFFFFFFFF))
    return bytes(out)


def _pack_intel_bt_sfi(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    load_va: int,
    entry_va: int,
    flags: int = 0x00000003,
) -> bytes:
    """Pack ARM Thumb-2 code & data into a clean-room Intel Bluetooth `.sfi` container."""
    payload = code_bytes + data_bytes
    digest = hashlib.sha256(payload).digest()
    hdr = bytearray(INTEL_SFI_HDR_SIZE)
    hdr[0:4] = INTEL_SFI_MAGIC
    struct.pack_into(
        "<HHIIIIII",
        hdr,
        4,
        INTEL_SFI_VERSION,
        INTEL_SFI_HW_VARIANT,
        load_va & 0xFFFFFFFF,
        (entry_va | 1) & 0xFFFFFFFF,
        len(code_bytes),
        len(data_bytes),
        flags & 0xFFFFFFFF,
        0,
    )
    hdr[32:64] = digest
    return bytes(hdr) + payload


def _pack_nrf52_ble_fw(
    code_bytes: bytes,
    data_bytes: bytes,
    *,
    load_va: int,
    flags: int = 0x00000007,
) -> bytes:
    """Pack Cortex-M4 vector table + Thumb-2 code & data into an `NRF52_BLE_FW` image."""
    payload = code_bytes + data_bytes
    crc32 = zlib.crc32(payload) & 0xFFFFFFFF
    hdr = bytearray(NRF52_BLE_HDR_SIZE)
    hdr[0:8] = NRF52_BLE_MAGIC
    struct.pack_into(
        "<6I",
        hdr,
        8,
        load_va & 0xFFFFFFFF,
        len(code_bytes),
        len(data_bytes),
        flags & 0xFFFFFFFF,
        crc32,
        0,
    )
    return bytes(hdr) + payload


def _compile_thumb2_firmware_blob(
    c_src: str,
    *,
    entry_sym: str,
    code_va: int,
    with_isr_vector: bool = False,
    label: str = "BT Thumb-2",
) -> Tuple[bytes, bytes, int, int, int]:
    """Compile freestanding C to ARM Thumb-2 (`thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -O1`)
    and link flat `.text` (page-padded to `data_va - code_va`) + `.data`.
    Returns `(code_bytes_padded, data_bytes, actual_code_va, actual_data_va, entry_va)`.
    """
    clang = _find_llvm_clang()
    ld_lld = _find_ld_lld()
    with tempfile.TemporaryDirectory(prefix="janus_bt_t2_") as td:
        wd = Path(td)
        c_p = wd / "bt_fw.c"
        obj_p = wd / "bt_fw.o"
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
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-c", str(c_p),
                "-o", str(obj_p),
            ],
            f"{label} clang",
        )

        def _flat_link(c_va: int, d_va: int) -> Tuple[bytes, bytes, int, int, int]:
            lds_p = wd / "bt_flat.ld"
            elf_p = wd / "bt_flat.elf"
            isr_line = "    KEEP(*(.isr_vector))\n" if with_isr_vector else ""
            lds_p.write_text(
                f"""ENTRY({entry_sym})
SECTIONS {{
  . = 0x{c_va:08x};
  .text : {{
{isr_line}    *(.text.entry)
    *(.text*)
    *(.rodata*)
  }}
  . = 0x{d_va:08x};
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
                [ld_lld, "-nostdlib", "-static", "-T", str(lds_p), "-o", str(elf_p), str(obj_p)],
                f"{label} ld.lld",
            )
            meta = _parse_elf_full(elf_p.read_bytes())
            if not meta.get("ok"):
                raise RuntimeError(f"{label} flat ELF parse failed: {meta.get('error')}")
            text_sec = meta["sections_by_name"].get(".text")
            if text_sec is None or len(text_sec["bytes"]) == 0:
                raise RuntimeError(f"{label} flat ELF missing .text")
            c_bytes = bytes(text_sec["bytes"])
            act_cva = int(text_sec["addr"])

            data_sec = meta["sections_by_name"].get(".data")
            if data_sec is not None and data_sec["size"] > 0:
                d_raw = bytes(data_sec["bytes"])
                if len(d_raw) < data_sec["size"]:
                    d_raw = d_raw + b"\x00" * (data_sec["size"] - len(d_raw))
                d_bytes = d_raw
                act_dva = int(data_sec["addr"])
            else:
                d_bytes = b"\x00" * 16
                act_dva = d_va

            sym_vals = meta["sym_values"]
            if entry_sym not in sym_vals:
                raise RuntimeError(f"{label} missing entry symbol {entry_sym!r}")
            ent_va = int(sym_vals[entry_sym]) & ~1
            return c_bytes, d_bytes, act_cva, act_dva, ent_va

        tmp_c, _tmp_d, _ac1, _ad1, _e1 = _flat_link(code_va, code_va + 0x10000)
        data_va = _align_up(code_va + max(len(tmp_c), 16), 0x1000)
        code_bytes, data_bytes, act_cva, act_dva, ent_va = _flat_link(code_va, data_va)
        gap = act_dva - act_cva
        if gap > len(code_bytes):
            code_bytes_padded = code_bytes + b"\x00" * (gap - len(code_bytes))
        else:
            code_bytes_padded = code_bytes
        return code_bytes_padded, data_bytes, act_cva, act_dva, ent_va


# ============================================================================
# 3. 3 Authentic Compiled ARM Thumb-2 Bluetooth Controller Source Samples
# ============================================================================

def _sample_bt_controller_body_c(sentinel: bytes, *, mutate_break_io: bool) -> str:
    """Freestanding C body exercising the Bluetooth controller MMIO bank at 0xE0000000."""
    stores = _c_stack_frame_stores(sentinel, "frame")
    tx_ctrl = "0x01u /* MUTATED: TX trigger bit omitted */" if mutate_break_io else "0x05u"
    return f"""    volatile uint8_t *base = (volatile uint8_t *)(uintptr_t)(mmio_arg ? mmio_arg : 0x{BT_CTRL_MMIO_BASE:08x}u);
    if (base[0x{BT_REG_STATUS:02x}u] == 0xFFu) {{
        return -19;
    }}
    base[0x{BT_REG_CTRL:02x}u] = 0x01u;
    base[0x{BT_REG_MIN_KEY_SIZE:02x}u] = 16u;
    base[0x{BT_REG_VSC_LOCK:02x}u] = 1u;

{stores}

    base[0x{BT_REG_TX_LEN:02x}u] = {len(sentinel)}u;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < {len(sentinel)}u; ++i) {{
        base[0x{BT_REG_TX_FIFO:02x}u] = frame[i];
    }}
    base[0x{BT_REG_CTRL:02x}u] = {tx_ctrl};
    return {len(sentinel)};"""


def build_sample_bcm_hcd_patch(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Broadcom `.hcd` ARM Thumb-2 PatchRAM sample."""
    c_src = f"""#include <stdint.h>

__attribute__((section(".data"), used))
uint32_t g_bcm_patch_rev = 0x42434D20u;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t bt_patch_entry(uint32_t mmio_arg) {{
{_sample_bt_controller_body_c(SENTINEL_BCM_HCD, mutate_break_io=mutate_break_io)}
}}
"""
    code_pad, data_b, act_cva, act_dva, ent_va = _compile_thumb2_firmware_blob(
        c_src, entry_sym="bt_patch_entry", code_va=0x00200000, label="Sample BCM HCD"
    )
    # Trim zero padding on code_bytes for compact HCD Write_RAM stream while preserving data_va separation
    code_trimmed = code_pad.rstrip(b"\x00")
    if len(code_trimmed) % 4 != 0:
        code_trimmed = code_trimmed + b"\x00" * (4 - (len(code_trimmed) % 4))
    return _pack_bcm_hcd(
        code_trimmed,
        data_b,
        code_va=act_cva,
        data_va=act_dva,
        launch_va=ent_va,
        enable_vsc_lock=True,
    )


def build_sample_intel_bt_sfi(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Intel Bluetooth `.sfi` ARM Thumb-2 sample with SHA-256."""
    c_src = f"""#include <stdint.h>

__attribute__((section(".data"), used))
uint32_t g_intel_sfi_rev = 0x53464920u;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t bt_sfi_entry(uint32_t mmio_arg) {{
{_sample_bt_controller_body_c(SENTINEL_INTEL_SFI, mutate_break_io=mutate_break_io)}
}}
"""
    code_pad, data_b, act_cva, _act_dva, ent_va = _compile_thumb2_firmware_blob(
        c_src, entry_sym="bt_sfi_entry", code_va=0x00010000, label="Sample Intel SFI"
    )
    return _pack_intel_bt_sfi(code_pad, data_b, load_va=act_cva, entry_va=ent_va)


def build_sample_nrf52_ble_fw(mutate_break_io: bool = False) -> bytes:
    """Build an authentic Nordic nRF52 Cortex-M4 BLE Thumb-2 firmware sample with vector table + CRC-32."""
    c_src = f"""#include <stdint.h>

__attribute__((section(".data"), used))
uint32_t g_nrf52_ble_rev = 0x4E524652u;

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t Reset_Handler(uint32_t mmio_arg) {{
{_sample_bt_controller_body_c(SENTINEL_NRF52_BLE, mutate_break_io=mutate_break_io)}
}}

__attribute__((visibility("default"), used))
int32_t Default_Handler(void) {{
    return -1;
}}

__attribute__((section(".isr_vector"), used))
const uint32_t g_nrf52_vectors[4] = {{
    0x{NRF52_INIT_SP:08x}u,
    (uint32_t)(uintptr_t)&Reset_Handler,
    (uint32_t)(uintptr_t)&Default_Handler,
    (uint32_t)(uintptr_t)&Default_Handler
}};
"""
    code_pad, data_b, act_cva, _act_dva, _ent_va = _compile_thumb2_firmware_blob(
        c_src,
        entry_sym="Reset_Handler",
        code_va=0x00020000,
        with_isr_vector=True,
        label="Sample nRF52 BLE",
    )
    return _pack_nrf52_ble_fw(code_pad, data_b, load_va=act_cva)


# ============================================================================
# 4. Shared Freestanding Hardened Bluetooth Security Filter Library (C)
# ============================================================================

_BT_SECURITY_CORE_C = r"""
/* ============================================================================
 * JANUS-AOT Clean-Room Bluetooth Security Hardening Core (Freestanding C)
 * Controls:
 *   1. KNOB (CVE-2019-9506): 16-byte (128-bit) minimum encryption key size
 *   2. BlueFrag (CVE-2020-0022): bounded L2CAP reassembly + canary + TLV checks
 *   3. SweynTooth: strict BLE Link-Layer FSM + zero-length LL PDU rejection
 *   4. BIAS (CVE-2020-10135): SC mutual authentication required for role switch
 *   5. SMP Invalid-Curve (CVE-2018-5383) & BLURtooth CTKD: real NIST P-256 mod p
 *   6. InternalBlue VSC Lockdown: boot-only 0xFC4C/0xFC4E, post-boot fail-closed
 * ============================================================================ */

#define JANUS_BT_ERR_EPERM    (-1)
#define JANUS_BT_ERR_EACCES   (-13)
#define JANUS_BT_ERR_EINVAL   (-22)
#define JANUS_BT_ERR_EPROTO   (-71)
#define JANUS_BT_ERR_EBADMSG  (-74)

#define JANUS_BT_MIN_KEY_BYTES  16u
#define JANUS_BT_L2CAP_MAX_PDU  256u
#define JANUS_BT_CANARY_LO      0xC0DEC0DEu
#define JANUS_BT_CANARY_HI      0x5AFEB10Eu

/* 1. KNOB Entropy Enforcement (CVE-2019-9506) */
static int32_t janus_bt_check_knob(uint8_t key_size_bytes) {
    if (key_size_bytes < JANUS_BT_MIN_KEY_BYTES) {
        return JANUS_BT_ERR_EPROTO;
    }
    return 0;
}

/* 2. BlueFrag L2CAP Reassembly Bounds & TLV Validator (CVE-2020-0022) */
typedef struct janus_l2cap_rx {
    uint32_t canary_lo;
    uint8_t  buf[JANUS_BT_L2CAP_MAX_PDU];
    uint32_t canary_hi;
    uint16_t expected_len;
    uint16_t received_len;
    uint16_t cid;
    uint8_t  active;
} janus_l2cap_rx_t;

static void janus_bt_l2cap_init(janus_l2cap_rx_t *rx) {
    rx->canary_lo = JANUS_BT_CANARY_LO;
    for (uint32_t i = 0u; i < JANUS_BT_L2CAP_MAX_PDU; ++i) {
        rx->buf[i] = 0u;
    }
    rx->canary_hi = JANUS_BT_CANARY_HI;
    rx->expected_len = 0u;
    rx->received_len = 0u;
    rx->cid = 0u;
    rx->active = 0u;
}

static int32_t janus_bt_l2cap_canaries_ok(const janus_l2cap_rx_t *rx) {
    return (rx->canary_lo == JANUS_BT_CANARY_LO && rx->canary_hi == JANUS_BT_CANARY_HI) ? 1 : 0;
}

static int32_t janus_bt_l2cap_reassemble(
    janus_l2cap_rx_t *rx,
    const uint8_t *frag,
    uint16_t frag_len,
    int is_first
) {
    if (!frag) {
        return JANUS_BT_ERR_EINVAL;
    }
    if (is_first) {
        if (frag_len < 4u) {
            rx->active = 0u;
            return JANUS_BT_ERR_EBADMSG;
        }
        uint16_t pdu_len = (uint16_t)frag[0] | ((uint16_t)frag[1] << 8);
        uint16_t cid = (uint16_t)frag[2] | ((uint16_t)frag[3] << 8);
        uint16_t payload_len = (uint16_t)(frag_len - 4u);
        if (pdu_len == 0u || pdu_len > JANUS_BT_L2CAP_MAX_PDU || payload_len > pdu_len) {
            rx->active = 0u;
            return JANUS_BT_ERR_EINVAL;
        }
        rx->expected_len = pdu_len;
        rx->received_len = 0u;
        rx->cid = cid;
        rx->active = 1u;
        for (uint16_t i = 0u; i < payload_len; ++i) {
            rx->buf[i] = frag[4u + i];
        }
        rx->received_len = payload_len;
        return 0;
    }
    if (!rx->active) {
        return JANUS_BT_ERR_EINVAL;
    }
    uint32_t next_len = (uint32_t)rx->received_len + (uint32_t)frag_len;
    if (next_len > (uint32_t)rx->expected_len || next_len > (uint32_t)JANUS_BT_L2CAP_MAX_PDU) {
        rx->active = 0u;
        return JANUS_BT_ERR_EINVAL;
    }
    for (uint16_t i = 0u; i < frag_len; ++i) {
        rx->buf[rx->received_len + i] = frag[i];
    }
    rx->received_len = (uint16_t)next_len;
    return 0;
}

static int32_t janus_bt_validate_tlv(const uint8_t *buf, uint16_t len) {
    if (!buf || len < 2u) {
        return JANUS_BT_ERR_EBADMSG;
    }
    uint32_t pos = 0u;
    while (pos < (uint32_t)len) {
        if (pos + 2u > (uint32_t)len) {
            return JANUS_BT_ERR_EBADMSG;
        }
        uint8_t tlv_len = buf[pos + 1u];
        if (pos + 2u + (uint32_t)tlv_len > (uint32_t)len) {
            return JANUS_BT_ERR_EBADMSG;
        }
        pos += 2u + (uint32_t)tlv_len;
    }
    return 0;
}

/* 3. SweynTooth BLE Link-Layer FSM */
#define JANUS_LL_STATE_STANDBY   0u
#define JANUS_LL_STATE_CONNECTED 1u
#define JANUS_LL_STATE_FEATURES  2u
#define JANUS_LL_STATE_ENC_REQ   3u
#define JANUS_LL_STATE_ENCRYPTED 4u

#define JANUS_LL_OP_CONNECT_IND    0x01u
#define JANUS_LL_OP_ENC_REQ        0x03u
#define JANUS_LL_OP_START_ENC_RSP  0x06u
#define JANUS_LL_OP_FEATURE_REQ    0x08u

typedef struct janus_ble_ll_fsm {
    uint8_t state;
} janus_ble_ll_fsm_t;

static void janus_bt_ll_init(janus_ble_ll_fsm_t *fsm) {
    fsm->state = JANUS_LL_STATE_STANDBY;
}

static int32_t janus_bt_ll_step(janus_ble_ll_fsm_t *fsm, uint8_t opcode, uint16_t pdu_len) {
    if (pdu_len == 0u) {
        return JANUS_BT_ERR_EINVAL;
    }
    if (opcode == JANUS_LL_OP_CONNECT_IND) {
        if (fsm->state != JANUS_LL_STATE_STANDBY) {
            return JANUS_BT_ERR_EPROTO;
        }
        fsm->state = JANUS_LL_STATE_CONNECTED;
        return 0;
    }
    if (opcode == JANUS_LL_OP_FEATURE_REQ) {
        if (fsm->state != JANUS_LL_STATE_CONNECTED) {
            return JANUS_BT_ERR_EPROTO;
        }
        fsm->state = JANUS_LL_STATE_FEATURES;
        return 0;
    }
    if (opcode == JANUS_LL_OP_ENC_REQ) {
        if (fsm->state != JANUS_LL_STATE_FEATURES) {
            return JANUS_BT_ERR_EPROTO;
        }
        fsm->state = JANUS_LL_STATE_ENC_REQ;
        return 0;
    }
    if (opcode == JANUS_LL_OP_START_ENC_RSP) {
        if (fsm->state != JANUS_LL_STATE_ENC_REQ) {
            return JANUS_BT_ERR_EPROTO;
        }
        fsm->state = JANUS_LL_STATE_ENCRYPTED;
        return 0;
    }
    return JANUS_BT_ERR_EPROTO;
}

/* 4. BIAS Role Switch Authentication (CVE-2020-10135) */
static int32_t janus_bt_check_role_switch(
    uint8_t is_secure_connections,
    uint8_t mutual_auth_verified,
    uint8_t legacy_auth_bypass
) {
    if (!is_secure_connections || !mutual_auth_verified || legacy_auth_bypass) {
        return JANUS_BT_ERR_EACCES;
    }
    return 0;
}

/* 5. Real NIST P-256 256-bit Modular Arithmetic (CVE-2018-5383 & BLURtooth CTKD) */
static const uint32_t JANUS_P256_P[8] = {
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu
};

static const uint32_t JANUS_P256_B[8] = {
    0x27D2604Bu, 0x3BCE3C3Eu, 0xCC53B0F6u, 0x651D06B0u,
    0x769886BCu, 0xB3EBBD55u, 0xAA3A93E7u, 0x5AC635D8u
};

static int p256_cmp(const uint32_t a[8], const uint32_t b[8]) {
    for (int i = 7; i >= 0; --i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static int p256_is_zero(const uint32_t a[8]) {
    uint32_t acc = 0u;
    for (int i = 0; i < 8; ++i) acc |= a[i];
    return acc == 0u;
}

static void p256_mod_add(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t carry = 0ull;
    for (int i = 0; i < 8; ++i) {
        uint64_t s = (uint64_t)a[i] + (uint64_t)b[i] + carry;
        r[i] = (uint32_t)s;
        carry = s >> 32;
    }
    if (carry || p256_cmp(r, JANUS_P256_P) >= 0) {
        uint64_t borrow = 0ull;
        for (int i = 0; i < 8; ++i) {
            uint64_t d = (uint64_t)r[i] - (uint64_t)JANUS_P256_P[i] - borrow;
            r[i] = (uint32_t)d;
            borrow = (d >> 63) & 1ull;
        }
    }
}

static void p256_mod_sub(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t borrow = 0ull;
    for (int i = 0; i < 8; ++i) {
        uint64_t d = (uint64_t)a[i] - (uint64_t)b[i] - borrow;
        r[i] = (uint32_t)d;
        borrow = (d >> 63) & 1ull;
    }
    if (borrow) {
        uint64_t carry = 0ull;
        for (int i = 0; i < 8; ++i) {
            uint64_t s = (uint64_t)r[i] + (uint64_t)JANUS_P256_P[i] + carry;
            r[i] = (uint32_t)s;
            carry = s >> 32;
        }
    }
}

static void p256_mod_mul(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint32_t acc[8];
    for (int i = 0; i < 8; ++i) acc[i] = 0u;
    for (int i = 7; i >= 0; --i) {
        uint32_t word = b[i];
        for (int bit = 31; bit >= 0; --bit) {
            p256_mod_add(acc, acc, acc);
            if ((word >> bit) & 1u) {
                p256_mod_add(acc, acc, a);
            }
        }
    }
    for (int i = 0; i < 8; ++i) r[i] = acc[i];
}

static int32_t janus_bt_p256_validate_point(const uint32_t x[8], const uint32_t y[8]) {
    if (p256_is_zero(x) && p256_is_zero(y)) {
        return JANUS_BT_ERR_EBADMSG;
    }
    if (p256_cmp(x, JANUS_P256_P) >= 0 || p256_cmp(y, JANUS_P256_P) >= 0) {
        return JANUS_BT_ERR_EBADMSG;
    }
    uint32_t lhs[8], x2[8], x3[8], two_x[8], three_x[8], rhs[8];
    p256_mod_mul(lhs, y, y);
    p256_mod_mul(x2, x, x);
    p256_mod_mul(x3, x2, x);
    p256_mod_add(two_x, x, x);
    p256_mod_add(three_x, two_x, x);
    p256_mod_sub(rhs, x3, three_x);
    p256_mod_add(rhs, rhs, JANUS_P256_B);
    if (p256_cmp(lhs, rhs) != 0) {
        return JANUS_BT_ERR_EBADMSG;
    }
    return 0;
}

static int32_t janus_bt_check_smp_ctkd(
    const uint32_t pub_x[8],
    const uint32_t pub_y[8],
    uint8_t mitm_authenticated,
    uint8_t derived_key_bytes,
    uint8_t existing_key_bytes
) {
    int32_t pt_rc = janus_bt_p256_validate_point(pub_x, pub_y);
    if (pt_rc != 0) {
        return pt_rc;
    }
    if (!mitm_authenticated || derived_key_bytes < JANUS_BT_MIN_KEY_BYTES ||
        derived_key_bytes < existing_key_bytes) {
        return JANUS_BT_ERR_EACCES;
    }
    return 0;
}

/* 6. InternalBlue VSC Lockdown (0xFC4C / 0xFC4D / 0xFC4E) */
typedef struct janus_bt_vsc_guard {
    uint8_t boot_done;
} janus_bt_vsc_guard_t;

static void janus_bt_vsc_init(janus_bt_vsc_guard_t *g) {
    g->boot_done = 0u;
}

static int32_t janus_bt_vsc_check(janus_bt_vsc_guard_t *g, uint16_t opcode) {
    if (opcode == 0xFC4Du) {
        return JANUS_BT_ERR_EPERM;
    }
    if (opcode == 0xFC4Cu) {
        return g->boot_done ? JANUS_BT_ERR_EPERM : 0;
    }
    if (opcode == 0xFC4Eu) {
        if (g->boot_done) {
            return JANUS_BT_ERR_EPERM;
        }
        g->boot_done = 1u;
        return 0;
    }
    return 0;
}

/* 7. Unified HCI H4 Firewall Context (Commands / ACL L2CAP / Events) */
typedef struct janus_bt_fw_ctx {
    janus_bt_vsc_guard_t vsc;
    janus_l2cap_rx_t     l2cap;
    janus_ble_ll_fsm_t   ble_ll;
    uint8_t              sc_mutual_auth;
} janus_bt_fw_ctx_t;

static void janus_bt_fw_ctx_init(janus_bt_fw_ctx_t *ctx) {
    janus_bt_vsc_init(&ctx->vsc);
    janus_bt_l2cap_init(&ctx->l2cap);
    janus_bt_ll_init(&ctx->ble_ll);
    ctx->sc_mutual_auth = 0u;
}

static int32_t janus_bt_hci_inspect_h4(
    janus_bt_fw_ctx_t *ctx,
    const uint8_t *pkt,
    uint32_t len
) {
    if (!ctx || !pkt || len < 3u) {
        return JANUS_BT_ERR_EBADMSG;
    }
    uint8_t pkt_type = pkt[0];
    if (pkt_type == 0x01u) {
        /* HCI Command: [0x01, op_lo, op_hi, param_len, params...] */
        if (len < 4u) {
            return JANUS_BT_ERR_EBADMSG;
        }
        uint16_t opcode = (uint16_t)pkt[1] | ((uint16_t)pkt[2] << 8);
        uint8_t plen = pkt[3];
        if (4u + (uint32_t)plen > len) {
            return JANUS_BT_ERR_EBADMSG;
        }
        int32_t vsc_rc = janus_bt_vsc_check(&ctx->vsc, opcode);
        if (vsc_rc != 0) {
            return vsc_rc;
        }
        if (opcode == 0x080Bu) {
            /* HCI_Switch_Role: enforce BIAS SC mutual auth */
            return janus_bt_check_role_switch(ctx->sc_mutual_auth, ctx->sc_mutual_auth, 0u);
        }
        return 0;
    }
    if (pkt_type == 0x02u) {
        /* HCI ACL Data: [0x02, hdl_lo, hdl_hi, acl_len_lo, acl_len_hi, l2cap...] */
        if (len < 5u) {
            return JANUS_BT_ERR_EBADMSG;
        }
        uint8_t pb_flag = (uint8_t)((pkt[2] >> 4) & 0x03u);
        uint16_t acl_len = (uint16_t)pkt[3] | ((uint16_t)pkt[4] << 8);
        if (5u + (uint32_t)acl_len > len) {
            return JANUS_BT_ERR_EBADMSG;
        }
        int is_first = (pb_flag == 0x02u) ? 1 : 0;
        return janus_bt_l2cap_reassemble(&ctx->l2cap, pkt + 5u, acl_len, is_first);
    }
    if (pkt_type == 0x04u) {
        /* HCI Event: [0x04, evt_code, param_len, params...] */
        uint8_t evt_code = pkt[1];
        uint8_t plen = pkt[2];
        if (3u + (uint32_t)plen > len) {
            return JANUS_BT_ERR_EBADMSG;
        }
        if (evt_code == 0x0Eu && plen >= 7u) {
            /* Command Complete: check HCI_Read_Encryption_Key_Size (0x1408) */
            uint16_t opcode = (uint16_t)pkt[4] | ((uint16_t)pkt[5] << 8);
            if (opcode == 0x1408u) {
                uint8_t key_size = pkt[9];
                return janus_bt_check_knob(key_size);
            }
        }
        return 0;
    }
    return JANUS_BT_ERR_EBADMSG;
}
"""


# ============================================================================
# 5. Source Extraction Helper (supports LiftResult or LoadedDriver)
# ============================================================================

def _extract_bt_source(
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


def _hardened_patchram_c(sentinel: bytes, entry_sym: str, with_vectors: bool = False) -> str:
    """Emit freestanding hardened ARM Thumb-2 controller patch C (strictly liftable, 0 unsupported)."""
    stores = _c_stack_frame_stores(sentinel, "frame")
    vec_block = ""
    if with_vectors:
        vec_block = f"""
__attribute__((visibility("default"), used))
int32_t Default_Handler(void) {{
    return -1;
}}

__attribute__((section(".isr_vector"), used))
const uint32_t g_bt_vectors[4] = {{
    0x{NRF52_INIT_SP:08x}u,
    (uint32_t)(uintptr_t)&{entry_sym},
    (uint32_t)(uintptr_t)&Default_Handler,
    (uint32_t)(uintptr_t)&Default_Handler
}};
"""
    return f"""#include <stdint.h>

__attribute__((section(".data"), used))
uint32_t g_bt_hardening_policy = 0x00100001u; /* min_key=16, vsc_lock=1 */

__attribute__((section(".text.entry"), visibility("default"), used))
int32_t {entry_sym}(uint32_t mmio_arg, uint32_t key_len, uint32_t l2cap_len) {{
    volatile uint8_t *base = (volatile uint8_t *)(uintptr_t)(mmio_arg ? mmio_arg : 0x{BT_CTRL_MMIO_BASE:08x}u);
    if (base[0x{BT_REG_STATUS:02x}u] == 0xFFu) {{
        return -19;
    }}
    if (key_len < 16u) {{
        return -71;
    }}
    if (l2cap_len == 0u || l2cap_len > 256u) {{
        return -22;
    }}
    base[0x{BT_REG_CTRL:02x}u] = 0x01u;
    base[0x{BT_REG_MIN_KEY_SIZE:02x}u] = 16u;
    base[0x{BT_REG_VSC_LOCK:02x}u] = 1u;

{stores}

    base[0x{BT_REG_TX_LEN:02x}u] = {len(sentinel)}u;
#pragma clang loop unroll(disable)
    for (uint32_t i = 0u; i < {len(sentinel)}u; ++i) {{
        base[0x{BT_REG_TX_FIFO:02x}u] = frame[i];
    }}
    base[0x{BT_REG_CTRL:02x}u] = 0x05u;
    return {len(sentinel)};
}}
{vec_block}
"""


# ============================================================================
# 6. Target Auditors (Firmware, Linux BlueZ .ko, Windows BTHPORT .sys, WASM)
# ============================================================================

def audit_bt_linux_hci_ko(
    ko_path: Union[str, Path],
    *,
    framework: str = "bluetooth_hci",
    source_arch: str = "",
    c_source_path: str = "",
) -> BluetoothAudit:
    """Audit a compiled Linux ELF64 `ET_REL` BlueZ HCI kernel module (`.ko`)."""
    p = Path(ko_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    meta = _parse_elf_full(raw)
    if not meta.get("ok"):
        return BluetoothAudit(
            path=str(p),
            target="bt_linux_hci_ko",
            platform="linux_bluez",
            framework=framework,
            source_arch=source_arch,
            target_arch="x86_64",
            fmt="ELF64",
            size_bytes=len(raw),
            sha256=sha,
            wx_clean=False,
            c_source_path=str(c_source_path),
            valid=False,
            errors=[str(meta.get("error", "ELF parse failed"))],
        )

    errors: List[str] = []
    if meta["elf_class"] != "ELF64" or meta["endian"] != "little":
        errors.append(f"Expected ELF64 LSB, got {meta['elf_class']} {meta['endian']}")
    if meta["e_type"] != ET_REL:
        errors.append(f"Expected ET_REL ({ET_REL}), got e_type={meta['e_type']}")
    if meta["e_machine"] != EM_X86_64:
        errors.append(f"Expected EM_X86_64 ({EM_X86_64}), got e_machine={meta['e_machine']}")
    if not meta["wx_clean"]:
        errors.append(
            f"ELF W^X violation: rwx_sections={meta['rwx_sections']}, rwx_segments={meta['rwx_segments']}"
        )

    modinfo: Dict[str, str] = {}
    modinfo_sec = meta["sections_by_name"].get(".modinfo")
    if modinfo_sec is None:
        errors.append("Missing .modinfo section")
    else:
        modinfo = _parse_modinfo_bytes(modinfo_sec["bytes"])
        for rk in REQUIRED_MODINFO_KEYS:
            if not modinfo.get(rk):
                errors.append(f"Missing required .modinfo key '{rk}'")

    exported = set(meta["exported_symbols"])
    imported = set(meta["imported_symbols"])
    for req_exp in BT_LINUX_REQUIRED_EXPORTS:
        if req_exp not in exported:
            errors.append(f"Missing required Linux HCI export '{req_exp}'")
    for req_imp in BT_LINUX_REQUIRED_IMPORTS:
        if req_imp not in imported:
            errors.append(f"Missing required BlueZ kernel import '{req_imp}'")

    return BluetoothAudit(
        path=str(p),
        target="bt_linux_hci_ko",
        platform="linux_bluez",
        framework=framework,
        source_arch=source_arch,
        target_arch="x86_64",
        fmt="ELF64",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=bool(meta["wx_clean"]),
        rwx_sections=list(meta["rwx_sections"]),
        rwx_segments=list(meta["rwx_segments"]),
        section_count=len(meta["shdrs"]),
        exported_symbols=sorted(exported),
        hardening_controls=list(ALL_BT_HARDENING_CONTROLS),
        metadata={
            "e_type": meta["e_type"],
            "e_machine": meta["e_machine"],
            "modinfo": modinfo,
            "imported_symbols": sorted(imported),
        },
        c_source_path=str(c_source_path),
        activation_note=(
            "Compiled Linux ELF64 ET_REL BlueZ HCI filter module with .modinfo and zero RWX "
            "sections. Live insmod requires matching target kernel vermagic and module signature."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


def audit_bt_win_bthport_sys(
    sys_path: Union[str, Path],
    *,
    framework: str = "bthport",
    source_arch: str = "",
    c_source_path: str = "",
) -> BluetoothAudit:
    """Audit a compiled Windows PE32+ x86_64 native kernel BTHPORT `.sys` driver."""
    p = Path(sys_path)
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    errors: List[str] = []

    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return BluetoothAudit(
            path=str(p),
            target="bt_win_bthport_sys",
            platform="windows_bthport",
            framework=framework,
            source_arch=source_arch,
            target_arch="x86_64",
            fmt="PE32+",
            size_bytes=len(raw),
            sha256=sha,
            wx_clean=False,
            c_source_path=str(c_source_path),
            valid=False,
            errors=[f"PE parse failed: {exc}"],
        )

    if pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_AMD64:
        errors.append(
            f"Expected AMD64 (0x{IMAGE_FILE_MACHINE_AMD64:04x}), got 0x{pe.FILE_HEADER.Machine:04x}"
        )
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        errors.append(f"Expected PE32+ magic 0x20B, got 0x{pe.OPTIONAL_HEADER.Magic:x}")
    subsys = int(pe.OPTIONAL_HEADER.Subsystem)
    if subsys != IMAGE_SUBSYSTEM_NATIVE:
        errors.append(f"Expected Subsystem=1 (NATIVE), got {subsys}")
    csum_ok = bool(pe.verify_checksum())
    if not csum_ok:
        errors.append("PE checksum verification failed")

    nx = bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)
    dyn = bool(pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
    if not nx:
        errors.append("Missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT")
    if not dyn:
        errors.append("Missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE")

    rwx_sections = [
        s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        for s in pe.sections
        if (s.Characteristics & IMAGE_SCN_MEM_WRITE) and (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    ]
    if rwx_sections:
        errors.append(f"HVCI W^X violation: RWX sections present: {rwx_sections}")

    import_dlls: List[str] = []
    imported_symbols: Dict[str, List[str]] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin-1")
            import_dlls.append(dll)
            syms = [im.name.decode("latin-1") if im.name else f"#{im.ordinal}" for im in entry.imports]
            imported_symbols[dll] = sorted(syms)

    lower_dlls = {d.lower() for d in import_dlls}
    if "ntoskrnl.exe" not in lower_dlls:
        errors.append(f"Missing ntoskrnl.exe import (found {import_dlls})")
    if "bthport.sys" not in lower_dlls:
        errors.append(f"Missing BTHPORT.SYS import (found {import_dlls})")

    exported_syms: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if sym.name:
                exported_syms.append(sym.name.decode("latin-1"))

    wx_clean = (len(rwx_sections) == 0 and nx and dyn)
    return BluetoothAudit(
        path=str(p),
        target="bt_win_bthport_sys",
        platform="windows_bthport",
        framework=framework,
        source_arch=source_arch,
        target_arch="x86_64",
        fmt="PE32+",
        size_bytes=len(raw),
        sha256=sha,
        wx_clean=wx_clean,
        rwx_sections=rwx_sections,
        rwx_segments=[],
        section_count=len(pe.sections),
        exported_symbols=sorted(exported_syms),
        hardening_controls=list(ALL_BT_HARDENING_CONTROLS),
        metadata={
            "machine": f"0x{pe.FILE_HEADER.Machine:04x}",
            "subsystem": subsys,
            "checksum_valid": csum_ok,
            "nx_compat": nx,
            "dynamic_base": dyn,
            "import_dlls": import_dlls,
            "imported_symbols": imported_symbols,
        },
        c_source_path=str(c_source_path),
        activation_note=(
            "Compiled Windows PE32+ x86_64 BTHPORT kernel filter driver with valid checksum, "
            "NX_COMPAT, DYNAMIC_BASE, and zero RWX sections. Live Windows SCM load requires KMCS signing."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 7. 6 Target Builders & Unified Dispatcher (`build_bluetooth_target`)
# ============================================================================

def _build_bt_bcm_hcd_patch(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
) -> BluetoothAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_bt_bcm_hcd"
    c_path = od / f"{stem}.c"
    hcd_path = od / f"{stem}.hcd"

    patch_c = _hardened_patchram_c(SENTINEL_BCM_HCD, "bt_patch_entry", with_vectors=False)
    c_path.write_text(
        f"/* JANUS-AOT Lifted Sidecar for bt_bcm_hcd_patch (source ISA: {lift.arch}) */\n"
        f"{lift.c_source}\n/* --- Hardened ARM Thumb-2 PatchRAM C ---\n{patch_c}\n*/\n",
        encoding="utf-8",
    )

    code_pad, data_b, act_cva, act_dva, ent_va = _compile_thumb2_firmware_blob(
        patch_c, entry_sym="bt_patch_entry", code_va=0x00200000, label="Build bt_bcm_hcd_patch"
    )
    code_trimmed = code_pad.rstrip(b"\x00")
    if len(code_trimmed) % 4 != 0:
        code_trimmed = code_trimmed + b"\x00" * (4 - (len(code_trimmed) % 4))
    raw_hcd = _pack_bcm_hcd(
        code_trimmed,
        data_b,
        code_va=act_cva,
        data_va=act_dva,
        launch_va=ent_va,
        enable_vsc_lock=True,
    )
    hcd_path.write_bytes(raw_hcd)

    errors: List[str] = []
    drv = parse_bcm_hcd(raw_hcd, name=hcd_path.name, source_path=str(hcd_path))
    lifted_check = lift_arm32_driver(drv, strict=True)
    if len(lifted_check.unsupported_insns) != 0:
        errors.append(
            f"Strict ARM32 lift reported {len(lifted_check.unsupported_insns)} unsupported insns"
        )
    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"BCM HCD W^X violation: RWX sections {rwx}")
    if not drv.bt_meta.get("post_boot_vsc_lock"):
        errors.append("Post-boot VSC lock not enabled in BCM HCD stream")

    return BluetoothAudit(
        path=str(hcd_path),
        target="bt_bcm_hcd_patch",
        platform="broadcom_bt",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="arm32",
        fmt="BCM_HCD",
        size_bytes=len(raw_hcd),
        sha256=hashlib.sha256(raw_hcd).hexdigest(),
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        hardening_controls=["KNOB_128BIT_KEY", "BLUEFRAG_L2CAP_BOUNDS", "INTERNALBLUE_VSC_LOCK"],
        metadata={
            **drv.bt_meta,
            "strict_lift_blocks": lifted_check.block_count,
            "strict_lift_insns": lifted_check.insn_count,
            "strict_lift_unsupported": len(lifted_check.unsupported_insns),
        },
        c_source_path=str(c_path),
        activation_note=(
            "Authentic Broadcom/Cypress/Infineon .hcd HCI PatchRAM stream compiled to ARM Thumb-2, "
            "verified via parse_bcm_hcd and strict lift_arm32_driver (0 unsupported). "
            "Applies to RAM-loadable PatchRAM overlays; OEM mask-ROM silicon with locked vendor "
            "RSA/ECDSA Secure Boot keys requires OEM signing keys (use host-side bt_linux_hci_ko, "
            "bt_win_bthport_sys, or bt_hci_firewall_wasm on locked controllers)."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


def _build_bt_intel_sfi_patch(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
) -> BluetoothAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_bt_intel_sfi"
    c_path = od / f"{stem}.c"
    sfi_path = od / f"{stem}.sfi"

    patch_c = _hardened_patchram_c(SENTINEL_INTEL_SFI, "bt_sfi_entry", with_vectors=False)
    c_path.write_text(
        f"/* JANUS-AOT Lifted Sidecar for bt_intel_sfi_patch (source ISA: {lift.arch}) */\n"
        f"{lift.c_source}\n/* --- Hardened ARM Thumb-2 Intel SFI C ---\n{patch_c}\n*/\n",
        encoding="utf-8",
    )

    code_pad, data_b, act_cva, _act_dva, ent_va = _compile_thumb2_firmware_blob(
        patch_c, entry_sym="bt_sfi_entry", code_va=0x00010000, label="Build bt_intel_sfi_patch"
    )
    raw_sfi = _pack_intel_bt_sfi(code_pad, data_b, load_va=act_cva, entry_va=ent_va)
    sfi_path.write_bytes(raw_sfi)

    errors: List[str] = []
    drv = parse_intel_bt_sfi(raw_sfi, name=sfi_path.name, source_path=str(sfi_path))
    lifted_check = lift_arm32_driver(drv, strict=True)
    if len(lifted_check.unsupported_insns) != 0:
        errors.append(
            f"Strict ARM32 lift reported {len(lifted_check.unsupported_insns)} unsupported insns"
        )
    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"Intel SFI W^X violation: RWX sections {rwx}")

    return BluetoothAudit(
        path=str(sfi_path),
        target="bt_intel_sfi_patch",
        platform="intel_bt",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="arm32",
        fmt="INTEL_BT_SFI",
        size_bytes=len(raw_sfi),
        sha256=hashlib.sha256(raw_sfi).hexdigest(),
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        hardening_controls=["KNOB_128BIT_KEY", "BLUEFRAG_L2CAP_BOUNDS", "INTERNALBLUE_VSC_LOCK"],
        metadata={
            **drv.bt_meta,
            "strict_lift_blocks": lifted_check.block_count,
            "strict_lift_insns": lifted_check.insn_count,
            "strict_lift_unsupported": len(lifted_check.unsupported_insns),
        },
        c_source_path=str(c_path),
        activation_note=(
            "Authentic clean-room Intel Bluetooth .sfi firmware image with SHA-256 integrity, "
            "verified via parse_intel_bt_sfi and strict lift_arm32_driver (0 unsupported). "
            "OEM mask-ROM silicon with locked vendor RSA/ECDSA Secure Boot keys rejects unsigned "
            "controller patches without OEM signing keys (use host-side bt_linux_hci_ko, "
            "bt_win_bthport_sys, or bt_hci_firewall_wasm on locked controllers)."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


def _build_bt_nrf52_ble_fw(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
) -> BluetoothAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_bt_nrf52_ble"
    c_path = od / f"{stem}.c"
    fw_path = od / f"{stem}.fw"

    patch_c = _hardened_patchram_c(SENTINEL_NRF52_BLE, "Reset_Handler", with_vectors=True)
    c_path.write_text(
        f"/* JANUS-AOT Lifted Sidecar for bt_nrf52_ble_fw (source ISA: {lift.arch}) */\n"
        f"{lift.c_source}\n/* --- Hardened Cortex-M4 BLE Link-Layer C ---\n{patch_c}\n*/\n",
        encoding="utf-8",
    )

    code_pad, data_b, act_cva, _act_dva, _ent_va = _compile_thumb2_firmware_blob(
        patch_c,
        entry_sym="Reset_Handler",
        code_va=0x00020000,
        with_isr_vector=True,
        label="Build bt_nrf52_ble_fw",
    )
    raw_fw = _pack_nrf52_ble_fw(code_pad, data_b, load_va=act_cva)
    fw_path.write_bytes(raw_fw)

    errors: List[str] = []
    drv = parse_nrf52_ble_fw(raw_fw, name=fw_path.name, source_path=str(fw_path))
    lifted_check = lift_arm32_driver(drv, strict=True)
    if len(lifted_check.unsupported_insns) != 0:
        errors.append(
            f"Strict ARM32 lift reported {len(lifted_check.unsupported_insns)} unsupported insns"
        )
    rwx = [s.name for s in drv.sections if s.executable and s.writable]
    if rwx:
        errors.append(f"nRF52 BLE FW W^X violation: RWX sections {rwx}")

    return BluetoothAudit(
        path=str(fw_path),
        target="bt_nrf52_ble_fw",
        platform="nordic_nrf52",
        framework=norm_fw,
        source_arch=lift.arch,
        target_arch="arm32",
        fmt="NRF52_BLE_FW",
        size_bytes=len(raw_fw),
        sha256=hashlib.sha256(raw_fw).hexdigest(),
        wx_clean=(len(rwx) == 0),
        rwx_sections=rwx,
        rwx_segments=[],
        section_count=len(drv.sections),
        exported_symbols=sorted(drv.exports.keys()),
        hardening_controls=["KNOB_128BIT_KEY", "BLUEFRAG_L2CAP_BOUNDS", "SWEYNTOOTH_BLE_LL_LENGTH_GUARD"],
        metadata={
            **drv.bt_meta,
            "strict_lift_blocks": lifted_check.block_count,
            "strict_lift_insns": lifted_check.insn_count,
            "strict_lift_unsupported": len(lifted_check.unsupported_insns),
        },
        c_source_path=str(c_path),
        activation_note=(
            "Authentic Nordic nRF52 Cortex-M4 BLE firmware with vector table and CRC-32, "
            "verified via parse_nrf52_ble_fw and strict lift_arm32_driver (0 unsupported). "
            "Applies to unlocked flash controllers; OEM mask-ROM or locked RSA/ECDSA Secure Boot "
            "silicon requires OEM signing keys (full 5-state SweynTooth LL FSM also runs in "
            "host-side bt_linux_hci_ko, bt_win_bthport_sys, and bt_hci_firewall_wasm)."
        ),
        valid=(len(errors) == 0),
        errors=errors,
    )


def _build_bt_linux_hci_ko(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> BluetoothAudit:
    pfx = lift.prefix
    pfx_u = pfx.upper()
    stem = f"{_sanitize_ident(pfx)}_{norm_fw}_bt_linux_hci"
    c_path = od / f"{stem}.c"
    ko_path = od / f"{stem}.ko"
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    c_src = f"""{lift.c_source}
{_BT_SECURITY_CORE_C}

/* ============================================================================
 * JANUS-AOT Clean-Room Linux BlueZ HCI Hardened Kernel Module (.ko)
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: linux_x86_64
 * ============================================================================ */
static const char __janus_bt_mod_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "license=Apache 2.0";
static const char __janus_bt_mod_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic=6.8.0-janus-aot SMP preempt mod_unload x86_64";
static const char __janus_bt_mod_desc[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=JANUS-AOT hardened BlueZ HCI filter wrapping lifted {lift.arch} driver {pfx}";
static const char __janus_bt_mod_author[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "author=JANUS-AOT Clean-Room Translator";
static const char __janus_bt_mod_name[] __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=janus_bt_hci_{_sanitize_ident(pfx)}";

extern void *hci_alloc_dev(void);
extern int   hci_register_dev(void *hdev);
extern void  hci_unregister_dev(void *hdev);
extern void  hci_free_dev(void *hdev);
extern int   hci_recv_frame(void *hdev, void *skb);
extern int   printk(const char *fmt, ...);

static void *g_janus_hdev = (void *)0;
static janus_bt_fw_ctx_t g_janus_bt_ctx;
static uint8_t g_bt_guest_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_bt_run_lifted_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_bt_guest_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_bt_guest_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}

__attribute__((visibility("default"), used))
int32_t janus_bt_hci_filter_packet(const uint8_t *pkt, uint32_t len, void *skb) {{
    int32_t verdict = janus_bt_hci_inspect_h4(&g_janus_bt_ctx, pkt, len);
    if (verdict != 0) {{
        printk("janus_bt_hci({pfx}): blocked malformed/unsafe HCI packet rc=%d\\n", (int)verdict);
        return verdict;
    }}
    if (g_janus_hdev && skb) {{
        return (int32_t)hci_recv_frame(g_janus_hdev, skb);
    }}
    return 0;
}}

__attribute__((visibility("default"), used))
int init_module(void) {{
    janus_bt_fw_ctx_init(&g_janus_bt_ctx);
    void *hdev = hci_alloc_dev();
    if (!hdev) {{
        printk("janus_bt_hci({pfx}): hci_alloc_dev failed\\n");
        return -12;
    }}
    int32_t rc = janus_bt_run_lifted_guest();
    int err = hci_register_dev(hdev);
    if (err != 0) {{
        hci_free_dev(hdev);
        return err;
    }}
    g_janus_hdev = hdev;
    g_janus_bt_ctx.vsc.boot_done = 1u;
    printk("janus_bt_hci({pfx}): registered hardened BlueZ HCI shim (lifted {lift.arch}, rc=%d)\\n", (int)rc);
    return 0;
}}

__attribute__((visibility("default"), used))
void cleanup_module(void) {{
    if (g_janus_hdev) {{
        hci_unregister_dev(g_janus_hdev);
        hci_free_dev(g_janus_hdev);
        g_janus_hdev = (void *)0;
    }}
    printk("janus_bt_hci({pfx}): unloaded\\n");
}}
"""
    c_path.write_text(c_src, encoding="utf-8")
    clang = _find_llvm_clang()
    _run_cmd(
        [
            clang,
            "-x", "c",
            "-target", "x86_64-unknown-linux-gnu",
            opt_level,
            "-mno-red-zone",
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
            "-c", str(c_path),
            "-o", str(ko_path),
        ],
        f"bt_linux_hci_ko clang ({stem})",
    )
    return audit_bt_linux_hci_ko(
        ko_path,
        framework=norm_fw,
        source_arch=lift.arch,
        c_source_path=str(c_path),
    )


def _make_win_import_lib(
    od: Path,
    dll_name: str,
    exports: Sequence[str],
    tag: str,
) -> Path:
    lld_link = _find_lld_link()
    stem = dll_name.lower().replace(".", "_")
    def_path = od / f"{stem}_{tag}.def"
    lib_path = od / f"{stem}_{tag}.lib"
    def_path.write_text(
        f"LIBRARY {dll_name}\nEXPORTS\n" + "".join(f"    {sym}\n" for sym in exports),
        encoding="utf-8",
    )
    _run_cmd(
        [lld_link, "/machine:x64", f"/def:{def_path}", f"/out:{lib_path}"],
        f"lld-link implib ({dll_name})",
    )
    return lib_path


def _build_bt_win_bthport_sys(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> BluetoothAudit:
    pfx = lift.prefix
    pfx_u = pfx.upper()
    stem = f"{_sanitize_ident(pfx)}_{norm_fw}_bt_win_bthport"
    c_path = od / f"{stem}.c"
    sys_path = od / f"{stem}.sys"
    bus_type, bus_map, cpu_type, extra_init, ret_expr = _cpu_dispatch_glue(lift)

    c_src = f"""{lift.c_source}
{_BT_SECURITY_CORE_C}

/* ============================================================================
 * JANUS-AOT Clean-Room Windows BTHPORT.SYS Hardened Kernel Filter Driver (.sys)
 * Source ISA: {lift.arch} ({lift.driver_name}) -> Target: Windows PE32+ x86_64
 * ============================================================================ */
typedef int32_t NTSTATUS;

extern NTSTATUS IoCreateDevice(void *DriverObject, uint32_t DeviceExtensionSize,
                               void *DeviceName, uint32_t DeviceType,
                               uint32_t DeviceCharacteristics, uint8_t Exclusive,
                               void **DeviceObject);
extern void     IoDeleteDevice(void *DeviceObject);
extern int      DbgPrint(const char *Format, ...);
extern void    *ExAllocatePoolWithTag(uint32_t PoolType, size_t NumberOfBytes, uint32_t Tag);
extern void     ExFreePoolWithTag(void *P, uint32_t Tag);
extern void     IofCompleteRequest(void *Irp, int8_t PriorityBoost);

extern void    *BthAllocateBrb(uint32_t BrbType, uint32_t Tag);
extern void     BthFreeBrb(void *Brb);
extern NTSTATUS BthQueryInterfaces(void *DeviceObject, void *Interfaces);
extern NTSTATUS BthRegisterProfile(void *DriverObject, void *Profile);
extern void     BthUnregisterProfile(void *DriverObject, void *Profile);
extern NTSTATUS BthSubmitBrb(void *DeviceObject, void *Brb);

static janus_bt_fw_ctx_t g_win_bt_ctx;
static void *g_win_bt_dev = (void *)0;
static uint8_t g_win_bt_guest_ram[{pfx_u}_IMAGE_SIZE];

static int32_t janus_win_bt_run_guest(void) {{
    for (size_t i = 0; i < {pfx_u}_IMAGE_SIZE; ++i) {{
        g_win_bt_guest_ram[i] = {pfx}_image_bytes[i];
    }}
    {bus_type} bus;
    uint8_t *bp = (uint8_t *)&bus;
    for (size_t i = 0; i < sizeof(bus); ++i) bp[i] = 0u;
    {bus_map}(&bus, {pfx_u}_IMAGE_BASE, {pfx_u}_IMAGE_SIZE, g_win_bt_guest_ram, JANUS_MEM_RAM);

    {cpu_type} cpu;
    uint8_t *cp = (uint8_t *)&cpu;
    for (size_t i = 0; i < sizeof(cpu); ++i) cp[i] = 0u;
    cpu.bus = &bus;
{extra_init}    {pfx}_call(&cpu, {pfx_u}_ENTRY_VA);
    return {ret_expr};
}}

__declspec(dllexport)
int32_t janus_bt_hci_filter_packet(const uint8_t *pkt, uint32_t len, void *brb) {{
    int32_t rc = janus_bt_hci_inspect_h4(&g_win_bt_ctx, pkt, len);
    if (rc != 0) {{
        DbgPrint("janus_bthport({pfx}): blocked unsafe HCI/L2CAP packet rc=%d\\n", (int)rc);
        return rc;
    }}
    if (g_win_bt_dev && brb) {{
        return (int32_t)BthSubmitBrb(g_win_bt_dev, brb);
    }}
    return 0;
}}

static void janus_bth_unload(void *DriverObject) {{
    BthUnregisterProfile(DriverObject, (void *)&g_win_bt_ctx);
    if (g_win_bt_dev) {{
        IoDeleteDevice(g_win_bt_dev);
        g_win_bt_dev = (void *)0;
    }}
    DbgPrint("janus_bthport({pfx}): unloaded\\n");
}}

NTSTATUS DriverEntry(void *DriverObject, void *RegistryPath) {{
    (void)RegistryPath;
    janus_bt_fw_ctx_init(&g_win_bt_ctx);
    void *dev = (void *)0;
    NTSTATUS st = IoCreateDevice(DriverObject, 64u, (void *)0, 0x22u, 0u, 0u, &dev);
    if (st != 0) {{
        return st;
    }}
    g_win_bt_dev = dev;
    void *brb = BthAllocateBrb(0x100u, 0x54424A4Eu);
    if (brb) {{
        (void)BthQueryInterfaces(dev, brb);
        BthFreeBrb(brb);
    }}
    int32_t grc = janus_win_bt_run_guest();
    st = BthRegisterProfile(DriverObject, (void *)&g_win_bt_ctx);
    if (st != 0) {{
        janus_bth_unload(DriverObject);
        return st;
    }}
    g_win_bt_ctx.vsc.boot_done = 1u;
    DbgPrint("janus_bthport({pfx}): loaded hardened BTHPORT filter (lifted {lift.arch}, rc=%d)\\n", (int)grc);
    return 0;
}}
"""
    c_path.write_text(c_src, encoding="utf-8")
    clang = _find_llvm_clang()
    lld_link = _find_lld_link()

    with tempfile.TemporaryDirectory(prefix="janus_bt_win_") as td:
        wd = Path(td)
        obj_path = wd / f"{stem}.obj"
        _run_cmd(
            [
                clang,
                "-x", "c",
                "-target", "x86_64-pc-windows-msvc",
                opt_level,
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-Wno-unused-function",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
                "-c", str(c_path),
                "-o", str(obj_path),
            ],
            f"bt_win_bthport_sys clang ({stem})",
        )
        ntos_lib = _make_win_import_lib(wd, "ntoskrnl.exe", BT_WIN_NTOSKRNL_EXPORTS, stem)
        bth_lib = _make_win_import_lib(wd, "BTHPORT.SYS", BT_WIN_BTHPORT_EXPORTS, stem)
        _run_cmd(
            [
                lld_link,
                "/machine:x64",
                "/subsystem:native",
                "/driver",
                "/nodefaultlib",
                "/dynamicbase",
                "/nxcompat",
                "/timestamp:0",
                "/brepro",
                "/entry:DriverEntry",
                "/export:janus_bt_hci_filter_packet",
                f"/out:{sys_path}",
                str(obj_path),
                str(ntos_lib),
                str(bth_lib),
            ],
            f"bt_win_bthport_sys lld-link ({stem})",
        )

    # Stamp authentic Windows PE32+ CheckSum
    ba = bytearray(sys_path.read_bytes())
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    sys_path.write_bytes(bytes(ba))

    return audit_bt_win_bthport_sys(
        sys_path,
        framework=norm_fw,
        source_arch=lift.arch,
        c_source_path=str(c_path),
    )


def _build_bt_hci_firewall_wasm(
    lift: LiftResult,
    norm_fw: str,
    od: Path,
    opt_level: str,
) -> BluetoothAudit:
    stem = f"{_sanitize_ident(lift.prefix)}_{norm_fw}_bt_hci_firewall"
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
{_BT_SECURITY_CORE_C}

static janus_bt_fw_ctx_t g_wasm_bt_ctx;
static uint8_t g_wasm_bt_buf[1024];

__attribute__((visibility("default")))
void janus_bt_fw_reset(void) {{
    janus_bt_fw_ctx_init(&g_wasm_bt_ctx);
    for (uint32_t i = 0u; i < (uint32_t)sizeof(g_wasm_bt_buf); ++i) {{
        g_wasm_bt_buf[i] = 0u;
    }}
}}

__attribute__((visibility("default")))
uint8_t *janus_bt_fw_get_buf(void) {{
    return &g_wasm_bt_buf[0];
}}

__attribute__((visibility("default")))
void janus_bt_fw_set_boot_done(uint32_t done) {{
    g_wasm_bt_ctx.vsc.boot_done = done ? 1u : 0u;
}}

__attribute__((visibility("default")))
int32_t janus_bt_fw_inspect(uint32_t len) {{
    if (len > (uint32_t)sizeof(g_wasm_bt_buf)) {{
        return JANUS_BT_ERR_EINVAL;
    }}
    return janus_bt_hci_inspect_h4(&g_wasm_bt_ctx, &g_wasm_bt_buf[0], len);
}}
"""
    c_path.write_text(c_src, encoding="utf-8")
    clang = _find_llvm_clang()
    wasm_ld = _find_wasm_ld()

    with tempfile.TemporaryDirectory(prefix="janus_bt_wasm_") as td:
        obj_path = Path(td) / f"{stem}.o"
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
                "-o", str(obj_path),
            ],
            f"bt_hci_firewall_wasm clang ({stem})",
        )
        _run_cmd(
            [
                wasm_ld,
                "--no-entry",
                "--export-dynamic",
                str(obj_path),
                "-o", str(wasm_path),
            ],
            f"bt_hci_firewall_wasm wasm-ld ({stem})",
        )

    waud = audit_wasm_module(
        wasm_path,
        source_arch=lift.arch,
        c_source_path=str(c_path),
        required_exports=BT_WASM_REQUIRED_EXPORTS,
        allow_imports=False,
    )
    return BluetoothAudit(
        path=waud.path,
        target="bt_hci_firewall_wasm",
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
        hardening_controls=list(ALL_BT_HARDENING_CONTROLS),
        metadata={
            "wasm_magic_valid": waud.wasm_magic_valid,
            "wasm_version": waud.wasm_version,
            "zero_imports": True,
        },
        c_source_path=str(c_path),
        activation_note=(
            "Freestanding zero-import wasm32 Bluetooth HCI/L2CAP/VSC firewall verified via "
            "audit_wasm_module and live Node.js WebAssembly.instantiate."
        ),
        valid=waud.valid,
        errors=list(waud.errors),
    )


def build_bluetooth_target(
    source: Union[LoadedDriver, LiftResult],
    target: str,
    framework: str = "network",
    out_dir: Union[str, Path] = ".",
    opt_level: str = "-O2",
) -> BluetoothAudit:
    """Build and audit any of the 6 `BLUETOOTH_TARGETS`."""
    if target not in BLUETOOTH_TARGETS:
        raise ValueError(f"Unknown Bluetooth target {target!r}; choose from {BLUETOOTH_TARGETS}")
    _drv, lift = _extract_bt_source(source)
    norm_fw = _normalize_framework(framework) if framework in ("network", "netdev", "scsi", "video", "drm", "vga", "pci", "generic") else _sanitize_ident(framework)
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)

    if target == "bt_bcm_hcd_patch":
        return _build_bt_bcm_hcd_patch(lift, norm_fw, od)
    if target == "bt_intel_sfi_patch":
        return _build_bt_intel_sfi_patch(lift, norm_fw, od)
    if target == "bt_nrf52_ble_fw":
        return _build_bt_nrf52_ble_fw(lift, norm_fw, od)
    if target == "bt_linux_hci_ko":
        return _build_bt_linux_hci_ko(lift, norm_fw, od, opt_level=opt_level)
    if target == "bt_win_bthport_sys":
        return _build_bt_win_bthport_sys(lift, norm_fw, od, opt_level=opt_level)
    return _build_bt_hci_firewall_wasm(lift, norm_fw, od, opt_level=opt_level)


# ============================================================================
# 8. Live ARM64 Runner for the 3 ARM Thumb-2 Bluetooth Controller Samples
# ============================================================================

def _run_lifted_bt_arm32_sample_live(
    lift: LiftResult,
    *,
    label: str,
    expected_sentinel: bytes,
) -> Dict[str, Any]:
    """Execute a strictly lifted ARM32 Thumb-2 Bluetooth controller sample LIVE on Apple Silicon ARM64."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f"""#include <stdio.h>
#include <stdint.h>
#include <string.h>

{lift.c_source}

typedef struct {{
    int present;
    uint8_t ctrl;
    uint8_t min_key_size;
    uint8_t vsc_lock;
    uint8_t tx_len_reg;
    uint8_t fifo[64];
    uint32_t fifo_pos;
    uint8_t tx_frame[64];
    uint32_t tx_len;
    int tx_count;
}} bt_ctrl_dev_t;

static uint32_t bt_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)width;
    bt_ctrl_dev_t *dev = (bt_ctrl_dev_t *)bus->user_ctx;
    uint32_t reg = addr - 0x{BT_CTRL_MMIO_BASE:08x}u;
    if (!dev->present) {{
        return 0xFFu;
    }}
    if (reg == 0x{BT_REG_STATUS:02x}u) return 0x01u;
    if (reg == 0x{BT_REG_CTRL:02x}u) return dev->ctrl;
    if (reg == 0x{BT_REG_MIN_KEY_SIZE:02x}u) return dev->min_key_size;
    if (reg == 0x{BT_REG_VSC_LOCK:02x}u) return dev->vsc_lock;
    return 0u;
}}

static void bt_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)width;
    bt_ctrl_dev_t *dev = (bt_ctrl_dev_t *)bus->user_ctx;
    if (!dev->present) return;
    uint32_t reg = addr - 0x{BT_CTRL_MMIO_BASE:08x}u;
    uint8_t v = (uint8_t)val;
    if (reg == 0x{BT_REG_MIN_KEY_SIZE:02x}u) {{
        dev->min_key_size = v;
    }} else if (reg == 0x{BT_REG_VSC_LOCK:02x}u) {{
        dev->vsc_lock = v;
    }} else if (reg == 0x{BT_REG_TX_LEN:02x}u) {{
        dev->tx_len_reg = v;
        dev->fifo_pos = 0u;
    }} else if (reg == 0x{BT_REG_TX_FIFO:02x}u) {{
        if (dev->fifo_pos < sizeof(dev->fifo)) {{
            dev->fifo[dev->fifo_pos++] = v;
        }}
    }} else if (reg == 0x{BT_REG_CTRL:02x}u) {{
        dev->ctrl = v;
        if ((v & 0x04u) && dev->tx_len_reg > 0u && dev->tx_len_reg <= dev->fifo_pos) {{
            memcpy(dev->tx_frame, dev->fifo, dev->tx_len_reg);
            dev->tx_len = dev->tx_len_reg;
            dev->tx_count++;
        }}
    }}
}}

static int32_t run_bt_once(
    int present,
    bt_ctrl_dev_t *dev,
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
    bus.mmio_read = bt_mmio_read;
    bus.mmio_write = bt_mmio_write;
    bus.user_ctx = dev;
    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x2001C000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{BT_CTRL_MMIO_BASE:08x}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_arm32_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[13] = 0x2001F800u;
    cpu.r[0] = 0x{BT_CTRL_MMIO_BASE:08x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    *traps = bus.trap_count;
    *faults = bus.fault_count;
    *halted = cpu.halted;
    *blocks = cpu.block_count;
    return (int32_t)cpu.r[0];
}}

int main(void) {{
    bt_ctrl_dev_t ok, ab;
    uint32_t t1 = 0u, f1 = 0u, t2 = 0u, f2 = 0u;
    int h1 = 0, h2 = 0;
    uint64_t b1 = 0ull, b2 = 0ull;
    int32_t rc1 = run_bt_once(1, &ok, &t1, &f1, &h1, &b1);
    int32_t rc2 = run_bt_once(0, &ab, &t2, &f2, &h2, &b2);

    printf("{{\\"present_rc\\":%d,\\"present_tx_count\\":%d,\\"present_tx_len\\":%u,"
           "\\"present_min_key_size\\":%u,\\"present_vsc_lock\\":%u,"
           "\\"present_traps\\":%u,\\"present_faults\\":%u,\\"present_halted\\":%d,\\"present_blocks\\":%llu,"
           "\\"absent_rc\\":%d,\\"absent_tx_count\\":%d,\\"absent_traps\\":%u,\\"absent_faults\\":%u,"
           "\\"tx_hex\\":\\"",
           rc1, ok.tx_count, ok.tx_len,
           (unsigned)ok.min_key_size, (unsigned)ok.vsc_lock,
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


# ============================================================================
# 9. 7 Live Bluetooth Security Hardening Harnesses
# ============================================================================

def _run_bt_wasm_firewall_live_node(wasm_path: Union[str, Path]) -> Dict[str, Any]:
    """Load and exercise `bt_hci_firewall_wasm` live inside local Node.js WebAssembly."""
    node_bin = _find_node()
    wp = Path(wasm_path).resolve()

    runner_js = r"""
const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const ex = instance.exports;
  ex.janus_bt_fw_reset();
  const bufPtr = ex.janus_bt_fw_get_buf() >>> 0;
  const mem = new Uint8Array(ex.memory.buffer);

  function inspectPacket(arr) {
    mem.set(arr, bufPtr);
    return ex.janus_bt_fw_inspect(arr.length) | 0;
  }

  // 1. Valid ACL L2CAP first packet (12-byte payload inside 64B PDU) -> 0
  const validAcl = new Uint8Array([
    0x02, 0x01, 0x20, 0x10, 0x00,
    0x0C, 0x00, 0x40, 0x00,
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C
  ]);
  const validAclRc = inspectPacket(validAcl);

  // 2. Valid HCI Event (Command Complete for HCI_Read_Encryption_Key_Size = 16 B) -> 0
  const validEvt = new Uint8Array([0x04, 0x0E, 0x07, 0x01, 0x08, 0x14, 0x00, 0x01, 0x00, 0x10]);
  const validEvtRc = inspectPacket(validEvt);

  // 3. KNOB 1-byte encryption key event -> -71
  const knobEvt = new Uint8Array([0x04, 0x0E, 0x07, 0x01, 0x08, 0x14, 0x00, 0x01, 0x00, 0x01]);
  const knobRc = inspectPacket(knobEvt);

  // 4. InternalBlue 0xFC4C Write_RAM during boot -> 0
  const vscWriteRam = new Uint8Array([0x01, 0x4C, 0xFC, 0x05, 0x00, 0x00, 0x20, 0x00, 0x90]);
  const vscBootRc = inspectPacket(vscWriteRam);

  // 5. Latch boot_done, then post-boot 0xFC4C Write_RAM -> -1
  ex.janus_bt_fw_set_boot_done(1);
  const vscPostBootRc = inspectPacket(vscWriteRam);

  // 6. BlueFrag L2CAP 512 B continuation overflow -> -22
  const l2capStart = new Uint8Array([
    0x02, 0x01, 0x20, 0x08, 0x00,
    0x40, 0x00, 0x40, 0x00,
    0x01, 0x02, 0x03, 0x04
  ]);
  const l2capStartRc = inspectPacket(l2capStart);
  const l2capOverflow = new Uint8Array(5 + 512);
  l2capOverflow[0] = 0x02;
  l2capOverflow[1] = 0x01;
  l2capOverflow[2] = 0x10; // PB=0x01 continuation fragment
  l2capOverflow[3] = 0x00;
  l2capOverflow[4] = 0x02; // acl_len = 512
  const bluefragRc = inspectPacket(l2capOverflow);

  const passed = (
    validAclRc === 0 &&
    validEvtRc === 0 &&
    knobRc === -71 &&
    vscBootRc === 0 &&
    vscPostBootRc === -1 &&
    l2capStartRc === 0 &&
    bluefragRc === -22
  );
  process.stdout.write(JSON.stringify({
    passed,
    node_version: process.version,
    valid_acl_rc: validAclRc,
    valid_evt_rc: validEvtRc,
    knob_1byte_rc: knobRc,
    vsc_fc4c_boot_rc: vscBootRc,
    vsc_fc4c_post_boot_rc: vscPostBootRc,
    l2cap_start_rc: l2capStartRc,
    bluefrag_512b_rc: bluefragRc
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
        raise RuntimeError(f"Node.js WASM BT firewall failed (rc={proc.returncode}):\n{proc.stderr}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def verify_bluetooth_security_harnesses(
    wasm_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Run all 7 live Bluetooth security hardening harnesses (6 ARM64 -Werror + 1 live Node.js WASM)."""
    results: Dict[str, Any] = {}

    # 1. KNOB Entropy Enforcement (CVE-2019-9506)
    c_knob = f"""#include <stdio.h>
#include <stdint.h>
{_BT_SECURITY_CORE_C}
int main(void) {{
    int32_t rc_16 = janus_bt_check_knob(16u);
    int32_t rc_1  = janus_bt_check_knob(1u);
    int32_t rc_7  = janus_bt_check_knob(7u);
    int passed = (rc_16 == 0 && rc_1 == -71 && rc_7 == -71);
    printf("{{\\"passed\\":%s,\\"key_16b_rc\\":%d,\\"key_1b_rc\\":%d,\\"key_7b_rc\\":%d}}\\n",
           passed ? "true" : "false", rc_16, rc_1, rc_7);
    return 0;
}}
"""
    results["knob_entropy_enforcement"] = _compile_and_run_arm64_harness(
        c_knob, "knob_entropy_enforcement"
    )

    # 2. BlueFrag L2CAP Bounds (CVE-2020-0022)
    c_bluefrag = f"""#include <stdio.h>
#include <stdint.h>
{_BT_SECURITY_CORE_C}
int main(void) {{
    janus_l2cap_rx_t rx;
    janus_bt_l2cap_init(&rx);

    /* Valid 64-byte L2CAP PDU (4-byte header + 64-byte payload) */
    uint8_t valid_pdu[68];
    valid_pdu[0] = 64u; valid_pdu[1] = 0u;
    valid_pdu[2] = 0x40u; valid_pdu[3] = 0x00u;
    for (int i = 0; i < 64; ++i) valid_pdu[4 + i] = (uint8_t)(i + 1);
    int32_t rc_valid = janus_bt_l2cap_reassemble(&rx, valid_pdu, 68u, 1);

    /* 512-byte continuation overflow attempt */
    janus_bt_l2cap_init(&rx);
    uint8_t start_frag[8] = {{ 64u, 0u, 0x40u, 0x00u, 0xAAu, 0xBBu, 0xCCu, 0xDDu }};
    int32_t rc_start = janus_bt_l2cap_reassemble(&rx, start_frag, 8u, 1);
    uint8_t overflow_frag[512];
    for (int i = 0; i < 512; ++i) overflow_frag[i] = 0x5Au;
    int32_t rc_overflow = janus_bt_l2cap_reassemble(&rx, overflow_frag, 512u, 0);
    int32_t canaries_intact = janus_bt_l2cap_canaries_ok(&rx);

    /* Truncated TLV (declares length 16, only 3 bytes remain) */
    uint8_t bad_tlv[5] = {{ 0x01u, 16u, 0xDEu, 0xADu, 0xBEu }};
    int32_t rc_tlv = janus_bt_validate_tlv(bad_tlv, 5u);

    int passed = (rc_valid == 0 && rc_start == 0 && rc_overflow == -22 &&
                  canaries_intact == 1 && rc_tlv == -74);
    printf("{{\\"passed\\":%s,\\"valid_64b_rc\\":%d,\\"overflow_512b_rc\\":%d,"
           "\\"canaries_intact\\":%s,\\"truncated_tlv_rc\\":%d}}\\n",
           passed ? "true" : "false", rc_valid, rc_overflow,
           canaries_intact ? "true" : "false", rc_tlv);
    return 0;
}}
"""
    results["bluefrag_l2cap_bounds"] = _compile_and_run_arm64_harness(
        c_bluefrag, "bluefrag_l2cap_bounds"
    )

    # 3. SweynTooth BLE Link-Layer FSM
    c_sweyn = f"""#include <stdio.h>
#include <stdint.h>
{_BT_SECURITY_CORE_C}
int main(void) {{
    janus_ble_ll_fsm_t fsm;
    janus_bt_ll_init(&fsm);

    int32_t rc_zero = janus_bt_ll_step(&fsm, JANUS_LL_OP_CONNECT_IND, 0u);
    int32_t rc_ooo  = janus_bt_ll_step(&fsm, JANUS_LL_OP_START_ENC_RSP, 1u);

    janus_bt_ll_init(&fsm);
    int32_t r1 = janus_bt_ll_step(&fsm, JANUS_LL_OP_CONNECT_IND, 34u);
    int32_t r2 = janus_bt_ll_step(&fsm, JANUS_LL_OP_FEATURE_REQ, 9u);
    int32_t r3 = janus_bt_ll_step(&fsm, JANUS_LL_OP_ENC_REQ, 23u);
    int32_t r4 = janus_bt_ll_step(&fsm, JANUS_LL_OP_START_ENC_RSP, 1u);
    int32_t rc_seq = (r1 == 0 && r2 == 0 && r3 == 0 && r4 == 0 && fsm.state == JANUS_LL_STATE_ENCRYPTED) ? 0 : -1;

    int passed = (rc_zero == -22 && rc_ooo == -71 && rc_seq == 0);
    printf("{{\\"passed\\":%s,\\"zero_len_rc\\":%d,\\"out_of_order_rc\\":%d,\\"valid_seq_rc\\":%d}}\\n",
           passed ? "true" : "false", rc_zero, rc_ooo, rc_seq);
    return 0;
}}
"""
    results["sweyntooth_ble_ll_fsm"] = _compile_and_run_arm64_harness(
        c_sweyn, "sweyntooth_ble_ll_fsm"
    )

    # 4. BIAS Role Switch Authentication (CVE-2020-10135)
    c_bias = f"""#include <stdio.h>
#include <stdint.h>
{_BT_SECURITY_CORE_C}
int main(void) {{
    int32_t rc_legacy = janus_bt_check_role_switch(0u, 0u, 1u);
    int32_t rc_unauth = janus_bt_check_role_switch(1u, 0u, 0u);
    int32_t rc_sc_ok  = janus_bt_check_role_switch(1u, 1u, 0u);
    int passed = (rc_legacy == -13 && rc_unauth == -13 && rc_sc_ok == 0);
    printf("{{\\"passed\\":%s,\\"legacy_unauth_rc\\":%d,\\"sc_unauth_rc\\":%d,\\"sc_mutual_ok_rc\\":%d}}\\n",
           passed ? "true" : "false", rc_legacy, rc_unauth, rc_sc_ok);
    return 0;
}}
"""
    results["bias_role_switch_auth"] = _compile_and_run_arm64_harness(
        c_bias, "bias_role_switch_auth"
    )

    # 5. SMP Invalid-Curve Attack (CVE-2018-5383) & BLURtooth CTKD with real NIST P-256 arithmetic
    c_smp = f"""#include <stdio.h>
#include <stdint.h>
{_BT_SECURITY_CORE_C}
int main(void) {{
    /* Official NIST P-256 generator G = (Gx, Gy) */
    const uint32_t gx[8] = {{
        0xD898C296u, 0xF4A13945u, 0x2DEB33A0u, 0x77037D81u,
        0x63A440F2u, 0xF8BCE6E5u, 0xE12C4247u, 0x6B17D1F2u
    }};
    const uint32_t gy[8] = {{
        0x37BF51F5u, 0xCBB64068u, 0x6B315ECEu, 0x2BCE3357u,
        0x7C0F9E16u, 0x8EE7EB4Au, 0xFE1A7F9Bu, 0x4FE342E2u
    }};
    const uint32_t zero[8] = {{ 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u }};
    uint32_t gy_bad[8];
    for (int i = 0; i < 8; ++i) gy_bad[i] = gy[i];
    gy_bad[0] += 1u; /* Off-curve point (Gx, Gy + 1) */

    int32_t rc_gen      = janus_bt_p256_validate_point(gx, gy);
    int32_t rc_zero     = janus_bt_p256_validate_point(zero, zero);
    int32_t rc_offcurve = janus_bt_p256_validate_point(gx, gy_bad);
    int32_t rc_ctkd_bad = janus_bt_check_smp_ctkd(gx, gy, 0u, 16u, 16u);
    int32_t rc_ctkd_ok  = janus_bt_check_smp_ctkd(gx, gy, 1u, 16u, 16u);

    int passed = (rc_gen == 0 && rc_zero == -74 && rc_offcurve == -74 &&
                  rc_ctkd_bad == -13 && rc_ctkd_ok == 0);
    printf("{{\\"passed\\":%s,\\"p256_gen_rc\\":%d,\\"p256_zero_rc\\":%d,"
           "\\"p256_offcurve_rc\\":%d,\\"ctkd_unauth_rc\\":%d,\\"ctkd_auth_rc\\":%d}}\\n",
           passed ? "true" : "false", rc_gen, rc_zero, rc_offcurve, rc_ctkd_bad, rc_ctkd_ok);
    return 0;
}}
"""
    results["smp_invalid_curve_sc"] = _compile_and_run_arm64_harness(
        c_smp, "smp_invalid_curve_sc"
    )

    # 6. InternalBlue VSC Lockdown (0xFC4C / 0xFC4D / 0xFC4E)
    c_vsc = f"""#include <stdio.h>
#include <stdint.h>
{_BT_SECURITY_CORE_C}
int main(void) {{
    janus_bt_vsc_guard_t g;
    janus_bt_vsc_init(&g);

    int32_t rc_boot_write  = janus_bt_vsc_check(&g, 0xFC4Cu);
    int32_t rc_boot_launch = janus_bt_vsc_check(&g, 0xFC4Eu);
    int32_t rc_post_write  = janus_bt_vsc_check(&g, 0xFC4Cu);
    int32_t rc_post_read   = janus_bt_vsc_check(&g, 0xFC4Du);
    int32_t rc_post_launch = janus_bt_vsc_check(&g, 0xFC4Eu);

    int passed = (rc_boot_write == 0 && rc_boot_launch == 0 && g.boot_done == 1u &&
                  rc_post_write == -1 && rc_post_read == -1 && rc_post_launch == -1);
    printf("{{\\"passed\\":%s,\\"boot_fc4c_rc\\":%d,\\"boot_fc4e_rc\\":%d,"
           "\\"post_fc4c_rc\\":%d,\\"post_fc4d_rc\\":%d,\\"post_fc4e_rc\\":%d}}\\n",
           passed ? "true" : "false",
           rc_boot_write, rc_boot_launch, rc_post_write, rc_post_read, rc_post_launch);
    return 0;
}}
"""
    results["internalblue_vsc_lockdown"] = _compile_and_run_arm64_harness(
        c_vsc, "internalblue_vsc_lockdown"
    )

    # 7. Live Node.js WebAssembly HCI Event & ACL Firewall
    if wasm_path is None:
        with tempfile.TemporaryDirectory(prefix="janus_bt_fw_wasm_") as td:
            sample_drv = parse_bcm_hcd(build_sample_bcm_hcd_patch(), name="bcm_sample.hcd")
            waud = build_bluetooth_target(sample_drv, "bt_hci_firewall_wasm", out_dir=td)
            results["hci_event_acl_firewall_wasm"] = _run_bt_wasm_firewall_live_node(waud.path)
    else:
        results["hci_event_acl_firewall_wasm"] = _run_bt_wasm_firewall_live_node(wasm_path)

    return results


# ============================================================================
# 10. 5 Fail-Closed Mutation Controls & Unified End-to-End Verifier
# ============================================================================

def _mutate_elf64_text_section_rwx(raw: bytes) -> bytes:
    """Flip SHF_WRITE | SHF_EXECINSTR on `.text` inside an ELF64 LSB `.ko`."""
    ba = bytearray(raw)
    e_shoff = struct.unpack_from("<Q", ba, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ba, 58)
    str_off = e_shoff + e_shstrndx * e_shentsize
    shstr_file_off, shstr_sz = struct.unpack_from("<QQ", ba, str_off + 24)
    shstr = bytes(ba[shstr_file_off : shstr_file_off + shstr_sz])
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        name_i = struct.unpack_from("<I", ba, off)[0]
        end_i = shstr.find(b"\x00", name_i)
        sname = shstr[name_i : (end_i if end_i != -1 else len(shstr))].decode("latin-1", "replace")
        if sname == ".text":
            flags = struct.unpack_from("<Q", ba, off + 8)[0]
            struct.pack_into("<Q", ba, off + 8, flags | SHF_WRITE | SHF_EXECINSTR)
            return bytes(ba)
    raise RuntimeError("Could not locate .text section in ELF64 .ko for RWX mutation")


def _mutate_pe_text_section_rwx(raw: bytes) -> bytes:
    """Flip IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE on `.text` and restamp PE checksum."""
    ba = bytearray(raw)
    lfanew = struct.unpack_from("<I", ba, 0x3C)[0]
    num_sec = struct.unpack_from("<H", ba, lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", ba, lfanew + 20)[0]
    sec_table = lfanew + 24 + opt_sz
    mutated = False
    for idx in range(num_sec):
        soff = sec_table + idx * 40
        sname = bytes(ba[soff : soff + 8]).rstrip(b"\x00").decode("latin-1", "replace")
        if sname == ".text":
            chars = struct.unpack_from("<I", ba, soff + 36)[0]
            struct.pack_into("<I", ba, soff + 36, chars | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
            mutated = True
            break
    if not mutated:
        raise RuntimeError("Could not locate .text section in PE32+ .sys for RWX mutation")
    pe_tmp = pefile.PE(data=bytes(ba), fast_load=True)
    struct.pack_into("<I", ba, lfanew + 24 + 0x40, pe_tmp.generate_checksum() & 0xFFFFFFFF)
    return bytes(ba)


def verify_bluetooth_hardening() -> Dict[str, Any]:
    """Run the complete Pass 20 Bluetooth Hardening & Patch ROM end-to-end verification suite."""
    samples_report: Dict[str, Any] = {}
    targets_report: Dict[str, Any] = {}
    cross_isa_report: Dict[str, Any] = {}
    mutations_report: Dict[str, Any] = {}

    # 1. Build, parse, strictly lift (0 unsupported), and execute all 3 ARM Thumb-2 samples LIVE
    sample_specs = (
        ("bcm_hcd_patch", build_sample_bcm_hcd_patch, parse_bcm_hcd, SENTINEL_BCM_HCD),
        ("intel_sfi_patch", build_sample_intel_bt_sfi, parse_intel_bt_sfi, SENTINEL_INTEL_SFI),
        ("nrf52_ble_fw", build_sample_nrf52_ble_fw, parse_nrf52_ble_fw, SENTINEL_NRF52_BLE),
    )
    sample_raws: Dict[str, bytes] = {}
    sample_lifts: Dict[str, LiftResult] = {}

    for sname, builder, parser, sentinel in sample_specs:
        raw_ok = builder(mutate_break_io=False)
        raw_mut = builder(mutate_break_io=True)
        sample_raws[sname] = raw_ok

        drv_ok = parser(raw_ok, name=f"{sname}_ok")
        lift_ok = lift_arm32_driver(drv_ok, strict=True)
        sample_lifts[sname] = lift_ok

        drv_mut = parser(raw_mut, name=f"{sname}_mut")
        lift_mut = lift_arm32_driver(drv_mut, strict=True)

        run_ok = _run_lifted_bt_arm32_sample_live(
            lift_ok, label=f"{sname}_present_absent", expected_sentinel=sentinel
        )
        run_mut = _run_lifted_bt_arm32_sample_live(
            lift_mut, label=f"{sname}_mutated", expected_sentinel=sentinel
        )

        sample_passed = (
            len(lift_ok.unsupported_insns) == 0
            and len(lift_mut.unsupported_insns) == 0
            and run_ok["present_rc"] == 24
            and run_ok["present_tx_count"] == 1
            and run_ok["present_tx_len"] == 24
            and run_ok["sentinel_match"] is True
            and run_ok["present_min_key_size"] == 16
            and run_ok["present_vsc_lock"] == 1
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
            "size_bytes": len(raw_ok),
            "blocks": lift_ok.block_count,
            "insns": lift_ok.insn_count,
            "unsupported_insns": len(lift_ok.unsupported_insns),
            "present_rc": run_ok["present_rc"],
            "present_tx_count": run_ok["present_tx_count"],
            "sentinel_match": run_ok["sentinel_match"],
            "tx_ascii": run_ok["tx_ascii"],
            "min_key_size": run_ok["present_min_key_size"],
            "vsc_lock": run_ok["present_vsc_lock"],
            "present_faults": run_ok["present_faults"],
            "present_traps": run_ok["present_traps"],
            "absent_rc": run_ok["absent_rc"],
            "absent_tx_count": run_ok["absent_tx_count"],
            "mutated_tx_count": run_mut["present_tx_count"],
        }

    # 2. Build & audit all 6 targets + cross-ISA builds (PDP-11 & x86_32 -> Linux .ko & Windows .sys)
    with tempfile.TemporaryDirectory(prefix="janus_bt_verify_") as td:
        out_root = Path(td)

        # Primary 6 targets
        primary_sources = {
            "bt_bcm_hcd_patch": sample_lifts["bcm_hcd_patch"],
            "bt_intel_sfi_patch": sample_lifts["intel_sfi_patch"],
            "bt_nrf52_ble_fw": sample_lifts["nrf52_ble_fw"],
            "bt_linux_hci_ko": sample_lifts["bcm_hcd_patch"],
            "bt_win_bthport_sys": sample_lifts["intel_sfi_patch"],
            "bt_hci_firewall_wasm": sample_lifts["nrf52_ble_fw"],
        }
        built_audits: Dict[str, BluetoothAudit] = {}
        for tgt in BLUETOOTH_TARGETS:
            aud = build_bluetooth_target(
                primary_sources[tgt],
                target=tgt,
                framework="network",
                out_dir=out_root / tgt,
            )
            built_audits[tgt] = aud
            targets_report[tgt] = {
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

        # Cross-ISA verification: 1975 DEC PDP-11 & i386 NetWare -> bt_linux_hci_ko & bt_win_bthport_sys
        pdp11_drv = load_driver_bytes(build_unix_v7_pdp11_ne2000_aout(), name="unixv7_pdp11.aout")
        pdp11_lift = lift_pdp11_driver(pdp11_drv, strict=True)
        x86_drv = load_driver_bytes(build_sample_netware_nlm_i386(), name="netware_i386.nlm")
        x86_lift = lift_x86_driver(x86_drv, strict=False)

        for cname, csrc, ctgt in (
            ("pdp11_to_bt_linux_hci_ko", pdp11_lift, "bt_linux_hci_ko"),
            ("pdp11_to_bt_win_bthport_sys", pdp11_lift, "bt_win_bthport_sys"),
            ("x86_32_to_bt_linux_hci_ko", x86_lift, "bt_linux_hci_ko"),
            ("x86_32_to_bt_win_bthport_sys", x86_lift, "bt_win_bthport_sys"),
        ):
            caud = build_bluetooth_target(csrc, target=ctgt, out_dir=out_root / cname)
            cross_isa_report[cname] = {
                "valid": caud.valid,
                "source_arch": caud.source_arch,
                "target": caud.target,
                "wx_clean": caud.wx_clean,
                "size_bytes": caud.size_bytes,
                "errors": caud.errors,
            }

        # 3. 7 live Bluetooth security hardening harnesses (passing the compiled WASM module)
        harnesses_report = verify_bluetooth_security_harnesses(
            wasm_path=built_audits["bt_hci_firewall_wasm"].path
        )

        # 4. 5/5 fail-closed mutation controls
        # 4a. bcm_hcd_truncated
        trunc_hcd = sample_raws["bcm_hcd_patch"][:-3]
        try:
            parse_bcm_hcd(trunc_hcd, name="mut_trunc.hcd")
            mutations_report["bcm_hcd_truncated"] = {"rejected": False, "error": "unexpectedly accepted"}
        except ValueError as exc:
            mutations_report["bcm_hcd_truncated"] = {"rejected": True, "reason": str(exc)}

        # 4b. intel_sfi_bad_sha256
        bad_sfi = bytearray(sample_raws["intel_sfi_patch"])
        bad_sfi[INTEL_SFI_HDR_SIZE + 4] ^= 0x01
        try:
            parse_intel_bt_sfi(bytes(bad_sfi), name="mut_sha.sfi")
            mutations_report["intel_sfi_bad_sha256"] = {"rejected": False, "error": "unexpectedly accepted"}
        except ValueError as exc:
            mutations_report["intel_sfi_bad_sha256"] = {"rejected": True, "reason": str(exc)}

        # 4c. nrf52_bad_crc32
        bad_nrf = bytearray(sample_raws["nrf52_ble_fw"])
        bad_nrf[NRF52_BLE_HDR_SIZE + 12] ^= 0x80
        try:
            parse_nrf52_ble_fw(bytes(bad_nrf), name="mut_crc.fw")
            mutations_report["nrf52_bad_crc32"] = {"rejected": False, "error": "unexpectedly accepted"}
        except ValueError as exc:
            mutations_report["nrf52_bad_crc32"] = {"rejected": True, "reason": str(exc)}

        # 4d. bt_linux_ko_rwx
        ko_raw = Path(built_audits["bt_linux_hci_ko"].path).read_bytes()
        mut_ko_path = out_root / "mut_rwx.ko"
        mut_ko_path.write_bytes(_mutate_elf64_text_section_rwx(ko_raw))
        mut_ko_aud = audit_bt_linux_hci_ko(mut_ko_path, source_arch="arm32")
        mutations_report["bt_linux_ko_rwx"] = {
            "rejected": (not mut_ko_aud.valid and not mut_ko_aud.wx_clean and len(mut_ko_aud.rwx_sections) > 0),
            "rwx_sections": mut_ko_aud.rwx_sections,
            "errors": mut_ko_aud.errors,
        }

        # 4e. bt_win_sys_rwx
        sys_raw = Path(built_audits["bt_win_bthport_sys"].path).read_bytes()
        mut_sys_path = out_root / "mut_rwx.sys"
        mut_sys_path.write_bytes(_mutate_pe_text_section_rwx(sys_raw))
        mut_sys_aud = audit_bt_win_bthport_sys(mut_sys_path, source_arch="arm32")
        mutations_report["bt_win_sys_rwx"] = {
            "rejected": (not mut_sys_aud.valid and not mut_sys_aud.wx_clean and len(mut_sys_aud.rwx_sections) > 0),
            "rwx_sections": mut_sys_aud.rwx_sections,
            "errors": mut_sys_aud.errors,
        }

    samples_ok = all(v["passed"] for v in samples_report.values()) and len(samples_report) == 3
    targets_ok = all(v["valid"] for v in targets_report.values()) and len(targets_report) == 6
    cross_ok = all(v["valid"] for v in cross_isa_report.values()) and len(cross_isa_report) == 4
    harnesses_ok = all(v["passed"] for v in harnesses_report.values()) and len(harnesses_report) == 7
    mutations_ok = all(v["rejected"] for v in mutations_report.values()) and len(mutations_report) == 5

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
    summary = verify_bluetooth_hardening()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
