"""JANUS-AOT Pass 27: Parser Security Fuzzer (All 56 Binary Formats) and
Deployable Host-Side Protocol Interposer Proxy Engine.

Clean-room Apache-2.0 implementation. 100% Rosetta-free, zero Modal, pure
Python standard library for the host-side TCP/NDJSON interposer proxy engine.

Part 1: Deterministic & Property-Based Security Fuzzer Across All 56 Formats
  - `build_56_format_seed_corpus()`: builds real, verified seed binaries across
    all 56 JANUS-AOT binary format families (58 distinct `LoadedDriver.fmt`
    labels, separating PE32/PE32+ and ELF32/ELF64).
  - `safe_load_driver_bytes(raw, name, max_bytes=32 MiB)`: hardened entry
    wrapper enforcing input size bounds and normalizing any parser failure into
    a structured `DriverParseError(ValueError)`.
  - `run_parser_security_fuzz_campaign()`: executes 6 deterministic adversarial
    mutation classes (`random.Random(20261208)`) across `formats.load_driver_bytes`,
    `parse_intel_hex`, `parse_motorola_srec`, and `discover_raw_flash`,
    enforcing per-input latency budgets, reporting exact exception class counts
    and any raw non-ValueError crashes honestly with file/line/reproducer,
    verifying `safe_load_driver_bytes` fail-closed normalization, and running a
    deliberately buggy toy parser mutation control (`b"BOOM"` -> ZeroDivisionError)
    proving the fuzzer catches unexpected crashes.

Part 2: Deployable Host-Side Interposer Proxy Engine
  - `ProxyDecision`: structured decision record with JSON-serializable audit
    event containing packet SHA-256.
  - `evaluate_packet(protocol, payload)` and `JanusInterposerProxy`:
    5 production-clean protocol firewalls/sanitizers:
      1. `bt_hci`            (Bluetooth HCI/L2CAP/SMP/KNOB/InternalBlue/BlueFrag/SweynTooth)
      2. `dicom_hl7_medical` (Medical DICOM/HL7 MLLP/Infusion-Pump dose ceiling)
      3. `scada_modbus`      (Industrial SCADA Modbus TCP read-only + DNP3 CRC)
      4. `usb_hid`           (USB BadUSB composite spoof + HID keystroke guard)
      5. `printer_ps_pcl`    (PostScript RCE operator & PCL escape sanitizer)
  - `JanusTCPInterposerServer(ThreadingTCPServer)` + `serve_interposer_proxy`:
    deployable loopback/host TCP proxy with 4-byte BE length-prefixed framing,
    fail-closed exploit dropping (0 exploit bytes forwarded to upstream),
    structured deny responses, and JSONL security audit logging.
  - `verify_live_interposer_proxies()`: real end-to-end loopback TCP verification
    across all 5 protocols on ephemeral `127.0.0.1:0` sockets + fail-open
    mutation control (`allow_all_bug=True`).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import re
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import traceback
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .formats import LoadedDriver, extract_bytes_from_source, load_driver_bytes
from .universal_hardening_and_raw_flash import (
    discover_raw_flash,
    encode_intel_hex,
    encode_motorola_srec,
    parse_intel_hex,
    parse_motorola_srec,
)


# ============================================================================
# Shared Constants & Helpers
# ============================================================================

DEFAULT_MAX_DRIVER_BYTES = 32 * 1024 * 1024
DEFAULT_FUZZ_SEED = 20261208
DEFAULT_PER_INPUT_BUDGET_MS = 500.0

ALL_56_FORMAT_FAMILIES: Tuple[str, ...] = (
    "PE32/PE32+",
    "LE",
    "OS2_LX",
    "NE",
    "DOS_SYS",
    "IBM5150_ROM",
    "APPLE2_6502",
    "MAC_DRVR",
    "PEF",
    "MACHO",
    "ELF32/ELF64",
    "AOUT_I386",
    "ECOFF",
    "GEMDOS_PRG",
    "PDP11_AOUT",
    "CPM_Z80",
    "AMIGA_HUNK",
    "AIX_XCOFF",
    "PLAN9_AOUT",
    "VAX_AOUT",
    "VMS_VAX_EXE",
    "OPENVMS_ALPHA_EXE",
    "GB_ROM",
    "BBC_ROM",
    "C64_CART",
    "RISCOS_RMF",
    "ZX_Z80",
    "MSX_ROM",
    "NEXTSTEP_MACHO_68K",
    "NETWARE_NLM",
    "PALM_PRC",
    "SYMBIAN_E32",
    "HPUX_SOM",
    "SH4_ELF",
    "OS9_6809_MOD",
    "MCS51_ROM",
    "TI_COFF_TMS320",
    "MIL1750A_BIN",
    "OS9_68K_MOD",
    "DEC_RT11_SAV",
    "DEC_RSX11_TSK",
    "SUNOS4_AOUT",
    "IBM_ZOS_GOFF",
    "BCM_HCD",
    "INTEL_BT_SFI",
    "NRF52_BLE_FW",
    "IOS_ARMV7_MACHO",
    "ESP32_BIN",
    "AVR_FW_BIN",
    "PIC18_FW_BIN",
    "TRICORE_ELF",
    "MSP430_ELF",
    "PLC_IEC61131",
    "OPENBMC_FIT",
    "INTEL_HEX",
    "MOTOROLA_SREC",
)

SUPPORTED_PROXY_PROTOCOLS: Tuple[str, ...] = (
    "bt_hci",
    "dicom_hl7_medical",
    "scada_modbus",
    "usb_hid",
    "printer_ps_pcl",
)

_NTMINI_ROOT = Path(__file__).resolve().parent.parent
_EMBEDDED_SOURCE_DIR = _NTMINI_ROOT / "source"
_WIN98_ESDI_PATH = _NTMINI_ROOT.parent / "esdi_506_extracted" / "ESDI_506.PDR"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _fmt_to_family(fmt: str) -> str:
    if fmt in ("PE32", "PE32+"):
        return "PE32/PE32+"
    if fmt in ("ELF32", "ELF64"):
        return "ELF32/ELF64"
    return fmt


def _exc_type_name(exc: BaseException) -> str:
    cls = type(exc)
    mod = cls.__module__
    if mod in ("builtins", "__main__"):
        return cls.__name__
    return f"{mod}.{cls.__name__}"


def _extract_deepest_frame(exc: BaseException) -> str:
    tb = exc.__traceback__
    if tb is None:
        return "<unknown>:0"
    frames = traceback.extract_tb(tb)
    if not frames:
        return "<unknown>:0"
    # Prefer deepest frame inside janus_aot if available, else deepest frame overall.
    for fr in reversed(frames):
        if "janus_aot" in fr.filename:
            return f"{Path(fr.filename).name}:{fr.lineno} ({fr.name})"
    last = frames[-1]
    return f"{Path(last.filename).name}:{last.lineno} ({last.name})"


# ============================================================================
# Part 1: Hardened Safe Loader Wrapper & 56-Format Security Fuzzer
# ============================================================================


class DriverParseError(ValueError):
    """Structured fail-closed error raised by `safe_load_driver_bytes`."""

    def __init__(
        self,
        message: str,
        *,
        name: str,
        raw_size: int,
        original_exception_type: str,
        detail: str,
    ) -> None:
        super().__init__(message)
        self.name = name
        self.raw_size = raw_size
        self.original_exception_type = original_exception_type
        self.detail = detail

    def to_dict(self) -> Dict[str, Any]:
        return {
            "error": "DriverParseError",
            "name": self.name,
            "raw_size": self.raw_size,
            "original_exception_type": self.original_exception_type,
            "detail": self.detail,
        }


DEFAULT_MAX_IMAGE_ALLOC_BYTES = 64 * 1024 * 1024


def _preflight_validate_header_bounds(
    raw: bytes,
    *,
    max_image_bytes: int = DEFAULT_MAX_IMAGE_ALLOC_BYTES,
) -> Optional[Tuple[str, str]]:
    """Fast O(header) preflight rejecting multi-GiB image allocation bombs fail-closed.

    Returns `(parser_site, reason)` if a header declares an unbounded virtual
    image allocation exceeding `max_image_bytes`, else `None`.
    """
    n = len(raw)
    if n < 4:
        return None

    # 1. PE32 / PE32+ SizeOfImage & NumberOfSections check (formats.py:_load_pe)
    if n >= 0x40 and raw[:2] == b"MZ":
        lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        if lfanew + 4 <= n:
            sig = raw[lfanew : lfanew + 4]
            if sig == b"PE\x00\x00":
                if lfanew + 24 > n:
                    return None
                num_secs = struct.unpack_from("<H", raw, lfanew + 6)[0]
                opt_sz = struct.unpack_from("<H", raw, lfanew + 20)[0]
                if num_secs > 1024:
                    return ("formats.py:516 (_load_pe)", f"PE NumberOfSections={num_secs} exceeds safe cap 1024")
                if opt_sz >= 60 and lfanew + 24 + 60 <= n:
                    size_of_img = struct.unpack_from("<I", raw, lfanew + 24 + 56)[0]
                    if size_of_img > max_image_bytes:
                        return (
                            "formats.py:550 (_load_pe)",
                            f"PE SizeOfImage=0x{size_of_img:X} exceeds safe allocation cap {max_image_bytes}",
                        )
            elif sig[:2] in (b"LE", b"LX"):
                return _preflight_le_bounds(raw, lfanew, max_image_bytes)
            elif sig[:2] == b"NE":
                return _preflight_ne_bounds(raw, lfanew, max_image_bytes)

    if raw[:2] in (b"LE", b"LX"):
        return _preflight_le_bounds(raw, 0, max_image_bytes)
    if raw[:2] == b"NE":
        return _preflight_ne_bounds(raw, 0, max_image_bytes)

    # 2. Classic Mac OS PowerPC PEF section count / totalLength check (formats.py:_load_pef)
    if n >= 40 and raw[:8] == b"Joy!peff":
        sec_count = struct.unpack_from(">H", raw, 32)[0]
        if sec_count > 256:
            return ("formats.py:1270 (_load_pef)", f"PEF sectionCount={sec_count} exceeds safe cap 256")
        total_mapped = 0
        for i in range(sec_count):
            hoff = 40 + i * 28
            if hoff + 28 > n:
                break
            _no, _da, total_len, unpacked_len, container_len, _coff, sec_kind, _sh, _ap = struct.unpack_from(
                ">iIIIIIBBB", raw, hoff
            )
            if sec_kind == 4:
                continue
            vsz = max(total_len, unpacked_len, container_len, 16)
            if vsz > max_image_bytes or total_mapped + vsz > max_image_bytes:
                return (
                    "formats.py:1270 (_load_pef)",
                    f"PEF section {i} declared size 0x{vsz:X} exceeds safe allocation cap {max_image_bytes}",
                )
            total_mapped += (vsz + 0xFFF) & ~0xFFF

    # 3. AmigaOS Hunk total mapped hunk size check (formats.py:_load_amiga_hunk)
    if n >= 24 and struct.unpack_from(">I", raw, 0)[0] == 0x000003F3:
        off = 4
        while off + 4 <= n:
            slen = struct.unpack_from(">I", raw, off)[0]
            off += 4
            if slen == 0:
                break
            if slen > (n - off) // 4:
                return None
            off += slen * 4
        if off + 12 <= n:
            _nh, first_h, last_h = struct.unpack_from(">III", raw, off)
            off += 12
            if last_h >= first_h:
                hunk_count = last_h - first_h + 1
                if hunk_count > 1024:
                    return (
                        "formats.py:2536 (_load_amiga_hunk)",
                        f"AMIGA_HUNK hunk_count={hunk_count} exceeds safe cap 1024",
                    )
                total_hunk = 0
                for i in range(hunk_count):
                    if off + 4 > n:
                        break
                    sz = (struct.unpack_from(">I", raw, off)[0] & 0x3FFFFFFF) * 4
                    off += 4
                    if sz > max_image_bytes or total_hunk + sz > max_image_bytes:
                        return (
                            "formats.py:2536 (_load_amiga_hunk)",
                            f"AMIGA_HUNK hunk {i} size 0x{sz:X} exceeds safe allocation cap {max_image_bytes}",
                        )
                    total_hunk += (max(4, sz) + 0xFFF) & ~0xFFF

    # 4. IBM z/OS GOFF ESD span check (rtos_instruments_and_bigiron.py:parse_ibm_zos_goff)
    if n >= 320 and (n % 80) == 0 and raw[0:2] == b"\x03\xf0":
        min_va: Optional[int] = None
        max_end = 0
        for off in range(0, n, 80):
            if raw[off] != 0x03:
                break
            rtype = (raw[off + 1] >> 4) & 0x0F
            if rtype == 0x00:  # GOFF_TYPE_ESD
                # ESD vaddr at +12 (u32 BE) and length at +16 (u32 BE) or +20
                vaddr, length = struct.unpack_from(">II", raw, off + 12)
                if length > max_image_bytes:
                    return (
                        "rtos_instruments_and_bigiron.py:974 (parse_ibm_zos_goff)",
                        f"GOFF ESD length 0x{length:X} exceeds safe allocation cap {max_image_bytes}",
                    )
                if min_va is None or vaddr < min_va:
                    min_va = vaddr
                end_va = vaddr + max(length, 1)
                if end_va > max_end:
                    max_end = end_va
        if min_va is not None and (max_end - min_va) > max_image_bytes:
            return (
                "rtos_instruments_and_bigiron.py:974 (parse_ibm_zos_goff)",
                f"GOFF ESD address span 0x{max_end - min_va:X} exceeds safe allocation cap {max_image_bytes}",
            )

    return None


def _preflight_le_bounds(raw: bytes, le_off: int, max_image_bytes: int) -> Optional[Tuple[str, str]]:
    n = len(raw)
    if le_off + 0x84 > n:
        return None
    page_size = struct.unpack_from("<I", raw, le_off + 0x28)[0] or 0x1000
    obj_table_off = struct.unpack_from("<I", raw, le_off + 0x40)[0]
    num_objs = struct.unpack_from("<I", raw, le_off + 0x44)[0]
    if page_size > max_image_bytes:
        return (
            "formats.py:774 (_load_le)",
            f"LE/LX page_size=0x{page_size:X} exceeds safe allocation cap {max_image_bytes}",
        )
    if num_objs > 4096:
        return None  # Let raw parser report struct.error on obj_table_off; safe_load catches it
    total = 0
    for i in range(num_objs):
        ent_off = le_off + obj_table_off + i * 24
        if ent_off + 24 > n:
            return None
        vsize, _rb, _fl, _pi, page_cnt, _res = struct.unpack_from("<6I", raw, ent_off)
        aligned_vsize = max((vsize + 0xFFF) & ~0xFFF, page_cnt * page_size, 0x1000)
        if aligned_vsize > max_image_bytes or total + aligned_vsize > max_image_bytes:
            return (
                "formats.py:774 (_load_le)",
                f"LE/LX total virtual image 0x{total + aligned_vsize:X} exceeds safe allocation cap {max_image_bytes}",
            )
        total += aligned_vsize
    return None


def _preflight_ne_bounds(raw: bytes, ne_off: int, max_image_bytes: int) -> Optional[Tuple[str, str]]:
    n = len(raw)
    if ne_off + 0x40 > n:
        return None
    seg_count = struct.unpack_from("<H", raw, ne_off + 0x1C)[0]
    total_size = max(1, seg_count) * 0x10000
    if total_size > max_image_bytes:
        return (
            "formats.py:1003 (_load_ne)",
            f"NE seg_count={seg_count} declares 0x{total_size:X}-byte image exceeding safe cap {max_image_bytes}",
        )
    return None


def safe_load_driver_bytes(
    raw: bytes,
    name: str,
    *,
    source_path: str = "<memory>",
    slice_arch: Optional[str] = None,
    max_bytes: int = DEFAULT_MAX_DRIVER_BYTES,
) -> LoadedDriver:
    """Hardened, size-bounded fail-closed entry wrapper around `load_driver_bytes`.

    Enforces input type, byte-length bounds (`max_bytes`), and preflight header
    allocation bounds (`_preflight_validate_header_bounds`) so crafted zip-bomb
    headers never allocate gigabytes, and normalizes any parser exception
    (including raw `struct.error`, `IndexError`, `OverflowError`,
    `ZeroDivisionError`, `UnicodeDecodeError`, `pefile.PEFormatError`, etc.) into
    a structured `DriverParseError(ValueError)`.
    """
    if max_bytes <= 0:
        raise DriverParseError(
            f"Invalid max_bytes bound ({max_bytes}) for {name}",
            name=name,
            raw_size=0,
            original_exception_type="ValueError",
            detail="max_bytes must be positive",
        )
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise DriverParseError(
            f"Driver input for {name} must be bytes-like, got {type(raw).__name__}",
            name=name,
            raw_size=0,
            original_exception_type="TypeError",
            detail=f"unexpected type {type(raw).__name__}",
        )
    raw_bytes = bytes(raw)
    raw_len = len(raw_bytes)
    if raw_len == 0:
        raise DriverParseError(
            f"Empty binary input for {name}",
            name=name,
            raw_size=0,
            original_exception_type="ValueError",
            detail="empty input (0 bytes)",
        )
    if raw_len > max_bytes:
        raise DriverParseError(
            f"Binary input for {name} exceeds max_bytes limit ({raw_len} > {max_bytes})",
            name=name,
            raw_size=raw_len,
            original_exception_type="ValueError",
            detail=f"size {raw_len} exceeds limit {max_bytes}",
        )
    oom_check = _preflight_validate_header_bounds(
        raw_bytes, max_image_bytes=max(max_bytes * 2, DEFAULT_MAX_IMAGE_ALLOC_BYTES)
    )
    if oom_check is not None:
        site, reason = oom_check
        raise DriverParseError(
            f"Rejected unbounded allocation header in {name!r} ({site}): {reason}",
            name=name,
            raw_size=raw_len,
            original_exception_type="UnboundedAllocationGuard",
            detail=f"{site}: {reason}",
        )
    try:
        return load_driver_bytes(
            raw_bytes,
            name=name,
            source_path=source_path,
            slice_arch=slice_arch,
        )
    except DriverParseError:
        raise
    except Exception as exc:
        orig_type = _exc_type_name(exc)
        detail = str(exc) or orig_type
        raise DriverParseError(
            f"Failed to parse driver {name!r} ({raw_len} bytes) [{orig_type}]: {detail}",
            name=name,
            raw_size=raw_len,
            original_exception_type=orig_type,
            detail=detail,
        ) from exc


def _build_minimal_elf32_seed() -> bytes:
    """Fast pure-Python ELF32 LE ARM32 seed (avoids subprocess clang latency)."""
    code = b"\x00\x20\x70\x47" * 4  # movs r0, #0; bx lr
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    e_shoff = 52 + len(code) + len(shstrtab)
    # Align section headers to 4 bytes
    pad = (-e_shoff) & 3
    e_shoff += pad
    text_off = 52
    shstr_off = 52 + len(code)
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,          # ET_EXEC
        40,         # EM_ARM
        1,          # EV_CURRENT
        0x08000000, # e_entry
        0,          # e_phoff
        e_shoff,    # e_shoff
        0,          # e_flags
        52,         # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        40,         # e_shentsize
        3,          # e_shnum
        2,          # e_shstrndx
    )
    sh_null = struct.pack("<10I", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack(
        "<10I",
        1,          # sh_name (.text)
        1,          # SHT_PROGBITS
        0x6,        # SHF_ALLOC | SHF_EXECINSTR
        0x08000000, # sh_addr
        text_off,   # sh_offset
        len(code),  # sh_size
        0,
        0,
        4,
        0,
    )
    sh_shstr = struct.pack(
        "<10I",
        7,             # sh_name (.shstrtab)
        3,             # SHT_STRTAB
        0,             # sh_flags
        0,             # sh_addr
        shstr_off,     # sh_offset
        len(shstrtab), # sh_size
        0,
        0,
        1,
        0,
    )
    return ehdr + code + shstrtab + (b"\x00" * pad) + sh_null + sh_text + sh_shstr


def _build_minimal_elf64_seed() -> bytes:
    """Fast pure-Python ELF64 LE x86_64 seed (avoids subprocess clang latency)."""
    code = b"\x31\xc0\xc3\x90" * 4  # xor eax, eax; ret; nop
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    text_off = 64
    shstr_off = 64 + len(code)
    e_shoff = shstr_off + len(shstrtab)
    pad = (-e_shoff) & 7
    e_shoff += pad
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,          # ET_EXEC
        62,         # EM_X86_64
        1,          # EV_CURRENT
        0x00401000, # e_entry
        0,          # e_phoff
        e_shoff,    # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        64,         # e_shentsize
        3,          # e_shnum
        2,          # e_shstrndx
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack(
        "<IIQQQQIIQQ",
        1,          # .text
        1,          # SHT_PROGBITS
        0x6,        # SHF_ALLOC | SHF_EXECINSTR
        0x00401000,
        text_off,
        len(code),
        0,
        0,
        16,
        0,
    )
    sh_shstr = struct.pack(
        "<IIQQQQIIQQ",
        7,          # .shstrtab
        3,          # SHT_STRTAB
        0,
        0,
        shstr_off,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return ehdr + code + shstrtab + (b"\x00" * pad) + sh_null + sh_text + sh_shstr


def _build_minimal_macho64_seed() -> bytes:
    """Fast pure-Python 64-bit ARM64 Mach-O MH_OBJECT seed."""
    # Single LC_SEGMENT_64 (72 B) + 1 section_64 (80 B) = 152 B load command
    code = b"\x00\x00\x80\xd2\xc0\x03\x5f\xd6" * 2  # mov x0, #0; ret
    hdr_size = 32
    lc_size = 72 + 80
    code_off = hdr_size + lc_size
    mach_hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF, # MH_MAGIC_64
        0x0100000C, # CPU_TYPE_ARM64
        0,          # CPU_SUBTYPE_ARM64_ALL
        1,          # MH_OBJECT
        1,          # ncmds
        lc_size,    # sizeofcmds
        0,          # flags
        0,          # reserved
    )
    seg_cmd = struct.pack(
        "<II16sQQQQIIII",
        0x19,       # LC_SEGMENT_64
        lc_size,
        b"__TEXT".ljust(16, b"\x00"),
        0x100000000,
        len(code),
        code_off,
        len(code),
        7,          # maxprot
        5,          # initprot (RX)
        1,          # nsects
        0,          # flags
    )
    sect_64 = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        0x100000000,
        len(code),
        code_off,
        2,          # align (2^2 = 4)
        0,          # reloff
        0,          # nreloc
        0x80000400, # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        0,
        0,
        0,
    )
    return mach_hdr + seg_cmd + sect_64 + code


def build_56_format_seed_corpus() -> Dict[str, bytes]:
    """Build real, valid seed binaries covering ALL 56 JANUS-AOT format families.

    Returns a mapping from exact `LoadedDriver.fmt` string (58 keys total,
    covering PE32 + PE32+ and ELF32 + ELF64 individually plus all remaining
    54 format families) to raw valid binary bytes.
    """
    from .bluetooth_hardening_shims import (
        build_sample_bcm_hcd_patch,
        build_sample_intel_bt_sfi,
        build_sample_nrf52_ble_fw,
    )
    from .classic_os_shims import (
        build_sample_aix_xcoff_ne2000,
        build_sample_amiga_hunk_ne2000,
        build_sample_os2_lx_ne2000,
        build_sample_plan9_386_ne2000,
    )
    from .dec_gem_shims import (
        build_dec_ultrix_mips_ne2000_ecoff,
        build_gem_atari_68k_prg_driver,
    )
    from .ibm5150_reversible import (
        build_ibm5150_8088_ne2000_dos_sys,
        build_ibm5150_8088_ne2000_option_rom,
    )
    from .industrial_embedded_shims import (
        _pack_openvms_alpha_exe,
        build_sample_netware_nlm_i386,
        build_sample_palmos_68k_prc,
        build_sample_symbian_arm_e32,
    )
    from .ios_ipados_and_interposers import build_sample_ios_armv7_app
    from .lift_6502 import build_apple2_6502_ne2000_rom
    from .lift_dsp_and_avionics_isas import (
        build_sample_mcs51_rom,
        build_sample_mil1750a_avionics,
        build_sample_tms320_ultrasound_coff,
    )
    from .lift_infra_medical_isas import (
        _pack_openbmc_fit,
        build_sample_msp430_pump_elf,
        build_sample_plc_iec61131,
        build_sample_tricore_ecu_elf,
    )
    from .lift_m68k import build_system7_68k_ne2000_drvr
    from .lift_obscure_isas import (
        build_sample_hpux_parisc_som,
        build_sample_os9_6809_mod,
        build_sample_sh4_elf,
    )
    from .lift_pdp11 import build_unix_v7_pdp11_ne2000_aout
    from .lift_ppc_be import build_macos9_pef_ne2000_ndrv
    from .lift_vax import (
        build_openvms_vax_ne2000_exe,
        build_vax_bsd43_ne2000_aout,
    )
    from .lift_wireless_mcu_isas import (
        build_sample_avr_fw,
        build_sample_esp32_xtensa_bin,
        build_sample_pic18_fw,
    )
    from .lift_x86_16 import build_win31_ne_ne2000_drv
    from .lift_z80 import build_cpm80_z80_ne2000_com
    from .marooned_micros_and_workstations import (
        build_sample_bbc_micro_rom,
        build_sample_c64_cartridge,
        build_sample_gameboy_sm83_rom,
        build_sample_msx_rom,
        build_sample_nextstep_m68k,
        build_sample_riscos_rmf,
        build_sample_zx_spectrum_tap,
    )
    from .rtos_instruments_and_bigiron import (
        _pack_dec_rsx11_tsk,
        _pack_sunos4_sparc_aout,
        build_sample_dec_rt11_sav,
        build_sample_os9_68k_mod,
        build_sample_zos_goff_s390x,
    )
    from .unix_bsd_oglinux import build_og_linux_aout_ne2000_o
    from .universal_hardening_and_raw_flash import (
        AVR_IHEX_BASE,
        M68K_SREC_BASE,
        _build_avr_ihex_dp8390_image,
        _build_m68k_srec_dp8390_image,
    )

    pe32_raw, _ = extract_bytes_from_source(_EMBEDDED_SOURCE_DIR / "NE2000_XP_EMBEDDED.H")
    pe64_raw, _ = extract_bytes_from_source(_EMBEDDED_SOURCE_DIR / "VGAPNP64_EMBEDDED.H")
    le_raw = _WIN98_ESDI_PATH.read_bytes()

    avr_flash_raw = _build_avr_ihex_dp8390_image()
    intel_hex_seed = encode_intel_hex(AVR_IHEX_BASE, avr_flash_raw, start_addr=AVR_IHEX_BASE)

    m68k_flash_raw, m68k_entry = _build_m68k_srec_dp8390_image()
    srec_seed = encode_motorola_srec(
        M68K_SREC_BASE, m68k_flash_raw, start_addr=m68k_entry, header="JANUS-68K"
    )

    seeds: Dict[str, bytes] = {
        "PE32": pe32_raw,
        "PE32+": pe64_raw,
        "LE": le_raw,
        "OS2_LX": build_sample_os2_lx_ne2000(),
        "NE": build_win31_ne_ne2000_drv(),
        "DOS_SYS": build_ibm5150_8088_ne2000_dos_sys(),
        "IBM5150_ROM": build_ibm5150_8088_ne2000_option_rom(),
        "APPLE2_6502": build_apple2_6502_ne2000_rom(),
        "MAC_DRVR": build_system7_68k_ne2000_drvr(),
        "PEF": build_macos9_pef_ne2000_ndrv(),
        "MACHO": _build_minimal_macho64_seed(),
        "ELF32": _build_minimal_elf32_seed(),
        "ELF64": _build_minimal_elf64_seed(),
        "AOUT_I386": build_og_linux_aout_ne2000_o(),
        "ECOFF": build_dec_ultrix_mips_ne2000_ecoff(),
        "GEMDOS_PRG": build_gem_atari_68k_prg_driver(),
        "PDP11_AOUT": build_unix_v7_pdp11_ne2000_aout(),
        "CPM_Z80": build_cpm80_z80_ne2000_com(),
        "AMIGA_HUNK": build_sample_amiga_hunk_ne2000(),
        "AIX_XCOFF": build_sample_aix_xcoff_ne2000(),
        "PLAN9_AOUT": build_sample_plan9_386_ne2000(),
        "VAX_AOUT": build_vax_bsd43_ne2000_aout(),
        "VMS_VAX_EXE": build_openvms_vax_ne2000_exe(),
        "OPENVMS_ALPHA_EXE": _pack_openvms_alpha_exe(
            "JANUS-OPENVMS-ALPHA",
            0x10000,
            0x10000,
            b"\x01\x80\xfa\x6b" * 8,
            0x12000,
            b"\x00" * 16,
        ),
        "GB_ROM": build_sample_gameboy_sm83_rom(),
        "BBC_ROM": build_sample_bbc_micro_rom(),
        "C64_CART": build_sample_c64_cartridge(),
        "RISCOS_RMF": build_sample_riscos_rmf(),
        "ZX_Z80": build_sample_zx_spectrum_tap(),
        "MSX_ROM": build_sample_msx_rom(),
        "NEXTSTEP_MACHO_68K": build_sample_nextstep_m68k(),
        "NETWARE_NLM": build_sample_netware_nlm_i386(),
        "PALM_PRC": build_sample_palmos_68k_prc(),
        "SYMBIAN_E32": build_sample_symbian_arm_e32(),
        "HPUX_SOM": build_sample_hpux_parisc_som(),
        "SH4_ELF": build_sample_sh4_elf(),
        "OS9_6809_MOD": build_sample_os9_6809_mod(),
        "MCS51_ROM": build_sample_mcs51_rom(),
        "TI_COFF_TMS320": build_sample_tms320_ultrasound_coff(),
        "MIL1750A_BIN": build_sample_mil1750a_avionics(),
        "OS9_68K_MOD": build_sample_os9_68k_mod(),
        "DEC_RT11_SAV": build_sample_dec_rt11_sav(),
        "DEC_RSX11_TSK": _pack_dec_rsx11_tsk(b"\x87\x00" * 16, xfer_addr=0x0200),
        "SUNOS4_AOUT": _pack_sunos4_sparc_aout(
            b"\x81\xc3\xe0\x08\x01\x00\x00\x00" * 4,
            b"\x00" * 16,
        ),
        "IBM_ZOS_GOFF": build_sample_zos_goff_s390x(),
        "BCM_HCD": build_sample_bcm_hcd_patch(),
        "INTEL_BT_SFI": build_sample_intel_bt_sfi(),
        "NRF52_BLE_FW": build_sample_nrf52_ble_fw(),
        "IOS_ARMV7_MACHO": build_sample_ios_armv7_app(),
        "ESP32_BIN": build_sample_esp32_xtensa_bin(),
        "AVR_FW_BIN": build_sample_avr_fw(),
        "PIC18_FW_BIN": build_sample_pic18_fw(),
        "TRICORE_ELF": build_sample_tricore_ecu_elf(),
        "MSP430_ELF": build_sample_msp430_pump_elf(),
        "PLC_IEC61131": build_sample_plc_iec61131(),
        "OPENBMC_FIT": _pack_openbmc_fit(b"\x70\x47\x00\xbf" * 8),
        "INTEL_HEX": intel_hex_seed,
        "MOTOROLA_SREC": srec_seed,
    }
    return seeds


def _crafted_magic_prefixes() -> List[Tuple[str, bytes]]:
    """Minimal crafted magic headers exercising every dispatch branch in `load_driver_bytes`."""
    return [
        ("PE32/PE32+", b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 8),
        ("LE", b"LE" + b"\x00" * 16),
        ("OS2_LX", b"LX" + b"\x00" * 16),
        ("NE", b"NE" + b"\x00" * 16),
        ("ELF32", b"\x7fELF\x01\x01\x01" + b"\x00" * 45),
        ("ELF64", b"\x7fELF\x02\x01\x01" + b"\x00" * 57),
        ("SH4_ELF", b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 42) + b"\x00" * 32),
        ("TRICORE_ELF", b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 44) + b"\x00" * 32),
        ("MSP430_ELF", b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 105) + b"\x00" * 32),
        ("HPUX_SOM", b"\x02\x10\x01\x07" + b"\x00" * 124),
        ("MIL1750A_BIN", b"1750A\x00" + b"\x00" * 12),
        ("IBM_ZOS_GOFF", b"\x03\xf0" + b"\x00" * 318),
        ("OS9_6809_MOD", b"\x87\xcd" + b"\x00" * 14),
        ("OS9_68K_MOD", b"\x4a\xfc" + b"\x00" * 74),
        ("MCS51_ROM", b"\x02\x00\x10JANUS-8051" + b"\x00" * 8),
        ("TI_COFF_TMS320", struct.pack("<H", 0x0099) + b"\x00" * 18 + struct.pack("<H", 0x0092) + b"\x00" * 4),
        ("SUNOS4_AOUT", struct.pack(">I", 0x01030107) + b"\x00" * 32),
        ("DEC_RSX11_TSK", b"\x00" * 0x18 + b"RSX11M\x00\x00" + b"\x00" * (1024 - 0x20)),
        ("DEC_RT11_SAV", b"\x00" * 0x80 + b"RT11-SAV" + b"\x00" * (1024 - 0x88)),
        ("INTEL_BT_SFI", b"SFI\x00" + b"\x00" * 64),
        ("NRF52_BLE_FW", b"NRF52BT\x00" + b"\x00" * 32),
        ("BCM_HCD", struct.pack("<HB", 0xFC4C, 6) + b"\x00" * 6 + struct.pack("<HB", 0xFC4E, 4) + b"\x00" * 4),
        ("AVR_FW_BIN", b"AVRFW\x00" + b"\x00" * 22),
        ("PIC18_FW_BIN", b"PIC18\x00" + b"\x00" * 22),
        ("OPENBMC_FIT", b"\xd0\x0d\xfe\xed" + b"\x00" * 36),
        ("PLC_IEC61131", b"(* JANUS-PLC-IEC61131 *)\nLD %IX0.0\n"),
        ("PEF", b"Joy!peffpwpc" + b"\x00" * 28),
        ("NETWARE_NLM", b"NetWare Loadable Module\x1a" + b"\x00" * 40),
        ("SYMBIAN_E32", b"\x00" * 0x10 + b"EPOC" + b"\x00" * 0x38),
        ("IOS_ARMV7_MACHO", struct.pack("<II", 0xFEEDFACE, 12) + b"\x00" * 20),
        ("NEXTSTEP_MACHO_68K", struct.pack(">II", 0xFEEDFACE, 6) + b"\x00" * 20),
        ("MACHO", struct.pack(">I", 0xCAFEBABE) + struct.pack(">I", 1) + b"\x00" * 20),
        ("AMIGA_HUNK", struct.pack(">I", 0x000003F3) + b"\x00" * 24),
        ("AIX_XCOFF", struct.pack(">H", 0x01DF) + b"\x00" * 24),
        ("PLAN9_AOUT", struct.pack(">I", 0x000001EB) + b"\x00" * 28),
        ("GEMDOS_PRG", struct.pack(">H", 0x601A) + b"\x00" * 26),
        ("ECOFF", struct.pack("<H", 0x0162) + b"\x00" * 24),
        ("VAX_AOUT", struct.pack("<3I", 0x00000107, 4, 0) + b"\x00" * 24),
        ("VMS_VAX_EXE", b"\x00" * 10 + struct.pack("<HH", 0x3032, 0x3035) + b"\x01\x01" + b"\x00" * 496),
        ("OPENVMS_ALPHA_EXE", struct.pack("<I", 3) + b"OPENVMS-ALPHA" + b"\x00" * 495),
        ("GB_ROM", b"\x00" * 0x104 + b"\xce\xed\x66\x66\xcc\x0d\x00\x0b" + b"\x00" * 0x44),
        ("C64_CART", b"\x00" * 4 + b"\xc3\xc2\xcd\x38\x30" + b"\x00" * 0xF7),
        ("BBC_ROM", b"\x00" * 6 + bytes([0x82, 0x08]) + b"\x00(C)" + b"\x00" * 8),
        ("ZX_Z80", b"\x13\x00\x00\x03" + b"\x00" * 20),
        ("MSX_ROM", b"AB" + struct.pack("<H", 0x4010) + b"\x00" * 24),
        ("PALM_PRC", b"\x00" * 60 + b"librJNUS" + b"\x00" * 20),
        ("RISCOS_RMF", struct.pack("<8I", 0, 36, 0, 0, 36, 36, 0, 0x40000) + b"\x00" * 8),
    ]


def _splice_u32_le(buf: bytes, off: int, val: int) -> bytes:
    ba = bytearray(buf)
    if off + 4 <= len(ba):
        struct.pack_into("<I", ba, off, val & 0xFFFFFFFF)
    return bytes(ba)


def _splice_u32_be(buf: bytes, off: int, val: int) -> bytes:
    ba = bytearray(buf)
    if off + 4 <= len(ba):
        struct.pack_into(">I", ba, off, val & 0xFFFFFFFF)
    return bytes(ba)


def _splice_u16_le(buf: bytes, off: int, val: int) -> bytes:
    ba = bytearray(buf)
    if off + 2 <= len(ba):
        struct.pack_into("<H", ba, off, val & 0xFFFF)
    return bytes(ba)


def _splice_u16_be(buf: bytes, off: int, val: int) -> bytes:
    ba = bytearray(buf)
    if off + 2 <= len(ba):
        struct.pack_into(">H", ba, off, val & 0xFFFF)
    return bytes(ba)


def _build_integer_overflow_cases(seeds: Dict[str, bytes]) -> List[Tuple[str, str, bytes]]:
    """Class 2: Integer-overflow / huge-size field splices across 17 target formats."""
    cases: List[Tuple[str, str, bytes]] = []
    edge_u32 = (0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x00000000)
    edge_u16 = (0xFFFF, 0x0000)

    # ELF32 & ELF64: e_phoff, e_shoff, e_shnum, e_shstrndx
    for fmt, shoff_off, shnum_off in (("ELF32", 32, 48), ("ELF64", 40, 60)):
        raw = seeds[fmt]
        for v in (0xFFFFFFFF, 0x7FFFFFFF, 0x80000000):
            cases.append((f"intovf_{fmt}_shoff_{v:x}", fmt, _splice_u32_le(raw, shoff_off, v)))
        for v16 in edge_u16:
            cases.append((f"intovf_{fmt}_shnum_{v16:x}", fmt, _splice_u16_le(raw, shnum_off, v16)))

    # PE32 & PE32+: e_lfanew, NumberOfSections, SizeOfImage
    for fmt in ("PE32", "PE32+"):
        raw = seeds[fmt]
        lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        for v in (0xFFFFFFFF, 0x7FFFFFFF, 0x00000000):
            cases.append((f"intovf_{fmt}_lfanew_{v:x}", fmt, _splice_u32_le(raw, 0x3C, v)))
        cases.append((f"intovf_{fmt}_nsec_ffff", fmt, _splice_u16_le(raw, lfanew + 6, 0xFFFF)))
        cases.append((f"intovf_{fmt}_sizeofimg_7fffffff", fmt, _splice_u32_le(raw, lfanew + 24 + 56, 0x7FFFFFFF)))

    # Mach-O: ncmds, sizeofcmds, section offset
    raw_mo = seeds["MACHO"]
    for v in (0xFFFFFFFF, 0x7FFFFFFF, 0x00000000):
        cases.append((f"intovf_MACHO_ncmds_{v:x}", "MACHO", _splice_u32_le(raw_mo, 16, v)))
        cases.append((f"intovf_MACHO_sizeofcmds_{v:x}", "MACHO", _splice_u32_le(raw_mo, 20, v)))

    # PEF: sectionCount @ 32, instSectionCount @ 36
    raw_pef = seeds["PEF"]
    for v in (0xFFFF, 0x0000):
        cases.append((f"intovf_PEF_seccnt_{v:x}", "PEF", _splice_u16_be(raw_pef, 32, v)))
    cases.append(("intovf_PEF_container_off_ffffffff", "PEF", _splice_u32_be(raw_pef, 40 + 16, 0xFFFFFFFF)))

    # BCM_HCD: parameter length overflow (0xFF) & address overflow
    raw_hcd = seeds["BCM_HCD"]
    ba_hcd = bytearray(raw_hcd)
    ba_hcd[2] = 0xFF
    cases.append(("intovf_BCM_HCD_plen_ff", "BCM_HCD", bytes(ba_hcd)))
    cases.append(("intovf_BCM_HCD_addr_ffffffff", "BCM_HCD", _splice_u32_le(raw_hcd, 3, 0xFFFFFFFF)))

    # INTEL_BT_SFI: payload length / load addr fields at offsets 12, 16, 20
    raw_sfi = seeds["INTEL_BT_SFI"]
    for off in (8, 12, 16):
        cases.append((f"intovf_SFI_off{off}_ffffffff", "INTEL_BT_SFI", _splice_u32_le(raw_sfi, off, 0xFFFFFFFF)))

    # OPENBMC_FIT: totalsize @ 4, off_dt_struct @ 8, off_dt_strings @ 12, size_dt_struct @ 36
    raw_fit = seeds["OPENBMC_FIT"]
    for off, label in ((4, "totalsize"), (8, "dt_struct"), (12, "dt_strings"), (36, "size_struct")):
        cases.append((f"intovf_FIT_{label}_7fffffff", "OPENBMC_FIT", _splice_u32_be(raw_fit, off, 0x7FFFFFFF)))
        cases.append((f"intovf_FIT_{label}_ffffffff", "OPENBMC_FIT", _splice_u32_be(raw_fit, off, 0xFFFFFFFF)))

    # AVR_FW_BIN & PIC18_FW_BIN: load/entry/code_len header fields
    for fmt in ("AVR_FW_BIN", "PIC18_FW_BIN"):
        raw_mcu = seeds[fmt]
        for off in (8, 12, 16):
            cases.append((f"intovf_{fmt}_off{off}_ffffffff", fmt, _splice_u32_le(raw_mcu, off, 0xFFFFFFFF)))
            cases.append((f"intovf_{fmt}_off{off}_0", fmt, _splice_u32_le(raw_mcu, off, 0)))

    # HPUX_SOM: aux_header_location @ 28, space_location @ 40, space_total @ 44
    raw_som = seeds["HPUX_SOM"]
    for off in (28, 40, 44, 52):
        cases.append((f"intovf_SOM_off{off}_7fffffff", "HPUX_SOM", _splice_u32_be(raw_som, off, 0x7FFFFFFF)))

    # TI_COFF_TMS320: nscns @ 2, opt_hdr_size @ 16
    raw_coff = seeds["TI_COFF_TMS320"]
    cases.append(("intovf_COFF_nscns_ffff", "TI_COFF_TMS320", _splice_u16_le(raw_coff, 2, 0xFFFF)))
    cases.append(("intovf_COFF_opthdr_ffff", "TI_COFF_TMS320", _splice_u16_le(raw_coff, 16, 0xFFFF)))

    # IBM_ZOS_GOFF: TXT length / offset fields inside 80-byte record 2
    raw_goff = seeds["IBM_ZOS_GOFF"]
    if len(raw_goff) >= 240:
        cases.append(("intovf_GOFF_txt_off_7fffffff", "IBM_ZOS_GOFF", _splice_u32_be(raw_goff, 160 + 12, 0x7FFFFFFF)))
        cases.append(("intovf_GOFF_txt_len_ffff", "IBM_ZOS_GOFF", _splice_u16_be(raw_goff, 160 + 22, 0xFFFF)))

    # NE: cseg @ lfanew+0x1C, segtab @ lfanew+0x22, entry_cs/ip
    raw_ne = seeds["NE"]
    ne_off = struct.unpack_from("<I", raw_ne, 0x3C)[0] if raw_ne[:2] == b"MZ" else 0
    cases.append(("intovf_NE_cseg_ffff", "NE", _splice_u16_le(raw_ne, ne_off + 0x1C, 0xFFFF)))
    cases.append(("intovf_NE_segtab_ffff", "NE", _splice_u16_le(raw_ne, ne_off + 0x22, 0xFFFF)))
    cases.append(("intovf_NE_align_ffff", "NE", _splice_u16_le(raw_ne, ne_off + 0x32, 0xFFFF)))

    # LE: num_pages @ lfanew+0x14, obj_cnt @ lfanew+0x44, page_size @ lfanew+0x28
    raw_le = seeds["LE"]
    le_off = struct.unpack_from("<I", raw_le, 0x3C)[0] if raw_le[:2] == b"MZ" else 0
    for v in (0xFFFFFFFF, 0x7FFFFFFF, 0x00000000):
        cases.append((f"intovf_LE_pages_{v:x}", "LE", _splice_u32_le(raw_le, le_off + 0x14, v)))
        cases.append((f"intovf_LE_pagesz_{v:x}", "LE", _splice_u32_le(raw_le, le_off + 0x28, v)))
    cases.append(("intovf_LE_objcnt_80000000", "LE", _splice_u32_le(raw_le, le_off + 0x44, 0x80000000)))

    # AMIGA_HUNK: num_hunks @ 8, first/last hunk @ 12/16, hunk size @ 20
    raw_amiga = seeds["AMIGA_HUNK"]
    for v in edge_u32:
        cases.append((f"intovf_AMIGA_nhunks_{v:x}", "AMIGA_HUNK", _splice_u32_be(raw_amiga, 8, v)))
    cases.append(("intovf_AMIGA_hunksz_7fffffff", "AMIGA_HUNK", _splice_u32_be(raw_amiga, 20, 0x7FFFFFFF)))

    return cases


def _build_bomb_and_flood_cases(seeds: Dict[str, bytes]) -> List[Tuple[str, str, bytes]]:
    """Class 4: Null floods, all-0xFF, ASCII junk, and zip-bomb huge-count headers."""
    cases: List[Tuple[str, str, bytes]] = [
        ("flood_null_64", "SYNTHETIC", b"\x00" * 64),
        ("flood_null_4096", "SYNTHETIC", b"\x00" * 4096),
        ("flood_ff_64", "SYNTHETIC", b"\xff" * 64),
        ("flood_ff_4096", "SYNTHETIC", b"\xff" * 4096),
        ("flood_ascii_junk", "SYNTHETIC", (b"JANUS_UNTRUSTED_FUZZ_ASCII_LINE\r\n" * 64)),
        ("flood_colon_hex_junk", "INTEL_HEX", b":" + b"F" * 1024 + b"\n:00000001FF\n"),
        ("flood_srec_junk", "MOTOROLA_SREC", b"S3FF" + b"AA" * 512 + b"\nS70500000000FA\n"),
    ]

    # ELF e_shnum=65535 + e_phnum=65535 bomb
    elf64_bomb = _splice_u16_le(_splice_u16_le(seeds["ELF64"], 56, 65535), 60, 65535)
    cases.append(("bomb_ELF64_shnum_phnum_65535", "ELF64", elf64_bomb))

    # ESP32 seg_count=255 bomb
    ba_esp = bytearray(seeds["ESP32_BIN"])
    ba_esp[1] = 255
    cases.append(("bomb_ESP32_segcount_255", "ESP32_BIN", bytes(ba_esp)))

    # PEF exp_cnt=0xFFFFFFFF in loader section header
    raw_pef = seeds["PEF"]
    ba_pef = bytearray(raw_pef)
    # Set sectionCount=0xFFFF and overwrite loader table count region with 0xFFFFFFFF
    struct.pack_into(">H", ba_pef, 32, 0xFFFF)
    if len(ba_pef) >= 96:
        struct.pack_into(">III", ba_pef, 68, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
    cases.append(("bomb_PEF_exp_cnt_ffffffff", "PEF", bytes(ba_pef)))

    # OpenBMC FIT fdt_totalsize=0x7FFFFFFF bomb
    fit_bomb = _splice_u32_be(seeds["OPENBMC_FIT"], 4, 0x7FFFFFFF)
    cases.append(("bomb_FIT_totalsize_7fffffff", "OPENBMC_FIT", fit_bomb))

    # Fat Mach-O nfat_arch=0xFFFFFFFF bomb
    fat_bomb = struct.pack(">II", 0xCAFEBABE, 0xFFFFFFFF) + b"\x00" * 64
    cases.append(("bomb_MACHO_fat_nfat_ffffffff", "MACHO", fat_bomb))

    # Palm PRC num_records=0xFFFF bomb
    palm_bomb = _splice_u16_be(seeds["PALM_PRC"], 76, 0xFFFF)
    cases.append(("bomb_PALM_nrec_ffff", "PALM_PRC", palm_bomb))

    # Symbian E32 huge code/data sizes
    sym_bomb = _splice_u32_le(_splice_u32_le(seeds["SYMBIAN_E32"], 0x20, 0x7FFFFFFF), 0x24, 0x7FFFFFFF)
    cases.append(("bomb_SYMBIAN_codesz_7fffffff", "SYMBIAN_E32", sym_bomb))

    # AIX XCOFF f_nscns=0xFFFF bomb
    xcoff_bomb = _splice_u16_be(seeds["AIX_XCOFF"], 2, 0xFFFF)
    cases.append(("bomb_XCOFF_nscns_ffff", "AIX_XCOFF", xcoff_bomb))

    # PE32+ SizeOfImage=0x7FFFFFFF + NumberOfSections=0xFFFF bomb
    pe64_raw = seeds["PE32+"]
    lfanew = struct.unpack_from("<I", pe64_raw, 0x3C)[0]
    pe64_bomb = _splice_u16_le(_splice_u32_le(pe64_raw, lfanew + 24 + 56, 0x7FFFFFFF), lfanew + 6, 0xFFFF)
    cases.append(("bomb_PE64_sections_sizeofimg", "PE32+", pe64_bomb))

    return cases


def _build_raw_flash_hostile_cases() -> List[Tuple[str, str, bytes]]:
    """Class 5: Hostile Intel HEX, Motorola S-Record, and raw flash inputs."""
    return [
        # Hostile Intel HEX
        ("ihex_empty", "INTEL_HEX", b""),
        ("ihex_bad_hex", "INTEL_HEX", b":04000000ZZZZZZZZ00\n:00000001FF\n"),
        ("ihex_odd_len", "INTEL_HEX", b":040000001234567\n:00000001FF\n"),
        ("ihex_truncated_short", "INTEL_HEX", b":0400\n:00000001FF\n"),
        ("ihex_oversized_byte_count", "INTEL_HEX", b":FF000000AABBCCDD00\n:00000001FF\n"),
        ("ihex_missing_eof", "INTEL_HEX", b":0400000001020304F2\n"),
        ("ihex_wrong_checksum", "INTEL_HEX", b":040000000102030400\n:00000001FF\n"),
        ("ihex_record_after_eof", "INTEL_HEX", b":020000001122CB\n:00000001FF\n:02000200334485\n"),
        ("ihex_eof_with_data", "INTEL_HEX", b":01000001AA54\n"),
        ("ihex_invalid_rec_type", "INTEL_HEX", b":020000091122C2\n:00000001FF\n"),
        ("ihex_huge_addr_span", "INTEL_HEX", b":020000040000FA\n:01000000AA55\n:020000047FFF7B\n:01000000BB44\n:00000001FF\n"),
        ("ihex_non_ascii", "INTEL_HEX", b":02000000\x80\xff00\n:00000001FF\n"),
        ("ihex_no_data_only_eof", "INTEL_HEX", b":00000001FF\n"),
        # Hostile Motorola S-Record
        ("srec_empty", "MOTOROLA_SREC", b""),
        ("srec_wrong_byte_count", "MOTOROLA_SREC", b"S1FF00001122CC\nS9030000FC\n"),
        ("srec_invalid_type_s4", "MOTOROLA_SREC", b"S40500001122C7\nS9030000FC\n"),
        ("srec_bad_checksum", "MOTOROLA_SREC", b"S1050000112200\nS9030000FC\n"),
        ("srec_huge_s5_mismatch", "MOTOROLA_SREC", b"S10500001122C7\nS503FFFFFE\nS9030000FC\n"),
        ("srec_missing_term", "MOTOROLA_SREC", b"S00600004844521B\nS10500001122C7\n"),
        ("srec_term_with_data", "MOTOROLA_SREC", b"S10500001122C7\nS9040000AA51\n"),
        ("srec_after_term", "MOTOROLA_SREC", b"S10500001122C7\nS9030000FC\nS1050002334481\n"),
        ("srec_truncated", "MOTOROLA_SREC", b"S10500\nS9030000FC\n"),
        ("srec_non_ascii", "MOTOROLA_SREC", b"S1050000\xff\xfe00\nS9030000FC\n"),
        ("srec_huge_s3_span", "MOTOROLA_SREC", b"S30600000000AA4F\nS3067FFFFFFFAA4F\nS70500000000FA\n"),
        # Hostile raw binary inputs into discover_raw_flash
        ("raw_flash_blank_00", "RAW_BIN", b"\x00" * 256),
        ("raw_flash_blank_ff", "RAW_BIN", b"\xff" * 256),
        ("raw_flash_1byte", "RAW_BIN", b"\x42"),
    ]


def _toy_buggy_parser(raw: bytes) -> Dict[str, Any]:
    """Deliberately buggy toy parser for the fuzzer self-test mutation control."""
    if raw == b"BOOM":
        _ = 1 // 0  # Deliberate ZeroDivisionError crash
    raise ValueError("toy parser rejected input cleanly")


def _run_parser_fuzz_probe(
    target_fn: Callable[[bytes], Any],
    inputs: Sequence[Tuple[str, str, bytes]],
    *,
    budget_ms: float = DEFAULT_PER_INPUT_BUDGET_MS,
) -> Dict[str, Any]:
    """Execute a target parser callable against labeled inputs and classify outcomes."""
    exc_counts: Counter[str] = Counter()
    parsed_ok = 0
    clean_value_error = 0
    budget_violations = 0
    max_single_call_ms = 0.0
    crashes: List[Dict[str, Any]] = []

    for case_id, seed_fmt, payload in inputs:
        t0 = time.perf_counter()
        try:
            target_fn(payload)
            parsed_ok += 1
        except ValueError:
            clean_value_error += 1
            exc_counts["ValueError"] += 1
        except Exception as exc:
            et = _exc_type_name(exc)
            exc_counts[et] += 1
            crashes.append(
                {
                    "case_id": case_id,
                    "seed_format": seed_fmt,
                    "input_len": len(payload),
                    "input_sha256": _sha256_hex(payload),
                    "input_prefix_hex": payload[:32].hex(),
                    "exc_type": et,
                    "exc_msg": str(exc)[:200],
                    "file_line": _extract_deepest_frame(exc),
                }
            )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if dt_ms > max_single_call_ms:
            max_single_call_ms = dt_ms
        if dt_ms > budget_ms:
            budget_violations += 1

    return {
        "total_inputs": len(inputs),
        "parsed_ok": parsed_ok,
        "clean_value_error": clean_value_error,
        "unexpected_crash_count": len(crashes),
        "exception_class_counts": dict(sorted(exc_counts.items())),
        "max_single_call_ms": round(max_single_call_ms, 3),
        "budget_violations": budget_violations,
        "crashes": crashes,
    }


def run_parser_security_fuzz_campaign(
    *,
    seed: int = DEFAULT_FUZZ_SEED,
    per_input_budget_ms: float = DEFAULT_PER_INPUT_BUDGET_MS,
) -> Dict[str, Any]:
    """Run the deterministic 6-class security fuzz campaign across all 56 format families."""
    t_campaign_start = time.perf_counter()
    rng = random.Random(seed)

    # 1. Build and verify real seed corpus across ALL 56 format families (58 fmt keys)
    seeds = build_56_format_seed_corpus()
    seed_verification_errors: List[str] = []
    verified_families: Set[str] = set()
    for expected_fmt, raw in seeds.items():
        try:
            drv = safe_load_driver_bytes(raw, name=f"seed_{expected_fmt}")
            if drv.fmt != expected_fmt:
                seed_verification_errors.append(
                    f"seed {expected_fmt}: parsed as {drv.fmt}"
                )
            else:
                verified_families.add(_fmt_to_family(drv.fmt))
        except Exception as exc:
            seed_verification_errors.append(
                f"seed {expected_fmt}: failed with {_exc_type_name(exc)}: {exc}"
            )

    missing_families = sorted(set(ALL_56_FORMAT_FAMILIES) - verified_families)

    # 2. Generate 6 systematic adversarial mutation classes
    all_cases: List[Tuple[str, str, str, bytes]] = []  # (mutation_class, case_id, seed_fmt, raw)

    # Class 1: Truncation sweep across EVERY seed format at 0,1,2,4,8,16,32,64,len//2,len-1
    seen_trunc_hashes: Set[Tuple[str, str]] = set()
    for fmt, raw in seeds.items():
        n = len(raw)
        cut_points = [0, 1, 2, 4, 8, 16, 32, 64, n // 2, max(0, n - 1)]
        for cut in cut_points:
            if cut > n:
                continue
            chunk = raw[:cut]
            h = _sha256_hex(chunk)
            # Keep empty bytes once globally; keep every unique truncation per format
            dedup_key = ("EMPTY", h) if cut == 0 else (fmt, h)
            if dedup_key in seen_trunc_hashes:
                continue
            seen_trunc_hashes.add(dedup_key)
            all_cases.append(("truncation_sweep", f"trunc_{fmt}_{cut}", fmt, chunk))

    # Class 2: Integer-overflow / huge-size header field splices
    for cid, fmt, payload in _build_integer_overflow_cases(seeds):
        all_cases.append(("integer_overflow_header_splice", cid, fmt, payload))

    # Class 3: Deterministic bit-flip & byte-splice havoc across all 58 seeds
    fmt_names = list(seeds.keys())
    for idx, fmt in enumerate(fmt_names):
        raw = seeds[fmt]
        # Single/multi bit-flip in header region
        ba = bytearray(raw)
        flips = rng.randint(1, 4)
        hdr_bound = min(len(ba), 128)
        for _ in range(flips):
            pos = rng.randrange(hdr_bound)
            bit = 1 << rng.randrange(8)
            ba[pos] ^= bit
        all_cases.append(("bitflip_and_splice_havoc", f"bitflip_{fmt}", fmt, bytes(ba)))

        # Cross-format byte splice (pair with deterministic partner)
        partner_fmt = fmt_names[(idx * 7 + 13) % len(fmt_names)]
        partner = seeds[partner_fmt]
        cut_a = min(len(raw), rng.randint(8, max(8, min(96, len(raw)))))
        cut_b = min(len(partner), rng.randint(8, max(8, min(96, len(partner)))))
        spliced = raw[:cut_a] + partner[cut_b : cut_b + 64]
        all_cases.append(
            ("bitflip_and_splice_havoc", f"splice_{fmt}_x_{partner_fmt}", fmt, spliced)
        )

    # Class 4: Null-flood / all-0xFF / ASCII junk / zip-bomb huge-count headers
    for cid, fmt, payload in _build_bomb_and_flood_cases(seeds):
        all_cases.append(("null_ff_ascii_and_huge_count_bomb", cid, fmt, payload))

    # Class 5: Hostile raw-flash inputs (also fed into load_driver_bytes)
    raw_flash_cases = _build_raw_flash_hostile_cases()
    for cid, fmt, payload in raw_flash_cases:
        all_cases.append(("raw_flash_hostile", cid, fmt, payload))

    # Class 6: Crafted magic prefixes across format dispatch thresholds
    for fmt, payload in _crafted_magic_prefixes():
        all_cases.append(("crafted_magic_prefix_boundary", f"magic_{fmt}", fmt, payload))

    # 3. Execute BOTH hardened `safe_load_driver_bytes` AND raw `formats.load_driver_bytes`
    #    directly on ALL 806 adversarial inputs (including former multi-GiB header bombs).
    mutation_class_counts: Counter[str] = Counter()
    raw_exc_counts: Counter[str] = Counter()
    safe_exc_counts: Counter[str] = Counter()
    raw_crashes: List[Dict[str, Any]] = []
    raw_oom_bombs_detected: List[Dict[str, Any]] = []
    parsed_ok = 0
    clean_value_error = 0
    safe_parsed_ok = 0
    safe_clean_error = 0
    max_single_call_ms = 0.0
    safe_max_single_call_ms = 0.0
    budget_violations = 0
    oom_count = 0
    safe_wrapper_failures: List[Dict[str, Any]] = []

    for mclass, cid, seed_fmt, payload in all_cases:
        mutation_class_counts[mclass] += 1

        # 3a. Hardened `safe_load_driver_bytes` runs on 100% of adversarial inputs
        t_safe = time.perf_counter()
        try:
            safe_load_driver_bytes(payload, name=cid)
            safe_parsed_ok += 1
        except DriverParseError:
            safe_clean_error += 1
            safe_exc_counts["DriverParseError"] += 1
        except Exception as exc:
            safe_exc_counts[_exc_type_name(exc)] += 1
            safe_wrapper_failures.append(
                {
                    "case_id": cid,
                    "exc_type": _exc_type_name(exc),
                    "exc_msg": str(exc)[:200],
                }
            )
        dt_safe_ms = (time.perf_counter() - t_safe) * 1000.0
        if dt_safe_ms > safe_max_single_call_ms:
            safe_max_single_call_ms = dt_safe_ms
        if dt_safe_ms > per_input_budget_ms:
            budget_violations += 1

        # 3b. Raw `formats.load_driver_bytes` audit (all 806 inputs executed directly after hardening fixes)
        t0 = time.perf_counter()
        try:
            load_driver_bytes(payload, name=cid)
            parsed_ok += 1
        except ValueError:
            clean_value_error += 1
            raw_exc_counts["ValueError"] += 1
        except MemoryError as exc:
            oom_count += 1
            et = _exc_type_name(exc)
            raw_exc_counts[et] += 1
            raw_crashes.append(
                {
                    "case_id": cid,
                    "mutation_class": mclass,
                    "seed_format": seed_fmt,
                    "target_api": "formats.load_driver_bytes",
                    "input_len": len(payload),
                    "input_sha256": _sha256_hex(payload),
                    "input_prefix_hex": payload[:32].hex(),
                    "exc_type": et,
                    "exc_msg": str(exc)[:200],
                    "file_line": _extract_deepest_frame(exc),
                }
            )
        except Exception as exc:
            et = _exc_type_name(exc)
            raw_exc_counts[et] += 1
            raw_crashes.append(
                {
                    "case_id": cid,
                    "mutation_class": mclass,
                    "seed_format": seed_fmt,
                    "target_api": "formats.load_driver_bytes",
                    "input_len": len(payload),
                    "input_sha256": _sha256_hex(payload),
                    "input_prefix_hex": payload[:32].hex(),
                    "exc_type": et,
                    "exc_msg": str(exc)[:200],
                    "file_line": _extract_deepest_frame(exc),
                }
            )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if dt_ms > max_single_call_ms:
            max_single_call_ms = dt_ms
        if dt_ms > per_input_budget_ms:
            budget_violations += 1

    # Also test `safe_load_driver_bytes` explicit max_bytes enforcement
    max_bytes_rejected = False
    try:
        safe_load_driver_bytes(b"\x00" * 1024, name="oversize_test", max_bytes=512)
    except DriverParseError:
        max_bytes_rejected = True

    # 4. Dedicated raw-flash API fuzzing (`parse_intel_hex`, `parse_motorola_srec`, `discover_raw_flash`)
    ihex_inputs = [(cid, fmt, raw) for cid, fmt, raw in raw_flash_cases if fmt == "INTEL_HEX"]
    srec_inputs = [(cid, fmt, raw) for cid, fmt, raw in raw_flash_cases if fmt == "MOTOROLA_SREC"]
    disc_inputs = [(cid, fmt, raw) for cid, fmt, raw in raw_flash_cases]

    ihex_probe = _run_parser_fuzz_probe(parse_intel_hex, ihex_inputs, budget_ms=per_input_budget_ms)
    srec_probe = _run_parser_fuzz_probe(parse_motorola_srec, srec_inputs, budget_ms=per_input_budget_ms)
    disc_probe = _run_parser_fuzz_probe(discover_raw_flash, disc_inputs, budget_ms=per_input_budget_ms)

    raw_flash_crashes: List[Dict[str, Any]] = []
    for api_name, pr in (
        ("parse_intel_hex", ihex_probe),
        ("parse_motorola_srec", srec_probe),
        ("discover_raw_flash", disc_probe),
    ):
        if pr["max_single_call_ms"] > max_single_call_ms:
            max_single_call_ms = pr["max_single_call_ms"]
        budget_violations += pr["budget_violations"]
        for c in pr["crashes"]:
            c_copy = dict(c)
            c_copy["target_api"] = api_name
            raw_flash_crashes.append(c_copy)

    # 5. Fuzzer self-test mutation control: prove fuzzer catches unexpected crashes
    self_test_inputs = [
        ("selftest_benign", "TOY", b"HELLO"),
        ("selftest_boom", "TOY", b"BOOM"),
        ("selftest_empty", "TOY", b""),
    ]
    self_test_probe = _run_parser_fuzz_probe(_toy_buggy_parser, self_test_inputs, budget_ms=per_input_budget_ms)
    fuzzer_catches_crash = (
        self_test_probe["unexpected_crash_count"] == 1
        and self_test_probe["crashes"][0]["exc_type"] == "ZeroDivisionError"
        and self_test_probe["crashes"][0]["case_id"] == "selftest_boom"
    )

    total_duration_ms = round((time.perf_counter() - t_campaign_start) * 1000.0, 2)
    safe_wrapper_normalized_all = (len(safe_wrapper_failures) == 0) and max_bytes_rejected

    return {
        "seed": seed,
        "seed_formats_covered": len(verified_families),
        "seed_fmt_variants_covered": len(seeds),
        "missing_format_families": missing_families,
        "seed_verification_errors": seed_verification_errors,
        "total_inputs": len(all_cases),
        "parsed_ok": parsed_ok,
        "clean_value_error": clean_value_error,
        "safe_wrapper_parsed_ok": safe_parsed_ok,
        "safe_wrapper_clean_error": safe_clean_error,
        "safe_wrapper_exception_counts": dict(sorted(safe_exc_counts.items())),
        "raw_non_value_error_count": len(raw_crashes),
        "raw_oom_bombs_detected_count": len(raw_oom_bombs_detected),
        "raw_parsers_clean": len(raw_crashes) == 0 and len(raw_flash_crashes) == 0,
        "exception_class_counts": dict(sorted(raw_exc_counts.items())),
        "mutation_class_counts": dict(sorted(mutation_class_counts.items())),
        "max_single_call_ms": round(max_single_call_ms, 3),
        "safe_wrapper_max_single_call_ms": round(safe_max_single_call_ms, 3),
        "per_input_budget_ms": per_input_budget_ms,
        "budget_violations": budget_violations,
        "oom_count": oom_count,
        "total_duration_ms": total_duration_ms,
        "safe_wrapper_normalized_all": safe_wrapper_normalized_all,
        "safe_wrapper_max_bytes_rejected": max_bytes_rejected,
        "safe_wrapper_failures": safe_wrapper_failures,
        "raw_crashes": raw_crashes,
        "raw_flash_summary": {
            "parse_intel_hex": {k: v for k, v in ihex_probe.items() if k != "crashes"},
            "parse_motorola_srec": {k: v for k, v in srec_probe.items() if k != "crashes"},
            "discover_raw_flash": {k: v for k, v in disc_probe.items() if k != "crashes"},
            "raw_flash_crash_count": len(raw_flash_crashes),
            "raw_flash_crashes": raw_flash_crashes,
        },
        "fuzzer_catches_crash": fuzzer_catches_crash,
        "fuzzer_self_test_detail": self_test_probe,
        "passed": (
            len(verified_families) == 56
            and not seed_verification_errors
            and len(raw_crashes) == 0
            and budget_violations == 0
            and oom_count == 0
            and safe_wrapper_normalized_all
            and fuzzer_catches_crash
            and len(raw_flash_crashes) == 0
        ),
    }


# ============================================================================
# Part 2: Deployable Host-Side Interposer Proxy Engine & 5 Protocol Sanitizers
# ============================================================================


@dataclass
class ProxyDecision:
    """Structured security decision returned by every protocol interposer."""

    allowed: bool
    protocol: str
    reason: str
    rule_id: str
    bytes_in: int
    bytes_out: int
    sanitized_payload: bytes
    audit_event: Dict[str, Any]


def _make_decision(
    *,
    allowed: bool,
    protocol: str,
    reason: str,
    rule_id: str,
    payload: bytes,
    sanitized_payload: Optional[bytes] = None,
    peer: str = "",
    extra_audit: Optional[Dict[str, Any]] = None,
) -> ProxyDecision:
    out = payload if (allowed and sanitized_payload is None) else (sanitized_payload if allowed else b"")
    pkt_sha = _sha256_hex(payload)
    out_sha = _sha256_hex(out) if out else ""
    audit: Dict[str, Any] = {
        "timestamp_utc": _utc_now_iso(),
        "protocol": protocol,
        "allowed": allowed,
        "rule_id": rule_id,
        "reason": reason,
        "bytes_in": len(payload),
        "bytes_out": len(out),
        "packet_sha256": pkt_sha,
        "sanitized_sha256": out_sha,
    }
    if peer:
        audit["peer"] = peer
    if extra_audit:
        audit.update(extra_audit)
    return ProxyDecision(
        allowed=allowed,
        protocol=protocol,
        reason=reason,
        rule_id=rule_id,
        bytes_in=len(payload),
        bytes_out=len(out),
        sanitized_payload=out,
        audit_event=audit,
    )


# ----------------------------------------------------------------------------
# Protocol 1: `bt_hci` (Bluetooth HCI / L2CAP / SMP / KNOB / InternalBlue)
# ----------------------------------------------------------------------------

BT_L2CAP_MAX_FRAME = 672
BT_KNOB_MIN_KEY_SIZE = 16
BT_INTERNALBLUE_OPCODES = frozenset({0xFC4C, 0xFC4D, 0xFC4E})
BT_KNOB_SET_MIN_KEY_OPCODES = frozenset({0x0C84, 0xFC18})


def _eval_bt_hci(
    payload: bytes,
    *,
    post_boot_locked: bool = True,
    peer: str = "",
) -> ProxyDecision:
    if not payload:
        return _make_decision(
            allowed=False,
            protocol="bt_hci",
            reason="Empty Bluetooth HCI frame rejected fail-closed",
            rule_id="BT_MALFORMED_FRAME",
            payload=payload,
            peer=peer,
        )

    h4_type = payload[0]

    # H4 0x01: HCI Command packet [0x01, op_lo, op_hi, param_len, ...params]
    if h4_type == 0x01:
        if len(payload) < 4:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason="Truncated HCI Command packet (<4 bytes)",
                rule_id="BT_MALFORMED_FRAME",
                payload=payload,
                peer=peer,
            )
        opcode, plen = struct.unpack_from("<HB", payload, 1)
        if len(payload) != 4 + plen:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"HCI Command length mismatch (declared {plen}, actual {len(payload) - 4})",
                rule_id="BT_MALFORMED_FRAME",
                payload=payload,
                peer=peer,
            )
        if post_boot_locked and opcode in BT_INTERNALBLUE_OPCODES:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"Blocked post-boot InternalBlue vendor PatchRAM opcode 0x{opcode:04X}",
                rule_id="BT_INTERNALBLUE_VSC_LOCKED",
                payload=payload,
                peer=peer,
                extra_audit={"hci_opcode": f"0x{opcode:04X}"},
            )
        if opcode in BT_KNOB_SET_MIN_KEY_OPCODES:
            if plen < 1 or payload[4] < BT_KNOB_MIN_KEY_SIZE:
                ksz = payload[4] if plen >= 1 else 0
                return _make_decision(
                    allowed=False,
                    protocol="bt_hci",
                    reason=f"Blocked KNOB encryption key downgrade (min_key_size={ksz} < {BT_KNOB_MIN_KEY_SIZE})",
                    rule_id="BT_KNOB_ENTROPY_DOWNGRADE",
                    payload=payload,
                    peer=peer,
                    extra_audit={"min_key_size": ksz},
                )
        return _make_decision(
            allowed=True,
            protocol="bt_hci",
            reason=f"Allowed benign HCI command 0x{opcode:04X}",
            rule_id="BT_ALLOW_HCI_CMD",
            payload=payload,
            peer=peer,
            extra_audit={"hci_opcode": f"0x{opcode:04X}"},
        )

    # H4 0x04: HCI Event packet [0x04, evt_code, param_len, ...params]
    if h4_type == 0x04:
        if len(payload) < 3:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason="Truncated HCI Event packet (<3 bytes)",
                rule_id="BT_MALFORMED_FRAME",
                payload=payload,
                peer=peer,
            )
        evt_code, plen = struct.unpack_from("<BB", payload, 1)
        if len(payload) != 3 + plen:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"HCI Event length mismatch (declared {plen}, actual {len(payload) - 3})",
                rule_id="BT_MALFORMED_FRAME",
                payload=payload,
                peer=peer,
            )
        # Command Complete (0x0E) for Read_Encryption_Key_Size (0x1408)
        if evt_code == 0x0E and plen >= 7:
            cmd_op = struct.unpack_from("<H", payload, 4)[0]
            if cmd_op == 0x1408:
                key_size = payload[9]
                if key_size < BT_KNOB_MIN_KEY_SIZE:
                    return _make_decision(
                        allowed=False,
                        protocol="bt_hci",
                        reason=f"Blocked KNOB Read_Encryption_Key_Size event (key_size={key_size} < 16)",
                        rule_id="BT_KNOB_ENTROPY_DOWNGRADE",
                        payload=payload,
                        peer=peer,
                        extra_audit={"key_size": key_size},
                    )
        # Encryption Key Size negotiation event (custom/vendor 0x59 / 0x08 extended)
        if evt_code == 0x59 and plen >= 3:
            key_size = payload[5]
            if key_size < BT_KNOB_MIN_KEY_SIZE:
                return _make_decision(
                    allowed=False,
                    protocol="bt_hci",
                    reason=f"Blocked KNOB encryption key-size event (key_size={key_size} < 16)",
                    rule_id="BT_KNOB_ENTROPY_DOWNGRADE",
                    payload=payload,
                    peer=peer,
                    extra_audit={"key_size": key_size},
                )
        return _make_decision(
            allowed=True,
            protocol="bt_hci",
            reason=f"Allowed benign HCI event 0x{evt_code:02X}",
            rule_id="BT_ALLOW_HCI_EVT",
            payload=payload,
            peer=peer,
            extra_audit={"hci_event": f"0x{evt_code:02X}"},
        )

    # H4 0x02: HCI ACL Data / L2CAP / SMP [0x02, handle_flags(2B LE), acl_len(2B LE), ...acl_body]
    if h4_type == 0x02:
        if len(payload) < 5:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason="Truncated HCI ACL packet (<5 bytes)",
                rule_id="BT_MALFORMED_FRAME",
                payload=payload,
                peer=peer,
            )
        handle_flags, acl_len = struct.unpack_from("<HH", payload, 1)
        pb_flag = (handle_flags >> 12) & 0x3
        actual_acl = len(payload) - 5
        if acl_len != actual_acl:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"Blocked BlueFrag ACL length mismatch (declared {acl_len}, actual {actual_acl})",
                rule_id="BT_BLUEFRAG_L2CAP_OVERFLOW",
                payload=payload,
                peer=peer,
                extra_audit={"declared_acl_len": acl_len, "actual_acl_len": actual_acl},
            )
        if acl_len > BT_L2CAP_MAX_FRAME or len(payload) > BT_L2CAP_MAX_FRAME:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"Blocked BlueFrag oversized L2CAP frame (acl_len={acl_len}, total={len(payload)} > {BT_L2CAP_MAX_FRAME})",
                rule_id="BT_BLUEFRAG_L2CAP_OVERFLOW",
                payload=payload,
                peer=peer,
                extra_audit={"acl_len": acl_len, "pb_flag": pb_flag},
            )
        # Continuation fragment (PB == 0x01) within safe MTU
        if pb_flag == 0x01:
            if acl_len == 0:
                return _make_decision(
                    allowed=False,
                    protocol="bt_hci",
                    reason="Blocked empty L2CAP continuation fragment",
                    rule_id="BT_BLUEFRAG_L2CAP_OVERFLOW",
                    payload=payload,
                    peer=peer,
                )
            return _make_decision(
                allowed=True,
                protocol="bt_hci",
                reason=f"Allowed bounded L2CAP continuation fragment ({acl_len} bytes)",
                rule_id="BT_ALLOW_L2CAP",
                payload=payload,
                peer=peer,
            )

        # First L2CAP packet: must carry 4-byte L2CAP header [l2cap_len(2B LE), cid(2B LE)]
        if acl_len < 4:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason="Blocked truncated L2CAP header (<4 bytes)",
                rule_id="BT_BLUEFRAG_L2CAP_OVERFLOW",
                payload=payload,
                peer=peer,
            )
        l2cap_len, cid = struct.unpack_from("<HH", payload, 5)
        if l2cap_len > BT_L2CAP_MAX_FRAME or l2cap_len != (acl_len - 4):
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"Blocked BlueFrag L2CAP length mismatch/overflow (l2cap_len={l2cap_len}, payload={acl_len - 4})",
                rule_id="BT_BLUEFRAG_L2CAP_OVERFLOW",
                payload=payload,
                peer=peer,
                extra_audit={"l2cap_len": l2cap_len, "cid": f"0x{cid:04X}"},
            )
        l2cap_body = payload[9:]
        # SMP channel (CID 0x0006): enforce KNOB 16-byte max encryption key size
        if cid == 0x0006 and len(l2cap_body) >= 5 and l2cap_body[0] in (0x01, 0x02):
            max_key_size = l2cap_body[4]
            if max_key_size < BT_KNOB_MIN_KEY_SIZE:
                return _make_decision(
                    allowed=False,
                    protocol="bt_hci",
                    reason=f"Blocked KNOB SMP Pairing key downgrade (max_key_size={max_key_size} < 16)",
                    rule_id="BT_KNOB_ENTROPY_DOWNGRADE",
                    payload=payload,
                    peer=peer,
                    extra_audit={"smp_code": l2cap_body[0], "max_key_size": max_key_size},
                )
        return _make_decision(
            allowed=True,
            protocol="bt_hci",
            reason=f"Allowed benign L2CAP frame on CID 0x{cid:04X} ({l2cap_len} bytes)",
            rule_id="BT_ALLOW_L2CAP",
            payload=payload,
            peer=peer,
            extra_audit={"cid": f"0x{cid:04X}"},
        )

    # H4 0x05: BLE Link-Layer PDU encapsulation [0x05, ll_hdr, ll_len, ...ll_body]
    if h4_type == 0x05:
        if len(payload) < 3:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason="Truncated BLE Link-Layer PDU",
                rule_id="BT_SWEYNTOOTH_ZERO_LEN_LL",
                payload=payload,
                peer=peer,
            )
        ll_hdr, ll_len = payload[1], payload[2]
        if ll_len == 0 or len(payload) != 3 + ll_len:
            return _make_decision(
                allowed=False,
                protocol="bt_hci",
                reason=f"Blocked SweynTooth zero-length or mismatched BLE LL PDU (ll_len={ll_len}, actual={len(payload) - 3})",
                rule_id="BT_SWEYNTOOTH_ZERO_LEN_LL",
                payload=payload,
                peer=peer,
                extra_audit={"ll_hdr": ll_hdr, "ll_len": ll_len},
            )
        return _make_decision(
            allowed=True,
            protocol="bt_hci",
            reason=f"Allowed valid BLE LL PDU ({ll_len} bytes)",
            rule_id="BT_ALLOW_BLE_LL",
            payload=payload,
            peer=peer,
        )

    return _make_decision(
        allowed=False,
        protocol="bt_hci",
        reason=f"Unknown Bluetooth H4 packet indicator 0x{h4_type:02X} rejected fail-closed",
        rule_id="BT_MALFORMED_FRAME",
        payload=payload,
        peer=peer,
    )


# ----------------------------------------------------------------------------
# Protocol 2: `dicom_hl7_medical` (Medical DICOM / HL7 / Infusion Pump)
# ----------------------------------------------------------------------------

DEFAULT_ALLOWED_AE_TITLES = frozenset({"JANUS_PACS_01", "HOSP_MODALITY_01", "CT_SCANNER_A"})
DEFAULT_HL7_MAX_SEGMENT_BYTES = 512
DEFAULT_PUMP_MAX_DOSE_ML_H = 100.0


def _eval_dicom_hl7_medical(
    payload: bytes,
    *,
    allowed_ae_titles: Set[str] | frozenset[str] = DEFAULT_ALLOWED_AE_TITLES,
    max_hl7_segment_bytes: int = DEFAULT_HL7_MAX_SEGMENT_BYTES,
    max_dose_ml_h: float = DEFAULT_PUMP_MAX_DOSE_ML_H,
    peer: str = "",
) -> ProxyDecision:
    if not payload:
        return _make_decision(
            allowed=False,
            protocol="dicom_hl7_medical",
            reason="Empty medical gateway frame rejected fail-closed",
            rule_id="MED_UNKNOWN_FRAME",
            payload=payload,
            peer=peer,
        )

    # Reject PE/ELF polyglot uploads disguised as DICOM or medical blobs
    if payload[:2] == b"MZ" or payload[:4] == b"\x7fELF":
        return _make_decision(
            allowed=False,
            protocol="dicom_hl7_medical",
            reason="Blocked executable PE/ELF polyglot preamble in medical stream",
            rule_id="MED_DICOM_POLYGLOT",
            payload=payload,
            peer=peer,
        )

    # 1. Infusion-Pump Dose Command:
    #    Text form: "PUMP|RATE=<float>" or "DOSE:<float>"
    #    Binary form: b"PUMP" + <I rate_tenths_ml_h (e.g. 50 = 5.0 mL/h, 5000 = 500.0 mL/h)
    if payload.startswith(b"PUMP") and len(payload) == 8 and payload[4:5] != b"|":
        rate_tenths = struct.unpack_from("<I", payload, 4)[0]
        rate_ml_h = rate_tenths / 10.0
        if rate_ml_h <= 0.0 or rate_ml_h > max_dose_ml_h:
            return _make_decision(
                allowed=False,
                protocol="dicom_hl7_medical",
                reason=f"Blocked infusion-pump overdose command ({rate_ml_h:.1f} mL/h > ceiling {max_dose_ml_h:.1f} mL/h)",
                rule_id="MED_PUMP_OVERDOSE_BLOCKED",
                payload=payload,
                peer=peer,
                extra_audit={"rate_ml_h": rate_ml_h, "ceiling_ml_h": max_dose_ml_h},
            )
        return _make_decision(
            allowed=True,
            protocol="dicom_hl7_medical",
            reason=f"Allowed safe infusion-pump dose rate ({rate_ml_h:.1f} mL/h <= {max_dose_ml_h:.1f} mL/h)",
            rule_id="MED_ALLOW_PUMP_DOSE",
            payload=payload,
            peer=peer,
            extra_audit={"rate_ml_h": rate_ml_h},
        )

    if payload.startswith(b"PUMP|") or payload.startswith(b"DOSE:"):
        text = payload.decode("utf-8", errors="replace").strip()
        m = re.search(r"(?:RATE=|DOSE:)\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+))", text)
        if not m:
            return _make_decision(
                allowed=False,
                protocol="dicom_hl7_medical",
                reason="Malformed infusion-pump dose command rejected fail-closed",
                rule_id="MED_PUMP_MALFORMED",
                payload=payload,
                peer=peer,
            )
        rate_ml_h = float(m.group(1))
        if not math.isfinite(rate_ml_h) or rate_ml_h <= 0.0 or rate_ml_h > max_dose_ml_h:
            return _make_decision(
                allowed=False,
                protocol="dicom_hl7_medical",
                reason=f"Blocked infusion-pump overdose command ({rate_ml_h:.1f} mL/h > ceiling {max_dose_ml_h:.1f} mL/h)",
                rule_id="MED_PUMP_OVERDOSE_BLOCKED",
                payload=payload,
                peer=peer,
                extra_audit={"rate_ml_h": rate_ml_h, "ceiling_ml_h": max_dose_ml_h},
            )
        return _make_decision(
            allowed=True,
            protocol="dicom_hl7_medical",
            reason=f"Allowed safe infusion-pump dose rate ({rate_ml_h:.1f} mL/h <= {max_dose_ml_h:.1f} mL/h)",
            rule_id="MED_ALLOW_PUMP_DOSE",
            payload=payload,
            peer=peer,
            extra_audit={"rate_ml_h": rate_ml_h},
        )

    # 2. Structured DICOM PDU ("DICOM|AE=<title>|PATH=<sop_path>") or Part-10 binary ("DICM" @ 128)
    is_binary_dicom = len(payload) >= 132 and payload[128:132] == b"DICM"
    is_text_dicom = payload.startswith(b"DICOM|")
    if is_binary_dicom or is_text_dicom:
        inspect_bytes = payload[132:] if is_binary_dicom else payload
        lower_b = inspect_bytes.lower()
        if b".." in inspect_bytes or b"/etc/" in lower_b or b"\\" in inspect_bytes:
            return _make_decision(
                allowed=False,
                protocol="dicom_hl7_medical",
                reason="Blocked DICOM path traversal sequence (../, /etc/, or backslash)",
                rule_id="MED_DICOM_PATH_TRAVERSAL",
                payload=payload,
                peer=peer,
            )
        text = inspect_bytes.decode("latin-1", errors="replace")
        ae_match = re.search(r"AE=([A-Za-z0-9_\-.]+)", text)
        path_match = re.search(r"PATH=([^\r\n|]+)", text)
        if path_match:
            sop_path = path_match.group(1)
            if sop_path.startswith("/") or "\x00" in sop_path:
                return _make_decision(
                    allowed=False,
                    protocol="dicom_hl7_medical",
                    reason=f"Blocked absolute/NUL DICOM SOP path {sop_path!r}",
                    rule_id="MED_DICOM_PATH_TRAVERSAL",
                    payload=payload,
                    peer=peer,
                )
        if is_text_dicom:
            if not ae_match or ae_match.group(1) not in allowed_ae_titles:
                bad_ae = ae_match.group(1) if ae_match else "<missing>"
                return _make_decision(
                    allowed=False,
                    protocol="dicom_hl7_medical",
                    reason=f"Blocked unauthorized DICOM AE title {bad_ae!r}",
                    rule_id="MED_DICOM_UNAUTH_AE",
                    payload=payload,
                    peer=peer,
                    extra_audit={"ae_title": bad_ae},
                )
        elif ae_match and ae_match.group(1) not in allowed_ae_titles:
            bad_ae = ae_match.group(1)
            return _make_decision(
                allowed=False,
                protocol="dicom_hl7_medical",
                reason=f"Blocked unauthorized DICOM AE title {bad_ae!r}",
                rule_id="MED_DICOM_UNAUTH_AE",
                payload=payload,
                peer=peer,
                extra_audit={"ae_title": bad_ae},
            )
        return _make_decision(
            allowed=True,
            protocol="dicom_hl7_medical",
            reason="Allowed verified DICOM transfer",
            rule_id="MED_ALLOW_DICOM",
            payload=payload,
            peer=peer,
        )

    # 3. HL7 v2 / MLLP (\x0bMSH|...\x1c\x0d or raw MSH|...)
    body = payload
    if body.startswith(b"\x0b"):
        body = body[1:]
        if body.endswith(b"\x1c\x0d"):
            body = body[:-2]
        elif body.endswith(b"\x1c"):
            body = body[:-1]
    if body.startswith(b"MSH|"):
        segments = re.split(rb"[\r\n]+", body)
        for idx, seg in enumerate(segments):
            if not seg:
                continue
            if len(seg) > max_hl7_segment_bytes:
                return _make_decision(
                    allowed=False,
                    protocol="dicom_hl7_medical",
                    reason=f"Blocked HL7 MLLP segment #{idx} overflow ({len(seg)} B > {max_hl7_segment_bytes} B)",
                    rule_id="MED_HL7_SEGMENT_OVERFLOW",
                    payload=payload,
                    peer=peer,
                    extra_audit={"segment_index": idx, "segment_len": len(seg)},
                )
            seg_low = seg.lower()
            if b"../" in seg or b"..\\" in seg or b"/etc/" in seg_low or b";sh" in seg_low:
                return _make_decision(
                    allowed=False,
                    protocol="dicom_hl7_medical",
                    reason="Blocked HL7 traversal or command-injection payload",
                    rule_id="MED_HL7_INJECTION",
                    payload=payload,
                    peer=peer,
                )
        return _make_decision(
            allowed=True,
            protocol="dicom_hl7_medical",
            reason=f"Allowed valid HL7 MLLP message ({len([s for s in segments if s])} segments)",
            rule_id="MED_ALLOW_HL7",
            payload=payload,
            peer=peer,
        )

    return _make_decision(
        allowed=False,
        protocol="dicom_hl7_medical",
        reason="Unrecognized medical gateway frame rejected fail-closed",
        rule_id="MED_UNKNOWN_FRAME",
        payload=payload,
        peer=peer,
    )


# ----------------------------------------------------------------------------
# Protocol 3: `scada_modbus` (Industrial SCADA Modbus TCP / DNP3 Firewall)
# ----------------------------------------------------------------------------

MODBUS_READ_ONLY_FCS = frozenset({0x01, 0x02, 0x03, 0x04})
MODBUS_WRITE_FCS = frozenset({0x05, 0x06, 0x0F, 0x10, 0x16, 0x17, 0x5A})
DEFAULT_MODBUS_REG_MAX = 0x0400  # Permitted register window: 0x0000..0x03FF


def dnp3_crc16(data: bytes) -> int:
    """Compute standard IEEE 1815 / DNP3 16-bit CRC (reflected polynomial 0xA6BC)."""
    crc = 0x0000
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA6BC
            else:
                crc >>= 1
    return (~crc) & 0xFFFF


def build_valid_dnp3_frame(dst: int = 1, src: int = 2, ctrl: int = 0xC4, user_data: bytes = b"") -> bytes:
    """Build an authentic DNP3 Data Link Layer frame with valid header & block CRCs."""
    length = 5 + len(user_data)
    hdr_wo_crc = struct.pack("<BBBBHH", 0x05, 0x64, length & 0xFF, ctrl & 0xFF, dst & 0xFFFF, src & 0xFFFF)
    hdr = hdr_wo_crc + struct.pack("<H", dnp3_crc16(hdr_wo_crc))
    out = bytearray(hdr)
    for off in range(0, len(user_data), 16):
        blk = user_data[off : off + 16]
        out.extend(blk)
        out.extend(struct.pack("<H", dnp3_crc16(blk)))
    return bytes(out)


def _eval_scada_modbus(
    payload: bytes,
    *,
    allowed_reg_max: int = DEFAULT_MODBUS_REG_MAX,
    peer: str = "",
) -> ProxyDecision:
    if len(payload) < 2:
        return _make_decision(
            allowed=False,
            protocol="scada_modbus",
            reason="Truncated SCADA frame (<2 bytes) rejected fail-closed",
            rule_id="SCADA_MALFORMED_FRAME",
            payload=payload,
            peer=peer,
        )

    # 1. DNP3 frames: start bytes 0x05 0x64 (or spoofed DNP3 prefix 0x05 0x65 / 0x05 with non-MBAP proto)
    is_dnp3_magic = payload[0] == 0x05 and payload[1] == 0x64
    is_spoofed_dnp3 = payload[0] == 0x05 and len(payload) >= 10 and payload[2:4] != b"\x00\x00" and not is_dnp3_magic
    if is_dnp3_magic or is_spoofed_dnp3:
        if not is_dnp3_magic:
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason=f"Blocked spoofed DNP3 start bytes 0x{payload[0]:02X} 0x{payload[1]:02X} (expected 0x05 0x64)",
                rule_id="SCADA_DNP3_INVALID_START",
                payload=payload,
                peer=peer,
            )
        if len(payload) < 10:
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason="Truncated DNP3 data-link header (<10 bytes)",
                rule_id="SCADA_DNP3_MALFORMED",
                payload=payload,
                peer=peer,
            )
        expected_crc = dnp3_crc16(payload[:8])
        actual_crc = struct.unpack_from("<H", payload, 8)[0]
        if actual_crc != expected_crc:
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason=f"Blocked DNP3 spoofed/corrupt header CRC (got 0x{actual_crc:04X}, expected 0x{expected_crc:04X})",
                rule_id="SCADA_DNP3_INVALID_CRC",
                payload=payload,
                peer=peer,
                extra_audit={"got_crc": f"0x{actual_crc:04X}", "expected_crc": f"0x{expected_crc:04X}"},
            )
        dnp_len = payload[2]
        if dnp_len < 5:
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason=f"Blocked invalid DNP3 length field ({dnp_len} < 5)",
                rule_id="SCADA_DNP3_MALFORMED",
                payload=payload,
                peer=peer,
            )
        # Validate any trailing 16-byte data blocks + 2-byte CRCs
        user_bytes = dnp_len - 5
        pos = 10
        rem = user_bytes
        while rem > 0:
            blk_len = min(16, rem)
            if pos + blk_len + 2 > len(payload):
                return _make_decision(
                    allowed=False,
                    protocol="scada_modbus",
                    reason="Truncated DNP3 user-data CRC block",
                    rule_id="SCADA_DNP3_MALFORMED",
                    payload=payload,
                    peer=peer,
                )
            blk = payload[pos : pos + blk_len]
            blk_crc = struct.unpack_from("<H", payload, pos + blk_len)[0]
            if blk_crc != dnp3_crc16(blk):
                return _make_decision(
                    allowed=False,
                    protocol="scada_modbus",
                    reason="Blocked DNP3 user-data block CRC mismatch",
                    rule_id="SCADA_DNP3_INVALID_CRC",
                    payload=payload,
                    peer=peer,
                )
            pos += blk_len + 2
            rem -= blk_len
        if pos != len(payload):
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason="Blocked DNP3 frame with trailing garbage bytes",
                rule_id="SCADA_DNP3_MALFORMED",
                payload=payload,
                peer=peer,
            )
        return _make_decision(
            allowed=True,
            protocol="scada_modbus",
            reason=f"Allowed authentic CRC-verified DNP3 frame ({len(payload)} bytes)",
            rule_id="SCADA_DNP3_ALLOW",
            payload=payload,
            peer=peer,
        )

    # 2. Modbus TCP: 7-byte MBAP header [tx_id(2B BE), proto_id(2B BE == 0), length(2B BE), unit_id(1B)] + PDU
    if len(payload) < 8:
        return _make_decision(
            allowed=False,
            protocol="scada_modbus",
            reason=f"Truncated Modbus TCP frame ({len(payload)} < 8 bytes)",
            rule_id="SCADA_MODBUS_MALFORMED_MBAP",
            payload=payload,
            peer=peer,
        )
    tx_id, proto_id, mbap_len, unit_id = struct.unpack_from(">HHHB", payload, 0)
    if proto_id != 0 or mbap_len < 2 or (mbap_len + 6) != len(payload):
        return _make_decision(
            allowed=False,
            protocol="scada_modbus",
            reason=f"Blocked malformed Modbus TCP MBAP (proto={proto_id}, mbap_len={mbap_len}, total={len(payload)})",
            rule_id="SCADA_MODBUS_MALFORMED_MBAP",
            payload=payload,
            peer=peer,
            extra_audit={"proto_id": proto_id, "mbap_len": mbap_len},
        )
    fc = payload[7]
    if fc in MODBUS_WRITE_FCS:
        return _make_decision(
            allowed=False,
            protocol="scada_modbus",
            reason=f"Blocked unauthorized Modbus write function code FC=0x{fc:02X} (read-only policy)",
            rule_id="SCADA_MODBUS_WRITE_DENIED",
            payload=payload,
            peer=peer,
            extra_audit={"tx_id": tx_id, "unit_id": unit_id, "fc": f"0x{fc:02X}"},
        )
    if fc in MODBUS_READ_ONLY_FCS:
        if len(payload) != 12:
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason=f"Blocked malformed Modbus read PDU length ({len(payload)} != 12)",
                rule_id="SCADA_MODBUS_MALFORMED_MBAP",
                payload=payload,
                peer=peer,
            )
        start_addr, quantity = struct.unpack_from(">HH", payload, 8)
        if quantity == 0 or quantity > 125 or (start_addr + quantity) > allowed_reg_max:
            return _make_decision(
                allowed=False,
                protocol="scada_modbus",
                reason=f"Blocked Modbus read outside permitted window (start=0x{start_addr:04X}, qty={quantity}, max=0x{allowed_reg_max:04X})",
                rule_id="SCADA_MODBUS_REG_OUT_OF_WINDOW",
                payload=payload,
                peer=peer,
                extra_audit={"start_addr": start_addr, "quantity": quantity},
            )
        return _make_decision(
            allowed=True,
            protocol="scada_modbus",
            reason=f"Allowed read-only Modbus FC=0x{fc:02X} (addr=0x{start_addr:04X}, qty={quantity})",
            rule_id="SCADA_MODBUS_ALLOW_READ",
            payload=payload,
            peer=peer,
            extra_audit={"tx_id": tx_id, "unit_id": unit_id, "fc": f"0x{fc:02X}"},
        )

    return _make_decision(
        allowed=False,
        protocol="scada_modbus",
        reason=f"Blocked unsupported Modbus function code FC=0x{fc:02X} fail-closed",
        rule_id="SCADA_MODBUS_UNSUPPORTED_FC",
        payload=payload,
        peer=peer,
        extra_audit={"fc": f"0x{fc:02X}"},
    )


# ----------------------------------------------------------------------------
# Protocol 4: `usb_hid` (USB BadUSB / HID Descriptor & Keystroke Firewall)
# ----------------------------------------------------------------------------

USB_CLASS_HID = 0x03
USB_CLASS_MASS_STORAGE = 0x08
USB_HID_PROTOCOL_NONE_SENSOR = 0x00
USB_HID_PROTOCOL_KEYBOARD = 0x01
USB_DESC_INTERFACE = 0x04

DEFAULT_ALLOWED_SENSOR_VID_PIDS = frozenset({(0x1209, 0x0001), (0x04D8, 0x003F)})


def _eval_usb_hid(
    payload: bytes,
    *,
    allowed_keyboard_vid_pids: Set[Tuple[int, int]] | frozenset[Tuple[int, int]] = frozenset(),
    allowed_sensor_vid_pids: Set[Tuple[int, int]] | frozenset[Tuple[int, int]] = DEFAULT_ALLOWED_SENSOR_VID_PIDS,
    peer: str = "",
) -> ProxyDecision:
    if len(payload) < 2:
        return _make_decision(
            allowed=False,
            protocol="usb_hid",
            reason="Empty or truncated USB/HID packet rejected fail-closed",
            rule_id="USB_MALFORMED_FRAME",
            payload=payload,
            peer=peer,
        )

    pkt_type = payload[0]

    # Packet type 0x01: USB Descriptor chain [0x01, vid_lo, vid_hi, pid_lo, pid_hi, ...usb_descriptors]
    if pkt_type == 0x01:
        if len(payload) < 7:
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason="Truncated USB descriptor envelope (<7 bytes)",
                rule_id="USB_MALFORMED_DESCRIPTOR",
                payload=payload,
                peer=peer,
            )
        vid, pid = struct.unpack_from("<HH", payload, 1)
        pos = 5
        seen_classes: Set[int] = set()
        seen_hid_keyboard = False
        desc_count = 0
        while pos < len(payload):
            b_len = payload[pos]
            if b_len < 2 or pos + b_len > len(payload):
                return _make_decision(
                    allowed=False,
                    protocol="usb_hid",
                    reason=f"Malformed USB descriptor length bLength={b_len} at offset {pos}",
                    rule_id="USB_MALFORMED_DESCRIPTOR",
                    payload=payload,
                    peer=peer,
                )
            b_type = payload[pos + 1]
            desc_count += 1
            if b_type == USB_DESC_INTERFACE:
                if b_len < 9:
                    return _make_decision(
                        allowed=False,
                        protocol="usb_hid",
                        reason="Truncated USB Interface Descriptor (<9 bytes)",
                        rule_id="USB_MALFORMED_DESCRIPTOR",
                        payload=payload,
                        peer=peer,
                    )
                iface_class = payload[pos + 5]
                iface_proto = payload[pos + 7]
                seen_classes.add(iface_class)
                if iface_class == USB_CLASS_HID and iface_proto == USB_HID_PROTOCOL_KEYBOARD:
                    seen_hid_keyboard = True
            pos += b_len

        if desc_count == 0:
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason="USB descriptor packet contains 0 descriptors",
                rule_id="USB_MALFORMED_DESCRIPTOR",
                payload=payload,
                peer=peer,
            )
        # BadUSB composite spoof: Mass Storage (0x08) + HID Keyboard (0x03/0x01)
        if USB_CLASS_MASS_STORAGE in seen_classes and seen_hid_keyboard:
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason=f"Blocked BadUSB composite Mass-Storage + HID Keyboard spoof (VID:PID={vid:04X}:{pid:04X})",
                rule_id="USB_BADUSB_COMPOSITE_SPOOF",
                payload=payload,
                peer=peer,
                extra_audit={"vid": f"0x{vid:04X}", "pid": f"0x{pid:04X}"},
            )
        if seen_hid_keyboard and (vid, pid) not in allowed_keyboard_vid_pids:
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason=f"Blocked unauthorized HID keyboard interface (VID:PID={vid:04X}:{pid:04X})",
                rule_id="USB_HID_UNAUTH_KEYBOARD",
                payload=payload,
                peer=peer,
                extra_audit={"vid": f"0x{vid:04X}", "pid": f"0x{pid:04X}"},
            )
        return _make_decision(
            allowed=True,
            protocol="usb_hid",
            reason=f"Allowed clean USB descriptor set ({desc_count} descriptors, VID:PID={vid:04X}:{pid:04X})",
            rule_id="USB_HID_ALLOW_DESCRIPTOR",
            payload=payload,
            peer=peer,
            extra_audit={"vid": f"0x{vid:04X}", "pid": f"0x{pid:04X}"},
        )

    # Packet type 0x02: USB HID Report [0x02, iface_class, iface_proto, vid_lo, vid_hi, pid_lo, pid_hi, report_len, ...report]
    if pkt_type == 0x02:
        if len(payload) < 8:
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason="Truncated USB HID report header (<8 bytes)",
                rule_id="USB_MALFORMED_REPORT",
                payload=payload,
                peer=peer,
            )
        iface_class, iface_proto, vid, pid, rep_len = struct.unpack_from("<BBHHB", payload, 1)
        if rep_len == 0 or rep_len > 64 or len(payload) != 8 + rep_len:
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason=f"Malformed USB HID report length (declared {rep_len}, actual {len(payload) - 8})",
                rule_id="USB_MALFORMED_REPORT",
                payload=payload,
                peer=peer,
            )
        if iface_class == USB_CLASS_HID and iface_proto == USB_HID_PROTOCOL_KEYBOARD:
            if (vid, pid) not in allowed_keyboard_vid_pids:
                return _make_decision(
                    allowed=False,
                    protocol="usb_hid",
                    reason=f"Blocked unauthorized HID keyboard keystroke injection (VID:PID={vid:04X}:{pid:04X})",
                    rule_id="USB_HID_KEYBOARD_INJECTION_BLOCKED",
                    payload=payload,
                    peer=peer,
                    extra_audit={"vid": f"0x{vid:04X}", "pid": f"0x{pid:04X}", "report_len": rep_len},
                )
        if iface_class == USB_CLASS_HID and iface_proto == USB_HID_PROTOCOL_NONE_SENSOR:
            if (vid, pid) in allowed_sensor_vid_pids:
                return _make_decision(
                    allowed=True,
                    protocol="usb_hid",
                    reason=f"Allowed allowlisted HID sensor report (VID:PID={vid:04X}:{pid:04X}, {rep_len} B)",
                    rule_id="USB_HID_ALLOW_SENSOR",
                    payload=payload,
                    peer=peer,
                    extra_audit={"vid": f"0x{vid:04X}", "pid": f"0x{pid:04X}"},
                )
            return _make_decision(
                allowed=False,
                protocol="usb_hid",
                reason=f"Blocked non-allowlisted HID device report (VID:PID={vid:04X}:{pid:04X})",
                rule_id="USB_HID_UNAUTH_DEVICE",
                payload=payload,
                peer=peer,
                extra_audit={"vid": f"0x{vid:04X}", "pid": f"0x{pid:04X}"},
            )
        return _make_decision(
            allowed=False,
            protocol="usb_hid",
            reason=f"Blocked unauthorized USB class/protocol 0x{iface_class:02X}/0x{iface_proto:02X}",
            rule_id="USB_UNAUTH_CLASS",
            payload=payload,
            peer=peer,
        )

    return _make_decision(
        allowed=False,
        protocol="usb_hid",
        reason=f"Unknown USB/HID envelope type 0x{pkt_type:02X} rejected fail-closed",
        rule_id="USB_MALFORMED_FRAME",
        payload=payload,
        peer=peer,
    )


# ----------------------------------------------------------------------------
# Protocol 5: `printer_ps_pcl` (PostScript / PCL Print-Job Sanitizer)
# ----------------------------------------------------------------------------

_PS_DANGEROUS_OPERATOR_RE = re.compile(
    r"(?:%pipe%|\bdeletefile\b|\brenamefile\b|\brun\b|\bfile\b|\bstartjob\b|\bexitserver\b|\bfilenameforall\b|@pjl\s+fs(?:delete|download|upload))",
    re.IGNORECASE,
)
_PCL_MAX_ESCAPE_SEQ_BYTES = 64
_PCL_MAX_NUMERIC_PARAM = 65535
_PRINTER_MAX_JOB_BYTES = 1024 * 1024


def _eval_printer_ps_pcl(payload: bytes, *, peer: str = "") -> ProxyDecision:
    if not payload or len(payload) > _PRINTER_MAX_JOB_BYTES:
        return _make_decision(
            allowed=False,
            protocol="printer_ps_pcl",
            reason=f"Invalid print job size ({len(payload)} bytes)",
            rule_id="PRINTER_MALFORMED_JOB",
            payload=payload,
            peer=peer,
        )

    text = payload.decode("latin-1", errors="replace")

    # 1. Always scan for dangerous PostScript / PJL RCE operators (even in polyglot PCL+PS jobs)
    m_op = _PS_DANGEROUS_OPERATOR_RE.search(text)
    if m_op:
        op = m_op.group(0)
        return _make_decision(
            allowed=False,
            protocol="printer_ps_pcl",
            reason=f"Blocked dangerous PostScript/PJL operator {op!r}",
            rule_id="PRINTER_PS_DANGEROUS_OPERATOR",
            payload=payload,
            peer=peer,
            extra_audit={"blocked_operator": op},
        )
    if "../" in text or "/etc/" in text.lower():
        return _make_decision(
            allowed=False,
            protocol="printer_ps_pcl",
            reason="Blocked filesystem traversal path in print job",
            rule_id="PRINTER_PS_DANGEROUS_OPERATOR",
            payload=payload,
            peer=peer,
        )

    # 2. PCL job validation (contains ESC 0x1B sequences)
    if b"\x1b" in payload:
        pos = 0
        n = len(payload)
        while True:
            esc = payload.find(b"\x1b", pos)
            if esc < 0:
                break
            # Scan PCL parameterized escape sequence until terminating ASCII letter (0x40..0x7E)
            end = esc + 1
            if end >= n:
                return _make_decision(
                    allowed=False,
                    protocol="printer_ps_pcl",
                    reason="Truncated trailing PCL ESC sequence",
                    rule_id="PRINTER_PCL_ESCAPE_OVERFLOW",
                    payload=payload,
                    peer=peer,
                )
            # Two-byte simple PCL commands like ESC E (reset)
            if 0x30 <= payload[end] <= 0x7E:
                end += 1
            else:
                # Parameterized sequence: ESC + group(0x21..0x2F) + params + terminator(0x40..0x5E)
                end += 1
                while end < n and not (0x40 <= payload[end] <= 0x5E):
                    end += 1
                    if (end - esc) > _PCL_MAX_ESCAPE_SEQ_BYTES:
                        return _make_decision(
                            allowed=False,
                            protocol="printer_ps_pcl",
                            reason=f"Blocked oversized PCL escape sequence (> {_PCL_MAX_ESCAPE_SEQ_BYTES} B)",
                            rule_id="PRINTER_PCL_ESCAPE_OVERFLOW",
                            payload=payload,
                            peer=peer,
                        )
                if end >= n:
                    return _make_decision(
                        allowed=False,
                        protocol="printer_ps_pcl",
                        reason="Unterminated PCL escape sequence",
                        rule_id="PRINTER_PCL_ESCAPE_OVERFLOW",
                        payload=payload,
                        peer=peer,
                    )
                end += 1
                seq_text = payload[esc:end].decode("latin-1", errors="replace")
                for num_tok in re.findall(r"\d+", seq_text):
                    if len(num_tok) > 6 or int(num_tok) > _PCL_MAX_NUMERIC_PARAM:
                        return _make_decision(
                            allowed=False,
                            protocol="printer_ps_pcl",
                            reason=f"Blocked oversized PCL numeric parameter {num_tok!r}",
                            rule_id="PRINTER_PCL_ESCAPE_OVERFLOW",
                            payload=payload,
                            peer=peer,
                        )
            pos = end
        return _make_decision(
            allowed=True,
            protocol="printer_ps_pcl",
            reason=f"Allowed sanitized PCL print job ({len(payload)} bytes)",
            rule_id="PRINTER_PCL_ALLOW",
            payload=payload,
            peer=peer,
        )

    # 3. PostScript job validation (starts with %!)
    if payload.lstrip().startswith(b"%!"):
        return _make_decision(
            allowed=True,
            protocol="printer_ps_pcl",
            reason=f"Allowed sanitized PostScript print job ({len(payload)} bytes)",
            rule_id="PRINTER_PS_ALLOW",
            payload=payload,
            peer=peer,
        )

    return _make_decision(
        allowed=False,
        protocol="printer_ps_pcl",
        reason="Unrecognized non-PostScript/non-PCL print stream rejected fail-closed",
        rule_id="PRINTER_MALFORMED_JOB",
        payload=payload,
        peer=peer,
    )


def evaluate_packet(
    protocol: str,
    payload: bytes,
    *,
    peer: str = "",
    allow_all_bug: bool = False,
) -> ProxyDecision:
    """Evaluate a raw packet through one of the 5 JANUS-AOT host interposer firewalls."""
    if protocol not in SUPPORTED_PROXY_PROTOCOLS:
        raise ValueError(
            f"Unsupported interposer protocol {protocol!r}; choose from {SUPPORTED_PROXY_PROTOCOLS}"
        )
    raw = bytes(payload)
    if allow_all_bug:
        # Deliberate fail-open mutation control mode for testing verifier sensitivity ONLY.
        return _make_decision(
            allowed=True,
            protocol=protocol,
            reason="MUTATION_CONTROL_FAIL_OPEN (allow_all_bug=True)",
            rule_id="MUTATION_FAIL_OPEN",
            payload=raw,
            peer=peer,
        )
    if protocol == "bt_hci":
        return _eval_bt_hci(raw, peer=peer)
    if protocol == "dicom_hl7_medical":
        return _eval_dicom_hl7_medical(raw, peer=peer)
    if protocol == "scada_modbus":
        return _eval_scada_modbus(raw, peer=peer)
    if protocol == "usb_hid":
        return _eval_usb_hid(raw, peer=peer)
    if protocol == "printer_ps_pcl":
        return _eval_printer_ps_pcl(raw, peer=peer)
    raise ValueError(f"Unhandled protocol {protocol!r}")


class JanusInterposerProxy:
    """Thread-safe host-side protocol interposer engine with JSONL security audit log."""

    def __init__(
        self,
        protocol: str,
        *,
        audit_log_path: Optional[str | Path] = None,
        allow_all_bug: bool = False,
    ) -> None:
        if protocol not in SUPPORTED_PROXY_PROTOCOLS:
            raise ValueError(
                f"Unsupported interposer protocol {protocol!r}; choose from {SUPPORTED_PROXY_PROTOCOLS}"
            )
        self.protocol = protocol
        self.audit_log_path = Path(audit_log_path) if audit_log_path is not None else None
        self.allow_all_bug = allow_all_bug
        self._lock = threading.Lock()
        self.audit_events: List[Dict[str, Any]] = []
        self.allowed_count = 0
        self.blocked_count = 0

    def evaluate(self, payload: bytes, *, peer: str = "") -> ProxyDecision:
        decision = evaluate_packet(
            self.protocol,
            payload,
            peer=peer,
            allow_all_bug=self.allow_all_bug,
        )
        with self._lock:
            self.audit_events.append(decision.audit_event)
            if decision.allowed:
                self.allowed_count += 1
            else:
                self.blocked_count += 1
            if self.audit_log_path is not None:
                self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(decision.audit_event, sort_keys=True) + "\n")
        return decision


# ----------------------------------------------------------------------------
# Framing Helpers & Deployable Loopback TCP / Stdio Interposer Proxy Server
# ----------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: List[bytes] = []
    remaining = n
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise ConnectionError(f"Unexpected EOF while reading {n} bytes (remaining={remaining})")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def read_framed_packet(sock: socket.socket, *, max_frame_bytes: int = 1024 * 1024) -> Optional[bytes]:
    """Read a 4-byte BE uint32 length-prefixed packet; returns None on clean EOF."""
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            if not hdr:
                return None
            raise ConnectionError("Truncated 4-byte length prefix")
        hdr += chunk
    length = struct.unpack(">I", hdr)[0]
    if length > max_frame_bytes:
        raise ValueError(f"Framed packet length {length} exceeds max_frame_bytes {max_frame_bytes}")
    if length == 0:
        return b""
    return _recv_exact(sock, length)


def write_framed_packet(sock: socket.socket, payload: bytes) -> None:
    """Write a 4-byte BE uint32 length-prefixed packet."""
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def send_framed_packet(host: str, port: int, payload: bytes, *, timeout_s: float = 5.0) -> bytes:
    """Client helper: send one length-prefixed packet over TCP and return the framed reply."""
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        write_framed_packet(sock, payload)
        reply = read_framed_packet(sock)
        if reply is None:
            raise ConnectionError("Proxy closed connection without a framed reply")
        return reply


class _InterposerTCPHandler(socketserver.BaseRequestHandler):
    server: "JanusTCPInterposerServer"

    def handle(self) -> None:
        self.request.settimeout(self.server.socket_timeout_s)
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        while True:
            try:
                payload = read_framed_packet(
                    self.request, max_frame_bytes=self.server.max_frame_bytes
                )
            except (ConnectionError, TimeoutError, OSError):
                break
            except ValueError as exc:
                err_body = json.dumps(
                    {
                        "janus_proxy_denied": True,
                        "protocol": self.server.proxy.protocol,
                        "rule_id": "PROXY_FRAME_LIMIT_EXCEEDED",
                        "reason": str(exc),
                    },
                    sort_keys=True,
                ).encode("utf-8")
                try:
                    write_framed_packet(self.request, err_body)
                except OSError:
                    pass
                break

            if payload is None:
                break

            decision = self.server.proxy.evaluate(payload, peer=peer)
            if not decision.allowed:
                # Fail closed: 0 bytes forwarded to upstream!
                deny_body = json.dumps(
                    {
                        "janus_proxy_denied": True,
                        "protocol": decision.protocol,
                        "rule_id": decision.rule_id,
                        "reason": decision.reason,
                        "packet_sha256": decision.audit_event["packet_sha256"],
                    },
                    sort_keys=True,
                ).encode("utf-8")
                write_framed_packet(self.request, deny_body)
                continue

            # Allowed: forward ONLY sanitized_payload to upstream and return exact upstream reply
            try:
                upstream_reply = send_framed_packet(
                    self.server.upstream_host,
                    self.server.upstream_port,
                    decision.sanitized_payload,
                    timeout_s=self.server.upstream_timeout_s,
                )
            except OSError as exc:
                err_body = json.dumps(
                    {
                        "janus_proxy_denied": True,
                        "protocol": decision.protocol,
                        "rule_id": "PROXY_UPSTREAM_UNREACHABLE",
                        "reason": f"Upstream connection failed: {exc}",
                    },
                    sort_keys=True,
                ).encode("utf-8")
                write_framed_packet(self.request, err_body)
                continue

            write_framed_packet(self.request, upstream_reply)


class JanusTCPInterposerServer(socketserver.ThreadingTCPServer):
    """Deployable multithreaded TCP host-side interposer proxy server."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        *,
        proxy: JanusInterposerProxy,
        upstream_host: str,
        upstream_port: int,
        max_frame_bytes: int = 1024 * 1024,
        socket_timeout_s: float = 5.0,
        upstream_timeout_s: float = 5.0,
    ) -> None:
        self.proxy = proxy
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.max_frame_bytes = max_frame_bytes
        self.socket_timeout_s = socket_timeout_s
        self.upstream_timeout_s = upstream_timeout_s
        self._thread: Optional[threading.Thread] = None
        super().__init__(server_address, _InterposerTCPHandler)

    def start_in_background(self) -> Tuple[str, int]:
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
                name=f"janus-proxy-{self.proxy.protocol}",
            )
            self._thread.start()
        host, port = self.server_address[:2]
        return str(host), int(port)

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def serve_interposer_proxy(
    protocol: str,
    listen_host: str,
    listen_port: int,
    upstream_host: str,
    upstream_port: int,
    *,
    audit_log_path: Optional[str | Path] = None,
    allow_all_bug: bool = False,
    start_background: bool = False,
) -> JanusTCPInterposerServer:
    """Create and run (blocking or background) a `JanusTCPInterposerServer`."""
    proxy = JanusInterposerProxy(
        protocol,
        audit_log_path=audit_log_path,
        allow_all_bug=allow_all_bug,
    )
    server = JanusTCPInterposerServer(
        (listen_host, listen_port),
        proxy=proxy,
        upstream_host=upstream_host,
        upstream_port=upstream_port,
    )
    if start_background:
        server.start_in_background()
    else:
        try:
            server.serve_forever(poll_interval=0.1)
        finally:
            server.server_close()
    return server


def run_stdio_interposer(
    protocol: str,
    lines: Iterable[str],
    *,
    audit_log_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    """Evaluate NDJSON packets (`{"payload_hex": "..."}`) in zero-network stdio mode."""
    proxy = JanusInterposerProxy(protocol, audit_log_path=audit_log_path)
    out: List[Dict[str, Any]] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        req = json.loads(line)
        payload = bytes.fromhex(req["payload_hex"])
        dec = proxy.evaluate(payload, peer="stdio")
        out.append(
            {
                "allowed": dec.allowed,
                "protocol": dec.protocol,
                "rule_id": dec.rule_id,
                "reason": dec.reason,
                "sanitized_hex": dec.sanitized_payload.hex(),
                "audit_event": dec.audit_event,
            }
        )
    return out


# ----------------------------------------------------------------------------
# Live End-to-End Loopback TCP Verification + Fail-Open Mutation Control
# ----------------------------------------------------------------------------


class _MockLegacyUpstreamHandler(socketserver.BaseRequestHandler):
    server: "_MockLegacyUpstreamServer"

    def handle(self) -> None:
        self.request.settimeout(5.0)
        while True:
            try:
                payload = read_framed_packet(self.request)
            except (ConnectionError, TimeoutError, OSError, ValueError):
                break
            if payload is None:
                break
            with self.server.lock:
                self.server.received_packets.append(payload)
                self.server.total_bytes_received += len(payload)
            reply = b"UPSTREAM_ACK:" + hashlib.sha256(payload).digest()[:8] + b":" + payload
            write_framed_packet(self.request, reply)


class _MockLegacyUpstreamServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: Tuple[str, int] = ("127.0.0.1", 0)) -> None:
        self.lock = threading.Lock()
        self.received_packets: List[bytes] = []
        self.total_bytes_received = 0
        self._thread: Optional[threading.Thread] = None
        super().__init__(server_address, _MockLegacyUpstreamHandler)

    def start_in_background(self) -> Tuple[str, int]:
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
                name="janus-mock-upstream",
            )
            self._thread.start()
        host, port = self.server_address[:2]
        return str(host), int(port)

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _build_protocol_verification_vectors() -> Dict[str, Dict[str, Any]]:
    """Construct realistic benign and exploit packets for all 5 interposer protocols."""
    # 1. bt_hci
    bt_benign_cmd = struct.pack("<BHB", 0x01, 0x0C03, 0)  # HCI_Reset
    bt_benign_l2cap = (
        struct.pack("<BHH", 0x02, 0x2001, 11)
        + struct.pack("<HH", 7, 0x0006)
        + bytes([0x01, 0x03, 0x00, 0x05, 16, 0x01, 0x01])  # SMP Pairing Req max_key_size=16
    )
    bt_exploit_knob = (
        struct.pack("<BHH", 0x02, 0x2001, 11)
        + struct.pack("<HH", 7, 0x0006)
        + bytes([0x01, 0x03, 0x00, 0x05, 1, 0x01, 0x01])  # KNOB max_key_size=1
    )
    bt_exploit_internalblue = (
        struct.pack("<BHB", 0x01, 0xFC4C, 8) + struct.pack("<II", 0x00204000, 0xDEADBEEF)
    )
    bt_exploit_bluefrag = (
        struct.pack("<BHH", 0x02, 0x1001, 700) + (b"\x41" * 700)  # PB=01 continuation > 672 B
    )
    bt_exploit_sweyntooth = bytes([0x05, 0x02, 0x00])  # Zero-length BLE LL PDU

    # 2. dicom_hl7_medical
    med_benign_dicom = b"DICOM|AE=JANUS_PACS_01|PATH=study_2026/series_01.dcm"
    med_benign_hl7 = b"\x0bMSH|^~\\&|PUMP|WARD|EHR|HOSP|20261208||ORU^R01|1|P|2.5\rPID|1||PAT001\x1c\x0d"
    med_benign_pump = b"PUMP|RATE=12.5"
    med_exploit_traversal = b"DICOM|AE=JANUS_PACS_01|PATH=../../etc/passwd"
    med_exploit_rogue_ae = b"DICOM|AE=ROGUE_SCU|PATH=study_2026/series_01.dcm"
    med_exploit_hl7_ovf = b"\x0bMSH|" + (b"A" * 600) + b"\x1c\x0d"
    med_exploit_overdose = b"PUMP|RATE=500.0"

    # 3. scada_modbus
    # Read Holding Registers FC=0x03, start=0x0010, qty=4
    modbus_benign_read = struct.pack(">HHHBBHH", 1, 0, 6, 1, 0x03, 0x0010, 4)
    dnp3_benign = build_valid_dnp3_frame(dst=1, src=2, ctrl=0xC4, user_data=b"\xc0\x01\x3c\x01\x06")
    # Write Single Register FC=0x06
    modbus_exploit_fc06 = struct.pack(">HHHBBHH", 2, 0, 6, 1, 0x06, 0x0010, 0xFFFF)
    # Write Multiple Registers FC=0x10
    modbus_exploit_fc10 = struct.pack(">HHHBBHHBH", 3, 0, 9, 1, 0x10, 0x0010, 1, 2, 0xBEEF)
    # Malformed MBAP length mismatch
    modbus_exploit_bad_mbap = struct.pack(">HHHBBHH", 4, 0, 99, 1, 0x03, 0x0010, 4)
    # Spoofed DNP3 CRC
    dnp3_exploit_bad_crc = bytearray(dnp3_benign)
    dnp3_exploit_bad_crc[8] ^= 0xFF

    # 4. usb_hid
    # Allowlisted HID sensor report (VID=0x1209, PID=0x0001, class=0x03, proto=0x00)
    usb_benign_sensor = struct.pack("<BBBHHB", 0x02, 0x03, 0x00, 0x1209, 0x0001, 4) + b"\x01\x02\x03\x04"
    # Unauthorized HID keyboard injection report (class=0x03, proto=0x01)
    usb_exploit_kbd_inject = (
        struct.pack("<BBBHHB", 0x02, 0x03, 0x01, 0x1337, 0xBADD, 8) + bytes([0x00, 0x00, 0x04, 0, 0, 0, 0, 0])
    )
    # BadUSB composite Mass Storage (0x08) + HID Keyboard (0x03/0x01) descriptor
    iface_msc = bytes([9, 0x04, 0, 0, 2, 0x08, 0x06, 0x50, 0])
    iface_kbd = bytes([9, 0x04, 1, 0, 1, 0x03, 0x01, 0x01, 0])
    usb_exploit_badusb_desc = struct.pack("<BHH", 0x01, 0xDEAD, 0xBEEF) + iface_msc + iface_kbd

    # 5. printer_ps_pcl
    printer_benign_ps = b"%!PS-Adobe-3.0\n/Courier findfont 12 scalefont setfont\n72 720 moveto (JANUS TEST) show\nshowpage\n"
    printer_benign_pcl = b"\x1bE\x1b&l0OHello JANUS PCL\x1bE"
    printer_exploit_ps_del = b"%!PS-Adobe-3.0\n(/etc/passwd) deletefile\nshowpage\n"
    printer_exploit_ps_pipe = b"%!PS-Adobe-3.0\n(%pipe%id) (r) file\n"
    printer_exploit_pcl_ovf = b"\x1bE\x1b&l" + (b"9" * 80) + b"X"

    return {
        "bt_hci": {
            "benign": [
                ("hci_reset", bt_benign_cmd),
                ("smp_pairing_16b", bt_benign_l2cap),
            ],
            "exploits": [
                ("knob_1b_key", bt_exploit_knob, "BT_KNOB_ENTROPY_DOWNGRADE"),
                ("internalblue_fc4c", bt_exploit_internalblue, "BT_INTERNALBLUE_VSC_LOCKED"),
                ("bluefrag_l2cap_700b", bt_exploit_bluefrag, "BT_BLUEFRAG_L2CAP_OVERFLOW"),
                ("sweyntooth_zero_ll", bt_exploit_sweyntooth, "BT_SWEYNTOOTH_ZERO_LEN_LL"),
            ],
        },
        "dicom_hl7_medical": {
            "benign": [
                ("dicom_clean", med_benign_dicom),
                ("hl7_mllp_clean", med_benign_hl7),
                ("pump_12_5_mlh", med_benign_pump),
            ],
            "exploits": [
                ("dicom_traversal", med_exploit_traversal, "MED_DICOM_PATH_TRAVERSAL"),
                ("dicom_rogue_ae", med_exploit_rogue_ae, "MED_DICOM_UNAUTH_AE"),
                ("hl7_segment_600b", med_exploit_hl7_ovf, "MED_HL7_SEGMENT_OVERFLOW"),
                ("pump_500_mlh_overdose", med_exploit_overdose, "MED_PUMP_OVERDOSE_BLOCKED"),
            ],
        },
        "scada_modbus": {
            "benign": [
                ("modbus_fc03_read", modbus_benign_read),
                ("dnp3_valid_crc", dnp3_benign),
            ],
            "exploits": [
                ("modbus_fc06_write", modbus_exploit_fc06, "SCADA_MODBUS_WRITE_DENIED"),
                ("modbus_fc10_write_multi", modbus_exploit_fc10, "SCADA_MODBUS_WRITE_DENIED"),
                ("modbus_bad_mbap", modbus_exploit_bad_mbap, "SCADA_MODBUS_MALFORMED_MBAP"),
                ("dnp3_bad_crc", bytes(dnp3_exploit_bad_crc), "SCADA_DNP3_INVALID_CRC"),
            ],
        },
        "usb_hid": {
            "benign": [
                ("hid_sensor_allowlisted", usb_benign_sensor),
            ],
            "exploits": [
                ("hid_kbd_injection", usb_exploit_kbd_inject, "USB_HID_KEYBOARD_INJECTION_BLOCKED"),
                ("badusb_composite_msc_kbd", usb_exploit_badusb_desc, "USB_BADUSB_COMPOSITE_SPOOF"),
            ],
        },
        "printer_ps_pcl": {
            "benign": [
                ("ps_clean_job", printer_benign_ps),
                ("pcl_clean_job", printer_benign_pcl),
            ],
            "exploits": [
                ("ps_deletefile_rce", printer_exploit_ps_del, "PRINTER_PS_DANGEROUS_OPERATOR"),
                ("ps_pipe_rce", printer_exploit_ps_pipe, "PRINTER_PS_DANGEROUS_OPERATOR"),
                ("pcl_escape_overflow", printer_exploit_pcl_ovf, "PRINTER_PCL_ESCAPE_OVERFLOW"),
            ],
        },
    }


def _verify_single_live_protocol(
    protocol: str,
    vectors: Dict[str, Any],
    audit_path: Path,
    *,
    allow_all_bug: bool = False,
) -> Dict[str, Any]:
    """Run live loopback TCP upstream + proxy verification for one protocol."""
    upstream = _MockLegacyUpstreamServer(("127.0.0.1", 0))
    proxy_srv: Optional[JanusTCPInterposerServer] = None
    try:
        up_host, up_port = upstream.start_in_background()
        proxy_srv = serve_interposer_proxy(
            protocol,
            "127.0.0.1",
            0,
            up_host,
            up_port,
            audit_log_path=audit_path,
            allow_all_bug=allow_all_bug,
            start_background=True,
        )
        px_host, px_port = proxy_srv.server_address[:2]

        benign_results: List[Dict[str, Any]] = []
        benign_bytes_expected = 0
        for label, pkt in vectors["benign"]:
            reply = send_framed_packet(px_host, px_port, pkt)
            expected_reply = b"UPSTREAM_ACK:" + hashlib.sha256(pkt).digest()[:8] + b":" + pkt
            ok = reply == expected_reply
            benign_bytes_expected += len(pkt)
            benign_results.append(
                {
                    "case": label,
                    "bytes_sent": len(pkt),
                    "exact_upstream_reply": ok,
                }
            )

        with upstream.lock:
            received_after_benign = list(upstream.received_packets)
            bytes_after_benign = upstream.total_bytes_received

        benign_upstream_exact = received_after_benign == [pkt for _, pkt in vectors["benign"]]

        exploit_results: List[Dict[str, Any]] = []
        for label, pkt, expected_rule in vectors["exploits"]:
            reply = send_framed_packet(px_host, px_port, pkt)
            denied_ok = False
            got_rule = ""
            try:
                parsed_reply = json.loads(reply.decode("utf-8"))
                denied_ok = bool(parsed_reply.get("janus_proxy_denied")) and (
                    parsed_reply.get("rule_id") == expected_rule
                )
                got_rule = str(parsed_reply.get("rule_id", ""))
            except Exception:
                denied_ok = False
                got_rule = "<forwarded_to_upstream>"
            exploit_results.append(
                {
                    "case": label,
                    "bytes_sent": len(pkt),
                    "expected_rule_id": expected_rule,
                    "got_rule_id": got_rule,
                    "fail_closed_denied": denied_ok,
                }
            )

        with upstream.lock:
            total_upstream_bytes = upstream.total_bytes_received
            upstream_exploit_packets = len(upstream.received_packets) - len(received_after_benign)
        upstream_exploit_bytes = total_upstream_bytes - bytes_after_benign

        # Inspect JSONL audit log written on disk
        audit_lines = [
            json.loads(ln)
            for ln in audit_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        expected_total_events = len(vectors["benign"]) + len(vectors["exploits"])
        recorded_blocked_rules = {
            ev["rule_id"] for ev in audit_lines if not ev.get("allowed")
        }
        expected_blocked_rules = {rule for _, _, rule in vectors["exploits"]}
        audit_ok = (
            len(audit_lines) == expected_total_events
            and expected_blocked_rules.issubset(recorded_blocked_rules)
            and all("packet_sha256" in ev and len(ev["packet_sha256"]) == 64 for ev in audit_lines)
        )

        passed = (
            benign_upstream_exact
            and all(r["exact_upstream_reply"] for r in benign_results)
            and all(r["fail_closed_denied"] for r in exploit_results)
            and upstream_exploit_bytes == 0
            and upstream_exploit_packets == 0
            and audit_ok
        )
        return {
            "protocol": protocol,
            "proxy_listen_port": px_port,
            "upstream_port": up_port,
            "benign_passed": benign_upstream_exact and all(r["exact_upstream_reply"] for r in benign_results),
            "benign_bytes_forwarded": benign_bytes_expected,
            "benign_results": benign_results,
            "exploits_all_blocked": all(r["fail_closed_denied"] for r in exploit_results),
            "exploit_results": exploit_results,
            "upstream_exploit_packets": upstream_exploit_packets,
            "upstream_exploit_bytes": upstream_exploit_bytes,
            "audit_log_entries": len(audit_lines),
            "audit_log_verified": audit_ok,
            "passed": passed,
        }
    finally:
        if proxy_srv is not None:
            proxy_srv.stop()
        upstream.stop()


def verify_live_interposer_proxies() -> Dict[str, Any]:
    """Run live end-to-end loopback TCP verification across all 5 protocols + mutation control."""
    vectors_by_proto = _build_protocol_verification_vectors()
    protocol_results: Dict[str, Dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="janus_proxy_audit_") as tmpdir:
        tmp = Path(tmpdir)
        for proto in SUPPORTED_PROXY_PROTOCOLS:
            audit_file = tmp / f"{proto}.jsonl"
            protocol_results[proto] = _verify_single_live_protocol(
                proto,
                vectors_by_proto[proto],
                audit_file,
                allow_all_bug=False,
            )

        # Stdio NDJSON smoke check
        stdio_sample = run_stdio_interposer(
            "printer_ps_pcl",
            [
                json.dumps({"payload_hex": vectors_by_proto["printer_ps_pcl"]["benign"][0][1].hex()}),
                json.dumps({"payload_hex": vectors_by_proto["printer_ps_pcl"]["exploits"][0][1].hex()}),
            ],
        )
        stdio_ok = (
            len(stdio_sample) == 2
            and stdio_sample[0]["allowed"] is True
            and stdio_sample[1]["allowed"] is False
            and stdio_sample[1]["rule_id"] == "PRINTER_PS_DANGEROUS_OPERATOR"
        )

        # Fail-open mutation control: allow_all_bug=True MUST be caught immediately by verifier!
        mut_audit = tmp / "mutation_fail_open.jsonl"
        mut_res = _verify_single_live_protocol(
            "scada_modbus",
            vectors_by_proto["scada_modbus"],
            mut_audit,
            allow_all_bug=True,
        )
        mutation_control_catches_fail_open = (
            mut_res["passed"] is False
            and mut_res["upstream_exploit_bytes"] > 0
            and mut_res["upstream_exploit_packets"] == len(vectors_by_proto["scada_modbus"]["exploits"])
        )

    all_protocols_passed = all(res["passed"] for res in protocol_results.values())
    total_exploit_bytes_leaked = sum(res["upstream_exploit_bytes"] for res in protocol_results.values())
    total_exploits_blocked = sum(
        sum(1 for er in res["exploit_results"] if er["fail_closed_denied"])
        for res in protocol_results.values()
    )
    total_benign_forwarded = sum(
        sum(1 for br in res["benign_results"] if br["exact_upstream_reply"])
        for res in protocol_results.values()
    )

    return {
        "protocols_verified": len(protocol_results),
        "all_protocols_passed": all_protocols_passed,
        "total_benign_forwarded": total_benign_forwarded,
        "total_exploits_blocked": total_exploits_blocked,
        "total_upstream_exploit_bytes_leaked": total_exploit_bytes_leaked,
        "stdio_ndjson_verified": stdio_ok,
        "mutation_control_catches_fail_open": mutation_control_catches_fail_open,
        "mutation_control_detail": {
            "protocol": "scada_modbus",
            "allow_all_bug": True,
            "verifier_passed": mut_res["passed"],
            "leaked_exploit_packets": mut_res["upstream_exploit_packets"],
            "leaked_exploit_bytes": mut_res["upstream_exploit_bytes"],
        },
        "protocols": protocol_results,
        "passed": (
            all_protocols_passed
            and total_exploit_bytes_leaked == 0
            and stdio_ok
            and mutation_control_catches_fail_open
        ),
    }


# ============================================================================
# Unified Pass 27 Entrypoint & Self-Test
# ============================================================================


def verify_parser_fuzzer_and_host_proxies() -> Dict[str, Any]:
    """Run both Pass 27 verification suites and return a unified JSON-serializable report."""
    t0 = time.perf_counter()
    fuzz_report = run_parser_security_fuzz_campaign()
    proxy_report = verify_live_interposer_proxies()
    all_passed = bool(fuzz_report["passed"]) and bool(proxy_report["passed"])
    return {
        "module": "janus_aot.parser_fuzzer_and_host_proxies",
        "pass": 27,
        "rosetta_free": True,
        "all_passed": all_passed,
        "total_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "part1_parser_fuzzer": fuzz_report,
        "part2_host_interposer_proxies": proxy_report,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(argv) if argv is not None else sys.argv[1:]
    if len(args) >= 5 and args[0] == "--serve":
        proto = args[1]
        listen_host, listen_port_s = args[2].rsplit(":", 1)
        up_host, up_port_s = args[3].rsplit(":", 1)
        audit_path = args[4] if args[4] != "-" else None
        serve_interposer_proxy(
            proto,
            listen_host,
            int(listen_port_s),
            up_host,
            int(up_port_s),
            audit_log_path=audit_path,
            start_background=False,
        )
        return 0
    if len(args) >= 2 and args[0] == "--stdio":
        proto = args[1]
        audit_path = args[2] if len(args) >= 3 and args[2] != "-" else None
        results = run_stdio_interposer(proto, sys.stdin, audit_log_path=audit_path)
        for item in results:
            print(json.dumps(item, sort_keys=True))
        return 0

    report = verify_parser_fuzzer_and_host_proxies()
    print(json.dumps(report, indent=2, sort_keys=False))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
