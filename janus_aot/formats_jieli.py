"""Clean-room Zhuhai JieLi AC7911B / AC791N / Pi32v2 container and raw flash parser (T003).

Supports:
  1. Clean-room unencrypted .fwsc container headers (magic b"FWSC", directory entries,
     and CRC16-XMODEM integrity checks; rejects encrypted/scrambled blocks fail-closed).
  2. Detection of 48-byte-block weaved .fwsc identity prefixes (sentinel 0x7D at byte 47
     across >= 20 blocks): extracts the plain ASCII model tag and fails closed if the
     inner directory header is vendor-scrambled (strictly zero decryption keys).
  3. Clean-room JieLi raw SPI-flash boot sector headers (magic b"JLBT" or open bootloader
     signature b"AC79BLID" at offset 0x40).

Apache-2.0 clean-room implementation: zero vendor decryption keys, zero uboot.boot,
zero cfg_tool.bin, zero eq_cfg_hw.bin, and zero empty32.fwsc bytes.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import List, Tuple

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    LoadedDriver,
    SectionInfo,
)

EM_PI32V2 = 0xF1  # 241
FWSC_CLEAN_MAGIC = b"FWSC"
JLBT_RAW_MAGIC = b"JLBT"
AC79_BLID_MAGIC = b"AC79BLID"
_WEAVE_BLOCK = 48
_WEAVE_KEEP = 47
_WEAVE_MIN_PREFIX = 20
_WEAVE_SENTINEL = 0x7D


class JieLiFormatError(ValueError):
    """Fail-closed exception raised on malformed, truncated, or encrypted JieLi containers."""


@dataclass(frozen=True)
class JieLiContainerEntry:
    name: str
    offset: int
    size: int
    load_va: int
    crc16: int
    flags: int


def crc16_xmodem(data: bytes, init: int = 0x0000) -> int:
    """Standard CRC-16/XMODEM (polynomial 0x1021) for clean-room header checks."""
    crc = init & 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def looks_like_weaved_fwsc(raw: bytes) -> bool:
    """Return True if raw carries a 48-byte-block weaved .fwsc identity prefix."""
    if len(raw) < (_WEAVE_MIN_PREFIX + 1) * _WEAVE_BLOCK:
        return False
    sentinel_hits = 0
    for blk in range(_WEAVE_MIN_PREFIX):
        m = raw[blk * _WEAVE_BLOCK + _WEAVE_KEEP]
        if m == _WEAVE_SENTINEL:
            sentinel_hits += 1
        else:
            dec = (m - blk - 1) & 0xFF
            if not (0x20 <= dec <= 0x7E):
                return False
    return sentinel_hits >= 4


def inspect_weaved_fwsc_identity(raw: bytes) -> Tuple[str, int, bytes]:
    """Extract plain ASCII identity tag from a weaved .fwsc prefix without vendor keys."""
    if not looks_like_weaved_fwsc(raw):
        raise JieLiFormatError("Not a weaved .fwsc package")
    prefix = 0
    while prefix < _WEAVE_MIN_PREFIX or (
        (prefix + 1) * _WEAVE_BLOCK <= len(raw)
        and raw[prefix * _WEAVE_BLOCK + _WEAVE_KEEP] == _WEAVE_SENTINEL
    ):
        prefix += 1
        if prefix * _WEAVE_BLOCK > len(raw):
            raise JieLiFormatError("Truncated weaved .fwsc identity prefix")
    ident_bytes = bytearray()
    for idx in range(prefix):
        marker = raw[idx * _WEAVE_BLOCK + _WEAVE_KEEP]
        if marker == _WEAVE_SENTINEL:
            break
        ident_bytes.append((marker - idx - 1) & 0xFF)
    inner = (
        b"".join(raw[i * _WEAVE_BLOCK : i * _WEAVE_BLOCK + _WEAVE_KEEP] for i in range(prefix))
        + raw[prefix * _WEAVE_BLOCK :]
    )
    return ident_bytes.decode("ascii", errors="replace"), prefix, inner


def build_clean_fwsc_container(
    code_bytes: bytes,
    entry_va: int = 0x00010000,
    load_va: int = 0x00010000,
    section_name: str = ".text",
) -> bytes:
    """Construct an unencrypted clean-room FWSC container fixture (zero vendor bytes)."""
    hdr_body = struct.pack("<4sHHIH", FWSC_CLEAN_MAGIC, 1, 0x0000, entry_va, 1)
    hdr_crc = crc16_xmodem(hdr_body)
    code_off = 16 + 32
    pay_crc = crc16_xmodem(code_bytes)
    dirent = struct.pack(
        "<16sIIIHH",
        section_name.encode("ascii")[:16].ljust(16, b"\x00"),
        code_off,
        len(code_bytes),
        load_va,
        pay_crc,
        0x0002,
    )
    return hdr_body + struct.pack("<H", hdr_crc) + dirent + code_bytes


def build_clean_jieli_raw_flash(
    code_bytes: bytes,
    base_va: int = 0x00010000,
    entry_va: int = 0x00010000,
) -> bytes:
    """Construct an unencrypted clean-room JLBT raw SPI-flash boot image fixture."""
    body_crc = crc16_xmodem(code_bytes)
    hdr = struct.pack("<4sHIIIH", JLBT_RAW_MAGIC, 0x0000, base_va, entry_va, len(code_bytes), body_crc)
    return hdr + code_bytes


def parse_jieli_fwsc(
    raw: bytes,
    name: str = "jieli_package.fwsc",
    source_path: str = "<memory>",
) -> LoadedDriver:
    """Parse an unencrypted clean-room .fwsc container into a LoadedDriver; reject encrypted blobs."""
    payload = raw
    ident_note = ""
    if raw[:4] != FWSC_CLEAN_MAGIC and looks_like_weaved_fwsc(raw):
        ident, _, unweaved = inspect_weaved_fwsc_identity(raw)
        ident_note = ident
        if unweaved[:4] != FWSC_CLEAN_MAGIC:
            raise JieLiFormatError(
                f"Scrambled/encrypted .fwsc inner directory (identity={ident!r}) rejected fail-closed "
                "(zero vendor decryption keys permitted)"
            )
        payload = unweaved

    if len(payload) < 16 or payload[:4] != FWSC_CLEAN_MAGIC:
        raise JieLiFormatError("Missing clean-room FWSC header magic")

    version, flags, entry_va, entry_count, hdr_crc = struct.unpack_from("<HHIHH", payload, 4)
    if version not in (1, 2):
        raise JieLiFormatError(f"Unsupported FWSC version {version}")
    if flags & 0x0001:
        raise JieLiFormatError("Encrypted/scrambled FWSC container rejected fail-closed")
    if crc16_xmodem(payload[:14]) != hdr_crc:
        raise JieLiFormatError("FWSC header CRC16 mismatch")

    dir_end = 16 + entry_count * 32
    if entry_count == 0 or len(payload) < dir_end:
        raise JieLiFormatError("Truncated FWSC directory table")

    secs: List[SectionInfo] = []
    segs: List[Tuple[int, bytes]] = []
    min_va = 0xFFFFFFFF
    max_va = 0

    for idx in range(entry_count):
        raw_name, off, size, load_va, pay_crc, sflags = struct.unpack_from(
            "<16sIIIHH", payload, 16 + idx * 32
        )
        if sflags & 0x0001:
            raise JieLiFormatError(f"Encrypted FWSC section #{idx} rejected fail-closed")
        if size == 0 or off < dir_end or off + size > len(payload):
            raise JieLiFormatError(f"FWSC section #{idx} bounds invalid")
        chunk = payload[off : off + size]
        if crc16_xmodem(chunk) != pay_crc:
            raise JieLiFormatError(f"FWSC section #{idx} payload CRC16 mismatch")
        sname = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace") or f".sec{idx}"
        chars = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if (sflags & 0x0002) else 0)
        secs.append(
            SectionInfo(
                name=sname,
                vaddr=load_va,
                vsize=size,
                raw_size=size,
                characteristics=chars,
            )
        )
        segs.append((load_va, chunk))
        min_va = min(min_va, load_va)
        max_va = max(max_va, load_va + size)

    image = bytearray(max_va - min_va)
    for lva, chunk in segs:
        image[lva - min_va : lva - min_va + len(chunk)] = chunk

    exports = {"entry": entry_va}
    return LoadedDriver(
        name=name,
        source_path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="JIELI_FWSC",
        arch="pi32v2",
        image_base=min_va,
        entry_va=entry_va,
        image=image,
        sections=secs,
        exports=exports,
        ddb_name=ident_note or None,
    )


def parse_jieli_raw_flash(
    raw: bytes,
    name: str = "jieli_raw_flash.bin",
    source_path: str = "<memory>",
    base_va: int = 0x00010000,
) -> LoadedDriver:
    """Parse an unencrypted JieLi raw SPI-flash boot image (JLBT or AC79BLID @ 0x40)."""
    if len(raw) >= 20 and raw[:4] == JLBT_RAW_MAGIC:
        flags, hdr_base, entry_va, code_size, body_crc = struct.unpack_from("<HIIIH", raw, 4)
        if flags & 0x0001:
            raise JieLiFormatError("Scrambled JLBT raw flash image rejected fail-closed")
        if code_size == 0 or 20 + code_size > len(raw):
            raise JieLiFormatError("JLBT raw flash code slice out of bounds")
        code = raw[20 : 20 + code_size]
        if crc16_xmodem(code) != body_crc:
            raise JieLiFormatError("JLBT raw flash CRC16 mismatch")
        sec = SectionInfo(
            name=".boot_text",
            vaddr=hdr_base,
            vsize=code_size,
            raw_size=code_size,
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
        return LoadedDriver(
            name=name,
            source_path=source_path,
            sha256=hashlib.sha256(raw).hexdigest(),
            raw_size=len(raw),
            fmt="JIELI_RAW_FLASH",
            arch="pi32v2",
            image_base=hdr_base,
            entry_va=entry_va,
            image=bytearray(code),
            sections=[sec],
            exports={"entry": entry_va},
        )

    if len(raw) >= 0x60 and raw[0x40:0x48] == AC79_BLID_MAGIC:
        board = raw[0x48:0x50].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sec = SectionInfo(
            name=".boot_entry",
            vaddr=base_va,
            vsize=len(raw),
            raw_size=len(raw),
            characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        )
        return LoadedDriver(
            name=name,
            source_path=source_path,
            sha256=hashlib.sha256(raw).hexdigest(),
            raw_size=len(raw),
            fmt="JIELI_RAW_FLASH",
            arch="pi32v2",
            image_base=base_va,
            entry_va=base_va,
            image=bytearray(raw),
            sections=[sec],
            exports={"boot_entry": base_va, "boot_normal": base_va + 0x70},
            ddb_name=board or "ac79",
        )

    raise JieLiFormatError("Unrecognized JieLi raw flash header")
