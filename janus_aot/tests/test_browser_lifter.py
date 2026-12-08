"""Tests for the zero-dependency pure-Python browser lifter (`janus_aot.browser_lifter`)."""
from __future__ import annotations

import struct

import pytest

from janus_aot.browser_lifter import PURE_PYTHON_LIFTERS, inspect_and_lift_bytes
from janus_aot.lift_pdp11 import build_unix_v7_pdp11_ne2000_aout
from janus_aot.lift_wireless_mcu_isas import build_sample_avr_fw
from janus_aot.universal_hardening_and_raw_flash import encode_intel_hex, encode_motorola_srec


@pytest.mark.fast
def test_browser_lifter_pure_python_formats() -> None:
    assert "arm64" in PURE_PYTHON_LIFTERS
    assert "riscv64" in PURE_PYTHON_LIFTERS
    assert "pdp11" in PURE_PYTHON_LIFTERS
    assert "avr" in PURE_PYTHON_LIFTERS
    assert len(PURE_PYTHON_LIFTERS) >= 24

    # 1. 1975 Unix V7 PDP-11 a.out
    pdp = inspect_and_lift_bytes(build_unix_v7_pdp11_ne2000_aout(), "v7.aout", harden=True, strict=True)
    assert pdp["ok"] is True and pdp["lifted"] is True and pdp["hardened"] is True
    assert pdp["arch"] == "pdp11" and pdp["unsupported_count"] == 0
    assert "JANUS_HARDEN_APPLIED_V1" in pdp["c_source"]

    # 2. Intel HEX & Motorola S-Record AVR firmware
    avr_bin = build_sample_avr_fw()
    for fname, raw, fmt in [
        ("fw.hex", encode_intel_hex(0x0000, avr_bin), "INTEL_HEX"),
        ("fw.srec", encode_motorola_srec(0x0000, avr_bin), "MOTOROLA_SREC"),
    ]:
        data = raw.encode("ascii") if isinstance(raw, str) else raw
        res = inspect_and_lift_bytes(data, fname, harden=True, strict=False)
        assert res["ok"] is True and res["format"] == fmt and res["lifted"] is True
        assert "JANUS_HARDEN_APPLIED_V1" in res["c_source"]

    # 3. Pure-Python PE32+ ARM64 parser path (minimal valid PE32+ header + 2 ARM64 insns: mov w0, #42; ret)
    pe = bytearray(0x400)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0xAA64, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x98, 0x20B)  # PE32+
    struct.pack_into("<I", pe, 0x98 + 16, 0x200)  # AddressOfEntryPoint
    struct.pack_into("<Q", pe, 0x98 + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", pe, 0x98 + 56, 0x400)  # SizeOfImage
    struct.pack_into("<I", pe, 0x98 + 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", pe, 0x98 + 108, 0)  # NumberOfRvaAndSizes
    sec_off = 0x98 + 0xF0
    pe[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", pe, sec_off + 8, 8, 0x200, 8, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<II", pe, 0x200, 0x52800540, 0xD65F03C0)  # mov w0, #42; ret

    from janus_aot.formats import _load_pe_pure_python
    drv_pe = _load_pe_pure_python(bytes(pe), "mini_arm64.sys", "<mem>", "0" * 64)
    assert drv_pe.arch == "arm64" and drv_pe.fmt == "PE32+" and drv_pe.entry_va == 0x140000200
    pe_res = inspect_and_lift_bytes(bytes(pe), "mini_arm64.sys", harden=True, strict=True)
    assert pe_res["ok"] is True and pe_res["lifted"] is True and pe_res["insn_count"] == 2
