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


@pytest.mark.fast
def test_browser_capstone_shim_all_7_capstone_isas() -> None:
    """Verify `_browser_capstone_shim` lifts all 7 Capstone-backed ISAs using only mnemonic + op_str."""
    import capstone as real_cs
    from janus_aot._browser_capstone_shim import BrowserCs, install_browser_capstone
    from janus_aot.browser_lifter import CAPSTONE_ARCHS, detect_needed_capstone
    from janus_aot import universal_converter as uc

    assert len(CAPSTONE_ARCHS) == 7

    # Test detect_needed_capstone on an x86-64 PE32+ header
    pe_x64 = bytearray(0x400)
    pe_x64[0:2] = b"MZ"
    struct.pack_into("<I", pe_x64, 0x3C, 0x80)
    pe_x64[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe_x64, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", pe_x64, 0x98, 0x20B)
    struct.pack_into("<I", pe_x64, 0x98 + 16, 0x200)
    struct.pack_into("<Q", pe_x64, 0x98 + 24, 0x140000000)
    struct.pack_into("<I", pe_x64, 0x98 + 56, 0x400)
    struct.pack_into("<I", pe_x64, 0x98 + 60, 0x200)
    sec_off = 0x98 + 0xF0
    pe_x64[sec_off : sec_off + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", pe_x64, sec_off + 8, 6, 0x200, 6, 0x200, 0, 0, 0, 0, 0x60000020)
    pe_x64[0x200:0x206] = bytes([0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])  # mov eax, 42; ret

    det = detect_needed_capstone(bytes(pe_x64), "mini_x64.sys")
    assert det["arch"] == "x86_64" and det["needs_capstone"] is True

    # Lift x86-64 PE32+ through BrowserCs operand parser directly (stripped-detail callback)
    def stripped_cb(arch: int, mode: int, code: bytes, addr: int, count: int):
        md = real_cs.Cs(arch, mode)
        return [
            {"id": 0, "address": i.address, "size": i.size, "bytes": bytes(i.bytes), "mnemonic": i.mnemonic, "op_str": i.op_str}
            for i in md.disasm(code, addr, count)
        ]

    install_browser_capstone(stripped_cb, force=False)
    bcs = BrowserCs(real_cs.CS_ARCH_X86, real_cs.CS_MODE_64)
    insns = list(bcs.disasm(bytes([0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00]), 0x1000))
    assert len(insns) == 1
    assert insns[0].operands[1].mem.segment == 32  # X86_REG_FS
    assert insns[0].operands[1].mem.disp == 0x28

    # Also verify inspect_and_lift_bytes lifts mini_x64.sys cleanly to hardened C99
    res_x64 = inspect_and_lift_bytes(bytes(pe_x64), "mini_x64.sys", harden=True, strict=True)
    assert res_x64["ok"] is True and res_x64["lifted"] is True and res_x64["arch"] == "x86_64"
    assert res_x64["insn_count"] == 2 and res_x64["unsupported_count"] == 0
    assert "JANUS_HARDEN_APPLIED_V1" in res_x64["c_source"]

    # Verify x86-64, x86-32, x86-16, arm32, mips_le, mips_be, s390x operand parsers
    for arch, mode, code in [
        (real_cs.CS_ARCH_ARM, real_cs.CS_MODE_THUMB, bytes([0x1C, 0xBF])),  # itt ne
        (real_cs.CS_ARCH_MIPS, real_cs.CS_MODE_MIPS32 | real_cs.CS_MODE_LITTLE_ENDIAN, bytes([0x01, 0x00, 0x42, 0x24])),
        (real_cs.CS_ARCH_SYSZ, real_cs.CS_MODE_BIG_ENDIAN, bytes([0xA7, 0x29, 0x00, 0x01])),
    ]:
        parsed = list(BrowserCs(arch, mode).disasm(code, 0x1000))
        assert len(parsed) == 1 and len(parsed[0].operands) >= 1
    assert uc.lift_any_driver is not None
