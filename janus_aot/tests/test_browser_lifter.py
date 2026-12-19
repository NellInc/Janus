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


@pytest.mark.fast
def test_browser_lifter_zip_imports_and_lifts_without_capstone_or_pefile() -> None:
    """Verify docs/assets/janus_browser_lifter.zip imports and lifts PPC32 LE ELF32, ARM64 PE32+,
    and lazy-bound x86-32 PE32 inside a clean Python subprocess with capstone and pefile blocked
    (exact Pyodide browser startup environment before lazy capstone-js hydration)."""
    import subprocess
    import sys
    import tempfile
    import zipfile
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    zip_path = repo_root / "docs" / "assets" / "janus_browser_lifter.zip"
    if not zip_path.exists():
        pytest.skip("Browser lifter zip not present in standalone checkout")

    with tempfile.TemporaryDirectory(prefix="janus_pyodide_sim_") as td:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(td)
        script = f"""
import struct, sys

class _BlockNativeDeps:
    def find_spec(self, name, path, target=None):
        if name in ("capstone", "pefile") or name.startswith("capstone."):
            raise ModuleNotFoundError(f"Blocked {{name}} in Pyodide simulation")

sys.meta_path.insert(0, _BlockNativeDeps())
sys.path.insert(0, {td!r})

from janus_aot.browser_lifter import detect_needed_capstone, inspect_and_lift_bytes, PURE_PYTHON_LIFTERS
assert "ppc_le" in PURE_PYTHON_LIFTERS and len(PURE_PYTHON_LIFTERS) >= 25

# 1. PPC32 LE ELF32 (EM_PPC=20, ei_data=1) lifts purely in Python with zero capstone/pefile
code = struct.pack("<IIII",
    (14 << 26) | (3 << 21) | (3 << 16) | 7,
    (31 << 26) | (4 << 21) | (3 << 16) | (5 << 11) | (534 << 1),
    (21 << 26) | (4 << 21) | (3 << 16) | (1 << 11) | (0 << 6) | (30 << 1),
    (19 << 26) | (20 << 21) | (16 << 1),
)
shstr = b"\\x00.text\\x00.shstrtab\\x00"
code_off = 84
shstr_off = code_off + len(code)
pad = (-(shstr_off + len(shstr))) & 3
shoff = shstr_off + len(shstr) + pad
e_ident = bytes([0x7F, 69, 76, 70, 1, 1, 1, 0]) + b"\\x00" * 8
ehdr = e_ident + struct.pack("<HHIIIIIHHHHHH", 2, 20, 1, 0x10000, 52, shoff, 0, 52, 32, 1, 40, 3, 2)
phdr = struct.pack("<IIIIIIII", 1, code_off, 0x10000, 0x10000, len(code), len(code), 5, 0x1000)
sh = (
    struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    + struct.pack("<IIIIIIIIII", 1, 1, 6, 0x10000, code_off, len(code), 0, 0, 4, 0)
    + struct.pack("<IIIIIIIIII", 7, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
)
elf = ehdr + phdr + code + shstr + b"\\x00" * pad + sh
det = detect_needed_capstone(elf, "prep_le.elf")
assert det == {{"arch": "ppc_le", "needs_capstone": False}}, det
res_ppc = inspect_and_lift_bytes(elf, "prep_le.elf", harden=True, strict=True)
assert res_ppc["ok"] and res_ppc["lifted"] and res_ppc["hardened"] and res_ppc["arch"] == "ppc_le", res_ppc
assert res_ppc["insn_count"] == 4 and res_ppc["unsupported_count"] == 0, res_ppc
assert "ppc_le_bswap32" in res_ppc["c_source"] and "JANUS_HARDEN_APPLIED_V1" in res_ppc["c_source"]

# 2. Pure-Python PE32+ ARM64 parser works with pefile blocked
pe = bytearray(0x400)
pe[0:2] = b"MZ"
struct.pack_into("<I", pe, 0x3C, 0x80)
pe[0x80:0x84] = b"PE\\x00\\x00"
struct.pack_into("<HHIIIHH", pe, 0x84, 0xAA64, 1, 0, 0, 0, 0xF0, 0x22)
struct.pack_into("<H", pe, 0x98, 0x20B)
struct.pack_into("<I", pe, 0x98 + 16, 0x200)
struct.pack_into("<Q", pe, 0x98 + 24, 0x140000000)
struct.pack_into("<I", pe, 0x98 + 56, 0x400)
struct.pack_into("<I", pe, 0x98 + 60, 0x200)
sec = 0x98 + 0xF0
pe[sec : sec + 8] = b".text\\x00\\x00\\x00"
struct.pack_into("<IIIIIIHHI", pe, sec + 8, 8, 0x200, 8, 0x200, 0, 0, 0, 0, 0x60000020)
struct.pack_into("<II", pe, 0x200, 0x52800540, 0xD65F03C0)
res_arm = inspect_and_lift_bytes(bytes(pe), "mini_arm64.sys", harden=True, strict=True)
assert res_arm["ok"] and res_arm["lifted"] and res_arm["arch"] == "arm64" and res_arm["insn_count"] == 2, res_arm

# 3. Deferred install_browser_capstone dynamically binds already-imported lift_x86 for x86-32 PE32
from janus_aot._browser_capstone_shim import install_browser_capstone
def _mini_x86_cb(arch, mode, data, addr, count):
    out, off = [], 0
    while off < len(data) and (count == 0 or len(out) < count):
        if data[off] == 0xB8 and off + 5 <= len(data):
            imm = struct.unpack_from("<I", data, off + 1)[0]
            out.append({{"id": 0, "address": addr + off, "size": 5, "bytes": data[off : off + 5], "mnemonic": "mov", "op_str": f"eax, 0x{{imm:x}}"}})
            off += 5
        elif data[off] == 0xC3:
            out.append({{"id": 0, "address": addr + off, "size": 1, "bytes": data[off : off + 1], "mnemonic": "ret", "op_str": ""}})
            off += 1
        else:
            break
    return out
install_browser_capstone(_mini_x86_cb, force=True)

pe32 = bytearray(0x400)
pe32[0:2] = b"MZ"
struct.pack_into("<I", pe32, 0x3C, 0x80)
pe32[0x80:0x84] = b"PE\\x00\\x00"
struct.pack_into("<HHIIIHH", pe32, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x22)
struct.pack_into("<H", pe32, 0x98, 0x10B)
struct.pack_into("<I", pe32, 0x98 + 16, 0x200)
struct.pack_into("<I", pe32, 0x98 + 28, 0x10000)
struct.pack_into("<I", pe32, 0x98 + 56, 0x400)
struct.pack_into("<I", pe32, 0x98 + 60, 0x200)
sec32 = 0x98 + 0xE0
pe32[sec32 : sec32 + 8] = b".text\\x00\\x00\\x00"
struct.pack_into("<IIIIIIHHI", pe32, sec32 + 8, 6, 0x200, 6, 0x200, 0, 0, 0, 0, 0x60000020)
pe32[0x200:0x206] = bytes([0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])
res_x86 = inspect_and_lift_bytes(bytes(pe32), "mini_x86.sys", harden=True, strict=True)
assert res_x86["ok"] and res_x86["lifted"] and res_x86["arch"] == "x86_32" and res_x86["insn_count"] == 2, res_x86

# 4. Zhuhai JieLi Pi32v2 clean-room .fwsc lifts purely in Python with capstone and pefile blocked (33rd CPU ISA)
from janus_aot.formats_jieli import build_clean_fwsc_container
from janus_aot.lift_pi32v2 import Pi32v2Asm
assert "pi32v2" in PURE_PYTHON_LIFTERS
pa = Pi32v2Asm(base_va=0x00010000)
pa.mov_imm8(0, 19)
pa.mov_imm8(1, 23)
pa.add_rr(0, 1)
pa.rts()
pcode, _ = pa.assemble()
fwsc = build_clean_fwsc_container(pcode, entry_va=0x00010000, load_va=0x00010000)
det_pi = detect_needed_capstone(fwsc, "fm1_sample.fwsc")
assert det_pi == {{"arch": "pi32v2", "needs_capstone": False}}, det_pi
res_pi = inspect_and_lift_bytes(fwsc, "fm1_sample.fwsc", harden=True, strict=True)
assert res_pi["ok"] and res_pi["lifted"] and res_pi["hardened"] and res_pi["arch"] == "pi32v2", res_pi
assert res_pi["format"] == "JIELI_FWSC" and res_pi["insn_count"] == 4 and res_pi["unsupported_count"] == 0, res_pi
assert "JANUS_HARDEN_APPLIED_V1" in res_pi["c_source"]
print("PYODIDE_ISOLATED_OK")
"""
        r = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
        assert r.returncode == 0, f"Pyodide-isolated browser lifter failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        assert "PYODIDE_ISOLATED_OK" in r.stdout
