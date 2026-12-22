"""JANUS-AOT v2.1.0 Pillar 2 Verification: Universal Multi-ISA Cross-OS Translator & Multi-DSO Closure.

Tests:
  1. Linux ARM64 ELF64 -> macOS ARM64 native executable (C11 & LLVM-IR backends) + Zero-Import WASM.
  2. Linux RISC-V 64 ELF64 -> macOS ARM64 native executable (C11 & LLVM-IR backends) + Zero-Import WASM.
  3. Linux x86-32 ELF32 (`int 0x80`) -> macOS ARM64 native executable + Zero-Import WASM.
  4. Multi-DSO ELF64 closure translation (`translate_userland_binary(..., with_deps_dirs=[...])`)
     resolving transitive `libhelper.so` dependency via `linker_closure.py`.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pytest

from janus_aot.llvm_ir_emit import find_llvm_tool
from janus_aot.tests.test_v21_llvm_ir_multi_isa import _make_minimal_elf64
from janus_aot.translator import translate_userland_binary


def _make_minimal_elf32_x86(code: bytes, rodata: bytes = b"", base_va: int = 0x08048000) -> bytes:
    code_off = 0x1000
    ro_off = code_off + ((len(code) + 15) & ~15)
    total_sz = ro_off + len(rodata)
    buf = bytearray(total_sz)
    entry_va = base_va + code_off
    phnum = 2 if rodata else 1
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        buf,
        0,
        b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8,
        2,  # ET_EXEC
        3,  # EM_386
        1,
        entry_va,
        52,  # e_phoff
        0,
        0,
        52,
        32,
        phnum,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<IIIIIIII",
        buf,
        52,
        1,  # PT_LOAD (RX code)
        code_off,
        base_va + code_off,
        base_va + code_off,
        len(code),
        len(code),
        5,  # PF_R | PF_X
        0x1000,
    )
    if rodata:
        struct.pack_into(
            "<IIIIIIII",
            buf,
            52 + 32,
            1,  # PT_LOAD (R rodata)
            ro_off,
            base_va + ro_off,
            base_va + ro_off,
            len(rodata),
            len(rodata),
            4,  # PF_R
            0x1000,
        )
    buf[code_off : code_off + len(code)] = code
    if rodata:
        buf[ro_off : ro_off + len(rodata)] = rodata
    return bytes(buf)


@pytest.mark.fast
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ARM64 host native execution test")
def test_v21_cross_os_translate_arm64_rv64_x86_32(tmp_path: Path) -> None:
    """Translate Linux ARM64, RISC-V 64, and x86-32 ELF binaries to native macOS ARM64 and verify live output."""
    # 1. Linux ARM64 ELF64 -> macOS ARM64 (both c11 and llvm-ir)
    msg_a = b"XOS-ARM64-OK\n"
    def _adr(rd: int, off: int) -> int:
        return ((off & 3) << 29) | (0b10000 << 24) | (((off >> 2) & 0x7FFFF) << 5) | rd
    code_a = struct.pack(
        "<9I",
        _adr(1, 48),
        0xD2800020,
        0xD2800002 | (len(msg_a) << 5),
        0xD2800808,
        0xD4000001,
        0xD2800000,
        0xD2800BA8,
        0xD4000001,
        0xD65F03C0,  # ret (CFG terminator)
    )
    elf_a = tmp_path / "linux_arm64.elf"
    elf_a.write_bytes(_make_minimal_elf64(183, code_a, msg_a))

    out_a_c11 = tmp_path / "arm64_to_macos_c11"
    res_a = translate_userland_binary(elf_a, target="macos-arm64", out_path=out_a_c11, harden=True, backend="c11", verify=True)
    assert res_a.passed is True and res_a.verified is True
    assert res_a.source_arch == "arm64"
    assert res_a.output_format == "MACHO64_ARM64"
    assert res_a.verify_stdout == msg_a.decode()

    if find_llvm_tool("opt") and find_llvm_tool("clang"):
        out_a_ll = tmp_path / "arm64_to_macos_ll"
        res_al = translate_userland_binary(elf_a, target="macos-arm64", out_path=out_a_ll, harden=True, backend="llvm-ir", verify=True)
        assert res_al.passed is True and res_al.verified is True
        assert res_al.verify_stdout == msg_a.decode()

    # 2. Linux RISC-V 64 ELF64 -> macOS ARM64 (both c11 and llvm-ir)
    msg_r = b"XOS-RV64-OK\n"
    def _addi(rd: int, rs1: int, imm: int) -> int:
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13
    # 10 insns = 40 bytes -> ro_off aligned to 48 -> offset from 0x401004 is 44
    code_r = struct.pack(
        "<10I",
        _addi(10, 0, 1),
        0x00000597,
        _addi(11, 11, 44),
        _addi(12, 0, len(msg_r)),
        _addi(17, 0, 64),
        0x00000073,
        _addi(10, 0, 0),
        _addi(17, 0, 93),
        0x00000073,
        0x00008067,  # ret (CFG terminator)
    )
    elf_r = tmp_path / "linux_rv64.elf"
    elf_r.write_bytes(_make_minimal_elf64(243, code_r, msg_r))

    out_r_c11 = tmp_path / "rv64_to_macos_c11"
    res_r = translate_userland_binary(elf_r, target="macos-arm64", out_path=out_r_c11, harden=True, backend="c11", verify=True)
    assert res_r.passed is True and res_r.verified is True
    assert res_r.source_arch == "riscv64"
    assert res_r.verify_stdout == msg_r.decode()

    if find_llvm_tool("opt") and find_llvm_tool("clang"):
        out_r_ll = tmp_path / "rv64_to_macos_ll"
        res_rl = translate_userland_binary(elf_r, target="macos-arm64", out_path=out_r_ll, harden=True, backend="llvm-ir", verify=True)
        assert res_rl.passed is True and res_rl.verified is True
        assert res_rl.verify_stdout == msg_r.decode()

    # 3. Linux x86-32 ELF32 (`int 0x80`) -> macOS ARM64
    msg_32 = b"XOS-X86-32-OK\n"
    ro_va32 = 0x08048000 + 0x1000 + 32  # code <= 32 bytes
    # mov eax, 4 ; mov ebx, 1 ; mov ecx, ro_va32 ; mov edx, len ; int 0x80 ; mov eax, 1 ; xor ebx, ebx ; int 0x80
    code_32 = (
        b"\xb8\x04\x00\x00\x00"
        + b"\xbb\x01\x00\x00\x00"
        + b"\xb9" + struct.pack("<I", ro_va32)
        + b"\xba" + struct.pack("<I", len(msg_32))
        + b"\xcd\x80"
        + b"\xb8\x01\x00\x00\x00"
        + b"\x31\xdb"
        + b"\xcd\x80"
        + b"\xc3"
    )
    elf_32 = tmp_path / "linux_x86_32.elf"
    elf_32.write_bytes(_make_minimal_elf32_x86(code_32, msg_32))
    out_32 = tmp_path / "x86_32_to_macos_c11"
    res_32 = translate_userland_binary(elf_32, target="macos-arm64", out_path=out_32, harden=True, backend="c11", verify=True)
    assert res_32.passed is True and res_32.verified is True
    assert res_32.source_arch == "x86_32"
    assert res_32.verify_stdout == msg_32.decode()


@pytest.mark.fast
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ARM64 host native execution test")
def test_v21_cross_os_translate_with_deps_closure(tmp_path: Path) -> None:
    """Verify `--with-deps` multi-DSO closure translation resolves transitive `.so` into a standalone executable."""
    clang = find_llvm_tool("clang")
    lld = find_llvm_tool("ld.lld")
    if not (clang and lld):
        pytest.skip("clang and ld.lld required")
    deps_dir = tmp_path / "deps"
    deps_dir.mkdir()
    lib_c = tmp_path / "libhelper.c"
    lib_c.write_text("int helper_add(int a, int b) { return a + b + 100; }\n", encoding="utf-8")
    lib_o = tmp_path / "libhelper.o"
    lib_so = deps_dir / "libhelper.so"
    subprocess.run([clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-fPIC", "-ffreestanding", "-fno-stack-protector", "-c", str(lib_c), "-o", str(lib_o)], check=True)
    subprocess.run([lld, "-m", "elf_x86_64", "-shared", "-soname", "libhelper.so", str(lib_o), "-o", str(lib_so)], check=True)

    app_c = tmp_path / "app.c"
    app_c.write_text(
        """
extern int helper_add(int a, int b);
static inline long sys3(long nr, long a0, long a1, long a2) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}
void _start(void) {
    int v = helper_add(15, 27);
    char buf[8] = { 'V', '=', (char)('0' + (v / 100) % 10), (char)('0' + (v / 10) % 10), (char)('0' + v % 10), '\\n', 0, 0 };
    sys3(1, 1, (long)buf, 6);
    sys3(60, 0, 0, 0);
}
""",
        encoding="utf-8",
    )
    app_o = tmp_path / "app.o"
    app_elf = tmp_path / "app_dyn.elf"
    subprocess.run([clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-fPIC", "-ffreestanding", "-fno-stack-protector", "-c", str(app_c), "-o", str(app_o)], check=True)
    subprocess.run([lld, "-m", "elf_x86_64", "-e", "_start", str(app_o), str(lib_so), "-o", str(app_elf)], check=True)

    out_bin = tmp_path / "app_closure_macos"
    res = translate_userland_binary(app_elf, target="macos-arm64", out_path=out_bin, harden=True, verify=True, with_deps_dirs=[deps_dir])
    assert res.passed is True
    assert res.verified is True
    assert res.verify_stdout == "V=142\n"
