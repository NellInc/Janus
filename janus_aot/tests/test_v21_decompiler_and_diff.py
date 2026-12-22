"""JANUS-AOT v2.1.0 Pillar 4 Verification Suite: Structured Decompiler & Semantic Binary Diff."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import pytest

from janus_aot.cli import main as cli_main
from janus_aot.decompiler import decompile_binary_bytes, decompile_lifted_c, diff_binaries
from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo
from janus_aot.lift_arm64 import lift_arm64_driver
from janus_aot.lift_x64 import lift_x64_driver


def _make_arm64_loop_elf(loop_count: int = 5) -> bytes:
    """Build a minimal valid ELF64 AArch64 binary containing a counted loop + conditional branch + string."""
    # 0x400000+0x100:
    #   mov x0, #0                  (d2800000)
    #   mov x1, #loop_count         (d2800001 | (loop_count << 5))
    # loop (0x400108):
    #   add x0, x0, x1              (8b010000)
    #   sub x1, x1, #1              (d1000421)
    #   cbnz x1, loop (-8 -> -2)    (b5ffffc1)
    #   ret                         (d65f03c0)
    code = struct.pack(
        "<IIIIII",
        0xD2800000,
        0xD2800001 | ((loop_count & 0xFFFF) << 5),
        0x8B010000,
        0xD1000421,
        0xB5FFFFC1,
        0xD65F03C0,
    )
    rodata = b"JANUS_DECOMP_LOOP_OK\x00"
    vaddr = 0x400000
    text_off = 0x100
    ro_off = 0x140
    total = ro_off + len(rodata)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2, 183, 1, vaddr + text_off, 64, 0, 0, 64, 56, 1, 0, 0, 0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, vaddr, vaddr, total, total, 0x1000)
    img = bytearray(total)
    img[:64] = ehdr
    img[64:120] = phdr
    img[text_off : text_off + len(code)] = code
    img[ro_off : ro_off + len(rodata)] = rodata
    return bytes(img)


@pytest.mark.fast
def test_v21_decompiler_loops_dot_mermaid_and_cli(tmp_path: Path) -> None:
    elf_a = _make_arm64_loop_elf(loop_count=5)
    elf_b = _make_arm64_loop_elf(loop_count=9)
    p_a = tmp_path / "loop_a.elf"
    p_b = tmp_path / "loop_b.elf"
    p_a.write_bytes(elf_a)
    p_b.write_bytes(elf_b)

    dec = decompile_binary_bytes(elf_a, name="loop_a.elf", strict=True)
    assert dec.arch == "arm64"
    assert dec.function_count >= 1
    assert dec.block_count >= 2
    assert dec.loop_count >= 1, f"Expected natural loop detected; got {dec.to_dict()}"
    assert "while (" in dec.pseudo_c or "do {" in dec.pseudo_c
    assert "digraph" in dec.dot_cfg and "->" in dec.dot_cfg
    assert "flowchart TD" in dec.mermaid_cfg and "-->" in dec.mermaid_cfg
    assert any("JANUS_DECOMP_LOOP_OK" in s for s in dec.strings_found.values())

    # CLI decompile across all 4 formats
    for fmt, marker in (("c", "entry_"), ("dot", "digraph"), ("mermaid", "flowchart TD"), ("json", '"loop_count"')):
        out_p = tmp_path / f"out.{fmt}"
        rc = cli_main(["decompile", str(p_a), "--format", fmt, "--out", str(out_p)])
        assert rc == 0 and marker in out_p.read_text(encoding="utf-8")

    # Semantic diff: identical binary -> exact_cfg_match=True; modified immediate -> exact_cfg_match=False!
    d_same = diff_binaries(p_a, p_a)
    assert d_same["exact_byte_match"] is True
    assert d_same["exact_cfg_match"] is True
    assert len(d_same["functions_modified"]) == 0

    d_diff = diff_binaries(p_a, p_b)
    assert d_diff["exact_byte_match"] is False
    assert d_diff["exact_cfg_match"] is False
    assert len(d_diff["functions_modified"]) >= 1

    # CLI diff
    diff_out = tmp_path / "diff.json"
    rc = cli_main(["diff", str(p_a), str(p_b), "--out", str(diff_out)])
    assert rc == 0
    parsed = json.loads(diff_out.read_text(encoding="utf-8"))
    assert parsed["exact_cfg_match"] is False


@pytest.mark.fast
def test_v21_decompiler_x64_branch_structuring() -> None:
    # Real x86-64 if/else: cmp rdi, rsi ; je +4 ; mov eax, 1 ; ret ; mov eax, 2 ; ret
    code = bytes([0x48, 0x39, 0xF7, 0x74, 0x06, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3])
    drv = LoadedDriver(
        name="branch_x64",
        source_path="branch_x64.bin",
        sha256="0" * 64,
        raw_size=len(code),
        fmt="RAW",
        arch="x86_64",
        image_base=0x1000,
        entry_va=0x1000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x1000, len(code), len(code), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
    )
    lifted = lift_x64_driver(drv, prefix="bx64", strict=True)
    dec = decompile_lifted_c(lifted.c_source, driver=drv)
    assert dec.block_count >= 3
    assert "if (" in dec.pseudo_c
    assert "return" in dec.pseudo_c
