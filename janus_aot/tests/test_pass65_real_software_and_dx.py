"""Pass 65 regression tests: DirectX 9-12 generational shader contrast, unmodified MIT/4.4BSD
PocketStation tetris.bin strict ARM7TDMI lift, MIPS-BE movn/movz FP lifting, and zero-dash hygiene."""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct

import pytest

from janus_aot import console_and_directx_wasm_rescue as dx_mod
from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, LoadedDriver, SectionInfo
from janus_aot.lift_mips_be import lift_mips_be_driver
from janus_aot.pass65_pocketstation_n64_mac import FIXTURES_P65, _discover_pks_arm32_blocks

JANUS_DIR = Path(__file__).resolve().parents[1]


@pytest.mark.fast
def test_pocketstation_tetris_provenance_and_strict_arm32_discovery():
    bin_path = FIXTURES_P65 / "tetris_pocketstation" / "built" / "tetris.bin"
    lic_path = FIXTURES_P65 / "tetris_pocketstation" / "LICENSE"
    assert bin_path.is_file() and lic_path.is_file()
    assert "MIT License" in lic_path.read_text(encoding="utf-8")
    rom = bin_path.read_bytes()
    assert len(rom) == 6176
    assert hashlib.sha256(rom).hexdigest() == "f9d265066d0cebea152fb08d6d83ce8880d66d8d21a39903ade60a85cc18fb4e"

    leaders, blocks, insns = _discover_pks_arm32_blocks(rom)
    assert len(leaders) >= 240
    assert insns >= 1100
    # Switch table targets from 0x02000eb4 must all be recovered as block leaders
    for tgt in (0x02000EBC, 0x02000EDC, 0x02001480, 0x020014B4):
        assert tgt in leaders, f"Missing PocketStation ARM switch target 0x{tgt:08x}"
    # Timer0 IRQ handler & vsync_wait spin address must be present
    assert 0x02000300 in leaders
    assert 0x020006A0 in leaders

    # Mutation check: corrupting entry branch into an illegal undefined ARM opcode must reduce/change discovery
    bad = bytearray(rom)
    bad[0x280:0x284] = struct.pack("<I", 0xE7F000F0)  # ARM UDF
    bad_leaders, _, bad_insns = _discover_pks_arm32_blocks(bytes(bad))
    assert bad_insns != insns or len(bad_leaders) != len(leaders)


@pytest.mark.fast
def test_directx_9_10_11_12_distinct_generational_shaders():
    src = dx_mod._DX_GLSL_TRANSLATOR_C
    for token in (
        "hardShadowDX9",
        "pcf3x3",
        "poissonShadowDX11",
        "ggxPBR",
        "dxrTraceReflection",
        "dxrSoftShadow",
        "D3D9 SM3",
        "ps_4_0",
        "ps_5_0",
        "ps_5_1",
    ):
        assert token in src, f"Missing DirectX generational feature token: {token}"


@pytest.mark.fast
def test_mips_be_fp_movn_movz_lift_and_mutation():
    # MIPS32 Big-Endian: movn.s $f24, $f2, $s4 (0x46141613) + movz.d $f4, $f6, $a0 (0x46243112) + jr $ra + nop
    code = struct.pack(">IIII", 0x46141613, 0x46243112, 0x03E00008, 0x00000000)
    def _mk_mips_drv(buf: bytes) -> LoadedDriver:
        return LoadedDriver(
            name="mips_movn_test.elf",
            source_path="mips_movn_test.elf",
            sha256=hashlib.sha256(buf).hexdigest(),
            raw_size=len(buf),
            fmt="ELF32",
            arch="mips_be",
            image=bytearray(buf),
            image_base=0x80001000,
            entry_va=0x80001000,
            sections=[SectionInfo(name=".text", vaddr=0x80001000, vsize=len(buf), raw_size=len(buf), characteristics=IMAGE_SCN_MEM_EXECUTE)],
        )

    drv = _mk_mips_drv(code)
    res = lift_mips_be_driver(drv, prefix="t_mbe", strict=True, embed_image=False)
    assert res.unsupported == []
    assert "janus_mips_be_fpr[24] = janus_mips_be_fpr[2];" in res.c_source
    assert "janus_mips_be_fpr[4] = janus_mips_be_fpr[6];" in res.c_source
    assert "janus_mips_be_fpr[5] = janus_mips_be_fpr[7];" in res.c_source

    # Mutation check: decoded-but-unsupported privileged MIPS opcode (eret = 0x42000018) fails closed in strict mode
    bad_drv = _mk_mips_drv(struct.pack(">I", 0x42000018))
    with pytest.raises(Exception):
        lift_mips_be_driver(bad_drv, prefix="t_bad", strict=True, embed_image=False)


@pytest.mark.fast
def test_pass65_files_have_zero_long_dashes():
    p65 = sorted(JANUS_DIR.glob("pass65_*.py"))
    assert p65, "Expected at least pass65_pocketstation_n64_mac.py"
    for p in p65:
        txt = p.read_text(encoding="utf-8")
        assert "\u2014" not in txt and "\u2013" not in txt, f"Found em/en dash in {p.name}"
