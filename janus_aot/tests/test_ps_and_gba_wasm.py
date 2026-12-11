"""Fast mutation-sensitive tests for Pass 54 GBA ARM7TDMI, PS2 R5900+VU0, and PS3 Cell PPC64 lifters."""
from __future__ import annotations

import struct
import pytest

from janus_aot.ps_and_gba_wasm_rescue import (
    _emit_arm32_insn_c,
    _emit_ppc64_nonbranch_c,
    _emit_r5900_nonbranch_c,
    discover_gba_arm32_blocks,
)
from janus_aot.wasm_demo_builders import WASM_DEMO_NAMES


@pytest.mark.fast
def test_wasm_demo_registry_includes_console_pass54():
    for name in ("gba_arkanoid_arm32", "ps2_cubes_r5900", "ps3_rsxkit_ppc64"):
        assert name in WASM_DEMO_NAMES


@pytest.mark.fast
def test_gba_arm32_lifter_and_mutation_fail_closed():
    # Standard GBA entry branch at 0x08000000 -> 0x080000C0: b #0xB8 -> imm24 = (0xC0 - 8) >> 2 = 0x2E
    rom = bytearray(0x200)
    struct.pack_into("<I", rom, 0x00, 0xEA00002E)
    struct.pack_into("<III", rom, 0xC0, 0xE3A0002A, 0xE2800001, 0xE12FFF1E)
    disc = discover_gba_arm32_blocks(bytes(rom))
    assert 0x08000000 in disc.leaders and 0x080000C0 in disc.leaders
    assert disc.insn_count >= 4
    lines, terminated = _emit_arm32_insn_c(0x080000C0, 0xE3A0002A, "mov", "r0, #0x2a", set(disc.leaders))
    assert not terminated and any("c->r[0]" in ln for ln in lines)

    # Mutation sensitivity: unimplemented ARM32 coprocessor word must fail closed
    with pytest.raises((NotImplementedError, RuntimeError, ValueError)):
        _emit_arm32_insn_c(0x080000C0, 0xEE000F10, "mcr", "p15, #0, r0, c0, c0, #0", set())


@pytest.mark.fast
def test_ps2_r5900_vu0_lifter_and_mutation_fail_closed():
    # Valid R5900 ADDIU $a0, $zero, 7 (0x24040007)
    c_line = _emit_r5900_nonbranch_c(0x00100000, 0x24040007)
    assert c_line is not None and "c->lo[4]" in c_line

    # Valid PS2 VU0 Macro Mode VADD.xyzw vf1, vf2, vf3 (COP2 op=0x12, rs=0x1F, ft=3, fs=2, fd=1, funct=0x28)
    vadd = (0x12 << 26) | (0x1F << 21) | (3 << 16) | (2 << 11) | (1 << 6) | 0x28
    vc_line = _emit_r5900_nonbranch_c(0x00100004, vadd)
    assert vc_line is not None and "vf[1]" in vc_line

    # Mutation sensitivity: unimplemented reserved opcode 0x3C must fail closed (return None)
    assert _emit_r5900_nonbranch_c(0x00100008, (0x3C << 26) | 0x1234) is None


@pytest.mark.fast
def test_ps3_cell_ppc64_lifter_and_mutation_fail_closed():
    # Valid PPC64 big-endian: addi r3, r0, 42 -> (14<<26)|(3<<21)|(0<<16)|42 = 0x3860002a
    c_line = _emit_ppc64_nonbranch_c(0x00020000, 0x3860002A)
    assert c_line is not None and "c->r[3]" in c_line

    # Valid Cell AltiVec vspltisw v0, 1 (op=4, vd=0, simm=1, xo=0x38C=908)
    vspltisw = (4 << 26) | (0 << 21) | (1 << 16) | (0 << 11) | 0x38C
    ac_line = _emit_ppc64_nonbranch_c(0x00020004, vspltisw)
    assert ac_line is not None and "c->vr[0]" in ac_line

    # Mutation sensitivity: undefined primary opcode 1 must fail closed (return None)
    assert _emit_ppc64_nonbranch_c(0x00020008, (1 << 26) | 0x00000000) is None
