"""Fast unit tests for PS4 (Orbis x86-64 + OpenGNM) & PS5 (Prospero x86-64 + RDNA2) WASM builders."""
from __future__ import annotations

from pathlib import Path
import struct
import pytest

from janus_aot.formats import LoadedDriver, SectionInfo
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c
from janus_aot import ps4_ps5_wasm_rescue as p45
from janus_aot.wasm_demo_builders import WASM_DEMO_NAMES


def _make_minimal_x64_syscall_driver() -> LoadedDriver:
    """Build an in-memory x86-64 code image with mov eax, 681; mov r10, rcx; syscall; ret."""
    # b8 a9 02 00 00  mov eax, 681
    # 49 89 ca        mov r10, rcx
    # 0f 05           syscall
    # c3              ret
    code = bytes([0xB8, 0xA9, 0x02, 0x00, 0x00, 0x49, 0x89, 0xCA, 0x0F, 0x05, 0xC3])
    img = bytearray(0x2000)
    img[0x1000 : 0x1000 + len(code)] = code
    sec = SectionInfo(
        name=".text",
        vaddr=0x1000,
        vsize=len(code),
        raw_size=len(code),
        characteristics=0x60000020,
    )
    return LoadedDriver(
        name="ps5_syscall_smoke",
        source_path="ps5_syscall_smoke.elf",
        sha256="0" * 64,
        raw_size=len(img),
        fmt="ELF64",
        arch="x86_64",
        image_base=0x0,
        entry_va=0x1000,
        image=img,
        sections=[sec],
        exports={"_start": 0x1000},
    )


@pytest.mark.fast
def test_x64_syscall_0f05_lifts_strictly_and_hardens():
    drv = _make_minimal_x64_syscall_driver()
    lift = lift_x64_driver(drv, prefix="ps5t", strict=True, embed_image=False)
    assert lift.unsupported == []
    assert lift.insn_count == 4
    assert "0x5C000000u" in lift.c_source
    assert "c->r[X64_RCX] = 0x100aull" in lift.c_source
    assert "c->r[X64_R11] = c->rflags" in lift.c_source
    assert "c->on_import" in lift.c_source
    h = harden_lifted_c(lift)
    assert "janus_harden_check_canary" in h.lift.c_source


@pytest.mark.fast
def test_ps4_and_ps5_registered_in_wasm_demo_builders():
    assert "ps4_orbis_gnm_3d" in WASM_DEMO_NAMES
    assert "ps5_prospero_rdna2_3d" in WASM_DEMO_NAMES
    assert callable(p45.build_ps4_orbis_gnm_wasm)
    assert callable(p45.build_ps5_prospero_rdna2_wasm)


@pytest.mark.fast
def test_ps4_scene_is_strictly_clean_room_mit_without_firmware_tables():
    src = p45._PS4_ORBIS_GNM_SCENE_C
    assert "hwinit_sequences" not in src
    assert "INIT_SEQUENCE_350" not in src
    assert "sceGnmDrawCmdDrawIndex" in src
    assert "sceGnmDrawCmdEventWriteEop" in src
    assert "pm4DecodePacket" in src
    assert "SCE_NID:zwY0YV91TTI#libSceGnmDriver#libSceGnmDriver" in src
