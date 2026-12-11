"""Fast unit, integration, and mutation-sensitivity tests for console & DirectX 9-12 WASM builders."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess
import pytest

from janus_aot.console_and_directx_wasm_rescue import (
    _harvest_m68k_indirect_roots,
    _swap16_bytes,
    build_directx_9_10_11_12_wasm,
    discover_banked_sm83_blocks,
)
from janus_aot.formats import LoadedDriver, SectionInfo
from janus_aot.wasm_demo_builders import WASM_DEMO_NAMES


@pytest.mark.fast
def test_wasm_demo_names_include_console_and_directx() -> None:
    for name in ("tobu_gameboy_sm83", "neogeo_skylance_m68k", "directx_9_10_11_12_webgl2"):
        assert name in WASM_DEMO_NAMES


@pytest.mark.fast
def test_banked_sm83_discovery_handles_halt_switch_table_and_mutation() -> None:
    rom = bytearray(0x8000)  # 2 banks (32 KB)
    # Entry $0100: NOP ; JP $0150
    rom[0x0100:0x0104] = bytes([0x00, 0xC3, 0x50, 0x01])
    # $0150: EI ; HALT ; NOP ; JP (HL) followed by 2-entry SDCC jump table!
    rom[0x0150:0x015A] = bytes([
        0xFB,       # EI
        0x76,       # HALT -> must seed $0152 as continuation leader!
        0x00,       # NOP ($0152)
        0xE9,       # JP (HL) ($0153)
        0xC3, 0x60, 0x01,  # JP $0160
        0xC3, 0x70, 0x01,  # JP $0170
    ])
    rom[0x0160] = 0xC9  # RET
    rom[0x0170] = 0xC9  # RET

    disc = discover_banked_sm83_blocks(bytes(rom))
    assert not disc.unsupported
    # Verify HALT continuation ($0152) and both switch-table targets ($0160, $0170) were discovered
    assert 0x0152 in disc.blocks
    assert 0x0160 in disc.blocks
    assert 0x0170 in disc.blocks

    # Mutation sensitivity: inject illegal SM83 opcode 0xDD at $0170 -> must record unsupported!
    mut_rom = bytearray(rom)
    mut_rom[0x0170] = 0xDD
    disc_mut = discover_banked_sm83_blocks(bytes(mut_rom))
    assert len(disc_mut.unsupported) >= 1
    assert "0x0170" in disc_mut.unsupported[0]


@pytest.mark.fast
def test_m68k_swap16_and_indirect_root_harvester_with_mutation() -> None:
    raw = bytes([0x12, 0x34, 0xAB, 0xCD])
    assert _swap16_bytes(raw) == bytes([0x34, 0x12, 0xCD, 0xAB])

    # Build minimal M68k blob:
    # 0x0000: lea.l $0020(pc), a5  -> 4B FA 00 1E  (0x0002 + 0x1E = 0x0020)
    # 0x0004: jsr (a5)             -> 4E 95
    # 0x0006: rts                  -> 4E 75
    # 0x0020: moveq #1, d0 ; rts   -> 70 01 4E 75
    img = bytearray(0x40)
    img[0x00:0x08] = bytes([0x4B, 0xFA, 0x00, 0x1E, 0x4E, 0x95, 0x4E, 0x75])
    img[0x20:0x24] = bytes([0x70, 0x01, 0x4E, 0x75])
    drv = LoadedDriver(
        name="t68k", source_path="t68k", sha256="0" * 64, raw_size=len(img),
        fmt="raw_m68k", arch="m68k", image_base=0, entry_va=0, image=bytes(img),
        sections=[SectionInfo(".text", 0, len(img), len(img), 0x60000020)],
        exports={}, iat_by_va={},
    )
    roots = _harvest_m68k_indirect_roots(drv, [0x00])
    assert 0x20 in roots

    # Mutation sensitivity: replace $0020 with illegal/unsupported word 0xFFFF -> harvester must reject it!
    mut_img = bytearray(img)
    mut_img[0x20:0x24] = bytes([0xFF, 0xFF, 0xFF, 0xFF])
    drv_mut = LoadedDriver(
        name="t68k_mut", source_path="t68k", sha256="0" * 64, raw_size=len(mut_img),
        fmt="raw_m68k", arch="m68k", image_base=0, entry_va=0, image=bytes(mut_img),
        sections=[SectionInfo(".text", 0, len(mut_img), len(mut_img), 0x60000020)],
        exports={}, iat_by_va={},
    )
    roots_mut = _harvest_m68k_indirect_roots(drv_mut, [0x00])
    assert 0x20 not in roots_mut


@pytest.mark.fast
def test_directx_9_10_11_12_pe_wasm_end_to_end(tmp_path: Path) -> None:
    if not Path("/opt/homebrew/bin/x86_64-w64-mingw32-gcc").is_file() or not shutil.which("node"):
        pytest.skip("Requires MinGW-w64 cross-compiler and Node.js")

    out_wasm = tmp_path / "win64_dx9_12.wasm"
    res = build_directx_9_10_11_12_wasm(out_wasm, n_shards=4)
    assert out_wasm.is_file()
    assert res["insns"] > 2000
    assert res["blocks"] > 300
    for dll in ("d3d9.dll", "d3d10.dll", "d3d11.dll", "d3d12.dll", "dxgi.dll"):
        assert any(imp.startswith(dll + "!") for imp in res["pe_imports"])

    js = f"""
const fs = require("fs");
const mod = new WebAssembly.Module(fs.readFileSync({json.dumps(str(out_wasm))}));
const imps = WebAssembly.Module.imports(mod).length;
const ex = new WebAssembly.Instance(mod).exports;
const traps = [1, 2, 3, 4, 5].map(m => ex.janus_wasm_inject_fault(m));
const mem = new Uint8Array(ex.memory.buffer);
const readStr = (p) => {{ let s=""; for (let i=p; i<mem.length && mem[i]; i++) s+=String.fromCharCode(mem[i]); return s; }};
const apis = {{}};
for (const api of [9, 10, 11, 12]) {{
  const okInit = ex.janus_wasm_dx_init(api);
  const okF1 = ex.janus_wasm_dx_render_frame(api, 1000, 400, 350, 9500);
  const fnv1 = (ex.janus_wasm_get_fnv_hi() >>> 0) + ":" + (ex.janus_wasm_get_fnv_lo() >>> 0);
  const tris = ex.janus_wasm_dx_get_triangles();
  const barriers = ex.janus_wasm_dx_get_barriers();
  const execs = ex.janus_wasm_dx_get_dx12_execs();
  const faults = ex.janus_wasm_get_fault_count();
  const okF2 = ex.janus_wasm_dx_render_frame(api, 1500, 1250, 500, 8200);
  const fnv2 = (ex.janus_wasm_get_fnv_hi() >>> 0) + ":" + (ex.janus_wasm_get_fnv_lo() >>> 0);
  const glsl = readStr(ex.janus_wasm_dx_get_glsl_ptr());
  apis[api] = {{ okInit, okF1, okF2, tris, barriers, execs, faults, diverged: fnv1 !== fnv2, glslHead: glsl.split("\\n").slice(0,2).join("|") }};
}}
console.log(JSON.stringify({{ imps, traps, apis }}));
"""
    proc = subprocess.run(["node", "-e", js], check=True, capture_output=True, text=True)
    data = json.loads(proc.stdout.strip())
    assert data["imps"] == 0
    assert data["traps"] == [-11, -12, -13, -14, -15]
    for api_str, tag in (("9", "D3D9 SM3"), ("10", "ps_4_0"), ("11", "ps_5_0"), ("12", "ps_5_1")):
        st = data["apis"][api_str]
        assert st["okInit"] == 1 and st["okF1"] == 1 and st["okF2"] == 1
        assert st["tris"] == 6040
        assert st["faults"] == 0
        assert st["diverged"] is True
        assert "#version 300 es" in st["glslHead"] and tag in st["glslHead"]
    assert data["apis"]["12"]["barriers"] == 4
    assert data["apis"]["12"]["execs"] == 1
