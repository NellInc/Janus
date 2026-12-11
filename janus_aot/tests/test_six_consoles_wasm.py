"""Tests for the 6 clean-room console WASM builders (Xbox 360, GameCube/Wii, N64, PS1, Switch, Dreamcast SH-4)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from janus_aot.six_consoles_wasm_rescue import (
    _assemble_dreamcast_sh4_elf,
    build_dreamcast_sh4_pvr2_wasm,
    build_gamecube_wii_gx_wasm,
    build_n64_r4300i_rdp_wasm,
    build_ps1_r3000a_gte_wasm,
    build_switch_tegra_maxwell_wasm,
    build_xbox360_xenon_xenos_wasm,
)


def _verify_console_wasm_in_node(wasm_path: Path, expected_rate: int) -> dict:
    script = f"""
const fs = require("fs");
(async () => {{
  const bytes = fs.readFileSync({json.dumps(str(wasm_path))});
  const mod = await WebAssembly.compile(bytes);
  const inst = await WebAssembly.instantiate(mod);
  const ex = inst.exports;
  const initOk = ex.janus_wasm_init();
  const v1 = ex.janus_wasm_step_frame(0);
  const fnv1 = [ex.janus_wasm_get_fnv_lo()>>>0, ex.janus_wasm_get_fnv_hi()>>>0];
  const v2 = ex.janus_wasm_step_frame(16);
  const fnv2 = [ex.janus_wasm_get_fnv_lo()>>>0, ex.janus_wasm_get_fnv_hi()>>>0];
  const af = ex.janus_wasm_get_audio_frames();
  const ap = ex.janus_wasm_get_audio_ptr();
  const pcm = new Int16Array(ex.memory.buffer, ap, af * 2);
  let peak = 0;
  for (let i = 0; i < pcm.length; i++) if (Math.abs(pcm[i]) > peak) peak = Math.abs(pcm[i]);
  const traps = [1, 2, 3, 4, 5].map(m => ex.janus_wasm_inject_fault(m));
  console.log(JSON.stringify({{
    imports: WebAssembly.Module.imports(mod).length,
    initOk, v1, v2,
    gpuPkts: ex.janus_wasm_get_gpu_packets(),
    rate: ex.janus_wasm_get_audio_rate(),
    af, peak,
    animated: fnv1[0] !== fnv2[0] || fnv1[1] !== fnv2[1],
    faults: ex.janus_wasm_get_fault_count(),
    traps,
  }}));
}})();
"""
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    res = json.loads(proc.stdout.strip())
    assert res["imports"] == 0
    assert res["initOk"] == 1
    assert res["v1"] >= 180 and res["v2"] >= 180
    assert res["gpuPkts"] >= 100
    assert res["rate"] == expected_rate
    assert res["af"] in (735, 800)
    assert res["peak"] >= 1000
    assert res["animated"] is True
    assert res["faults"] == 0
    assert res["traps"] == [-11, -12, -13, -14, -15]
    return res


@pytest.mark.parametrize(
    "builder,fname,rate",
    [
        (build_xbox360_xenon_xenos_wasm, "ppc64_xbox360_xenon_xenos_3d.wasm", 48000),
        (build_gamecube_wii_gx_wasm, "ppc32_gamecube_wii_gx_3d.wasm", 48000),
        (build_n64_r4300i_rdp_wasm, "mips_n64_r4300i_rdp_3d.wasm", 48000),
        (build_ps1_r3000a_gte_wasm, "mips_ps1_r3000a_gte_3d.wasm", 44100),
        (build_switch_tegra_maxwell_wasm, "arm64_switch_tegra_maxwell_3d.wasm", 48000),
        (build_dreamcast_sh4_pvr2_wasm, "sh4_dreamcast_pvr2_3d.wasm", 44100),
    ],
)
def test_six_console_wasm_build_and_run(tmp_path: Path, builder, fname: str, rate: int) -> None:
    out_wasm = tmp_path / fname
    info = builder(out_wasm)
    assert info["blocks"] > 40
    assert info["insns"] > 400
    assert out_wasm.exists()
    _verify_console_wasm_in_node(out_wasm, rate)


def test_dreamcast_sh4_elf_capstone_disassembly() -> None:
    from capstone import CS_ARCH_SH, CS_MODE_LITTLE_ENDIAN, CS_MODE_SH4A, Cs

    elf_bytes, entry_va, _code_len = _assemble_dreamcast_sh4_elf()
    assert elf_bytes[:4] == b"\x7fELF"
    md = Cs(CS_ARCH_SH, CS_MODE_SH4A | CS_MODE_LITTLE_ENDIAN)
    decoded = list(md.disasm(elf_bytes[0x100:0x140], entry_va))
    assert len(decoded) >= 8
    assert decoded[0].mnemonic == "mov"
