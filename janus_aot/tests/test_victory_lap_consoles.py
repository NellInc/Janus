"""Tests for the 8 Victory Lap clean-room console zero-import hardened WASMs:
Switch 2 (ARMv8.2-A NRO2), Sega Saturn (SH-2 Big-Endian), 3DO (ARM60), Original Xbox (x86-32 XBEH),
Atari Jaguar (M68k), Commodore Amiga 1000/2000/3000/4000 (M68k AMIGA_HUNK), MSX2 (Z80), and PC Engine (HuC6280/6502).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from janus_aot.victory_lap_consoles_wasm import (
    build_3do_arm60_madam_wasm,
    build_amiga_1000_4000_wasm,
    build_jaguar_m68k_tom_jerry_wasm,
    build_msx2_z80_v9938_wasm,
    build_pce_huc6280_vdc_wasm,
    build_saturn_sh2_vdp1_wasm,
    build_switch2_ampere_wasm,
    build_xbox_orig_nv2a_wasm,
)


def _node_verify_console(wasm_path: Path, expected_rate: int, check_amiga_models: bool = False) -> dict:
    node = shutil.which("node")
    assert node is not None, "node is required to execute WASM modules"
    script = r"""
const fs = require('fs');
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  const inst = await WebAssembly.instantiate(mod);
  const e = inst.exports;
  const init = e.janus_wasm_init();
  const v1 = e.janus_wasm_step_frame(0);
  const fnv1 = ((BigInt(e.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(e.janus_wasm_get_fnv_lo() >>> 0)).toString(16);
  const v2 = e.janus_wasm_step_frame(16);
  const fnv2 = ((BigInt(e.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(e.janus_wasm_get_fnv_lo() >>> 0)).toString(16);
  const pcmPtr = e.janus_wasm_get_audio_ptr();
  const pcmFrames = e.janus_wasm_get_audio_frames();
  const pcm = new Int16Array(e.memory.buffer, pcmPtr, pcmFrames * 2);
  let peak = 0;
  for (let i = 0; i < pcm.length; i++) peak = Math.max(peak, Math.abs(pcm[i]));
  const traps = [1, 2, 3, 4, 5].map(m => e.janus_wasm_inject_fault(m));
  let amigaFnvs = [];
  if (process.argv[2] === '1') {
    for (let m = 0; m < 4; m++) {
      e.janus_wasm_init();
      e.janus_wasm_step_frame(m << 5);
      amigaFnvs.push(((BigInt(e.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(e.janus_wasm_get_fnv_lo() >>> 0)).toString(16));
    }
  }
  console.log(JSON.stringify({
    imports: imports.length,
    init,
    v1,
    v2,
    fnv1,
    fnv2,
    packets: e.janus_wasm_get_gpu_packets(),
    blocks: e.janus_wasm_get_block_count(),
    faults: e.janus_wasm_get_fault_count(),
    rate: e.janus_wasm_get_audio_rate(),
    pcmFrames,
    peak,
    traps,
    amigaFnvs,
  }));
})();
"""
    proc = subprocess.run(
        [node, "-e", script, str(wasm_path), "1" if check_amiga_models else "0"],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout.strip())
    assert out["imports"] == 0
    assert out["init"] == 1
    assert out["v1"] >= 180 and out["v2"] >= 180
    assert out["fnv1"] != out["fnv2"]
    assert out["faults"] == 0
    assert out["rate"] == expected_rate
    assert out["pcmFrames"] in (735, 800)
    assert out["peak"] >= 500
    assert out["traps"] == [-11, -12, -13, -14, -15]
    if check_amiga_models:
        assert len(set(out["amigaFnvs"])) == 4, f"Expected 4 distinct Amiga models, got {out['amigaFnvs']}"
    return out


@pytest.mark.parametrize(
    "builder,filename,rate,check_amiga",
    [
        (build_switch2_ampere_wasm, "arm64_switch2_ampere_3d.wasm", 48000, False),
        (build_saturn_sh2_vdp1_wasm, "sh2_saturn_vdp1_quads_3d.wasm", 44100, False),
        (build_3do_arm60_madam_wasm, "arm32_3do_madam_cel_3d.wasm", 44100, False),
        (build_xbox_orig_nv2a_wasm, "x86_xbox_nv2a_3d.wasm", 48000, False),
        (build_jaguar_m68k_tom_jerry_wasm, "m68k_jaguar_tom_jerry_3d.wasm", 44100, False),
        (build_amiga_1000_4000_wasm, "m68k_amiga_1000_4000_ocs_aga.wasm", 44100, True),
        (build_msx2_z80_v9938_wasm, "z80_msx2_v9938_ay8910.wasm", 44100, False),
        (build_pce_huc6280_vdc_wasm, "huc6280_pce_vdc_psg.wasm", 44100, False),
    ],
)
def test_victory_lap_console_zero_import_wasm(tmp_path: Path, builder, filename: str, rate: int, check_amiga: bool) -> None:
    wasm_path = tmp_path / filename
    meta = builder(wasm_path)
    assert wasm_path.exists()
    assert meta["blocks"] >= 20
    assert meta["insns"] >= 150
    res = _node_verify_console(wasm_path, rate, check_amiga_models=check_amiga)
    assert res["blocks"] > 0
