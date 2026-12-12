"""Tests for Pass 59 clean-room PC Sound Card, Console, PowerPC, Retro Iron, Mainframe & Stress WASMs."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from janus_aot.sound_cards_and_retro_wasm import (
    build_8088_cga_composite_wasm,
    build_adlib_gold_opl3_wasm,
    build_apple_pippin_ppc603_wasm,
    build_bbc_micro_sn76489_wasm,
    build_c64_vic2_sid_wasm,
    build_genesis_ym2612_vdp_wasm,
    build_gravis_gus_wasm,
    build_ibm_sys360_2250_wasm,
    build_philips_cdi_mcd212_wasm,
    build_pocketstation_arm7_wasm,
    build_ppc_mac_6100_g5_wasm,
    build_roland_mt32_sc88_wasm,
    build_sbawe_32_64_wasm,
    build_xbox_one_series_xs_wasm,
)


_NODE_VERIFY_JS = r'''
const fs = require("fs");
const cfg = JSON.parse(process.argv[1]);
(async () => {
  const bytes = fs.readFileSync(cfg.path);
  const mod = await WebAssembly.compile(bytes);
  const imps = WebAssembly.Module.imports(mod);
  if (imps.length !== 0) throw new Error("Non-zero imports: " + imps.length);
  const inst = await WebAssembly.instantiate(mod);
  const e = inst.exports;
  const dv = new DataView(e.memory.buffer);
  const fnvs = new Set();
  for (let m = 0; m < cfg.n_models; m++) {
    if ((e.janus_wasm_init() | 0) !== 1) throw new Error("init failed for model " + m);
    const mask = (m & 7) << 5;
    for (let f = 0; f < 4; f++) {
      const rc = e.janus_wasm_step_frame(mask | (f === 2 ? 16 : 0)) | 0;
      if (rc < 18) throw new Error("step_frame verts too low: " + rc);
    }
    const faults = e.janus_wasm_get_fault_count() >>> 0;
    if (faults !== 0) throw new Error("faults=" + faults);
    const ap = e.janus_wasm_get_audio_ptr() >>> 0;
    const af = e.janus_wasm_get_audio_frames() >>> 0;
    let peak = 0;
    for (let i = 0; i < af * 2; i++) {
      const v = Math.abs(dv.getInt16(ap + i * 2, true));
      if (v > peak) peak = v;
    }
    if (peak < 500) throw new Error("audio silent peak=" + peak);
    const fnv = (e.janus_wasm_get_fnv_hi() >>> 0).toString(16) + ":" + (e.janus_wasm_get_fnv_lo() >>> 0).toString(16);
    fnvs.add(fnv);
  }
  if (fnvs.size !== cfg.n_models) throw new Error("expected " + cfg.n_models + " distinct models, got " + fnvs.size);
  for (let k = 1; k <= 5; k++) {
    const r = e.janus_wasm_inject_fault(k) | 0;
    if (r !== -(10 + k)) throw new Error("fault " + k + " returned " + r);
  }
})().catch(err => { console.error(err); process.exit(1); });
'''


def _verify_wasm_in_node(wasm_path: Path, n_models: int = 1) -> None:
    subprocess.run(
        ["node", "-e", _NODE_VERIFY_JS, json.dumps({"path": str(wasm_path), "n_models": n_models})],
        check=True,
    )


@pytest.mark.parametrize(
    ("name", "builder", "n_models"),
    [
        ("roland_mt32_sc88", build_roland_mt32_sc88_wasm, 6),
        ("adlib_gold_opl3", build_adlib_gold_opl3_wasm, 1),
        ("gravis_gus", build_gravis_gus_wasm, 3),
        ("sbawe_32_64", build_sbawe_32_64_wasm, 2),
        ("xbox_one_series_xs", build_xbox_one_series_xs_wasm, 2),
        ("philips_cdi", build_philips_cdi_mcd212_wasm, 1),
        ("pocketstation", build_pocketstation_arm7_wasm, 1),
        ("apple_pippin", build_apple_pippin_ppc603_wasm, 1),
        ("ppc_mac_6100_g5", build_ppc_mac_6100_g5_wasm, 4),
        ("bbc_micro", build_bbc_micro_sn76489_wasm, 1),
        ("c64_vic2_sid", build_c64_vic2_sid_wasm, 2),
        ("ibm_sys360", build_ibm_sys360_2250_wasm, 1),
        ("genesis_ym2612_vdp", build_genesis_ym2612_vdp_wasm, 1),
        ("pc88_cga_composite", build_8088_cga_composite_wasm, 1),
    ],
)
def test_pass59_wasm_builds_and_runs_zero_import(tmp_path: Path, name: str, builder, n_models: int) -> None:
    out = tmp_path / f"{name}.wasm"
    rep = builder(out)
    assert out.is_file()
    assert rep["blocks"] >= 15
    assert rep["insns"] >= 100
    assert rep["wasm_size"] > 4096
    _verify_wasm_in_node(out, n_models=n_models)
