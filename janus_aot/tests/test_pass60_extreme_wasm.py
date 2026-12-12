"""Pass 60 tests: F16C/AVX2 lifting, CUDA PTX 8.0 lifter, FPGA/ASIC lifters, and all 14 Extreme Silicon WASMs."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from janus_aot.lift_fpga_asic import (
    build_jedec_gal22v10_file,
    lift_ice40_asc_to_c,
    lift_jedec_pld_to_c,
)
from janus_aot.lift_ptx import lift_ptx_kernel
from janus_aot import pass60_extreme_wasm as p60a
from janus_aot import pass60_gpu_simd_fpga_wasm as p60b


def _verify_wasm_in_node(wasm_path: Path, n_models: int = 1) -> dict:
    script = r"""
const fs = require('fs');
const [wasmPath, nModelsStr] = process.argv.slice(1);
const nModels = Number(nModelsStr);
(async () => {
  const mod = await WebAssembly.compile(fs.readFileSync(wasmPath));
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) throw new Error(`imports=${imports.length}`);
  const inst = await WebAssembly.instantiate(mod, {});
  const e = inst.exports;
  e.janus_wasm_init();
  const fnvs = new Set();
  let verts = 0;
  let audioPeak = 0;
  for (let m = 0; m < nModels; m++) {
    const mask = (m & 7) << 5;
    e.janus_wasm_step_frame(mask);
    e.janus_wasm_step_frame(mask | 1);
    if (e.janus_wasm_get_fault_count() !== 0) throw new Error(`faults=${e.janus_wasm_get_fault_count()}`);
    verts = e.janus_wasm_get_vert_count();
    fnvs.add(`${e.janus_wasm_get_fnv_lo() >>> 0}:${e.janus_wasm_get_fnv_hi() >>> 0}`);
    const af = e.janus_wasm_get_audio_frames();
    const ap = e.janus_wasm_get_audio_ptr();
    if (af > 0) {
      const pcm = new Int16Array(e.memory.buffer, ap, af * 2);
      for (let i = 0; i < pcm.length; i++) audioPeak = Math.max(audioPeak, Math.abs(pcm[i]));
    }
  }
  let traps = 0;
  for (let mode = 1; mode <= 5; mode++) {
    if (e.janus_wasm_inject_fault(mode) !== 0) traps++;
  }
  console.log(JSON.stringify({ imports: imports.length, verts, distinct_models: fnvs.size, audioPeak, traps }));
})().catch(err => { console.error(err); process.exit(1); });
"""
    cp = subprocess.run(
        ["node", "-e", script, str(wasm_path), str(n_models)],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(cp.stdout.strip())


@pytest.mark.fast
def test_lift_ptx_sm89_clean_room() -> None:
    ptx_src = """
.version 8.0
.target sm_89
.address_size 64
.visible .entry vec_fma(
    .param .u64 out_ptr,
    .param .f32 scale
) {
    .reg .u32 %r<4>;
    .reg .f32 %f<4>;
    .reg .u64 %rd<4>;
    mov.u32 %r0, %tid.x;
    ld.param.u64 %rd0, [out_ptr];
    ld.param.f32 %f0, [scale];
    cvt.rn.f32.u32 %f1, %r0;
    fma.rn.f32 %f2, %f1, %f0, %f0;
    mul.wide.u32 %rd1, %r0, 4;
    add.u64 %rd2, %rd0, %rd1;
    st.global.f32 [%rd2], %f2;
    ret;
}
"""
    res = lift_ptx_kernel(ptx_src, prefix="ut_ptx")
    assert res.entry_name == "vec_fma"
    assert res.insn_count >= 7
    assert "ut_ptx_" in res.c_source


@pytest.mark.fast
def test_lift_fpga_ice40_and_jedec_checksum_fail_closed() -> None:
    asc = "\n".join([
        ".comment clean-room test",
        ".device 1k",
        ".logic_tile 1 1",
        ".comment LC 0 LUT=0x6666 DFF=1 IN=in0,q0,0,0 OUT=q0",
        "0101010101010101" + "0" * 38,
    ])
    fpga = lift_ice40_asc_to_c(asc, prefix="ut_fpga")
    assert fpga.lut4_count == 1
    assert fpga.dff_count == 1
    assert "ut_fpga_" in fpga.c_source and "s->dff_q" in fpga.c_source

    valid_jed = build_jedec_gal22v10_file(
        "GAL22V10D",
        n_inputs=4,
        output_product_terms=[
            [(0b0011, 0b0001), (0b1100, 0b0100)],
            [(0b0101, 0b0101)],
        ],
    )
    pld = lift_jedec_pld_to_c(valid_jed, prefix="ut_gal")
    assert pld.fuse_count > 0
    assert pld.outputs == 2
    assert "ut_gal_eval" in pld.c_source or "ut_gal_" in pld.c_source

    # Tamper JEDEC 16-bit fuse checksum and verify fail-closed ValueError!
    csum_val = int(pld.checksum_hex, 16)
    bad_hex = f"{(csum_val ^ 0x00FF) & 0xFFFF:04X}"
    tampered_jed = valid_jed.replace(f"C{pld.checksum_hex}*", f"C{bad_hex}*")
    with pytest.raises(ValueError, match="(?i)checksum"):
        lift_jedec_pld_to_c(tampered_jed, prefix="ut_gal_bad")


@pytest.mark.parametrize(
    ("builder", "fname", "n_models"),
    [
        (p60a.build_mil1750a_avionics_hud_wasm, "mil1750a_avionics_hud.wasm", 3),
        (p60a.build_vax_openvms_banking_wasm, "vax_openvms_banking_3d.wasm", 2),
        (p60a.build_ia64_epic_nonstop_wasm, "ia64_epic_nonstop_3d.wasm", 1),
        (p60a.build_plc_iec61131_scada_wasm, "plc_iec61131_scada_grid.wasm", 3),
        (p60a.build_vectrex_m6809_crt_wasm, "m6809_vectrex_vector_crt.wasm", 4),
        (p60a.build_classic_mac_68k_aline_wasm, "m68k_classic_mac_aline_traps.wasm", 3),
        (p60b.build_3dfx_voodoo_glide2x_wasm, "x86_3dfx_voodoo_glide2x.wasm", 3),
        (p60b.build_creative_3dblaster_verite_wasm, "x86_creative_3dblaster_verite.wasm", 2),
        (p60b.build_reelmagic_dxr3_mpeg2_wasm, "x86_reelmagic_dxr3_mpeg2.wasm", 3),
        (p60b.build_cuda_ptx_compute_wasm, "ptx_cuda_compute_3d.wasm", 1),
        (p60b.build_physx_rigidbody_wasm, "x64_physx_rigidbody_3d.wasm", 1),
        (p60b.build_avx2_f16c_neural_sr_mfg_wasm, "x64_avx2_f16c_neural_sr_mfg.wasm", 4),
        (p60b.build_fpga_ice40_lut4_wasm, "fpga_ice40_lut4_bitstream.wasm", 1),
        (p60b.build_asic_jedec_gal22v10_wasm, "asic_jedec_gal22v10_pld.wasm", 1),
    ],
)
def test_pass60_extreme_silicon_wasm(tmp_path: Path, builder, fname: str, n_models: int) -> None:
    out_wasm = tmp_path / fname
    meta = builder(out_wasm, work_dir=tmp_path / "work")
    assert out_wasm.exists()
    assert meta["wasm_size"] > 1000
    rt = _verify_wasm_in_node(out_wasm, n_models=n_models)
    assert rt["imports"] == 0
    assert rt["verts"] >= 18
    assert rt["distinct_models"] == n_models
    assert rt["audioPeak"] > 10
    assert rt["traps"] == 5
