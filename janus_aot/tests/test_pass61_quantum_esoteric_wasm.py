"""Pass 61 tests: Quantum OpenQASM 3.0 + Surface-Code QEC, Balanced Ternary Setun, Time-Reversible Pendulum,
Apollo AGC Block II parity, Babbage 1837, Turing 1940 Bombe, and all 16 Pass 61 zero-import WASMs."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from janus_aot.lift_esoteric_logic import (
    encode_agc_word_with_odd_parity,
    int_to_trits,
    lift_agc_block2_to_c,
    lift_babbage_cards_to_c,
    lift_pendulum_reversible_to_c,
    lift_setun_ternary_to_c,
    lift_turing_bombe_to_c,
    trits_to_int,
)
from janus_aot.lift_quantum import UnsupportedQuantumGateError, lift_openqasm_to_c, lift_surface_code_qec_to_c
from janus_aot import pass61_quantum_esoteric_wasm as p1
from janus_aot import pass61_unemulatable_wasm as p2


def _verify_wasm_in_node(wasm_path: Path, n_models: int = 3) -> dict:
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
  let verts = 0, peak = 0;
  for (let m = 0; m < nModels; m++) {
    const mask = (m & 7) << 5;
    e.janus_wasm_step_frame(mask);
    e.janus_wasm_step_frame(mask | 1);
    if (e.janus_wasm_get_fault_count() !== 0) throw new Error(`faults=${e.janus_wasm_get_fault_count()}`);
    verts = e.janus_wasm_get_vert_count();
    fnvs.add(`${e.janus_wasm_get_fnv_lo() >>> 0}:${e.janus_wasm_get_fnv_hi() >>> 0}`);
    const pcm = new Int16Array(e.memory.buffer, e.janus_wasm_get_audio_ptr(), e.janus_wasm_get_audio_frames() * 2);
    for (let i = 0; i < pcm.length; i++) peak = Math.max(peak, Math.abs(pcm[i]));
  }
  let traps = 0;
  for (let mode = 1; mode <= 5; mode++) if (e.janus_wasm_inject_fault(mode) !== 0) traps++;
  console.log(JSON.stringify({ imports: imports.length, verts, distinct_models: fnvs.size, peak, traps }));
})().catch(err => { console.error(err); process.exit(1); });
"""
    cp = subprocess.run(["node", "-e", script, str(wasm_path), str(n_models)], check=True, capture_output=True, text=True)
    return json.loads(cp.stdout.strip())


@pytest.mark.fast
def test_quantum_openqasm3_and_surface_code_lifters() -> None:
    qasm = "OPENQASM 3.0;\nqubit[2] q;\nh q[0];\ncx q[0], q[1];\n"
    res = lift_openqasm_to_c(qasm, prefix="ut_bell")
    assert res.num_qubits == 2
    assert res.gate_count == 2
    assert res.entangling_count == 1
    assert "ut_bell_gate_cx" in res.c_source

    with pytest.raises(UnsupportedQuantumGateError):
        lift_openqasm_to_c("OPENQASM 3.0;\nqubit[2] q;\nmagic_gate q[0];\n", strict=True)

    qec = lift_surface_code_qec_to_c("DISTANCE 3\nX_STAB 0 1 3 4\nZ_STAB 1 2 4 5\n", prefix="ut_qec")
    assert qec.distance == 3
    assert qec.data_qubits == 9
    assert "ut_qec_extract_and_decode" in qec.c_source


@pytest.mark.fast
def test_esoteric_invariants_ternary_reversibility_agc_parity_bombe() -> None:
    # 1. Balanced ternary roundtrip across negative, zero, positive values
    for v in (-121, -13, -1, 0, 1, 13, 121):
        assert trits_to_int(int_to_trits(v, 9)) == v
    st = lift_setun_ternary_to_c([int_to_trits(1, 3) + int_to_trits(0, 6), int_to_trits(0, 3) + int_to_trits(0, 6)])
    assert "setun_trit_gate" in st.c_source

    # 2. Pendulum reversible CPU rejects non-bijective ADD R0, R0
    with pytest.raises(ValueError, match="Non-bijective"):
        lift_pendulum_reversible_to_c(["ADD R0, R0"])
    pend = lift_pendulum_reversible_to_c(["ADDI R0, 7", "ADD R1, R0", "TOFFOLI R2, R0, R1"])
    assert "bits_erased = 0u" in pend.c_source

    # 3. Apollo AGC Block II rejects even-parity corrupted rope-core word fail-closed
    good = encode_agc_word_with_odd_parity(0o30001)
    assert lift_agc_block2_to_c([good]).insn_count == 1
    corrupted = good ^ 0x8000  # flip odd parity bit -> even parity!
    with pytest.raises(ValueError, match="Parity Alarm"):
        lift_agc_block2_to_c([corrupted])

    # 4. Babbage cards & Turing 1940 Bombe Diagonal Board
    bab = lift_babbage_cards_to_c("N0 1000\nN1 2000\nL 0 1\n+\nS 2\nH\n")
    assert bab.insn_count == 6
    bombe = lift_turing_bombe_to_c("TEST_REG E\nMENU E T 0\nMENU T E 1\n")
    assert "Diagonal Board" in bombe.c_source


@pytest.mark.parametrize(
    ("builder", "fname"),
    [
        (p1.build_quantum_openqasm3_wasm, "quantum_openqasm3_statevector.wasm"),
        (p1.build_quantum_surface_code_qec_wasm, "quantum_surface_code_qec.wasm"),
        (p1.build_setun_ternary_wasm, "setun_1958_balanced_ternary.wasm"),
        (p1.build_pendulum_reversible_wasm, "pendulum_reversible_cpu.wasm"),
        (p1.build_neuromorphic_snn_wasm, "neuromorphic_snn_aer_core.wasm"),
        (p1.build_apollo_agc_dsky_wasm, "agc_1966_apollo_dsky.wasm"),
        (p1.build_babbage_analytical_engine_wasm, "babbage_1837_analytical_engine.wasm"),
        (p1.build_turing_bombe_wasm, "turing_1940_bletchley_bombe.wasm"),
        (p2.build_iapx432_capability_wasm, "iapx432_1981_capability_cpu.wasm"),
        (p2.build_symbolics_lisp_machine_wasm, "symbolics_3600_lisp_machine.wasm"),
        (p2.build_transputer_t800_wasm, "transputer_t800_occam_mesh.wasm"),
        (p2.build_i860_dual_issue_wasm, "i860_1989_dual_issue_pipeline.wasm"),
        (p2.build_atari2600_tia_beam_racing_wasm, "atari2600_tia_beam_racing.wasm"),
        (p2.build_snes_superfx_gsu2_wasm, "snes_superfx_gsu2_3d.wasm"),
        (p2.build_cm2_hypercube_wasm, "cm2_1987_hypercube_simd.wasm"),
        (p2.build_virtualboy_v810_wasm, "virtualboy_v810_stereo_3d.wasm"),
    ],
)
def test_pass61_quantum_esoteric_and_unemulatable_wasm(tmp_path: Path, builder, fname: str) -> None:
    out_wasm = tmp_path / fname
    meta = builder(out_wasm, work_dir=tmp_path / "work")
    assert out_wasm.exists()
    assert meta["wasm_size"] > 1000
    rt = _verify_wasm_in_node(out_wasm, n_models=3)
    assert rt["imports"] == 0
    assert rt["verts"] >= 18
    assert rt["distinct_models"] == 3
    assert rt["peak"] > 10
    assert rt["traps"] == 5
