"""JANUS-AOT v1.6.0 Formal CBMC Proof & C Runtime LibFuzzer + ASan/UBSan Suite."""
from __future__ import annotations

import pytest

from janus_aot.verification.cbmc_harden_proof import find_cbmc, run_cbmc_formal_proofs
from janus_aot.fuzz.run_c_runtime_fuzz import run_c_runtime_fuzz


@pytest.mark.skipif(find_cbmc() is None, reason="cbmc not installed on host")
def test_v16_cbmc_formal_hardening_3_isas_and_5_mutation_counterexamples() -> None:
    """Prove all 5 `--harden` invariants in CBMC across x86_64, arm64, pdp11 + 5/5 mutation counterexamples."""
    rep = run_cbmc_formal_proofs(isas=("x86_64", "arm64", "pdp11"))
    assert rep["passed"] is True, f"CBMC formal proof failed: {rep}"
    for isa in ("x86_64", "arm64", "pdp11"):
        assert rep["isa_reports"][isa]["passed"] is True, f"CBMC failed on {isa}: {rep['isa_reports'][isa]}"
    assert rep["all_5_mutants_refuted_by_cbmc"] is True
    for mname, mres in rep["mutation_counterexamples"].items():
        assert mres["counterexample_found"] is True, f"CBMC mutant {mname} was NOT caught!"


def test_v16_c_runtime_libfuzzer_asan_ubsan_smoke() -> None:
    """Run C runtime LibFuzzer/ASan/UBSan harness across EH, signals, atomics, and VFS normalization."""
    rep = run_c_runtime_fuzz(seconds=3)
    assert rep["passed"] is True, f"C runtime ASan/UBSan fuzzer failed: {rep}"
    assert rep["asan_ubsan_findings"] == 0
    assert rep["executed_units"] >= 10000
