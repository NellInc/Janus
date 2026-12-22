"""JANUS-AOT v2.1.0 Pillar 3 Verification Suite: Deep External Differential Oracles & 14-ISA CBMC Formal Proofs."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import pytest

from janus_aot.diff_oracle import run_deep_v21_unicorn_oracle, unicorn_available
from janus_aot.llvm_ir_emit import find_llvm_tool
from janus_aot.verification.cbmc_harden_proof import ALL_CBMC_14_ISAS, find_cbmc, run_cbmc_formal_proofs

PKG_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_DIR.parent if (PKG_DIR.parent / "janus_aot").is_dir() else PKG_DIR


@pytest.mark.fast
def test_v21_deep_memory_bigendian_neon_and_llvm_ir_unicorn_oracles(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("Deep Unicorn + LLVM-IR oracle runs on macOS/Linux")
    if not unicorn_available():
        pytest.skip("unicorn package not installed")
    if not (find_llvm_tool("clang") and find_llvm_tool("opt")):
        pytest.skip("clang and opt required for LLVM-IR oracle")

    rec_p = tmp_path / "deep_oracle.json"
    rep = run_deep_v21_unicorn_oracle(receipt_path=rec_p)
    assert rep["passed"] is True, f"Deep oracle mismatch: {rep}"
    assert rep["mutation_sensitivity_caught"] is True
    assert set(rep["suites"].keys()) == {"memory_bigendian_controlflow", "arm64_neon_128bit", "llvm_ir_multi_isa"}
    assert rec_p.is_file()


@pytest.mark.fast
def test_v21_cbmc_14isa_coverage_and_receipt() -> None:
    assert len(ALL_CBMC_14_ISAS) == 14
    receipt_p = REPO_ROOT / "benchmarks" / "cbmc_harden_proof_receipt.json"
    if receipt_p.is_file():
        data = json.loads(receipt_p.read_text(encoding="utf-8"))
        assert data.get("passed") is True
        assert data.get("all_5_mutants_refuted_by_cbmc") is True
        assert len(data.get("isas_verified", [])) == 14
        for isa in ALL_CBMC_14_ISAS:
            assert data["isa_reports"][isa]["passed"] is True
    elif find_cbmc():
        rep = run_cbmc_formal_proofs(isas=("x86_64", "arm64"))
        assert rep["passed"] is True
        assert rep["all_5_mutants_refuted_by_cbmc"] is True
