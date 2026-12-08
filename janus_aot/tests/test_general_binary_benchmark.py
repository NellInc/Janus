"""Tests for the clean-room General-Purpose User-Space Binary Recompilation Benchmark."""
from __future__ import annotations

import pytest

from janus_aot.general_binary_benchmark import verify_general_userspace_benchmark


@pytest.mark.fast
def test_general_userspace_binary_benchmark_6_isas_3_programs() -> None:
    res = verify_general_userspace_benchmark()
    assert res["passed"] is True, res
    assert res["total_binaries"] == 18
    assert res["passed_binaries"] == 18
    assert res["mutation_control"]["diverged_caught"] is True
    assert res["harden_fault_traps"] == {
        "canary": -11,
        "oob": -12,
        "cfi": -13,
        "mmio": -14,
        "loop_budget": -15,
    }
    for entry in res["entries"]:
        assert entry["passed"] is True
        assert entry["unsupported_count"] == 0
        assert entry["unhardened_hex"] == entry["expected_hex"]
        assert entry["hardened_hex"] == entry["expected_hex"]
        assert entry["hardened_error"] == 0
        assert entry["fault_count"] == 0
        assert entry["trap_count"] == 0
