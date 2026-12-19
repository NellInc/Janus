"""JANUS-AOT v1.4.0 Differential Lockstep ISA Oracle Tests (`test_diff_oracle.py`).

Verifies randomized instruction sequences and boundary values lockstep across 6 distinct
CPU ISAs (x86_64, arm64, riscv64, pdp11, 6502, pi32v2) under full `--harden` + Pass (e)/(f)/(g),
plus mutation sensitivity proving an injected 1-bit lifting bug is caught immediately.
"""
from __future__ import annotations

import shutil
import sys

import pytest

from janus_aot.diff_oracle import run_all_diff_oracles, run_x64_diff_oracle


@pytest.mark.fast
def test_v14_differential_lockstep_oracle_six_isas_and_mutation() -> None:
    if sys.platform == "win32" and shutil.which("gcc") is None:
        pytest.skip("MinGW gcc required on Windows")
    if shutil.which("clang") is None and shutil.which("gcc") is None:
        pytest.skip("host C compiler required")

    report = run_all_diff_oracles(trials_per_isa=5)
    assert report["passed"] is True, f"Differential lockstep mismatch: {report}"
    assert report["total_trials"] == 30
    assert report["total_instructions_checked"] >= 500

    # Mutation sensitivity: injecting a 1-bit XOR defect MUST be caught immediately
    mut = run_x64_diff_oracle(trials=2, mutate_bug=True)
    assert mut.passed is False and len(mut.mismatches) >= 1, (
        "Differential oracle failed mutation check: injected 1-bit defect went undetected!"
    )
