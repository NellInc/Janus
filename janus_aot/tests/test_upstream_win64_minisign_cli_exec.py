"""Pytest fast gates for unmodified official Windows PE32+ `minisign.exe 2.0.1`
(BOTH Windows x86-64 AND Windows ARM64, full Ed25519 + BLAKE2b verification, zero Wine).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_win64_minisign_cli_exec import verify_upstream_win64_minisign


@pytest.mark.fast
@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_upstream_win64_minisign_cli_exec(arch: str) -> None:
    report = verify_upstream_win64_minisign(arch)
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0, report
    assert report["ver_ok"] is True, report
    assert report["verify_ok"] is True, report
    assert report["controls"]["tamper_rejected"] is True, report
    assert report["controls"]["mutation_caught"] is True, report
