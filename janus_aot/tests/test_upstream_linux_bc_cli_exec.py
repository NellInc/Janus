"""Pytest fast gate for unmodified upstream Alpine Linux v3.25 x86-64 GNU `bc 1.08.2` CLI."""
from __future__ import annotations

import pytest

from janus_aot.upstream_linux_bc_cli_exec import verify_upstream_alpine_bc


@pytest.mark.fast
def test_upstream_alpine_bc_cli_exec() -> None:
    report = verify_upstream_alpine_bc()
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0, report
    assert report["math_ok"] is True, report
    assert report["ver_ok"] is True, report
    assert report["controls"]["syntax_error_rejected"] is True, report
    assert report["controls"]["mutation_caught"] is True, report
