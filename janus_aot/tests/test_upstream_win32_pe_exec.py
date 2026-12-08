"""Tests for unmodified upstream Windows PE32+ executable (`i386-win32-tcc.exe`) via Win32 IAT bridge."""
from __future__ import annotations

import pytest

from janus_aot.upstream_win32_pe_exec import verify_upstream_win32_pe_binary


@pytest.mark.fast
def test_upstream_win64_pe32plus_tcc_end_to_end() -> None:
    report = verify_upstream_win32_pe_binary()
    assert report["all_passed"] is True, report
    assert report["format"] == "PE32+"
    assert report["arch"] == "x86_64"
    assert report["unsupported_count"] == 0
    assert report["insn_count"] >= 30000
    assert report["version_ok"] is True
    assert report["version_stdout"] == "tcc version 0.9.27 (i386 Windows)"
    assert report["compile_c_ok"] is True
    assert report["compile_c_obj_bytes"] >= 256
    assert "add_nums" in report["compile_c_obj_exports"]
    assert "main" in report["compile_c_obj_exports"]
    assert report["compile_c_obj_relifted_insns"] >= 10
    assert report["controls"]["bad_flag_rejected"] is True
    assert report["controls"]["mutation_caught"] is True
