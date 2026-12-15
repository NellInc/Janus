"""Pytest fast gates for unmodified upstream expanded multi-ISA `libz.so`
shared libraries: x86-32 i386 (`x86_32`), UltraSPARC V9 (`sparc64`),
SPARC V8 (`sparc`), and DEC Alpha AXP (`alpha_le`).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_expanded_isa_so_exec import (
    EXPANDED_ISA_ZLIB_SPECS,
    verify_upstream_expanded_zlib_so,
)


@pytest.mark.fast
@pytest.mark.parametrize("arch", ["x86_32", "sparc64", "sparc", "alpha_le"])
def test_upstream_expanded_isa_zlib_so_exec(arch: str) -> None:
    spec = EXPANDED_ISA_ZLIB_SPECS[arch]
    report = verify_upstream_expanded_zlib_so(arch)
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0, report
    assert report["zlib_version"] == spec["expected_ver"], report
    assert report["crc32"] == "0xcbf43926", report
    assert report["adler32"] == "0x11e60398", report
    assert report["positive_ok"] is True, report
    assert report["controls"]["corrupt_rejected_z_data_error"] is True, report
    assert report["controls"]["mutation_caught"] is True, report
