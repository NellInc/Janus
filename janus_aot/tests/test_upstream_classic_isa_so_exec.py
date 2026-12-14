"""Pytest fast gates for unmodified upstream classic multi-ISA ELF32 `libz.so`
shared libraries: ARMv7 Thumb-2 (`arm32`), PowerPC 32 BE (`ppc_be`),
Motorola 68k (`m68k`), MIPS32 BE (`mips_be`), and MIPS32 LE (`mips_le`).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_classic_isa_so_exec import (
    CLASSIC_ISA_ZLIB_SPECS,
    verify_upstream_classic_zlib_so,
)


@pytest.mark.fast
@pytest.mark.parametrize("arch", ["arm32", "ppc_be", "m68k", "mips_be", "mips_le"])
def test_upstream_classic_isa_zlib_so_exec(arch: str) -> None:
    spec = CLASSIC_ISA_ZLIB_SPECS[arch]
    report = verify_upstream_classic_zlib_so(arch)
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0, report
    assert report["zlib_version"] == spec["expected_ver"], report
    assert report["crc32"] == "0xcbf43926", report
    assert report["adler32"] == "0x11e60398", report
    assert report["positive_ok"] is True, report
    assert report["controls"]["corrupt_rejected_z_data_error"] is True, report
    assert report["controls"]["mutation_caught"] is True, report
