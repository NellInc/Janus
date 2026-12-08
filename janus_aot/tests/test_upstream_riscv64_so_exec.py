"""Fast verification test for unmodified upstream Alpine Linux v3.25 RISC-V 64
shared library `libz.so.1.4` (zlib 1.4 DEFLATE compressor/decompressor, riscv64).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_riscv64_so_exec import verify_upstream_riscv64_zlib_so


@pytest.mark.fast
def test_upstream_alpine_riscv64_zlib_shared_library_end_to_end() -> None:
    res = verify_upstream_riscv64_zlib_so()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["export_count"] >= 90
    assert res["insn_count"] >= 14000
    assert res["zlib_version"] == "1.4"
    assert res["crc32"] == "0xcbf43926"
    assert res["adler32"] == "0x11e60398"
    assert res["compressed_bytes"] < res["plain_bytes"]
    assert res["controls"]["corrupt_rejected_z_data_error"]
    assert res["controls"]["mutation_caught"]
