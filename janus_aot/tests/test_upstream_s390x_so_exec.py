"""Pytest fast gate for unmodified upstream Alpine Linux v3.25 IBM Mainframe
z/Architecture (`s390x`) `libz.so.1.4` shared library execution proof.
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_s390x_so_exec import verify_upstream_s390x_zlib_so


@pytest.mark.fast
def test_upstream_s390x_zlib_so_exec() -> None:
    report = verify_upstream_s390x_zlib_so()
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0, report
    assert report["zlib_version"] == "1.4", report
    assert report["crc32"] == "0xcbf43926", report
    assert report["adler32"] == "0x11e60398", report
    assert report["positive_ok"] is True, report
    assert report["controls"]["corrupt_rejected_z_data_error"] is True, report
    assert report["controls"]["mutation_caught"] is True, report
