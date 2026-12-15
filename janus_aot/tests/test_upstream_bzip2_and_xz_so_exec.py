"""Pytest fast gates for unmodified upstream ELF64 x86-64 compression shared libraries:
Alpine Linux v3.25 `libbz2.so.1.0.8` (bzip2) and `liblzma.so.5.8.5` (XZ / LZMA2).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_bzip2_and_xz_so_exec import (
    UPSTREAM_CODEC_SPECS,
    verify_upstream_codec_so,
)


@pytest.mark.fast
@pytest.mark.parametrize("codec", ["libbz2", "liblzma"])
def test_upstream_bzip2_and_xz_so_exec(codec: str) -> None:
    spec = UPSTREAM_CODEC_SPECS[codec]
    report = verify_upstream_codec_so(codec)
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0, report
    assert report["version"] == spec["expected_ver"], report
    assert report["positive_ok"] is True, report
    assert report["controls"]["corrupt_rejected"] is True, report
    assert report["controls"]["mutation_caught"] is True, report
