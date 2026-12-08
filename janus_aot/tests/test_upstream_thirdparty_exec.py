"""Tests for unmodified upstream Alpine Linux static ELF lifting, hardening, and execution."""
from __future__ import annotations

import pytest

from janus_aot.upstream_thirdparty_exec import (
    verify_upstream_busybox_static,
    verify_upstream_thirdparty_binaries,
)


@pytest.mark.fast
def test_upstream_alpine_static_binaries_end_to_end() -> None:
    report = verify_upstream_thirdparty_binaries()
    assert report["all_passed"] is True, report
    entries = {e["name"]: e for e in report["entries"]}
    assert entries["gzip.static"]["passed"] is True
    assert entries["gzip.static"]["unsupported_count"] == 0
    assert entries["gzip.static"]["insn_count"] >= 5000
    assert entries["gzip.static"]["syscalls"]["openat"] >= 1
    assert entries["gzip.static"]["syscalls"]["mmap"] >= 1
    assert entries["tini-static"]["passed"] is True
    assert entries["tini-static"]["unsupported_count"] == 0
    assert entries["tini-static"]["insn_count"] >= 12000
    assert entries["tini-static"]["syscalls"]["writev"] >= 1
    assert entries["tini-static-x86_64"]["passed"] is True
    assert entries["tini-static-x86_64"]["arch"] == "x86_64"
    assert entries["tini-static-x86_64"]["unsupported_count"] == 0
    assert entries["tini-static-x86_64"]["insn_count"] >= 9000
    assert entries["tini-static-x86_64"]["syscalls"]["arch_prctl"] >= 1
    assert entries["tini-static-x86_64"]["syscalls"]["writev"] >= 1
    ctrl = report["controls"]
    assert ctrl["gzip_missing_file_enoent_rejected"] is True
    assert ctrl["gzip_corrupt_crc_rejected"] is True
    assert ctrl["gzip_mutation_caught"] is True
    assert ctrl["tini_invalid_flag_rejected"] is True
    assert ctrl["tini_mutation_caught"] is True
    assert ctrl["tini_x64_invalid_flag_rejected"] is True
    assert ctrl["tini_x64_mutation_caught"] is True


@pytest.mark.slow
def test_upstream_alpine_busybox_static_219k_insns() -> None:
    report = verify_upstream_busybox_static()
    assert report["all_passed"] is True, report
    assert report["unsupported_count"] == 0
    assert report["insn_count"] >= 215000
    assert report["sha256sum_ok"] is True
    assert report["wc_ok"] is True
    assert report["enoent_rejected"] is True
