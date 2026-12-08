"""Tests for the clean-room POSIX Syscall Bridge & Multi-ISA Static Linux ELF User-Space Executables."""
from __future__ import annotations

import pytest

from janus_aot.syscall_bridge_and_userspace_exec import verify_posix_syscall_userspace_exec


@pytest.mark.fast
def test_posix_syscall_bridge_x86_64_arm64_riscv64() -> None:
    res = verify_posix_syscall_userspace_exec()
    assert res["passed"] is True, res
    assert res["total_executables"] == 3
    assert res["passed_executables"] == 3
    assert res["negative_control"]["blocked_caught"] is True
    assert res["mutation_control"]["diverged_caught"] is True
    for entry in res["entries"]:
        assert entry["passed"] is True
        assert entry["unsupported_count"] == 0
        assert entry["read_syscalls"] >= 2
        assert entry["write_syscalls"] == 1
        assert entry["exit_code"] == 0
        assert entry["harden_error"] == 0
        assert entry["stdout"] == res["expected_stdout"]
