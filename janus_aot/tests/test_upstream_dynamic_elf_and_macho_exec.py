"""Fast verification tests for unmodified dynamically linked Linux ELFs
(Alpine v3.25 x86-64 and aarch64 `tini`) and unmodified macOS Universal Mach-O
(`jedisct1/minisign` 2.0.0 with real Ed25519 + BLAKE2b verification).
"""
from __future__ import annotations

import pytest

from janus_aot.upstream_dynamic_elf_and_macho_exec import (
    verify_upstream_dynamic_elf_aarch64,
    verify_upstream_dynamic_elf_x86_64,
    verify_upstream_macos_macho_minisign,
    verify_upstream_macos_macho_minisign_arm64,
)


@pytest.mark.fast
def test_upstream_dynamic_linux_elf_x86_64_tini() -> None:
    res = verify_upstream_dynamic_elf_x86_64()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["import_count"] >= 35
    assert res["version_stdout"] == "tini version 0.19.0"
    assert res["controls"]["bad_flag_rejected"]
    assert res["controls"]["mutation_caught"]


@pytest.mark.fast
def test_upstream_dynamic_linux_elf_aarch64_tini() -> None:
    res = verify_upstream_dynamic_elf_aarch64()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["import_count"] >= 40
    assert res["version_stdout"] == "tini version 0.19.0"
    assert res["controls"]["bad_flag_rejected"]
    assert res["controls"]["mutation_caught"]


@pytest.mark.fast
def test_upstream_macos_universal_macho_minisign_ed25519() -> None:
    res = verify_upstream_macos_macho_minisign()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["insn_count"] >= 30000
    assert res["import_count"] >= 50
    assert res["version_stdout"] == "minisign 2.0.0"
    assert res["ed25519_verify_ok"]
    assert res["controls"]["tampered_msg_rejected"]
    assert res["controls"]["mutation_caught"]


@pytest.mark.fast
def test_upstream_macos_universal_macho_minisign_arm64_ed25519() -> None:
    res = verify_upstream_macos_macho_minisign_arm64()
    assert res["all_passed"], res
    assert res["unsupported_count"] == 0
    assert res["insn_count"] >= 20000
    assert res["import_count"] >= 50
    assert res["version_stdout"] == "minisign 2.0.0"
    assert res["ed25519_verify_ok"]
    assert res["controls"]["tampered_msg_rejected"]
    assert res["controls"]["mutation_caught"]
