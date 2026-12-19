"""JANUS-AOT v1.1.0 tests for 33-ISA zero-import `recomp-wasm` compilation and mutation checks."""
from __future__ import annotations

from pathlib import Path
import struct
import pytest

from janus_aot.formats_jieli import build_clean_fwsc_container
from janus_aot.lift_pi32v2 import Pi32v2Asm
from janus_aot.recomp_wasm import (
    WasmSafetyFlagError,
    assert_no_forbidden_wasm_opt_flags,
    compile_lifted_c_to_wasm,
    find_wasm_clang,
    find_wasm_ld,
    recomp_binary_to_wasm,
)
from janus_aot.wasm_and_packaging import SUPPORTED_SOURCE_ISAS, audit_wasm_module


def _has_wasm_toolchain() -> bool:
    try:
        find_wasm_clang()
        find_wasm_ld()
        return True
    except FileNotFoundError:
        return False


@pytest.mark.fast
def test_recomp_wasm_supports_all_33_isas_and_builtin_pdp11(tmp_path: Path) -> None:
    assert "pi32v2" in SUPPORTED_SOURCE_ISAS
    assert len(SUPPORTED_SOURCE_ISAS) == 33
    if not _has_wasm_toolchain():
        pytest.skip("wasm-ld/clang wasm32 toolchain not installed on runner")

    out = tmp_path / "pdp11_v7.wasm"
    rep = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout",
        out,
        harden=True,
        size_opt=True,
        verify_node=True,
    )
    assert rep["passed"] is True
    assert rep["arch"] == "pdp11"
    assert rep["import_count"] == 0
    assert rep["wasm_bytes"] > 1000
    assert "janus_wasm_run_test" in rep["exports"]
    nv = rep["node_verify"]
    assert nv["guest_ret"] == 60
    assert nv["detected_sentinel"] == "JANUS-UNIX-V7-PDP11-1975!"
    assert nv["fault_count"] == 0 and nv["trap_count"] == 0


@pytest.mark.fast
def test_recomp_wasm_jieli_pi32v2_fwsc_live_zero_import(tmp_path: Path) -> None:
    if not _has_wasm_toolchain():
        pytest.skip("wasm-ld/clang wasm32 toolchain not installed on runner")
    asm = Pi32v2Asm(base_va=0x00010000)
    asm.mov_imm8(0, 19)
    asm.mov_imm8(1, 23)
    asm.add_rr(0, 1)
    asm.rts()
    code_bytes, _ = asm.assemble()
    fwsc = build_clean_fwsc_container(code_bytes, entry_va=0x00010000, load_va=0x00010000)
    fw_path = tmp_path / "mini_fm1.fwsc"
    fw_path.write_bytes(fwsc)

    out = tmp_path / "mini_fm1.wasm"
    rep = recomp_binary_to_wasm(
        fw_path,
        out,
        harden=True,
        size_opt=True,
        verify_node=True,
    )
    assert rep["passed"] is True
    assert rep["arch"] == "pi32v2"
    assert rep["format"] == "JIELI_FWSC"
    assert rep["import_count"] == 0
    assert rep["wasm_bytes"] > 500
    assert "janus_wasm_run_test" in rep["exports"]
    assert rep["node_verify"]["guest_ret"] == 42
    assert rep["node_verify"]["trap_count"] == 0


@pytest.mark.fast
def test_recomp_wasm_mutation_dead_stripped_and_import_fail_closed(tmp_path: Path) -> None:
    # Mutation 1: unexported static C gets dead-stripped to empty module -> audit_wasm_module MUST fail closed
    if _has_wasm_toolchain():
        empty_out = tmp_path / "dead.wasm"
        rec = compile_lifted_c_to_wasm("static int hidden_fn(void) { return 7; }\n", empty_out, size_opt=True, use_lto=False)
        assert rec.raw_bytes <= 64
        aud = audit_wasm_module(empty_out, source_arch="x86_64", allow_imports=False)
        assert aud.valid is False
        assert any("janus_wasm_run_test" in e for e in aud.errors)

    # Mutation 2: synthetic WASM with an import section (section id = 2) -> audit_wasm_module MUST reject
    imp_wasm = tmp_path / "has_import.wasm"
    # Minimal WASM header + type section (1 fn ()->()) + import section (env.f)
    type_sec = bytes([1, 4, 1, 0x60, 0, 0])
    imp_payload = bytes([1, 3]) + b"env" + bytes([1]) + b"f" + bytes([0, 0])
    imp_sec = bytes([2, len(imp_payload)]) + imp_payload
    imp_wasm.write_bytes(b"\x00asm" + struct.pack("<I", 1) + type_sec + imp_sec)
    imp_aud = audit_wasm_module(imp_wasm, source_arch="x86_64", allow_imports=False)
    assert imp_aud.valid is False
    assert any("import" in e.lower() for e in imp_aud.errors)

    # Mutation 3: forbidden Binaryen trap-eliding flag MUST raise WasmSafetyFlagError
    with pytest.raises(WasmSafetyFlagError):
        assert_no_forbidden_wasm_opt_flags(["-Oz", "--" + "traps" + "-never-" + "happen"])
