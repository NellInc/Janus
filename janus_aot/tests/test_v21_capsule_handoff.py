"""JANUS-AOT v2.1.0 Pillar 6 Verification Suite: JNST v2 Portable Cross-Runtime Capsule Handoff."""
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import sys
import pytest

from janus_aot.capsule import (
    CapsuleFormatError,
    CapsuleTamperError,
    JanusCapsuleV2,
    decode_capsule_v2,
    encode_capsule_v2,
    prove_native_to_wasm_capsule_handoff,
    verify_capsule_file,
)
from janus_aot.cli import main as cli_main
from janus_aot.llvm_ir_emit import find_llvm_tool


@pytest.mark.fast
def test_v21_capsule_v2_codec_and_tamper_rejection(tmp_path: Path) -> None:
    img_sha = hashlib.sha256(b"guest-image-bytes").hexdigest()
    cap = JanusCapsuleV2(
        arch="x86_64",
        image_sha256=img_sha,
        pc=0x1000,
        step_count=90,
        ram_base_va=0x20000000,
        registers=[0x1111, 0x2222, 0x3333, 0x4444],
        ram_bytes=bytes(range(256)),
        hardened=True,
        metadata={"origin": "native-c11"},
    )
    wire = encode_capsule_v2(cap, compress=True)
    assert wire[:4] == b"JNST"
    dec = decode_capsule_v2(wire, expected_image_sha256=img_sha)
    assert dec.arch == "x86_64"
    assert dec.pc == 0x1000
    assert dec.step_count == 90
    assert dec.registers == [0x1111, 0x2222, 0x3333, 0x4444]
    assert dec.ram_bytes == bytes(range(256))
    assert dec.hardened is True

    # Mutation check 1: flip 1 bit in header -> MUST fail closed with CapsuleTamperError
    bad_hdr = bytearray(wire)
    bad_hdr[16] ^= 0x01
    with pytest.raises(CapsuleTamperError):
        decode_capsule_v2(bytes(bad_hdr))

    # Mutation check 2: flip 1 bit in payload -> MUST fail closed with CapsuleTamperError
    bad_pay = bytearray(wire)
    bad_pay[-1] ^= 0x80
    with pytest.raises(CapsuleTamperError):
        decode_capsule_v2(bytes(bad_pay))

    # Mutation check 3: wrong expected_image_sha256 -> MUST fail closed
    with pytest.raises(CapsuleTamperError):
        decode_capsule_v2(wire, expected_image_sha256="0" * 64)

    # Mutation check 4: truncated magic -> CapsuleFormatError
    with pytest.raises(CapsuleFormatError):
        decode_capsule_v2(b"NOPE" + wire[4:])

    # CLI `janus-aot capsule verify`
    cap_p = tmp_path / "state.jnst"
    cap_p.write_bytes(wire)
    rep = verify_capsule_file(cap_p, expected_image_sha256=img_sha)
    assert rep["verified"] is True
    assert cli_main(["capsule", "verify", str(cap_p), "--expected-image-sha256", img_sha]) == 0


@pytest.mark.fast
def test_v21_live_native_to_wasm_capsule_handoff(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("Native POSIX + Node WASM handoff runs on macOS/Linux")
    if not (find_llvm_tool("clang") and find_llvm_tool("opt") and find_llvm_tool("wasm-ld") and shutil.which("node")):
        pytest.skip("clang, opt, wasm-ld, and node required")

    receipt_p = tmp_path / "capsule_handoff_receipt.json"
    rep = prove_native_to_wasm_capsule_handoff(total_steps=200, split_step=90, receipt_path=receipt_p)
    assert rep["passed"] is True
    assert rep["tamper_1bit_rejected"] is True
    assert rep["regs_bit_exact"] is True and rep["ram_bit_exact"] is True
    assert rep["control_rax"] == rep["wasm_resumed_rax"]
    assert rep["control_ram_sha256"] == rep["wasm_resumed_ram_sha256"]
    assert receipt_p.is_file()
