"""JANUS-AOT v2.1.0 High-Level Typed Public Python SDK (`janus_aot.api`).

Provides stable, PEP 561 typed entry points for inspecting, security-auditing, decompiling,
diffing, lifting (C11 / Direct LLVM-IR), recompiling to WebAssembly, translating across OSes,
and verifying JNST v2 capsules.

Clean-room Apache-2.0 implementation; zero em/en dashes.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .capsule import (
    JanusCapsuleV2,
    decode_capsule_v2,
    encode_capsule_v2,
    prove_native_to_wasm_capsule_handoff,
    verify_capsule_file,
)
from .decompiler import DecompileResult, decompile_binary_bytes, decompile_lifted_c, diff_binaries
from .formats import LoadedDriver, load_driver, load_driver_bytes
from .llvm_ir_emit import LlvmIrLiftResult, lift_any_to_llvm_ir
from .recomp_wasm import recomp_binary_to_wasm
from .security_audit import (
    audit_binary_bytes,
    audit_binary_file,
    to_cyclonedx_15,
    to_sarif_210,
    to_slsa_provenance_v1,
    to_spdx_23,
)
from .translator import TranslationResult, translate_userland_binary
from .universal_converter import inspect_driver_source, lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c


def inspect_binary(path: str | Path) -> Dict[str, Any]:
    """Inspect a binary file across all 56 JANUS-AOT format families."""
    return inspect_driver_source(str(path))


def audit_binary(path: str | Path, *, output_format: str = "json") -> Dict[str, Any]:
    """Run static security audit and optionally convert to sarif, spdx, cyclonedx, or slsa."""
    rep = audit_binary_file(path)
    fmt = output_format.lower()
    if fmt == "sarif":
        return to_sarif_210(rep)
    if fmt == "spdx":
        return to_spdx_23(rep)
    if fmt == "cyclonedx":
        return to_cyclonedx_15(rep)
    if fmt == "slsa":
        return to_slsa_provenance_v1(rep)
    return rep


def lift_binary(
    path: str | Path,
    *,
    backend: str = "c11",
    harden: bool = True,
    prefix: Optional[str] = None,
    strict: bool = True,
) -> Any:
    """Lift a binary file to hardened C11 (`LiftResult`) or direct LLVM IR (`LlvmIrLiftResult`)."""
    drv = load_driver(str(path))
    if backend == "llvm-ir":
        return lift_any_to_llvm_ir(drv, prefix=prefix or "janus_ll", harden=harden)
    lifted = lift_any_driver(drv, prefix=prefix, strict=strict)
    if harden and lifted.arch != "plc_iec61131":
        return harden_lifted_c(lifted).lift
    return lifted


def decompile_binary(path: str | Path, *, strict: bool = False) -> DecompileResult:
    """Lift and recover structured pseudo-C, dominator loops, and DOT/Mermaid CFG."""
    p = Path(path).resolve()
    return decompile_binary_bytes(p.read_bytes(), name=p.name, strict=strict)


def recomp_to_wasm(
    source: str | Path,
    out_wasm: str | Path,
    *,
    backend: str = "auto",
    target: str = "zero-import",
    mode: str = "auto",
    harden: bool = True,
    verify_node: bool = False,
) -> Dict[str, Any]:
    """Compile a guest binary or built-in showcase to verified zero-import or WASI WebAssembly."""
    return recomp_binary_to_wasm(
        source,
        out_wasm,
        backend=backend,
        target=target,
        mode=mode,
        harden=harden,
        verify_node=verify_node,
    )


def translate_binary(
    source_path: str | Path,
    *,
    target: str,
    out_path: str | Path,
    harden: bool = True,
    backend: str = "c11",
    verify: bool = False,
    with_deps_dirs: Optional[List[str | Path]] = None,
) -> TranslationResult:
    """Translate a userland binary across OSes and CPU architectures."""
    return translate_userland_binary(
        source_path,
        target=target,
        out_path=out_path,
        harden=harden,
        backend=backend,
        verify=verify,
        with_deps_dirs=with_deps_dirs,
    )


__all__ = [
    "DecompileResult",
    "JanusCapsuleV2",
    "LlvmIrLiftResult",
    "LoadedDriver",
    "TranslationResult",
    "audit_binary",
    "audit_binary_bytes",
    "decode_capsule_v2",
    "decompile_binary",
    "decompile_lifted_c",
    "diff_binaries",
    "encode_capsule_v2",
    "inspect_binary",
    "lift_binary",
    "load_driver",
    "load_driver_bytes",
    "prove_native_to_wasm_capsule_handoff",
    "recomp_to_wasm",
    "translate_binary",
    "verify_capsule_file",
]
