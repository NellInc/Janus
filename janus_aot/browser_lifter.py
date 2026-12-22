"""Lightweight Browser Lifter Entrypoint for Pyodide (WebAssembly) covering all 33 CPU ISAs.

Runs 100% client-side inside Pyodide on static hosting (zero server, binaries
never leave the visitor's browser). Parses all 56 JANUS-AOT binary formats
(including PE32/PE32+ `.sys`/`.dll`/`.exe`, ELF32/ELF64, Mach-O, Intel HEX,
Motorola S-Record, a.out, ECOFF, XCOFF, PEF, Hunk, Game Boy `.gb`, JieLi
Pi32v2 `.fwsc`/`EM_PI32V2`, and raw bare-metal flash/EPROM images via
`discover_raw_flash`).

Lifts 26 pure-Python ISAs (including Zhuhai JieLi Pi32v2) instantaneously with
zero extra download, and lifts the remaining 7 Capstone-backed ISAs (`x86_64`,
`x86_32`, `x86_16`, `arm32`, `mips_le`, `mips_be`, `s390x`) lazily via
`@alexaltea/capstone-js@5.0.9` WASM bridged through
`janus_aot._browser_capstone_shim` -> all 33 CPU ISAs live in-browser!

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import hashlib
import shlex
from typing import Any, Callable, Dict, List, Optional

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    load_driver_bytes,
)
from .lift_6502 import lift_6502_driver
from .lift_alpha import lift_alpha_driver
from .lift_arm64 import lift_arm64_driver
from .lift_dsp_and_avionics_isas import (
    lift_mcs51_driver,
    lift_mil1750a_driver,
    lift_tms320_driver,
)
from .lift_ia64 import lift_ia64_driver
from .lift_infra_medical_isas import (
    lift_msp430_driver,
    lift_plc_iec61131_to_c,
    lift_tricore_driver,
)
from .lift_m68k import lift_m68k_driver
from .lift_obscure_isas import (
    lift_m6809_driver,
    lift_parisc_driver,
    lift_sh4_driver,
)
from .lift_pdp11 import lift_pdp11_driver
from .lift_pi32v2 import lift_pi32v2_driver
from .lift_ppc import lift_ppc_driver
from .lift_ppc_be import lift_ppc_be_driver
from .lift_riscv64 import lift_riscv64_driver
from .lift_sparc import lift_sparc_driver
from .lift_vax import lift_vax_driver
from .lift_wireless_mcu_isas import (
    lift_avr_driver,
    lift_pic18_driver,
    lift_xtensa_driver,
)
from .lift_z80 import lift_z80_driver
from .opt_passes import devirtualize_indirect_dispatch_c
from .universal_hardening_and_raw_flash import (
    discover_raw_flash,
    load_raw_flash_driver,
    harden_lifted_c,
)

# 26 pure-Python self-decoded ISA lifters (zero native C extension required in Pyodide)
PURE_PYTHON_LIFTERS: Dict[str, Callable[..., Any]] = {
    "arm64": lift_arm64_driver,
    "riscv64": lift_riscv64_driver,
    "ppc_be": lift_ppc_be_driver,
    "ppc_le": lift_ppc_driver,
    "sparc": lift_sparc_driver,
    "sparc64": lift_sparc_driver,
    "m68k": lift_m68k_driver,
    "vax": lift_vax_driver,
    "pdp11": lift_pdp11_driver,
    "alpha_le": lift_alpha_driver,
    "ia64": lift_ia64_driver,
    "z80": lift_z80_driver,
    "mos6502": lift_6502_driver,
    "avr": lift_avr_driver,
    "pic18": lift_pic18_driver,
    "xtensa": lift_xtensa_driver,
    "msp430": lift_msp430_driver,
    "tricore": lift_tricore_driver,
    "plc_iec61131": lift_plc_iec61131_to_c,
    "mcs51": lift_mcs51_driver,
    "tms320": lift_tms320_driver,
    "mil1750a": lift_mil1750a_driver,
    "m6809": lift_m6809_driver,
    "parisc": lift_parisc_driver,
    "sh4": lift_sh4_driver,
    "pi32v2": lift_pi32v2_driver,
}

# Lazy import SM83 (Game Boy) if marooned_micros_and_workstations is bundled
try:
    from .marooned_micros_and_workstations import lift_sm83_driver
    PURE_PYTHON_LIFTERS["sm83"] = lift_sm83_driver
except Exception:
    pass

CAPSTONE_ARCHS = frozenset({"x86_64", "x86_32", "x86_16", "arm32", "mips_le", "mips_be", "s390x"})


def _get_capstone_lifter(arch: str) -> Optional[Callable[..., Any]]:
    """Dynamically import a Capstone-backed lifter once `capstone` (native or browser WASM shim) is installed."""
    if arch not in CAPSTONE_ARCHS:
        return None
    try:
        import capstone  # noqa: F401
    except Exception:
        return None
    if arch == "x86_64":
        from .lift_x64 import lift_x64_driver
        return lift_x64_driver
    if arch == "x86_32":
        from .lift_x86 import lift_x86_driver
        return lift_x86_driver
    if arch == "x86_16":
        from .lift_x86_16 import lift_x86_16_driver
        return lift_x86_16_driver
    if arch == "arm32":
        from .lift_arm32 import lift_arm32_driver
        return lift_arm32_driver
    if arch == "mips_le":
        from .lift_mips import lift_mips_driver
        return lift_mips_driver
    if arch == "mips_be":
        from .lift_mips_be import lift_mips_be_driver
        return lift_mips_be_driver
    if arch == "s390x":
        from .lift_s390x import lift_s390x_driver
        return lift_s390x_driver
    return None


def detect_needed_capstone(raw: bytes, filename: str = "input.bin") -> Dict[str, Any]:
    """Quick header check so browser UI can lazily load capstone-js WASM only when needed."""
    data = bytes(raw)
    try:
        drv = load_driver_bytes(data, name=filename)
        arch = drv.arch
    except Exception:
        try:
            arch = discover_raw_flash(data).detected_arch
        except Exception:
            arch = ""
    return {"arch": arch, "needs_capstone": arch in CAPSTONE_ARCHS}

_MAX_BROWSER_BYTES = 16 * 1024 * 1024  # 16 MiB client-side safety bound


def _safe_prefix(filename: str) -> str:
    stem = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].split(".", 1)[0]
    cleaned = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in stem.lower())
    if not cleaned:
        cleaned = "guest_bin"
    if cleaned[0].isdigit():
        cleaned = "bin_" + cleaned
    return cleaned[:40]


def inspect_and_lift_bytes(
    raw: bytes,
    filename: str = "input.bin",
    *,
    harden: bool = True,
    strict: bool = True,
    embed_image: bool = False,
    opt_hot_loops: bool = True,
) -> Dict[str, Any]:
    """Parse and (when pure-Python ISA is supported) lift + harden arbitrary binary bytes."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError("Input must be raw bytes")
    data = bytes(raw)
    if len(data) == 0:
        raise ValueError("Input file is empty (0 bytes)")
    if len(data) > _MAX_BROWSER_BYTES:
        raise ValueError(f"Input size ({len(data)} bytes) exceeds 16 MiB browser safety limit")

    sha256 = hashlib.sha256(data).hexdigest()
    parse_mode = "container"
    raw_flash_info: Optional[Dict[str, Any]] = None
    drv: Optional[LoadedDriver] = None

    try:
        drv = load_driver_bytes(data, name=filename)
    except Exception as parse_err:
        # Fall back to bare-metal raw flash/EPROM auto-discovery
        try:
            disc = discover_raw_flash(data)
            drv = load_raw_flash_driver(data, source_name=filename)
            parse_mode = "raw_flash_autodiscovery"
            raw_flash_info = {
                "detected_isa": disc.detected_arch,
                "confidence": round(float(disc.confidence), 3),
                "base_va": f"0x{disc.base_address:x}",
                "entry_va": f"0x{disc.entry_point:x}",
                "rationale": disc.evidence,
            }
        except Exception as flash_err:
            return {
                "ok": False,
                "filename": filename,
                "size_bytes": len(data),
                "sha256": sha256,
                "error": f"Could not parse container ({parse_err}) or auto-discover raw flash ({flash_err})",
            }

    if drv is None:
        return {"ok": False, "lifted": False, "error": "No driver was decoded"}
    sections = [
        {
            "name": s.name or "(unnamed)",
            "vaddr": f"0x{s.vaddr:x}",
            "vsize": int(s.vsize),
            "raw_size": int(s.raw_size),
            "flags": (
                ("R" if (s.characteristics & IMAGE_SCN_MEM_READ) else "-")
                + ("W" if (s.characteristics & IMAGE_SCN_MEM_WRITE) else "-")
                + ("X" if (s.characteristics & IMAGE_SCN_MEM_EXECUTE) else "-")
            ),
        }
        for s in drv.sections
    ]
    imports = [
        {"index": imp.index, "dll": imp.dll, "name": imp.name, "iat_va": f"0x{imp.iat_va:x}"}
        for imp in drv.imports[:64]
    ]
    exports = [
        {"name": k, "vaddr": f"0x{v:x}"}
        for k, v in list(drv.exports.items())[:64]
    ]

    result: Dict[str, Any] = {
        "ok": True,
        "filename": filename,
        "size_bytes": len(data),
        "sha256": sha256,
        "parse_mode": parse_mode,
        "format": drv.fmt,
        "arch": drv.arch,
        "image_base": f"0x{drv.image_base:x}",
        "entry_va": f"0x{drv.entry_va:x}",
        "image_span_bytes": len(drv.image),
        "section_count": len(drv.sections),
        "sections": sections,
        "import_count": len(drv.imports),
        "imports": imports,
        "export_count": len(drv.exports),
        "exports": exports,
        "raw_flash": raw_flash_info,
        "lifted": False,
        "strict_requested": strict,
        "hardened": False,
        "block_count": 0,
        "insn_count": 0,
        "unsupported_count": 0,
        "unsupported": [],
        "cfi_target_count": 0,
        "applied_guards": [],
        "c_source": "",
        "c_lines": 0,
        "opt_hot_loops": bool(opt_hot_loops),
        "opt_stats": {},
        "opt_diff": "",
        "note": "",
        "cli_command": f"janus-aot recomp-wasm {shlex.quote(str(filename))} --out {_safe_prefix(filename)}.wasm"
                       + (" --harden" if harden else "")
                       + (" --wasm-size-opt --verify" if strict else " --non-strict --wasm-size-opt --verify"),
    }

    lifter = PURE_PYTHON_LIFTERS.get(drv.arch) or _get_capstone_lifter(drv.arch)
    if lifter is None:
        result["note"] = (
            f"Parsed {drv.fmt} ({drv.arch}) headers, sections, imports, and exports completely in-browser. "
            f"Enable Capstone WASM to lift '{drv.arch}' live, or run locally: "
            f"pip install janus-aot && {result['cli_command']}"
        )
        return result

    pfx = _safe_prefix(filename)
    try:
        kwargs: Dict[str, Any] = {"prefix": pfx, "strict": strict}
        # Some lifters support embed_image; keep browser output crisp and fast
        import inspect as _insp
        sig = _insp.signature(lifter)
        if "embed_image" in sig.parameters:
            kwargs["embed_image"] = embed_image
        if "strict" not in sig.parameters:
            kwargs.pop("strict", None)
        if "prefix" not in sig.parameters:
            kwargs.pop("prefix", None)

        if drv.arch == "plc_iec61131":
            il = bytes(drv.image)
            c_out = lifter(il, prefix=pfx)
            result.update(lifted=True, block_count=1, c_source=c_out,
                          c_lines=len(c_out.splitlines()),
                          insn_count=sum(bool(line.strip()) and not line.strip().startswith(b"(*")
                                         for line in il.splitlines()))
            if harden:
                result.update(ok=False, error="PLC IL hardening unavailable; C is unguarded.")
            return result
        lift = lifter(drv, **kwargs)
        if isinstance(lift, tuple):
            lift = lift[0]
        unsupported = list(getattr(lift, "unsupported", []))
        if strict and unsupported:
            result.update(ok=False, unsupported_count=len(unsupported), unsupported=unsupported[:32],
                          error=f"Strict lift rejected: {unsupported[0]}")
            return result
        c_out = lift.c_source
        applied_guards: List[str] = []
        cfi_count = 0
        if harden:
            hres = harden_lifted_c(lift)
            c_out = hres.lift.c_source
            applied_guards = list(hres.applied_guards)
            cfi_count = len(hres.valid_cfi_targets)
            result["hardened"] = True

        opt_stats: Dict[str, int] = {}
        opt_diff = ""
        if opt_hot_loops:
            import difflib
            unopt_c = c_out
            c_out, opt_stats = devirtualize_indirect_dispatch_c(unopt_c)
            if c_out != unopt_c:
                diff_lines = list(
                    difflib.unified_diff(
                        unopt_c.splitlines(),
                        c_out.splitlines(),
                        fromfile=f"{pfx}_unopt.c",
                        tofile=f"{pfx}_v13_opt.c",
                        n=2,
                        lineterm="",
                    )
                )
                opt_diff = "\n".join(diff_lines[:220])
                if len(diff_lines) > 220:
                    opt_diff += f"\n/* ... {len(diff_lines) - 220} more diff lines truncated ... */"

        result["lifted"] = True
        result["block_count"] = int(getattr(lift, "block_count", 0))
        result["insn_count"] = int(getattr(lift, "insn_count", 0))
        unsup = unsupported
        result["unsupported_count"] = len(unsup)
        result["unsupported"] = unsup[:32]
        result["applied_guards"] = applied_guards
        result["cfi_target_count"] = cfi_count
        result["opt_stats"] = opt_stats
        result["opt_diff"] = opt_diff
        result["c_source"] = c_out
        result["c_lines"] = c_out.count("\n") + 1

        # v2.1.0 In-Browser Workbench: Structured Decompiler + Direct LLVM-IR + Static Security Audit
        try:
            from .decompiler import decompile_lifted_c
            dec = decompile_lifted_c(c_out, driver=drv)
            result["decompile"] = {
                "function_count": dec.function_count,
                "block_count": dec.block_count,
                "loop_count": dec.loop_count,
                "string_count": dec.string_count,
                "pseudo_c": dec.pseudo_c,
                "mermaid_cfg": dec.mermaid_cfg,
                "dot_cfg": dec.dot_cfg,
            }
        except Exception:
            result["decompile"] = None

        try:
            from .llvm_ir_emit import LLVM_IR_SUPPORTED_ARCHS, lift_any_to_llvm_ir
            if drv.arch in LLVM_IR_SUPPORTED_ARCHS:
                ir_res = lift_any_to_llvm_ir(drv, prefix=pfx, harden=harden)
                result["llvm_ir"] = {
                    "arch": ir_res.arch,
                    "blocks": ir_res.block_count,
                    "insns": ir_res.insn_count,
                    "vector_ops_emitted": ir_res.vector_ops_emitted,
                    "ir_source": ir_res.ir_source,
                }
            else:
                result["llvm_ir"] = None
        except Exception:
            result["llvm_ir"] = None
    except Exception as lift_err:
        result.update(ok=False, error=str(lift_err))
        result["note"] = f"Parsed {drv.fmt} ({drv.arch}) cleanly; lifting stopped: {lift_err}"

    try:
        from .security_audit import audit_binary_bytes, to_cyclonedx_15, to_sarif_210
        aud = audit_binary_bytes(data, name=filename)
        result["security_audit"] = aud
        result["sarif_210"] = to_sarif_210(aud)
        result["cyclonedx_15"] = to_cyclonedx_15(aud)
    except Exception:
        result["security_audit"] = None

    return result


def compile_direct_wasm_bytes(
    raw: bytes,
    filename: str = "input.bin",
    *,
    harden: bool = True,
    strict: bool = True,
    opt_hot_loops: bool = True,
    mode: str = "auto",
) -> Dict[str, Any]:
    """Lift + harden binary bytes and compile directly to zero-import WebAssembly 1.0 inside Pyodide (zero server/Clang)."""
    import base64
    from .wasm_direct_emit import compile_lift_direct_to_wasm

    data = bytes(raw)
    if len(data) == 0:
        return {"ok": False, "error": "Input file is empty (0 bytes)"}
    if len(data) > _MAX_BROWSER_BYTES:
        return {"ok": False, "error": f"Input size ({len(data)} bytes) exceeds 16 MiB browser limit"}

    try:
        drv = load_driver_bytes(data, name=filename)
    except Exception:
        try:
            drv = load_raw_flash_driver(data, source_name=filename)
        except Exception as exc:
            return {"ok": False, "error": f"Unable to parse input binary: {exc}"}

    lifter = PURE_PYTHON_LIFTERS.get(drv.arch) or _get_capstone_lifter(drv.arch)
    if lifter is None:
        return {"ok": False, "error": f"No in-browser lifter available for ISA '{drv.arch}'"}

    pfx = _safe_prefix(filename)
    try:
        import inspect as _insp
        kwargs: Dict[str, Any] = {"prefix": pfx, "strict": strict}
        sig = _insp.signature(lifter)
        if "embed_image" in sig.parameters:
            kwargs["embed_image"] = True
        if "strict" not in sig.parameters:
            kwargs.pop("strict", None)
        if "prefix" not in sig.parameters:
            kwargs.pop("prefix", None)
        lift = lifter(drv, **kwargs)
        if isinstance(lift, tuple):
            lift = lift[0]
        if harden and drv.arch != "plc_iec61131":
            lift = harden_lifted_c(lift).lift
        opt_stats: Dict[str, int] = {}
        if opt_hot_loops:
            opt_c, opt_stats = devirtualize_indirect_dispatch_c(lift.c_source)
            lift.c_source = opt_c
        resolved_mode = mode
        if resolved_mode == "auto":
            resolved_mode = "posix" if (drv.arch == "x86_64" and drv.fmt in ("ELF64", "ELF32")) else "sandbox"
        emitted = compile_lift_direct_to_wasm(lift, mode=resolved_mode)
        wasm_bytes = emitted[0] if isinstance(emitted, tuple) else emitted.wasm_bytes
        return {
            "ok": True,
            "filename": filename,
            "arch": drv.arch,
            "format": drv.fmt,
            "mode": resolved_mode,
            "backend": "direct-wasm",
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
            "wasm_b64": base64.b64encode(wasm_bytes).decode("ascii"),
            "opt_stats": opt_stats,
            "block_count": int(getattr(lift, "block_count", 0)),
            "insn_count": int(getattr(lift, "insn_count", 0)),
        }
    except Exception as exc:
        return {"ok": False, "arch": drv.arch, "format": drv.fmt, "error": str(exc)}
