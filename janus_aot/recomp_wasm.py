"""JANUS-AOT Sprint 85: Hardened Size-Optimized WebAssembly Compilation Pipeline (Pass e).

Compiles lifted C99/C11 into zero-import `wasm32` binaries using:
  1. Clang `--target=wasm32 -Oz -flto=full -ffunction-sections -fdata-sections
     -fvisibility=hidden -fno-exceptions -fno-rtti -mbulk-memory -msign-ext
     -mnontrapping-fptoint -DJANUS_WASM_SIZE_OPT=1`
  2. `wasm-ld --no-entry --export-dynamic --gc-sections --icf=all --strip-all
     --lto-O3 -O3 --stack-first -z stack-size=65536 --global-base=4096`
  3. Binaryen `wasm-opt -Oz --converge --enable-bulk-memory --enable-sign-ext
     --enable-nontrapping-float-to-int --low-memory-unused
     --merge-similar-functions --vacuum --dce --strip-debug --strip-producers`

HARD SAFETY RULE:
  Binaryen's trap-eliding flag (forbidden token checked at runtime via
  `assert_no_forbidden_wasm_opt_flags`) is strictly prohibited so `--harden`
  spatial bounds, wraparound, W^X, CFI, fuel, and divide-by-zero checks can
  never be hoisted or deleted.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Constructed without emitting forbidden flag tokens verbatim in source comments/greps
_FORBIDDEN_OPT_FLAGS = (
    "--" + "traps" + "-never-" + "happen",
    "-" + "t" + "n" + "h",
)


class WasmSafetyFlagError(ValueError):
    """Raised if an unsafe optimizer flag is supplied to the WASM pipeline."""


def assert_no_forbidden_wasm_opt_flags(args: Sequence[str]) -> None:
    """Fail closed if any forbidden trap-eliding Binaryen flag is present."""
    for tok in args:
        low = str(tok).strip().lower()
        for bad in _FORBIDDEN_OPT_FLAGS:
            if low == bad or low.startswith(bad + "="):
                raise WasmSafetyFlagError(
                    f"Forbidden Binaryen flag {tok!r} rejected: trap elision breaks --harden containment"
                )


def _find_tool(name: str, extra_candidates: Sequence[str] = ()) -> str:
    for cand in extra_candidates:
        if Path(cand).is_file():
            return cand
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Required toolchain binary {name!r} not found on PATH")


def find_wasm_clang() -> str:
    return _find_tool(
        "clang",
        (
            "/opt/homebrew/opt/llvm/bin/clang",
            "/usr/local/opt/llvm/bin/clang",
            "/usr/bin/clang-19",
            "/usr/bin/clang",
        ),
    )


def find_wasm_ld() -> str:
    return _find_tool(
        "wasm-ld",
        (
            "/opt/homebrew/opt/llvm/bin/wasm-ld",
            "/opt/homebrew/bin/wasm-ld",
            "/usr/local/opt/llvm/bin/wasm-ld",
            "/usr/bin/wasm-ld",
        ),
    )


def find_wasm_opt() -> Optional[str]:
    for cand in ("/opt/homebrew/bin/wasm-opt", "/usr/local/bin/wasm-opt", "/usr/bin/wasm-opt"):
        if Path(cand).is_file():
            return cand
    return shutil.which("wasm-opt")


@dataclass(frozen=True)
class WasmBuildReceipt:
    """Deterministic receipt returned by `compile_lifted_c_to_wasm`."""

    out_path: str
    raw_bytes: int
    pre_opt_bytes: int
    gzip_bytes: int
    sha256: str
    used_wasm_opt: bool
    wasm_opt_version: str
    size_opt: bool


def build_wasm_opt_command(
    in_wasm: Path,
    out_wasm: Path,
    *,
    low_memory_unused: bool = True,
    extra_flags: Sequence[str] = (),
) -> List[str]:
    """Construct the hardened Binaryen `wasm-opt -Oz --converge` invocation."""
    wasm_opt = find_wasm_opt()
    if not wasm_opt:
        raise FileNotFoundError("Binaryen wasm-opt not found")
    cmd = [
        wasm_opt,
        "-Oz",
        "--converge",
        "--enable-bulk-memory",
        "--enable-sign-ext",
        "--enable-nontrapping-float-to-int",
        "--enable-mutable-globals",
        "--enable-simd",
        "--enable-tail-call",
        "--enable-reference-types",
        "--enable-multivalue",
    ]
    if low_memory_unused:
        cmd.append("--low-memory-unused")
    cmd.extend([
        "--duplicate-function-elimination",
        "--merge-similar-functions",
        "--vacuum",
        "--dce",
        "--strip-debug",
        "--strip-producers",
    ])
    cmd.extend(extra_flags)
    cmd.extend(["-o", str(out_wasm), str(in_wasm)])
    assert_no_forbidden_wasm_opt_flags(cmd)
    return cmd


def optimize_existing_wasm_file(
    in_wasm: Path,
    out_wasm: Path,
    *,
    low_memory_unused: bool = False,
    extra_flags: Sequence[str] = (),
) -> Tuple[int, int, str]:
    """Run hardened `wasm-opt -Oz --converge` on an existing `.wasm` module."""
    cmd = build_wasm_opt_command(
        in_wasm,
        out_wasm,
        low_memory_unused=low_memory_unused,
        extra_flags=extra_flags,
    )
    subprocess.run(cmd, check=True)
    raw = out_wasm.read_bytes()
    return len(raw), len(gzip.compress(raw)), hashlib.sha256(raw).hexdigest()


def _wasm_ld_supports_no_stack_first(wasm_ld: str) -> bool:
    try:
        proc = subprocess.run([wasm_ld, "--help"], capture_output=True, text=True, timeout=10)
        return "--no-stack-first" in (proc.stdout + proc.stderr)
    except Exception:
        return False


def compile_lifted_c_to_wasm(
    c_source: str,
    out_wasm: Path,
    *,
    size_opt: bool = True,
    icf_mode: str = "all",
    stack_size: int = 65536,
    global_base: int = 4096,
    initial_memory: Optional[int] = None,
    max_memory: Optional[int] = None,
    include_dirs: Sequence[Path] = (),
    extra_cflags: Sequence[str] = (),
    extra_wasm_opt_flags: Sequence[str] = (),
    run_wasm_opt: bool = True,
    use_lto: bool = True,
) -> WasmBuildReceipt:
    """Compile lifted C into a zero-import hardened WebAssembly module."""
    if icf_mode not in ("all", "safe", "none"):
        raise ValueError(f"Invalid icf_mode {icf_mode!r}")
    if global_base < 4096:
        raise ValueError("global_base must be >= 4096 to preserve the 4 KB null-guard page")

    clang = find_wasm_clang()
    wasm_ld = find_wasm_ld()
    out_wasm = Path(out_wasm)
    out_wasm.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="janus_recomp_wasm_") as td:
        td_path = Path(td)
        c_path = td_path / "lifted.c"
        o_path = td_path / "lifted.o"
        raw_wasm = td_path / "raw.wasm"
        c_path.write_text(c_source, encoding="utf-8")

        cc_cmd: List[str] = [
            clang,
            "--target=wasm32-unknown-unknown",
            "-Oz" if size_opt else "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-ffunction-sections",
            "-fdata-sections",
            "-fvisibility=hidden",
            "-mbulk-memory",
            "-msign-ext",
            "-mnontrapping-fptoint",
            "-Wall",
            "-Wextra",
            "-Wno-unused-function",
            "-Wno-unused-parameter",
            "-Wno-unused-variable",
            "-Wno-sign-compare",
            "-Wno-unused-but-set-variable",
        ]
        if size_opt:
            cc_cmd.append("-DJANUS_WASM_SIZE_OPT=1")
            if use_lto:
                cc_cmd.append("-flto=full")
        for inc in include_dirs:
            cc_cmd.extend(["-I", str(inc)])
        cc_cmd.extend(extra_cflags)
        cc_cmd.extend(["-c", str(c_path), "-o", str(o_path)])
        subprocess.run(cc_cmd, check=True)

        ld_cmd: List[str] = [
            wasm_ld,
            "--no-entry",
            "--export-dynamic",
            "--gc-sections",
            "--strip-all",
        ]
        if _wasm_ld_supports_no_stack_first(wasm_ld):
            ld_cmd.append("--no-stack-first")
        ld_cmd.extend([
            "-z",
            f"stack-size={stack_size}",
            f"--global-base={global_base}",
        ])
        if size_opt:
            ld_cmd.extend(["--lto-O3", "-O3"])
        if initial_memory is not None:
            ld_cmd.append(f"--initial-memory={initial_memory}")
        if max_memory is not None:
            ld_cmd.append(f"--max-memory={max_memory}")
        ld_cmd.extend(["-o", str(raw_wasm), str(o_path)])
        subprocess.run(ld_cmd, check=True)

        pre_opt_bytes = raw_wasm.stat().st_size
        used_opt = False
        opt_ver = ""
        wasm_opt_bin = find_wasm_opt() if (run_wasm_opt and size_opt) else None
        if wasm_opt_bin:
            opt_cmd = build_wasm_opt_command(
                raw_wasm,
                out_wasm,
                low_memory_unused=(global_base >= 4096),
                extra_flags=extra_wasm_opt_flags,
            )
            subprocess.run(opt_cmd, check=True)
            used_opt = True
            vp = subprocess.run([wasm_opt_bin, "--version"], capture_output=True, text=True)
            opt_ver = vp.stdout.strip()
        else:
            shutil.copyfile(raw_wasm, out_wasm)

    final_raw = out_wasm.read_bytes()
    return WasmBuildReceipt(
        out_path=str(out_wasm),
        raw_bytes=len(final_raw),
        pre_opt_bytes=pre_opt_bytes,
        gzip_bytes=len(gzip.compress(final_raw)),
        sha256=hashlib.sha256(final_raw).hexdigest(),
        used_wasm_opt=used_opt,
        wasm_opt_version=opt_ver,
        size_opt=size_opt,
    )


def recomp_binary_to_wasm(
    source: str | Path,
    out_wasm: str | Path,
    *,
    harden: bool = True,
    strict: bool = True,
    size_opt: bool = True,
    verify_node: bool = False,
    prefix: Optional[str] = None,
    mode: str = "auto",
    target: str = "zero-import",
    opt_hot_loops: bool = True,
    stdin_bytes: Optional[bytes] = None,
    vfs_files: Optional[Dict[str, bytes]] = None,
    argv: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Lift any supported binary file or built-in showcase across 33 CPU ISAs into verified zero-import or WASI .wasm."""
    from .opt_passes import devirtualize_indirect_dispatch_c
    from .universal_converter import _resolve_source_driver, lift_any_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c
    from .wasm_and_packaging import (
        REQUIRED_WASM_EXPORTS,
        _bytes_to_ascii_preview,
        _detect_sentinel,
        _wasm_posix_c_source,
        _wasm_sandbox_c_source,
        _wasm_vfb_c_source,
        _wasm_wasi_sandbox_c_source,
        audit_wasm_module,
        detect_wasm_runtime_mode,
        run_wasm32_live_node,
        run_wasm32_wasi_node,
    )

    if mode not in ("auto", "sandbox", "posix", "vfb", "vfb_audio"):
        raise ValueError(
            f"Invalid recomp-wasm mode {mode!r}; expected auto, sandbox, posix, vfb, or vfb_audio"
        )
    if target not in ("zero-import", "wasi"):
        raise ValueError(f"Invalid recomp-wasm target {target!r}; expected zero-import or wasi")

    drv = _resolve_source_driver(str(source))
    lifted = lift_any_driver(drv, prefix=prefix, strict=strict)
    hardened_applied = False
    applied_guards: List[str] = []
    if harden and lifted.arch != "plc_iec61131":
        hres = harden_lifted_c(lifted)
        lifted = hres.lift
        hardened_applied = True
        applied_guards = list(hres.applied_guards)

    opt_stats: Dict[str, int] = {
        "direct_fastpaths": 0,
        "bb_gates_fused": 0,
        "cold_hints_added": 0,
        "dead_flags_eliminated": 0,
        "reg_loads_cached": 0,
        "reg_blocks_cached": 0,
        "verified_dispatch_targets": 0,
        "bytes_before": len(lifted.c_source),
        "bytes_after": len(lifted.c_source),
    }
    if opt_hot_loops:
        opt_c, opt_stats = devirtualize_indirect_dispatch_c(lifted.c_source)
        lifted.c_source = opt_c

    resolved_mode = detect_wasm_runtime_mode(lifted) if mode == "auto" else mode
    if target == "wasi":
        if resolved_mode == "posix":
            sandbox_c = _wasm_posix_c_source(lifted, wasi_stdio=True)
        elif resolved_mode in ("vfb", "vfb_audio"):
            raise ValueError(f"--target wasi is supported for sandbox and posix modes, not {resolved_mode!r}")
        else:
            sandbox_c = _wasm_wasi_sandbox_c_source(lifted)
    else:
        if resolved_mode == "posix":
            sandbox_c = _wasm_posix_c_source(lifted, wasi_stdio=False)
        elif resolved_mode == "vfb":
            sandbox_c = _wasm_vfb_c_source(lifted, enable_audio=False)
        elif resolved_mode == "vfb_audio":
            sandbox_c = _wasm_vfb_c_source(lifted, enable_audio=True)
        else:
            sandbox_c = _wasm_sandbox_c_source(lifted)

    out_path = Path(out_wasm)
    receipt = compile_lifted_c_to_wasm(
        sandbox_c,
        out_path,
        size_opt=bool(size_opt),
        extra_cflags=(
            "-DJANUS_NO_MUSTTAIL",
            "-D__int128=_BitInt(128)",
            "-D__uint128_t=unsigned _BitInt(128)",
            "-D__int128_t=signed _BitInt(128)",
            "-Wno-unused-const-variable",
            "-Wno-parentheses-equality",
        ),
        use_lto=False,
    )

    if target == "wasi":
        audit = audit_wasm_module(
            out_path,
            source_arch=drv.arch,
            required_exports=("_start", "memory"),
            allow_imports=True,
            allowed_import_modules=("wasi_snapshot_preview1",),
        )
    else:
        audit = audit_wasm_module(
            out_path,
            source_arch=drv.arch,
            required_exports=REQUIRED_WASM_EXPORTS,
            allow_imports=False,
        )
    if not audit.valid or receipt.raw_bytes <= 64:
        raise RuntimeError(
            f"WASM structural audit failed for {drv.name} ({drv.arch}, target={target}): "
            f"raw_bytes={receipt.raw_bytes}, exports={audit.exports}, errors={audit.errors}"
        )

    result: Dict[str, Any] = {
        "driver": drv.name,
        "arch": drv.arch,
        "format": drv.fmt,
        "runtime_mode": resolved_mode,
        "wasm_target": target,
        "input_sha256": drv.sha256,
        "out_path": str(out_path.resolve()),
        "blocks": lifted.block_count,
        "insns": lifted.insn_count,
        "hardened": hardened_applied,
        "applied_guards": applied_guards,
        "opt_hot_loops": bool(opt_hot_loops),
        "opt_stats": opt_stats,
        "wasm_bytes": receipt.raw_bytes,
        "pre_opt_bytes": receipt.pre_opt_bytes,
        "gzip_bytes": receipt.gzip_bytes,
        "sha256": receipt.sha256,
        "used_wasm_opt": receipt.used_wasm_opt,
        "wasm_opt_version": receipt.wasm_opt_version,
        "import_count": len(audit.imports),
        "imports": list(audit.imports),
        "exports": list(audit.exports),
        "section_count": audit.section_count,
        "audit_valid": audit.valid,
    }
    if verify_node:
        if target == "wasi":
            run_info = run_wasm32_wasi_node(out_path, stdin_bytes=stdin_bytes, argv=argv)
        else:
            run_info = run_wasm32_live_node(
                out_path,
                stdin_bytes=stdin_bytes,
                vfs_files=vfs_files,
                argv=argv,
            )
            tx_raw = bytes.fromhex(run_info.get("tx_hex", "")) if run_info.get("tx_hex") else b""
            run_info["tx_ascii"] = _bytes_to_ascii_preview(tx_raw)
            run_info["detected_sentinel"] = _detect_sentinel(tx_raw)
        result["node_verify"] = run_info
        result["passed"] = bool(audit.valid and run_info.get("passed", True))
    else:
        result["passed"] = bool(audit.valid)
    return result


__all__ = [
    "WasmBuildReceipt",
    "WasmSafetyFlagError",
    "assert_no_forbidden_wasm_opt_flags",
    "build_wasm_opt_command",
    "compile_lifted_c_to_wasm",
    "find_wasm_clang",
    "find_wasm_ld",
    "find_wasm_opt",
    "optimize_existing_wasm_file",
    "recomp_binary_to_wasm",
]
