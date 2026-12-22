#!/usr/bin/env python3
"""Verify shared core module parity and release version hygiene across JANUS checkouts."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

CORE_SHARED_MODULES = (
    "__init__.py",
    "api.py",
    "browser_lifter.py",
    "capsule.py",
    "cli.py",
    "debugger.py",
    "decompiler.py",
    "diff_oracle.py",
    "eh_lift.py",
    "lift_obscure_isas.py",
    "linker_closure.py",
    "llvm_ir_emit.py",
    "mcp_server.py",
    "opt_passes.py",
    "recomp_wasm.py",
    "runtime_atomics_llsc.h",
    "runtime_eh.h",
    "runtime_signals.h",
    "runtime_threads.h",
    "security_audit.py",
    "simd_lower.py",
    "sourcemap.py",
    "translator.py",
    "wasm_and_packaging.py",
    "wasm_direct_emit.py",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_version(init_py: Path) -> str:
    m = re.search(r'__version__\s*=\s*"([^"]+)"', init_py.read_text(encoding="utf-8"))
    if not m:
        raise RuntimeError(f"Could not find __version__ in {init_py}")
    return m.group(1)


def check_parity(janus_root: Path, aot_root: Path | None, pa_pkg: Path | None) -> dict:
    janus_pkg = janus_root / "janus_aot"
    ver = _extract_version(janus_pkg / "__init__.py")
    errors: list[str] = []

    # Check local Janus version hygiene
    cm_path = janus_root / "docs/data/catalog_manifest.json"
    if cm_path.exists():
        cm_ver = json.loads(cm_path.read_text(encoding="utf-8")).get("version")
        if cm_ver != ver:
            errors.append(f"catalog_manifest.json version={cm_ver!r} != {ver!r}")

    for doc_rel in ("README.md", "STATUS.md", "CITATION.cff"):
        dp = janus_root / doc_rel
        if dp.exists():
            txt = dp.read_text(encoding="utf-8")
            if ver not in txt:
                errors.append(f"Janus/{doc_rel} missing current version {ver}")

    # Check shared core files across checkouts when sibling paths exist
    peers: list[tuple[str, Path]] = []
    if aot_root and aot_root.exists():
        peers.append(("janus-aot", aot_root))
    if pa_pkg and pa_pkg.exists():
        peers.append(("PA", pa_pkg))

    checked_modules: list[str] = []
    for mod in CORE_SHARED_MODULES:
        jp = janus_pkg / mod
        if not jp.exists():
            errors.append(f"Missing core module in Janus: {mod}")
            continue
        jsha = _sha256(jp)
        checked_modules.append(mod)
        for label, peer_dir in peers:
            pp = peer_dir / mod
            if not pp.exists():
                errors.append(f"Missing core module in {label}: {mod}")
                continue
            psha = _sha256(pp)
            if psha != jsha:
                errors.append(f"Drift in {mod}: Janus={jsha[:12]} vs {label}={psha[:12]}")

    # Guard against accidental cli.py drop of build-pathb
    cli_txt = (janus_pkg / "cli.py").read_text(encoding="utf-8")
    if '"build-pathb"' not in cli_txt or "_import_release_packager" not in cli_txt:
        errors.append("cli.py missing build-pathb subcommand or _import_release_packager guard")

    return {
        "version": ver,
        "checked_modules": len(checked_modules),
        "peers": [label for label, _ in peers],
        "errors": errors,
        "passed": len(errors) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check core module and version parity across JANUS repos")
    ap.add_argument("--janus-root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--aot-root", default=None)
    ap.add_argument("--pa-pkg", default=None)
    args = ap.parse_args(argv)
    rep = check_parity(
        Path(args.janus_root),
        Path(args.aot_root) if args.aot_root else None,
        Path(args.pa_pkg) if args.pa_pkg else None,
    )
    print(json.dumps(rep, indent=2))
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
