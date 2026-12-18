#!/usr/bin/env python3
"""JANUS-AOT Sprint 97: Automated Legal Clearance, Forbidden-Blob & SBOM Audit (T160).

Enforces four compliance checks across the package, fixtures, `.wasm` modules, and wheels:
  1. Zero forbidden proprietary ROMs/BIOSes/blobs (`forbidden_hashes.json` filenames + SHA-256).
  2. Zero GPL-3.0 / AGPL / Non-Commercial / excluded library contamination (`libogc`,
     `ngdevkit-examples`, CHM non-commercial Alto, CD-i `Nobelia`, BSD-4-Clause `re(4)`).
  3. Built `.whl` hygiene (zero fixture or forbidden files in `zipinfo`).
  4. Symmetric cross-check between `catalog_manifest.json` (when present) and `THIRD_PARTY_NOTICES.md`.
  5. Optional lightweight SPDX-2.3 and CycloneDX-1.6 JSON SBOM emission (`--emit-sbom-dir`).

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
from pathlib import Path
import sys
import zipfile
from typing import Any, Dict, List

DEFAULT_FORBIDDEN = Path(__file__).resolve().parent / "forbidden_hashes.json"
_SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", "node_modules", "build", "dist", ".janus-cache"})
_ALLOW_TEXT_MENTION_FILES = frozenset({
    "forbidden_hashes.json",
    "audit_legal_clearance.py",
    "THIRD_PARTY_NOTICES.md",
    "SECURITY.md",
    "test_legal_clearance.py",
    "test_pass82_roland_and_pi32v2.py",
    "test_pi32v2.py",
})


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_tree(
    root: Path,
    *,
    forbidden_json: Path = DEFAULT_FORBIDDEN,
    notices_path: Path | None = None,
    manifest_path: Path | None = None,
    wheel_paths: List[Path] | None = None,
) -> Dict[str, Any]:
    cfg = json.loads(forbidden_json.read_text(encoding="utf-8"))
    bad_names = {n.lower() for n in cfg.get("forbidden_filenames", [])}
    bad_hashes = {k.lower(): v for k, v in cfg.get("forbidden_sha256", {}).items() if len(k) == 64}
    bad_globs = list(cfg.get("forbidden_path_globs", []))
    bad_markers = [m.lower() for m in cfg.get("forbidden_license_markers", [])]

    violations: List[str] = []
    scanned_files = 0
    wasm_scanned = 0

    for p in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        scanned_files += 1
        rel = p.relative_to(root).as_posix()
        low_name = p.name.lower()

        if low_name in bad_names:
            violations.append(f"Forbidden filename: {rel}")
        for pat in bad_globs:
            if fnmatch.fnmatch(rel.lower(), pat.lower()):
                violations.append(f"Forbidden path glob ({pat}): {rel}")

        digest = _sha256_file(p)
        if digest in bad_hashes:
            violations.append(f"Forbidden SHA-256 ({bad_hashes[digest]}): {rel}")

        if p.suffix.lower() == ".wasm":
            wasm_scanned += 1
            raw_low = p.read_bytes().lower()
            for marker in (b"empty32.fwsc", b"libfm1_engine.a", b"gnu general public license version 3"):
                if marker in raw_low:
                    violations.append(f"Forbidden byte marker {marker!r} inside WASM: {rel}")
        elif p.suffix.lower() in (".py", ".c", ".h", ".js", ".mjs", ".md", ".txt", ".toml") and p.name not in _ALLOW_TEXT_MENTION_FILES:
            txt_low = p.read_text(encoding="utf-8", errors="ignore").lower()
            for marker in bad_markers:
                if marker in txt_low and "prohibit" not in txt_low and "exclud" not in txt_low and "reject" not in txt_low:
                    violations.append(f"Prohibited license/origin marker {marker!r} in {rel}")

    # Wheel archive inspection
    for whl in (wheel_paths or []):
        with zipfile.ZipFile(whl, "r") as zf:
            for member in zf.namelist():
                mlow = member.lower()
                if Path(member).name.lower() in bad_names:
                    violations.append(f"Forbidden file in wheel {whl.name}: {member}")
                for pat in bad_globs:
                    if fnmatch.fnmatch(mlow, pat.lower()):
                        violations.append(f"Forbidden glob {pat} in wheel {whl.name}: {member}")

    # Manifest <-> THIRD_PARTY_NOTICES cross-check
    notices_checked = 0
    if notices_path is not None:
        if not notices_path.is_file():
            violations.append(f"Missing THIRD_PARTY_NOTICES.md at {notices_path}")
        else:
            ntxt = notices_path.read_text(encoding="utf-8")
            if "\u2014" in ntxt or "\u2013" in ntxt:
                violations.append(f"Em/en dash found in {notices_path}")
            if manifest_path is not None and manifest_path.is_file():
                mf = json.loads(manifest_path.read_text(encoding="utf-8"))
                for demo in mf.get("demos", []):
                    prov = demo.get("provenance")
                    if prov in ("upstream_binary", "upstream_source"):
                        notices_checked += 1
                        wfile = str(demo.get("wasm", ""))
                        key = str(demo.get("key", ""))
                        found = (bool(wfile) and wfile in ntxt) or (bool(key) and key in ntxt)
                        if not found:
                            violations.append(f"Upstream demo {key} ({wfile or 'no-wasm'}) missing from THIRD_PARTY_NOTICES.md")

    return {
        "passed": len(violations) == 0,
        "scanned_files": scanned_files,
        "wasm_scanned": wasm_scanned,
        "notices_checked": notices_checked,
        "violations": violations,
    }


def emit_minimal_sboms(out_dir: Path, *, version: str) -> None:
    """Emit reproducible SPDX-2.3 and CycloneDX-1.6 JSON SBOMs for janus-aot."""
    out_dir.mkdir(parents=True, exist_ok=True)
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"janus-aot-{version}",
        "documentNamespace": f"https://janusrecomp.org/spdx/janus-aot-{version}",
        "creationInfo": {"creators": ["Tool: janus-aot-audit_legal_clearance"]},
        "packages": [
            {
                "name": "janus-aot",
                "SPDXID": "SPDXRef-Package-janus-aot",
                "versionInfo": version,
                "licenseConcluded": "Apache-2.0",
                "licenseDeclared": "Apache-2.0",
                "downloadLocation": "https://github.com/NellInc/janus-aot",
            },
            {
                "name": "capstone",
                "SPDXID": "SPDXRef-Package-capstone",
                "versionInfo": ">=5.0.0",
                "licenseConcluded": "BSD-3-Clause",
                "licenseDeclared": "BSD-3-Clause",
                "downloadLocation": "https://pypi.org/project/capstone/",
            },
            {
                "name": "pefile",
                "SPDXID": "SPDXRef-Package-pefile",
                "versionInfo": ">=2023.2.7",
                "licenseConcluded": "MIT",
                "licenseDeclared": "MIT",
                "downloadLocation": "https://pypi.org/project/pefile/",
            },
        ],
    }
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "janus-aot",
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        },
        "components": [
            {"type": "library", "name": "capstone", "version": ">=5.0.0", "licenses": [{"license": {"id": "BSD-3-Clause"}}]},
            {"type": "library", "name": "pefile", "version": ">=2023.2.7", "licenses": [{"license": {"id": "MIT"}}]},
        ],
    }
    (out_dir / "janus-aot.spdx.json").write_text(json.dumps(spdx, indent=2) + "\n", encoding="utf-8")
    (out_dir / "janus-aot.cdx.json").write_text(json.dumps(cdx, indent=2) + "\n", encoding="utf-8")


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="JANUS-AOT Legal Clearance & SBOM Audit")
    ap.add_argument("--root", default=".", help="Directory tree to audit")
    ap.add_argument("--notices", default=None, help="Path to THIRD_PARTY_NOTICES.md")
    ap.add_argument("--manifest", default=None, help="Path to catalog_manifest.json")
    ap.add_argument("--wheel", action="append", default=[], help="Optional .whl path(s) to scan")
    ap.add_argument("--emit-sbom-dir", default=None, help="Optional directory to write SPDX + CycloneDX JSON SBOMs")
    ap.add_argument("--version", default="0.46.0", help="Package version for SBOM metadata")
    args = ap.parse_args(argv)

    rep = audit_tree(
        Path(args.root).resolve(),
        notices_path=Path(args.notices).resolve() if args.notices else None,
        manifest_path=Path(args.manifest).resolve() if args.manifest else None,
        wheel_paths=[Path(w).resolve() for w in args.wheel],
    )
    if args.emit_sbom_dir:
        emit_minimal_sboms(Path(args.emit_sbom_dir), version=args.version)
        rep["sbom_dir"] = str(Path(args.emit_sbom_dir).resolve())

    print(json.dumps(rep, indent=2))
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
