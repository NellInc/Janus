#!/usr/bin/env python3
"""JANUS Sprint 84: Symmetrical Dynamic Parity CI Gate (`scripts/check_parity.py`) (T017).

Enforces 1-to-1 symmetry across:
  1. `docs/data/catalog_manifest.json` vs `docs/assets/wasm/*.wasm` vs `docs/assets/wasm/SHA256SUMS.txt`
  2. Marker-delimited counters (`<!-- PARITY:ISA_COUNT -->`, `<!-- PARITY:WASM_COUNT -->`,
     `<!-- PARITY:WASM_FILE_COUNT -->`) across `docs/index.html`, `docs/paper.html`, `docs/explainer.html`
  3. Zero stale `32 CPU ISAs` claims outside explicit historical filming captions (`v0.42.0`)
  4. Zero em dashes (`\u2014`) or en dashes (`\u2013`) in website HTML, notices, and `SECURITY.md`
  5. Presence of `SECURITY.md`, `docs/.well-known/security.txt`, and `THIRD_PARTY_NOTICES.md`

License: Apache-2.0
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
from typing import List

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_parity(repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    docs = repo_root / "docs"
    wasm_dir = docs / "assets" / "wasm"
    mf_path = docs / "data" / "catalog_manifest.json"

    if not mf_path.is_file():
        return [f"Missing {mf_path}; run scripts/build_catalog_manifest.py first"]
    mf = json.loads(mf_path.read_text(encoding="utf-8"))

    # 1. Disk WASM <-> SHA256SUMS.txt <-> catalog_manifest.json 1-to-1 parity
    sums_map = {}
    for ln in (wasm_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        parts = ln.strip().split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            sums_map[parts[1]] = parts[0].lower()

    disk_wasms = {p.name: _sha256_file(p) for p in sorted(wasm_dir.glob("*.wasm"))}
    if len(disk_wasms) != mf["wasm_file_count"]:
        errors.append(f"wasm_file_count drift: manifest={mf['wasm_file_count']} disk={len(disk_wasms)}")
    for fname, digest in disk_wasms.items():
        if sums_map.get(fname) != digest:
            errors.append(f"SHA256SUMS.txt mismatch or missing for {fname}")
    for fname in sums_map:
        if fname.endswith(".wasm") and fname not in disk_wasms:
            errors.append(f"Orphaned SHA256SUMS.txt entry not on disk: {fname}")

    # 1b. Manifest version must match janus_aot.__version__
    sys.path.insert(0, str(repo_root))
    try:
        from janus_aot import __version__ as pkg_ver  # type: ignore[import-not-found]
        if str(mf.get("version", "")) != str(pkg_ver):
            errors.append(f"catalog_manifest.json version drift: manifest={mf.get('version')!r} package={pkg_ver!r}")
    except Exception:
        pass

    # 2. Tab count symmetry against docs/index.html
    idx_txt = (docs / "index.html").read_text(encoding="utf-8")
    actual_tabs = len(re.findall(r'class="wasm-tab\b', idx_txt))
    if actual_tabs != mf["tab_count"]:
        errors.append(f"tab_count drift: manifest={mf['tab_count']} index.html={actual_tabs}")

    # 3. Marker-delimited counters across HTML pages
    expected_markers = {
        "ISA_COUNT": str(mf["isa_count"]),
        "WASM_COUNT": str(mf["tab_count"]),
        "WASM_FILE_COUNT": str(mf["wasm_file_count"]),
    }
    for page in ("index.html", "paper.html", "explainer.html"):
        ptxt = (docs / page).read_text(encoding="utf-8")
        if "\u2014" in ptxt or "\u2013" in ptxt:
            errors.append(f"Em/en dash detected in docs/{page}")
        for mkey, expected_val in expected_markers.items():
            pat = rf"<!--\s*PARITY:{mkey}\s*-->(.*?)<!--\s*/PARITY:{mkey}\s*-->"
            for m in re.finditer(pat, ptxt, re.S):
                got = m.group(1).strip()
                if got != expected_val:
                    errors.append(f"PARITY:{mkey} mismatch in docs/{page}: got {got!r}, expected {expected_val!r}")
        if page in ("index.html", "paper.html") and "32 CPU ISAs" in ptxt:
            errors.append(f"Stale '32 CPU ISAs' text remaining in docs/{page}")

    # 4. Security & notices presence and zero-dash checks + modular app.js < 300 KB check
    app_js_p = docs / "app.js"
    if app_js_p.is_file() and app_js_p.stat().st_size >= 300 * 1024:
        errors.append(f"docs/app.js exceeds 300 KB budget: {app_js_p.stat().st_size} B")
    for js_p in [app_js_p] + sorted((docs / "js").glob("*.js")):
        if js_p.is_file():
            jt = js_p.read_text(encoding="utf-8")
            if "\u2014" in jt or "\u2013" in jt:
                errors.append(f"Em/en dash detected in {js_p.relative_to(repo_root)}")
    for req_rel in ("SECURITY.md", "THIRD_PARTY_NOTICES.md", "docs/THIRD_PARTY_NOTICES.md", "docs/.well-known/security.txt"):
        rp = repo_root / req_rel
        if not rp.is_file():
            errors.append(f"Missing required governance file: {req_rel}")
        else:
            t = rp.read_text(encoding="utf-8")
            if "\u2014" in t or "\u2013" in t:
                errors.append(f"Em/en dash detected in {req_rel}")

    if (repo_root / "THIRD_PARTY_NOTICES.md").is_file() and (docs / "THIRD_PARTY_NOTICES.md").is_file():
        if (repo_root / "THIRD_PARTY_NOTICES.md").read_bytes() != (docs / "THIRD_PARTY_NOTICES.md").read_bytes():
            errors.append("Root THIRD_PARTY_NOTICES.md and docs/THIRD_PARTY_NOTICES.md differ")

    return errors


def main() -> int:
    errs = check_parity(REPO_ROOT)
    print(json.dumps({"passed": len(errs) == 0, "error_count": len(errs), "errors": errs}, indent=2))
    return 0 if not errs else 1


if __name__ == "__main__":
    raise SystemExit(main())
