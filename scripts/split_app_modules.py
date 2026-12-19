#!/usr/bin/env python3
"""JANUS Sprint 84: Split Catalog into Per-Category Lazy JSONs & Stage Offline Fallback (T019-T020).

Emits:
  - `docs/data/cat_<category>.json` for every category in `catalog_manifest.json`
  - `docs/dist/app.offline.js` single-file IIFE fallback for double-click `file://` usage
  - Reports exact gzipped critical ES boot payload (`main.js` + `catalog.js` + `verifier.js`
    + `stage.js` + `controls.js` + `catalog_manifest.json`) asserting <= 45 KB gzipped.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path
import shutil
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
DATA_DIR = DOCS_DIR / "data"
JS_DIR = DOCS_DIR / "js"
DIST_DIR = DOCS_DIR / "dist"


def main() -> int:
    mf_path = DATA_DIR / "catalog_manifest.json"
    if not mf_path.is_file():
        raise SystemExit("ERROR: docs/data/catalog_manifest.json missing; run build_catalog_manifest.py first")
    manifest = json.loads(mf_path.read_text(encoding="utf-8"))

    by_cat: dict[str, list[dict]] = {}
    for demo in manifest.get("demos", []):
        cat = str(demo.get("category", "featured")).strip() or "featured"
        by_cat.setdefault(cat, []).append(demo)

    cat_report = {}
    for cat, items in sorted(by_cat.items()):
        safe = "".join(ch for ch in cat if ch.isalnum() or ch in ("_", "-"))
        out_p = DATA_DIR / f"cat_{safe}.json"
        payload = json.dumps({"category": cat, "count": len(items), "demos": items}, indent=2) + "\n"
        out_p.write_text(payload, encoding="utf-8")
        gz_len = len(gzip.compress(payload.encode("utf-8"), compresslevel=9))
        cat_report[f"cat_{safe}.json"] = {"count": len(items), "raw_bytes": len(payload.encode("utf-8")), "gzip_bytes": gz_len}

    # Build offline single-file IIFE fallback for double-click file:// usage (T020)
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    app_js = DOCS_DIR / "app.js"
    offline_js = DIST_DIR / "app.offline.js"
    banner = (
        "/* JANUS Offline Single-File IIFE Bundle (file:// fallback; zero build step required on GitHub Pages) */\n"
    )
    bundle_parts = [
        JS_DIR / "wasm_catalog.js",
        JS_DIR / "page_shell.js",
        JS_DIR / "wasm_visualizers.js",
        JS_DIR / "wasm_cli_runners.js",
        JS_DIR / "drop_lifter.js",
        app_js,
    ]
    offline_js.write_text(
        banner + "\n".join(p.read_text(encoding="utf-8") for p in bundle_parts if p.is_file()),
        encoding="utf-8",
    )

    # Measure critical ES boot payload (T019/T021 <= 45 KB gzipped)
    critical_files = [
        JS_DIR / "main.js",
        JS_DIR / "catalog.js",
        JS_DIR / "verifier.js",
        JS_DIR / "stage.js",
        JS_DIR / "controls.js",
        mf_path,
    ]
    boot_breakdown = {}
    total_gz = 0
    for p in critical_files:
        raw = p.read_bytes()
        gz = len(gzip.compress(raw, compresslevel=9))
        total_gz += gz
        boot_breakdown[p.relative_to(DOCS_DIR).as_posix()] = {"raw_bytes": len(raw), "gzip_bytes": gz}

    report = {
        "categories": cat_report,
        "offline_fallback_bytes": offline_js.stat().st_size,
        "critical_boot_files": boot_breakdown,
        "critical_boot_gzip_bytes": total_gz,
        "critical_boot_gzip_kb": round(total_gz / 1024.0, 2),
        "within_45kb_budget": total_gz <= 45 * 1024,
    }
    print(json.dumps(report, indent=2))
    if total_gz > 45 * 1024:
        print(f"ERROR: critical ES boot payload {total_gz} B exceeds 45 KB budget", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
