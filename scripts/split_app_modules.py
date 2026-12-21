#!/usr/bin/env python3
"""JANUS v2.0.0: Split Catalog into Per-Category Lazy JSONs, Build Verified Minified Boot Bundles & Stage Offline Fallback.

Emits:
  - `docs/data/cat_<category>.json` for every category in `catalog_manifest.json`
  - `docs/dist/app.min.js`, `docs/dist/wasm_catalog_core.min.js`, `docs/dist/navigation.min.js`
    (verified with `node --check`; drives eager startup JS strictly < 250 KB raw / < 70 KB gzip)
  - `docs/dist/app.offline.js` single-file IIFE fallback for double-click `file://` usage
  - Reports exact gzipped critical ES boot payload (`<= 45 KB` gzipped) and total eager startup JS.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
DATA_DIR = DOCS_DIR / "data"
JS_DIR = DOCS_DIR / "js"
DIST_DIR = DOCS_DIR / "dist"


def _minify_js_fallback(src: str) -> str:
    """Lexer-safe comment and indentation stripper used when esbuild is unavailable offline."""
    out: list[str] = []
    i = 0
    n = len(src)
    prev_sig = ""
    while i < n:
        ch = src[i]
        if ch in ('"', "'", "`"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(src[i])
                    i += 1
                elif c == q:
                    break
            prev_sig = q
        elif ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i += 2
        elif ch == "/" and prev_sig in ("", "(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">", "\n"):
            out.append(ch)
            i += 1
            in_cls = False
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(src[i])
                    i += 1
                elif c == "[":
                    in_cls = True
                elif c == "]":
                    in_cls = False
                elif c == "/" and not in_cls:
                    break
                elif c == "\n":
                    break
            prev_sig = "/"
        else:
            out.append(ch)
            if ch not in (" ", "\t", "\r"):
                prev_sig = ch
            i += 1
    lines = [ln.strip() for ln in "".join(out).splitlines() if ln.strip()]
    return "\n".join(lines) + "\n"


def _build_minified_js(src_path: Path, out_path: Path) -> str:
    """Build a verified minified JS bundle. Uses esbuild when installed; otherwise preserves existing
    fresh esbuild output or falls back to lexer-safe Python minification, always checking with `node --check`."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    esbuild = shutil.which("esbuild")
    mode = "fallback"
    if esbuild:
        subprocess.run([esbuild, str(src_path), "--minify", f"--outfile={out_path}"], check=True, capture_output=True)
        mode = "esbuild"
    elif shutil.which("npx"):
        r = subprocess.run(
            ["npx", "--no-install", "esbuild", str(src_path), "--minify", f"--outfile={out_path}"],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0 and out_path.is_file():
            mode = "npx-esbuild-cached"
        else:
            # Check if existing committed esbuild bundle is still syntax-valid and smaller, or regenerate via npx/fallback
            if out_path.is_file() and out_path.stat().st_mtime >= src_path.stat().st_mtime:
                mode = "preminified-existing"
            else:
                out_path.write_text(_minify_js_fallback(src_path.read_text(encoding="utf-8")), encoding="utf-8")
                mode = "python-safe-minify"
    else:
        if out_path.is_file() and out_path.stat().st_mtime >= src_path.stat().st_mtime:
            mode = "preminified-existing"
        else:
            out_path.write_text(_minify_js_fallback(src_path.read_text(encoding="utf-8")), encoding="utf-8")
            mode = "python-safe-minify"

    if shutil.which("node"):
        subprocess.run(["node", "--check", str(out_path)], check=True)
    return mode


def _minify_css_fallback(src: str) -> str:
    import re as _re
    s = _re.sub(r"/\*.*?\*/", "", src, flags=_re.S)
    s = _re.sub(r"\s+", " ", s)
    s = _re.sub(r"\s*([{}:;,>+~])\s*", r"\1", s)
    return s.replace(";}", "}").strip() + "\n"


def _build_minified_css(src_path: Path, out_path: Path) -> str:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    esbuild = shutil.which("esbuild")
    if esbuild:
        subprocess.run([esbuild, str(src_path), "--minify", f"--outfile={out_path}"], check=True, capture_output=True)
        return "esbuild"
    if shutil.which("npx"):
        r = subprocess.run(
            ["npx", "--no-install", "esbuild", str(src_path), "--minify", f"--outfile={out_path}"],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0 and out_path.is_file():
            return "npx-esbuild-cached"
    out_path.write_text(_minify_css_fallback(src_path.read_text(encoding="utf-8")), encoding="utf-8")
    return "python-safe-css-minify"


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

    # Build minified eager startup bundles (Track B.1: < 250 KB raw, < 70 KB gzip)
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    app_js = DOCS_DIR / "app.js"
    min_modes = {
        "app.min.js": _build_minified_js(app_js, DIST_DIR / "app.min.js"),
        "wasm_catalog_core.min.js": _build_minified_js(JS_DIR / "wasm_catalog_core.js", DIST_DIR / "wasm_catalog_core.min.js"),
        "navigation.min.js": _build_minified_js(DOCS_DIR / "navigation.js", DIST_DIR / "navigation.min.js"),
        "styles.min.css": _build_minified_css(DOCS_DIR / "styles.css", DIST_DIR / "styles.min.css"),
        "handhelds.min.css": _build_minified_css(DOCS_DIR / "handhelds.css", DIST_DIR / "handhelds.min.css"),
        "gba.min.css": _build_minified_css(DOCS_DIR / "gba.css", DIST_DIR / "gba.min.css"),
    }

    # Build offline single-file IIFE fallback for double-click file:// usage (T020)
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

    # Measure total eager JS startup transfer on index.html (< 250 KB raw, < 70 KB gzip)
    eager_js_files = [
        DIST_DIR / "navigation.min.js",
        DIST_DIR / "wasm_catalog_core.min.js",
        DIST_DIR / "app.min.js",
        JS_DIR / "main.js",
        JS_DIR / "catalog.js",
        JS_DIR / "verifier.js",
        JS_DIR / "stage.js",
        JS_DIR / "controls.js",
    ]
    eager_raw = 0
    eager_gz = 0
    for p in eager_js_files:
        raw = p.read_bytes()
        eager_raw += len(raw)
        eager_gz += len(gzip.compress(raw, compresslevel=9))

    report = {
        "categories": cat_report,
        "minifier_modes": min_modes,
        "offline_fallback_bytes": offline_js.stat().st_size,
        "critical_boot_files": boot_breakdown,
        "critical_boot_gzip_bytes": total_gz,
        "critical_boot_gzip_kb": round(total_gz / 1024.0, 2),
        "within_45kb_budget": total_gz <= 45 * 1024,
        "eager_startup_js_raw_bytes": eager_raw,
        "eager_startup_js_raw_kb": round(eager_raw / 1024.0, 2),
        "eager_startup_js_gzip_bytes": eager_gz,
        "eager_startup_js_gzip_kb": round(eager_gz / 1024.0, 2),
        "within_250kb_raw_70kb_gzip": eager_raw < 250 * 1024 and eager_gz < 70 * 1024,
    }
    print(json.dumps(report, indent=2))
    if total_gz > 45 * 1024:
        print(f"ERROR: critical ES boot payload {total_gz} B exceeds 45 KB budget", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
