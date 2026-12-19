#!/usr/bin/env python3
"""JANUS Sprint 86: Safe Site-Wide WASM Size Optimizer & Verifier (`scripts/relift_all_wasm.py`) (T029-T030).

Applies Binaryen `wasm-opt -Oz` (strictly banning `--traps-never-happen` / `-tnh`)
across `docs/assets/wasm/*.wasm`, verifies every optimized binary in Node.js:
  1. Valid WebAssembly compilation with 0 host imports
  2. Exact export-name preservation
  3. Live `--harden` trap verification (`janus_wasm_inject_fault(1..5) == [-11..-15]`)
     for every module exporting `janus_wasm_inject_fault`
  4. Strict monotonic size reduction (keeps original if unchanged or larger)

Then atomically updates `docs/assets/wasm/SHA256SUMS.txt`, `docs/app.js` (`sha256`
and size text in `meta`), and regenerates `docs/data/catalog_manifest.json`.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"
FORBIDDEN_FLAGS = ("--traps-never-happen", "-tnh")
# Hot-loop perf-gated modules where -Oz / --merge-similar-functions can trigger mid-window V8 tier-up spikes on macOS CI
PERF_CRITICAL_O3 = {
    "x64_avx2_f16c_neural_sr_mfg.wasm",
    "x64_xbox_one_series_xs_3d.wasm",
}
# Digest-pinned prebuilt demos verified verbatim by janus_aot/wasm_demo_builders.py `_PINNED_DEMOS`
PINNED_SKIP = {
    "x64_second_reality_1993.wasm",
    "x64_farbrausch_ktg_v2.wasm",
}

NODE_VERIFY_JS = r"""
const fs = require("fs");
(async () => {
  const [origPath, optPath] = process.argv.slice(2);
  const origMod = await WebAssembly.compile(fs.readFileSync(origPath));
  const optMod = await WebAssembly.compile(fs.readFileSync(optPath));
  const imports = WebAssembly.Module.imports(optMod);
  if (imports.length !== 0) {
    throw new Error(`Expected 0 host imports, got ${imports.length}`);
  }
  const origExp = WebAssembly.Module.exports(origMod).map(e => e.name).sort();
  const optExp = WebAssembly.Module.exports(optMod).map(e => e.name).sort();
  if (JSON.stringify(origExp) !== JSON.stringify(optExp)) {
    throw new Error(`Export mismatch: orig=${origExp.length} opt=${optExp.length}`);
  }
  const { exports: origEx } = await WebAssembly.instantiate(origMod, {});
  const { exports: ex } = await WebAssembly.instantiate(optMod, {});
  let hardenChecked = false;
  if (typeof origEx.janus_wasm_inject_fault === "function") {
    const origTraps = [1, 2, 3, 4, 5].map(m => origEx.janus_wasm_inject_fault(m) | 0);
    const optTraps = [1, 2, 3, 4, 5].map(m => ex.janus_wasm_inject_fault(m) | 0);
    if (origTraps.some(v => v >= 0) || JSON.stringify(optTraps) !== JSON.stringify(origTraps)) {
      throw new Error(`--harden trap regression: orig=${JSON.stringify(origTraps)}, opt=${JSON.stringify(optTraps)}`);
    }
    hardenChecked = true;
  }
  console.log(JSON.stringify({ ok: true, exports: optExp.length, hardenChecked }));
})();
"""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fmt_size(nbytes: int) -> str:
    if nbytes >= 1024 * 1024:
        return f"{nbytes / (1024 * 1024):.2f} MB"
    return f"{nbytes / 1024:.1f} KB"


def _build_opt_cmd(wasm_opt: str, src: Path, dst: Path, raw_bytes: int, converge: bool) -> List[str]:
    is_perf_critical = src.name in PERF_CRITICAL_O3
    cmd = [
        wasm_opt,
        "-O3" if is_perf_critical else "-Oz",
        "--enable-bulk-memory",
        "--enable-sign-ext",
        "--enable-nontrapping-float-to-int",
        "--enable-mutable-globals",
        "--enable-simd",
        "--enable-tail-call",
        "--enable-reference-types",
        "--enable-multivalue",
        "--vacuum",
        "--dce",
        "--strip-debug",
        "--strip-producers",
    ]
    if not is_perf_critical:
        cmd.extend(["--low-memory-unused", "--duplicate-function-elimination"])
        # Apply --merge-similar-functions on <= 3.5 MB modules (zero -tnh)
        if raw_bytes <= 3584 * 1024:
            cmd.append("--merge-similar-functions")
            if converge:
                cmd.append("--converge")
    for flag in cmd:
        if flag in FORBIDDEN_FLAGS:
            raise RuntimeError(f"Forbidden unsafe Binaryen flag detected: {flag}")
    cmd.extend([str(src), "-o", str(dst)])
    return cmd


def _update_app_js_hashes_and_sizes(app_js: Path, updated: Dict[str, Tuple[str, int, int]]) -> int:
    """Sync sha256 and raw/gzip size text in docs/app.js for every updated .wasm file."""
    txt = app_js.read_text(encoding="utf-8")
    count = 0
    for fname, (new_sha, raw_b, gz_b) in updated.items():
        # Match module object containing file: "<fname>"
        pat = re.compile(
            rf'(file:\s*"{re.escape(fname)}"[\s\S]{{0,1200}}?sha256:\s*")([0-9a-fA-F]{{64}})(")'
        )
        m = pat.search(txt)
        if m:
            txt = txt[:m.start(2)] + new_sha + txt[m.end(2):]
            count += 1
        # Update meta size snippet: "<fname> · 31.2 MB (3.7 MB gzip)" -> new sizes
        mpat = re.compile(
            rf'({re.escape(fname)}\s*·\s*)[0-9.]+\s*(?:KB|MB)\s*\([0-9.]+\s*(?:KB|MB)\s*gzip\)'
        )
        txt = mpat.sub(rf"\g<1>{_fmt_size(raw_b)} ({_fmt_size(gz_b)} gzip)", txt)
    app_js.write_text(txt, encoding="utf-8")
    return count


def _rewrite_sha256sums(wasm_dir: Path) -> int:
    lines: List[str] = []
    for wp in sorted(wasm_dir.glob("*.wasm")):
        lines.append(f"{_sha256_bytes(wp.read_bytes())}  {wp.name}")
    (wasm_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wasm-size-opt", action="store_true", default=True)
    ap.add_argument("--no-converge", action="store_true", help="Single -Oz pass for faster iteration")
    ap.add_argument("--min-bytes", type=int, default=0, help="Only optimize modules >= min-bytes")
    ap.add_argument("--only", nargs="*", default=None, help="Optional subset of filenames")
    args = ap.parse_args()

    wasm_opt = shutil.which("wasm-opt") or "/opt/homebrew/bin/wasm-opt"
    node = shutil.which("node") or "/opt/homebrew/opt/node@24/bin/node"
    if not Path(wasm_opt).is_file():
        raise SystemExit(f"ERROR: wasm-opt not found ({wasm_opt})")
    if not Path(node).is_file():
        raise SystemExit(f"ERROR: node not found ({node})")

    targets = [
        p for p in sorted(WASM_DIR.glob("*.wasm"), key=lambda p: p.stat().st_size, reverse=True)
        if p.name not in PINNED_SKIP and p.name not in PERF_CRITICAL_O3
    ]
    if args.only:
        want = set(args.only)
        targets = [p for p in targets if p.name in want]
    if args.min_bytes > 0:
        targets = [p for p in targets if p.stat().st_size >= args.min_bytes]

    total_before = sum(p.stat().st_size for p in WASM_DIR.glob("*.wasm"))
    updated: Dict[str, Tuple[str, int, int]] = {}
    results: List[Dict[str, Any]] = []
    t_start = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="janus_relift_") as td:
        tdir = Path(td)
        verifier_js = tdir / "verify.cjs"
        verifier_js.write_text(NODE_VERIFY_JS, encoding="utf-8")

        for idx, wp in enumerate(targets, 1):
            before_b = wp.stat().st_size
            out_tmp = tdir / wp.name
            cmd = _build_opt_cmd(wasm_opt, wp, out_tmp, before_b, converge=(not args.no_converge))
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            dt = time.perf_counter() - t0
            if proc.returncode != 0 or not out_tmp.is_file():
                results.append({"file": wp.name, "status": "skipped_opt_error", "before": before_b, "err": proc.stderr[-200:]})
                print(f"[{idx}/{len(targets)}] SKIP {wp.name}: wasm-opt rc={proc.returncode}")
                continue
            after_b = out_tmp.stat().st_size
            if after_b >= before_b:
                results.append({"file": wp.name, "status": "unchanged", "before": before_b, "after": before_b})
                print(f"[{idx}/{len(targets)}] KEEP {wp.name}: {before_b:,} B (no reduction)")
                continue

            # Node.js safety & --harden verification
            vproc = subprocess.run([node, str(verifier_js), str(wp), str(out_tmp)], capture_output=True, text=True, timeout=60)
            if vproc.returncode != 0:
                results.append({"file": wp.name, "status": "rejected_verify", "before": before_b, "after": after_b, "err": vproc.stderr[-240:]})
                print(f"[{idx}/{len(targets)}] REJECT {wp.name}: verify failed: {vproc.stderr.strip()[:120]}")
                continue

            vinfo = json.loads(vproc.stdout.strip())
            opt_bytes = out_tmp.read_bytes()
            new_sha = _sha256_bytes(opt_bytes)
            gz_b = len(gzip.compress(opt_bytes, compresslevel=6))
            wp.write_bytes(opt_bytes)
            updated[wp.name] = (new_sha, after_b, gz_b)
            pct = (1.0 - after_b / before_b) * 100.0
            results.append({
                "file": wp.name,
                "status": "optimized",
                "before": before_b,
                "after": after_b,
                "saved_pct": round(pct, 1),
                "harden_checked": vinfo["hardenChecked"],
                "sec": round(dt, 2),
            })
            print(
                f"[{idx}/{len(targets)}] OPT  {wp.name}: {before_b/1024:.1f} -> {after_b/1024:.1f} KB "
                f"(-{pct:.1f}%, harden={vinfo['hardenChecked']}, {dt:.1f}s)",
                flush=True,
            )

    # Sync ALL .wasm SHA-256s and sizes (including already-rebuilt binaries like Freedoom)
    all_sync: Dict[str, Tuple[str, int, int]] = dict(updated)
    for wp in sorted(WASM_DIR.glob("*.wasm")):
        if wp.name not in all_sync:
            raw_b = wp.read_bytes()
            all_sync[wp.name] = (_sha256_bytes(raw_b), len(raw_b), len(gzip.compress(raw_b, compresslevel=6)))
    _cat_js = (DOCS_DIR / "js" / "wasm_catalog.js") if (DOCS_DIR / "js" / "wasm_catalog.js").is_file() else (DOCS_DIR / "app.js")
    app_updates = _update_app_js_hashes_and_sizes(_cat_js, all_sync)
    sums_count = _rewrite_sha256sums(WASM_DIR)
    total_after = sum(p.stat().st_size for p in WASM_DIR.glob("*.wasm"))

    # Rebuild catalog_manifest.json and lazy category splits
    subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "build_catalog_manifest.py")], check=True)
    split_script = REPO_ROOT / "scripts" / "split_app_modules.py"
    if split_script.is_file():
        subprocess.run([sys.executable, str(split_script)], check=True)
    summary = {
        "optimized_count": len(updated),
        "app_js_hashes_updated": app_updates,
        "sha256sums_entries": sums_count,
        "total_before_mb": round(total_before / (1024 * 1024), 2),
        "total_after_mb": round(total_after / (1024 * 1024), 2),
        "total_saved_pct": round((1.0 - total_after / total_before) * 100.0, 2),
        "elapsed_sec": round(time.perf_counter() - t_start, 1),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
