"""Shared frontend JS reader supporting modularized docs/app.js + docs/js/*.js (v1.5.0)."""
from __future__ import annotations

from pathlib import Path

SPLIT_PARTS = (
    "app.js",
    "js/wasm_catalog.js",
    "js/wasm_catalog_core.js",
    "js/page_shell.js",
    "js/wasm_visualizers.js",
    "js/wasm_cli_runners.js",
    "js/drop_lifter.js",
    "js/wav_recorder.js",
    "data/wasm_catalog_details.json",
)


def read_all_frontend_js(docs_dir: Path) -> str:
    chunks = []
    for rel in SPLIT_PARTS:
        p = docs_dir / rel
        if p.is_file():
            chunks.append(p.read_text(encoding="utf-8"))
    return "\n".join(chunks)


def resolve_js_const_path(docs_dir: Path, const_name: str = "WASM_MODULES") -> Path:
    marker = f"const {const_name} = "
    for rel in ("js/wasm_catalog.js", "js/page_shell.js", "app.js"):
        p = docs_dir / rel
        if p.is_file() and marker in p.read_text(encoding="utf-8"):
            return p
    return docs_dir / "app.js"
