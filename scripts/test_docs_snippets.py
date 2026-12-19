#!/usr/bin/env python3
"""JANUS Sprint 99: Automated Documentation Snippet Validator (`scripts/test_docs_snippets.py`) (T169).

Verifies that all 4 developer guides under `docs/guides/`:
  1. Exist and contain zero em/en dashes
  2. Have valid Python syntax and execute embedded Python snippets cleanly
  3. Reference only real CLI subcommands present in `janus_aot.cli`

License: Apache-2.0
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import sys
from typing import List

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
GUIDES_DIR = REPO_ROOT / "docs" / "guides"
REQUIRED_GUIDES = [
    "port-in-60s.md",
    "lift-kernel-driver.md",
    "embed-zero-import-wasm.md",
    "new-isa-sleigh-pi32v2.md",
    "python-sdk.md",
]
VALID_CLI_CMDS = {
    "--help", "list", "convert", "test-run", "recomp-wasm",
    "recomp-userland", "recomp-lib", "batch", "ui", "proxy", "export-standalone",
}


def validate_guides(guides_dir: Path = GUIDES_DIR) -> List[str]:
    errors: List[str] = []
    for name in REQUIRED_GUIDES:
        p = guides_dir / name
        if not p.is_file():
            errors.append(f"Missing required guide: {p}")
            continue
        txt = p.read_text(encoding="utf-8")
        if "\u2014" in txt or "\u2013" in txt:
            errors.append(f"Em/en dash detected in {name}")

        # Validate Python code fences (AST parse + execute against janus_aot)
        for idx, m in enumerate(re.finditer(r"```python\n(.*?)```", txt, re.S)):
            code = m.group(1)
            try:
                ast.parse(code)
            except SyntaxError as exc:
                errors.append(f"{name} python snippet #{idx}: SyntaxError: {exc}")
                continue
            ns = {}
            try:
                exec(compile(code, f"{name}#py{idx}", "exec"), ns, ns)
            except Exception as exc:
                errors.append(f"{name} python snippet #{idx}: Runtime error: {exc}")

        # Validate janus-aot CLI subcommands mentioned in bash fences
        for idx, m in enumerate(re.finditer(r"```bash\n(.*?)```", txt, re.S)):
            for cmd_m in re.finditer(r"\bjanus-aot\s+([a-z0-9_-]+|--help)", m.group(1)):
                sub = cmd_m.group(1)
                if sub not in VALID_CLI_CMDS:
                    errors.append(f"{name} bash snippet #{idx}: unknown CLI subcommand '{sub}'")
    return errors


def main() -> int:
    errs = validate_guides(GUIDES_DIR)
    print(json.dumps({"passed": len(errs) == 0, "guides_checked": len(REQUIRED_GUIDES), "errors": errs}, indent=2))
    return 0 if not errs else 1


if __name__ == "__main__":
    raise SystemExit(main())
