#!/usr/bin/env bash
# JANUS Sprint 98: Paper & Artifact Evaluation Reproduction Script (T163)
# Verifies website parity, 6-configuration benchmarks, and mutation-sensitive checksums.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[janus-ae] Step 1/5: Building catalog manifest, lazy category splits & verifying site parity..."
python3 scripts/build_catalog_manifest.py
python3 scripts/split_app_modules.py
python3 scripts/check_parity.py

echo "[janus-ae] Step 2/5: Running legal clearance & forbidden-hash scanner..."
python3 scripts/audit_legal_clearance.py --root . --notices THIRD_PARTY_NOTICES.md --manifest docs/data/catalog_manifest.json

echo "[janus-ae] Step 3/5: Validating runnable developer guides..."
python3 scripts/test_docs_snippets.py

echo "[janus-ae] Step 4/5: Running 6-configuration + 10-upstream benchmark suite (--quick)..."
python3 benchmarks/run_benchmarks.py --quick

echo "[janus-ae] Step 5/5: Demonstrating mutation sensitivity on benchmark checksum..."
python3 - <<'PY'
import hashlib, json, pathlib
p = pathlib.Path("benchmarks/results.json")
data = json.loads(p.read_text(encoding="utf-8"))
orig = data["sha256_of_workloads"]
recomputed = hashlib.sha256(json.dumps(data["configs"], sort_keys=True).encode("utf-8")).hexdigest()
assert orig == recomputed, "Baseline checksum mismatch"
# Mutate a copy in memory -> must diverge!
data["configs"]["native_clang_o2"]["artifact_bytes"] += 1
mutated = hashlib.sha256(json.dumps(data["configs"], sort_keys=True).encode("utf-8")).hexdigest()
assert mutated != orig, "Mutation check failed to detect tampered benchmark data!"
print("[janus-ae] Benchmark checksum & mutation sensitivity PASSED:", orig[:16])
PY

echo "[janus-ae] ALL AE REPRODUCTION STAGES PASSED."
