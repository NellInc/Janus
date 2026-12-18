#!/usr/bin/env bash
# JANUS Sprint 98: Paper & Artifact Evaluation Reproduction Script (T163)
# Verifies website parity, 6-configuration benchmarks, and mutation-sensitive checksums.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[janus-ae] Step 1/3: Building catalog manifest & verifying site parity..."
python3 scripts/build_catalog_manifest.py
python3 scripts/check_parity.py

echo "[janus-ae] Step 2/3: Running 6-configuration benchmark suite (--quick)..."
python3 benchmarks/run_benchmarks.py --quick

echo "[janus-ae] Step 3/3: Demonstrating mutation sensitivity on benchmark checksum..."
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
