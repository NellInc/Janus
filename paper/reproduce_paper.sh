#!/usr/bin/env bash
# JANUS-AOT v1.6.0 Paper & Artifact Evaluation Reproduction Script
# Verifies website parity, legal clearance, 6-configuration benchmarks,
# external Unicorn QEMU-TCG 9-ISA differential oracle, CBMC formal hardening proofs,
# C runtime ASan/UBSan fuzzing, and mutation-sensitive benchmark checksums.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[janus-ae] Step 1/7: Splitting catalog, building manifest & verifying site parity..."
python3 scripts/split_wasm_catalog.py
python3 scripts/build_catalog_manifest.py
python3 scripts/split_app_modules.py
python3 scripts/check_parity.py

echo "[janus-ae] Step 2/7: Running legal clearance & forbidden-hash scanner..."
python3 scripts/audit_legal_clearance.py --root . --notices THIRD_PARTY_NOTICES.md --manifest docs/data/catalog_manifest.json

echo "[janus-ae] Step 3/7: Validating runnable developer guides..."
python3 scripts/test_docs_snippets.py

echo "[janus-ae] Step 4/7: Running 6-configuration + 10-upstream benchmark suite (--quick)..."
python3 benchmarks/run_benchmarks.py --quick

echo "[janus-ae] Step 5/7: Running external Unicorn QEMU-TCG 9-ISA + IEEE-754 FP oracle..."
python3 -m janus_aot.diff_oracle --backend unicorn --trials 2

echo "[janus-ae] Step 6/7: Running CBMC formal --harden proofs (3 ISAs + 5 mutation counterexamples)..."
python3 janus_aot/verification/cbmc_harden_proof.py

echo "[janus-ae] Step 7/7: Running C runtime ASan/UBSan fuzzing & benchmark checksum mutation proof..."
python3 janus_aot/fuzz/run_c_runtime_fuzz.py --seconds 5
python3 - <<'PY'
import hashlib, json, pathlib
p = pathlib.Path("benchmarks/results.json")
data = json.loads(p.read_text(encoding="utf-8"))
orig = data["sha256_of_workloads"]
recomputed = hashlib.sha256(json.dumps(data["configs"], sort_keys=True).encode("utf-8")).hexdigest()
assert orig == recomputed, "Baseline checksum mismatch"
data["configs"]["native_clang_o2"]["artifact_bytes"] += 1
mutated = hashlib.sha256(json.dumps(data["configs"], sort_keys=True).encode("utf-8")).hexdigest()
assert mutated != orig, "Mutation check failed to detect tampered benchmark data!"
print("[janus-ae] Benchmark checksum & mutation sensitivity PASSED:", orig[:16])
PY

echo "[janus-ae] ALL 7 AE REPRODUCTION STAGES PASSED."
