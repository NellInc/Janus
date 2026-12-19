# Contributing to JANUS-AOT

JANUS-AOT is a clean-room Apache-2.0 universal ahead-of-time (AOT) binary lifter, hardener, protocol interposer, and cross-ISA recompiler spanning 33 CPU architectures (+ IEC 61131-3 PLC IL), 56 format families, and 144 output targets.

## Clean-Room & Redistribution Rules

- Submit only original clean-room code and synthetic or permissively licensed (Apache-2.0, MIT, BSD-2/3, Zlib, ISC, CC0, Public Domain) test fixtures with full license notices.
- Never commit proprietary vendor drivers, OS system binaries, ROM dumps, or copyrighted firmware. Wild-binary verification tests read locally installed binaries at runtime without redistributing them.
- Keep core lifting, hardening, userland recompilation, and verification suites independent of Apple Rosetta 2 (`JANUS_NO_ROSETTA=1`).
- Keep documentation free of em dashes and en dashes.

## Local Development Setup

```bash
python3 -m pip install -e ".[dev]"
```

Run the fast smoke suite (`<60s`) before pushing:

```bash
python3 -B -m pytest -p no:cacheprovider -m fast -v tests/test_fast_smoke.py
```

Run the `v1.5.0` core compiler, differential oracle, adversarial red-team, and Hypothesis property suites:

```bash
python3 -B -m pytest -p no:cacheprovider -v \
  tests/test_recomp_wasm_v14.py \
  tests/test_diff_oracle.py \
  tests/test_adversarial_redteam.py \
  fuzz/test_hypothesis_properties.py
```

## How to Add a New CPU ISA Lifter in One Module

JANUS-AOT is designed so a new ISA plugs cleanly into the entire hardening, optimization, WebAssembly, and verification pipeline with minimal boilerplate:

1. **Create `lift_<isa>.py`:**
   - Define a clean-room C runtime state header (`janus_<isa>_cpu_t`, bus read/write helpers, and condition-code helpers).
   - Implement recursive-descent CFG discovery from `driver.entry_va`, `driver.exports`, and `driver.reloc_targets` (remember: `SectionInfo.vaddr` is an absolute virtual address).
   - Implement `lift_<isa>_driver(driver: LoadedDriver, prefix: str | None = None, strict: bool = True) -> LiftResult` emitting one `static void <pfx>_bb_<va>(janus_<isa>_cpu_t *c)` per basic block plus `<pfx>_dispatch` and `<pfx>_call`.
   - Fail closed in `strict=True` mode on any unsupported opcode.
2. **Register Format & Lifter:**
   - If your ISA uses a new binary container or ELF `e_machine`, add its parser in `formats.py` (enforcing `_MAX_IMAGE_ALLOC_BYTES` and safe bounds checks) and add malformed-input cases to `fuzz/test_hypothesis_properties.py`.
   - Wire `arch="<isa>"` in `universal_converter.py` (`lift_any_driver`), `catalog.py` (`ISAS`), `wasm_and_packaging.py` (`SUPPORTED_SOURCE_ISAS`), and `browser_lifter.py` (`PURE_PYTHON_LIFTERS` if self-decoded in pure Python).
3. **Add `--harden`, UBSan & Differential Lockstep Proofs:**
   - Verify `harden_lifted_c()` instruments all 5 guards (`-11..-15`) and registers all block leaders in the CFI allowlist.
   - Add `<isa>` to the Clang ASan/UBSan matrix (`tests/test_lifted_ub_matrix.py`).
   - Add a randomized instruction-sequence reference oracle in `diff_oracle.py` comparing every architectural register and condition flag bit-for-bit against an independent Python reference model, plus a 1-bit defect mutation check proving the oracle goes red.
4. **Verify Packaging & Reproducibility:**
   - Run `janus-aot package-release --out-dir /tmp/janus_dist --verify` to confirm warning-free PEP 517 wheel and sdist builds.
   - Verify `tests/test_adversarial_redteam.py` passes with zero regressions.
