# JANUS-AOT Changelog

All notable changes to `janus-aot` and the `janusrecomp.org` verification showcase are documented here.

## [1.0.0-rc1] (Staged Pre-Launch)

### Architecture, Lifters & Optimization
- **33rd CPU ISA (Zhuhai JieLi Pi32v2, `EM_PI32V2 = 0xF1`):** Completed full clean-room SLEIGH-audited 16/32/48-bit variable-length decoder and lifter (`lift_pi32v2.py`, `lift_pi32v2_ext.py`), AC791N/AC7911B `.fwsc` container parser (`formats_jieli.py`), `tbb`/`tbh` switch-table bounds recovery across fallthrough blocks, and Apache-2.0 FM-1 6-op MSFA synthesis fixture (`fixtures_p83_pi32v2/`).
- **WASM/C Bloat-Slashing Engine (`opt_passes.py`, `recomp_wasm.py`, `cli.py recomp-wasm`):** Added dead-flag elimination, hot-register SSA promotion, outlined `--harden` fault helpers covering all 10 fault classes (`-11..-15`), Clang `-Oz -flto=full` + `wasm-ld --no-stack-first --global-base=4096 --gc-sections --strip-all`, and Binaryen `wasm-opt -Oz --converge --low-memory-unused --duplicate-function-elimination --merge-similar-functions`. Enforced fail-closed ban on Binaryen `--traps-never-happen` (`-tnh`). Measured 48.2% size cut on unmodified `alpine_jq18_upstream.wasm`.
- **CFG & Dynamic Closure (`cfg_recovery.py`, `linker_closure.py`):** Added static jump-table recovery (`base + stride * idx`) and transitive ELF/PE/Mach-O shared-library dependency closure with diamond deduplication.
- **C++ Exceptions, Multi-Threading & LL/SC Atomics (`eh_lift.py`, `llsc_lower.py`, `runtime_{eh,threads,atomics_llsc,signals}.h`):** Added DWARF `.eh_frame`/LSDA zero-cost exception unwinding, pthread TLS/futex runtime headers, and ARM64/RISC-V/MIPS/PPC LL/SC-to-C11 atomic CAS lowering.
- **SIMD, `--strict-fp`, Incremental Cache & Source Maps (`simd_lower.py`, `cache.py`, `sourcemap.py`):** Added UB-free C11 lowering for AVX-512, ARM SVE/SVE2, RISC-V RVV 1.0, AltiVec/VSX, and MIPS MSA; per-thread software IEEE-754 & x87 80-bit `extFloat80_t` `--strict-fp` mode; content-addressed `.janus-cache/v1/` incremental build cache; and `--emit-line-maps` DWARF `#line` + Source Map v3 (`.wasm.map`).

### Hardening, Security, Packaging & Governance
- **Web UI Hardening & 3-Pane Binary Inspector (`converter_app.py`):** Closed all 5 local-server threat vectors (loopback binding unless explicit LAN + Bearer token, Host allowlist, Origin/Sec-Fetch-Site/CSRF checks, streaming upload cap + SVG/HTML polyglot rejection, `0o700` isolated temp dirs with 15-min TTL reaper, strict download headers, `shell=False` subprocess rlimits, UUID `job_id` error barrier) and added `POST /api/v1/jobs` + `GET /api/v1/jobs/{id}/inspect`.
- **Seccomp Worker, Batch CLI & Plugin API (`packaging/docker/`, `batch.py`, `plugins.py`):** Added non-root `Dockerfile.worker` (`UID 65532`), deny-by-default `seccomp-janus.json`, `janus-aot batch` matrix runner with JSON/HTML reports, and `importlib.metadata` plugin entry-points (`PLUGIN_ABI_VERSION = 1`).
- **Fuzzing, 33-ISA UBSan Matrix & Legal/SBOM Audit (`fuzz/`, `tests/test_lifted_ub_matrix.py`, `scripts/audit_legal_clearance.py`):** Added Atheris/Hypothesis harnesses, proved all 33/33 CPU ISAs lift cleanly under Clang ASan+UBSan (`-fno-sanitize-recover=all`) with injected UB mutation control, added forbidden-hash legal gate + SPDX 2.3/CycloneDX 1.6 SBOM emitter, and published unified `SECURITY.md` + `docs/.well-known/security.txt`.

### Website Showcase, Drivers & Academic Preprint
- **Single-Source Parity & Modular Browser Stage:** Added `catalog_manifest.json` (33 ISAs, 139 live tabs, 141 `.wasm` modules, 13 handheld shells), dynamic parity CI gate (`check_parity.py`), audio loudness/DC/click DSP auditor (`audit_audio_dsp.py`), lazy-loaded ES modules (`stage_enhancements.js`, `controls_gamepad.js`, `webmidi_dropin.js`, `power_tools.js`, `shells_racks.js`), JSON-LD schemas, and headless Chromium accessibility + memory-leak QA (`0.46 MB` heap delta).
- **Driver CI Harnesses & Formal Paper AE Pack:** Added DKMS manifest, Linux KASAN QEMU harness, Windows 11 Driver Verifier script, macOS DriverKit Tart harness, bare-metal VFIO NIC benchmark script, structured kernel ABI shim registry (`janus_aot/shims/`), formal `--harden` operational semantics and 10-fault-class matrix in `paper.html` / `janus_paper.tex`, 6-configuration benchmark suite, Artifact Evaluation `Dockerfile.ae`, and 4 runnable developer guides.

## [0.48.0] (Pass 82, 2026-12-15)
- Added 6 unmodified upstream OS shared libraries across `x86_32`, `sparc64`, `sparc32`, `alpha_le`, `libbz2`, and `liblzma` (24 unmodified upstream OS binaries across 13 CPU ISAs).
- Upgraded Roland MT-32 / SC-55 / SC-88 Pro clean-room synthesis (LA attack transients, physical struck-string waveguide, 3-band vocal formants).
- Sealed Wave 42 B382 20/20 zero-kernel-signing Path B Ring-3 L5 closure on Windows 11 24H2 x64 and ARM64.
