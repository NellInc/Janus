# JANUS-AOT Formal Security & Containment Model

This document specifies the exact security guarantees enforced by `JANUS-AOT` (v2.0.0) under `--harden`, the verification invariants that protect those guarantees across compilation and optimization, and the explicit non-goals outside static AOT containment.

## 1. Threat Model

Legacy drivers, firmware blobs, and historical user-space binaries were built without modern exploit mitigations (DEP, ASLR, Control-Flow Integrity, W^X, or IOMMU scoping). Executing untrusted or unmaintained machine code directly inside a host process exposes host memory, control flow, and hardware peripherals.

`JANUS-AOT` addresses this ahead of time by translating unmodified guest machine code deterministically into portable C11 over an explicit guest state:

```
sigma = <R, M[0..S-1], S_ret, pc, b>
```

where `R` is the architectural register file, `M` is a bounded linear guest memory arena of size `S`, `S_ret` is an out-of-band shadow return stack, `pc` is the guest program counter, and `b` is a monotone remaining basic-block fuel budget.

## 2. Five Fail-Closed `--harden` Containment Guards (10 Fault Classes)

Every lifted basic block, memory access, and indirect branch under `--harden` executes five deterministic checks prior to committing side effects:

| Trap Code | Guard | Enforced Invariant | Mitigated Fault Classes |
| :--- | :--- | :--- | :--- |
| `-11` | Canary & Shadow Stack | Prologue writes a frame canary and pushes the expected return address to `S_ret`; epilogue traps on mismatch. | Stack buffer smash, ROP return-address overwrite |
| `-12` | Bounds & Overflow | Every guest load/store `(a, w)` validates `a <= S && w <= S - a` via unsigned width arithmetic; shift counts, integer divisions, and array offsets trap before C undefined behavior. | Out-of-bounds read/write, pointer wraparound, integer/shift/div UB |
| `-13` | Forward-Edge CFI | Every computed jump, indirect call, and switch-table dispatch checks `target in T_valid`, the static allowlist of lifted basic-block entry addresses. | Indirect-branch hijack, JOP, mid-instruction gadget jump |
| `-14` | MMIO & DMA Aperture | Device register reads/writes and DMA buffer descriptors validate against the declared allowlist `W_mmio`. | Wild MMIO/port I/O, DMA escape beyond mapped window |
| `-15` | Fuel & Recursion Cap | Every basic block and self-loop back-edge decrements `b` (via `janus_harden_bb_gate_fast()`) and bounds call depth; reaching `b == 0` traps cleanly. | Infinite-loop denial of service, unbounded stack recursion |

## 3. Compiler, Optimizer & Runtime Preservation Invariants

1. **No Trap Elision:** Binaryen's trap-eliding optimizer flag (`-tnh`) is strictly prohibited by `assert_no_forbidden_wasm_opt_flags()`. Every trap edge survives `-Oz --converge` and Pass (e)/(f)/(g) optimization (`tests/test_bloat_opt.py`, `tests/test_adversarial_redteam.py`).
2. **Zero-Import WebAssembly Containment:** Default `recomp-wasm` outputs pass `audit_wasm_module()`, asserting `WebAssembly.Module.imports(mod).length === 0`. A sandboxed guest has zero ambient filesystem, network, clock, or DOM capabilities unless explicitly compiled with `--target wasi` and granted preopened directories by the host runtime.
3. **W^X-Clean Native Code:** Native AOT outputs emit strictly non-writable code and non-executable data (zero RWX sections). Opt-in `--fallback-interp` is mutually exclusive with `--harden`.
4. **33-ISA UBSan Cleanliness:** All 33 CPU ISAs are verified under Clang `-fsanitize=address,undefined -fno-sanitize-recover=all` (`tests/test_lifted_ub_matrix.py`), paired with an injected-UB mutation check proving the gate fails closed.
5. **Fail-Closed Binary Parsing:** All 56 format parsers enforce bounded allocations (`_MAX_IMAGE_ALLOC_BYTES = 64 MiB`) and are fuzzed with Hypothesis and Atheris (`fuzz/test_hypothesis_properties.py`, `.github/workflows/fuzz-parsers.yml`).
6. **Direct-WASM Backend Parity:** The zero-toolchain `wasm_direct_emit.py` emitter preserves the exact same zero-import sandbox invariant and `-11..-15` trap semantics, including loop-fuel enforcement inside its `br_table` trampoline.
7. **Local Web UI Isolation (`converter_app.py`):** Binds loopback-only by default (`127.0.0.1`), validates Host/Origin/CSRF headers, caps streaming uploads, rejects SVG/HTML polyglots, isolates temporary jobs in `0o700` directories with automatic TTL cleanup, and forbids `shell=True`.
8. **Floating-Point, NaN Payload & Flag Boundaries (`diff_oracle.py`, `simd_lower.py`):** IEEE-754 arithmetic across all four rounding modes (`FE_TONEAREST`, `FE_DOWNWARD`, `FE_UPWARD`, `FE_TOWARDZERO`), single/double scalar ops, and 128-bit SSE2/NEON vector ops are differentially verified against Unicorn QEMU-TCG (`benchmarks/diff_oracle_external_14isa_receipt.json`). Known architectural boundaries are explicitly documented rather than masked:
   - **Quiet NaN Payload Canonicalization:** WebAssembly and AArch64 hosts canonicalize quiet NaN payloads (`0x7fc00000` / `0x7ff8000000000000`) differently from x86-64 SSE's indefinite NaN (`0xffc00000` / `0xfff8000000000000`). Differential checks require NaN class equality (`isnan(a) == isnan(b)`) and exact bit-for-bit equality for all finite numbers, signed zeros (`+0.0` vs `-0.0`), subnormals, and infinities.
   - **x86-64 `MINSS`/`MAXSS`/`MINPS`/`MAXPS` Ordered-Second-Operand Semantics:** Preserved explicitly via ordered C ternary `(a < b) ? a : b` / `(a > b) ? a : b` (never IEEE `fmin`/`fmax`, which return the non-NaN operand).
   - **Undefined Architectural Flag Bits:** For x86 shifts with zero count, `AF` after logical ops, and Z80 undocumented `XF`/`YF` (bits 3 and 5 of `F`) after `BIT`/`SCF`, differential oracles compare strictly architectural condition flags (`CF`, `ZF`, `SF`, `OF`, `PF` where defined) and document non-architectural flag bits as implementation-defined.
   - **Direct LLVM-IR Backend (`--backend llvm-ir`):** Preserves identical `--harden` trap codes (`-11`, `-12`, `-13`, `-15`), `noalias` memory arena separation, and `musttail` stack boundedness across `opt -passes='default<O3>'`.

## 4. Explicit Non-Goals & Operational Boundaries

`JANUS-AOT` does **not** claim to provide:

- **Microarchitectural / Side-Channel Isolation:** `--harden` does not protect against hardware transient-execution attacks (Spectre/Meltdown), cache-timing channels, or power/EM leakage. High-assurance multi-tenant deployments should pair zero-import WASM or native outputs with OS process/VM isolation and IOMMU hardware scoping (VT-d, AMD-Vi, VFIO, Hyper-V DDA).
- **OS Kernel Signing Bypass:** `JANUS-AOT` never bypasses Windows KMCS/HVCI, macOS SIP/notarization, or OEM Secure Boot/eFuses. Kernel-mode deployment requires authorized organization signing keys; Ring-3 Path B drivers execute unprivileged without kernel signing.
- **Arbitrary Packed, Obfuscated, or Self-Modifying Binaries:** Static AOT lifting requires reachable machine code at lift time. Packed, encrypted, or JIT-generating guests fall outside static `--harden` scope.
- **Regulatory or Physical Silicon Qualification:** Lifted software proofs and QEMU/browser harnesses never substitute for FDA/IEC 62304, ISO 26262, DO-178C, or physical silicon qualification.
- **Proprietary Redistribution:** `JANUS-AOT` is a local-only Apache-2.0 tool; users supply their own lawfully licensed target binaries.

## 5. Reporting Security Issues

See [SECURITY.md](SECURITY.md) for coordinated vulnerability disclosure contacts and response timelines.
