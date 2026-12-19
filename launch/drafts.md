# JANUS v1.6.0 Launch Announcement Drafts (LOCAL ONLY, READY FOR MANUAL REVIEW)

> All v1.6.0 links, sizes, and verified numbers below match `https://janusrecomp.org`, `https://github.com/NellInc/janus-aot/releases/tag/v1.6.0`, and `https://github.com/NellInc/Janus/releases/tag/v1.6.0`. Do not post publicly without explicit human action.

## 1. Show HN Draft

**Title:** Show HN: JANUS-AOT v1.6: Clean-room AOT binary recompilation across 33 CPU ISAs with formal CBMC proofs and 103K-insn QEMU/Unicorn verification

**Body:**
JANUS-AOT v1.6.0 is an Apache-2.0 ahead-of-time binary recompilation engine that lifts unmodified binaries across 33 CPU architectures (from 1973 DEC PDP-11, 6502, Z80, and M68k through x86-64, ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2) plus IEC 61131-3 PLC IL into readable, hardened C11 or straight into zero-import WebAssembly 1.0 across all 14 Tier-1 ISAs (+ IEEE-754 floating point).

Live playground (139 zero-import demos, 97.8% permissive upstream, 346.9 KB eager JS boot, plus in-browser 14-ISA Direct-WASM compiler & SourceMap/CFG inspector): https://janusrecomp.org
Interactive benchmarks, Unicorn oracle & CBMC proofs: https://janusrecomp.org/benchmarks.html
Engine v1.6.0 release (3-OS zero-Python binaries, `.deb`/`.rpm`, wheel, SBOMs, SLSA L2, multi-arch GHCR, GitHub Action, `@nellinc/janus-aot-web` NPM SDK): https://github.com/NellInc/janus-aot/releases/tag/v1.6.0
Playground, v1.6.0 technical paper PDF & verified Docker AE bundle: https://github.com/NellInc/Janus/releases/tag/v1.6.0

What is verified live in v1.6.0:
- External QEMU/Unicorn 9-ISA + IEEE-754 SSE2 FP differential oracle: 430 trials, 103,990 randomized instructions, 0 mismatches, integer + FP mutation sensitivity confirmed.
- Formal CBMC 6.11.0 bounded model checking of `--harden` guards: 1,344 formal safety properties proved across lifted `x86_64`, `arm64`, and `pdp11` with 5/5 guard-removal mutants refuted by concrete counterexample.
- C runtime LLVM LibFuzzer + ASan/UBSan harness (`runtime_eh.h`, `runtime_signals.h`, `runtime_atomics_llsc.h`, POSIX VFS): caught and closed a real Phase-2 FDE out-of-bounds read in `runtime_eh.h`, then completed 411,777 executions with 0 sanitizer findings.
- Pure-Python Direct-WASM backend (`--backend direct-wasm`) across all 14 Tier-1 ISAs + IEEE-754 FP (zero Clang/LLVM required), Pass (g+) multi-block natural-loop SSA hoisting (1.69x diamond speedup, 3.02x to 14.65x 4-ISA Pass (g) ARX speedups), `--wasm-threads` SharedArrayBuffer atomics across 4 real OS threads, 3-module ELF multi-DSO closure with cross-DSO C++ exception unwind, and live `wasmtime`-executed WASI Preview 2 `wasi:cli/command@0.2.0` `.component.wasm` components.
- 61% lighter browser startup (`889.6 KB` to `346.9 KB` raw / `83.4 KB` gzip), streaming WASM compile + offline `sw.js`, shareable `?demo=&mode=&q=` permalinks, Sound Card `.wav` recorder, and reproducible Docker AE container (`paper/Dockerfile.ae`).
- Install in one command: `brew install nellinc/tap/janus-aot` or `docker run --rm ghcr.io/nellinc/janus-aot:1.6.0 test-run unix_v7_pdp11_aout`.
- Explicit boundaries (`SECURITY_MODEL.md`, `PROVENANCE.md`): arbitrary commercial AAA GUI apps, packed/self-modifying binaries, microarchitectural side channels, OEM Secure Boot signing, and clinical/aviation certification remain strictly out of scope.

Happy to answer technical questions on lifter semantics, formal CBMC verification, the Direct-WASM backend, `--harden` containment, or the proof bar.

## 2. Lobste.rs Draft

**Tags:** `compilers`, `security`, `webassembly`, `formal-methods`, `historical`

**Summary:**
JANUS-AOT v1.6.0: clean-room Apache-2.0 ahead-of-time binary recompiler spanning 33 CPU ISAs, 56 fuzzed parsers, and 144 targets, adding an external QEMU/Unicorn 9-ISA + IEEE-754 FP differential oracle (103,990 insns, 0 mismatches), CBMC 6.11.0 formal bounded model checking of `--harden` (1,344 properties + 5/5 mutation counterexamples), LLVM LibFuzzer + ASan/UBSan C runtime fuzzing (411,777 runs), 14-ISA + FP zero-toolchain Direct-WASM compilation, Pass (g+) multi-block loop SSA hoisting, `--wasm-threads` SharedArrayBuffer workers, multi-DSO C++ EH closure, live `wasmtime` WASI Preview 2 components, `@nellinc/janus-aot-web` NPM SDK, and 139 live zero-import browser WASM proofs (97.8% upstream, 346.9 KB eager JS boot) at https://janusrecomp.org.

## 3. Reddit (`r/programming`, `r/compsci`, `r/emulation`) Draft

We just released **JANUS-AOT v1.6.0**, an open-source (Apache-2.0) ahead-of-time binary recompiler spanning 33 CPU architectures from 1973 DEC PDP-11 through ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2. Instead of JIT emulation, JANUS lifts unmodified machine code into readable, auditable C11 with universal `--harden` guards (now formally verified across 1,344 CBMC properties with 5/5 mutation counterexamples) and compiles to W^X-clean native code or zero-import WebAssembly across all 14 Tier-1 ISAs in pure Python.

Try 139 live zero-import WebAssembly demos (97.8% permissive upstream, zero proprietary BIOS/ROMs, 61% faster startup, `.wav` Sound Card recorder, shareable permalinks) or drop a binary to inspect SourceMap v3/CFG and compile Direct-WASM client-side at https://janusrecomp.org, inspect reproducible benchmarks at https://janusrecomp.org/benchmarks.html, or install locally via `brew install nellinc/tap/janus-aot` or `docker run --rm ghcr.io/nellinc/janus-aot:1.6.0 test-run unix_v7_pdp11_aout`.

## 4. Short Social Draft (X / Mastodon / Bluesky)

JANUS-AOT v1.6.0 is out: clean-room Apache-2.0 AOT binary recompilation across 33 CPU ISAs, now verified with an external 9-ISA + FP QEMU/Unicorn oracle (103,990 insns, 0 mismatches), formal CBMC 6.11.0 `--harden` proofs (1,344 properties + 5/5 mutants refuted), 411K C runtime LibFuzzer runs, 14-ISA + FP Direct-WASM, `--wasm-threads`, live Wasmtime WASI P2 components, and a 61% lighter 139-demo browser showcase.
Live: https://janusrecomp.org
Benchmarks: https://janusrecomp.org/benchmarks.html
Release: https://github.com/NellInc/janus-aot/releases/tag/v1.6.0
