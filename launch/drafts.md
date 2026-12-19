# JANUS v1.4.0 Launch Announcement Drafts (LOCAL ONLY, READY FOR MANUAL REVIEW)

> All v1.4.0 links, sizes, and benchmark numbers below match `https://janusrecomp.org`, `https://github.com/NellInc/janus-aot/releases/tag/v1.4.0`, and `https://github.com/NellInc/Janus/releases/tag/v1.4.0`. Do not post publicly without explicit human action.

## 1. Show HN Draft

**Title:** Show HN: JANUS-AOT v1.4: Clean-room ahead-of-time binary recompilation across 33 CPU ISAs, now with a zero-toolchain Direct-WASM backend

**Body:**
JANUS-AOT v1.4.0 is an Apache-2.0 ahead-of-time binary recompilation engine that lifts unmodified binaries across 33 CPU architectures (from 1973 DEC PDP-11, 6502, Z80, and M68k through x86-64, ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2) plus IEC 61131-3 PLC IL into readable, hardened C11 or straight into zero-import WebAssembly 1.0.

Live playground (139 zero-import demos, 141 `.wasm` modules totaling 44.76 MB raw, 93.5% permissive upstream, plus in-browser zero-server Direct-WASM compilation): https://janusrecomp.org
Interactive benchmarks: https://janusrecomp.org/benchmarks.html
Engine v1.4.0 release (3-OS zero-Python binaries, `.deb`/`.rpm`, wheel, SBOMs, SLSA L2, multi-arch GHCR, GitHub Action): https://github.com/NellInc/janus-aot/releases/tag/v1.4.0
Playground, v1.4.0 technical paper PDF & AE pack: https://github.com/NellInc/Janus/releases/tag/v1.4.0

What is verified live in v1.4.0:
- Zero-toolchain Direct-WASM backend (`--backend direct-wasm`): compiles lifted hardened code straight to zero-import Wasm 1.0 in pure Python with zero Clang/LLVM (1975 PDP-11 compiles and verifies in 426.9 ms at 8,012 B / 1,879 B gzip, and runs 100% client-side in your browser under `#drop-lifter`).
- Multi-ISA Pass (e)/(f)/(g) optimization (dead-flag elimination, regcache, tail-call self-loop lowering, fused `--harden` gates) + optional `--wasm-simd128`: cuts real lifted 40K-iteration x64 CRC-32 + ChaCha20 ELF64 latency from 14.19 ms to 7.83 ms (1.81x speedup, zero Binaryen `-tnh` trap elision).
- Extended POSIX/TLS (`arch_prctl` FS/GS, 18 new syscalls), WASI Preview 1 host preopen directories, WASI Preview 2 WIT, SourceMap v3 (`.wasm.map`), and `--emit-html` single-file players, running unmodified upstream `zlib/adler32.c` with real x86-64 SSSE3 `psadbw`/`pmaddubsw`.
- 24 unmodified upstream Windows, macOS, and Linux binaries across 13 CPU ISAs (Alpine ARM64 `libsqlite3.so.3.54.1`, `libzstd 1.6`, `libpng16`, `libjq 1.8`, `liblua 5.4`, GNU `bc`, Win64 `minisign.exe`, `i386-win32-tcc.exe`, and 11-ISA `libz.so`), plus a 6-ISA randomized differential lockstep oracle and automated adversarial red-team test suite.
- Install in one command: `brew install nellinc/tap/janus-aot` or `docker run --rm ghcr.io/nellinc/janus-aot:1.4.0 test-run unix_v7_pdp11_aout`.
- Explicit boundaries (`SECURITY_MODEL.md`): arbitrary commercial AAA GUI apps, packed/self-modifying binaries, microarchitectural side channels, OEM Secure Boot signing, and clinical/aviation certification remain strictly out of scope.

Happy to answer technical questions on lifter semantics, the Direct-WASM backend, `--harden` containment, or the proof bar.

## 2. Lobste.rs Draft

**Tags:** `compilers`, `security`, `webassembly`, `historical`

**Summary:**
JANUS-AOT v1.4.0: clean-room Apache-2.0 ahead-of-time binary recompiler covering 33 CPU ISAs, 56 fuzzed format parsers, and 144 targets, now shipping a zero-toolchain pure-Python Direct-WASM 1.0 backend (CLI + in-browser Pyodide), multi-ISA Pass (e)/(f)/(g) + SIMD128 optimization (1.81x lifted speedup with zero Binaryen `-tnh`), extended POSIX/TLS + WASI preopen FS + WASI P2 WIT, SourceMap v3, a 6-ISA randomized differential lockstep oracle, formal `SECURITY_MODEL.md`, and 139 live zero-import browser WASM proofs (44.76 MB raw, 93.5% upstream) at https://janusrecomp.org.

## 3. Reddit (`r/programming`, `r/compsci`, `r/emulation`) Draft

We just released **JANUS-AOT v1.4.0**, an open-source (Apache-2.0) ahead-of-time binary recompiler spanning 33 CPU architectures from 1973 DEC PDP-11 through ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2. Instead of JIT emulation, JANUS lifts unmodified machine code into readable, auditable C11 with universal `--harden` guards (canary/shadow-stack, bounds, CFI, MMIO allowlists, loop fuel) and compiles to W^X-clean native code or zero-import WebAssembly, now including a zero-toolchain pure-Python Direct-WASM backend that runs right inside your browser.

Try 139 live zero-import WebAssembly demos (93.5% permissive upstream, zero proprietary BIOS/ROMs) or drop a binary to lift and compile Direct-WASM client-side at https://janusrecomp.org, browse reproducible benchmarks at https://janusrecomp.org/benchmarks.html, or install locally via `brew install nellinc/tap/janus-aot` or `docker run --rm ghcr.io/nellinc/janus-aot:1.4.0 test-run unix_v7_pdp11_aout`.

## 4. Short Social Draft (X / Mastodon / Bluesky)

JANUS-AOT v1.4.0 is out: clean-room Apache-2.0 AOT binary recompilation across 33 CPU ISAs (1973 PDP-11 to ARM64/RV64/s390x/Pi32v2), now with a zero-toolchain Direct-WASM backend (427 ms PDP-11 build, CLI + live in-browser), 1.81x Pass (e/f/g) + SIMD128 speedup, 6-ISA differential lockstep oracle, WASI preopens/WIT, and 139 live zero-import browser WASM demos (93.5% upstream).
Live: https://janusrecomp.org
Benchmarks: https://janusrecomp.org/benchmarks.html
Release: https://github.com/NellInc/janus-aot/releases/tag/v1.4.0
