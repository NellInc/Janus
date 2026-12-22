# JANUS-AOT (v2.1.0)

**Clean-room Apache-2.0 ahead-of-time (AOT) binary recompilation, universal `--harden` containment, multi-ISA direct LLVM-IR backend, formal 14-ISA CBMC proofs, structured decompiler, security auditor, portable `JNST v2` capsules, GDB/DAP debugger, MCP server, multi-language SDKs, and cross-OS/cross-ISA WebAssembly and native lifting across 33 CPU architectures (1973 to 2026+).**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Live Playground](https://img.shields.io/badge/Live%20Playground-janusrecomp.org-C94A1E.svg)](https://janusrecomp.org)
[![Technical Paper](https://img.shields.io/badge/Paper-v2.1.0%20PDF-15803d.svg)](https://janusrecomp.org/paper.html)

`JANUS-AOT` deterministically lifts unmodified machine code across **33 CPU ISAs (+ IEC 61131-3 PLC IL)** and **56 fuzzed binary format families** into readable, auditable C11, directly into optimized LLVM IR (`--backend llvm-ir` across `x86_64`, `arm64`+NEON, and `riscv64`: **1.284x native C `-O3`**, **6.147x faster than hardened C11**, ARM64 NEON 100k vector loop in **2.251 ms**), or directly into zero-import WebAssembly 1.0 across all **14 Tier-1 ISAs + IEEE-754 FP** (with 5/5 fault injection and SourceMap v3), injects five formally **14-ISA CBMC-verified** fail-closed containment guards (`--harden`, **6,012/6,012** properties, **5/5** mutants refuted), provides structured `decompile`/`diff`, static `audit` (SARIF 2.1.0 / SPDX 2.3 / CycloneDX 1.5 / SLSA v1.0), live Native-to-WASM `JNST v2` `capsule` handoff, GDB RSP / VS Code DAP `debug`, JSON-RPC 2.0 `mcp-server`, PEP 561 typed Python API + C/C++ + Rust + `@nellinc/janus-aot-web@2.1.0` SDKs, and compiles to **144 output targets** (W^X-clean native executables, single-command cross-OS `janus-aot translate --with-deps`, kernel modules, zero-import WebAssembly sandboxes, auto-vectorizing WASM SIMD128, `--wasm-threads` SharedArrayBuffer workers, WASI Preview 1/2 runnable `wasmtime`/Rust/`jco` components, and bidirectional vintage machine code) with zero dependence on Apple Rosetta 2 (`JANUS_NO_ROSETTA=1`).

- **Live interactive playground (140 zero-import WASM demos / 142 `.wasm` modules, 97.9% upstream, 29.75 MB total payload, 209.2 KB eager JS, 39-module client-side workbench with Decompiler, Security Auditor, SourceMap v3 Step-Debugger & 14-ISA Direct-WASM compiler):** [https://janusrecomp.org](https://janusrecomp.org)
- **Interactive v2.1.0 benchmarks, 14-ISA + deep Unicorn oracles, 14-ISA CBMC proofs (6,012 props), 10-surface LibFuzzer & LLVM-IR receipts:** [https://janusrecomp.org/benchmarks.html](https://janusrecomp.org/benchmarks.html)
- **Technical paper & compiled PDF (`v2.1.0`):** [https://janusrecomp.org/paper.html](https://janusrecomp.org/paper.html)
- **Formal security & containment model:** [SECURITY_MODEL.md](SECURITY_MODEL.md) · **Showcase Provenance Ledger:** [PROVENANCE.md](PROVENANCE.md)
- **Embeddable JS/TS Web SDK (`@nellinc/janus-aot-web`):** [packaging/npm/README.md](packaging/npm/README.md)
- **Playground, paper, AE Docker bundle & Windows in-place engine repo:** [https://github.com/NellInc/Janus](https://github.com/NellInc/Janus)

---

## Install in 30 Seconds

### Homebrew (macOS ARM64 & Linux x86-64, zero Python required)

```bash
brew install nellinc/tap/janus-aot
janus-aot --help
```

### Multi-Arch Docker / GHCR (no local install)

```bash
docker run --rm ghcr.io/nellinc/janus-aot:2.0.0 test-run unix_v7_pdp11_aout
```

### Standalone Binaries, Linux `.deb`/`.rpm`, Nix, AUR, or Python Wheel

- **Zero-Python single-file executables (SLSA Level 2 attested):** Download `janus-aot-macos-arm64`, `janus-aot-linux-x86_64`, `janus-aot-windows-x86_64.exe`, `janus-aot_2.0.0_amd64.deb`, `janus-aot-2.0.0-1.x86_64.rpm`, and PEP 517 `.whl` from [GitHub Releases](https://github.com/NellInc/janus-aot/releases/tag/v2.0.0).
- **Nix flake:** `nix run github:NellInc/janus-aot -- --help`
- **From source (Python 3.11+):**

```bash
git clone https://github.com/NellInc/janus-aot.git
cd janus-aot
python3 -m pip install -e ".[dev]"
```

---

## Quick Start CLI Examples

### 1. Zero-Toolchain Direct-WASM Compilation (No Clang or LLVM Required)

Compile a 1975 DEC PDP-11 Research Unix V7 `a.out` straight into a zero-import WebAssembly 1.0 binary (`8,012 B`, `1,879 B` gzip, `0` host imports) plus a standalone single-file HTML5 player in pure Python:

```bash
janus-aot recomp-wasm unix_v7_pdp11_aout \
  --out pdp11.wasm \
  --backend direct-wasm \
  --harden \
  --emit-html pdp11.html \
  --verify
```

### 2. Hardened WebAssembly with Pass (e)/(f)/(g), SIMD128, SourceMap v3 & WASI

```bash
# Zero-import sandbox / POSIX+VFS / VFB+Audio with Clang -Oz + SIMD128 + SourceMap v3
janus-aot recomp-wasm app.elf \
  --out app.wasm \
  --mode auto \
  --harden \
  --wasm-size-opt \
  --wasm-simd128 \
  --emit-sourcemap \
  --verify

# WASI Preview 1 (with host preopen directories) or WASI Preview 2 WIT interface
janus-aot recomp-wasm app.elf --out app_wasi.wasm --target wasi --harden --verify
janus-aot recomp-wasm app.elf --out app_p2.wasm --target wasip2 --harden
```

### 3. Recompile Wild Userland Binaries & Launch Loopback Web UI

```bash
JANUS_NO_ROSETTA=1 janus-aot recomp-userland /usr/bin/bc --to macos_arm64 --harden --sharded --out-dir /tmp/bc_arm64
JANUS_NO_ROSETTA=1 janus-aot ui --host 127.0.0.1 --port 8765 --open
```

---

## What Ships in `v2.0.0`

| Area | Capabilities |
| :--- | :--- |
| **33 CPU ISAs + PLC IL** | `x86_64`, `x86_32`, `x86_16`, `arm64`, `arm32` (Thumb-2), `riscv64`, `ppc_be`, `ppc_le`, `mips_be`, `mips_le`, `sparc`, `sparc64`, `s390x`, `alpha_le`, `ia64`, `parisc`, `sh4`, `m68k`, `m6809`, `vax`, `pdp11`, `z80`, `sm83`, `mos6502`, `mcs51`, `tms320`, `mil1750a`, `xtensa`, `avr`, `pic18`, `tricore`, `msp430`, `pi32v2` (Zhuhai JieLi), and `plc_iec61131`. |
| **56 Format Families** | Windows PE32/PE32+, Win9x LE, OS/2 LX, Win16 NE, DOS `.SYS`, Mach-O Universal/Thin, ELF32/ELF64, PDP-11/VAX/SunOS/Plan 9/i386 `a.out`, ECOFF, AIX XCOFF, Classic Mac `DRVR`/`PEF`, Amiga Hunk, Atari ST `.PRG`, Game Boy `.gb`, JieLi `.fwsc`, OpenBMC FIT, Broadcom `.hcd`, Intel HEX, Motorola S-Record, and headerless EPROM raw-flash auto-discovery. |
| **Direct LLVM-IR & `translate`** | `--backend llvm-ir` emits typed LLVM IR (`noalias` arenas, `musttail call fastcc`, native vector ops, `--harden` guards) reaching **1.284x native C `-O3`** (**6.147x over hardened C11**). `janus-aot translate` converts Linux ELF64 and Windows PE32+ binaries cross-OS to native macOS ARM64 / Linux ELF64 executables with `--harden`. |
| **Zero-Toolchain Direct-WASM** | `wasm_direct_emit.py` (`--backend direct-wasm`) compiles lifted hardened C directly into Wasm 1.0 binaries across all **14 Tier-1 ISAs + IEEE-754 FP** with zero external compiler (CLI and Pyodide browser). |
| **Pass (e)/(f)/(g+) + WASM SIMD128** | Multi-ISA dead-flag elimination (11 ISAs), Dragon Book multi-block natural-loop SSA hoisting (**3.02x to 14.65x** across 4 ISAs), and auto-vectorizing `--wasm-simd128` (**13.80x** x86-64 SSE2, **22.48x** ARM64 NEON, native `v128.*` verified via `wasm-tools print`). |
| **Cross-DSO C++ EH, MT TSan & WASI P2** | Real unmodified `clang++` `.so` cross-DSO EH + `R_X86_64_COPY` + `PT_TLS`, multi-threaded Linux ELF64 passing 4-thread Clang TSan (`0` races) and Chromium COOP/COEP `SharedArrayBuffer` workers, and unmodified upstream WASI Preview 2 components (`xxHash`, `zlib`, `liblua-5.4.so.0`) verified on `wasmtime`, Rust, and `jco` JS hosts. |
| **6-ISA CBMC, 14-ISA External Oracle & 60s LibFuzzer** | **2,624/2,624** CBMC 6.11.0 formal `--harden` + UB properties across 6 ISAs (`5/5` mutants refuted), **156,120** instructions across all 14 Tier-1 ISAs + 4 IEEE-754 rounding modes (`0` mismatches, 14/14 + FP mutations caught), and 60s 6-surface C LibFuzzer + ASan/UBSan (`358,596` runs, 32 seeds, `0` findings). |

---

## Use in GitHub Actions

```yaml
- uses: NellInc/janus-aot-action@v2.0.0
  with:
    input: path/to/guest.elf
    output: dist/guest.wasm
    backend: direct-wasm
    harden: "true"
    verify: "true"
```

---

## Explicit Boundaries & Responsible Use

- `JANUS-AOT` is strictly a local-only Apache-2.0 tool. It redistributes zero proprietary vendor drivers, OS ROMs, or BIOS images, and never bypasses OS kernel code signing (KMCS/HVCI/SIP/Secure Boot).
- Static AOT lifting does not cover arbitrary packed, obfuscated, or self-modifying binaries, nor full desktop GUI frameworks.
- See [SECURITY_MODEL.md](SECURITY_MODEL.md) for formal `--harden` invariants and non-goals, and [SECURITY.md](SECURITY.md) for disclosure contacts.

## Contributing & Citation

See [CONTRIBUTING.md](CONTRIBUTING.md) for the one-module ISA lifter guide and verification gates. If you use JANUS in research, please cite [CITATION.cff](CITATION.cff).
