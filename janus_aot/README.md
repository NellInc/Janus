# JANUS-AOT (v1.6.0)

**Clean-room Apache-2.0 ahead-of-time (AOT) binary recompilation, universal `--harden` containment, formal CBMC proofs, and cross-ISA WebAssembly/native lifting across 33 CPU architectures (1973 to 2026+).**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Live Playground](https://img.shields.io/badge/Live%20Playground-janusrecomp.org-C94A1E.svg)](https://janusrecomp.org)
[![Technical Paper](https://img.shields.io/badge/Paper-v1.6.0%20PDF-15803d.svg)](https://janusrecomp.org/paper.html)

`JANUS-AOT` deterministically lifts unmodified machine code across **33 CPU ISAs (+ IEC 61131-3 PLC IL)** and **56 fuzzed binary format families** into readable, auditable C11 or directly into zero-import WebAssembly 1.0 across all **14 Tier-1 ISAs + IEEE-754 FP**, injects five formally CBMC-verified fail-closed containment guards (`--harden`), and compiles to **144 output targets** (W^X-clean native executables, kernel modules, zero-import WebAssembly sandboxes, `--wasm-threads` SharedArrayBuffer workers, WASI Preview 1/2 runnable `wasmtime` components, and bidirectional vintage machine code) with zero dependence on Apple Rosetta 2 (`JANUS_NO_ROSETTA=1`).

- **Live interactive playground (139 zero-import WASM demos, 97.8% upstream, 346.9 KB eager boot, in-browser 14-ISA Direct-WASM compiler):** [https://janusrecomp.org](https://janusrecomp.org)
- **Interactive v1.6.0 benchmarks, Unicorn 103K oracle & CBMC formal proofs:** [https://janusrecomp.org/benchmarks.html](https://janusrecomp.org/benchmarks.html)
- **Technical paper & compiled PDF (`v1.6.0`):** [https://janusrecomp.org/paper.html](https://janusrecomp.org/paper.html)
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
docker run --rm ghcr.io/nellinc/janus-aot:1.6.0 test-run unix_v7_pdp11_aout
```

### Standalone Binaries, Linux `.deb`/`.rpm`, Nix, AUR, or Python Wheel

- **Zero-Python single-file executables (SLSA Level 2 attested):** Download `janus-aot-macos-arm64`, `janus-aot-linux-x86_64`, `janus-aot-windows-x86_64.exe`, `janus-aot_1.6.0_amd64.deb`, `janus-aot-1.6.0-1.x86_64.rpm`, and PEP 517 `.whl` from [GitHub Releases](https://github.com/NellInc/janus-aot/releases/tag/v1.6.0).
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

## What Ships in `v1.5.0`

| Area | Capabilities |
| :--- | :--- |
| **33 CPU ISAs + PLC IL** | `x86_64`, `x86_32`, `x86_16`, `arm64`, `arm32` (Thumb-2), `riscv64`, `ppc_be`, `ppc_le`, `mips_be`, `mips_le`, `sparc`, `sparc64`, `s390x`, `alpha_le`, `ia64`, `parisc`, `sh4`, `m68k`, `m6809`, `vax`, `pdp11`, `z80`, `sm83`, `mos6502`, `mcs51`, `tms320`, `mil1750a`, `xtensa`, `avr`, `pic18`, `tricore`, `msp430`, `pi32v2` (Zhuhai JieLi), and `plc_iec61131`. |
| **56 Format Families** | Windows PE32/PE32+, Win9x LE, OS/2 LX, Win16 NE, DOS `.SYS`, Mach-O Universal/Thin, ELF32/ELF64, PDP-11/VAX/SunOS/Plan 9/i386 `a.out`, ECOFF, AIX XCOFF, Classic Mac `DRVR`/`PEF`, Amiga Hunk, Atari ST `.PRG`, Game Boy `.gb`, JieLi `.fwsc`, OpenBMC FIT, Broadcom `.hcd`, Intel HEX, Motorola S-Record, and headerless EPROM raw-flash auto-discovery. |
| **Zero-Toolchain Direct-WASM** | `wasm_direct_emit.py` (`--backend direct-wasm`) compiles lifted hardened C directly into Wasm 1.0 binaries with zero external compiler (CLI and Pyodide browser). 1975 PDP-11 compiles and verifies live in **426.9 ms** (`8,012 B` / `1,879 B` gzip, `0` imports). |
| **Pass (e)/(f)/(g) + SIMD128** | Multi-ISA dead-flag elimination (6 ISAs), block-local regcache (8 ISAs), single-block tail-call self-loop lowering + loop-header register hoisting, fused `--harden` gates, and optional `--wasm-simd128` (**3.02x to 14.65x speedup** across `x86_64` (`10.48x`), `arm64` (`3.02x`), `mips_be` (`14.65x`), and `ppc_be` (`3.93x`) on a 600K-round ARX loop under full `--harden`). |
| **Full POSIX/TLS & WASI** | 16-file in-memory VFS, `arch_prctl` FS/GS TLS, `stat`/`statx`/`getdents64`/`mkdir`/`unlink`/`rename`/`dup`/`fcntl`/`readlink`/`getrandom`/`nanosleep`/`gettimeofday`/`futex`, WASI Preview 1 host preopen FS, WASI Preview 2 `.wit`, and x86-64 SSSE3 `psadbw`/`pmaddubsw` (unmodified upstream `zlib/adler32.c` verified bit-exact). |
| **Universal `--harden`** | Five deterministic fail-closed traps across 10 fault classes (`-11` canary/shadow-stack, `-12` bounds/overflow, `-13` forward-edge CFI, `-14` MMIO/DMA aperture, `-15` loop fuel/recursion). Binaryen `-tnh` trap elision is strictly banned. Verified across all 33 ISAs under Clang ASan+UBSan and adversarial red-team tests. |
| **14-ISA Lockstep Oracle & Fuzzing** | Randomized ALU/flag/boundary differential oracle across 14 Tier-1 ISAs (`11,700` instructions, `0` mismatches + 1-bit defect mutation proof), plus Hypothesis property fuzzing across all 56 parsers. |

---

## Use in GitHub Actions

```yaml
- uses: NellInc/janus-aot-action@v1.5.0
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
