# JANUS v1.0.0 Launch Announcement Drafts (READY TO PUBLISH)

> All v1.0.0 links, sizes, and benchmark numbers below are verified live on `https://janusrecomp.org`, `https://github.com/NellInc/janus-aot/releases/tag/v1.0.0`, and `https://github.com/NellInc/Janus/releases/tag/v1.0.0`.

## 1. Show HN Draft

**Title:** Show HN: JANUS-AOT v1.0: Clean-room ahead-of-time binary recompilation across 33 CPU ISAs (1973 to 2026+)

**Body:**
JANUS-AOT v1.0.0 is an Apache-2.0 ahead-of-time binary recompilation engine that lifts unmodified binaries across 33 CPU architectures (from 1973 DEC PDP-11, 6502, Z80, and M68k through x86-64, ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2) plus IEC 61131-3 PLC IL into readable, hardened C11, then compiles via standard toolchains into W^X-clean native executables, kernel modules, or zero-import WebAssembly.

Live interactive playground (139 demos / 141 zero-import `.wasm` modules totaling 44.79 MB raw, 92.1% permissive upstream, each with live browser WebCrypto SHA-256 verification and downloadable `.wasm` artifacts): https://janusrecomp.org
Source & v1.0.0 release (engine, 3-OS standalone binaries, wheel, SBOMs, multi-arch GHCR): https://github.com/NellInc/janus-aot/releases/tag/v1.0.0
Source (playground, v1.0.0 paper PDF, AE pack, and Windows shims): https://github.com/NellInc/Janus/releases/tag/v1.0.0

What is verified right now:
- 24 unmodified upstream Windows, macOS, and Linux binaries across 13 CPU ISAs (including Alpine ARM64 `libsqlite3.so.3.54.1` at 312K insns in a 4.68 MB zero-import WASM, `libzstd 1.6` in 2.45 MB, `libpng16` in 0.67 MB, `libjq 1.8` in 1.04 MB, `liblua 5.4`, GNU `bc`, Win64 x64/ARM64 `minisign.exe`, `i386-win32-tcc.exe`, and 11-ISA `libz.so`).
- Universal `--harden` pass enforcing 10 fault classes across 5 deterministic traps (`-11` canary/shadow-stack, `-12` bounds/overflow, `-13` forward-edge CFI, `-14` MMIO/DMA windows, `-15` loop fuel), verified across all 33 CPU ISAs under Clang ASan+UBSan with Binaryen `--traps-never-happen` (`-tnh`) strictly prohibited.
- Real playable open-source console/retro homebrew and demos (`doomgeneric` Freedoom in 1.33 MB running at 143.4 tics/s, 1993 Second Reality, Farbrausch OpenKTG+V2, PS5/4/3/2/1, Switch/N64/SNES/NES/GBA/Game Boy/Neo Geo, and Windows DirectX 9/10/11/12 bridged to WebGL2), zero proprietary BIOS/ROM bytes.
- Install in one command: `brew install nellinc/tap/janus-aot` or `docker run --rm ghcr.io/nellinc/janus-aot:1.0.0 test-run unix_v7_pdp11_aout`.
- Explicit boundaries: arbitrary commercial AAA GUI apps, packed/self-modifying binaries, OEM-fused flash signing, and regulated clinical/aviation certification remain strictly out of scope.

Happy to answer technical questions on lifter architecture, `--harden` containment, or the proof bar.

## 2. Lobste.rs Draft

**Tags:** `compilers`, `security`, `webassembly`, `historical`

**Summary:**
JANUS-AOT v1.0.0: clean-room Apache-2.0 ahead-of-time binary-to-C lifter covering 33 CPU ISAs, 56 fuzzed format parsers, and 144 output targets, paired with a universal 5-guard (`-11..-15`) `--harden` pass, Clang `-Oz` + RLE-0 LZSS + safe Binaryen `-Oz` WASM pipeline (banning `-tnh`), and 139 live zero-import browser WebAssembly proofs (44.79 MB raw across 141 `.wasm` modules, 92.1% upstream, SQLite 3.54.1 in 4.68 MB, Freedoom at 143.4 tics/s) at https://janusrecomp.org. Every evaluation suite enforces a conjunctive proof bar (positive execution + absent-hardware negative control + executable mutation sensitivity).

## 3. Reddit (`r/programming`, `r/compsci`, `r/emulation`) Draft

We just released **JANUS-AOT v1.0.0**, an open-source (Apache-2.0) ahead-of-time binary recompiler spanning 33 CPU architectures from 1973 DEC PDP-11 through ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2. Instead of JIT emulation or opaque runtime translation, JANUS lifts unmodified machine code into readable, auditable C11 with universal `--harden` guards (canary/shadow-stack, bounds, CFI, MMIO allowlists, loop fuel) and compiles to W^X-clean native code or zero-import WebAssembly.

You can test 139 live zero-import WebAssembly demos (44.79 MB total across 141 `.wasm` modules, 92.1% permissive upstream, including 4.68 MB Alpine ARM64 SQLite 3.54.1, DirectX 9/10/11/12 to WebGL2, 143 Hz Freedoom, 1993 Second Reality, and retro/modern console homebrew using zero proprietary BIOS/ROMs) directly in your browser at https://janusrecomp.org, or install locally via `brew install nellinc/tap/janus-aot` or `docker run --rm ghcr.io/nellinc/janus-aot:1.0.0 test-run unix_v7_pdp11_aout`.

## 4. Short Social Draft (X / Mastodon / Bluesky)

JANUS-AOT v1.0.0 is out: clean-room Apache-2.0 AOT binary recompilation across 33 CPU ISAs (1973 PDP-11 to ARM64/RV64/s390x/Pi32v2), 56 binary formats, universal `--harden` containment (zero `-tnh`), and 139 live zero-import browser WASM demos (44.79 MB total, 4.68 MB SQLite 3.54.1, 143 Hz Freedoom, 92.1% upstream) with live WebCrypto SHA-256 verification.
Live: https://janusrecomp.org
Release: https://github.com/NellInc/janus-aot/releases/tag/v1.0.0
