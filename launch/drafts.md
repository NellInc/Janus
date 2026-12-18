# JANUS v1.0.0 Launch Announcement Drafts (PRE-LAUNCH STAGED ONLY)

> HOLD: Do NOT post any message below until Eleanor 'Nell' Watson explicitly authorizes Go-Live after cold-cache verification and final `v1.0.0` tagging.

## 1. Show HN Draft

**Title:** Show HN: JANUS-AOT: Clean-room ahead-of-time binary recompilation across 33 CPU ISAs (1973 to 2026+)

**Body:**
JANUS-AOT is an Apache-2.0 ahead-of-time binary recompilation engine that lifts unmodified binaries across 33 CPU architectures (from 1973 DEC PDP-11, 6502, Z80, and M68k through x86-64, ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2) plus IEC 61131-3 PLC IL into readable, hardened C11, then compiles via standard toolchains into W^X-clean native executables, kernel modules, or zero-import WebAssembly.

Live interactive playground (139 demos / 141 zero-import `.wasm` modules, each with live WebCrypto SHA-256 verification and downloadable `.wasm` artifacts): https://janusrecomp.org
Source (engine): https://github.com/NellInc/janus-aot
Source (playground, paper, and in-place Windows shims): https://github.com/NellInc/Janus

What is verified right now:
- 24 unmodified upstream Windows, macOS, and Linux binaries across 13 CPU ISAs (including Alpine `libsqlite3` at 299K x86-64 / 312K ARM64 insns, `libzstd 1.6`, `libpng16`, `libjq 1.8`, `liblua 5.4`, GNU `bc`, Win64 x64/ARM64 `minisign.exe`, `i386-win32-tcc.exe`, and 11-ISA `libz.so`).
- Universal `--harden` pass enforcing 10 fault classes across 5 deterministic traps (`-11` canary/shadow-stack, `-12` bounds/overflow, `-13` forward-edge CFI, `-14` MMIO/DMA windows, `-15` loop fuel), verified across all 33 CPU ISAs under Clang ASan+UBSan with Binaryen `--traps-never-happen` explicitly banned.
- Real playable open-source console/retro homebrew and demos (`doomgeneric` Freedoom, 1993 Second Reality, Farbrausch OpenKTG+V2, PS5/4/3/2/1, Switch/N64/SNES/NES/GBA/Game Boy/Neo Geo, and Windows DirectX 9/10/11/12 bridged to WebGL2), zero proprietary BIOS/ROM bytes.
- Explicit boundaries: arbitrary commercial AAA GUI apps, packed/self-modifying binaries, OEM-fused flash signing, and regulated clinical/aviation certification remain strictly out of scope.

Happy to answer technical questions on lifter architecture, `--harden` containment, or the proof bar.

## 2. Lobste.rs Draft

**Tags:** `compilers`, `security`, `webassembly`, `historical`

**Summary:**
Clean-room Apache-2.0 ahead-of-time binary-to-C lifter covering 33 CPU ISAs, 56 fuzzed format parsers, and 144 output targets, paired with a universal 5-guard (`-11..-15`) `--harden` pass, Clang `-Oz -flto=full` + Binaryen `-Oz --converge` WASM pipeline (banning `-tnh`), and 139 live zero-import browser WebAssembly proofs at https://janusrecomp.org. Every evaluation suite enforces a conjunctive proof bar (positive execution + absent-hardware negative control + executable mutation sensitivity).

## 3. Reddit (`r/programming`, `r/compsci`, `r/emulation`) Draft

We have been building **JANUS-AOT**, an open-source (Apache-2.0) ahead-of-time binary recompiler spanning 33 CPU architectures from 1973 DEC PDP-11 through ARM64, RISC-V 64, IBM s390x, and Zhuhai JieLi Pi32v2. Instead of JIT emulation or opaque runtime translation, JANUS lifts unmodified machine code into readable, auditable C11 with universal `--harden` guards (canary/shadow-stack, bounds, CFI, MMIO allowlists, loop fuel) and compiles to W^X-clean native code or zero-import WebAssembly.

You can test 139 live zero-import WebAssembly demos (including 24 unmodified upstream Win/Mac/Linux libraries and executables, DirectX 9/10/11/12 to WebGL2, Freedoom, 1993 Second Reality, and retro/modern console homebrew using strictly open-source software and zero proprietary BIOS/ROMs) directly in your browser at https://janusrecomp.org.

## 4. Short Social Draft (X / Mastodon / Bluesky)

JANUS-AOT v1.0: clean-room Apache-2.0 AOT binary recompilation across 33 CPU ISAs (1973 PDP-11 to ARM64/RV64/s390x/Pi32v2), 56 binary formats, universal `--harden` containment, and 139 live zero-import browser WebAssembly demos with live SHA-256 verification.
Live: https://janusrecomp.org
Code: https://github.com/NellInc/janus-aot
