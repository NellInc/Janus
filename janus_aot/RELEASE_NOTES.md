# JANUS-AOT Release Notes (v0.35.0)

Clean-room Apache-2.0 universal ahead-of-time (AOT) binary lifter, hardener, and cross-OS recompiler. 100% independent of Apple Rosetta 2 (`JANUS_NO_ROSETTA=1`).

## v0.35.0 Highlights (Live Browser Win64 `.exe` C Compiler WASM + Dynamic Linux ELF & macOS Universal Mach-O Crypto Proofs + Compiled Paper PDF)

- **Unmodified Windows PE32+ C Compiler Live in Zero-Import Browser WebAssembly (`win64_tcc_upstream.wasm`, 2.63 MB, 0 host imports):**
  - Lifts all 30,841 x86-64 instructions (`9,781` basic blocks, `0` unsup) of unmodified GNU Savannah `i386-win32-tcc.exe` (`155,136 B`), hardens with `--harden`, adds freestanding 128-bit compiler-rt helpers and real guest `_setjmp`/`longjmp` error unwinding, and compiles via LLVM 23 (`--target=wasm32-unknown-unknown -Os -mtail-call -ffreestanding -nostdlib`) to a zero-import WebAssembly module.
  - Featured as Tab 1 on `https://janusrecomp.org/#live-wasm`: visitors edit C source in the browser, compile it live with the lifted Windows `.exe` into a real `\x7fELF` i386 `.o` object, inspect exported ELF32 symbols, test syntax errors and all 5 `--harden` traps (`-11..-15`), and click one button to lift the freshly compiled `.o` back to C99 inside `#drop-lifter`.
- **Unmodified Dynamically Linked Linux ELFs (`x86_64` & `aarch64` `libc.musl` `.got`/`.plt`):**
  - Upgraded `formats.py` `_load_elf` to parse `SHT_DYNSYM`, `DT_NEEDED`, `SHT_RELA` (`GLOB_DAT`/`JUMP_SLOT`), and `R_X86_64_COPY` relocations into automatic GOT import slots.
  - Verified on pinned official Alpine Linux v3.25 dynamic `tini-0.19.0-r3.apk` on BOTH `x86_64` (`23,576 B`, `37` imports, `1,399` insns, `0` unsup) and `aarch64` (`68,536 B`, `45` imports, `1,784` insns, `0` unsup): exact `tini version 0.19.0` output, invalid-flag negative controls, and executable `.rodata` mutation controls in public CI (`test_upstream_dynamic_elf_and_macho_exec.py`).
- **Unmodified macOS Universal Fat Mach-O Cryptographic Verification (`jedisct1/minisign` 2.0.0):**
  - Upgraded `formats.py` `_load_macho` (`LC_MAIN`, `LC_DYSYMTAB` indirect symbol table, `__got`/`__la_symbol_ptr`, `LC_LOAD_DYLIB`) and `lift_x64.py` (PIC RIP-relative 32-bit switch jump-table recovery, straight-line 128-insn block splitting for fast unrolled crypto compilation, plus 20+ SSE4.1/SSSE3/shift ops including `shld`/`shrd`/`pshufb`/`palignr`/`pblendw`/`pblendvb`/`pmuldq`/`pmullw`/`packuswb`/`pcmpgtq`/`ptest`/`movmskpd`).
  - Lifts all `32,818` x86-64 instructions (`1,812` blocks, `0` unsup, `54` `/usr/lib/libSystem.B.dylib` imports) of unmodified macOS `minisign` 2.0.0 (`402,592 B`) and executes portably on BOTH Apple Silicon macOS and Linux `ubuntu-latest` CI with zero Rosetta: exact `minisign 2.0.0` on `-v`, full Ed25519 + BLAKE2b signature verification (`Signature and comment signature verified`, `317` `libSystem` calls, `18,161` executed blocks, `0` faults), 1-bit tampered-message rejection (`Signature verification failed`), and executable image mutation control.
- **Compiled Technical Paper PDF & arXiv Source Bundle:**
  - Compiled `paper/janus_paper.tex` (`v0.35.0`) via Tectonic into `docs/assets/janus_paper_v0.35.0.pdf` (linked directly on `janusrecomp.org/paper.html` and attached to GitHub Release `v0.35.0`) plus clean arXiv source tarball.

## v0.34.0 Highlights (Unmodified Upstream Linux & Windows PE32+ Binaries + All 32 CPU ISAs Live in Browser)

- **Unmodified Upstream Windows PE32+ `x86_64` Executable (`i386-win32-tcc.exe`, 155 KB, 30,841 insns, 0 unsup):** Downloads pinned GNU Savannah `tcc-0.9.27-win64-bin.zip`, verifies exact archive and PE32+ SHA-256, lifts strictly with `0` unsupported instructions (adding x87 FPU stack, `fs:`/`gs:` TEB/PEB segmentation, `loop`/`loopne`, `movsd` string disambiguation, PE `.data`/`.rdata`/`.CRT`/`.tls` callback seeding, and extended 256-entry switch-table recovery), hardens idempotently with `--harden`, and executes via a clean-room Win32 `KERNEL32.dll` + `msvcrt.dll` IAT bridge with real `_initterm` CRT invocation:
  - Positive proof 1: `i386-win32-tcc.exe -v` outputs exact `tcc version 0.9.27 (i386 Windows)` (exit 0, harden 0, 0 faults).
  - Positive proof 2: `i386-win32-tcc.exe -c hello.c -o hello.o` compiles real C source code into a real 576-byte ELF32 i386 object file (`\x7fELF`), which JANUS parses back (`add_nums` + `main` exported) and strictly lifts (`22` insns, `0` unsup).
  - Negative control (`--bogus-flag-xyz` -> exit 1 + `invalid option` on stderr) and executable `.rdata` mutation control verified in public CI (`test_upstream_win32_pe_exec.py`).
- **Unmodified Upstream Alpine Linux v3.25 Static ELFs (ARM64 + x86-64 + 1.1 MB `busybox.static`):**
  - `klibc-static` `aarch64` `gzip.static` (`ET_EXEC`, 68,864 B, 5,240 insns, 0 unsup): real RFC 1952 DEFLATE inflation + `-ENOENT`, CRC-32 corruption, and mutation controls, plus live zero-import browser WebAssembly (`alpine_gzip_upstream.wasm`).
  - `tini-static` `aarch64` & `x86_64` (MIT, musl static-PIE `ET_DYN`, 12,302 & 9,634 insns, 0 unsup): full `arch_prctl(ARCH_SET_FS)` TLS, `DT_RELR`, `auxv`, `set_tid_address`, `writev`, `exit_group`, invalid-flag negative controls, and executable `.rodata` mutation controls in public CI.
  - 1.1 MB `aarch64` `busybox.static` (64,312 basic blocks, 219,777 ARM64 instructions, 0 unsupported after adding 9 ARM64 SIMD/FP ops): executes unmodified `busybox sha256sum` (exact SHA-256 match) and `busybox wc` with 0 memory faults.
- **All 32 CPU ISAs Live in Browser (`janusrecomp.org/#drop-lifter`):**
  - Pure-Python `janus_aot` runs client-side in Pyodide WebAssembly (624 KB bundle, zero server, binaries never leave the browser) lifting 25 pure-Python ISAs instantaneously, and lazily loads `@alexaltea/capstone-js@5.0.9` WASM bridged via `janus_aot._browser_capstone_shim` to lift all 7 remaining Capstone ISAs (`x86_64`, `x86_32`, `x86_16`, `arm32`, `mips_le`, `mips_be`, `s390x`) live to `--harden` C99.
  - Includes one-click browser samples for Linux `x86_64` ELF, Windows `x86_64` PE32+ `.sys`, ARM64 ELF, RISC-V 64 ELF, 1975 PDP-11 `a.out`, Intel HEX AVR, and Motorola SREC.

## Headline Capabilities

- **32 CPU ISAs (+ IEC 61131-3 PLC Instruction List):** x86-16, x86-32, x86-64, ARM32 (Thumb-2), ARM64 (AArch64), MIPS32 LE/BE, PowerPC LE/BE, DEC Alpha AXP, Intel Itanium IA-64, Motorola 68k, Motorola 6809, RISC-V 64, MOS 6502, SPARC V8, UltraSPARC V9, DEC PDP-11, Zilog Z80, IBM z/Architecture (`s390x`), DEC VAX-11/780, Sharp SM83 (Game Boy), HP PA-RISC 1.1, Hitachi/Renesas SuperH SH-4, Intel 8051/MCS-51, TI TMS320 DSP, MIL-STD-1750A, Tensilica Xtensa LX6/LX7, Atmel AVR, Microchip PIC18, Infineon TriCore, and TI MSP430.
- **56 Binary Format Families:** Spanning 1973 DEC RT-11/RSX-11M and 1974 CP/M-80 `.COM` through PE32/PE32+/LE/LX/NE, Classic Mac `DRVR`/`PEF`, Mach-O thin/fat, ELF32/ELF64, HP-UX `SOM`, TI `COFF`, IBM `GOFF`/`XCOFF`, Broadcom `.hcd` PatchRAM, Intel `.sfi`, Nordic nRF52 BLE, legacy 32-bit iOS `IOS_ARMV7_MACHO`, Espressif `ESP32_BIN`, `PLC_IEC61131`, Aspeed `OPENBMC_FIT`, `INTEL_HEX`, and `MOTOROLA_SREC`.
- **144 Output Targets & 94 Built-in Showcase Drivers:** Windows (Win3.1 through Win11 x64/ARM64 + BTHPORT), macOS/iOS/iPadOS/Classic Mac/NeXTSTEP, Linux/BlueZ, Android 1.0 through 16+ (17 targets, 21 release profiles), Audio VST2/VST3/AU/AUv3/CLAP, Industrial RTOS/Medical/Defense/SAR/Wireless MCUs/Pre-Boot UEFI/OpenBMC, Unix/Big Iron/Retro/Micro, and zero-import `wasm32`.
- **Universal `--harden` Auto-Hardening Pass:** Idempotently injects stack canary framing (`-11`), checked buffer bounds (`-12`), strict basic-block CFI target allowlists (`-13`), MMIO/DMA bounds and wraparound checks (`-14`), and execution-budget loop tripwires (`-15`) across all 32 CPU ISAs.
- **`--raw-flash` Bare-Metal Auto-Discovery:** Parses Intel HEX and Motorola S-Record streams with strict checksum/record-count validation and heuristically discovers ISA, endianness, load base, and entry point for headerless EPROM `.bin` dumps across 10 bare-metal MCU/microcomputer ISAs.

## Passes 25 to 28 Highlights (Depth, Real-OS Validation, Security & Productization)

- **Pass 25 (Wild-Binary Stress-Testing & Gap Closure):**
  - 13/13 real LLVM-23.1.7 `-O2` target backends (`x86_32`, `x86_64`, `arm64`, `arm32`, `riscv64`, `mips_le`, `mips_be`, `ppc_be`, `sparc`, `sparc64`, `s390x`, `avr`, `msp430`) compiled unseen multi-function C workloads, lifted strictly with `0` unsupported instructions, hardened with `--harden`, and executed bit-exact against native Apple Silicon ARM64 C ground truth.
  - Real production firmware from Homebrew QEMU lifted cleanly: `qemu_vga.ndrv` (`100.0%`, `0` unsup), `vgabios-stdvga.bin` (`100.0%`, `1,060/1,060`), `pxe-ne2k_pci.rom` (`99.56%`), `s390-ccw.img` (`99.80%`, `15,731` lifted instructions), `openbios-ppc` (`98.94%`), and `hppa-firmware.img` (`84.37%`, `1,425` lifted instructions).
- **Pass 26 (Live Upstream TianoCore EDK2 UEFI Boots & 6-OS Package Validation):**
  - Booted real unmodified upstream TianoCore EDK2 UEFI firmware on both x86-64 (`edk2-x86_64-code.fd`) and ARM64 (`edk2-aarch64-code.fd`) inside headless QEMU TCG, executing `--harden`-hardened 1975 Unix V7 PDP-11 and 1977 Apple II MOS 6502 drivers live with exact serial sentinels, absent-card negative controls, and a live EDK2 mutation control.
  - Validated target-ready install bundles across Linux DKMS, Windows `.inf`, FreeBSD `bsd.kmod.mk`, Solaris DDI, Android Kleaf/Soong/VINTF, macOS DriverKit `.dext`, and live extracted `node run_node.mjs` WebAssembly bundles.
- **Pass 27 (56-Parser Security Fuzzer & Deployable Host Interposer Proxies):**
  - Fuzzed all 56 binary format parsers across truncation, integer-overflow, bit-flip, huge-count, and blank/corrupted flash mutations with fail-closed `safe_load_driver_bytes` protection and a crash-detection mutation control.
  - Added runnable host-side TCP security proxies (`janus-aot proxy`) across 5 protocols (`bt_hci`, `dicom_hl7_medical`, `scada_modbus`, `usb_hid`, `printer_ps_pcl`) with live loopback end-to-end verification and JSONL security audit logging.
- **Pass 28 (Standalone Packaging & Web UI Upgrades):**
  - Added standalone `pyproject.toml` packaging (`janus-aot` console script), Web UI Raw-Flash Auto-Discovery Inspector (`/api/inspect_raw_flash`), and `--harden` Guard Diff & Telemetry panel directly inside `converter_app.py`.

## Evidence Boundaries

- Lifted execution, differential certification, live EDK2/OVMF UEFI boots, and protocol interposer tests verify clean-room software behavior; they do not substitute for target-OS vendor code-signing/entitlements, physical silicon qualification, OEM Secure Boot signing keys on locked flash, or regulatory safety certification (`FDA`, `IEC 62304`, `IEC 61508`, `ISO 26262`, `EN 50128/50129`, `DO-178C`, `FCC/CE/ETSI`).
