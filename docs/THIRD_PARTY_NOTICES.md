# Third-Party Notices & Attributions

JANUS and `JANUS-AOT` are clean-room Apache-2.0 software by Nell Watson.

The live zero-import WebAssembly demos hosted on `janusrecomp.org` (under `docs/assets/wasm/`) and the reproducible benchmark modules in `janus_aot` incorporate or recompile third-party open-source, public-domain, and Creative Commons software listed below. No proprietary SDK headers (including the Steinberg VST2 SDK) and no closed-source freeware game binaries (such as the original `.kkrieger` `pno0001.exe`) are bundled or redistributed.

---

## 1. Farbrausch OpenKTG & V2 Synthesizer (`x64_farbrausch_ktg_v2.wasm`)

- **OpenKTG (`ktg/gentexture.cpp`)**: Written 2007 by Fabian "ryg" Giesen (`farbrausch/fr_public`, commit `8c8f82c2ae01133370e649bbc05916e7aceecadd`).
  - **License:** Public Domain ("I hereby place this code in the public domain.").
- **Farbrausch V2 Synthesizer (`v2/synth_core.cpp`, `v2/v2mplayer.cpp`)**: Written 2000-2008 by Tammo "kb" Hinrichs (`farbrausch/fr_public`).
  - **License:** Public Domain (`v2/LICENSE.txt`: "I hereby place this code (as contained in this directory and the subdirectories 'bin', 'conv2m', 'in_v2m', 'libv2', 'tinyplayer' and 'tool') in the public domain.").
- **V2M Test Modules (`pzero_new.v2m`, `v2_zeitmaschine_new.v2m`)**: Copyright (c) Leonard Ritter (`farbrausch/fr_public/v2/v2m`).
  - **License:** Creative Commons Attribution 3.0 Unported (CC BY 3.0), https://creativecommons.org/licenses/by/3.0/

---

## 2. Future Crew *Second Reality* (`x64_second_reality_1993.wasm`)

- **Source & 1993 Data Assets:** Future Crew (1993), released by Mika "Trug" Tuomi (`mtuomi/SecondReality`) and ported to modern C++ by `XorJS/SecondRealityPlusPlus` (commit `4079ed0b07bdbc8728b01f29b1e36f21ca3e3e0c`).
- **License:** The Unlicense (Public Domain dedication). Visual engines only (no third-party `.s3m` music samples embedded).

---

## 3. Paul Kellett `mdaJX10` Analog Synthesizer (`x64_mda_jx10_vst2.wasm`)

- **Source:** `elk-audio/mda-vst2` (commit `8ea6ef97946a617d73e48d245777e57fb984357f`), compiled against a clean-room 60-line C++ interface stub with zero Steinberg VST2 SDK headers or code.
- **License:** MIT License

```text
MIT License

Copyright (c) 2008 Paul Kellett
Copyright (c) 2019 Elk Audio OS

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 4. Upstream Third-Party Binaries in Live Browser WASM Demos

| WASM Artifact | Upstream Project & Version | License |
| :--- | :--- | :--- |
| `win64_tcc_upstream.wasm` | Tiny C Compiler (`tcc 0.9.27`, Fabrice Bellard et al.) | LGPL-2.1-or-later |
| `macos_minisign_upstream.wasm` | `jedisct1/minisign 2.0.0` (Frank Denis) | ISC License |
| `alpine_zstd16_upstream.wasm` | Zstandard `libzstd 1.6.0` (Meta Platforms, Inc. / Yann Collet) | BSD-3-Clause / GPL-2.0 dual |
| `alpine_libpng16_upstream.wasm` | `libpng 1.6.59` (Glenn Randers-Pehrson et al., Alpine `libpng-1.6.59-r0`) + freestanding `madler/zlib 1.3.1` | libpng License + zlib License |
| `x64_doomgeneric_freedoom.wasm` + `freedoom_e1m1.wad.gz` | `ozkl/doomgeneric` (id Software / ozkl) + Freedoom Phase 1 v0.13.0 E1M1 IWAD (`freedoom/freedoom`) | GNU GPL-2.0 (engine) + BSD-3-Clause (Freedoom IWAD) |
| `alpine_lua54_upstream.wasm` | Lua `5.4.9` (Copyright (c) 1994-2025 Lua.org, PUC-Rio) | MIT License |
| `alpine_jq18_upstream.wasm` | `jq 1.8.2` (Copyright (c) Stephen Dolan et al.) | MIT License |
| `alpine_sqlite3_upstream.wasm` | SQLite `3.54.1` (Hipp, Wyrick & Company, Inc.) | Public Domain |
| `alpine_riscv64_libz_upstream.wasm` / `alpine_s390x_libz_upstream.wasm` | `zlib` (Jean-loup Gailly and Mark Adler) | zlib License |
| `alpine_gzip_upstream.wasm` | GNU `gzip` (Alpine `gzip.static`) | GPL-3.0-or-later |
| `m68k_neogeo_skylance.wasm` + `skylance_gfx.bin.gz` | *Sky Lance* (`779-p1.p1`, `779-s1.s1`, `779-c1.c1`, `779-c2.c2`) and *EagleBIOS* (`sp-s2.sp1`, `000-lo.lo`) from `eaglesoftware777/neogeosdk` v1.7.7 (Copyright (c) 2021 eaglesoftware777) | MIT License |
| `sm83_tobu_tobu_girl.wasm` | *Tobu Tobu Girl* (`tobu.gb`, Simon Larsen / Tangram Games, `SimonLarsen/tobutobugirl`) | MIT License (code) + CC BY 4.0 (art/audio assets) |
| `arm32_gba_arkanoid.wasm` | *@rkanoid MODERN* (`@rkanoid MODERN - RECOMPILED.gba`, `benoror/gbadev`, zero Nintendo GBA BIOS) | MIT License |
| `mips_ps2_cubes_3d.wasm` | PlayStation 2 3D Cubes demo (`cubes_demo.elf`, Guilherme Lampert, `glampert/ps2-homebrew`, zero Sony PS2 BIOS) | MIT License |
| `ppc64_ps3_rsxkit_3d.wasm` | PlayStation 3 RSX 3D demo (`librsxkit.a` v0.1.0 + `examples/rsxkit-demo/main.c`, `ricowp81/rsxkit`, zero Sony PS3 firmware) | MIT License |
| `x86_64_ps4_orbis_gnm_3d.wasm` | PlayStation 4 Orbis OS (`x86_64-scei-ps4`) 3D Prism demo linking unmodified clean-room `PS4-OpenGNM/opengnm` (`commandbuffer.c`, `drawcommandbuffer.c`, `dataformat.c`, `error.c`, `helpers.c`, `pm4/types.c`, `pm4/error.c`, `pm4/decoder.c`; zero Sony firmware or captured init sequences) | MIT License |
| `x86_64_ps5_prospero_rdna2_3d.wasm` | PlayStation 5 Prospero interactive 3D + RDNA 2 binary shader + 48 kHz AudioOut homebrew demo (unmodified `interactive_homebrew_demo.elf`, Badr Kanjaa, `badrrx/ProsperoCore`, zero Sony PS5 firmware/keys) | MIT License |
| `win64_directx_9_10_11_12.wasm` | Clean-room DirectX 9/10/11/12 3D Citadel PE32+ demo compiled against MinGW-w64 public-domain / ZPL-2.1 headers | Apache-2.0 |
| `agc_1966_apollo_dsky.wasm` | NASA Apollo 11 Lunar Module Flight Software `Luminary099.bin` (1969, MIT Instrumentation Laboratory / NASA, assembled via `yaYUL` from `virtualagc/virtualagc`, 73,728 bytes / 36,864 words, SHA-256 `1f5326e0...`) running on a clean-room Apache-2.0 Block II AGC core | Public Domain (NASA / US Government Work, Mark 1.0) |
| `atari2600_tia_beam_racing.wasm` | Atari 2600 *Tetris 26* (`tetris26.bin`, 2,048 bytes, `udibr/tetris26`, SHA-256 `3626726a...`) lifted strictly via `lift_6502_driver` | MIT License |
| `x86_reelmagic_dxr3_mpeg2.wasm` | `phoboslab/pl_mpeg` (`pl_mpeg.h`, Dominic Szablewski, SHA-256 `3a8cb30c...`) compiled to x86-32 ELF & lifted strictly via `lift_x86_driver`, decoding NASA July 20, 1969 Apollo 11 Lunar Module Eagle / Moonwalk MPEG-1 footage (`apollo11_eagle_nasa.m1v`, SHA-256 `7cf6e04e...`) | MIT License (`pl_mpeg`) + Public Domain (NASA footage) |
| `m6502_c64_vic2_sid_6581_8580.wasm` | Commodore 64 *Space Invaders* (`invaders.prg`, 8,993 bytes, `dexmac221/C64AIToolChain`, SHA-256 `2b94d7ab...`, zero Commodore KERNAL/BASIC/CharROM bytes) lifted strictly via `lift_6502_driver` | MIT License |
| `x64_physx_rigidbody_3d.wasm` | Unmodified upstream NVIDIA PhysX 5.x (`NVIDIA-Omniverse/PhysX` commit `f87feb8a`, `physx/` component, 9 C++ rigid-body narrow-phase & PGS solver files: `GuContactBoxBox.cpp`, `GuContactPlaneBox.cpp`, `GuContactSphereBox.cpp`, `GuContactSpherePlane.cpp`, `GuContactSphereSphere.cpp`, `DyRigidBodyToSolverBody.cpp`, `DyFrictionCorrelation.cpp`, `DyContactPrep.cpp`, `DySolverConstraints.cpp`) compiled to freestanding x86-64 ELF64 & lifted strictly via `lift_x64_driver` | Apache-2.0 (`physx/LICENSE.md`, reproduced below) |
| `x86_3dfx_voodoo_glide2x.wasm` | Clean-room x86-32 Pentium ELF32 3dfx Voodoo Glide 2.x Shiny FX Showcase (`grGlideInit`, `grTexFilterMode`, `grColorCombine`, `grAlphaBlendFunction`, `grFogMode`, `grDrawTriangle`, `grBufferSwap` via SST-1/SST-2 MMIO FIFO) lifted strictly via `lift_x86_driver` | Apache-2.0 |
| `arm64_switch_tegra_maxwell_3d.wasm` | `jserv/tinygl` (Fabrice Bellard's OpenGL 1.1 software rasterizer, 3D Gears) compiled to AArch64 ELF64 & lifted strictly via `lift_arm64_driver` | MIT License |
| `mips_n64_r4300i_rdp_3d.wasm` | `jserv/tinygl` (Fabrice Bellard's OpenGL 1.1 Z-buffered 3D engine, Floating Island Castle Courtyard) compiled to MIPS32 Big-Endian ELF & lifted strictly via `lift_mips_be_driver` | MIT License |
| `arm32_pocketstation_lcd.wasm` | Sony PocketStation *Tetris* (`tetris.bin`, 6,176 bytes, `Davermouse/tetris-pocketstation`, SHA-256 `f9d26506...`, zero Sony BIOS bytes) lifted strictly via `build_pocketstation_tetris_wasm` (`_discover_pks_arm32_blocks` and `_emit_arm32_insn_c`) | MIT License + 4.4BSD (NetBSD Tetris, reproduced below) |
| `x64_avx2_f16c_neural_sr_mfg.wasm` | `nothings/stb` `stb_image_resize.h` v0.97 (Sean Barrett & contributors, SHA-256 `6a0e75ad...`) compiled to x86-64 ELF64 & lifted strictly via `lift_x64_driver`, upscaling NASA Apollo 11 Lunar Module imagery | Public Domain / MIT dual-licensed + Public Domain (NASA footage) |
| `ppc_mac_6100_g3_g4_g5.wasm` | Clean-room PowerPC 32-bit Big-Endian 3D Starship Corridor Raycaster compiled to PPC32 BE ELF & lifted strictly via `lift_ppc_be_driver` (zero Apple ROM bytes) | Apache-2.0 |
| `s390x_ibm_sys360_2250_crt.wasm` | LINPACK partial-pivoting LU factorization (`dgefa`/`dgesl`, Jack Dongarra et al. algorithm, Q16.16 fixed-point C) compiled to IBM `s390x` Big-Endian ELF64 & lifted strictly via `lift_s390x_driver` | Public Domain (LINPACK algorithm) / Apache-2.0 |

---

## 5. Sony PocketStation *Tetris* (`arm32_pocketstation_lcd.wasm`)

- **Source & Binary:** `Davermouse/tetris-pocketstation` (`built/tetris.bin`, 6,176 bytes, SHA-256 `f9d265066d0cebea152fb08d6d83ce8880d66d8d21a39903ade60a85cc18fb4e`; zero Sony PocketStation Kernel ROM bytes). Lifted strictly via `build_pocketstation_tetris_wasm` using `_discover_pks_arm32_blocks` and `_emit_arm32_insn_c`.
- **Licenses:** MIT License (David Miles, 2024) and 4.4BSD License (Regents of the University of California, NetBSD `tetris.c`).

```text
MIT License

Copyright (c) 2024 David Miles

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

```text
Copyright (c) 1992, 1993
	The Regents of the University of California.  All rights reserved.

This code is derived from software contributed to Berkeley by
Chris Torek and Darren F. Provine.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. All advertising materials mentioning features or use of this software
   must display the following acknowledgement:
	This product includes software developed by the University of
	California, Berkeley and its contributors.
4. Neither the name of the University nor the names of its contributors
   may be used to endorse or promote products derived from this software
   without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
```

---

## 6. NVIDIA PhysX 5.x (`x64_physx_rigidbody_3d.wasm`)

- **Source:** Unmodified upstream `NVIDIA-Omniverse/PhysX` (`physx/` component, commit `f87feb8a733d81fe168e427656bdcc11be104187`, https://github.com/NVIDIA-Omniverse/PhysX). Compiles 9 unmodified upstream rigid-body narrow-phase contact and PGS iterative constraint solver translation units (`GuContactBoxBox.cpp`, `GuContactPlaneBox.cpp`, `GuContactSphereBox.cpp`, `GuContactSpherePlane.cpp`, `GuContactSphereSphere.cpp`, `DyRigidBodyToSolverBody.cpp`, `DyFrictionCorrelation.cpp`, `DyContactPrep.cpp`, `DySolverConstraints.cpp`) to a freestanding x86-64 ELF64 binary (12,381 instructions, 1,066 basic blocks, 0 unsupported) and lifts strictly via `lift_x64_driver`.
- **License:** Apache License, Version 2.0 (`physx/LICENSE.md`, full verbatim 11,432-byte text vendored in `janus_aot/fixtures_p66/physx/LICENSE.md`, https://www.apache.org/licenses/LICENSE-2.0). All 171 vendored `physx/` source and header files carry `SPDX-License-Identifier: Apache-2.0` (`Copyright (c) 2008-2026 NVIDIA CORPORATION & AFFILIATES`, preserving original `Copyright (c) 2001-2004 NovodeX AG` and `Copyright (c) 2004-2008 AGEIA Technologies, Inc.` notices). Upstream's repository root carries a separate BSD 3-Clause `LICENSE.md` for non-`physx/` components, while the `physx/` component itself is governed by Apache License 2.0 per upstream `README.md` and `physx/LICENSE.md`.

```text
Copyright (c) 2001-2004 NovodeX AG. All rights reserved.
Copyright (c) 2004-2008 AGEIA Technologies, Inc. All rights reserved.
Copyright (c) 2008-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

---

## 7. Trademarks & Licensing Notes

- **GNU GPL-2.0 source correspondence (`x64_doomgeneric_freedoom.wasm`):** Built directly from upstream `ozkl/doomgeneric` (commit `e257a09527062bfb986b6e5e0780839b6cbd5b71`, https://github.com/ozkl/doomgeneric) using the reproducible Apache-2.0 builder `janus_aot/wasm_demo_builders.py` (`janus-aot build-wasm-demo doomgeneric_freedoom`). Freedoom Phase 1 (`freedoom_e1m1.wad.gz`) is trimmed from official Freedoom v0.13.0 under its BSD-3-Clause license (zero proprietary id Software WAD data included).
- **Zero proprietary console BIOS or ROMs:** `m68k_neogeo_skylance.wasm` uses strictly MIT-licensed *EagleBIOS* (`sp-s2.sp1` and `000-lo.lo`) and MIT-licensed *Sky Lance* from `eaglesoftware777/neogeosdk`. `sm83_tobu_tobu_girl.wasm` lifts the MIT/CC-BY freeware ROM *Tobu Tobu Girl* directly with zero Nintendo boot-ROM bytes. `arm32_gba_arkanoid.wasm`, `mips_ps2_cubes_3d.wasm`, `ppc64_ps3_rsxkit_3d.wasm`, `x86_64_ps4_orbis_gnm_3d.wasm`, and `x86_64_ps5_prospero_rdna2_3d.wasm` lift strictly MIT-licensed open-source homebrew binaries (`benoror/gbadev`, `glampert/ps2-homebrew`, `ricowp81/rsxkit`, `PS4-OpenGNM/opengnm`, and `badrrx/ProsperoCore`) against clean-room hardware bridges with zero proprietary Nintendo or Sony BIOS, firmware, keys, or SDK bytes.
- **Trademarks:** "VST" is a registered trademark of Steinberg Media Technologies GmbH. "Roland" and "JX-10" are trademarks of Roland Corporation. "Doom" is a registered trademark of id Software / ZeniMax Media Inc. "Neo Geo" is a registered trademark of SNK Corporation. "Game Boy" and "Game Boy Advance" are registered trademarks of Nintendo Co., Ltd. "PlayStation" is a registered trademark of Sony Interactive Entertainment Inc. "DirectX" and "Windows" are registered trademarks of Microsoft Corporation. "NVIDIA", "CUDA", and "PhysX" are registered trademarks of NVIDIA Corporation. "3dfx", "Voodoo", and "Glide" are historical trademarks of 3dfx Interactive / NVIDIA Corporation. All references on this site are descriptive historical/ABI identifiers only; no endorsement or affiliation is implied.
