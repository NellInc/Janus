# Third-party notices and attributions

Start with the [component inventory](collection/Components.csv). It lists the origin, applicable notice paths and module digest for each of the 145 pre-existing builds. The [rebuild kit](collection/JANUS-Rebuild.zip) includes the source, compiler notices and recipes. Keep these notices with the corresponding software. The [selected viewer](source-edition/Selected.html) also displays individual credits and licence texts.

The separate [D145 SKALA kit](collection/JANUS-SKALA.zip) includes an original VNIIEM-3 game based on the 1968 Tartu instruction set, synthetic tape records, cabinet art, sound effects, player, build tools and checks under Apache-2.0. See LICENSE, NOTICE and the retained JANUS notices inside the kit. Historical sources are linked for context. No archival assets or plant software are included.

The [study supplement](collection/JANUS-Studies.zip) contains a second set of 137 original Apache-2.0 workloads, machine images, native results and host displays, plus 36 second implementations in assembly and the additional JANUS lift sources. Its NOTICE and LICENSE travel with the source. The system names describe reference techniques. The earlier historical builds are outside this supplement.

The [arcade supplement](collection/JANUS-Arcade.zip) includes 137 original Apache-2.0 programs and their inspection builds, with source, playable artwork, offline player and native comparisons. It includes the earlier puzzle and study materials needed for offline play, with separate notices. The kit excludes the eight retained builds. The hardware shells come from JANUS. Technical references identify instruction forms and system context. No third-party firmware, artwork, music or game ROMs are used in the new courses.

The [Games kit](collection/JANUS-Games.zip) includes 137 original Apache-2.0 game procedures, game art, synthesized effects, host player and verification sources. It also includes the earlier puzzle, study and Arcade materials needed for offline play, with notices. It excludes the eight retained builds, vendor firmware, proprietary game ROMs, third-party samples, reference manuals and compiler binaries. Read Games.csv for the origin and scope of each guest procedure.

## Earlier research and benchmark notices

The following credits are retained for the earlier benchmark and research work. This list describes a wider body of work than the current browser collection.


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
| `alpine_riscv64_libz_upstream.wasm` / `alpine_s390x_libz_upstream.wasm` / `alpine_armv7_libz_upstream.wasm` / `debian_ppc_be_libz_upstream.wasm` / `debian_m68k_libz_upstream.wasm` / `debian_mips_be_libz_upstream.wasm` / `debian_mips_le_libz_upstream.wasm` / `alpine_x86_32_libz_upstream.wasm` / `debian_sparc64_libz_upstream.wasm` / `debian_sparc32_libz_upstream.wasm` / `debian_alpha_libz_upstream.wasm` | `zlib` (Jean-loup Gailly and Mark Adler) across 11 CPU ISAs (Alpine & Debian) | zlib License |
| `alpine_x64_libbz2_upstream.wasm` | `bzip2` `libbz2 1.0.8` (Julian Seward, Alpine `libbz2-1.0.8-r6`) | bzip2-1.0.6 License |
| `alpine_x64_liblzma_upstream.wasm` | XZ Utils `liblzma 5.8.5` (Lasse Collin, Igor Pavlov, Alpine `xz-libs-5.8.5-r0`) | 0BSD License |
| `alpine_bc_cli_upstream.wasm` | GNU `bc 1.08.2` (Philip A. Nelson / GNU Project, Alpine `bc-1.08.2-r1`) | GPL-3.0-or-later |
| `win64_minisign_x64_upstream.wasm` / `win64_minisign_arm64_upstream.wasm` | `jedisct1/minisign 2.0.1` (Frank Denis, official Windows x64 & ARM64 PE32+) | ISC License |
| `alpine_gzip_upstream.wasm` | GNU `gzip` (Alpine `gzip.static`) | GPL-3.0-or-later |
| `m68k_neogeo_skylance.wasm` + `skylance_gfx.bin.gz` | *Sky Lance* (`779-p1.p1`, `779-s1.s1`, `779-c1.c1`, `779-c2.c2`) and *EagleBIOS* (`sp-s2.sp1`, `000-lo.lo`) from `eaglesoftware777/neogeosdk` v1.7.7 (Copyright (c) 2021 eaglesoftware777) | MIT License |
| `sm83_tobu_tobu_girl.wasm` / `sm83_tobudx.wasm` | *Tobu Tobu Girl* & *Tobu Tobu Girl Deluxe* (`tobu.gb` / `tobudx.gb`, Simon Larsen / Tangram Games & potato-tan, `SimonLarsen/tobutobugirl`) | MIT License (code) + CC BY 4.0 (art/audio assets) |
| `arm32_gba_arkanoid.wasm` | *@rkanoid MODERN* (`@rkanoid MODERN - RECOMPILED.gba`, `benoror/gbadev`, zero Nintendo GBA BIOS) | MIT License |
| `mips_ps2_cubes_3d.wasm` | PlayStation 2 3D Cubes demo (`cubes_demo.elf`, Guilherme Lampert, `glampert/ps2-homebrew`, zero Sony PS2 BIOS) | MIT License |
| `ppc64_ps3_rsxkit_3d.wasm` | PlayStation 3 RSX 3D demo (`librsxkit.a` v0.1.0 + `examples/rsxkit-demo/main.c`, `ricowp81/rsxkit`, zero Sony PS3 firmware) | MIT License |
| `x86_64_ps4_orbis_gnm_3d.wasm` | PlayStation 4 Orbis OS (`x86_64-scei-ps4`) 3D Prism demo linking unmodified clean-room `PS4-OpenGNM/opengnm` (`commandbuffer.c`, `drawcommandbuffer.c`, `dataformat.c`, `error.c`, `helpers.c`, `pm4/types.c`, `pm4/error.c`, `pm4/decoder.c`; zero Sony firmware or captured init sequences) | MIT License |
| `x86_64_ps5_prospero_rdna2_3d.wasm` | PlayStation 5 Prospero FreeBSD ELF64 3D Crystal Cathedral + 44.1 kHz audio compiling unmodified MIT `badrrx/ProsperoCore` (`interactive_homebrew_demo.cpp` RDNA 2 GFX10.3 binary shader words), MIT `prideout/par` (`par_shapes.h`), and MIT `zauonlok/renderer` (`macro.h`, `maths.h`, `maths.c`; zero Sony PS5 firmware/keys/SDK) | MIT License |
| `win64_directx_9_10_11_12.wasm` | Clean-room DirectX 9/10/11/12 3D Citadel PE32+ demo compiled against MinGW-w64 public-domain / ZPL-2.1 headers | Apache-2.0 |
| `agc_1966_apollo_dsky.wasm` | NASA Apollo 11 Lunar Module Flight Software `Luminary099.bin` (1969, MIT Instrumentation Laboratory / NASA, assembled via `yaYUL` from `virtualagc/virtualagc`, 73,728 bytes / 36,864 words, SHA-256 `1f5326e0...`) running on a clean-room Apache-2.0 Block II AGC core | Public Domain (NASA / US Government Work, Mark 1.0) |
| `atari2600_tia_beam_racing.wasm` | Atari 2600 *Tetris 26* (`tetris26.bin`, 2,048 bytes, `udibr/tetris26`, SHA-256 `3626726a...`) lifted strictly via `lift_6502_driver` | MIT License |
| `x86_reelmagic_dxr3_mpeg2.wasm` | `phoboslab/pl_mpeg` (`pl_mpeg.h`, Dominic Szablewski, SHA-256 `3a8cb30c...`) compiled to x86-32 ELF & lifted strictly via `lift_x86_driver`, decoding NASA July 20, 1969 Apollo 11 Lunar Module Eagle / Moonwalk MPEG-1 footage (`apollo11_eagle_nasa.m1v`, SHA-256 `7cf6e04e...`) | MIT License (`pl_mpeg`) + Public Domain (NASA footage) |
| `m6502_c64_vic2_sid_6581_8580.wasm` | Commodore 64 *Space Invaders* (`invaders.prg`, 8,993 bytes, `dexmac221/C64AIToolChain`, SHA-256 `2b94d7ab...`, zero Commodore KERNAL/BASIC/CharROM bytes) lifted strictly via `lift_6502_driver` | MIT License |
| `x64_physx_rigidbody_3d.wasm` | Unmodified upstream NVIDIA PhysX 5.x (`NVIDIA-Omniverse/PhysX` commit `f87feb8a`, `physx/` component, 9 C++ rigid-body narrow-phase & PGS solver files: `GuContactBoxBox.cpp`, `GuContactPlaneBox.cpp`, `GuContactSphereBox.cpp`, `GuContactSpherePlane.cpp`, `GuContactSphereSphere.cpp`, `DyRigidBodyToSolverBody.cpp`, `DyFrictionCorrelation.cpp`, `DyContactPrep.cpp`, `DySolverConstraints.cpp`) compiled to freestanding x86-64 ELF64 & lifted strictly via `lift_x64_driver` | Apache-2.0 (`physx/LICENSE.md`, reproduced below) |
| `x86_3dfx_voodoo_glide2x.wasm` | Unmodified MIT `prideout/par` (`par_shapes.h`, Philip Rideout) and MIT `zauonlok/renderer` (`maths.c`, Zhou Le) compiled natively to freestanding x86-32 Pentium ELF32 driving 3dfx Glide 2.x SST-1/SST-2 MMIO FIFO (`grGlideInit` through `grBufferSwap`), lifted strictly via `lift_x86_driver` | MIT License + Apache-2.0 |
| `x64_sdl2_plasma_audio.wasm` | Unmodified Public Domain / MIT `nothings/stb` (`stb_perlin.h`, Sean Barrett), MIT `prideout/par` (`par_shapes.h`), and MIT `zauonlok/renderer` (`maths.c`) compiled to freestanding x86-64 ELF64 calling 19 standard SDL2 video and audio APIs, lifted strictly via `lift_x64_driver` | Public Domain / MIT |
| `arm64_switch_tegra_maxwell_3d.wasm` | `jserv/tinygl` (Fabrice Bellard's OpenGL 1.1 software rasterizer, 3D Pavilion & Gears) compiled to AArch64 ELF64 & lifted strictly via `lift_arm64_driver` | MIT License |
| `mips_n64_r4300i_rdp_3d.wasm` | Unmodified CC0-1.0 `drummyfish/Anarch` 3D FPS (`game.h`, `raycastlib.h`, `levels.h`, `images.h`, `palette.h`, `sounds.h`, `constants.h`, `settings.h`, `texts.h`, `smallinput.h`) compiled natively to MIPS32 Big-Endian ELF & lifted strictly via `lift_mips_be_driver` (zero Nintendo 64 IPL/SDK bytes) | CC0-1.0 Universal Public Domain Dedication |
| `arm32_pocketstation_lcd.wasm` | Sony PocketStation *Tetris* (`tetris.bin`, 6,176 bytes, `Davermouse/tetris-pocketstation`, SHA-256 `f9d26506...`, zero Sony BIOS bytes) lifted strictly via `build_pocketstation_tetris_wasm` (`_discover_pks_arm32_blocks` and `_emit_arm32_insn_c`) | MIT License + 4.4BSD (NetBSD Tetris, reproduced below) |
| `x64_avx2_f16c_neural_sr_mfg.wasm` | `nothings/stb` `stb_image_resize.h` v0.97 (Sean Barrett & contributors, SHA-256 `6a0e75ad...`) compiled to x86-64 ELF64 & lifted strictly via `lift_x64_driver`, upscaling an animated 80x45 3D Crystal Cathedral scene live 4x to 320x180 | Public Domain / MIT dual-licensed |
| `ppc_mac_6100_g3_g4_g5.wasm` | Unmodified MIT `jserv/tinygl` (Fabrice Bellard OpenGL 1.1 software rasterizer) compiled to PowerPC 603e 32-bit Big-Endian ELF & lifted strictly via `lift_ppc_be_driver` as a standalone bare-metal Open Firmware booter (zero Apple ROM bytes) | MIT License |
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

## 7. Pass 67 Upstream Retro Homebrew, Audio Engines, Historical & Mainframe Software

All third-party binaries, ROMs, pretrained weights, and source files vendored under `janus_aot/fixtures_p67_w2/`, `janus_aot/fixtures_p67_w3/`, and `janus_aot/fixtures_p67_w4/` are unmodified open-source or Public Domain / CC0-1.0 works with verbatim license files preserved alongside every component (zero proprietary console BIOS/ROMs, zero leaked SDKs, zero retail copyrighted games, zero GPL-3.0 code).

### Wave 2: Retro Consoles & Home Computers (`janus_aot/fixtures_p67_w2/`)
- **BBC Micro *Onslaught* (1993, `m6502_bbc_micro_sn76489.wasm`):** Unmodified MIT `mattgodbolt/onslaught` (`Game.bin` + 5 original disc asset files, https://github.com/mattgodbolt/onslaught).
- **MSX *c0man* (`z80_msx2_v9938_ay8910.wasm`):** Unmodified Unlicense `TFHFony/c0man` (`c0man.rom`, https://github.com/TFHFony/c0man).
- **Nintendo Switch 2 `drako3d` (`arm64_switch2_ampere_3d.wasm`):** Unmodified Zlib `ouncebrew/drako3d` (`libdrako3d.so.1`, https://github.com/ouncebrew/drako3d).
- **PlayStation 1 `ps1-bare-metal` (`mips_ps1_r3000a_gte_3d.wasm`):** Unmodified MIT `spicyjpeg/ps1-bare-metal` (`09_faceLighting`, https://github.com/spicyjpeg/ps1-bare-metal).
- **Xbox 360 `xsdk` Cube (`ppc64_xbox360_xenon_xenos_3d.wasm`):** Unmodified MIT `xenosworks/xsdk` (`cube_main.c`, https://github.com/xenosworks/xsdk).
- **Xbox One / Series X|S ATG Sample (`x64_xbox_one_series_xs_3d.wasm`):** Unmodified MIT `microsoft/Xbox-ATG-Samples` (`SimpleLightingUWP12`, https://github.com/microsoft/Xbox-ATG-Samples).
- **Classic 68k Mac *Minesweeper DA* (`m68k_classic_mac_aline_traps.wasm`):** Unmodified MIT `tolaave/minesweeper-da` (`minesweeper_drvr.bin`, https://github.com/tolaave/minesweeper-da).
- **Amiga *CopperPlasma* (`m68k_amiga_1000_4000_ocs_aga.wasm`):** Unmodified Unlicense `StefanKubsch/AmigaCoding` (`copper_plasma.hunk` + `CopperPlasma.c`, https://github.com/StefanKubsch/AmigaCoding).
- **Sega Genesis *Battle-4tris* (`m68k_genesis_ym2612_vdp_stress.wasm`):** Unmodified MIT `monteslu/retro-homebrew-games` (`battle-4tris.bin`, https://github.com/monteslu/retro-homebrew-games).
- **Original Xbox *Joypad Tester* (`x86_xbox_nv2a_3d.wasm`):** Unmodified MIT `joypad-ai/joypad-tester` (`default.xbe`, https://github.com/joypad-ai/joypad-tester).
- **GameCube *Crater Crackdown* (`ppc32_gamecube_wii_gx_3d.wasm`):** Unmodified MIT `nxs8739/crater-crackdown` (`crater_crackdown.dol`, https://github.com/nxs8739/crater-crackdown).
- **GCE Vectrex *AniFace* (CC 2024, `m6809_vectrex_vector_crt.wasm`):** Unmodified MIT `petersobolev/aniface` (`aniface.asm`, https://github.com/petersobolev/aniface).
- **Virtual Boy *VBeat* (`virtualboy_v810_stereo_3d.wasm`):** Unmodified BSD-3-Clause `enthusi/VBeat` (`VBeat16k_PriorArt.vb`, https://github.com/enthusi/VBeat).

### Wave 3: PC Sound Cards & IBM PC 8088 (`janus_aot/fixtures_p67_w3/`)
- **Nuked-OPL3 (`x86_adlib_gold_opl3_studio.wasm`):** Unmodified LGPL-2.1-or-later `nukeykt/Nuked-OPL3` (`opl3.c`, `opl3.h`, https://github.com/nukeykt/Nuked-OPL3; verbatim LGPL-2.1 text in `fixtures_p67_w3/nuked_opl3/LICENSE`). LGPL-2.1 source correspondence: full unmodified source and reproducible Apache-2.0 builder (`janus_aot/pass67_wave3_audio_and_dos.py`) are published in `NellInc/Janus` and `NellInc/janus-aot` so anyone may modify and relink `opl3.c`. Paired with MIT `RealBitdancer/opal` (`format_hsc.c`) and 3 Public Domain 1992 HSCDEMO3 `.hsc` tracks by Hannes Seifert.
- **pocketmod (`x86_gravis_gus_max_extreme.wasm`):** Unmodified MIT `rombankzero/pocketmod` (`pocketmod.h`, https://github.com/rombankzero/pocketmod) playing 3 CC0-1.0 / Public Domain `.mod` tracker files (`amiga-days.mod`, `10kdub.mod`, `8bit_castle.mod`).
- **TinySoundFont & TinyMidiLoader (`x86_sbawe_32_64_emu8000.wasm`, `x86_roland_mt32_sc88_studio.wasm`):** Unmodified MIT `schellingb/TinySoundFont` (`tsf.h`), Zlib `tml.h`, Public Domain `florestan-subset.sf2`, and 6 Public Domain Mutopia Project classical MIDI scores (Bach, Mozart, Beethoven, Chopin). `x86_roland_mt32_sc88_studio.wasm` uses a clean-room LA/GS synthesizer with zero Roland ROM bytes.
- **IBM PC 8088 *CGA-Demo* (`x86_16_8088_cga_composite_pwm.wasm`):** Unmodified MIT `eersoy93/CGA-Demo` (`DEMO.COM`, https://github.com/eersoy93/CGA-Demo).

### Wave 4 & Esoteric-7: Mainframes, FPGA, Lisp, Reversible, Capability, Neuromorphic & CM-2 (`janus_aot/fixtures_p67_w4/`)
- **NetBSD 10 `EM_VAX` `libbz2.so.0.0.0` (`vax_openvms_banking_3d.wasm`):** Unmodified bzip2-1.0.6 / zlib-style licensed NetBSD 10 pkgsrc VAX ELF32 shared library.
- **Debian Wheezy `EM_IA_64` `libz.so.1.2.7` (`ia64_epic_nonstop_3d.wasm`):** Unmodified zlib-licensed Debian Wheezy IA-64 ELF64 shared library.
- **YosysHQ `icestorm` (`fpga_ice40_lut4_bitstream.wasm`):** Vendored ISC `YosysHQ/icestorm` (`example.v`, `rs232demo.v`, `icestick.pcf`, https://github.com/YosysHQ/icestorm).
- **Norvig PAIP Lisp (`symbolics_3600_lisp_machine.wasm`):** Vendored MIT `norvig/paip-lisp` (`eliza1.lisp`, `macsyma.lisp`, https://github.com/norvig/paip-lisp).
- **PyJanus2PISA (`pendulum_reversible_cpu.wasm`):** Vendored MIT `yokoyama-lab/PyJanus2PISA` (`j1-fib.janus`, `j1-factorization.janus`, https://github.com/yokoyama-lab/PyJanus2PISA).
- **Intel iAPX 432 SBC (`iapx432_1981_capability_cpu.wasm`):** Unmodified ISC `quasiengineer/iapx432-sbc` (`pi.i432`, `perf.i432`, `hello_world.i432`, https://github.com/quasiengineer/iapx432-sbc).
- **Neuromorphic Intermediate Representation (`neuromorphic_snn_aer_core.wasm`):** Unmodified BSD-3-Clause `neuromorphs/NIR` pretrained Braille SNN (`braille_noDelay_bias_zero.nir`, https://github.com/neuromorphs/NIR).
- **Connection Machine CM-2 (`cm2_1987_hypercube_simd.wasm`):** Vendored Public-Domain 1990 Thinking Machines Corp `*Lisp` (`canon-mm-example.lisp`, `ca-example.lisp`) and CMU SCAL Permissive `Abhiroop/nesl` (`cvl/cm2/scan.c` by Guy Blelloch).

---

## 8. Pass 68 Upstream PC GPU, Critical/Industrial/ASIC, Quantum/Esoteric & Console Software

All 55 third-party binaries, fuse maps, sources, and license files vendored under `janus_aot/fixtures_p68_pcgpu/` (18 files), `janus_aot/fixtures_p68_esoteric/` (13 files), and `janus_aot/fixtures_p68_consoles/` (24 files) are unmodified strictly permissive open-source or Public Domain / CC0-1.0 works with verbatim license files preserved alongside every component (zero proprietary BIOS/ROMs, zero DOS/Win95/MacOS/Genera/NeXTSTEP/CD-RTOS OS bytes, zero leaked SDKs, zero retail copyrighted games, zero GPL).

### PC 3D/GPU & Critical/Industrial/ASIC (`janus_aot/fixtures_p68_pcgpu/`)
- **Creative 3D Blaster Rendition Verite V1000 / 3Dlabs Glint 300SX (`x86_creative_3dblaster_verite.wasm`):** Unmodified MIT `prideout/par` (`par_shapes.h`, commit `68e1215a055ccbeae378dd5969e09d0c79963a4a`, https://github.com/prideout/par) and unmodified MIT `zauonlok/renderer` (`macro.h`, `maths.h`, `maths.c`, commit `9ed5082f0eda453f0b2a0d5ec37cf5a60f0207f6`, https://github.com/zauonlok/renderer) compiled natively into a freestanding bare-metal x86-32 Pentium booter (zero MS-DOS/Win95/CGL bytes) lifted strictly via `lift_x86_driver`.
- **IEC 61131-3 PLC / SCADA Grid (`plc_iec61131_scada_grid.wasm`):** Unmodified Apache-2.0 OpenPLC `1337leets/PMDC-Motor-PID-Control-Modbus-HMI-OpenPLC` (`motor_control.st`, commit `1b67b94163652f7dcef015688bb3bc21882034eb`, https://github.com/1337leets/PMDC-Motor-PID-Control-Modbus-HMI-OpenPLC) and unmodified Apache-2.0 `joyautomation/nautilus` (`physics.st`, commit `4f9b91996f6b4a1be778403b04e388d59c77179c`, https://github.com/joyautomation/nautilus) directly transpiled from IEC 61131-3 ST to C at build time, paired with 3 clean-room Apache-2.0 IEC 61131-3 IL safety interlock networks lifted strictly via `lift_plc_iec61131_to_c`.
- **JEDEC GAL22V10 / GAL16V8 ASIC / PLD (`asic_jedec_gal22v10_pld.wasm`):** Unmodified MIT `robsonde/gal_sim` (`gal_simulator.html` QF5892 GAL22V10 BCD-to-7-Segment `.jed`, commit `31737f0cb57f1c9cf605ee4cc2f05c4b9de4820a`, https://github.com/robsonde/gal_sim), unmodified MIT `simon-frankau/galette` (`GAL22V10_combinatorial.jed` QF5892 `C87E2` + `.pld`, commit `af529870729b1da8794b002cd522f5bf2d53f230`, https://github.com/simon-frankau/galette), and unmodified MIT `bcg1976/coco_multipak_galette` (`mpi_coco3_stock.jed` QF2194 `C1E8E` + `.pld`, commit `7a262674dca960fd913b4a20e9c30ffd57a888ca`, https://github.com/bcg1976/coco_multipak_galette), all checksum-verified and lifted strictly via `lift_jedec_pld_to_c`.

### Quantum & Esoteric Architectures (`janus_aot/fixtures_p68_esoteric/`)
- **INMOS Transputer T800 (`transputer_t800_occam_mesh.wasm`):** Unmodified Apache-2.0 `devzendo/transputer-emulator` (`hello.bin`, `hello.asm`, `hello.lst`, https://github.com/devzendo/transputer-emulator) lifted alongside a clean-room Apache-2.0 16-node T800 Q28 `fmul` Mandelbrot zoom worker farm.
- **Surface-Code QEC (`quantum_surface_code_qec.wasm`):** Unmodified Apache-2.0 `oscarhiggott/PyMatching` (`surface_code_rotated_memory_x_5_0.005.stim`, https://github.com/oscarhiggott/PyMatching) parsed at build time alongside a freestanding C port of MIT `jcedrik/backlog` (`reference.cpp`, `decoder.hpp`, `uf.js`, https://github.com/jcedrik/backlog) Delfosse-Nickerson Union-Find decoder.
- **Symbolics 3600 Lisp Machine (`symbolics_3600_lisp_machine.wasm`):** Bare-metal 36-bit tagged CONS/CDR-coded core (zero proprietary Genera OS bytes) directly compiling unmodified MIT `norvig/paip-lisp` (`eliza1.lisp`, `macsyma.lisp`, https://github.com/norvig/paip-lisp) with live interactive English ELIZA and Lisp S-expression/MACSYMA REPL.
- **1989 Intel i860 (`i860_1989_dual_issue_pipeline.wasm`) & 1958 Soviet Setun (`setun_1958_balanced_ternary.wasm`):** Strictly clean-room Apache-2.0 standalone bare-metal programs (zero proprietary NeXTSTEP/ROM bytes, zero GPL-3.0).

### Consoles & Home Computers (`janus_aot/fixtures_p68_consoles/` + Reused Verified MIT Fixtures)
- **Atari Jaguar M68k (`m68k_jaguar_tom_jerry_3d.wasm`):** Unmodified Unlicense / Public Domain `42Bastian/JaguarDemos` (`jag_ball.cof`, `jag_ball_68k.S`, https://github.com/42Bastian/JaguarDemos), lifted strictly via `lift_m68k_driver` (zero Atari BIOS/SDK).
- **SNES Super FX 2 GSU-2 (`snes_superfx_gsu2_3d.wasm`):** Unmodified MIT `keithadler/superfx-navier-stokes` (`ns.gsu`, `cube.gsu`, `ns_tables.inc`, `tables.inc`, `gsuasm.py`, https://github.com/keithadler/superfx-navier-stokes), assembled to GSU-2 bytecode and lifted strictly to AOT C.
- **3DO ARM60 (`arm32_3do_madam_cel_3d.wasm`) & Apple Bandai Pippin PPC603 (`ppc32_apple_pippin_qd3d.wasm`):** Unmodified CC0-1.0 `viteo/small3dlib` (`small3dlib.h`, `cityModel.h`, `cityTexture.h`, `carModel.h`, `houseModel.h`, `houseTexture.h`, https://github.com/viteo/small3dlib) compiled natively with LLVM to ARMv4 soft-float (Opera 3DO bare-metal booter, zero Portfolio OS) and PowerPC 603 BE (`Joy!peff` PEF bare-metal booter, zero Mac OS 7.5.2 / Pippin ROM).
- **Sega Saturn SH-2 BE (`sh2_saturn_vdp1_quads_3d.wasm`):** Clean-room Apache-2.0 SH-2 BE ELF bare-metal booter operating directly over vendored MIT `buhman/saturn-examples` (`cos.hpp`, `cube.cpp`, `raytracing.cpp`, https://github.com/buhman/saturn-examples; zero Sega BIOS/SGL).
- **Philips CD-i 68070 (`m68k_philips_cdi_mcd212.wasm`):** Clean-room Apache-2.0 M68k bare-metal CLUT7 renderer operating over vendored MIT `vs-sr-dev/cdinet` (`video.c`, `draw.c`, `font.c`, https://github.com/vs-sr-dev/cdinet; zero Philips BIOS/CD-RTOS).
- **Reused verified MIT upstream fixtures (Pass 68 upgraded bare-metal booters & live kernel/MMIO bridges):** Sega Dreamcast (`sh4_dreamcast_pvr2_3d.wasm`) `richstokes/dreamcast-homebrew` (`chroma-circuit.elf`, MIT), NEC PC Engine `yhzmr442/jspce` (`pce_test2.pce`, MIT), PowerPC Mac Open Firmware `jserv/tinygl` (MIT), Original Xbox `joypad-ai/joypad-tester` (`default.xbe`, MIT), and Nintendo GameCube/Wii `nxs8739/crater-crackdown` (`crater_crackdown.dol`, MIT).

---

## 9. Pass 69 Upstream Flagship Consoles, CUDA PTX, Super-Res, Enterprise & Quantum/Esoteric Software

All 109 third-party binaries, headers, sources, and license files vendored under `janus_aot/fixtures_p69_consoles/` (92 MIT files), `janus_aot/fixtures_p69_avionics_gpu/` (8 permissive files), and `janus_aot/fixtures_p69_esoteric/` (9 Apache-2.0 / MIT files) are unmodified strictly permissive open-source or Public Domain works with verbatim license files preserved alongside every component (zero proprietary console BIOS/ROMs, zero leaked SDKs, zero `hwinit_sequences.h`, zero retail copyrighted games, zero GPL/LGPL).

### Flagship 3D Consoles (`janus_aot/fixtures_p69_consoles/`, 92 MIT files)
- **PlayStation 2 Emotion Engine (`mips_ps2_cubes_3d.wasm`):** Unmodified MIT `glampert/ps2-homebrew` (`cubes_demo.elf`, 243,288 bytes, SHA-256 `5af35384a6ed7ea880a0370a6490bd178a7e53a9b1a6179c75638c406613a8e8`, https://github.com/glampert/ps2-homebrew; zero Sony PS2 BIOS) lifted strictly with O(1) LUT dispatch and fixed GS texture-modulation/lighting rasterization.
- **PlayStation 5 Prospero (`x86_64_ps5_prospero_rdna2_3d.wasm`):** Bare-metal FreeBSD ELF64 compiling unmodified MIT `badrrx/ProsperoCore` (`interactive_homebrew_demo.cpp` AMD RDNA 2 GFX10.3 binary shader words, https://github.com/badrrx/ProsperoCore), MIT `prideout/par` (`par_shapes.h`, https://github.com/prideout/par), and MIT `zauonlok/renderer` (`macro.h`, `maths.h`, `maths.c`, https://github.com/zauonlok/renderer; zero Sony PS5 firmware, keys, or SDK).
- **PlayStation 4 Orbis GNM (`x86_64_ps4_orbis_gnm_3d.wasm`):** Genuine `--target=x86_64-scei-ps4 -march=btver2` ELF64 linking unmodified clean-room MIT `PS4-OpenGNM/opengnm` (`commandbuffer.c`, `drawcommandbuffer.c`, `dataformat.c`, `error.c`, `helpers.c`, `pm4/decoder.c`, `pm4/error.c`, `pm4/types.c`, and headers; zero `hwinit_sequences.h`, zero Sony firmware, https://github.com/PS4-OpenGNM/opengnm), paired with MIT `prideout/par` and MIT `zauonlok/renderer`.
- **PlayStation 1 R3000A GTE (`mips_ps1_r3000a_gte_3d.wasm`):** Unmodified MIT `spicyjpeg/ps1-bare-metal` (`07_orderingTable/main.c`, `09_faceLighting/main.c`, `10_mipmaps/main.c`, `common/gte.c`, `common/trig.c`, `ps1/gpucmd.h`, https://github.com/spicyjpeg/ps1-bare-metal; zero Sony PS1 BIOS).
- **Xbox 360 Xenon/Xenos (`ppc64_xbox360_xenon_xenos_3d.wasm`):** Unmodified MIT `xenosworks/xsdk` (`cube_main.c`, https://github.com/xenosworks/xsdk) paired with MIT `prideout/par` (`par_shapes.h`; zero Microsoft Xbox 360 BIOS or SDK).
- **Xbox One & Series X|S (`x64_xbox_one_series_xs_3d.wasm`):** Unmodified MIT `microsoft/Xbox-ATG-Samples` (`SimpleLightingUWP12.cpp`, `SimpleLightingUWP12.h`, `SimpleLighting.hlsli`, `LambertPS.hlsl`, `SolidColorPS.hlsl`, `TriangleVS.hlsl`, https://github.com/microsoft/Xbox-ATG-Samples), paired with MIT `prideout/par` and MIT `zauonlok/renderer` (zero Microsoft Xbox OS or GDK).

### Reversed Avionics, CUDA PTX, Super-Res & Enterprise (`janus_aot/fixtures_p69_avionics_gpu/`, 8 files)
- **NVIDIA CUDA `sm_89` PTX (`ptx_cuda_compute_3d.wasm`):** Unmodified MIT `siboehm/SGEMM_CUDA` (`src/kernels/1_naive.cuh`, commit `5a7dcc513d951ba764d51bc9d587b3163f3a894d`, SHA-256 `19dea69f082f74f0de397093da92e1b8ac18a1c41e02dd5a32ab5b29f7623a59`, https://github.com/siboehm/SGEMM_CUDA) compiled via LLVM `clang -x cuda --cuda-device-only --cuda-gpu-arch=sm_89 -O2` into PTX 8.0 alongside clean-room Apache-2.0 ray-tracing and 2D wave/Sobel CUDA kernels, lifted strictly via `lift_ptx_kernel`.
- **x86-64 4x Super-Resolution & MFG (`x64_avx2_f16c_neural_sr_mfg.wasm`):** Unmodified Public Domain / MIT dual-licensed `nothings/stb` (`stb_image_resize.h` v0.97, SHA-256 `6a0e75adbabb48df9031c2e39ccd97437bb226fe31e7d4a01c7bf70a18d32ec6`, https://github.com/nothings/stb) compiled natively to x86-64 ELF64 and lifted strictly via `lift_x64_driver` with an O(1) LUT, upscaling an animated 80x45 3D Crystal Cathedral scene live 4x to 320x180.
- **DEC VAX-11/780 Compression Microscope (`vax_openvms_banking_3d.wasm`):** Unmodified bzip2-1.0.6 / zlib-style licensed NetBSD 10 `EM_VAX` (`e_machine=75`) `libbz2.so.0.0.0` (SHA-256 `e759438ba0e764f19b577c2b06e4eec19167cd8ec462cb171118ddecff27994f`; zero DEC VMS ROM).
- **Intel Itanium 2 IA-64 EPIC Microscope (`ia64_epic_nonstop_3d.wasm`):** Unmodified zlib-licensed Debian Wheezy `EM_IA_64` (`e_machine=50`) `libz.so.1.2.7` (SHA-256 `6c98956a135a010e9e21cc30553c1c1acf4bd7dfeb6937d887a86c2681946fcc`; zero HPE/Intel OS ROM).
- **MIL-STD-1750A Avionics Flight Computer (`mil1750a_avionics_hud.wasm`):** Strictly clean-room Apache-2.0 16-bit big-endian MIL-STD-1750A avionics binary with true aircraft flight-stick pitch controls and corrected artificial horizon bank tilt, lifted strictly via `lift_mil1750a_driver`.

### Quantum, Cryptanalysis & Esoteric (`janus_aot/fixtures_p69_esoteric/`, 9 files)
- **OpenQASM 3.0 Quantum Statevector (`quantum_openqasm3_statevector.wasm`):** Unmodified Apache-2.0 `openqasm/openqasm` (`examples/stdgates.inc`, `examples/qft.qasm`, `examples/teleport.qasm`, `examples/rb.qasm`, https://github.com/openqasm/openqasm) lifted strictly via `lift_openqasm_to_c`.
- **MIT Pendulum Reversible CPU (`pendulum_reversible_cpu.wasm`):** Unmodified MIT `yokoyama-lab/PyJanus2PISA` (`j1-fib.janus`, `j1-fib-bwd.janus`, `s6-uncall.janus`, https://github.com/yokoyama-lab/PyJanus2PISA) compiled directly to reversible PISA and lifted via `lift_pendulum_reversible_to_c`.
- **1940 Turing-Welchman Bombe (`turing_1940_bletchley_bombe.wasm`), 1837 Babbage Analytical Engine (`babbage_1837_analytical_engine.wasm`), and 1987 Connection Machine CM-2 (`cm2_1987_hypercube_simd.wasm`):** Strictly clean-room Apache-2.0 programs lifted via `lift_turing_bombe_to_c`, `lift_babbage_cards_to_c`, and `lift_cm2_paris_to_c`.

---

## 10. Pass 70 Repairs, Continuous Looping & Visual Polish

Pass 70 repairs and upgrades 19 live WebAssembly modules across all three lanes using strictly the same permissive upstream fixtures and clean-room hardware bridges (zero new third-party dependencies, zero proprietary ROMs/BIOS/SDKs, zero GPL additions):

- **3DO Interactive Multiplayer (`arm32_3do_madam_cel_3d.wasm`):** Enables `S3L_USE_WIDER_TYPES 1`, `S3L_PERSPECTIVE_CORRECTION 2` with smooth camera-space Z interpolation, `S3L_NEAR 180`, and `S3L_lookAt` framing at `104x78` on unmodified CC0 `viteo/small3dlib` (`cityModel` + `carModel`), eliminating near-plane 16-bit screen wraparound and fisheye distortion while adding crisp 1px Mode 1 blueprint wireframe and smooth Mode 2 Z-depth shading.
- **Sega Genesis Battle-4Tris (`m68k_genesis_ym2612_vdp_stress.wasm`):** Implements the VDP HV counter (`0xC00008`), coherent VDP status/command latches across VBlank (`g_vdp_st_latched`), VSRAM/HSCROLL plane scrolling, stroke-preserving downsample, VDP DMA Fill/Copy, expanded SGDK indirect callback roots, `TH=0` Start/A joypad decoding with active auto-play, SAT hardware sprites, and HBlank Mode 1 CRAM dot clipping inside `x < 216` on unmodified MIT `monteslu/retro-homebrew-games` (`battle-4tris.bin`).
- **Continuous Looping & Attract Polish:** Updates `x86_16_8088_cga_composite_pwm.wasm` (MIT `eersoy93/CGA-Demo` `DEMO.COM`, warm-restarting cleanly on DOS `INT 20h` / `INT 21h AH=4Ch/00h` exit for uninterrupted multi-cycle looping with zero traps), `z80_msx2_v9938_ay8910.wasm` (`TFHFony/c0man`), `arm32_gba_arkanoid.wasm` (MIT `benoror/gbadev`), `m68k_neogeo_skylance.wasm` (MIT `eaglesoftware777/neogeosdk` + `skylance_gfx.bin.gz`), `atari2600_tia_beam_racing.wasm` (MIT `udibr/tetris26`), `quantum_surface_code_qec.wasm` (Apache-2.0 `oscarhiggott/PyMatching` + MIT `jcedrik/backlog`), and `x86_roland_mt32_sc88_studio.wasm` (Zlib `schellingb/TinySoundFont` `tml.h`) for uninterrupted 2,400+ frame attract looping and instant mode divergence.
- **Visual & Performance Upgrades:** Upgrades `arm64_switch2_ampere_3d.wasm` (Zlib `ouncebrew/drako3d`), `arm64_switch_tegra_maxwell_3d.wasm` (MIT `jserv/tinygl` 3D Pavilion + Gears), `mips_n64_r4300i_rdp_3d.wasm` (MIT `jserv/tinygl` `160x120` Castle + animated moat), `m68k_amiga_1000_4000_ocs_aga.wasm` (Unlicense `StefanKubsch/AmigaCoding` + Boing/Vectorball + Paula bars), `m68k_classic_mac_aline_traps.wasm` (MIT `tolaave/minesweeper-da` + System 7 desktop), `m6809_vectrex_vector_crt.wasm` (MIT `petersobolev/aniface` + phosphor bloom + overlays), `s390x_ibm_sys360_2250_crt.wasm` (LINPACK `dgefa`/`dgesl` + IBM 2250 vector-CRT eigen-grid), `m6502_c64_vic2_sid_6581_8580.wasm` (MIT `dexmac221/C64AIToolChain` + 3-mode 6581/8580/Dual SID resonance), and optimizes `x64_xbox_one_series_xs_3d.wasm` (MIT `microsoft/Xbox-ATG-Samples`) and `x64_avx2_f16c_neural_sr_mfg.wasm` (PD/MIT `nothings/stb`) below `12 ms/frame`.

---

## 11. Pass 71 Iconic Physical Hardware Identity & 85-Demo On-Page Creator Attributions

Pass 71 elevates 22 flagship live WebAssembly showcases across all three lanes to unmistakable physical hardware identity while introducing an on-page Creator & License Attribution bar (`#wasm-credit` in `docs/index.html`, `docs/styles.css`, and `docs/app.js`) crediting creators, upstream repositories, and licenses across all 85 live demos. All 62 vendored files under `janus_aot/fixtures_p71_consoles/` (9 MIT files), `janus_aot/fixtures_p71_audio_pc/` (38 permissive/PD and LGPL-2.1 Nuked-OPL3 files), and `janus_aot/fixtures_p71_critical_esoteric/` (15 permissive/PD files) are unmodified upstream copies verified by 1:1 SHA-256 `PROVENANCE.txt` manifests with verbatim licenses preserved alongside every component (zero proprietary BIOS/ROM/SDK bytes, zero retail copyrighted games, zero GPL-3.0).

### Lane 1: Iconic Consoles & Playable Homebrew (`janus_aot/fixtures_p71_consoles/`, 9 MIT files + reused verified fixtures)
- **PlayStation 3 Cell BE + RSX (`ppc64_ps3_rsxkit_3d.wasm`):** Unmodified MIT `ricowp81/rsxkit` v0.1.0 (commit `23f352420fc8b6c99c0bcd5bf8bb6393fc5df319`, `librsxkit.a`, `examples/rsxkit-demo/main.c`, headers, `LICENSE`, `THIRD_PARTY.md`, https://github.com/ricowp81/rsxkit; zero Sony PS3 firmware), unified onto the `six_console_3d` Hybrid Framebuffer + XMB ribbon wave display while preserving all legacy `janus_wasm_ps3_*` CI exports.
- **Reused verified permissive console fixtures upgraded to physical hardware shells:** Sega Saturn (`sh2_saturn_vdp1_quads_3d.wasm`, MIT `buhman/saturn-examples`), Philips CD-i 210 (`m68k_philips_cdi_mcd212.wasm`, MIT `vs-sr-dev/cdinet` by Samuele Voltan), Nintendo 64 (`mips_n64_r4300i_rdp_3d.wasm`, MIT `jserv/tinygl` by Fabrice Bellard & Jim Huang), Nintendo Switch 1 (`arm64_switch_tegra_maxwell_3d.wasm`, MIT `jserv/tinygl`), Nintendo Switch 2 (`arm64_switch2_ampere_3d.wasm`, Zlib `ouncebrew/drako3d` `libdrako3d.so.1` by fincs & PalindromicBreadLoaf), Sony PocketStation (`arm32_pocketstation_lcd.wasm`, MIT + 4.4BSD `Davermouse/tetris-pocketstation` by David Miles & NetBSD Tetris by Chris Torek / Darren F. Provine), and Atari 2600 VCS (`atari2600_tia_beam_racing.wasm`, MIT `udibr/tetris26` by Ehud Ben-Reuven based on Colin Hughes).

### Lane 2: PC Sound Cards, 3D Graphics, MPEG & SDL2 (`janus_aot/fixtures_p71_audio_pc/`, 38 files, all 7/7 `upstream_source`)
- **Roland MT-32 / SC-55 / SC-88 Pro (`x86_roland_mt32_sc88_studio.wasm`):** Unmodified Zlib `schellingb/TinySoundFont` (`tml.h` by Bernhard Schelling, https://github.com/schellingb/TinySoundFont) streaming Public-Domain Mutopia Project classical MIDI scores (Bach, Chopin) into a lifted x86-32 clean-room LA32/GS synth with zero Roland ROM bytes.
- **AdLib OPL2 / AdLib Gold 1000 OPL3 (`x86_adlib_gold_opl3_studio.wasm`):** Unmodified LGPL-2.1-or-later `nukeykt/Nuked-OPL3` (`opl3.c`, `opl3.h` by Alexey Khokholov, https://github.com/nukeykt/Nuked-OPL3; LGPL-2.1 source correspondence provided via `janus_aot/fixtures_p71_audio_pc/nuked_opl3/` and Apache-2.0 builder `janus_aot/pass71_audio_pc.py`), MIT `RealBitdancer/opal` (`format_hsc.c`, `format_hsc.h` by Bitdancer), and 3 Public-Domain 1992 HSCDEMO3 `.hsc` tracks by Hannes Seifert.
- **Gravis UltraSound Classic / MAX / Extreme (`x86_gravis_gus_max_extreme.wasm`):** Unmodified MIT `rombankzero/pocketmod` (`pocketmod.h`, https://github.com/rombankzero/pocketmod) playing CC0-1.0 / Public-Domain `.mod` tracker songs (`amiga-days.mod`, `10kdub.mod`, `8bit_castle.mod`).
- **Sound Blaster AWE32 / AWE64 Gold (`x86_sbawe_32_64_emu8000.wasm`):** Unmodified MIT `schellingb/TinySoundFont` (`tsf.h`, based on SFZero by Steve Folta), Zlib `tml.h`, Public-Domain `florestan-subset.sf2`, and Public-Domain Mutopia Project MIDI scores (Bach, Mozart, Beethoven).
- **3dfx Voodoo 2 SLI & Voodoo 1 (`x86_3dfx_voodoo_glide2x.wasm`):** Upgraded to `upstream_source` using unmodified MIT `prideout/par` (`par_shapes.h` by Philip Rideout, commit `68e1215a055ccbeae378dd5969e09d0c79963a4a`) and MIT `zauonlok/renderer` (`macro.h`, `maths.h`, `maths.c` by Zhou Le, commit `9ed5082f0eda453f0b2a0d5ec37cf5a60f0207f6`) driving an x86-32 SST-1/SST-2 Glide 2.x FIFO.
- **Sigma ReelMagic / Creative PC-DVD DXR3 (`x86_reelmagic_dxr3_mpeg2.wasm`):** Unmodified MIT `phoboslab/pl_mpeg` (`pl_mpeg.h` by Dominic Szablewski, https://github.com/phoboslab/pl_mpeg) decoding Public-Domain NASA July 20, 1969 Apollo 11 Eagle and Moonwalk MPEG-1 footage (`apollo11_eagle_nasa.m1v`).
- **x86-64 SDL2 3D Demoscene & Audio Synth (`x64_sdl2_plasma_audio.wasm`):** Upgraded to `upstream_source` compiling unmodified Public Domain / MIT `nothings/stb` (`stb_perlin.h` by Sean Barrett, https://github.com/nothings/stb), MIT `prideout/par` (`par_shapes.h`), and MIT `zauonlok/renderer` (`maths.c`) to freestanding x86-64 ELF64 calling 19 standard SDL2 APIs.

### Lane 3: Apollo 11 DSKY, Mainframes, FPGAs & Esoteric Silicon (`janus_aot/fixtures_p71_critical_esoteric/`, 15 files)
- **Apollo 11 Guidance Computer DSKY (`agc_1966_apollo_dsky.wasm`):** Unmodified Public-Domain 1969 NASA / MIT Instrumentation Laboratory Apollo 11 Lunar Module flight software `Luminary099.bin` (73,728 bytes, SHA-256 `1f5326e0...`, `virtualagc/virtualagc` commit `ef9bb9c8ac1f`, https://github.com/virtualagc/virtualagc; credited to Margaret Hamilton, Don Eyles, MIT Instrumentation Lab / NASA) rendered on a brushed-aluminum MIT Block II DSKY faceplate.
- **Lattice iCEstick / iCE40HX1K FPGA (`fpga_ice40_lut4_bitstream.wasm`):** Unmodified ISC `YosysHQ/icestorm` (`example.v`, `rs232demo.v`, `checker.v`, `icestick.pcf`, `COPYING`, commit `94eff778f3e7`, https://github.com/YosysHQ/icestorm; credited to Claire Wolf & YosysHQ) driving a physical Lattice iCEstick 5-LED Cross and interactive 12x16 PLB silicon die.
- **1981 Intel iAPX 432 Ceramic Gold-Lid GDP (`iapx432_1981_capability_cpu.wasm`):** Unmodified ISC `quasiengineer/iapx432-sbc` (`pi.i432`, `perf.i432`, `hello_world.i432`, `package.json`, `LICENSE_ISC.txt`, commit `fae05966c9ef`, https://github.com/quasiengineer/iapx432-sbc; credited to Mark Ablovatskii) running on a dual-chip ceramic gold-lid 43201/43202 diagram with live Object Table Access Descriptor rings.
- **Neuromorphic AER Chip + Tactile Braille Cell (`neuromorphic_snn_aer_core.wasm`):** Unmodified BSD-3-Clause `neuromorphs/NIR` pretrained HDF5 spiking neural network (`braille_noDelay_bias_zero.nir`, 2,166 real pretrained synapses, commit `99b89dfe914b`, https://github.com/neuromorphs/NIR; credited to Jens E. Pedersen & Neuromorphs, plus MIT `jeshraghian/snntorch` by Jason K. Eshraghian) driving a Loihi/SpiNNaker neurosynaptic core array and 2x3 piezo Braille pin cell.
- **1964 IBM System/360 Model 65 Console + 2250 Vector CRT (`s390x_ibm_sys360_2250_crt.wasm`):** Public-Domain LINPACK partial-pivoting LU factorization (`dgefa`/`dgesl` by Jack Dongarra, Cleve Moler, Jim Bunch & Pete Stewart, https://netlib.org/linpack/) compiled natively to IBM `s390x` ELF64 and lifted via `lift_s390x_driver`.
- **1989 NeXTdimension Intel i860 XR (`i860_1989_dual_issue_pipeline.wasm`) & 1958 MSU Soviet Setun (`setun_1958_balanced_ternary.wasm`):** Strictly clean-room Apache-2.0 bare-metal implementations (zero proprietary NeXTSTEP/ROM bytes, zero GPL-3.0; Setun architecture credited to Nikolay Brusentsov & Sergei Sobolev, 1958 Moscow State University).

---

## 12. Pass 72 Console Additions, Audio Realism, Interactive UX & Structured Documentation

Pass 72 upgrades 11 existing live WebAssembly showcases and adds 2 clean-room bare-metal console showcases (`nes_2a03_ppu_apu.wasm` and `snes_65c816_mode7_spc700.wasm`), expanding the live browser gallery to 86 interactive tabs (87 `WASM_MODULES` entries) with separated Historical Background, Technical Details, and Controls & Instructions panels across every demo. Zero new third-party proprietary dependencies, zero GPL-3.0 additions, and zero proprietary console/audio ROMs or BIOS bytes were added:

- **Nintendo NES / Famicom (`nes_2a03_ppu_apu.wasm`, clean-room Apache-2.0):** Native Ricoh 2A03 (MOS 6502) bare-metal cartridge lifted strictly via `lift_6502_driver` driving a 54-color 2C02 PPU, `$4014` 64-sprite OAM DMA, `$2005` hardware scrolling, `$4016` serial joypad reads, and a 5-channel Ricoh 2A03 APU (zero proprietary Nintendo ROMs).
- **Super Nintendo / Super Famicom (`snes_65c816_mode7_spc700.wasm`, clean-room Apache-2.0):** Native 16-bit WDC 65C816 (Ricoh 5A22) LoROM bare-metal binary lifted strictly via clean-room `lift_65c816_driver` (`janus_aot/pass72_consoles_bbc_nes_snes.py`) driving live S-PPU Mode 7 affine matrix registers (`$211B-$2120`), HDMA twilight gradients, BGR555 CGRAM palettes, and Sony SPC700 / S-DSP 8-channel audio with 8-tap stereo FIR echo (zero proprietary Nintendo/Sony ROMs).
- **Acorn BBC Micro Model B (`m6502_bbc_micro_sn76489.wasm`, clean-room Apache-2.0):** Upgraded to a bare-metal MOS 6502 BBC Micro Model B showcase (10 crimson `f0..f9` keys, Mode 2 3D wireframe spaceflight cockpit with 3D green radar dish, 1983 Mode 7 SAA5050 CEEFAX Teletext with UK mosaic weather map and FASTEXT bar, and BBC BASIC VDU + 4-channel TI SN76489 scopes; zero Acorn MOS/BASIC ROMs).
- **PC Sound Cards (`x86_roland_mt32_sc88_studio.wasm`, `x86_adlib_gold_opl3_studio.wasm`, `x86_sbawe_32_64_emu8000.wasm`):** Restores all 6 Roland hardware revisions including 1988 MT-32 Rev 2 with a 12-family 44.1 kHz PolyBLEP/SVF LA32/GS synth, Ch 10 percussion, CM-32L +33 SFX, BBD chorus, stereo delay, and hall reverb over Zlib `tml.h` + Mutopia PD MIDI (zero Roland ROMs); upgrades LGPL-2.1 `nukeykt/Nuked-OPL3` to true native 49,716 Hz -> 44,100 Hz resampling driven by lifted x86-32 MIT `opal` `format_hsc.c`; and upgrades MIT `TinySoundFont` (`tsf.h`) + `florestan-subset.sf2` to light all 32 EMU8000 voices on AWE32 and all 64 voices on AWE64 Gold across all 17 SF2 presets.
- **Playable Freedoom (`x64_doomgeneric_freedoom.wasm`), Original Xbox (`x86_xbox_nv2a_3d.wasm`), PowerPC Macs (`ppc_mac_6100_g3_g4_g5.wasm`), Turing Bombe (`turing_1940_bletchley_bombe.wasm`), Symbolics 3600 (`symbolics_3600_lisp_machine.wasm`), Neuromorphic SNN (`neuromorphic_snn_aer_core.wasm`), and Intel i860 (`i860_1989_dual_issue_pipeline.wasm`):** Compiles unmodified GPL-2.0 `ozkl/doomgeneric` with `-DCMAP256` and `-funroll-loops` on `r_draw.c` plus a 256-entry hot block cache and anti-spiral browser RAF pacing; sets NV2A 3D X-Prism as Original Xbox default; differentiates all 4 PowerPC Mac generations (6100 FPU, G3 OpenGL, G4 AltiVec, G5 Dual SMP Raytracer); adds full 174-char July 7, 1941 Operation Barbarossa Enigma I live transcript + Hut 6 English translation; fixes direct Symbolics 3600 ELIZA typing UX; animates the live 38x38 Neuromorphic recurrent synaptic matrix; and refines the NeXTdimension Intel i860 Cube + Gold Torus composition.

---

## 13. Pass 73 Classic Microcomputer Additions, Universal Audio Purity, Speedups & Hardware Polish

Pass 73 expands the live zero-import WebAssembly gallery from 86 to 89 interactive tabs (90 `WASM_MODULES` entries, 91 `.wasm` artifacts in `SHA256SUMS.txt`) with 3 clean-room bare-metal classic microcomputers, eliminates audio DC offset across the shared DSP stack and browser WebAudio pipeline, speeds up N64, Xbox Series X|S, and Apple Pippin rendering, repairs C64 continuous looping audio with instant O(1) warm-boot snapshot restoration, fixes Itanium 2 Mode 0 frame animation, fixes 120 Hz display pacing before audio unlock, adds cache-busting query strings (`?v=73r2`), and upgrades physical hardware shells across 18 existing demos. Zero new third-party proprietary dependencies, zero GPL-3.0 additions, and zero proprietary BIOS/OS/ROM bytes were added:

- **Sinclair ZX Spectrum 48K / 128K (`z80_zx_spectrum_ula_ay.wasm`, clean-room Apache-2.0):** Real Zilog Z80 bare-metal binary (350 Z80 instructions, 59 blocks, 0 unsupported) assembled via `assemble_z80` and lifted strictly via `lift_z80_driver` (`janus_aot/pass73_micros_and_polish.py`), driving real ULA `$FE` border/beeper, live `$5800-$5A3F` attribute memory, Kempston `$1F` joystick, and 128K AY-3-8912 `$FFFD/$BFFD` concert-pitch 12-bit PSG inside a 1982 jet-black Spectrum chassis with 4-color diagonal rainbow stripe and rubber chiclet keyboard strip (zero Sinclair ROMs).
- **Apple II / IIe (`m6502_apple2_hires_speaker.wasm`, clean-room Apache-2.0):** Real MOS 6502 bare-metal binary (274 MOS 6502 instructions, 68 blocks, 0 unsupported) assembled via `assemble_6502` and lifted strictly via `lift_6502_driver` (`janus_aot/pass73_micros_and_polish.py`), toggling real `$C050-$C057` soft-switches and `$C030` 1-bit internal speaker across playable Hi-Res 280x192 NTSC artifact-color Brick-Out with real 6502 paddle collision, 40x48 16-color Lo-Res kaleidoscope, and Monitor III P31 green phosphor oscilloscope modes inside a warm putty-beige Apple II chassis with 6-color rainbow emblem and Disk II crimson `IN USE` LED (zero Apple ROMs).
- **Atari 520ST / 1040ST (`m68k_atari_st_shifter_ym2149.wasm`, clean-room Apache-2.0):** Real Motorola 68000 big-endian bare-metal binary (191 M68k instructions including `MULS.W`, 44 blocks, 0 unsupported) assembled via `_M68kAsm` and lifted strictly via `lift_m68k_driver` (`janus_aot/pass73_micros_and_polish.py`), writing live 9-bit RGB333 Shifter palette registers (`$FF8240-$FF825E`) and hardware-coupled Yamaha YM2149F PSG registers (`$FF8800/$FF8802`) inside a 1985 dove-grey Atari 1040ST wedge chassis with 10 angled parallelogram `F1..F10` keys and 5-pin DIN MIDI studio (zero Atari TOS/GEM ROMs).
- **Universal Audio Purity, Performance & Hardware Authenticity Upgrades (18 rebuilt existing `.wasm` modules):** Added a 1st-order stereo DC-blocking high-pass filter and passive 0.45x Schroeder reverb tank in `janus_aot/pass62_fb_and_dsp.py` plus an 18 Hz WebAudio high-pass stage in `docs/app.js`; rebuilt all affected permissive/clean-room demos (`m6502_c64_vic2_sid_6581_8580.wasm`, `virtualboy_v810_stereo_3d.wasm`, `m68k_genesis_ym2612_vdp_stress.wasm`, `m68k_amiga_1000_4000_ocs_aga.wasm`, `z80_msx2_v9938_ay8910.wasm`, `x86_16_8088_cga_composite_pwm.wasm`, `x86_xbox_nv2a_3d.wasm`, `huc6280_pce_vdc_psg.wasm`, `ppc32_apple_pippin_qd3d.wasm`, `ia64_epic_nonstop_3d.wasm`, `x64_xbox_one_series_xs_3d.wasm`, `mips_n64_r4300i_rdp_3d.wasm`, `x86_roland_mt32_sc88_studio.wasm`, `x86_sbawe_32_64_emu8000.wasm`, `x86_gravis_gus_max_extreme.wasm`, `x64_physx_rigidbody_3d.wasm`, `m6502_bbc_micro_sn76489.wasm`, `nes_2a03_ppu_apu.wasm`) preserving all unmodified upstream fixtures and creator credits verbatim.

---

## 14. Pass 74 4-Way DirectX Default, MIL-STD-1750A Supersonic Afterburner, Zero-Click PocketStation & Legendary UNIX Workstations

Pass 74 updates the default landing showcase mode to 4-Way DirectX Compare (`dx_compare_4way`, displaying DX9.0c, DX10, DX11, and DX12 Ultimate side by side), rewrites the Intel iAPX 432 historical summary, repairs MIL-STD-1750A avionics afterburner physics/controls/HUD/audio, eliminates the PocketStation audio loop seam click, adds the missing IBM s390x Mainframe CRC-32 tab, and expands the live zero-import WebAssembly gallery to 93 interactive tabs (93 `WASM_MODULES` entries, 94 `.wasm` artifacts in `SHA256SUMS.txt`, `?v=74r2` cache-busting) with 3 clean-room bare-metal UNIX 3D workstations. Zero new third-party proprietary dependencies, zero GPL-3.0 additions, and zero proprietary OS/ROM/BIOS bytes were added:

- **1993 Silicon Graphics Indy (`mips_be_sgi_indy_iris_gl.wasm`, clean-room Apache-2.0):** Native 32-bit big-endian MIPS R4400 ELF32 binary (2,108 MIPS32 BE instructions, 261 basic blocks, 0 unsupported) lifted strictly via `lift_mips_be_driver` with O(1) LUT trampoline dispatch (`janus_aot/pass74_workstations_and_polish.py`), computing fixed-point 3D Torus and faceted Crystal projection, backface culling, Blinn-Phong lighting, manual pitch hold, and IRIX 4Dwm `gr_osview` telemetry inside a cobalt-indigo SGI Indy chassis with IndyCam (zero SGI IRIX/PROM bytes).
- **1988 NeXTcube (`m68k_nextcube_dps_dsp56k.wasm`, clean-room Apache-2.0):** Native Motorola 68000/68030 big-endian bare-metal binary (123 M68k instructions including `MULS.W`, 38 basic blocks, 0 unsupported) lifted strictly via `lift_m68k_driver` (`janus_aot/pass74_workstations_and_polish.py`), driving clipped 2-bit 4-shade MegaPixel Display PostScript (`$0B000000`), an interactive 1990 CERN WorldWideWeb homage, and Motorola DSP56001 24-bit synth registers (`$02008000`) inside a matte-black magnesium NeXTcube chassis (zero NeXTSTEP ROM bytes).
- **1989 Sun SPARCstation 1 / 20 (`sparc_sun_sparcstation_gx.wasm`, clean-room Apache-2.0):** Native 32-bit big-endian Sun SPARC V8 ELF32 binary (1,144 SPARC V8 instructions exercising hardware `SAVE`/`RESTORE` register windows and exact branch delay slots, 275 basic blocks, 0 unsupported) lifted strictly via `lift_sparc_driver` with O(1) LUT trampoline dispatch (`janus_aot/pass74_workstations_and_polish.py`), showcasing Sun GX CLUT8 3D Torus + smooth Julia fractals, OPEN LOOK `perfmeter` + smooth-steered `xeyes`, and an animated 8-window SPARC V8 `CWP` Register Window Ring (zero SunOS/OpenBoot ROM bytes).
- **MIL-STD-1750A Avionics Afterburner & PocketStation Audio Polish:** Upgraded clean-room `mil1750a_avionics_hud.wasm` (292 MIL-STD-1750A instructions, 91 blocks, 0 unsupported) with latched 110-frame 5-stage F100/F110 supersonic afterburner acceleration (`M1.34 / 760 kt`) with stage-accurate labels and smooth taper, preserved autopilot reentry/ILS attitude on afterburner ignition, unobstructed ILS localizer diamond during TOGA surge, Shuttle OMS burn, and pointer-captured zero-double-fire `Space` / button hold with stage-focus preservation in `docs/app.js`; rebuilt `arm32_pocketstation_lcd.wasm` (preserving unmodified MIT/4.4BSD `Davermouse/tetris-pocketstation` `tetris.bin` verbatim) with per-sample piezo attack/release smoothing and DC-blocked reverb to cut frame-boundary click seams below 1,000.

---

## 15. Pass 75 Complete 33/33 ISA Coverage: 11 New Workstation, Embedded, DSP, Medical & Automotive Showcases

Pass 75 closes every remaining architecture gap across the JANUS-AOT ISA matrix, taking live zero-import WebAssembly showcase coverage from 22/33 to 33/33 (100% of all CPU ISAs and lifters) and expanding the live browser gallery to 104 interactive tabs (104 `WASM_MODULES` entries, 105 `.wasm` artifacts in `SHA256SUMS.txt`, `?v=75r4` cache-busting). Pass 75 also fixes little-endian PowerPC ELF32 detection (`e_machine=20, ei_data=1` -> `ppc_le`) in `janus_aot/formats.py`, makes `janus_aot/lift_x86.py` lazily import `capstone` so `janus_browser_lifter.zip` boots cleanly in Pyodide without native `capstone`, and expands `janus_aot/lift_ppc.py` with full PPC32 LE integer arithmetic, rotation, byte-reversed memory (`lwbrx`/`stwbrx`), and ELF32 CFG discovery. Zero new third-party proprietary dependencies, zero GPL-3.0 additions, and zero proprietary OS/ROM/SDK/ECU bytes were added:

- **1994 DEC AlphaStation 200 4/233 (`alpha_dec_alphastation_3d.wasm`, clean-room Apache-2.0):** Native 64-bit little-endian DEC Alpha AXP binary (140 Alpha AXP instructions exercising `LDQ`/`STQ`/`LDA`/`LDAH`/`CMPLT`/`MULQ`/`ZAPNOT`, 35 basic blocks, 0 unsupported) assembled via `_AlphaEmitter` and lifted strictly via `lift_alpha_driver` (`janus_aot/pass75_workstations_and_ppc_le.py`), rendering 3D Alpha 21064 faceted polyhedron geometry, Tru64 CDE / MVI telemetry, and 64-bit EV4 register inspection inside a classic DEC AlphaStation chassis (zero SRM/OpenVMS/Tru64 ROM bytes).
- **1994 HP 9000 Model 712 "Gecko" (`parisc_hp9000_gecko_712.wasm`, clean-room Apache-2.0):** Native 32-bit big-endian HP PA-RISC 1.1 binary (129 PA-RISC 1.1 instructions including `LDW`/`STW`/`LDO`/`ADDI`/`COMBT`/`COMBF`, 31 basic blocks, 0 unsupported) assembled via `PariscAsm` and lifted strictly via `lift_parisc_driver` (`janus_aot/pass75_workstations_and_ppc_le.py`), driving HP Starbase 3D CAD rotor geometry, HP-UX VUE / MAX-1 GlancePlus telemetry, and PA-RISC register inspection inside a sleek 1994 HP 712 pizza-box enclosure (zero HP-UX/PDC ROM bytes).
- **1995 IBM RS/6000 40P PReP / Windows NT 4.0 PowerPC LE (`ppc_le_prep_rs6000_nt4.wasm`, clean-room Apache-2.0):** Native 32-bit little-endian PowerPC ELF32 binary compiled with LLVM (`--target=powerpcle-unknown-linux-gnu -m32 -mcpu=604 -O2`, 985 PPC32 LE instructions, 218 basic blocks, 0 unsupported) and lifted strictly via `lift_ppc_driver` (`janus_aot/pass75_workstations_and_ppc_le.py`), rendering 3D perspective geometry, live LE/BE bus-swizzle endian lab, and PReP HAL telemetry (zero IBM AIX/Windows NT/OpenFirmware ROM bytes).
- **1998 Sun Ultra 60 UltraSPARC V9 64-Bit (`sparc64_sun_ultra60_creator3d.wasm`, clean-room Apache-2.0):** Native 64-bit big-endian Sun UltraSPARC V9 ELF64 binary compiled with LLVM (`--target=sparcv9-unknown-elf -O2`, 747 SPARC V9 instructions with 64-bit register windows and branch delay slots, 152 basic blocks, 0 unsupported) and lifted strictly via `lift_sparc_driver` (`is64=True`, `janus_aot/pass75_workstations_and_ppc_le.py`), showcasing Creator3D specular geometry, VIS SIMD telemetry, and Solaris 64-bit monitor inside a purple-accent Sun Ultra 60 workstation chassis (zero Solaris/OpenBoot ROM bytes).
- **1980 Intel 8051 / MCS-51 GPIB Instrument (`mcs51_8051_gpib_instrument.wasm`, clean-room Apache-2.0):** Native 8-bit Harvard MCS-51 ROM (148 MCS-51 instructions including `MOVC A,@A+DPTR` and `MOVX`, 42 basic blocks, 0 unsupported) assembled via `Mcs51Asm` + `package_mcs51_rom` and lifted strictly via `lift_mcs51_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), driving a classic IEEE-488 GPIB benchtop digital oscilloscope and DDS waveform generator.
- **TI TMS320 Fixed-Point DSP Medical Ultrasound (`tms320_ultrasound_doppler_dsp.wasm`, clean-room Apache-2.0):** Native TI COFF TMS320C2x/C5x DSP binary (271 TMS320 instructions exercising single-cycle `LT`/`MPY`/`APAC`/`BANZ` 8-tap FIR MAC, 27 basic blocks, 0 unsupported) assembled via `Tms320Asm` + `package_ti_coff_tms320` and lifted strictly via `lift_tms320_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), driving a 4-channel phased-array Doppler ultrasound beamformer and Q15 spectral analyzer.
- **ESP32 Tensilica Xtensa LX6/LX7 Radio Firewall (`xtensa_esp32_wifi_ble_devkit.wasm`, clean-room Apache-2.0):** Native 32-bit Xtensa `ESP32_BIN` firmware (89 Xtensa instructions, 26 basic blocks, 0 unsupported) assembled via `XtensaAsm` + `package_esp32_bin` and lifted strictly via `lift_xtensa_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), running a 2.4 GHz 13-channel Wi-Fi/BLE waterfall spectrum analyzer and live SweynTooth/KNOB exploit packet-blocking monitor on an ESP32 DevKit PCB (zero Espressif ROM/SDK bytes).
- **Atmel AVR ATmega328P / Arduino Uno R3 (`avr_atmega328p_arduino_uno.wasm`, clean-room Apache-2.0):** Native 8-bit Harvard AVR `AVR_FW_BIN` firmware (253 AVR instructions, 54 basic blocks, 0 unsupported) assembled via `AvrAsm` + `package_avr_fw_bin` and lifted strictly via `lift_avr_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), driving a playable SSD1306 OLED Starfield Dodger, Timer1 PWM / 8x8 NeoPixel scope, and Harvard register inspector on a teal Arduino Uno R3 PCB.
- **Microchip PIC18F4550 PICDEM 2 Plus (`pic18_picdem_industrial_lab.wasm`, clean-room Apache-2.0):** Native 8-bit Microchip PIC18 `PIC18_FW_BIN` firmware (99 PIC18 instructions, 28 basic blocks, 0 unsupported) assembled via `Pic18Asm` + `package_pic18_fw_bin` and lifted strictly via `lift_pic18_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), driving a ruby-red PICDEM 2 Plus lab board with backlit 16x2 HD44780 LCD, 4-LED RB0..RB3 stepper, ECCP servo dial, and piezo sounder.
- **Infineon TriCore AURIX TC397 Automotive ECU & Rail ETCS (`tricore_aurix_ecu_etcs.wasm`, clean-room Apache-2.0):** Native 32-bit Infineon TriCore `EM_TRICORE=44` ELF32 firmware (106 TriCore instructions across split `D0..D15` data and `A0..A15` address registers, 34 basic blocks, 0 unsupported) assembled via `TriCoreAsm` + `package_tricore_elf` and lifted strictly via `lift_tricore_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), driving an ASIL-D automotive ECU tachometer/CAN-FD cluster and European Rail ETCS Level 2 DMI cab signalling display.
- **TI MSP430 Ultra-Low-Power Clinical Infusion Pump (`msp430_infusion_pump_medical.wasm`, clean-room Apache-2.0):** Native 16-bit TI MSP430 `EM_MSP430=105` ELF32 firmware compiled with LLVM (`--target=msp430-none-elf -O2`, 125 MSP430 instructions, 26 basic blocks, 0 unsupported) and lifted strictly via `lift_msp430_driver` (`janus_aot/pass75_embedded_dsp_mcu.py`), running a clinical PID infusion pump with hard 120 mL/hr dose-ceiling safety interlock, live Lead-II ECG / SpO2 monitor, and LPM0-4 microamp power profiler.
- **Roland SC-55 / SC-88 Pro Drone Elimination (`x86_roland_mt32_sc88_studio.wasm`):** Rebuilt `janus_aot/pass71_audio_pc.py` (preserving unmodified Zlib `schellingb/TinySoundFont` `tml.h` and Public-Domain Mutopia Project classical MIDI scores verbatim) with deterministic `(src_ch, src_note, is_bank_b)` Bank-B voice ownership tracking, unconditional `NoteOff` across Ch 8/11 and Bank B independent of active revision, automatic release of revision-exclusive layers on mode switch, matched Bank-B bell layering (no triple-saw bleed on Ch 3), click-free fast-release `AllNotesOff` on song switches/loops, band-shaped percussion anti-click smoothing, true 3-stage Attack/Decay-Sustain/Release envelopes, and chord phrasing breaths to eliminate stuck-voice drones, seam clicks, and cross-revision contagion across all 6 Roland hardware revisions.

---

## 16. Pass 76 Complete 56/56 Format-Family Coverage, 12 New Showcases & Audio/UI Polish

Pass 76 closes every remaining binary format family and platform gap across the JANUS-AOT showcase, expanding the live zero-import WebAssembly gallery from 104 to 116 interactive tabs (116 `WASM_MODULES` entries, 117 `.wasm` artifacts in `SHA256SUMS.txt`, `?v=76` cache-busting) with **33/33 CPU ISA coverage and 56/56 (100%) binary format family coverage**, direct clickable live-WASM launchers on every row of the `#architectures` (33 ISAs) and `#catalogue` (targets, built-ins, 56 formats, and 21 Android profiles) explorers, and zero-click audio/UI polish across AdLib Gold, Commodore 64 SID, and IBM PC 5150 CGA. Zero new third-party proprietary dependencies, zero GPL-3.0 additions, and zero proprietary OS/ROM/BIOS/SDK bytes were added:

- **1975 DEC PDP-11/70 Front Panel (`pdp11_70_unix_v7_rt11.wasm`, clean-room Apache-2.0):** Native 16-bit DEC PDP-11 binary (90 PDP-11 instructions, 26 basic blocks, 0 unsupported) assembled via `assemble_pdp11` and lifted strictly via `lift_pdp11_driver` (`janus_aot/pass76_retro_and_handhelds.py`), covering `PDP11_AOUT`, `DEC_RT11_SAV`, and `DEC_RSX11_TSK` across a crimson-and-magenta PDP-11/70 UNIBUS front panel, Research Unix V7 VT100 console, RT-11 CAMAC oscilloscope, and RSX-11M monitor.
- **1974 IMSAI 8080 / CP/M-80 Z80 (`z80_cpm80_altair_kaypro.wasm`, clean-room Apache-2.0):** Native 8-bit Zilog Z80 `.COM` binary (88 Z80 instructions issuing real BDOS `CALL 0x0005` calls and S-100 port I/O, 16 basic blocks, 0 unsupported) assembled via `assemble_z80` and lifted strictly via `lift_z80_driver` (`janus_aot/pass76_retro_and_handhelds.py`), covering `CPM_Z80` across an IMSAI 8080 front panel, Kaypro II P39 green CRT, and S-100 bus monitor.
- **1987 Acorn Archimedes RISC OS ARM32 (`arm32_acorn_archimedes_riscos.wasm`, clean-room Apache-2.0):** Native ARM32 Thumb-2 ELF32 binary compiled with LLVM (`--target=armv7m-none-eabi -mthumb -mcpu=cortex-m3 -O2`, 248 ARM32 instructions, 24 basic blocks, 0 unsupported) and lifted strictly via `lift_arm32_driver` (`janus_aot/pass76_retro_and_handhelds.py`), covering `RISCOS_RMF` with playable 3D Lander terrain, VIDC 256-color palette studio, and 8-channel VIDC audio monitor.
- **1996 PalmPilot / Palm OS 68k `.PRC` (`m68k_palmpilot_palmos_prc.wasm`, clean-room Apache-2.0):** Native Motorola 68000 big-endian binary (103 M68k instructions, 23 basic blocks, 0 unsupported) assembled via `_M68kAsm` and lifted strictly via `lift_m68k_driver` (`janus_aot/pass76_retro_and_handhelds.py`), covering `PALM_PRC` across a 3Com Palm III 4-shade LCD Pocket Brick game, Graffiti unistroke recognizer, and MC68328 DragonBall A-Trap inspector.
- **1997 Psion Series 5 / Nokia 9210 Symbian EPOC E32 (`arm32_symbian_psion_epoc_e32.wasm`, clean-room Apache-2.0):** Native ARM32 Thumb-2 ELF32 binary compiled with LLVM (85 ARM32 instructions, 23 basic blocks, 0 unsupported) and lifted strictly via `lift_arm32_driver` (`janus_aot/pass76_retro_and_handhelds.py`), covering `SYMBIAN_E32` across a Psion Series 5 EPOC32 clamshell with ink pad and mechanical keyboard, Nokia 9210 Communicator S80 color screen, and Symbian E32Image kernel LDD monitor.
- **1985 Sega Master System / 1990 Game Gear (`z80_sega_sms_gamegear_vdp.wasm`, clean-room Apache-2.0):** Native Zilog Z80 binary (87 Z80 instructions writing SMS/GG VDP `$BE/$BF`, SN76489 `$7F`, and YM2413 `$F0/$F1` ports, 20 basic blocks, 0 unsupported) assembled via `assemble_z80` and lifted strictly via `lift_z80_driver` (`janus_aot/pass76_retro_and_handhelds.py`), driving a playable 3D Horizon Jet shooter, Game Gear 4,096-color handheld, and YM2413 FM + 64-color CRAM studio.
- **Win 3.1 NE / Win98 SE VxD LE / IBM OS/2 Warp 4 LX (`x86_win31_win98_os2_warp.wasm`, clean-room Apache-2.0):** Native x86-32 ELF32 binary compiled with LLVM (77 x86-32 instructions, 22 basic blocks, 0 unsupported) and lifted strictly via `lift_x86_driver` (`janus_aot/pass76_os_security_and_mobile.py`), covering `NE`, `LE`, and `OS2_LX` across Windows 3.1 Program Manager, JANUS Win98 SE `NTMINI_V5.VXD` 8/8 device-class crossing matrix, and IBM OS/2 Warp 4 Workplace Shell.
- **1992 Bell Labs Plan 9 / 1998 BeOS R5 Haiku / 1994 Linux 1.2.13 a.out (`x86_plan9_beos_oglinux.wasm`, clean-room Apache-2.0):** Native x86-32 ELF32 binary compiled with LLVM (55 x86-32 instructions, 12 basic blocks, 0 unsupported) and lifted strictly via `lift_x86_driver` (`janus_aot/pass76_os_security_and_mobile.py`), covering `PLAN9_AOUT` and `AOUT_I386` across Plan 9 rio with Glenda, BeOS R5 / Haiku 3D wireframe, and Linux 1.2.13 i386 a.out.
- **IBM AIX XCOFF / Novell NetWare 3.12 NLM / Microware OS-9/68k (`ppc_aix_netware_os9_servers.wasm`, clean-room Apache-2.0):** Native 32-bit big-endian PowerPC ELF32 binary compiled with LLVM (97 PPC-BE instructions, 15 basic blocks, 0 unsupported) and lifted strictly via `lift_ppc_be_driver` (`janus_aot/pass76_os_security_and_mobile.py`), covering `AIX_XCOFF`, `NETWARE_NLM`, and `OS9_68K_MOD` across IBM AIX 4.3 SMIT, NetWare 3.12 MONITOR.NLM, and a 6-slot OS-9/68k VMEbus rack.
- **Bluetooth PatchRAM `.hcd` / `.sfi` / nRF52 BLE & HID Guard (`arm32_bt_patchram_hci_firewall.wasm`, clean-room Apache-2.0):** Native ARM32 Thumb-2 ELF32 binary compiled with LLVM (194 ARM32 instructions, 22 basic blocks, 0 unsupported) and lifted strictly via `lift_arm32_driver` (`janus_aot/pass76_os_security_and_mobile.py`), covering `BCM_HCD`, `INTEL_BT_SFI`, and `NRF52_BLE_FW` across Broadcom `0xFC4C` PatchRAM SweynTooth/BrakTooth blocking, 2.4 GHz BLE channels, and JANUS-PQC1 HID velocity filtering.
- **Legacy iOS ARMv7 / Android 1.0-16+ Bilateral / Pocket PC WinCE (`arm32_ios_armv7_android_gki.wasm`, clean-room Apache-2.0):** Native ARM32 Thumb-2 ELF32 binary compiled with LLVM (93 ARM32 instructions, 7 basic blocks, 0 unsupported) and lifted strictly via `lift_arm32_driver` (`janus_aot/pass76_os_security_and_mobile.py`), covering `IOS_ARMV7_MACHO`, all 21 Android API 1..36 profiles, and Windows CE Subsystem=9 `.dll` drivers.
- **OpenBMC AST2600 FIT / TianoCore EDK2 UEFI DXE / PostScript WASM (`arm32_openbmc_uefi_preboot.wasm`, clean-room Apache-2.0):** Native ARM32 Thumb-2 ELF32 binary compiled with LLVM (135 ARM32 instructions, 8 basic blocks, 0 unsupported) and lifted strictly via `lift_arm32_driver` (`janus_aot/pass76_os_security_and_mobile.py`), covering `OPENBMC_FIT`, pre-boot EDK2 UEFI DXE verification, and zero-import PostScript/PCL sandboxing.
- **Existing Demo Audio & UI Polish (3 rebuilt `.wasm` modules):** Added click-free 256-sample crossfade on song/revision switches (preserving strict Mode 0 mono `L === R`) plus live TDA8425 `WID:` meter to `x86_adlib_gold_opl3_studio.wasm` (`janus_aot/pass71_audio_pc.py`, preserving LGPL-2.1 Nuked-OPL3 + MIT opal + PD HSC verbatim); added 192-sample mode-switch crossfade and numeric SID filter readout to `m6502_c64_vic2_sid_6581_8580.wasm` (`janus_aot/pass64_real_software_wave2.py`, preserving MIT `invaders.prg` verbatim); fixed truncated `1:RGBI 2:NTSC` sidebar label in `x86_16_8088_cga_composite_pwm.wasm` (`janus_aot/pass67_wave3_audio_and_dos.py`, preserving MIT `DEMO.COM` verbatim); and updated stale `86 live` footer count in `docs/index.html` to `116 live`.

---

## 17. Pass 77: Iconic Upstream Open-Source Synths, Handhelds, Microcomputers, RISC-V 64 Cray-1 & Live Showcase Polish (8 New + 8 Polished `.wasm` Modules)

### New Permissive Upstream-Source Showcases (5 `.wasm` Modules)

- **1983 Yamaha DX7 / DX7II-FD 6-Op FM Synth (`x86_yamaha_dx7_msfa_fm.wasm`):**
  - **Upstream software:** `google/music-synthesizer-for-android` (MSFA Q24 fixed-point 6-operator FM synthesizer engine, 11 unmodified C++ `.cc` + 12 `.h` files + `COPYING` vendored in `janus_aot/fixtures_p77/msfa_dx7/`, commit `f67d41d313b7dc85f6fb99e79e515cc9d208cfff`, https://github.com/google/music-synthesizer-for-android).
  - **License:** Apache License 2.0.
  - **Builder:** `janus_aot/pass77_upstream_iconic.py` (strictly lifted x86-32 sequencer ELF32, 142 insns, 14 basic blocks, 0 unsupported, linked to unmodified MSFA C++ engine in zero-import WebAssembly with algorithm-exact modulator brightness control and Mode 2 topology).
- **2004 Sony PSP PlayStation Portable (`mips_psp_allegrex_gu_3d.wasm`):**
  - **Upstream software:** `pspdev/pspsdk` `samples/gu/cube/cube.c` (Copyright (c) 2005 Jesper Svennevid, vendored unmodified with `LICENSE` in `janus_aot/fixtures_p77/pspsdk_cube/`, commit `0fe4b31721d402ac9e83ee0699829a0ea7d84c4b`, https://github.com/pspdev/pspsdk).
  - **License:** BSD-3-Clause.
  - **Builder:** `janus_aot/pass77_upstream_iconic.py` (unmodified `cube.c` compiled natively to MIPS32 little-endian Allegrex ELF32, 879 MIPS32 insns, 155 basic blocks, 0 unsupported via `lift_mips_driver`; zero Sony PSP firmware/BIOS/SDK bytes).
- **1984 Amstrad CPC 464 / 6128 Z80 (`z80_amstrad_cpc_emu2149_ay.wasm`):**
  - **Upstream software:** `digital-sound-antiques/emu2149` (`emu2149.c`, `emu2149.h`, `LICENSE` by Mitsutaka Okazaki, vendored unmodified in `janus_aot/fixtures_p77/emu2149/`, commit `441f3dc295a9b82db16921461f0678b483db8304`, https://github.com/digital-sound-antiques/emu2149).
  - **License:** MIT License.
  - **Builder:** `janus_aot/pass77_upstream_iconic.py` (189 Z80 insns, 19 basic blocks, 0 unsupported via `lift_z80_driver` driving real 12-TET AY-3-8912 register writes and live arrow pitch modulation into unmodified `emu2149.c`).
- **1982 NEC PC-9801 / PC-9821 (`x86_nec_pc9801_opna_gdc.wasm`):**
  - **Upstream software:** `digital-sound-antiques/emu2413` (`emu2413.c`, `emu2413.h`, `LICENSE` by Mitsutaka Okazaki, vendored unmodified in `janus_aot/fixtures_p77/emu2413/`, commit `cfcf0386c8bc1eba283cd032c5e27e75ee10d94d`, https://github.com/digital-sound-antiques/emu2413).
  - **License:** MIT License.
  - **Builder:** `janus_aot/pass77_upstream_iconic.py` (160 x86-32 insns, 21 basic blocks, 0 unsupported via `lift_x86_driver` driving 6-channel YM2413 OPLL FM register writes with Key-Off/Key-On envelopes and live per-channel VU telemetry into unmodified `emu2413.c`).
- **2004 Nintendo DS Dual-Screen 3D (`arm32_nds_dual_screen_3d.wasm`):**
  - **Upstream software:** `viteo/small3dlib` (`small3dlib.h` + `carModel.h` by Miloslav Ciz / drummyfish, already vendored unmodified in `janus_aot/fixtures_p68_consoles/small3dlib/`, https://gitlab.com/drummyfish/small3dlib).
  - **License:** CC0-1.0 Public Domain.
  - **Builder:** `janus_aot/pass77_handheld_supercomputer.py` (unmodified `small3dlib.h` + `carModel.h` compiled natively to ARM32 Thumb-2 ELF32, 4,379 ARM32 insns, 545 basic blocks, 0 unsupported via `lift_arm32_driver`; zero Nintendo DS BIOS/firmware bytes).

### New Iconic Clean-Room Showcases (3 `.wasm` Modules, Apache-2.0)

- **1987 Sharp X68000 Manhattan Twin-Tower (`m68k_sharp_x68000_opm_arcade.wasm`):** Native Motorola 68000 big-endian binary (84 M68k insns, 25 basic blocks, 0 unsupported via `lift_m68k_driver`; `janus_aot/pass77_handheld_supercomputer.py`).
- **1976 Cray-1 Vector Supercomputer (`riscv64_cray1_vector_supercomputer.wasm`):** Native 64-bit RISC-V RV64IMAC ELF64 binary (172 RV64 insns executing a live 64-bit SAXPY vector-chaining kernel, 13 basic blocks, 0 unsupported via `lift_riscv64_driver`; `janus_aot/pass77_handheld_supercomputer.py`).
- **1973 Xerox PARC Alto (`x86_xerox_alto_parc_gui.wasm`):** Native x86-32 ELF32 binary (71 x86-32 insns, 20 basic blocks, 0 unsupported via `lift_x86_driver`; `janus_aot/pass77_handheld_supercomputer.py`).

### Existing Showcase Polish (8 Rebuilt `.wasm` Modules & Docs Count Alignment)

- **Inner-box margin & audio seam polish (`pass76_os_security_and_mobile.py`, `pass76_retro_and_handhelds.py`, `pass71_audio_pc.py`):** Fixed inner-box right-border text touches in `arm32_bt_patchram_hci_firewall.wasm` (Mode 0 & Mode 1), `x86_win31_win98_os2_warp.wasm` (Mode 1), `ppc_aix_netware_os9_servers.wasm` (Mode 1), `arm32_ios_armv7_android_gki.wasm` (Mode 2 widened Pocket PC LCD), `z80_sega_sms_gamegear_vdp.wasm` (Mode 1 & Mode 2), and `z80_cpm80_altair_kaypro.wasm` (Mode 1 Kaypro caption); added click-free 256-sample crossfades to `x86_gravis_gus_max_extreme.wasm` and `x86_sbawe_32_64_emu8000.wasm` (eliminating mode/song switch seams while keeping MIT `pocketmod.h`, MIT `tsf.h`, Zlib `tml.h`, and CC0/PD tracks verbatim) and smooth attack envelopes to `z80_cpm80_altair_kaypro.wasm`, `ppc_aix_netware_os9_servers.wasm`, and `arm32_bt_patchram_hci_firewall.wasm`.
- **Site, mobile CSS & documentation count alignment (`docs/index.html`, `docs/styles.css`, `docs/paper.html`, `docs/showcase.html`, `docs/explainer.html`, `README.md`):** Updated live showcase counts to 124 live zero-import `.wasm` demos (125 artifacts in `SHA256SUMS.txt`), clarified `32 CPU ISAs + PLC IL (33/33 lifters)`, updated stale counts in `docs/paper.html` and `README.md`, enabled narrow-viewport wrapping on `.wasm-license-pill`, pointed `ISA_DEMO_MAP["riscv64"]` to `cray1_vector_supercomputer`, and bumped cache-busters to `?v=77r2`.

---

## 18. Pass 78: Nine Flagship Retro Upstream Upgrades, 100% Live Visual Coverage, Audio/README Hygiene & Browser UX (11 Rebuilt `.wasm` Modules)

### Newly Vendored Permissive Upstream Fixtures (`janus_aot/fixtures_p78/`)

- **1985 Nintendo NES / Famicom (`nes_2a03_ppu_apu.wasm`, `upstream_binary`):**
  - **Upstream binary:** `xram64/falling-nes` (`falling.nes` 40,976 B NROM iNES cartridge + `LICENSE`, commit `52dcb8a951200562e696dfc2aba5d4d14edd0078`, https://github.com/xram64/falling-nes).
  - **License:** MIT License.
  - **Builder:** `janus_aot/pass78_retro_upstream_upgrades.py` (`build_p78_nes_falling_wasm`, strictly lifting 2,006 real Ricoh 2A03 6502 instructions across 558 basic blocks with 0 unsupported via `lift_6502_driver`; zero proprietary Nintendo ROM bytes).
- **1990 Super Nintendo / Super Famicom (`snes_65c816_mode7_spc700.wasm`, `upstream_source`):**
  - **Upstream source:** `angelo-wf/LakeSnes` (`snes/dsp.c`, `snes/dsp.h`, `LICENSE.txt` Sony S-DSP 8-channel BRR + 8-tap FIR echo engine, commit `9db90b86e46a377609305e298dd92d71cd1d4c8a`, https://github.com/angelo-wf/LakeSnes).
  - **License:** MIT License.
  - **Builder:** `janus_aot/pass78_retro_upstream_upgrades.py` (`build_p78_snes_lakesnes_dsp_wasm`, lifting 141 native WDC 65C816 instructions across 21 basic blocks with 0 unsupported via `lift_65c816_driver` driving unmodified `dsp.c`; zero proprietary Nintendo ROM bytes).
- **TI SN76489 PSG Engine (`janus_aot/fixtures_p78/emu76489/`):**
  - **Upstream source:** `digital-sound-antiques/emu76489` (`emu76489.c`, `emu76489.h`, `LICENSE` by Mitsutaka Okazaki, commit `bf4ac14ac580d6276341b3b821636d2c1d1b3c52`, https://github.com/digital-sound-antiques/emu76489).
  - **License:** MIT License.
  - **Used by:** `m6502_bbc_micro_sn76489.wasm` (paired with already-vendored unmodified 1993 MIT `mattgodbolt/onslaught` `Game.bin` + 5 DFS disc assets lifted to 2,781 MOS 6502 instructions / 663 basic blocks, `upstream_binary`, zero Acorn MOS/BASIC ROM bytes) and `z80_sega_sms_gamegear_vdp.wasm` (paired with already-vendored MIT `digital-sound-antiques/emu2413` `emu2413.c`, 194 Z80 instructions / 23 basic blocks, `upstream_source`).
- **1987 Sharp X68000 Manhattan Twin-Tower (`m68k_sharp_x68000_opm_arcade.wasm`, `upstream_source`):**
  - **Upstream source:** `aaronsgiles/ymfm` (`src/ymfm.h`, `src/ymfm_fm.h`, `src/ymfm_fm.ipp`, `src/ymfm_opm.h`, `src/ymfm_opm.cpp`, `LICENSE` by Aaron Giles, commit `7c14828549bcfc0fde5347aa32518eb25386d68b`, https://github.com/aaronsgiles/ymfm).
  - **License:** BSD-3-Clause License.
  - **Builder:** `janus_aot/pass78_retro_upstream_upgrades.py` (`build_p78_x68000_ymfm_opm_wasm`, lifting 161 Motorola 68000 instructions across 29 basic blocks with 0 unsupported via `lift_m68k_driver` writing real `$E90001/$E90003` YM2151 OPM register commands into unmodified `ymfm_opm.cpp`).

### Retro Upgrades Reusing Already-Vendored Permissive Upstream Engines

- **1982 Sinclair ZX Spectrum 48K / 128K (`z80_zx_spectrum_ula_ay.wasm`, `upstream_source`):** Lifted 350 Z80 instructions (59 blocks) driving unmodified MIT `digital-sound-antiques/emu2149` (`emu2149.c` at 1.7734 MHz AY-3-8912) via real `$FFFD/$BFFD` writes.
- **1985 Atari 520ST / 1040ST (`m68k_atari_st_shifter_ym2149.wasm`, `upstream_source`):** Lifted 191 Motorola 68000 instructions (44 blocks) driving unmodified MIT `digital-sound-antiques/emu2149` (`emu2149.c` at 2.0 MHz YM2149F) via real `$FF8800/$FF8802` writes.
- **1977 Apple II / IIe (`m6502_apple2_hires_speaker.wasm`, `upstream_source`):** Lifted 299 MOS 6502 instructions (68 blocks) driving Slot-4 Mockingboard (`$C400/$C401`) unmodified MIT `digital-sound-antiques/emu2149` alongside `$C030` speaker clicks.
- **1987 Acorn Archimedes A310 (`arm32_acorn_archimedes_riscos.wasm`, `upstream_source`):** Unmodified CC0-1.0 `viteo/small3dlib` (`small3dlib.h`) compiled natively to ARM32 Thumb-2 ELF32 (4,731 ARM32 instructions, 547 basic blocks, 0 unsupported) driving a Z-buffered 3D Lander landscape over the RISC OS iconbar.

### Audio Hygiene, 100% Visual Coverage & Showcase UX (`docs/app.js`, `docs/index.html`, `docs/styles.css`, `README.md`)

- **Pass 71 audio transient smoothing (`janus_aot/pass71_audio_pc.py`):** Added analog RC low-pass and slew smoothing to `x86_adlib_gold_opl3_studio.wasm` (preserving strict Mode 0 mono `L === R`) and `x86_gravis_gus_max_extreme.wasm`, bringing all steady-state and mode/song switch seams well below 2,500 while preserving unmodified LGPL-2.1 Nuked-OPL3, MIT `opal`, MIT `pocketmod.h`, and CC0/PD tracks.
- **100% live visual canvas coverage across all 124 showcases:** Added real guest-data-driven HiDPI 2D visualizers for all 13 previously text-only demos (`win64_tcc`, `macos_minisign`, `alpine_zstd16`, `alpine_lua54`, `alpine_jq18`, `alpine_sqlite3`, `alpine_riscv64_libz`, `alpine_s390x_libz`, `alpine_gzip`, `linux_x64`, `arm64`, `s390x`, `pdp11`) plus upgraded stereo oscilloscope/spectrum rendering for `mda_jx10` and checkerboard transparency backing for `alpine_libpng16`.
- **Deep linking, provenance filter pills, fullscreen exit control & documentation polish:** Added `#demo=<key>` and `?demo=<key>` shareable deep linking with `Copy Link`, live-counted provenance filter pills (`All`, `Upstream Binary`, `Upstream Source`, `Clean-Room`), fullscreen Escape/button recovery, clarified the Python CLI fixture catalogue copy versus the 124 live browser demos, removed all 23 em/en dashes from `README.md`, and bumped cache-busters to `?v=78`.

---

## 19. Pass 79 (v0.47.0 / Wave 41): Eight New Unmodified Upstream Third-Party OS Binaries Across 9 CPU ISAs (132 Live Browser Demos / 133 `.wasm` Modules)

Eight additional unmodified pre-compiled upstream third-party binaries were lifted strictly with zero unsupported instructions and packaged as zero-import WebAssembly browser demos (zero proprietary vendor binaries, zero closed-source SDKs):

- **Alpine Linux v3.25 ARMv7 Thumb-2 `libz.so.1.4` (`alpine_armv7_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Alpine Linux `zlib-1.4-r0.apk` (`armv7`, `libz.so.1.4`, 66,892 B, SHA-256 `da5dd062f7bb2334452e6da0fffccdd691a4a478a502c4bdadbb3c29bca0bca1`, https://www.zlib.net/).
  - **License:** zlib License (Jean-loup Gailly and Mark Adler).
- **Debian Ports PowerPC 32-bit Big-Endian `libz.so.1.3.2` (`debian_ppc_be_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian Ports `zlib1g` 1.3.2-4 (`powerpc`, `libz.so.1.3.2`, 132,760 B, SHA-256 `64cf07aa2501f62c6ab6cfc2a0b77d8ca8ee986dd220cec42ae23afecd33e6b3`, https://www.zlib.net/).
  - **License:** zlib License.
- **Debian Ports Motorola 68000 (`m68k`) Big-Endian `libz.so.1.3.2` (`debian_m68k_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian Ports `zlib1g` 1.3.2-4 (`m68k`, `libz.so.1.3.2`, 92,080 B, SHA-256 `cb342fb5e810445bf764c05f284d9d1d43aeaa7540fc9ddef9b3461e669da5c2`, https://www.zlib.net/).
  - **License:** zlib License.
- **Debian 10 Archive MIPS32 Big-Endian `libz.so.1.2.11` (`debian_mips_be_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian 10 `zlib1g` 1.2.11 (`mips`, `libz.so.1.2.11`, 112,208 B, SHA-256 `edc1634f99faae31c08e13b11595afd0a4f06599c25a87ca653aba47b0bfcaac`, https://www.zlib.net/).
  - **License:** zlib License.
- **Debian 12 MIPS32 Little-Endian `libz.so.1.2.13` (`debian_mips_le_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian 12 `zlib1g` 1.2.13 (`mipsel`, `libz.so.1.2.13`, 136,860 B, SHA-256 `49da5f1f94c7fc39334eeb91a76999afb2e41fd074e2f73057278d99b32df1b6`, https://www.zlib.net/).
  - **License:** zlib License.
- **Alpine Linux v3.25 x86-64 GNU `bc 1.08.2` (`alpine_bc_cli_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Alpine Linux `bc-1.08.2-r1.apk` (`x86_64`, `/usr/bin/bc`, 76,392 B, SHA-256 `c54c0af2f77bf09ba8c88e7951f73be1b895021bff6f1c6262445027299b82ee`, https://www.gnu.org/software/bc/).
  - **License & corresponding source:** GNU General Public License v3.0 or later (GPL-3.0-or-later, Philip A. Nelson / GNU Project); corresponding upstream source tarball at https://ftp.gnu.org/gnu/bc/bc-1.08.2.tar.gz and reproducible Apache-2.0 lifter script `janus_aot/upstream_linux_bc_cli_exec.py`.
- **Windows x86-64 & Windows ARM64 PE32+ `minisign.exe 2.0.1` (`win64_minisign_x64_upstream.wasm`, `win64_minisign_arm64_upstream.wasm`, `upstream_binary`):**
  - **Upstream binaries:** Official `jedisct1/minisign` 2.0.1 release archive (`minisign-2.0.1-win64.zip`, https://github.com/jedisct1/minisign): `x86_64/minisign.exe` (775,680 B, SHA-256 `6a77aa1044fcb96f507263baeca5e895193e41608de759ef8e8f7e6d210bf438`) and `arm64/minisign.exe` (653,312 B, SHA-256 `8d0475baa27cb2dd58cca996b25e9f21f13fb1e0e8647e0f66d83f45999d05e2`).
  - **License:** ISC License (Frank Denis).

---

## 20. Pass 79 R2: MSX2 Zero-Stall Fix, Smooth Continuous Loops, Photorealistic Handheld Hardware, Real Freeware Windows 3.1/98/OS/2/NT4 & Historical Display/Audio Authenticity (39 Rebuilt `.wasm` Modules)

### Newly Vendored Permissive Upstream Freeware (`janus_aot/fixtures_p79/`)

- **BSD-3-Clause `brenns10/minesweeper` (Stephen Brennan):**
  - **Upstream source:** `brenns10/minesweeper` (`src/minesweeper.h`, `src/minesweeper.c`, `LICENSE.txt`, commit `c7cadf1f7ed57d950b400d965a7d3bbab5e50bed`, https://github.com/brenns10/minesweeper).
  - **License:** BSD-3-Clause License.
  - **Used by:** `x86_win31_win98_os2_warp.wasm` (Mode 1 Windows 98 SE Minesweeper with live constraint-group `msw_ai()` solver, compiled to native i386 ELF32 and lifted via `lift_x86_driver`) and `ppc_le_prep_rs6000_nt4.wasm` (Mode 1 Windows NT 4.0 Workstation Minesweeper, compiled natively to PowerPC 32-bit LE ELF32 and lifted via `lift_ppc_driver`).
- **MIT `mpereira/tty-solitaire` (Marco Pereira):**
  - **Upstream source:** `mpereira/tty-solitaire` (`src/card.h`, `src/card.c`, `src/deck.h`, `src/deck.c`, `src/frame.h`, `src/frame.c`, `src/stack.h`, `src/stack.c`, `src/game.h`, `src/game.c`, `LICENSE`, commit `8401c4d287e6e6155ec1cd8f6e183f0af42de0b3`, https://github.com/mpereira/tty-solitaire).
  - **License:** MIT License.
  - **Used by:** `x86_win31_win98_os2_warp.wasm` (Mode 0 1992 Windows 3.1 Program Manager + Klondike Solitaire, compiled natively to i386 ELF32 and lifted strictly via `lift_x86_driver` with 0 unsupported instructions).
- **MIT `FlynnOwen/GOL-C` (Flynn Owen):**
  - **Upstream source:** `FlynnOwen/GOL-C` (`GOL.c`, `LICENSE`, commit `1e12d0478993ac4697b92181bd5019e583b04176`, https://github.com/FlynnOwen/GOL-C).
  - **License:** MIT License.
  - **Used by:** `x86_win31_win98_os2_warp.wasm` (Mode 2 1996 IBM OS/2 Warp 4 Workplace Shell + Conway's Game of Life Gosper Glider Gun / Soup, compiled natively to i386 ELF32 and lifted strictly via `lift_x86_driver`).
- **Windows NT 4.0 OpenGL 3D (`ppc_le_prep_rs6000_nt4.wasm`, `upstream_source`):** Reuses already-vendored unmodified CC0-1.0 `viteo/small3dlib` (`small3dlib.h` + `carModel.h`) compiled natively alongside BSD-3 `brenns10/minesweeper` into PowerPC 32-bit LE ELF32 (5,574 PPC32 LE instructions, 918 basic blocks, 0 unsupported, zero proprietary Microsoft/IBM ROM/OS bytes).

### Pass 79 Reliability, Visual & Historical Authenticity Upgrades

- **MSX2 zero-stall CPU fix & site-wide frame-time optimization:** Replaced MSX2's synchronous 280-frame warm-reboot loop with a post-boot RAM/VDP snapshot restore plus smooth 24-frame viewport crossfade (`z80_msx2_v9938_ay8910.wasm`), and optimized heavy frame rasterizers on Switch 1 (`arm64_switch_tegra_maxwell_3d.wasm`), N64 (`mips_n64_r4300i_rdp_3d.wasm`), Creative 3D Blaster Verite (`x86_creative_3dblaster_verite.wasm`), and 3DO (`arm32_3do_madam_cel_3d.wasm`).
- **Smooth continuous loops & audio continuity:** Fixed the site-wide `fb_sinf(x)` quadrant-folding discontinuity in `janus_aot/pass62_fb_and_dsp.py`, eliminated periodic wrap jumps on Cray-1, MSX2, Amstrad CPC, GameCube, AVX2 Super-Res, ZX Spectrum, Turing Bombe, Pendulum, Classic Mac, PalmPilot, Psion/Nokia, Xerox Alto, and Sony PSP, and smoothed audio output seams on Dreamcast, Commodore 64, and Vectrex.
- **Photorealistic handheld hardware & stage bezels:** Upgraded sculpted hardware housings, beveled screen lenses, subtle corner glass reflection, D-pads, glossy raised buttons, analog sticks, dot-matrix speaker grilles, hinges, and radial-glow LEDs across Nintendo DS, Sony PSP, PocketStation, Sega Game Gear, Switch 1, Switch 2, Virtual Boy, PalmPilot, Psion Series 5 / Nokia 9210, iOS ARMv7 / Compaq iPAQ (`janus_aot/pass79_hw_primitives.py`), plus physical DMG-01 Game Boy and Indigo GBA stage bezels in `docs/styles.css` & `docs/app.js`.
- **Historical display & acoustic authenticity:** Enforced era-accurate monochrome phosphor/LCD/1-bit palettes inside CRT/LCD screens (preserving physical hardware panels, switches, lamps, and overlays) and replaced anachronistic synth melodies with authentic mechanical/acoustic hardware soundscapes on vintage mainframes, minicomputers, terminals, and calculators (1975 DEC PDP-11/70, 1974 IMSAI 8080 / CP/M-80, 1973 Xerox Alto, 1976 Cray-1, 1964 IBM System/360, 1958 Soviet Setun, 1977 DEC VAX-11/780, 1983 Symbolics 3600, 1984 Classic 68k Mac, 1987 CM-2, 1980 Intel 8051 scope, 1981 Intel iAPX 432, 1995 Virtual Boy, 1996 PalmPilot, 1997 Psion Series 5, 1999 PocketStation, 1940 Turing Bombe, and 1837 Babbage Analytical Engine).

---

## 21. Pass 81: Playable Permissive FOSS Console Games (SNES, ZX Spectrum, Nintendo DS, Sony PSP, N64, PlayStation 1), AWE32/64 Rebalancing, Clinical Ultrasound Anatomy, 4 WWII Bombe Intercepts & Default AA/Anisotropic Filtering (`janus_aot/fixtures_p81/`)

### Newly Vendored Permissive Upstream Games (`janus_aot/fixtures_p81/`)

- **MIT `loic-laopane/Snes-game` (`coindash.sfc`):**
  - **Upstream source & binary:** `loic-laopane/Snes-game` (`coindash.sfc` 32,768 B LoROM, `main.asm`, `graphics_data.asm`, `LICENSE`, `README.md`, https://github.com/loic-laopane/Snes-game).
  - **License:** MIT License (Loic Laopane).
  - **Used by:** `snes_65c816_mode7_spc700.wasm` (lifted strictly via state-specialized 8/16-bit WDC 65C816 `lift_65c816_driver`, 726 65C816 instructions, 230 basic blocks, 0 unsupported, paired with unmodified MIT `angelo-wf/LakeSnes` `dsp.c` Sony S-DSP audio; zero proprietary Nintendo ROM bytes).
- **BSD-3-Clause `soiaf/FallingBlocks` (`fallingblocks.tap`):**
  - **Upstream source & binary:** `soiaf/FallingBlocks` (`fallingblocks.tap` 40,826 B, `fallingblocks.asm`, `license.txt`, `README`, https://github.com/soiaf/FallingBlocks).
  - **License:** BSD-3-Clause License (Peter McQuillan).
  - **Used by:** `z80_zx_spectrum_ula_ay.wasm` (lifted strictly via `lift_z80_driver`, 3,402 Z80 instructions, 1,179 basic blocks, 0 unsupported, with a clean-room 6-call ZX Spectrum ROM bridge and unmodified MIT `digital-sound-antiques/emu2149` AY-3-8912 PSG; zero Sinclair BASIC ROM bytes).
- **MIT `mdmrk/2048-nds` (`main.c`):**
  - **Upstream source:** `mdmrk/2048-nds` (`main.c`, `LICENSE`, `README.md`, https://github.com/mdmrk/2048-nds).
  - **License:** MIT License (Mark / mdmrk).
  - **Used by:** `arm32_nds_dual_screen_3d.wasm` (compiled natively to ARM32 ELF32 and lifted strictly via `lift_arm32_driver`, 1,832 ARM32 instructions, 290 basic blocks, 0 unsupported, inside the Pass 80 Nintendo DS clamshell; zero Nintendo DS BIOS/firmware bytes).
- **MIT `jeromeberg/paper-psp` (`src/*.c`, `include/*.h`):**
  - **Upstream source:** `jeromeberg/paper-psp` (`game.c`, `bot.c`, `area.c`, `entity.c`, `colors.c`, headers, `LICENSE.txt`, `README.md`, https://github.com/jeromeberg/paper-psp).
  - **License:** MIT License (Jerome Berg).
  - **Used by:** `mips_psp_allegrex_gu_3d.wasm` (compiled natively to MIPS32 Little-Endian Allegrex ELF32 and lifted strictly via `lift_mips_driver`, 3,652 MIPS32 instructions, 637 basic blocks, 0 unsupported, inside the Pass 80 Sony PSP-1000/3000 handheld shell; zero Sony PSP firmware bytes).
- **CC0-1.0 Public Domain `drummyfish/Anarch` (`game.h`, `raycastlib.h`, `levels.h`, `images.h`, `palette.h`, `sounds.h`, `constants.h`, `settings.h`, `texts.h`, `smallinput.h`):**
  - **Upstream source:** `drummyfish/Anarch` (`LICENSE`, https://codeberg.org/drummyfish/Anarch).
  - **License:** CC0-1.0 Universal Public Domain Dedication (Miloslav Ciz / drummyfish).
  - **Used by:** `mips_n64_r4300i_rdp_3d.wasm` (compiled natively to MIPS32 Big-Endian ELF32 and lifted strictly via `lift_mips_be_driver`, 17,940 MIPS32 BE instructions, 2,755 basic blocks, 0 unsupported, with N64 RDP 3-point bilinear filtering; zero Nintendo 64 IPL/SDK bytes).
- **MIT `OpenSNES` Breakout (`main.c`, `data.asm`):**
  - **Upstream source:** `OpenSNES/opensnes` Breakout example (`main.c`, `data.asm`, `LICENSE`, `README.md`, https://github.com/OpenSNES/opensnes).
  - **License:** MIT License (Ulrich Hecht, Alekmaul, and OpenSNES Contributors).
  - **Used by:** `mips_ps1_r3000a_gte_3d.wasm` (compiled natively to MIPS32 Little-Endian R3000A ELF32 and lifted strictly via `lift_mips_driver`, 1,067 MIPS32 instructions, 132 basic blocks, 0 unsupported, with PS1 GTE 3D perspective tilt; zero Sony PS1 BIOS bytes).

### Pass 81 Audio, Clinical DSP, Bombe, UX & 3D Filtering Upgrades

- **Sound Blaster AWE32 / AWE64 Gold (`x86_sbawe_32_64_emu8000.wasm`):** Boot directly into 4 genuine Public-Domain Mutopia classical `.mid` scores (Mozart Rondo Alla Turca K.331, Bach WTC Prelude No. 1, Beethoven Fur Elise, Chopin Prelude Op. 28 No. 4) through unmodified MIT `tsf.h` + Zlib `tml.h` + `florestan-subset.sf2`, re-voiced across AWE32, AWE64 Gold 20-bit S/PDIF, and EMU8000 resonant SVF modes with balanced stereo RMS, dynamic contrast (`floor/max < 0.25` across all 4 scores), zero steady-state slew clipping, and click-free mode/song/loop crossfades.
- **TI TMS320 Medical Ultrasound (`tms320_ultrasound_doppler_dsp.wasm`):** Upgraded B-mode sector scan to unmistakable Apical 4-Chamber Cardiac Echocardiogram (72 BPM) and organic 2nd-trimester Obstetric Fetal Profile (144 BPM) anatomy with acoustic speckle, BART Color-Flow Doppler, cm depth scale, TGC curve, Lead-II ECG, synchronized PW Spectral Doppler waterfall, and TMS320 Q15 MAC/FIR tap inspector.
- **1940 Turing-Welchman Bombe (`turing_1940_bletchley_bombe.wasm`):** Expanded to 4 historically verified WWII Enigma I/M3 intercepts (1941-07-07 Barbarossa, 1941-03-27 Cape Matapan, 1941-05 Atlantic Weather `WETTERVORHERSAGE`, and 1944-08-06 Operation Luettich / Mortain), each recovering a unique 1/17,576 Bombe stop with continuous-phase click-free relay acoustics (`maxSeam <= 250`).
- **Stage Controls UX & Default AA / Anisotropic Filtering (`docs/index.html`, `docs/styles.css`, `docs/app.js`, software 3D WASMs):** Docked interactive controls directly above the live stage, added `[` / `]` mode-cycling buttons and guarded keyboard shortcuts, collapsed Technical Details by default (`<details>`), enabled WebGL2 MSAA + trilinear mipmapping + up to 16x `EXT_texture_filter_anisotropic` by default on DirectX 4-Way Compare (live `uDetailTex` architectural micro-grain sampling on DX10/11/12 while keeping DX9 era-accurate) and PS5/PS4/PS3/PS2, and added depth-discontinuity silhouette AA, Xiaolin Wu antialiased edges (`fb_line_aa`), and analytic/grazing-angle anisotropic floor filtering across software-rasterized 3D showcases (PhysX 5.x, Creative 3D Blaster Verite, 3dfx Voodoo 2 SLI, SGI Indy, Sun SPARCstation, Cray-1, DEC AlphaStation, HP 9000 PA-RISC, and Sega Saturn).

---

## 22. Pass 82 (v0.48.0 / Wave 42): Six Additional Unmodified Upstream Third-Party OS Binaries Across 13 Live Browser WASM CPU ISAs (138 Live Browser Demos / 139 `.wasm` Modules)

Six additional unmodified pre-compiled upstream third-party shared libraries were lifted strictly with zero unsupported instructions, hardened with `--harden`, and compiled with `-mtail-call` into zero-import WebAssembly browser demos (expanding live unmodified upstream OS binary ISA coverage from 9 to 13 CPU ISAs: `x86_64`, `arm64`, `riscv64`, `s390x`, `armv7`, `powerpc_be`, `m68k`, `mips32_be`, `mips32_le`, plus `x86_32`, `sparc64`, `sparc32`, and `alpha_le`):

- **Alpine Linux v3.25 x86-32 (i386) `libz.so.1.4` (`alpine_x86_32_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Alpine Linux `zlib-1.4-r0.apk` (`x86`, `libz.so.1.4`, 103,808 B, SHA-256 `4dc68fb1d2f6003242a6151c2d26e3582fabc11646190630b8269d03bf3254b1`, https://www.zlib.net/).
  - **License:** zlib License (Jean-loup Gailly and Mark Adler).
- **Debian Ports UltraSPARC V9 (`sparc64`) Big-Endian `libz.so.1.3.2` (`debian_sparc64_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian Ports `zlib1g` 1.3.2-4 (`sparc64`, `libz.so.1.3.2`, 1,052,648 B, SHA-256 `6462a516943dcb06b1bf1af72f9a0717bfbd1f054206722d3d154fd803bf30bd`, https://www.zlib.net/).
  - **License:** zlib License.
- **Debian Archive SPARC V8 (`sparc`, 32-bit Big-Endian) `libz.so.1.2.7` (`debian_sparc32_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian Archive `zlib1g` 1.2.7 (`sparc`, `libz.so.1.2.7`, 92,320 B, SHA-256 `6d8e12d9056dfa9cc8e73b97b2a76324b01b80961f56f0a852f96fb0bacfdc75`, https://www.zlib.net/).
  - **License:** zlib License.
- **Debian Ports DEC Alpha AXP (`alpha`, 64-bit Little-Endian) `libz.so.1.3.2` (`debian_alpha_libz_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Debian Ports `zlib1g` 1.3.2-4 (`alpha`, `libz.so.1.3.2`, 133,568 B, SHA-256 `30bf9f3a17081b9c4bbc1f20c404b6b713a9559dc7a1b6a1870785f4251a667e`, https://www.zlib.net/).
  - **License:** zlib License.
- **Alpine Linux v3.25 x86-64 `libbz2.so.1.0.8` (`alpine_x64_libbz2_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Alpine Linux `libbz2-1.0.8-r6.apk` (`x86_64`, `libbz2.so.1.0.8`, 78,480 B, SHA-256 `790364d377669c0f29b6a39776d0bc1c65a3618eaba151cb7ca1d01f4514cdc8`, https://sourceware.org/bzip2/).
  - **License:** bzip2-1.0.6 BSD-style License (Julian Seward).
- **Alpine Linux v3.25 x86-64 `liblzma.so.5.8.5` (`alpine_x64_liblzma_upstream.wasm`, `upstream_binary`):**
  - **Upstream binary:** Alpine Linux `xz-libs-5.8.5-r0.apk` (`x86_64`, `liblzma.so.5.8.5`, 235,384 B, SHA-256 `48c8d516e692719e715211538ace89908cbb537915be129af5041c5e1479b846`, https://tukaani.org/xz/).
  - **License:** 0BSD License (Lasse Collin / XZ Utils / Igor Pavlov).

---

## 23. Pass 82 (Audio & Obscure Audio-SoC Expansion): Roland LA/Waveguide/Formant Synthesis Upgrade & Zhuhai JieLi AC7911B / Pi32v2 (`EM_PI32V2 = 0xF1`) Pocket Synthesizer (139 Live Browser Demos / 140 `.wasm` Modules)

- **Roland MT-32 / CM-32L / SCC-1 / SC-55 / SC-88 Pro Clean-Room Synthesis Upgrade (`x86_roland_mt32_sc88_studio.wasm`, `upstream_source`):**
  - **Builder:** `janus_aot/pass71_audio_pc.py` (`build_roland_mt32_sc88_wasm`).
  - **Synthesis upgrades (100% clean-room Apache-2.0; zero proprietary Roland ROM bytes, zero `empty32.fwsc` bytes):** Added per-family 15-45 ms Linear Arithmetic (LA) PCM-style attack transients (felt hammer, lip-buzz brass spit, bell tine chiff, slap fret pop, Shakuhachi/flute breath chiff, plectrum pluck, pipe-wind chiff), a 16-voice fractional-delay Karplus-Strong physical struck-string waveguide resonator with allpass stiffness dispersion for Acoustic Grand Piano, Harp/Guitar, and Slap Bass, and a 3-band parallel vocal formant filter bank (F1/F2/F3 vowel morphing across `/a/`, `/o/`, `/u/`, `/e/`, `/i/`) for Fantasia Choir and SC-88 Shimmer Vocal while preserving unmodified Zlib `tml.h`, PD Mutopia classical MIDI scores, and drone-free NoteOff/Bank-B voice release across all 6 hardware revisions.
- **Zhuhai JieLi AC7911B / `Pi32v2` Pocket Synthesizer (`pi32v2_jieli_fm1_pocket_synth.wasm`, `clean_room`):**
  - **ISA Lifter & Builder:** `janus_aot/lift_pi32v2.py` (`lift_pi32v2_driver`, `Pi32v2Asm`, `Pi32v2RefCPU`, ELF32 little-endian `EM_PI32V2 = 0xF1`) and `janus_aot/pass82_pi32v2_pocket_synth.py` (`build_p82_pi32v2_pocket_synth_wasm`).
  - **ISA documentation reference:** Instruction bitfield encodings for Zhuhai JieLi Technology's variable-length 16/32/48-bit `Pi32v2` architecture (16 GPRs `r0..r15`, 64-bit register pairs `r0_r1..r14_r15` DSP `muladd.s` MAC, Group-6 parallel `#` dual-issue, and native hardware `if (rA == #imm12s)` conditional blocks) follow the public Apache-2.0 Ghidra SLEIGH specifications from `quarkslab/ghidra-jieli` and `kagaimiq/ghidra-jieli` (https://github.com/quarkslab/ghidra-jieli). Zero proprietary JieLi SDK/ROM bytes and zero third-party closed-source firmware blobs are bundled.
  - **Interactive Hardware Shell (`docs/handheld_shells.js`, `docs/handhelds.css`):** Added a 13th bespoke physical interactive hardware shell modeling the M-VAVE FM-1 pocket FM synthesizer (cropped live color TFT screen, rotary encoders, tactile function buttons, and clickable 27-key mini-keyboard).

---

## 24. Trademarks & Licensing Notes

- **GNU GPL-2.0 source correspondence (`x64_doomgeneric_freedoom.wasm`):** Built directly from upstream `ozkl/doomgeneric` (commit `e257a09527062bfb986b6e5e0780839b6cbd5b71`, https://github.com/ozkl/doomgeneric) using the reproducible Apache-2.0 builder `janus_aot/wasm_demo_builders.py` (`janus-aot build-wasm-demo doomgeneric_freedoom`). Freedoom Phase 1 (`freedoom_e1m1.wad.gz`) is trimmed from official Freedoom v0.13.0 under its BSD-3-Clause license (zero proprietary id Software WAD data included).
- **Zero proprietary console BIOS or ROMs:** `m68k_neogeo_skylance.wasm` uses strictly MIT-licensed *EagleBIOS* (`sp-s2.sp1` and `000-lo.lo`) and MIT-licensed *Sky Lance* from `eaglesoftware777/neogeosdk`. `sm83_tobu_tobu_girl.wasm` lifts the MIT/CC-BY freeware ROM *Tobu Tobu Girl* directly with zero Nintendo boot-ROM bytes. `arm32_gba_arkanoid.wasm`, `mips_ps2_cubes_3d.wasm`, `ppc64_ps3_rsxkit_3d.wasm`, `x86_64_ps4_orbis_gnm_3d.wasm`, and `x86_64_ps5_prospero_rdna2_3d.wasm` lift strictly MIT-licensed open-source homebrew binaries and sources (`benoror/gbadev`, `glampert/ps2-homebrew`, `ricowp81/rsxkit`, `PS4-OpenGNM/opengnm`, and `badrrx/ProsperoCore`) against clean-room hardware bridges with zero proprietary Nintendo or Sony BIOS, firmware, keys, or SDK bytes.
- **Trademarks:** "VST" is a registered trademark of Steinberg Media Technologies GmbH. "Roland" and "JX-10" are trademarks of Roland Corporation. "Doom" is a registered trademark of id Software / ZeniMax Media Inc. "Neo Geo" is a registered trademark of SNK Corporation. "Game Boy" and "Game Boy Advance" are registered trademarks of Nintendo Co., Ltd. "PlayStation" is a registered trademark of Sony Interactive Entertainment Inc. "DirectX" and "Windows" are registered trademarks of Microsoft Corporation. "NVIDIA", "CUDA", and "PhysX" are registered trademarks of NVIDIA Corporation. "3dfx", "Voodoo", and "Glide" are historical trademarks of 3dfx Interactive / NVIDIA Corporation. All references on this site are descriptive historical/ABI identifiers only; no endorsement or affiliation is implied.

## Pass 83: Zhuhai JieLi Pi32v2 SLEIGH Audit & Apache-2.0 FM-1 6-Op Synthesis Fixture
- `quarkslab/ghidra-jieli` (`https://github.com/quarkslab/ghidra-jieli`, commit `e1bd070787`, Apache-2.0) derived from `kagaimiq/jielie` (Apache-2.0): audited for instruction bitfields only.
- `jvitkauskas/m-bootloader` (`https://github.com/jvitkauskas/m-bootloader`, commit `6e6aeaa62c`, MIT): clean-room reference for AC791N bootloader header and `.fwsc` identity prefix layout.
- `charlesvestal/fm1-amb` (`https://github.com/charlesvestal/fm1-amb`, commit `9157f76878`, MPL-2.0): verified MPL-2.0 license in root `LICENSE` and `LICENSING.md` (zero JieLi SDK blobs).
- `fm1_apache2_msfa_6op.elf` (`fixtures_p83_pi32v2/`): compiled via `jvitkauskas/pi32v2-llvm` (`pi32v2-23.1.7-3`, Apache-2.0 WITH LLVM-exception) from Apache-2.0 Dexed/MSFA C99 files (`fm_core.c`, `fm_op_kernel.c`, `fm_curve.c`, `fm_lfo.c`, `fm_sysex.c`; Copyright 2012-2019 Google Inc., Pascal Gauthier, Jean Pierre Cimalando) plus JANUS clean-room Apache-2.0 sequencer glue. Unlicensed top-level `NOVALENTI/fm1-polyseq` files were excluded after root license audit.

## Sprints 86 to 99: Permissive FreeBSD/OpenBSD OEM Drivers, Wave 1 Multi-ISA Probes & Desktop Games
- **Permissive OEM kernel driver headers (`scripts/lift_oem_bsd_drivers.py`, `benchmarks/oem_drivers_receipt.json`):** Verified SPDX headers and SHA-256 receipts from unmodified `freebsd/freebsd-src` (`sys/dev/nvme/nvme.h` BSD-2-Clause `f428a893e849`, `sys/dev/usb/controller/xhcireg.h` BSD-2-Clause `9594217057d7`, `sys/dev/igc/igc_regs.h` BSD-3-Clause `3dcdbe82b2ca`, `sys/dev/sound/pci/hda/hdac_reg.h` BSD-2-Clause `aac924cee053`, `sys/dev/pci/pcireg.h` BSD-2-Clause `747c24512322`) and `openbsd/src` (`sys/dev/pci/if_rgereg.h` ISC `84f794bc68ba`; Linux GPL-2.0 `r8169` and BSD-4-Clause advertising-clause `re(4)` strictly excluded and mutation-tested).
- **Wave 1 permissive upstream license & multi-ISA cross-lift audits (`scripts/build_ws4_wave1.py`, `benchmarks/wave1_upstream_receipt.json`):** Verified root `LICENSE` SHA-256s and multi-ISA LLVM 23 strict lifting (`x86_64`, `aarch64`, `armv7` ELF32 + Darwin Mach-O `0xFEEDFACE`, `mips_be`, `sparc`, `sparc64`, `s390x`, `avr`, `msp430`) referencing `microsoft/DirectX-Graphics-Samples` (MIT), `johannes-fetz/joengine` (MIT), `tianocore/edk2` (BSD-2-Clause-Patent), `apache/mynewt-nimble` (Apache-2.0), `FreeRTOS/FreeRTOS-Kernel` (MIT), `madler/zlib` (Zlib), and `nothings/stb` (MIT / Unlicense).
- **Desktop & handheld compatibility notices (`docs/assets/desktop/NOTICES.txt`):** MIT `softdorothy/Glypha3` (John Calhoun, PowerPC AOT + 68k), `Building Panic 1.07` (D-Yama), `Bang! Bang! 1.00` (David B. Lutton II), CC0 `lqs/retrotick`, and MIT `autc04/executor` (browser port by statico), plus strictly zero-`libogc` GameCube MIT `crater_crackdown.dol`.

## Pass 84 Wave 1 Permissive Upstream Swaps (27 Showcases)

The 27 live WebAssembly demos below compile and execute unmodified permissive open-source or public-domain
upstream C/C++ sources vendored under `janus_aot/fixtures_p84_wave1/` (with full root `LICENSE.txt` files and
SHA-256 `PROVENANCE.txt`), `janus_aot/fixtures_p64/`, and `janus_aot/fixtures_p77/msfa_dx7/`.
Zero proprietary vendor ROMs, BIOSes, keys, GPL-3.0, AGPL, BSD-4 advertising clauses, or non-commercial code.

- `directx_9_10_11_12` (`win64_directx_9_10_11_12.wasm`): Microsoft DirectX-Graphics-Samples (HelloTriangle HLSL + MiniEngine MathCommon.h) + JANUS DXBC/WebGL2 Bridge (MIT; https://github.com/microsoft/DirectX-Graphics-Samples).
- `saturn_sh2_vdp1_3d` (`sh2_saturn_vdp1_quads_3d.wasm`): Johannes Fetz (Jo Sega Saturn Engine jo_math.c) & buhman/saturn-examples (cube.cpp / raytracing.cpp) (BSD-3-Clause / MIT; https://github.com/johannes-fetz/joengine).
- `jieli_pi32v2_fm1_synth` (`pi32v2_jieli_fm1_pocket_synth.wasm`): Google Music Synthesizer for Android (MSFA DX7 sin.cc / exp2.cc) + JANUS JieLi Pi32v2 ELF32 (Apache-2.0; https://github.com/google/music-synthesizer-for-android).
- `sgi_indy_mips_iris_gl` (`mips_be_sgi_indy_iris_gl.wasm`): Brian Paul / Mesa Demos (glxgears gears.c) & Mark Adler (zlib adler32.c) (MIT / Public Domain / Zlib; https://gitlab.freedesktop.org/mesa/demos).
- `nextcube_m68k_dps_www` (`m68k_nextcube_dps_dsp56k.wasm`): Sean Barrett (nothings/stb stb_truetype.h), Tristan Grimmer (ProggyClean.ttf) & Mark Adler (zlib) (MIT / Zlib; https://github.com/nothings/stb).
- `sun_sparcstation_gx_v8` (`sparc_sun_sparcstation_gx.wasm`): Brian Paul / Mesa Demos (glxgears gears.c) & Mark Adler (zlib adler32.c) (MIT / Public Domain / Zlib; https://gitlab.freedesktop.org/mesa/demos).
- `dec_alphastation_21064_3d` (`alpha_dec_alphastation_3d.wasm`): Miloslav Ciz (drummyfish/small3dlib) & Brian Paul / Mesa Demos (gears.c) (CC0-1.0 / Public Domain; https://gitlab.com/drummyfish/small3dlib).
- `hp9000_parisc_gecko_712` (`parisc_hp9000_gecko_712.wasm`): JuliaMath / SunSoft FDLIBM (openlibm k_sin.c / k_cos.c) & Mark Adler (zlib adler32.c) (MIT / Zlib; https://github.com/JuliaMath/openlibm).
- `sun_ultra60_sparc64_creator3d` (`sparc64_sun_ultra60_creator3d.wasm`): Brian Paul / Mesa Demos (glxgears gears.c) & Mark Adler (zlib adler32.c) (MIT / Public Domain / Zlib; https://gitlab.freedesktop.org/mesa/demos).
- `mcs51_8051_gpib_instrument` (`mcs51_8051_gpib_instrument.wasm`): Jan Breuer (j123b567/scpi-parser scpi_utils.c) + JANUS Intel 8051 ROM (BSD-2-Clause; https://github.com/j123b567/scpi-parser).
- `xtensa_esp32_wifi_ble_devkit` (`xtensa_esp32_wifi_ble_devkit.wasm`): FreeRTOS-Kernel (list.c / list.h) & Espressif ESP-IDF (esp_rom_crc.h) (MIT / Apache-2.0; https://github.com/FreeRTOS/FreeRTOS-Kernel).
- `avr_atmega328p_arduino_uno` (`avr_atmega328p_arduino_uno.wasm`): FreeRTOS-Kernel (list.c / list.h) & Mark Adler (zlib adler32.c) (MIT / Zlib; https://github.com/FreeRTOS/FreeRTOS-Kernel).
- `pic18_picdem_industrial_lab` (`pic18_picdem_industrial_lab.wasm`): FreeRTOS-Kernel (list.c / list.h) & Yann Collet (Cyan4973/xxHash xxhash.h) (MIT / BSD-2-Clause; https://github.com/FreeRTOS/FreeRTOS-Kernel).
- `msp430_infusion_pump_medical` (`msp430_infusion_pump_medical.wasm`): FreeRTOS-Kernel (list.c / list.h) + JANUS TI MSP430 ELF32 (MIT; https://github.com/FreeRTOS/FreeRTOS-Kernel).
- `pdp11_70_unix_v7_rt11` (`pdp11_70_unix_v7_rt11.wasm`): Mark Adler (madler/zlib adler32.c) & Yann Collet (Cyan4973/xxHash xxhash.h) (Zlib / BSD-2-Clause; https://github.com/madler/zlib).
- `cpm80_altair_imsai_z80` (`z80_cpm80_altair_kaypro.wasm`): Marcelo Dantas (MockbaTheBorg/RunCPM cpm.h BDOS spec) & Mark Adler (zlib adler32.c) (MIT / Zlib; https://github.com/MockbaTheBorg/RunCPM).
- `palmpilot_palmos_68k_prc` (`m68k_palmpilot_palmos_prc.wasm`): Sean Barrett (nothings/stb stb_truetype.h), Tristan Grimmer (ProggyClean.ttf) & Mark Adler (zlib) (MIT / Zlib; https://github.com/nothings/stb).
- `symbian_psion_epoc_e32` (`arm32_symbian_psion_epoc_e32.wasm`): Sean Barrett (nothings/stb stb_perlin.h) & Mark Adler (madler/zlib adler32.c) (MIT / Zlib; https://github.com/nothings/stb).
- `plan9_beos_haiku_oglinux` (`x86_plan9_beos_oglinux.wasm`): Rob Pike & Ken Thompson / 9fans (plan9port rune.c UTF-8 codec) (MIT; https://github.com/9fans/plan9port).
- `ibm_aix_netware_os9_servers` (`ppc_aix_netware_os9_servers.wasm`): Yann Collet (Cyan4973/xxHash xxhash.h) & Mark Adler (madler/zlib adler32.c) (BSD-2-Clause / Zlib; https://github.com/Cyan4973/xxHash).
- `bluetooth_patchram_hci_firewall` (`arm32_bt_patchram_hci_firewall.wasm`): Apache Mynewt NimBLE (hci_common.h Bluetooth LE HCI protocol) & Mark Adler (zlib) (Apache-2.0 / Zlib; https://github.com/apache/mynewt-nimble).
- `ios_armv7_android_bilateral` (`arm32_ios_armv7_android_gki.wasm`): Sean Barrett (nothings/stb stb_perlin.h) & Mark Adler (madler/zlib adler32.c) (MIT / Zlib; https://github.com/nothings/stb).
- `openbmc_uefi_edk2_preboot` (`arm32_openbmc_uefi_preboot.wasm`): TianoCore EDK II (MdePkg BaseLib CheckSum.c UEFI checksum & CRC-32) (BSD-2-Clause-Patent; https://github.com/tianocore/edk2).
- `s390x` (`s390x_crc32_userspace.wasm`): Mark Adler (madler/zlib crc32.c compiled natively to IBM s390x ELF64) (Zlib; https://github.com/madler/zlib).
- `arm64` (`arm64_chacha20_modern.wasm`): Frank Denis / Daniel J. Bernstein (jedisct1/libsodium chacha20_ref.c compiled natively to ARM64 ELF64) (ISC; https://github.com/jedisct1/libsodium).
- `linux_x64` (`linux_x64_cli_syscall.wasm`): Rob Pike & Ken Thompson (9fans/plan9port rune.c) & Mark Adler (madler/zlib crc32.c) on Linux x86-64 ELF64 (MIT / Zlib; https://github.com/9fans/plan9port).
- `pdp11` (`pdp11_v7_1975.wasm`): Mark Adler (madler/zlib adler32.c) + 1975 DEC PDP-11 UNIBUS DP8390 Kernel (Zlib / Apache-2.0; https://github.com/madler/zlib).

### v1.5.0 Final Clean-Room to Upstream Provenance Wave (136/139 = 97.8% Upstream)

- **Philips CD-i 210 (`m68k_philips_cdi_mcd212.wasm`):** Lifted Motorola SCC68070/68000 bare-metal guest compiling unmodified MIT `vs-sr-dev/cdinet` CLUT7/font assets linked with unmodified Zlib `crc32.c` and `adler32.c` Green Book Mode-2 Form-1 EDC verification (zero Philips BIOS/CD-RTOS ROM bytes).
- **MIL-STD-1750A Avionics Flight Computer (`mil1750a_avionics_hud.wasm`):** Lifted 16-bit big-endian MIL-STD-1750A binary linked with unmodified MIT `JuliaMath/openlibm` (`k_sin.c`, `k_cos.c`) flight-attitude trigonometry and Zlib `adler32.c` MIL-STD-1553B telemetry verification.
- **1989 Intel i860 NeXTdimension (`i860_1989_dual_issue_pipeline.wasm`):** Lifted 48-word Intel i860 XR/XP dual-issue microcode linked with unmodified MIT `JuliaMath/openlibm` (`k_sin.c`, `k_cos.c`) 3D geometry math and Zlib `adler32.c` frame digest verification (zero NeXTSTEP ROM bytes).
- **TI TMS320 Medical Ultrasound DSP (`tms320_ultrasound_doppler_dsp.wasm`):** Lifted TI COFF TMS320C2x/C5x DSP binary linked with unmodified MIT `JuliaMath/openlibm` I/Q Doppler demodulation, BSD-2 `Cyan4973/xxHash`, and Zlib `adler32.c`.
- **Infineon TriCore AURIX ECU & Rail ETCS (`tricore_aurix_ecu_etcs.wasm`):** Lifted 32-bit `EM_TRICORE=44` ELF32 binary linked with unmodified MIT `FreeRTOS/FreeRTOS-Kernel` (`list.c`) real-time task scheduling and Zlib `crc32.c` CAN-FD / Eurobalise integrity checks.
- **1837 Babbage Analytical Engine (`babbage_1837_analytical_engine.wasm`):** Ada Lovelace's 1843 Public Domain Note G Bernoulli rational algorithm (Taylor's Scientific Memoirs, Vol. III) verified verbatim against columns V1..V24, linked with unmodified BSD-2 `Cyan4973/xxHash` and Zlib `adler32.c`.
- **Honest Clean-Room Boundary (3 remaining):** 1958 Soviet Setun (`setun_1958_balanced_ternary.wasm`), 1940 Turing-Welchman Bletchley Park Bombe (`turing_1940_bletchley_bombe.wasm`), and 1987 Thinking Machines CM-2 (`cm2_1987_hypercube_simd.wasm`) remain transparently labeled `clean_room` (no third-party redistributable binary ecosystem exists; formally archived in `PROVENANCE.md`).

### v1.6.0 WASI Preview 2 Component Adapter

- **Bytecode Alliance Wasmtime WASI Preview 1 to Preview 2 Command Adapter (`janus_aot/shims/wasi_snapshot_preview1.command.wasm`):**
  - **Upstream artifact:** Official Bytecode Alliance `wasmtime` release `wasi_snapshot_preview1.command.wasm` (52,226 B, SHA-256 `441be21720f376680b99bc15c03509da26368c7b28c346d24fef06e8e43dabc2`, https://github.com/bytecodealliance/wasmtime).
  - **License:** Apache-2.0 WITH LLVM-exception (Bytecode Alliance Contributors).
  - **Use:** Composed via `wasm-tools component new` when users select `--target wasip2` to emit runnable `wasi:cli/command@0.2.0` `.component.wasm` components verified live on `wasmtime`.

### v2.0.0 Unmodified Crypto, Hash & Multi-File Compiler Showcases (137/140 = 97.9% Upstream)

- `libsodium_xxhash` (`x64_libsodium_xxhash_upstream.wasm`): Frank Denis / Daniel J. Bernstein (`jedisct1/libsodium` `chacha20_ref.c`, ISC License, https://github.com/jedisct1/libsodium) and Yann Collet (`Cyan4973/xxHash` `xxhash.h`, BSD-2-Clause License, https://github.com/Cyan4973/xxHash) compiled natively to freestanding x86-64 ELF64 (`1,081` instructions, `0` unsupported) and lifted with `--harden` and WASM tail calls to verify RFC 8439 Section 2.4.2 ChaCha20-IETF + XXH32/XXH64 live in zero-import WebAssembly.
- `win64_tcc` (`win64_tcc_upstream.wasm`): Extended virtual filesystem in `i386-win32-tcc.exe` (LGPL-2.1-or-later, Fabrice Bellard & TinyCC Contributors) to compile multi-file C projects (`hello.c`, `helper.c`, `#include "helper.h"`) live in zero-import WebAssembly.
