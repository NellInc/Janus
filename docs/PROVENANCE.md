# JANUS program collection

[Play the collection](collection/index.html) · [Build records](collection/Components.csv) · [Download the rebuild kit](collection/JANUS-Rebuild.zip) · [SHA-256](collection/SHA256SUMS)

The original 145 slots contain 137 original Apache-2.0 puzzles and eight retained builds with individual notices. The hosted gallery pairs each puzzle with a second original program that demonstrates a system technique. Earlier names and figures identify research subjects and historical slots. A replacement demonstrates the guest instructions and behaviour in its build record. It does not reproduce the former software or establish compatibility with the named console.

The [source edition](source-edition/index.html) checks traces, frames and input identities. The [state explorer](source-coverage/index.html) covers reachable states for the 137 originals. The [selected viewer](source-edition/Selected.html) checks 31 cases for the eight retained builds. Afterlight is a separate original study.

## D145 · SKALA

[Play Twin tapes](index.html#demo=D145) · [Open the standalone console](skala/index.html) · [Download the SKALA source kit](collection/JANUS-SKALA.zip)

This additional exhibit interprets the history of the SKALA monitoring system at Chernobyl Unit 4. [INSAG-7, Annex I, section I-4.3.2](https://pub.iaea.org/MTCD/publications/PDF/Pub913e_web.pdf#page=66) identifies the V-3M computer. JANUS statically recompiles an original game for the earlier VNIIEM-3. The [1968 Tartu programming guide](https://hdl.handle.net/10062/112736) documents the six instruction forms used in its 412-word program. [Dolkart describes the modernization](https://jurnal.vniiem.ru/text/124/55.pdf#page=4) that produced the V-3M. Binary compatibility with that revision remains unverified. The cabinet and weather satellite records are fictional. There is no recovered plant software or reactor model.

The kit includes the game, records, assembler, recompiler, independent C checks and a page-by-page encoding guide. Extract it, open the kit directory and run `python3 -B verify.py` with Node.js and Clang available. Compare the [WebAssembly module](skala/D145.wasm) against SHA-256 `f0fb2f22825c0d2c7ad5780cdf04832d2c8b1dbbb2cf2e71790fd7e892cd54be`. The kit has a separate entry in the [download checksums](collection/SHA256SUMS).

## Games

[Climb Sunpeak](index.html?play=games#demo=D015), [play Lily Lantern](index.html?play=games#demo=D046) or [race Basalt Canyon](index.html?play=games#demo=D041). Extract the [Games kit](collection/JANUS-Games.zip) to play offline, compare the winning sequences and rebuild the original programs with Python, Node.js and Clang. The kit contains Games.html, Games.csv, the game sources, guest images, listings and native traces. Check the kit against [the distribution checksums](collection/SHA256SUMS).

Every replacement slot offers a new game. The 137 games pair 15 rule sets with different tools, boards, pixel art and sound patches. The guest procedure handles movement, collisions, tools, progress, time limits, scores, the outcome and sound cues. The browser handles controls, timing, graphics and sound synthesis. Use **Watch a win**, pause, then **Step** to inspect one calculation at a time. The control advances one whole game update. The selector reveals a calculation within it.

These are original, callable game procedures under documented entry conditions. 133 use machine code. Four use Setun trit sheets, decimal card notation, a PLC instruction list and PTX. There are 117 CPU, selected processor, software or coprocessor targets, 16 host or front-end choices and four other inputs. Some gallery subjects have no CPU of their own. See the inspector and Games.csv for each role. The images require a caller. They do not establish boot, peripheral fidelity or timing on a stock machine.

The static recompiler specializes recognized instruction groups into straight-line WebAssembly with no imports. It retains the memory effects observed by the game. Each load verifies the winning input sequence against an 80-byte-per-move trace from a separate C build of the same rules. The kit includes external disassembler checks for 122 programs, with limited operand coverage on MCS-96, and separate field or notation checks for the other 15. These checks cannot independently establish every instruction on physical hardware.

## Arcade

[Race Amber Motorway](index.html?play=arcade#demo=D015), [fly Mosslight](index.html?play=arcade#demo=D046) or [download the complete kit](collection/JANUS-Arcade.zip). Extract it and open Arcade.html offline. Use **Inspect this move** during play to follow a real input through the compiled arithmetic and try your own values.

The 137 courses use eight game formats. Each has its own guest input and five straight-line blocks for steering, separation, route, drift and points. JANUS lifts the selected arithmetic into Carrier CM-IR and emits import-free WebAssembly. The host supplies the 50 Hz clock, player controls, hit thresholds, lives, optional effects and drawing. Course samples also come from the companion study. Its CPU and the puzzle's CPU can differ from the arcade target.

The kit lists the exact role of each input in Arcade.csv. There are 117 CPU, selected processor, coprocessor or software targets, 16 reference hosts, peripheral hosts or front ends, and four other inputs. Those four are Setun trit words, Analytical Engine card notation, PLC instruction list and PTX. Seven courses add bounded operations on logic, basis bits, fixnums or a single field. These are original programs with specific entry conditions and an observable low byte.

The public verifier compares 2,805,760 output bytes with a separate native C calculation. It also compares each final inspection step with its game block. The kit includes a direct lift from the supplied guest files, a separate assembly path, deterministic play tests, references, and checks using LLVM and Capstone or explicit field rules. See README.md in the kit for the exact commands.

## System studies

[Open the gallery](index.html#demo=D015) or [download the study kit](collection/JANUS-Studies.zip). Open `Guide.html` from the kit to run the 32 reference cases per study offline. Each study has its own freestanding guest C source, ELF, ROM, translated C, Wasm module and native reference. The eight primary guest targets are x86-64, ARM Thumb, AArch64, RV64, big- and little-endian MIPS, big-endian PowerPC and s390x. The system being illustrated may use a different processor.

For 36 studies, [the live player](index.html#demo=D038) also checks a separately assembled implementation on a second CPU. The additional guests include 6502, Z80, 68000, PDP-11, VAX, i386, SPARC V8 and SPARC V9. The study kit lists the mappings and includes the assembly, raw images, translations and checks. Run `python3 -IB cross/build_pair.py ../JANUS-Rebuild.zip ../second-guests` from the extracted study kit to repeat the comparison.

The browser displays four byte channels from 256 guest calls per frame. The art, input handling and short optional test sounds run in the host. Open the trace below a display to pin a frame and see which returned bytes change as you adjust the controls. The byte order shows how the primary guest would store the word. Use the study inspector to save a frame or check all 137 recorded native results. Each challenge measures the guest output at a fixed frame. From the extracted study kit, run the following commands with Node and Python. Replace the frame filename with the saved file. The frame check requires native Clang. The last command uses the compiler from the main rebuild kit.

    node verify.cjs
    node targets.cjs
    python3 -IB frame.py D013-frame-104.json
    python3 -IB build.py ../JANUS-Rebuild.zip ../all-studies

The guest and native compilations test the numeric workload. These checks do not certify complete historical software, device compatibility or visual equivalence. The existing standalone viewers and state diagrams refer to the companion programs.

## Independent build

Compare the downloaded ZIP with SHA256SUMS before extraction. Read README.md inside for the open toolchain and pinned versions. From the extracted directory, use fresh output directories.

    python3 -IB rebuild.py --check
    python3 -IB rebuild.py ../tideglass --only D013
    python3 -IB rebuild.py ../all --fetch-zlib

D127 requires one external zlib source file. The last command retrieves the pinned crc32.c and verifies its digest. The README also documents how to supply it offline. The source kit includes program and compiler notices. A hash match establishes identity, not a licence grant.

The [historical record](https://github.com/NellInc/Janus/blob/7d162895316cebfa3bb264a9bb81f87f1398fd8b/docs/PROVENANCE.md) describes the earlier research gallery.
