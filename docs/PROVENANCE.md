# JANUS program collection

[Play the collection](collection/index.html) · [Build records](collection/Components.csv) · [Download the rebuild kit](collection/JANUS-Rebuild.zip) · [SHA-256](collection/SHA256SUMS)

The 145 slots contain 137 original Apache-2.0 puzzles and eight retained builds with individual notices. The hosted gallery pairs each puzzle with a second original program that demonstrates a system technique. Earlier names and figures identify research subjects and historical slots. A replacement demonstrates the guest instructions and behaviour in its build record. It does not reproduce the former software or establish compatibility with the named console.

The [source edition](source-edition/index.html) checks traces, frames and input identities. The [state explorer](source-coverage/index.html) covers reachable states for the 137 originals. The [selected viewer](source-edition/Selected.html) checks 31 cases for the eight retained builds. Afterlight is a separate original study.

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
