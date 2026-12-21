# JANUS Live Browser Showcase Provenance Ledger

Every live demo on `https://janusrecomp.org` executes as a zero-import WebAssembly binary verified fail-closed in the visitor's browser via WebCrypto SHA-256 against `docs/assets/wasm/SHA256SUMS.txt`. Zero proprietary BIOS images, zero proprietary ROM dumps, and zero commercial firmware blobs are bundled anywhere in the repository or website.

## Coverage Summary (v2.0.0)

| Provenance Tier | Count | Share | Definition |
| :--- | ---: | ---: | :--- |
| **Upstream Binary** | 52 | 37.1% | Unmodified third-party prebuilt binary, ROM, library, or FPGA/PLD bitstream lifted directly by JANUS-AOT |
| **Upstream Source** | 85 | 60.7% | Unmodified third-party open-source or public-domain source code compiled for the target CPU ISA and lifted by JANUS-AOT |
| **Clean-Room Guest** | 3 | 2.1% | Clean-room guest program written specifically for an architecture with no public permissive third-party binary ecosystem |
| **Total Live Demos** | **140** | **100.0%** | **137/140 (97.9%) unmodified permissive upstream binaries or source** |

Full per-module licenses, upstream URLs, and copyright attributions live in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and are pinned cryptographically in `docs/data/catalog_manifest.json`.

## Formal Archive of the Final 3 Clean-Room Guests

Three historical and esoteric architectures in the showcase intentionally remain labeled `clean_room` rather than claiming upstream provenance where no legal public third-party binary corpus exists:

1. **1958 Soviet Setun Balanced Ternary (`setun_1958_balanced_ternary.wasm`, key `setun_1958_balanced_ternary`)**
   - **Architecture:** Nikolay Brusentsov's 1958 Moscow State University balanced ternary (`{-1, 0, +1}`) machine with 9-trit and 18-trit instructions and magnetic drum storage.
   - **Why Clean-Room:** Original Setun paper-tape programs from MSU (1958 to 1965) were published only as Russian manual listings without a surviving public-domain machine-tape archive or permissive open-source binary distribution. Our demo lifts a clean-room balanced-ternary trit-deck program directly through JANUS-AOT's ternary/esoteric lifting pipeline and executes balanced-ternary arithmetic and ferrite-drum visualization live in zero-import WebAssembly.

2. **1940 Turing-Welchman Bletchley Park Bombe (`turing_1940_bletchley_bombe.wasm`, key `turing_1940_bletchley_bombe`)**
   - **Architecture:** Electro-mechanical cryptanalytic diagonal-board and rotor-bank machine designed by Alan Turing and Gordon Welchman at Bletchley Park.
   - **Why Clean-Room:** The Bombe was a relay-and-commutator electro-mechanical solver configured by plugboard menus rather than a stored-program microprocessor with compiled machine code. Our demo pairs real historical Enigma I rotor wirings (Wehrmacht Rotors I through V and Reflector B, public historical specifications) and four historical WWII Ultra intercept cribs with a clean-room lifted C/WASM solver implementing the diagonal-board closure test.

3. **1987 Thinking Machines Connection Machine CM-2 (`cm2_1987_hypercube_simd.wasm`, key `cm2_1987_hypercube_simd`)**
   - **Architecture:** 12-dimensional hypercube bit-serial SIMD supercomputer driven by a front-end host emitting Paris (Parallel Instruction Set) micro-operations across up to 65,536 1-bit processors.
   - **Why Clean-Room:** Thinking Machines' Paris microcode, C* compiler runtime, and StarLisp binaries were proprietary commercial software never released under an open-source license. Our demo lifts a clean-room 12D hypercube SIMD router and 512-LED front-panel simulator with zero Thinking Machines code or ROMs.

## Verification Policy

- Every `.wasm` artifact is audited by `scripts/audit_legal_clearance.py` and `scripts/check_parity.py`.
- Any future permissive public-domain discovery for Setun paper tapes or CM-2 open-source benchmarks can upgrade those entries from `clean_room` to `upstream_binary` or `upstream_source` while preserving the same zero-import cryptographic verification contract.
