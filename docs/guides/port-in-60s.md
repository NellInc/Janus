# Port a Foreign Binary in 60 Seconds

This guide walks through inspecting, lifting, hardening, and verifying a legacy binary with `janus-aot` v1.4.0 locally without Rosetta 2 (`JANUS_NO_ROSETTA=1`).

## 1. Install `janus-aot`

Install the zero-Python standalone executable via Homebrew (macOS ARM64 / Linux x86-64), Linux `.deb`/`.rpm`, Nix flake (`nix run github:NellInc/janus-aot`), multi-arch GHCR container (`ghcr.io/nellinc/janus-aot:1.4.0`), or from source:

```bash
brew install nellinc/tap/janus-aot
```

Verify the installed CLI:

```bash
janus-aot --help
```

## 2. Inspect Supported ISAs, Formats, and Built-In Fixtures

```bash
JANUS_NO_ROSETTA=1 janus-aot list --json
```

`JANUS-AOT` spans 33 CPU ISAs (plus IEC 61131-3 PLC Instruction List), 56 binary format parsers, and 144 output targets.

## 3. Lift and Harden a 1975 DEC PDP-11 Binary

```bash
JANUS_NO_ROSETTA=1 janus-aot convert unix_v7_pdp11_aout \
  --to host_native \
  --harden \
  --out-dir /tmp/janus_pdp11_out
```

Inspect the emitted C source under `/tmp/janus_pdp11_out`: every lifted block carries its original guest address, raw instruction bytes, disassembly comments, and all 5 universal `--harden` guards (`-11` canary/shadow-stack through `-15` loop fuel).

## 4. Verify Bit-Exact Native and Zero-Import WebAssembly Output

```bash
JANUS_NO_ROSETTA=1 janus-aot test-run unix_v7_pdp11_aout
JANUS_NO_ROSETTA=1 janus-aot recomp-wasm unix_v7_pdp11_aout --out /tmp/pdp11.wasm --harden --wasm-size-opt --verify
```

Every verification run checks both positive execution and negative/mutation controls so silent false greens fail closed.
