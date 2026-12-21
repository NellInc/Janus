# JANUS-AOT WASI Preview 2 JavaScript (`jco`) Host Example

Runs any JANUS-AOT lifted `wasi:cli/command@0.2.0` `.component.wasm` artifact inside Node.js 24 ESM using Bytecode Alliance `jco` (`@bytecodealliance/jco`).

## Quickstart

```bash
# 1. Lift any supported binary (or built-in showcase) to a WASI Preview 2 component
janus-aot recomp-wasm unix_v7_pdp11_aout --target wasip2 --harden --out ./guest.wasm

# 2. Install jco and preview2-shim
npm install

# 3. Transpile the validated .component.wasm to standard ESM + WebAssembly
npx jco transpile ./guest.component.wasm -o ./dist

# 4. Run the lifted binary inside Node.js ESM
node ./run_component.mjs ./dist/guest.component.js
```

All `--harden` containment guards (`-11` stack canary, `-12` memory bounds, `-13` forward-edge CFI, `-14` MMIO aperture, `-15` loop fuel budget) remain active inside the transpiled component.
