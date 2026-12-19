# Embed a Zero-Import or WASI WebAssembly Module

JANUS v1.3.0 emits standalone `wasm32` modules with zero host imports (`WebAssembly.Module.imports(mod).length === 0`) across `sandbox`, `posix` (with in-memory Virtual FS and Linux ELF `argv`), `vfb` (`320x200` RGBA32), and `vfb_audio` (`320x200` RGBA32 + 44.1 kHz stereo PCM) runtimes, plus optional `--target wasi` (`wasi_snapshot_preview1`) for `wasmtime`, `wasmer`, and Node.js `node:wasi`.

## 1. Lift and Compile with `recomp-wasm`

The `recomp-wasm` pipeline runs Pass (e)/(f) optimization (dead-flag elimination, block-local register caching, indirect-branch devirtualization, and fused `--harden` gates), Clang `-Oz`, `wasm-ld --no-stack-first --global-base=4096 --gc-sections --strip-all`, and Binaryen `wasm-opt -Oz --converge` while strictly rejecting `--traps-never-happen` (`-tnh`) so every `--harden` trap (`-11` through `-15`) survives optimization:

```bash
janus-aot recomp-wasm unix_v7_pdp11_aout \
  --out pdp11.wasm \
  --mode auto \
  --harden \
  --wasm-size-opt \
  --verify
```

For WASI Preview 1 (`_start` + `wasi_snapshot_preview1` imports only):

```bash
janus-aot recomp-wasm unix_v7_pdp11_aout \
  --out pdp11_wasi.wasm \
  --target wasi \
  --harden \
  --wasm-size-opt \
  --verify
```

## 2. Verify Zero Imports and Instantiate in JavaScript

```js
const bytes = await (await fetch("pdp11.wasm")).arrayBuffer();
const mod = await WebAssembly.compile(bytes);
if (WebAssembly.Module.imports(mod).length !== 0) {
  throw new Error("Refusing non-zero-import WASM module");
}
const instance = await WebAssembly.instantiate(mod, {});
const rc = instance.exports.janus_wasm_run_test();
console.log("Lifted return code:", rc);
```

## 3. Generate DWARF and Browser Source Map v3 (`.wasm.map`)

Use `janus_aot.sourcemap.emit_line_mapped_c` (`--emit-line-maps`) to emit `<module>.guest.asm`, `#line` directives for `llvm-dwarfdump`, and an ECMA-426 Base64-VLQ `<module>.wasm.map` mapping every C/WASM line back to the original guest virtual address.
