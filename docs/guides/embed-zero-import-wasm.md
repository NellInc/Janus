# Embed a Zero-Import WebAssembly Module

JANUS emits standalone `wasm32` modules with zero host imports (`WebAssembly.Module.imports(mod).length === 0`) so lifted binaries execute inside any browser or server sandbox with zero ambient authority.

## 1. Compile Lifted C with `recomp-wasm`

The `recomp-wasm` pipeline applies Clang `-Oz -flto=full`, `wasm-ld --no-stack-first --global-base=4096 --gc-sections --strip-all`, and Binaryen `wasm-opt -Oz --converge` while strictly rejecting `--traps-never-happen` (`-tnh`) so every `--harden` trap survives optimization:

```bash
janus-aot recomp-wasm lifted_module.c \
  --out lifted_module.wasm \
  --export janus_entry
```

## 2. Verify Zero Imports and Instantiate in JavaScript

```js
const bytes = await (await fetch("lifted_module.wasm")).arrayBuffer();
const mod = await WebAssembly.compile(bytes);
if (WebAssembly.Module.imports(mod).length !== 0) {
  throw new Error("Refusing non-zero-import WASM module");
}
const instance = await WebAssembly.instantiate(mod, {});
const rc = instance.exports.janus_entry();
console.log("Lifted exit code:", rc);
```

## 3. Generate DWARF and Browser Source Map v3 (`.wasm.map`)

Use `janus_aot.sourcemap.emit_line_mapped_c` (`--emit-line-maps`) to emit `<module>.guest.asm`, `#line` directives for `llvm-dwarfdump`, and an ECMA-426 Base64-VLQ `<module>.wasm.map` mapping every C/WASM line back to the original guest virtual address.
