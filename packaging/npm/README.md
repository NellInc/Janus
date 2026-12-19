# `@nellinc/janus-aot-web`

Zero-dependency JavaScript/TypeScript SDK for verifying and running zero-import JANUS-AOT WebAssembly binaries in browsers and Node.js 20+, plus embedding client-side 33-ISA binary lifting and 14-ISA Direct-WASM compilation via Pyodide.

## Quick Start

```js
import {
  verifySha256,
  auditWasmZeroImports,
  instantiateZeroImportWasm,
  createBrowserLifter,
} from "@nellinc/janus-aot-web";

// 1. Fail-closed verification & zero-import execution of any JANUS .wasm binary
const resp = await fetch("https://janusrecomp.org/assets/wasm/pdp11_v7_1975.wasm");
const bytes = new Uint8Array(await resp.arrayBuffer());
const audit = await auditWasmZeroImports(bytes);
console.log("zero imports:", audit.zeroImports, "sha256:", audit.sha256);

const { exports } = await instantiateZeroImportWasm(bytes, {
  expectedSha256: audit.sha256,
});
console.log("exports:", Object.keys(exports));

// 2. Embed client-side 33-ISA lifting + 14-ISA Direct-WASM compilation in any web page
const lifter = createBrowserLifter();
const liftRes = await lifter.liftBytes(guestBinaryBytes, "guest.elf", { harden: true });
console.log("lifted C lines:", liftRes.c_lines);
const wasmRes = await lifter.compileDirectWasm(guestBinaryBytes, "guest.elf", { harden: true });
console.log("direct WASM bytes:", wasmRes.wasmBytes?.byteLength);
```

## License

Apache-2.0. See [janusrecomp.org](https://janusrecomp.org/) and [github.com/NellInc/janus-aot](https://github.com/NellInc/janus-aot).
