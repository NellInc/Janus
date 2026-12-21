/**
 * @nellinc/janus-aot-web v2.0.0
 * Universal zero-dependency ESM SDK for:
 *  - Fail-closed WebCrypto SHA-256 verification (`verifySha256`)
 *  - Zero-import WebAssembly auditing & instantiation (`auditWasmZeroImports`, `instantiateZeroImportWasm`)
 *  - Client-side 33-ISA binary lifting & 14-ISA Direct-WASM compilation in Pyodide (`createBrowserLifter`, `liftBytes`, `compileDirectWasm`)
 *
 * License: Apache-2.0
 */

const DEFAULT_PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.27.5/full/";
const DEFAULT_BUNDLE_URL = "https://janusrecomp.org/assets/janus_browser_lifter.zip";
const DEFAULT_BUNDLE_SHA_URL = "https://janusrecomp.org/assets/janus_browser_lifter.sha256";

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

/**
 * Compute lowercase hex SHA-256 digest via WebCrypto (`globalThis.crypto.subtle`).
 * If `expectedHex` is provided, throws on mismatch (fail-closed).
 */
export async function verifySha256(input, expectedHex) {
  const bytes = toUint8Array(input);
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("WebCrypto crypto.subtle is unavailable in this environment");
  }
  const slice = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", slice);
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  if (expectedHex !== undefined && expectedHex !== null && String(expectedHex).trim() !== "") {
    const want = String(expectedHex).trim().toLowerCase();
    if (hex !== want) {
      throw new Error(`SHA-256 mismatch: expected ${want}, got ${hex}`);
    }
  }
  return hex;
}

/**
 * Compile and inspect a `.wasm` binary, verifying zero host imports.
 */
export async function auditWasmZeroImports(input) {
  const bytes = toUint8Array(input);
  const [module, sha256] = await Promise.all([WebAssembly.compile(bytes), verifySha256(bytes)]);
  const imports = WebAssembly.Module.imports(module);
  const exports = WebAssembly.Module.exports(module);
  return {
    ok: imports.length === 0,
    zeroImports: imports.length === 0,
    importCount: imports.length,
    imports,
    exportCount: exports.length,
    exports,
    byteLength: bytes.byteLength,
    sha256,
    module,
  };
}

/**
 * Fail-closed verifier and instantiator for zero-import JANUS-AOT `.wasm` modules.
 */
export async function instantiateZeroImportWasm(input, options = {}) {
  const bytes = toUint8Array(input);
  const audit = await auditWasmZeroImports(bytes);
  if (options.expectedSha256) {
    const want = String(options.expectedSha256).trim().toLowerCase();
    if (audit.sha256 !== want) {
      throw new Error(`SHA-256 mismatch: expected ${want}, got ${audit.sha256}`);
    }
  }
  if (!audit.zeroImports) {
    throw new Error(`Refused to instantiate WASM with ${audit.importCount} host import(s)`);
  }
  const instance = await WebAssembly.instantiate(audit.module, {});
  return {
    module: audit.module,
    instance,
    exports: instance.exports,
    sha256: audit.sha256,
    byteLength: audit.byteLength,
    exportCount: audit.exportCount,
  };
}

/**
 * Fetch a `.wasm` URL, verify its SHA-256 digest via WebCrypto, assert 0 host imports,
 * and instantiate the module cleanly.
 */
export async function loadVerifiedWasm(url, expectedSha256, fetchInit) {
  const resp = await fetch(url, fetchInit);
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} fetching ${url}`);
  }
  const buf = await resp.arrayBuffer();
  return instantiateZeroImportWasm(buf, { expectedSha256 });
}

function loadScriptOnce(url, globalCheck) {
  return new Promise((resolve, reject) => {
    if (globalCheck && globalCheck()) {
      resolve();
      return;
    }
    if (typeof document === "undefined") {
      reject(new Error("Browser DOM is required to dynamically load Pyodide"));
      return;
    }
    const s = document.createElement("script");
    s.src = url;
    s.async = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error(`Failed to load script ${url}`));
    document.head.appendChild(s);
  });
}

/**
 * Create a reusable client-side Pyodide binary lifter bound to a SHA-256 verified
 * `janus_browser_lifter.zip` bundle.
 */
export function createBrowserLifter(config = {}) {
  const pyodideIndexUrl = config.pyodideIndexUrl || DEFAULT_PYODIDE_URL;
  const bundleUrl = config.bundleUrl || DEFAULT_BUNDLE_URL;
  const bundleSha256Url = config.bundleSha256Url || DEFAULT_BUNDLE_SHA_URL;
  let readyPromise = null;

  async function init() {
    if (readyPromise) return readyPromise;
    readyPromise = (async () => {
      if (typeof globalThis.loadPyodide !== "function") {
        await loadScriptOnce(`${pyodideIndexUrl}pyodide.js`, () => typeof globalThis.loadPyodide === "function");
      }
      const pyodide = await globalThis.loadPyodide({ indexURL: pyodideIndexUrl });
      const shaResp = await fetch(bundleSha256Url, { cache: "no-cache" });
      if (!shaResp.ok) throw new Error(`HTTP ${shaResp.status} fetching ${bundleSha256Url}`);
      const expectedSha = (await shaResp.text()).trim();
      if (!/^[a-f0-9]{64}$/i.test(expectedSha)) {
        throw new Error("Invalid SHA-256 manifest for janus_browser_lifter.zip");
      }
      const sep = bundleUrl.includes("?") ? "&" : "?";
      const zipResp = await fetch(`${bundleUrl}${sep}v=${expectedSha}`);
      if (!zipResp.ok) throw new Error(`HTTP ${zipResp.status} fetching ${bundleUrl}`);
      const zipBuf = await zipResp.arrayBuffer();
      await verifySha256(zipBuf, expectedSha);
      pyodide.unpackArchive(zipBuf, "zip", { extractDir: "/janus_pkg" });
      await pyodide.runPythonAsync(`
import sys, json
if "/janus_pkg" not in sys.path:
    sys.path.insert(0, "/janus_pkg")
from janus_aot.browser_lifter import inspect_and_lift_bytes, compile_direct_wasm_bytes

def _sdk_lift(raw_proxy, filename, harden, strict, opt_hot_loops):
    return json.dumps(inspect_and_lift_bytes(
        bytes(raw_proxy.to_py()),
        filename=str(filename),
        harden=bool(harden),
        strict=bool(strict),
        embed_image=False,
        opt_hot_loops=bool(opt_hot_loops),
    ))

def _sdk_compile_wasm(raw_proxy, filename, harden, strict, opt_hot_loops):
    return json.dumps(compile_direct_wasm_bytes(
        bytes(raw_proxy.to_py()),
        filename=str(filename),
        harden=bool(harden),
        strict=bool(strict),
        opt_hot_loops=bool(opt_hot_loops),
    ))
`);
      return pyodide;
    })();
    readyPromise.catch(() => {
      readyPromise = null;
    });
    return readyPromise;
  }

  async function liftBytes(input, filename = "input.bin", options = {}) {
    const bytes = toUint8Array(input);
    const pyodide = await init();
    const fn = pyodide.globals.get("_sdk_lift");
    try {
      return JSON.parse(fn(
        bytes,
        filename,
        options.harden !== false,
        options.strict !== false,
        options.optHotLoops !== false,
      ));
    } finally {
      fn.destroy();
    }
  }

  async function compileDirectWasm(input, filename = "input.bin", options = {}) {
    const bytes = toUint8Array(input);
    const pyodide = await init();
    const fn = pyodide.globals.get("_sdk_compile_wasm");
    try {
      const res = JSON.parse(fn(
        bytes,
        filename,
        options.harden !== false,
        options.strict !== false,
        options.optHotLoops !== false,
      ));
      if (res.ok && res.wasm_b64) {
        const binStr = atob(res.wasm_b64);
        const wasmBytes = new Uint8Array(binStr.length);
        for (let i = 0; i < binStr.length; i++) wasmBytes[i] = binStr.charCodeAt(i);
        res.wasmBytes = wasmBytes;
      }
      return res;
    } finally {
      fn.destroy();
    }
  }

  return { init, liftBytes, compileDirectWasm };
}

let defaultLifter = null;

export async function liftBytes(input, filename = "input.bin", options = {}) {
  if (!defaultLifter) defaultLifter = createBrowserLifter(options);
  return defaultLifter.liftBytes(input, filename, options);
}

export async function compileDirectWasm(input, filename = "input.bin", options = {}) {
  if (!defaultLifter) defaultLifter = createBrowserLifter(options);
  return defaultLifter.compileDirectWasm(input, filename, options);
}
