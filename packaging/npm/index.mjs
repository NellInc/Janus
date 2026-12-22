/**
 * @nellinc/janus-aot-web v2.1.0
 * Universal zero-dependency ESM SDK for:
 *  - Fail-closed WebCrypto SHA-256 verification (`verifySha256`)
 *  - Zero-import WebAssembly auditing & instantiation (`auditWasmZeroImports`, `instantiateZeroImportWasm`)
 *  - Portable `JNST v2` cross-runtime capsule codec & tamper-seal verification (`encodeCapsuleV2`, `parseCapsuleV2`)
 *  - SourceMap v3 Base64 VLQ resolver (`resolveSourceMapLine`)
 *  - Dedicated Web Worker async runner (`createJanusWorker`)
 *  - Client-side 33-ISA binary lifting, decompilation, security audit & 14-ISA Direct-WASM compilation in Pyodide
 *
 * License: Apache-2.0
 */

const DEFAULT_PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.27.5/full/";
const DEFAULT_BUNDLE_URL = "https://janusrecomp.org/assets/janus_browser_lifter.zip";
const DEFAULT_BUNDLE_SHA_URL = "https://janusrecomp.org/assets/janus_browser_lifter.sha256";

export const CAPSULE_FLAG_ZLIB = 1 << 0;
export const CAPSULE_FLAG_HARDENED = 1 << 1;

const ARCH_ID_TO_NAME = {
  1: "x86_64", 2: "arm64", 3: "riscv64", 4: "pdp11", 5: "m68k", 6: "x86_32", 7: "arm32",
  8: "mips_be", 9: "ppc_be", 10: "s390x", 11: "sh4", 12: "mos6502", 13: "z80", 14: "pi32v2",
};
const ARCH_NAME_TO_ID = Object.fromEntries(Object.entries(ARCH_ID_TO_NAME).map(([k, v]) => [v, Number(k)]));
const VLQ_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const VLQ_MAP = new Map(Array.from(VLQ_CHARS).map((c, i) => [c, i]));

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or ArrayBufferView");
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(clean)) throw new Error("Expected 64-char hex SHA-256");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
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
  const hex = bytesToHex(new Uint8Array(digest));
  if (expectedHex !== undefined && expectedHex !== null && String(expectedHex).trim() !== "") {
    const want = String(expectedHex).trim().toLowerCase();
    if (hex !== want) {
      throw new Error(`SHA-256 mismatch: expected ${want}, got ${hex}`);
    }
  }
  return hex;
}

async function zlibDecompress(bytes) {
  if (typeof DecompressionStream !== "function") {
    throw new Error("DecompressionStream('deflate') is unavailable in this environment");
  }
  const ds = new DecompressionStream("deflate");
  const writer = ds.writable.getWriter();
  writer.write(bytes);
  writer.close();
  const ab = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(ab);
}

/**
 * Encode and SHA-256 seal a portable `JNST v2` checkpoint capsule (wire-compatible with Python and Rust SDKs).
 */
export async function encodeCapsuleV2(cap) {
  const archId = ARCH_NAME_TO_ID[cap.arch];
  if (!archId) throw new Error(`Unknown capsule arch: ${cap.arch}`);
  const imgDigest = hexToBytes(cap.imageSha256);
  const regs = Array.isArray(cap.registers) ? cap.registers : [];
  const metaText = JSON.stringify(cap.metadata || {});
  const metaBytes = new TextEncoder().encode(metaText);
  const ramBytes = toUint8Array(cap.ramBytes || new Uint8Array(0));
  const flags = cap.hardened !== false ? CAPSULE_FLAG_HARDENED : 0;

  const body = new Uint8Array(regs.length * 8 + metaBytes.length + ramBytes.length);
  const bdv = new DataView(body.buffer);
  for (let i = 0; i < regs.length; i++) {
    bdv.setBigUint64(i * 8, BigInt(regs[i]) & 0xffffffffffffffffn, true);
  }
  body.set(metaBytes, regs.length * 8);
  body.set(ramBytes, regs.length * 8 + metaBytes.length);

  const hdr = new Uint8Array(64);
  hdr.set([0x4a, 0x4e, 0x53, 0x54], 0); // "JNST"
  const hdv = new DataView(hdr.buffer);
  hdv.setUint32(4, 2, true);
  hdv.setUint32(8, archId, true);
  hdv.setUint32(12, flags, true);
  hdv.setBigUint64(16, BigInt(cap.stepCount || 0), true);
  hdv.setBigUint64(24, BigInt(cap.pc || 0), true);
  hdv.setBigUint64(32, BigInt(cap.ramBaseVa || 0), true);
  hdv.setUint32(40, ramBytes.length, true);
  hdv.setUint32(44, regs.length, true);
  hdv.setUint32(48, metaBytes.length, true);
  hdv.setUint32(52, ramBytes.length, true);
  hdv.setBigUint64(56, 0n, true);

  const sealIn = new Uint8Array(64 + 32 + body.length);
  sealIn.set(hdr, 0);
  sealIn.set(imgDigest, 64);
  sealIn.set(body, 96);
  const seal = hexToBytes(await verifySha256(sealIn));

  const out = new Uint8Array(128 + body.length);
  out.set(hdr, 0);
  out.set(imgDigest, 64);
  out.set(seal, 96);
  out.set(body, 128);
  return out;
}

/**
 * Verify SHA-256 seal and decode a `JNST v2` capsule fail-closed (supports both raw and zlib RAM payloads).
 */
export async function parseCapsuleV2(input, options = {}) {
  const raw = toUint8Array(input);
  if (raw.length < 128) throw new Error(`JNST v2 capsule too short (${raw.length} bytes)`);
  if (raw[0] !== 0x4a || raw[1] !== 0x4e || raw[2] !== 0x53 || raw[3] !== 0x54) {
    throw new Error("Invalid JNST capsule magic");
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const version = dv.getUint32(4, true);
  if (version !== 2) throw new Error(`Unsupported JNST capsule version: ${version}`);
  const archId = dv.getUint32(8, true);
  const arch = ARCH_ID_TO_NAME[archId];
  if (!arch) throw new Error(`Unknown JNST capsule arch_id: ${archId}`);
  const flags = dv.getUint32(12, true);
  const stepCount = dv.getBigUint64(16, true);
  const pc = dv.getBigUint64(24, true);
  const ramBaseVa = dv.getBigUint64(32, true);
  const ramRawLen = dv.getUint32(40, true);
  const regCnt = dv.getUint32(44, true);
  const metaLen = dv.getUint32(48, true);
  const ramPayLen = dv.getUint32(52, true);

  const imgDigest = raw.subarray(64, 96);
  const storedSealHex = bytesToHex(raw.subarray(96, 128));
  const body = raw.subarray(128);
  const expectedBody = regCnt * 8 + metaLen + ramPayLen;
  if (body.length !== expectedBody) {
    throw new Error(`JNST v2 body length mismatch: got ${body.length}, expected ${expectedBody}`);
  }

  const sealIn = new Uint8Array(64 + 32 + body.length);
  sealIn.set(raw.subarray(0, 64), 0);
  sealIn.set(imgDigest, 64);
  sealIn.set(body, 96);
  await verifySha256(sealIn, storedSealHex);

  const imageSha256 = bytesToHex(imgDigest);
  if (options.expectedImageSha256 && imageSha256 !== String(options.expectedImageSha256).trim().toLowerCase()) {
    throw new Error(`Guest image SHA-256 mismatch: ${imageSha256}`);
  }

  const registers = [];
  const bdv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  for (let i = 0; i < regCnt; i++) registers.push(bdv.getBigUint64(i * 8, true));
  const metaStart = regCnt * 8;
  const metaSlice = body.subarray(metaStart, metaStart + metaLen);
  const metadata = metaLen > 0 ? JSON.parse(new TextDecoder().decode(metaSlice)) : {};
  const ramPay = body.subarray(metaStart + metaLen, metaStart + metaLen + ramPayLen);
  const ramBytes = (flags & CAPSULE_FLAG_ZLIB) ? await zlibDecompress(ramPay) : new Uint8Array(ramPay);
  if (ramBytes.length !== ramRawLen) {
    throw new Error(`JNST v2 RAM length mismatch: got ${ramBytes.length}, expected ${ramRawLen}`);
  }
  return {
    format: "JNST",
    version: 2,
    arch,
    hardened: Boolean(flags & CAPSULE_FLAG_HARDENED),
    compressed: Boolean(flags & CAPSULE_FLAG_ZLIB),
    stepCount,
    pc,
    ramBaseVa,
    imageSha256,
    registers,
    metadata,
    ramBytes,
    verified: true,
  };
}

function decodeVlqSegment(seg) {
  const vals = [];
  let i = 0;
  while (i < seg.length) {
    let result = 0;
    let shift = 0;
    while (true) {
      if (i >= seg.length) throw new Error("Truncated VLQ segment");
      const digit = VLQ_MAP.get(seg[i++]);
      if (digit === undefined) throw new Error(`Invalid VLQ char`);
      result |= (digit & 31) << shift;
      shift += 5;
      if ((digit & 32) === 0) break;
    }
    const neg = (result & 1) === 1;
    vals.push(neg ? -(result >> 1) : (result >> 1));
  }
  return vals;
}

/**
 * Resolve a 1-based generated C line to its original guest assembly line via SourceMap v3 VLQ mappings.
 */
export function resolveSourceMapLine(sourceMapObj, generatedLine1Based) {
  const sm = typeof sourceMapObj === "string" ? JSON.parse(sourceMapObj) : sourceMapObj;
  const lines = String(sm.mappings || "").split(";");
  let srcIdx = 0;
  let srcLine = 0;
  let srcCol = 0;
  for (let ln = 0; ln < lines.length; ln++) {
    let genCol = 0;
    const segs = lines[ln] ? lines[ln].split(",") : [];
    for (const seg of segs) {
      if (!seg) continue;
      const fields = decodeVlqSegment(seg);
      genCol += fields[0] || 0;
      if (fields.length >= 4) {
        srcIdx += fields[1];
        srcLine += fields[2];
        srcCol += fields[3];
        if (ln + 1 === generatedLine1Based) {
          return {
            generatedLine: generatedLine1Based,
            generatedColumn: genCol,
            source: (sm.sources && sm.sources[srcIdx]) || "",
            originalLine: srcLine + 1,
            originalColumn: srcCol,
          };
        }
      }
    }
  }
  return null;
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

/**
 * Offload zero-import WASM execution to an isolated Blob Web Worker so main-thread UI never stalls.
 */
export function createJanusWorker(wasmBytes) {
  if (typeof Worker !== "function" || typeof Blob !== "function" || typeof URL === "undefined") {
    throw new Error("Web Worker API is unavailable in this environment");
  }
  const bytes = toUint8Array(wasmBytes);
  const workerSrc = `
let inst = null;
self.onmessage = async (ev) => {
  const { id, cmd, bytes, fn, args } = ev.data || {};
  try {
    if (cmd === "init") {
      const mod = await WebAssembly.compile(bytes);
      if (WebAssembly.Module.imports(mod).length !== 0) throw new Error("Non-zero WASM imports refused");
      inst = await WebAssembly.instantiate(mod, {});
      self.postMessage({ id, ok: true, exports: Object.keys(inst.exports) });
    } else if (cmd === "call") {
      if (!inst || typeof inst.exports[fn] !== "function") throw new Error("Export not found: " + fn);
      const result = inst.exports[fn](...(args || []));
      self.postMessage({ id, ok: true, result });
    }
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};`;
  const url = URL.createObjectURL(new Blob([workerSrc], { type: "application/javascript" }));
  const worker = new Worker(url);
  let nextId = 1;
  const pending = new Map();
  worker.onmessage = (ev) => {
    const { id, ok, error, ...rest } = ev.data || {};
    const h = pending.get(id);
    if (!h) return;
    pending.delete(id);
    if (ok) h.resolve(rest);
    else h.reject(new Error(error || "Worker error"));
  };
  const send = (payload) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, ...payload });
  });
  const initPromise = send({ cmd: "init", bytes });
  return {
    ready: initPromise,
    async call(fn, ...args) {
      await initPromise;
      const res = await send({ cmd: "call", fn, args });
      return res.result;
    },
    terminate() {
      worker.terminate();
      URL.revokeObjectURL(url);
    },
  };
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
