#!/usr/bin/env node
/**
 * JANUS-AOT v2.0.0 Track B.4: Headless Chromium Consumer Test for `@nellinc/janus-aot-web`.
 *
 * Packs `packaging/npm/` with `npm pack` (strictly local, zero publish), extracts the
 * tarball to a clean temp directory, serves `example.html` + `index.mjs` + `pdp11_v7_1975.wasm`
 * on localhost, and verifies in headless Chromium:
 *   1. `loadVerifiedWasm()` verifies SHA-256 via WebCrypto `crypto.subtle` and runs
 *      `pdp11_v7_1975.wasm` with 0 imports (`JANUS-UNIX-V7-PDP11-1975!`).
 *   2. Interactive `example.html` `#picker` upload verifies `zeroImports: true`.
 *   3. A 1-byte tampered copy of `pdp11_v7_1975.wasm` is rejected fail-closed with a
 *      SHA-256 mismatch error.
 */
import crypto from "crypto";
import fs from "fs";
import http from "http";
import os from "os";
import path from "path";
import { execFileSync } from "child_process";
import { createRequire } from "module";

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright-core"));
} catch (_) {
  ({ chromium } = require("playwright"));
}

const NPM_DIR = path.resolve(process.argv[2] || "packaging/npm");
const WASM_PATH = path.resolve(process.argv[3] || "docs/assets/wasm/pdp11_v7_1975.wasm");

function findChrome() {
  const cands = [
    process.env.CHROME_PATH,
    "/Users/nellwatson/Library/Caches/ms-playwright/chromium-1248/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    "/Users/nellwatson/Library/Caches/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-mac-arm64/chrome-headless-shell",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const c of cands) {
    if (fs.existsSync(c)) return c;
  }
  return undefined;
}

async function main() {
  if (!fs.existsSync(path.join(NPM_DIR, "package.json"))) {
    throw new Error(`Missing packaging/npm/package.json at ${NPM_DIR}`);
  }
  if (!fs.existsSync(WASM_PATH)) {
    throw new Error(`Missing pdp11_v7_1975.wasm at ${WASM_PATH}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "janus_npm_qa_"));
  let srv;
  let browser;
  try {
    const tgzName = execFileSync("npm", ["pack", "--pack-destination", tmpDir], {
      cwd: NPM_DIR,
      encoding: "utf8",
    }).trim().split("\n").pop().trim();
    const tgzPath = path.join(tmpDir, tgzName);
    execFileSync("tar", ["-xzf", tgzPath, "-C", tmpDir]);
    const pkgDir = path.join(tmpDir, "package");

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const expectedSha = crypto.createHash("sha256").update(wasmBytes).digest("hex");
    const tamperedBytes = Buffer.from(wasmBytes);
    tamperedBytes[tamperedBytes.length - 1] ^= 0x01;

    const MIME = {
      ".html": "text/html; charset=utf-8",
      ".mjs": "application/javascript; charset=utf-8",
      ".js": "application/javascript; charset=utf-8",
      ".wasm": "application/wasm",
      ".json": "application/json; charset=utf-8",
    };

    srv = http.createServer((req, res) => {
      const urlPath = (req.url || "/").split("?")[0];
      if (urlPath === "/favicon.ico") {
        res.writeHead(204);
        res.end();
        return;
      }
      if (urlPath === "/pdp11_v7_1975.wasm") {
        res.writeHead(200, { "Content-Type": "application/wasm" });
        res.end(wasmBytes);
        return;
      }
      if (urlPath === "/pdp11_tampered.wasm") {
        res.writeHead(200, { "Content-Type": "application/wasm" });
        res.end(tamperedBytes);
        return;
      }
      const rel = urlPath === "/" ? "/example.html" : urlPath;
      const fp = path.join(pkgDir, path.normalize(rel));
      if (!fp.startsWith(pkgDir) || !fs.existsSync(fp)) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      res.writeHead(200, { "Content-Type": MIME[path.extname(fp)] || "application/octet-stream" });
      fs.createReadStream(fp).pipe(res);
    });

    await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const baseUrl = `http://127.0.0.1:${srv.address().port}`;
    const execPath = findChrome();
    browser = await chromium.launch({
      headless: true,
      ...(execPath ? { executablePath: execPath } : {}),
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
    const page = await browser.newPage();
    const errs = [];
    page.on("pageerror", (e) => errs.push(e.message));
    page.on("console", (m) => { if (m.type() === "error") errs.push(m.text()); });

    await page.goto(`${baseUrl}/example.html`, { waitUntil: "domcontentloaded", timeout: 20000 });

    // 1. Test example.html file picker UI with pdp11_v7_1975.wasm
    await page.setInputFiles("#picker", WASM_PATH);
    await page.waitForFunction(
      () => (document.getElementById("out")?.textContent || "").includes('"zeroImports": true'),
      null,
      { timeout: 10000 }
    );
    const uiAudit = JSON.parse(await page.textContent("#out"));

    // 2. Test loadVerifiedWasm() live + SHA-256 tamper rejection via packed index.mjs
    const sdkResult = await page.evaluate(async (sha) => {
      const sdk = await import("./index.mjs");
      const loaded = await sdk.loadVerifiedWasm("/pdp11_v7_1975.wasm", sha);
      const ex = loaded.exports;
      const rc = typeof ex.janus_wasm_run_test === "function" ? (ex.janus_wasm_run_test() | 0) : -999;
      let tx = "";
      if (ex.memory && typeof ex.janus_wasm_get_tx_ptr === "function" && typeof ex.janus_wasm_get_tx_len === "function") {
        const ptr = ex.janus_wasm_get_tx_ptr() >>> 0;
        const len = ex.janus_wasm_get_tx_len() >>> 0;
        tx = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, ptr, Math.min(len, 256)));
      }
      let tamperRejected = false;
      let tamperMsg = "";
      try {
        await sdk.loadVerifiedWasm("/pdp11_tampered.wasm", sha);
      } catch (e) {
        tamperRejected = String(e.message || e).includes("SHA-256 mismatch");
        tamperMsg = String(e.message || e);
      }
      // 3. Test v2.1.0 JNST v2 capsule codec + SourceMap v3 VLQ + Web Worker runner
      const capWire = await sdk.encodeCapsuleV2({
        arch: "pdp11",
        imageSha256: sha,
        pc: 0x1000n,
        stepCount: 42n,
        ramBaseVa: 0x2000n,
        registers: [7n, 8n],
        ramBytes: new Uint8Array([1, 2, 3, 4]),
      });
      const capDec = await sdk.parseCapsuleV2(capWire, { expectedImageSha256: sha });
      let capTamperRejected = false;
      const capBad = capWire.slice();
      capBad[capBad.length - 1] ^= 1;
      try { await sdk.parseCapsuleV2(capBad); } catch (_) { capTamperRejected = true; }
      const smHit = sdk.resolveSourceMapLine({ version: 3, sources: ["guest.s"], mappings: "AAAA;AACA" }, 2);
      const wResp = await fetch("/pdp11_v7_1975.wasm");
      const worker = sdk.createJanusWorker(await wResp.arrayBuffer());
      const workerRc = await worker.call("janus_wasm_run_test");
      worker.terminate();
      return {
        shaMatch: loaded.sha256 === sha,
        rc,
        tx: tx.trim(),
        tamperRejected,
        tamperMsg,
        capsuleOk: capDec.verified && capDec.arch === "pdp11" && capDec.stepCount === 42n,
        capTamperRejected,
        sourceMapOk: Boolean(smHit && smHit.originalLine === 2),
        workerRc,
      };
    }, expectedSha);

    const passed =
      errs.length === 0 &&
      uiAudit.zeroImports === true &&
      uiAudit.sha256 === expectedSha &&
      sdkResult.shaMatch &&
      sdkResult.tx.includes("JANUS-UNIX-V7-PDP11-1975!") &&
      sdkResult.tamperRejected &&
      sdkResult.capsuleOk &&
      sdkResult.capTamperRejected &&
      sdkResult.sourceMapOk &&
      sdkResult.workerRc === 60;

    console.log(JSON.stringify({
      passed,
      tarball: tgzName,
      expectedSha,
      uiAudit,
      sdkResult,
      errors: errs,
    }, null, 2));
    if (!passed) process.exit(1);
  } finally {
    if (browser) await browser.close();
    if (srv) srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
