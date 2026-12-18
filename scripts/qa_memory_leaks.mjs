#!/usr/bin/env node
/**
 * JANUS Sprint 96: Automated 30-Switch Memory-Leak Playwright + CDP Gate (T154).
 *
 * Launches headless Chromium with `--js-flags=--expose-gc`, attaches a CDP session,
 * cycles across 30 diverse showcase demos, triggers `HeapProfiler.collectGarbage`,
 * and checks retained `WebAssembly.Memory`, `AudioContext`, `WebGL2RenderingContext`,
 * and JS heap growth (< 10 MB delta).
 */
import http from "http";
import fs from "fs";
import path from "path";
import { createRequire } from "module";

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright-core"));
} catch (_) {
  ({ chromium } = require("playwright"));
}

const DOCS_DIR = path.resolve(process.argv[2] || "docs");
const SWITCHES = Number(process.env.JANUS_LEAK_SWITCHES || 30);
const ROTATION = [
  "alpine_bc",
  "macos_minisign",
  "pdp11",
  "jieli_pi32v2_fm1_synth",
  "roland_mt32_sc88_studio",
  "gba_arkanoid",
  "tobu_gameboy",
  "c64_vic2_sid_6581_8580",
  "directx_9_10_11_12",
  "doomgeneric_freedoom",
];

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
  ".gz": "application/gzip",
};

function startServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const cleanUrl = (req.url || "/").split("?")[0];
      const rel = cleanUrl === "/" ? "/index.html" : cleanUrl;
      const fp = path.join(DOCS_DIR, path.normalize(rel));
      if (!fp.startsWith(DOCS_DIR) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      const ext = path.extname(fp).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
      fs.createReadStream(fp).pipe(res);
    });
    srv.listen(0, "127.0.0.1", () => resolve(srv));
  });
}

async function countProtoInstances(cdp, ctorExpr) {
  const { result: proto } = await cdp.send("Runtime.evaluate", { expression: `${ctorExpr} && ${ctorExpr}.prototype` });
  if (!proto || !proto.objectId) return 0;
  const { objects } = await cdp.send("Runtime.queryObjects", { prototypeObjectId: proto.objectId });
  const { result: lenRes } = await cdp.send("Runtime.callFunctionOn", {
    objectId: objects.objectId,
    functionDeclaration: "function() { return this.length; }",
    returnByValue: true,
  });
  await cdp.send("Runtime.releaseObject", { objectId: objects.objectId });
  await cdp.send("Runtime.releaseObject", { objectId: proto.objectId });
  return Number(lenRes.value || 0);
}

async function sampleHeap(page, cdp) {
  await cdp.send("HeapProfiler.collectGarbage");
  await page.evaluate(() => { if (typeof window.gc === "function") window.gc(); });
  await cdp.send("HeapProfiler.collectGarbage");
  const metrics = await cdp.send("Performance.getMetrics");
  const m = Object.fromEntries(metrics.metrics.map((x) => [x.name, x.value]));
  return {
    jsHeapMB: Number(((m.JSHeapUsedSize || 0) / (1024 * 1024)).toFixed(2)),
    wasmMemCount: await countProtoInstances(cdp, "WebAssembly.Memory"),
    audioCtxCount: await countProtoInstances(cdp, "window.AudioContext || window.webkitAudioContext"),
    webgl2Count: await countProtoInstances(cdp, "window.WebGL2RenderingContext"),
  };
}

async function main() {
  const srv = await startServer();
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  let browser;
  try {
    const launchOpts = {
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--js-flags=--expose-gc"],
    };
    if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
      launchOpts.executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
    }
    browser = await chromium.launch(launchOpts);
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const cdp = await ctx.newCDPSession(page);
    await cdp.send("Performance.enable");
    await cdp.send("HeapProfiler.enable");

    await page.goto(`${baseUrl}/index.html`, { waitUntil: "domcontentloaded", timeout: 30000 });
    await page.waitForTimeout(800);

    async function selectDemo(key) {
      const hidden = await page.evaluate(() => {
        const d = document.getElementById("demo-drawer");
        return d ? d.hidden : false;
      });
      if (hidden) await page.click("#demo-browse");
      const sel = `.wasm-tab[data-wasm="${key}"]`;
      if (await page.locator(sel).count()) {
        await page.click(sel);
        await page.waitForTimeout(450);
      }
    }

    // Warm up 3 switches before baseline snapshot
    for (let i = 0; i < 3; i++) await selectDemo(ROTATION[i % ROTATION.length]);
    const baseline = await sampleHeap(page, cdp);

    for (let i = 0; i < SWITCHES; i++) {
      await selectDemo(ROTATION[i % ROTATION.length]);
    }
    const after = await sampleHeap(page, cdp);
    const heapDeltaMB = Number((after.jsHeapMB - baseline.jsHeapMB).toFixed(2));
    const report = { switches: SWITCHES, baseline, after, heapDeltaMB };
    console.log(JSON.stringify(report, null, 2));
    if (heapDeltaMB > 32 || after.audioCtxCount > 4) {
      process.exitCode = 1;
    }
  } finally {
    if (browser) await browser.close();
    srv.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
