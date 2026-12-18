#!/usr/bin/env node
// JANUS Sprint 99: 5-Profile Cold-Cache Launch Checklist Runner (T171)
// Runs clean ephemeral (Incognito) sessions across installed Playwright engines:
//   1. Chromium Desktop (1440x900)
//   2. Firefox Desktop (1440x900)
//   3. WebKit Desktop macOS (1440x900)
//   4. WebKit Mobile iOS Viewport (390x844, touch)
//   5. Chromium Mobile Android Viewport (412x915, touch)
// Strictly sequential (1 browser at a time) to respect host-resource-guard.

import http from "http";
import fs from "fs";
import os from "os";
import path from "path";
import { createRequire } from "module";

function findInstalledBrowser(engine) {
  const envMap = { chromium: process.env.CHROME_PATH, firefox: process.env.FIREFOX_PATH, webkit: process.env.WEBKIT_PATH };
  if (envMap[engine] && fs.existsSync(envMap[engine])) return envMap[engine];
  const cacheDir = path.join(os.homedir(), "Library", "Caches", "ms-playwright");
  if (!fs.existsSync(cacheDir)) return undefined;
  const entries = fs.readdirSync(cacheDir).sort().reverse();
  for (const d of entries) {
    if (engine === "chromium" && d.startsWith("chromium_headless_shell-")) {
      const p = path.join(cacheDir, d, "chrome-headless-shell-mac-arm64", "chrome-headless-shell");
      if (fs.existsSync(p)) return p;
    }
    if (engine === "firefox" && d.startsWith("firefox-")) {
      const p = path.join(cacheDir, d, "firefox", "Nightly.app", "Contents", "MacOS", "firefox");
      if (fs.existsSync(p)) return p;
    }
    if (engine === "webkit" && d.startsWith("webkit-")) {
      const p = path.join(cacheDir, d, "Playwright.app", "Contents", "MacOS", "Playwright");
      if (fs.existsSync(p)) return p;
    }
  }
  return undefined;
}

const require = createRequire(import.meta.url);
let pw;
try {
  pw = require("playwright-core");
} catch (_) {
  pw = require("playwright");
}

const REPO_ROOT = path.resolve(process.argv[2] || ".");
const DOCS_DIR = path.join(REPO_ROOT, "docs");
const OUT_MD = path.join(REPO_ROOT, "launch", "cold_cache_report.md");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon",
  ".pdf": "application/pdf",
  ".gz": "application/gzip",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".mp4": "video/mp4",
};

function startServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const clean = (req.url || "/").split("?")[0];
      const rel = clean === "/" ? "/index.html" : clean;
      const fp = path.join(DOCS_DIR, path.normalize(rel));
      if (!fp.startsWith(DOCS_DIR) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      const ext = path.extname(fp).toLowerCase();
      res.writeHead(200, {
        "Content-Type": MIME[ext] || "application/octet-stream",
        "Cache-Control": "no-store",
      });
      fs.createReadStream(fp).pipe(res);
    });
    srv.listen(0, "127.0.0.1", () => resolve(srv));
  });
}

const PROFILES = [
  { id: "chrome_desktop", label: "Chromium Desktop (1440x900)", engine: "chromium", viewport: { width: 1440, height: 900 }, isMobile: false },
  { id: "firefox_desktop", label: "Firefox Desktop (1440x900)", engine: "firefox", viewport: { width: 1440, height: 900 }, isMobile: false },
  { id: "webkit_desktop", label: "WebKit Desktop macOS (1440x900)", engine: "webkit", viewport: { width: 1440, height: 900 }, isMobile: false },
  { id: "webkit_ios_vp", label: "WebKit iOS Viewport (390x844)", engine: "webkit", viewport: { width: 390, height: 844 }, isMobile: true },
  { id: "chrome_android_vp", label: "Chromium Android Viewport (412x915)", engine: "chromium", viewport: { width: 412, height: 915 }, isMobile: true },
];

const TOUR_KEYS = [
  "alpine_bc",
  "doomgeneric_freedoom",
  "directx_9_10_11_12",
  "jieli_pi32v2_fm1_synth",
  "roland_mt32_sc88_studio",
];

async function runProfile(baseUrl, prof) {
  const launcher = pw[prof.engine];
  if (!launcher) {
    return { ...prof, status: "unavailable", reason: `Playwright engine ${prof.engine} not installed` };
  }
  let browser;
  try {
    const execPath = findInstalledBrowser(prof.engine);
    const launchOpts = { headless: true, ...(execPath ? { executablePath: execPath } : {}) };
    if (prof.engine === "chromium") launchOpts.args = ["--no-sandbox", "--disable-dev-shm-usage"];
    if (prof.engine === "firefox") launchOpts.firefoxUserPrefs = { "webgl.force-enabled": true, "layers.acceleration.force-enabled": true };
    browser = await launcher.launch(launchOpts);
  } catch (err) {
    return { ...prof, status: "unavailable", reason: String(err.message || err).slice(0, 140) };
  }

  const errors = [];
  let metrics = {};
  const tourResults = {};
  try {
    const ctx = await browser.newContext({
      viewport: prof.viewport,
      ...(prof.isMobile && prof.engine !== "firefox" ? { isMobile: true, hasTouch: true } : {}),
    });
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
    page.on("console", (m) => { if (m.type() === "error") errors.push(`console.error: ${m.text()}`); });
    page.on("response", (r) => { if (r.url().startsWith(baseUrl) && r.status() >= 400) errors.push(`HTTP ${r.status()} ${r.url()}`); });

    await page.addInitScript(() => {
      window.__janusCls = 0;
      window.__janusLcp = 0;
      try {
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) if (!e.hadRecentInput) window.__janusCls += e.value;
        }).observe({ type: "layout-shift", buffered: true });
      } catch (_) {}
      try {
        new PerformanceObserver((list) => {
          const es = list.getEntries();
          if (es.length) window.__janusLcp = es[es.length - 1].startTime;
        }).observe({ type: "largest-contentful-paint", buffered: true });
      } catch (_) {}
    });

    const t0 = Date.now();
    await page.goto(`${baseUrl}/index.html`, { waitUntil: "domcontentloaded", timeout: 30000 });
    await page.waitForTimeout(1200);
    const loadMs = Date.now() - t0;

    metrics = await page.evaluate(() => {
      const sw = document.documentElement.scrollWidth;
      const cw = document.documentElement.clientWidth;
      const modularReady = Boolean(window.JANUS_MODULAR);
      const enhBtns = Array.from(document.querySelectorAll(".janus-enh-btn")).filter((b) => b.offsetParent !== null);
      const minBtnH = enhBtns.length ? Math.min(...enhBtns.map((b) => Math.round(b.getBoundingClientRect().height))) : 44;
      return {
        scrollWidth: sw,
        clientWidth: cw,
        overflow: sw > cw + 1,
        cls: Number((window.__janusCls || 0).toFixed(4)),
        lcpMs: Math.round(window.__janusLcp || 0),
        modularReady,
        minEnhBtnHeightPx: minBtnH,
        tabCount: document.querySelectorAll(".wasm-tab").length,
      };
    });

    // Click through the 5 Highlights Tour demos on desktop profiles (and 2 on mobile for speed)
    const keysToCheck = prof.isMobile ? TOUR_KEYS.slice(0, 2) : TOUR_KEYS;
    for (const key of keysToCheck) {
      const hidden = await page.evaluate(() => {
        const d = document.getElementById("demo-drawer");
        return d ? d.hidden : false;
      });
      if (hidden) {
        await page.click("#demo-browse").catch(() => {});
      }
      await page.click(`.wasm-tab[data-wasm="${key}"]`);
      await page.waitForTimeout(1400);
      const state = await page.evaluate(() => ({
        pill: (document.getElementById("wasm-status-pill")?.textContent || "").trim(),
        verify: (document.getElementById("wasm-verify-meta")?.textContent || "").trim().slice(0, 120),
      }));
      tourResults[key] = state;
    }

    await ctx.close();
    return {
      ...prof,
      status: errors.length === 0 && !metrics.overflow ? "pass" : "warn",
      loadMs,
      metrics,
      tourResults,
      errors,
    };
  } finally {
    await browser.close();
  }
}

async function main() {
  const srv = await startServer();
  const port = srv.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const results = [];
  try {
    for (const prof of PROFILES) {
      const r = await runProfile(baseUrl, prof);
      results.push(r);
      console.log(`[${r.status.toUpperCase()}] ${r.label} (errors=${(r.errors || []).length}, overflow=${r.metrics?.overflow}, cls=${r.metrics?.cls}, lcpMs=${r.metrics?.lcpMs})`);
    }
  } finally {
    srv.close();
  }

  const lines = [
    "# JANUS 5-Profile Cold-Cache Launch QA Report",
    "",
    `Generated: ${new Date().toISOString()}`,
    "",
    "> **Evidence Boundary:** Headless Playwright engines run in clean ephemeral contexts (`Cache-Control: no-store`) against local `docs/`. Mobile iOS and Android rows test WebKit (`390x844`) and Chromium (`412x915`) mobile viewports; physical iOS Safari and Android Chrome device checks remain tagged `[unverified on physical mobile hardware]`.",
    "",
    "| Profile | Status | Load (ms) | LCP (ms) | CLS | Overflow | Min Enh Btn (px) | Console/HTTP Errors |",
    "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
  ];
  for (const r of results) {
    if (r.status === "unavailable") {
      lines.push(`| ${r.label} | unavailable | n/a | n/a | n/a | n/a | n/a | ${r.reason} |`);
    } else {
      lines.push(`| ${r.label} | ${r.status.toUpperCase()} | ${r.loadMs} | ${r.metrics.lcpMs} | ${r.metrics.cls} | ${r.metrics.overflow} | ${r.metrics.minEnhBtnHeightPx} | ${r.errors.length} |`);
    }
  }
  lines.push("", "## Highlights Tour WebCrypto Verification", "");
  for (const r of results) {
    if (!r.tourResults) continue;
    lines.push(`### ${r.label}`);
    for (const [k, v] of Object.entries(r.tourResults)) {
      lines.push(`- \`${k}\`: pill=\`${v.pill}\`, verify=\`${v.verify}\``);
    }
    if (r.errors && r.errors.length) {
      lines.push(`- Errors: ${r.errors.join("; ")}`);
    }
    lines.push("");
  }

  fs.mkdirSync(path.dirname(OUT_MD), { recursive: true });
  fs.writeFileSync(OUT_MD, lines.join("\n"), "utf8");
  const passed = results.filter((r) => r.status === "pass").length;
  console.log(`Cold-cache report written to ${OUT_MD} (${passed}/${results.length} passed)`);
  if (passed === 0) process.exit(1);
}

main().catch((err) => { console.error(err); process.exit(1); });
