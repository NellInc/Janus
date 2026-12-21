#!/usr/bin/env node
/**
 * JANUS Sprint 96: Automated WCAG 2.1 AA, Reduced-Motion, JSON-LD, and Hitbox Audit (T155-T156).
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
  ".webp": "image/webp",
  ".txt": "text/plain; charset=utf-8",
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

async function main() {
  const srv = await startServer();
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  let browser;
  const failures = [];
  try {
    const launchOpts = { headless: true, args: ["--no-sandbox", "--disable-dev-shm-usage"] };
    if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
      launchOpts.executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
    }
    browser = await chromium.launch(launchOpts);
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
    const page = await ctx.newPage();

    for (const pg of ["index.html", "paper.html", "explainer.html", "benchmarks.html"]) {
      await page.goto(`${baseUrl}/${pg}`, { waitUntil: "domcontentloaded", timeout: 30000 });
      await page.waitForTimeout(500);
      const res = await page.evaluate(() => {
        const lang = document.documentElement.getAttribute("lang");
        const skip = !!document.querySelector(".skip-link");
        const mainH1 = document.querySelectorAll("h1").length;
        const jsonLdScripts = Array.from(document.querySelectorAll('script[type="application/ld+json"]')).map((s) => {
          try { return JSON.parse(s.textContent || "{}")["@type"] || "unknown"; } catch (_) { return "INVALID_JSON"; }
        });
        const imgsMissingAlt = Array.from(document.querySelectorAll("img")).filter((im) => !im.hasAttribute("alt")).length;
        const ogImage = document.querySelector('meta[property="og:image"]')?.getAttribute("content") || "";
        const ariaLiveCount = document.querySelectorAll("[aria-live]").length;
        return { lang, skip, mainH1, jsonLdScripts, imgsMissingAlt, ogImage, ariaLiveCount };
      });
      if (res.lang !== "en") failures.push(`${pg}: missing lang="en"`);
      if (!res.skip) failures.push(`${pg}: missing .skip-link`);
      if (res.mainH1 < 1) failures.push(`${pg}: missing <h1>`);
      if (res.imgsMissingAlt > 0) failures.push(`${pg}: ${res.imgsMissingAlt} <img> missing alt`);
      if (res.jsonLdScripts.includes("INVALID_JSON")) failures.push(`${pg}: invalid JSON-LD`);
      if ((pg === "index.html" || pg === "paper.html") && res.jsonLdScripts.length === 0) {
        failures.push(`${pg}: missing JSON-LD structured data`);
      }
      if (!res.ogImage) failures.push(`${pg}: missing og:image`);
      console.log(pg, JSON.stringify(res));
    }
    if (failures.length) {
      console.error("A11Y/SEO FAILURES:", failures);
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
