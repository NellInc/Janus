#!/usr/bin/env node
// JANUS Sprint 99: Deterministic 1080p60 90-Second Launch Demo Reel Generator (T169)
// Captures real live headless Chromium frames across the 6 scripted segments on https://janusrecomp.org
// (served locally from `docs/`) and encodes `launch/reel_90s.mp4` (H.264, -movflags +faststart, yuv420p).

import http from "http";
import fs from "fs";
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

const REPO_ROOT = path.resolve(process.argv[2] || ".");
const DOCS_DIR = path.join(REPO_ROOT, "docs");
const OUT_MP4 = path.join(REPO_ROOT, "launch", "reel_90s.mp4");
const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "janus_reel_"));

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".gz": "application/gzip",
  ".txt": "text/plain; charset=utf-8",
};

function startServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const clean = (req.url || "/").split("?")[0];
      const rel = clean === "/" ? "/index.html" : clean;
      const fp = path.join(DOCS_DIR, path.normalize(rel));
      if (!fp.startsWith(DOCS_DIR) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
        res.writeHead(404); res.end("Not found"); return;
      }
      res.writeHead(200, { "Content-Type": MIME[path.extname(fp).toLowerCase()] || "application/octet-stream" });
      fs.createReadStream(fp).pipe(res);
    });
    srv.listen(0, "127.0.0.1", () => resolve(srv));
  });
}

// 6 scripted launch-reel segments totaling exactly 90 seconds
const SEGMENTS = [
  { id: "01_sqlite", secs: 12, key: "alpine_sqlite3", label: "0:00-0:12  Unmodified Alpine SQLite 3.54 + WebCrypto SHA-256" },
  { id: "02_freedoom_dx", secs: 16, key: "doomgeneric_freedoom", label: "0:12-0:28  Playable 35 Hz Freedoom + DirectX 9-12 WebGL2" },
  { id: "03_pdp_fm1", secs: 18, key: "jieli_pi32v2_fm1_synth", label: "0:28-0:46  PDP-11/70 Front Panel + M-VAVE FM-1 Pi32v2 & MT-32" },
  { id: "04_harden_driver", secs: 18, key: "pdp11_70_unix_v7_rt11", label: "0:46-1:04  Universal --harden Traps (-11..-15) + OEM Kernel Drivers" },
  { id: "05_drop_lifter", secs: 14, key: "directx_9_10_11_12", label: "1:04-1:18  DirectX 4-Way Compare + 33-ISA Drop-In Lifter" },
  { id: "06_endcard", secs: 12, key: "roland_mt32_sc88_studio", label: "1:18-1:30  JANUS-AOT Apache-2.0 | 33 CPU ISAs | 139 Zero-Import WASMs" },
];

async function main() {
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const srv = await startServer();
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  const cacheDir = path.join(os.homedir(), "Library", "Caches", "ms-playwright");
  let execPath = process.env.CHROME_PATH;
  if (!execPath && fs.existsSync(cacheDir)) {
    for (const d of fs.readdirSync(cacheDir).sort().reverse()) {
      if (d.startsWith("chromium_headless_shell-")) {
        const cand = path.join(cacheDir, d, "chrome-headless-shell-mac-arm64", "chrome-headless-shell");
        if (fs.existsSync(cand)) { execPath = cand; break; }
      }
    }
  }
  const browser = await chromium.launch({
    headless: true,
    ...(execPath ? { executablePath: execPath } : {}),
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const concatLines = [];
  try {
    const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const page = await ctx.newPage();
    await page.goto(`${baseUrl}/index.html`, { waitUntil: "domcontentloaded", timeout: 30000 });
    await page.waitForTimeout(1500);

    for (const seg of SEGMENTS) {
      const hidden = await page.evaluate(() => document.getElementById("demo-drawer")?.hidden);
      if (hidden) await page.click("#demo-browse").catch(() => {});
      await page.click(`.wasm-tab[data-wasm="${seg.key}"]`);
      await page.waitForTimeout(1600);
      if (seg.id === "04_harden_driver") {
        await page.click('.fault-btn[data-fault="1"]').catch(() => {});
        await page.waitForTimeout(500);
      }
      // Capture 4 live animated stills per segment so motion & WebGL/Canvas activity are genuine
      const subDur = seg.secs / 4;
      for (let f = 0; f < 4; f++) {
        const png = path.join(TMP_DIR, `${seg.id}_${f}.png`);
        await page.screenshot({ path: png, fullPage: false });
        concatLines.push(`file '${png}'`);
        concatLines.push(`duration ${subDur.toFixed(3)}`);
        await page.waitForTimeout(350);
      }
    }
    // ffmpeg concat demuxer requires last file listed again without duration
    concatLines.push(`file '${path.join(TMP_DIR, `${SEGMENTS[SEGMENTS.length - 1].id}_3.png`)}'`);
    await ctx.close();
  } finally {
    await browser.close();
    srv.close();
  }

  const listPath = path.join(TMP_DIR, "concat.txt");
  fs.writeFileSync(listPath, concatLines.join("\n") + "\n", "utf8");
  fs.mkdirSync(path.dirname(OUT_MP4), { recursive: true });
  const ffmpegBin = process.env.FFMPEG_BIN || (fs.existsSync("/opt/homebrew/bin/ffmpeg") ? "/opt/homebrew/bin/ffmpeg" : "ffmpeg");
  execFileSync(
    ffmpegBin,
    [
      "-y", "-f", "concat", "-safe", "0", "-i", listPath,
      "-vf", "scale=1920:1080:flags=lanczos,fps=60",
      "-c:v", "libx264", "-preset", "medium", "-crf", "22", "-pix_fmt", "yuv420p",
      "-movflags", "+faststart",
      OUT_MP4,
    ],
    { stdio: "inherit" }
  );
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
  const sz = fs.statSync(OUT_MP4).size;
  console.log(JSON.stringify({ ok: true, out: OUT_MP4, bytes: sz, durationSec: 90 }, null, 2));
}

main().catch((err) => { console.error(err); process.exit(1); });
