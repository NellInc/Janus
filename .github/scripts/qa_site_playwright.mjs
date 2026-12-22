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
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".pdf": "application/pdf",
  ".gz": "application/gzip",
  ".zip": "application/zip",
  ".sha256": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".mp4": "video/mp4",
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

async function isCanvasNonBlank(page, selector) {
  return page.evaluate((sel) => {
    const c = document.querySelector(sel);
    if (!c || c.hidden || c.width === 0 || c.height === 0) return { ok: false, reason: "hidden_or_zero" };
    const ctx = c.getContext("2d");
    if (!ctx) return { ok: false, reason: "no_2d_ctx" };
    const data = ctx.getImageData(0, 0, c.width, c.height).data;
    let nonZero = 0;
    const distinct = new Set();
    for (let i = 0; i < data.length; i += 64) {
      const r = data[i], g = data[i + 1], b = data[i + 2], a = data[i + 3];
      if (a > 0 && (r > 10 || g > 10 || b > 10)) nonZero++;
      if (distinct.size < 20) distinct.add(`${r >> 4},${g >> 4},${b >> 4}`);
    }
    return { ok: nonZero > 50 && distinct.size >= 4, nonZero, distinct: distinct.size, w: c.width, h: c.height };
  }, selector);
}

async function waitForPill(page, expectedSubstr, timeoutMs = 25000) {
  await page.waitForFunction(
    (sub) => {
      const el = document.getElementById("wasm-status-pill");
      return el && el.textContent && el.textContent.includes(sub) && el.textContent !== "Running...";
    },
    expectedSubstr,
    { timeout: timeoutMs }
  );
  return page.textContent("#wasm-status-pill");
}

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

async function main() {
  const srv = await startServer();
  const port = srv.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  let browser;
  const errors = [];
  const report = { pages: {}, demos: {}, showcase: {} };

  try {
    const execPath = findChromeExecutable();
    browser = await chromium.launch({
      headless: true,
      ...(execPath ? { executablePath: execPath } : {}),
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });

    // 1. Desktop (1440x900) and Mobile (390x844) layout/error checks across all 4 pages
    for (const vp of [
      { name: "desktop", width: 1440, height: 900 },
      { name: "mobile", width: 390, height: 844 },
    ]) {
      const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
      const page = await ctx.newPage();
      const pageErrs = [];
      page.on("pageerror", (e) => pageErrs.push(`pageerror: ${e.message}`));
      page.on("console", (msg) => {
        if (msg.type() === "error") pageErrs.push(`console.error: ${msg.text()}`);
      });
      page.on("response", (res) => {
        if (res.url().startsWith(baseUrl) && res.status() >= 400) {
          pageErrs.push(`HTTP ${res.status()} ${res.url()}`);
        }
      });

      for (const pg of ["index.html", "explainer.html", "paper.html", "showcase.html"]) {
        const beforeCount = pageErrs.length;
        await page.goto(`${baseUrl}/${pg}`, { waitUntil: "domcontentloaded", timeout: 30000 });
        await page.waitForTimeout(700);
        const geom = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          clientWidth: document.documentElement.clientWidth,
          title: document.title,
        }));
        const newErrs = pageErrs.slice(beforeCount);
        const overflow = geom.scrollWidth > geom.clientWidth + 1;
        report.pages[`${vp.name}:${pg}`] = { ...geom, overflow, errors: newErrs };
        if (overflow) errors.push(`Horizontal overflow on ${vp.name}:${pg} (${geom.scrollWidth} > ${geom.clientWidth})`);
        if (newErrs.length) errors.push(`Errors on ${vp.name}:${pg}: ${newErrs.join("; ")}`);

        if (vp.name === "desktop" && pg === "showcase.html") {
          const sc = await page.evaluate(() => ({
            hdrSub: document.getElementById("hdrSub")?.textContent || "",
            sealRow: document.getElementById("sealRow")?.textContent || "",
            kpis: document.getElementById("kpis")?.textContent || "",
            archBars: document.getElementById("archBars")?.textContent || "",
            v39: document.getElementById("v39-win11-bridge")?.textContent || "",
            waveCount: document.getElementById("waveCount")?.textContent || "",
          }));
          report.showcase = {
            hasB382: sc.hdrSub.includes("B382-FINAL-MASTER-LEDGER-v1.json"),
            has38Waves: sc.kpis.includes("38 / 38") && sc.waveCount.includes("38"),
            has446Pairs: sc.kpis.includes("446"),
            hasWallE11Chip: sc.sealRow.includes("Wall E11: Broken"),
            hasPathBChip: sc.sealRow.includes("Path B Ring-3: 20/20 L5 (13 I/O + 3 CB + 4 Entry)"),
            hasPathBBars: sc.archBars.includes("Path B Ring-3 (Win11)") && sc.archBars.includes("Path B Foreign .sys I/O"),
            hasV40Abi111: sc.v39.includes("111 / 111") && sc.v39.includes("SYMMPI32"),
          };
          for (const [k, v] of Object.entries(report.showcase)) {
            if (!v) errors.push(`showcase.html assertion failed: ${k}=false`);
          }
        }
      }
      await ctx.close();
    }

    // 2. Interactive Desktop Click-Through on index.html for ALL 8 new demos + existing macos_minisign
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const intErrs = [];
    let isDeliberateOffline = false;
    page.on("pageerror", (e) => intErrs.push(`pageerror: ${e.message}`));
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        if (isDeliberateOffline && msg.text().includes("ERR_INTERNET_DISCONNECTED")) return;
        intErrs.push(`console.error: ${msg.text()}`);
      }
    });
    page.on("response", (res) => {
      if (res.url().startsWith(baseUrl) && res.status() >= 400) {
        intErrs.push(`HTTP ${res.status()} ${res.url()}`);
      }
    });

    await page.goto(`${baseUrl}/index.html`, { waitUntil: "domcontentloaded", timeout: 30000 });
    await page.waitForTimeout(800);

    const browserStats = await page.evaluate(() => ({
      tabCount: document.querySelectorAll(".wasm-tab").length,
      pills: Array.from(document.querySelectorAll("#demo-prov-pills .prov-pill")).map((b) => b.textContent.trim()),
    }));
    const mfPath = path.join(DOCS_DIR, "data", "catalog_manifest.json");
    const expectedTabCount = fs.existsSync(mfPath)
      ? JSON.parse(fs.readFileSync(mfPath, "utf8")).tab_count
      : 139;
    report.demoBrowser = browserStats;
    if (browserStats.tabCount !== expectedTabCount) {
      errors.push(`Expected ${expectedTabCount} tabs (catalog_manifest.json), got ${browserStats.tabCount}`);
    }

    async function selectDemo(key) {
      const drawerHidden = await page.evaluate(() => document.getElementById("demo-drawer").hidden);
      if (drawerHidden) await page.click("#demo-browse");
      await page.click(`.wasm-tab[data-wasm="${key}"]`);
    }

    // A. Win64 x64 & ARM64 minisign.exe + existing macos_minisign
    for (const [key, expectedOk, expectedVer] of [
      ["win64_minisign_x64", "ED25519 VERIFIED", "WIN64 X64"],
      ["win64_minisign_arm64", "ED25519 VERIFIED", "WIN64 ARM64"],
      ["macos_minisign", "ED25519 VERIFIED", "MACOS MACH-O"],
    ]) {
      await selectDemo(key);
      const pillOk = await waitForPill(page, expectedOk, 30000);
      await page.waitForTimeout(200);
      const vis = await isCanvasNonBlank(page, "#wasm-sdl-canvas");
      await page.click("#wasm-ms-tamper-btn");
      const pillTamper = await waitForPill(page, "TAMPER REJECTED", 20000);
      await page.click("#wasm-ms-ver-btn");
      const pillVer = await waitForPill(page, expectedVer, 20000);
      await page.click('.fault-btn[data-fault="1"]');
      const pillFault = await waitForPill(page, "RETURN AND STATE MATCH", 15000);
      report.demos[key] = { pillOk, vis, pillTamper, pillVer, pillFault };
      if (!vis.ok) errors.push(`${key} canvas blank: ${JSON.stringify(vis)}`);
    }

    // B. Alpine GNU bc 1.08.2
    await selectDemo("alpine_bc");
    const bcOk = await waitForPill(page, "GNU BC 1.08.2 OK", 30000);
    await page.waitForTimeout(200);
    const bcOut = await page.textContent("#wasm-output");
    const bcVis = await isCanvasNonBlank(page, "#wasm-sdl-canvas");
    await page.click("#wasm-bc-syn-btn");
    const bcSyn = await waitForPill(page, "BC SYNTAX ERROR CAUGHT", 15000);
    await page.click("#wasm-bc-ver-btn");
    const bcVer = await waitForPill(page, "UPSTREAM GNU BC 1.08.2", 15000);
    await page.click('.fault-btn[data-fault="1"]');
    const bcFault = await waitForPill(page, "RETURN AND STATE MATCH", 15000);
    report.demos.alpine_bc = {
      bcOk,
      hasBigInts: bcOut.includes("340282366920938463463374607431768211456") && bcOut.includes("3.1415926535897932384626433832795028841968"),
      bcVis,
      bcSyn,
      bcVer,
      bcFault,
    };
    if (!report.demos.alpine_bc.hasBigInts) errors.push("alpine_bc missing expected arbitrary-precision math output");
    if (!bcVis.ok) errors.push(`alpine_bc canvas blank: ${JSON.stringify(bcVis)}`);

    // C. All 9 Classic & Expanded-ISA libz.so demos + bzip2 & XZ/LZMA2 .so demos
    for (const [key, errTag] of [
      ["alpine_armv7_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_ppc_be_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_m68k_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_mips_be_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_mips_le_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["alpine_x86_32_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_sparc64_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_sparc32_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["debian_alpha_libz", "Z_DATA_ERROR (-3) CAUGHT"],
      ["alpine_x64_libbz2", "BZ_DATA_ERROR (-4) CAUGHT"],
      ["alpine_x64_liblzma", "LZMA_DATA_ERROR (-9) CAUGHT"],
    ]) {
      await selectDemo(key);
      const pillOk = await waitForPill(page, "ROUNDTRIP OK", 30000);
      await page.waitForTimeout(150);
      const vis = await isCanvasNonBlank(page, "#wasm-sdl-canvas");
      await page.click("#wasm-rvz-vec-btn");
      const pillVec = await waitForPill(page, "RFC VECTORS EXACT", 20000);
      await page.click("#wasm-rvz-corrupt-btn");
      const pillCorrupt = await waitForPill(page, errTag, 20000);
      await page.click('.fault-btn[data-fault="1"]');
      const pillFault = await waitForPill(page, "RETURN AND STATE MATCH", 15000);
      report.demos[key] = { pillOk, vis, pillVec, pillCorrupt, pillFault };
      if (!vis.ok) errors.push(`${key} canvas blank: ${JSON.stringify(vis)}`);
    }

    // D. Pass 80+82 Physical Handheld & Pocket Synth Hardware Shells (all 13 shells + Sega Mode 1 dynamic toggle + tactile button press)
    const hhChecks = [
      ["tobu_gameboy", 0, 1],
      ["gba_arkanoid", 0, 1],
      ["nintendo_ds_arm9_dual_3d", 0, 2],
      ["sony_psp_allegrex_gu_3d", 0, 1],
      ["sony_psp_allegrex_gu_3d", 1, 1],
      ["sony_psp_allegrex_gu_3d", 2, 1],
      ["pocketstation_arm7_lcd", 0, 1],
      ["sega_master_system_gamegear", 1, 1],
      ["switch_tegra_maxwell_3d", 0, 1],
      ["switch2_ampere_3d", 0, 1],
      ["virtualboy_v810_stereo_3d", 0, 1],
      ["palmpilot_palmos_68k_prc", 0, 1],
      ["symbian_psion_epoc_e32", 0, 1],
      ["ios_armv7_android_bilateral", 0, 1],
      ["jieli_pi32v2_fm1_synth", 0, 1],
      ["jieli_pi32v2_fm1_synth", 1, 1],
      ["jieli_pi32v2_fm1_synth", 2, 1],
    ];
    report.handhelds = {};
    // Verify Sega SMS Mode 0 disables shell, Mode 1 activates Game Gear shell
    await selectDemo("sega_master_system_gamegear");
    await page.waitForTimeout(350);
    const smsM0Active = await page.evaluate(() => document.getElementById("wasm-sdl-stage")?.classList.contains("is-handheld-shell-active") || false);
    if (smsM0Active) errors.push("sega_master_system_gamegear Mode 0 should not activate handheld shell");
    for (const [key, mode, expectCanvases] of hhChecks) {
      await selectDemo(key);
      await page.waitForTimeout(350);
      if (mode > 0) {
        await page.evaluate((m) => document.getElementById(`wasm-model-btn-${m}`)?.click(), mode);
        await page.waitForTimeout(250);
      }
      const hhInfo = await page.evaluate(() => {
        const stage = document.getElementById("wasm-sdl-stage");
        const mount = document.getElementById("wasm-handheld-mount");
        const cap = document.getElementById("wasm-sdl-caption");
        const active = Boolean(stage && stage.classList.contains("is-handheld-shell-active") && mount && !mount.hidden);
        const captionH = cap ? Math.round(cap.getBoundingClientRect().height) : 0;
        const canvases = mount ? Array.from(mount.querySelectorAll("canvas.hh-screen-canvas")).map((c) => {
          const ctx = c.getContext("2d");
          const d = ctx ? ctx.getImageData(0, 0, c.width, c.height).data : new Uint8ClampedArray(0);
          let nz = 0;
          for (let i = 0; i < d.length; i += 32) if (d[i + 3] > 0 && (d[i] > 10 || d[i + 1] > 10 || d[i + 2] > 10)) nz++;
          const rect = c.getBoundingClientRect();
          const na = c.width / Math.max(1, c.height);
          const ra = rect.width / Math.max(1, rect.height);
          const distPct = Math.round((Math.abs(ra - na) / na) * 1000) / 10;
          return { w: c.width, h: c.height, nz, distPct };
        }) : [];
        return { active, captionH, count: canvases.length, canvases };
      });
      report.handhelds[`${key}:m${mode}`] = hhInfo;
      if (!hhInfo.active || hhInfo.captionH > 90 || hhInfo.count !== expectCanvases || hhInfo.canvases.some((c) => c.nz < 15 || c.distPct > 2.0)) {
        errors.push(`Pass 80 handheld check failed on ${key} mode ${mode}: ${JSON.stringify(hhInfo)}`);
      }
    }
    // Verify tactile keyboard visual sync on DMG-01 (ArrowRight depresses physical D-pad right)
    await selectDemo("tobu_gameboy");
    await page.waitForTimeout(300);
    await page.evaluate(() => document.getElementById("wasm-sdl-stage")?.focus());
    await page.keyboard.down("ArrowRight");
    await page.waitForTimeout(80);
    const dmgKeySync = await page.evaluate(() => Boolean(document.querySelector('#wasm-handheld-mount [data-hh-ctrl="right"]')?.classList.contains("is-pressed")));
    await page.keyboard.up("ArrowRight");
    if (!dmgKeySync) errors.push("Pass 80 DMG-01 keyboard-to-shell visual sync failed for ArrowRight");

    // Verify single-button isolation (no broadcast clobber) on Psion Series 5 + Switch 2 + PSP
    await selectDemo("symbian_psion_epoc_e32");
    await page.waitForTimeout(300);
    const psionIso = await page.evaluate(() => {
      const g = Array.from(document.querySelectorAll("#wasm-handheld-mount .hh-qkey")).find((el) => el.textContent === "G");
      g.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, pointerId: 11 }));
      const clickCnt = document.querySelectorAll("#wasm-handheld-mount .is-pressed").length;
      g.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, pointerId: 11 }));
      return clickCnt;
    });
    await page.evaluate(() => document.getElementById("wasm-sdl-stage")?.focus());
    await page.keyboard.down("Space");
    await page.waitForTimeout(60);
    const psionSpaceCnt = await page.evaluate(() => document.querySelectorAll("#wasm-handheld-mount .is-pressed").length);
    await page.keyboard.up("Space");
    if (psionIso !== 1 || psionSpaceCnt !== 1) errors.push(`Pass 80 Psion single-key isolation failed: click=${psionIso}, space=${psionSpaceCnt}`);

    // Verify Nintendo DS bottom resistive touchscreen drag + clean teardown on mode switch
    await selectDemo("nintendo_ds_arm9_dual_3d");
    await page.waitForTimeout(350);
    await page.locator('canvas[data-hh-touch="nds"]').scrollIntoViewIfNeeded();
    const ndsBefore = await page.evaluate(() => {
      const c = document.querySelector('canvas[data-hh-touch="nds"]');
      return Array.from(c.getContext("2d").getImageData(0, 0, c.width, c.height).data);
    });
    const ndsBox = await page.locator('canvas[data-hh-touch="nds"]').boundingBox();
    await page.mouse.move(ndsBox.x + ndsBox.width * 0.85, ndsBox.y + ndsBox.height * 0.5);
    await page.mouse.down();
    await page.waitForTimeout(250);
    await page.evaluate(() => document.getElementById("wasm-model-btn-2")?.click());
    await page.waitForTimeout(180);
    await page.mouse.up();
    await page.evaluate(() => document.getElementById("wasm-model-btn-0")?.click());
    await page.waitForTimeout(180);
    const ndsTouchCheck = await page.evaluate((before) => {
      const c = document.querySelector('canvas[data-hh-touch="nds"]');
      const after = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
      let diff = 0;
      for (let i = 0; i < before.length; i += 4) if (before[i] !== after[i] || before[i + 1] !== after[i + 1] || before[i + 2] !== after[i + 2]) diff++;
      return { diff, stuck: document.querySelectorAll("#wasm-handheld-mount .is-pressed").length, touchAction: getComputedStyle(c).touchAction };
    }, ndsBefore);
    if (ndsTouchCheck.diff < 10 || ndsTouchCheck.stuck !== 0 || ndsTouchCheck.touchAction !== "none") {
      errors.push(`Pass 80 NDS touch check failed: ${JSON.stringify(ndsTouchCheck)}`);
    }

    // Verify pseudo-fullscreen fixed positioning and non-overlapping layout on Virtual Boy
    await selectDemo("virtualboy_v810_stereo_3d");
    await page.waitForTimeout(300);
    await page.evaluate(() => {
      document.getElementById("wasm-sdl-stage")?.classList.add("is-pseudo-fullscreen");
      document.body.classList.add("is-wasm-pseudo-fs");
      window.dispatchEvent(new Event("resize"));
    });
    await page.waitForTimeout(180);
    const fsCheck = await page.evaluate(() => {
      const stage = document.getElementById("wasm-sdl-stage");
      const sr = stage.getBoundingClientRect();
      const vb = document.querySelector("#wasm-handheld-mount .hh-vb").getBoundingClientRect();
      const spec = document.getElementById("hh-spec-strip").getBoundingClientRect();
      const cap = document.getElementById("wasm-sdl-caption").getBoundingClientRect();
      return {
        pos: getComputedStyle(stage).position,
        stageTop: Math.round(sr.top),
        clippedTop: vb.top < sr.top - 1,
        overlapSpec: vb.bottom > spec.top + 1,
        overlapCap: spec.bottom > cap.top + 1,
        clippedBottom: cap.bottom > sr.bottom + 2,
      };
    });
    await page.evaluate(() => {
      document.getElementById("wasm-sdl-stage")?.classList.remove("is-pseudo-fullscreen");
      document.body.classList.remove("is-wasm-pseudo-fs");
      window.dispatchEvent(new Event("resize"));
    });
    if (fsCheck.pos !== "fixed" || fsCheck.stageTop !== 0 || fsCheck.clippedTop || fsCheck.overlapSpec || fsCheck.overlapCap || fsCheck.clippedBottom) {
      errors.push(`Pass 80 pseudo-fullscreen layout failed: ${JSON.stringify(fsCheck)}`);
    }

    // Pass 81: Verify top-docked controls, collapsed Technical Details, [ / ] mode cycling & guarded inputs, and WebGL2 MSAA + AF
    await selectDemo("directx_9_10_11_12");
    await page.waitForTimeout(350);
    const p81Dx = await page.evaluate(() => {
      const det = document.getElementById("wasm-module-desc-box");
      const ctrl = document.getElementById("wasm-stage-controls");
      const stage = document.getElementById("wasm-sdl-stage");
      const prevBtn = document.getElementById("wasm-mode-prev-btn");
      const nextBtn = document.getElementById("wasm-mode-next-btn");
      const ind = document.getElementById("wasm-mode-cycle-indicator");
      const cr = ctrl?.getBoundingClientRect();
      const sr = stage?.getBoundingClientRect();
      const aa = window.__JANUS_WEBGL_AA_AF || null;
      return {
        isDetails: det?.tagName === "DETAILS",
        openByDefault: Boolean(det?.open),
        controlsAboveStage: Boolean(cr && sr && cr.bottom <= sr.top + 2),
        prevLabel: prevBtn?.getAttribute("aria-label") || "",
        nextLabel: nextBtn?.getAttribute("aria-label") || "",
        ind0: ind?.textContent?.trim() || "",
        aa,
        overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
      };
    });
    if (!p81Dx.isDetails || p81Dx.openByDefault || !p81Dx.controlsAboveStage || !p81Dx.prevLabel.includes("[") || !p81Dx.nextLabel.includes("]") || p81Dx.ind0 !== "1/6" || p81Dx.overflowX) {
      errors.push(`Pass 81 DirectX stage UX check failed: ${JSON.stringify(p81Dx)}`);
    }
    // Verify clicking Technical Details summary opens it, then close it again
    await page.click("#wasm-module-desc-box > summary");
    const detOpened = await page.evaluate(() => Boolean(document.getElementById("wasm-module-desc-box")?.open));
    await page.click("#wasm-module-desc-box > summary");
    if (!detOpened) errors.push("Pass 81 Technical Details <details> did not expand on click");

    // Verify ] button and [ keyboard shortcut cycle modes on SNES Coin Dash without hijacking input fields
    await selectDemo("snes_65c816_mode7_spc700");
    await page.waitForTimeout(350);
    await page.click("#wasm-mode-next-btn");
    await page.waitForTimeout(180);
    const snesInd1 = await page.evaluate(() => document.getElementById("wasm-mode-cycle-indicator")?.textContent?.trim() || "");
    await page.evaluate(() => document.getElementById("wasm-sdl-stage")?.focus());
    await page.keyboard.press("]");
    await page.waitForTimeout(180);
    const snesInd2 = await page.evaluate(() => document.getElementById("wasm-mode-cycle-indicator")?.textContent?.trim() || "");
    await page.keyboard.press("[");
    await page.waitForTimeout(180);
    const snesIndBack = await page.evaluate(() => document.getElementById("wasm-mode-cycle-indicator")?.textContent?.trim() || "");
    if (snesInd1 !== "2/3" || snesInd2 !== "3/3" || snesIndBack !== "2/3") {
      errors.push(`Pass 81 [ / ] mode cycling failed on SNES: ${snesInd1} -> ${snesInd2} -> ${snesIndBack}`);
    }
    // Verify typing [ ] inside Turing Bombe interactive input is NEVER hijacked
    await selectDemo("turing_1940_bletchley_bombe");
    await page.waitForTimeout(350);
    const bombeBefore = await page.evaluate(() => document.getElementById("wasm-mode-cycle-indicator")?.textContent?.trim() || "");
    await page.focus("#wasm-con6-io-input");
    await page.keyboard.press("]");
    await page.waitForTimeout(120);
    const bombeAfter = await page.evaluate(() => document.getElementById("wasm-mode-cycle-indicator")?.textContent?.trim() || "");
    if (bombeBefore !== bombeAfter) {
      errors.push(`Pass 81 keyboard ] was hijacked while focused inside textarea: ${bombeBefore} -> ${bombeAfter}`);
    }

    // E. v1.3.0 Site Alignment, 30s Hero Quick-Try Strip, Power Tools JNST v1 Save/Load, & Interactive Playground Proofs
    const v13Check = await page.evaluate(() => {
      const tooling = document.getElementById("tooling")?.textContent || "";
      const footer = document.querySelector(".site-footer")?.textContent || "";
      const hasPi32Btn = Boolean(document.querySelector('.drop-sample-btn[data-name="fm1_pi32v2_synth.fwsc"]'));
      const hasVfsWasmBtn = Boolean(document.querySelector('.drop-sample-btn[data-name="posix_vfs_upper_x64.wasm"]'));
      const hasVfbAudBtn = Boolean(document.querySelector('.drop-sample-btn[data-name="vfb_audio_pi32v2.wasm"]'));
      const hasTrapProbeBtn = Boolean(document.getElementById("drop-probe-traps-btn"));
      const hasDiffTab = Boolean(document.getElementById("drop-view-diff"));
      const hasExportHtml = Boolean(document.getElementById("drop-export-html"));
      const hasDirectWasmBtn = Boolean(document.getElementById("drop-compile-wasm"));
      const quickChips = document.querySelectorAll(".hero-quick-chip").length;
      return {
        hasV200Tooling: tooling.includes("v2.1.0") && tooling.includes("janus-aot:2.0.0"),
        hasV200Footer: footer.includes("JANUS-AOT v2.1.0"),
        hasPi32Btn,
        hasVfsWasmBtn,
        hasVfbAudBtn,
        hasTrapProbeBtn,
        hasDiffTab,
        hasExportHtml,
        hasDirectWasmBtn,
        quickChips,
      };
    });
    report.v13 = v13Check;
    if (!v13Check.hasV200Tooling || !v13Check.hasV200Footer || !v13Check.hasPi32Btn || !v13Check.hasVfsWasmBtn || !v13Check.hasVfbAudBtn || !v13Check.hasTrapProbeBtn || !v13Check.hasDiffTab || !v13Check.hasExportHtml || !v13Check.hasDirectWasmBtn || v13Check.quickChips < 4) {
      errors.push(`v2.0.0 site alignment check failed: ${JSON.stringify(v13Check)}`);
    }

    // Verify 30s quick-try chip switches active demo directly
    await page.click('.hero-quick-chip[data-quick-demo="second_reality"]');
    await page.waitForTimeout(400);
    const activeAfterQuick = await page.evaluate(() => window.__janusActiveWasm?.url || "");
    if (!activeAfterQuick.includes("second_reality")) {
      errors.push(`v1.3.0 hero quick-try chip failed to activate second_reality: got ${activeAfterQuick}`);
    }

    // Verify Inspect Live WASM + JNST v1 linear-memory save/load roundtrip & SHA-256 mismatch rejection
    const jnstCheck = await page.evaluate(async () => {
      const mod = await import("./js/power_tools.js");
      const active = window.__janusActiveWasm;
      if (!active || !active.memory || !active.sha256) return { ok: false, reason: "no_active_wasm" };
      const u8 = new Uint8Array(active.memory.buffer);
      const origByte = u8[16];
      let capturedBlob = null;
      const origCreate = URL.createObjectURL;
      const origClick = HTMLAnchorElement.prototype.click;
      URL.createObjectURL = (blob) => { capturedBlob = blob; return origCreate.call(URL, blob); };
      HTMLAnchorElement.prototype.click = () => {};
      const st = document.createElement("span");
      try {
        await mod.exportStateSnapshot("second_reality", st);
      } finally {
        URL.createObjectURL = origCreate;
        HTMLAnchorElement.prototype.click = origClick;
      }
      if (!capturedBlob) return { ok: false, reason: "no_blob_exported" };
      const snapBytes = new Uint8Array(await capturedBlob.arrayBuffer());
      u8[16] = (origByte ^ 0xA5) & 0xFF;
      const stLoad = document.createElement("span");
      await mod.importStateSnapshot(new File([snapBytes], "ok.janus-state"), stLoad);
      const restoredOk = (new Uint8Array(active.memory.buffer)[16] === origByte) && stLoad.textContent.includes("Restored");
      const badHdr = new Uint8Array(64);
      badHdr.set([0x4A, 0x4E, 0x53, 0x54], 0);
      new DataView(badHdr.buffer).setUint32(4, 1, true);
      badHdr[8] = 0xDE;
      const stBad = document.createElement("span");
      await mod.importStateSnapshot(new File([badHdr], "bad.janus-state"), stBad);
      const refusedBad = stBad.textContent.includes("Refused restore");
      return { ok: restoredOk && refusedBad, restoredOk, refusedBad, loadMsg: stLoad.textContent, badMsg: stBad.textContent };
    });
    report.v13.jnst = jnstCheck;
    if (!jnstCheck.ok) {
      errors.push(`v1.3.0 JNST v1 linear-memory check failed: ${JSON.stringify(jnstCheck)}`);
    }

    // Verify 1-click zero-import POSIX+VFS .wasm execution in #drop-lifter
    await page.click('.drop-sample-btn[data-name="posix_vfs_upper_x64.wasm"]');
    await page.waitForFunction(
      () => (document.getElementById("drop-output")?.textContent || "").includes("VFS-OK:13:out.txt"),
      null,
      { timeout: 10000 }
    );
    const vfsDropTxt = await page.textContent("#drop-output");
    const exportEnabled = await page.evaluate(() => !document.getElementById("drop-export-html").disabled);
    report.v13.vfsWasmOk = vfsDropTxt.includes("VFS-OK:13:out.txt") && vfsDropTxt.includes("JANUS-VFS-V13") && exportEnabled;
    if (!report.v13.vfsWasmOk) {
      errors.push("v1.3.0 1-click POSIX+VFS .wasm sample check failed");
    }

    // Verify 1-click zero-import VFB+Audio .wasm canvas + PCM button
    await page.click('.drop-sample-btn[data-name="vfb_audio_pi32v2.wasm"]');
    await page.waitForFunction(
      () => Boolean(document.getElementById("drop-vfb-canvas")) && Boolean(document.getElementById("drop-play-pcm-btn")),
      null,
      { timeout: 10000 }
    );
    const vfbCanvasOk = await isCanvasNonBlank(page, "#drop-vfb-canvas");
    report.v13.vfbAudioOk = vfbCanvasOk.ok;
    if (!vfbCanvasOk.ok) {
      errors.push(`v1.3.0 VFB+Audio canvas blank: ${JSON.stringify(vfbCanvasOk)}`);
    }

    // Verify live 5-trap --harden WASM probe button (-11..-15)
    await page.click("#drop-probe-traps-btn");
    await page.waitForFunction(
      () => (document.getElementById("drop-status-pill")?.textContent || "").includes("5/5 --HARDEN TRAPS FIRED"),
      null,
      { timeout: 10000 }
    );
    const trapTxt = await page.textContent("#drop-output");
    report.v13.trapProbeOk = trapTxt.includes('"all_five_traps_verified": true') && trapTxt.includes("-11") && trapTxt.includes("-15");
    if (!report.v13.trapProbeOk) {
      errors.push("v1.3.0 live 5-trap --harden probe failed");
    }

    // Verify instant zero-Pyodide .wasm verifier via #drop-file-input
    const pdpWasmPath = path.join(DOCS_DIR, "assets", "wasm", "pdp11_v7_1975.wasm");
    await page.setInputFiles("#drop-file-input", pdpWasmPath);
    await page.waitForFunction(
      () => (document.getElementById("drop-status-pill")?.textContent || "").includes("ZERO-IMPORT WASM VERIFIED"),
      null,
      { timeout: 10000 }
    );
    const dropOutTxt = await page.textContent("#drop-output");
    report.v13.wasmDropOk = dropOutTxt.includes("ZERO HOST IMPORTS VERIFIED") && dropOutTxt.includes("JANUS-UNIX-V7-PDP11-1975!");
    if (!report.v13.wasmDropOk) {
      errors.push("v1.3.0 instant .wasm drop verifier did not run pdp11_v7_1975.wasm cleanly");
    }

    // F. Track B.3 & F.3 Live Browser QA Gates: SourceMap/CFG + Step-Debugger + WebMIDI + WAV Recorder + Service Worker Offline
    // F.1 SourceMap v3 & CFG tab (#drop-view-cfg)
    await page.click("#drop-view-cfg");
    await page.waitForTimeout(150);
    const cfgTxt = await page.textContent("#drop-output");
    const cfgOk = cfgTxt.includes("SourceMap v3") && cfgTxt.includes("mappings_preview");
    report.v20 = { cfgOk };
    if (!cfgOk) errors.push("Track B.3 #drop-view-cfg SourceMap v3 / CFG view check failed");

    // F.2 Interactive SourceMap v3 Step-Debugger (#drop-view-dbg): breakpoint toggle, Step Insn, register update, --harden trap replay
    await page.click("#drop-view-dbg");
    await page.waitForTimeout(150);
    const dbgBefore = await page.textContent("#dbg-state-badge");
    await page.click("#dbg-bp-toggle-btn");
    await page.click("#dbg-step-btn");
    const dbgAfterStep = await page.textContent("#dbg-state-badge");
    await page.click("#dbg-trap-replay-btn");
    const dbgTrapBadge = await page.textContent("#dbg-state-badge");
    const dbgHexLen = (await page.textContent("#dbg-mem-hex") || "").length;
    const dbgOk =
      dbgBefore !== dbgAfterStep &&
      dbgAfterStep.includes("steps 1/") &&
      dbgAfterStep.includes("BPs 1") &&
      dbgTrapBadge.includes("TRAP -11") &&
      dbgHexLen > 120;
    report.v20.stepDebugger = { dbgOk, dbgBefore, dbgAfterStep, dbgTrapBadge, dbgHexLen };
    if (!dbgOk) errors.push(`Track F.3 Step-Debugger check failed: ${JSON.stringify(report.v20.stepDebugger)}`);

    // F.2b v2.1.0 Workbench Tabs (#drop-view-decompile, #drop-view-audit, #drop-view-llvm) + JNST v2 Capsule Export/Import/Tamper
    const v21Wb = await page.evaluate(async () => {
      const hasDec = Boolean(document.getElementById("drop-view-decompile"));
      const hasAud = Boolean(document.getElementById("drop-view-audit"));
      const hasLlvm = Boolean(document.getElementById("drop-view-llvm"));
      const hasSarif = Boolean(document.getElementById("drop-export-sarif"));
      const hasSbom = Boolean(document.getElementById("drop-export-sbom"));
      const hasCond = Boolean(document.getElementById("dbg-bp-cond-input"));
      const hasCs = Boolean(document.getElementById("dbg-callstack-badge"));
      const dl = window.JANUS_DROP_LIFTER;
      let capOk = false;
      let capTamperCaught = false;
      if (dl && typeof dl.encodeBrowserCapsuleV2 === "function" && typeof dl.importBrowserCapsuleV2 === "function") {
        const exp = await dl.encodeBrowserCapsuleV2();
        const imp = await dl.importBrowserCapsuleV2(exp.bytes);
        capOk = Boolean(imp && imp.verified && exp.bytes[0] === 0x4a && exp.bytes[1] === 0x4e);
        const bad = exp.bytes.slice();
        bad[bad.length - 1] ^= 0x01;
        try {
          await dl.importBrowserCapsuleV2(bad);
        } catch (_) {
          capTamperCaught = true;
        }
      }
      return { hasDec, hasAud, hasLlvm, hasSarif, hasSbom, hasCond, hasCs, capOk, capTamperCaught };
    });
    report.v21Workbench = v21Wb;
    if (!v21Wb.hasDec || !v21Wb.hasAud || !v21Wb.hasLlvm || !v21Wb.hasSarif || !v21Wb.hasSbom || !v21Wb.hasCond || !v21Wb.hasCs || !v21Wb.capOk || !v21Wb.capTamperCaught) {
      errors.push(`v2.1.0 Workbench & JNST v2 check failed: ${JSON.stringify(v21Wb)}`);
    }

    // F.3 WebMIDI drop-in (`js/webmidi_dropin.js`) synthetic MIDI note-on/note-off & .mid magic detection
    await selectDemo("roland_mt32_sc88_studio");
    await page.waitForTimeout(350);
    const midiCheck = await page.evaluate(async () => {
      const wm = await import("./js/webmidi_dropin.js");
      const detMid = wm.detectMediaFormat(new Uint8Array([0x4d, 0x54, 0x68, 0x64, 0, 0, 0, 6]));
      const detSyx = wm.detectMediaFormat(new Uint8Array([0xf0, 0x41, 0x10, 0x16, 0x12, 0xf7]));
      const seen = [];
      const onMidi = (e) => seen.push(e.detail);
      window.addEventListener("janus:midi", onMidi);
      window.dispatchEvent(new CustomEvent("janus:midi", { detail: { status: 0x90, d1: 60, d2: 100, raw: [0x90, 60, 100] } }));
      window.dispatchEvent(new CustomEvent("janus:midi", { detail: { status: 0x80, d1: 60, d2: 0, raw: [0x80, 60, 0] } }));
      window.removeEventListener("janus:midi", onMidi);
      return {
        midFormat: detMid?.format || null,
        syxFormat: detSyx?.format || null,
        eventsReceived: seen.length,
        noteOn: seen[0]?.d1 === 60 && seen[0]?.status === 0x90,
        noteOff: seen[1]?.d1 === 60 && seen[1]?.status === 0x80,
      };
    });
    report.v20.webmidi = midiCheck;
    if (midiCheck.midFormat !== "MIDI" || midiCheck.syxFormat !== "SYSEX" || !midiCheck.noteOn || !midiCheck.noteOff) {
      errors.push(`Track B.3 WebMIDI check failed: ${JSON.stringify(midiCheck)}`);
    }

    // F.4 Lazy-load `#wasm-record-wav-btn` + RIFF:WAVE 16-bit PCM capture on Roland synth
    const wavCheck = await page.evaluate(async () => {
      const btn = document.getElementById("wasm-record-wav-btn");
      if (!btn) return { ok: false, reason: "missing_wav_btn" };
      if (!window.JANUS_WAV_RECORDER) {
        await new Promise((resolve, reject) => {
          const s = document.createElement("script");
          s.src = "js/wav_recorder.js";
          s.onload = resolve;
          s.onerror = reject;
          document.head.appendChild(s);
        });
      }
      window.JANUS_WAV_RECORDER.start("roland_mt32_sc88_studio");
      const synthFrames = new Int16Array(2048);
      for (let i = 0; i < synthFrames.length; i++) synthFrames[i] = Math.round(Math.sin(i * 0.08) * 12000);
      if (typeof window.__janusWavCapture === "function") {
        window.__janusWavCapture(synthFrames, 1024, 44100, 2);
      }
      const res = window.JANUS_WAV_RECORDER.stopAndDownload(true);
      if (!res || !res.ok || !res.blob) return { ok: false, reason: "no_blob" };
      const hdr = new Uint8Array(await res.blob.slice(0, 12).arrayBuffer());
      const riff = String.fromCharCode(hdr[0], hdr[1], hdr[2], hdr[3]);
      const wave = String.fromCharCode(hdr[8], hdr[9], hdr[10], hdr[11]);
      return { ok: riff === "RIFF" && wave === "WAVE" && res.bytes === 44 + 1024 * 4, riff, wave, bytes: res.bytes, frames: res.frames };
    });
    report.v20.wavRecorder = wavCheck;
    if (!wavCheck.ok) {
      errors.push(`Track B.3 WAV recorder check failed: ${JSON.stringify(wavCheck)}`);
    }

    // F.5 Service Worker registration (`sw.js`) + offline repeat load (`context.setOffline(true)`)
    const swReg = await page.evaluate(async () => {
      if (!("serviceWorker" in navigator)) return { supported: false };
      const reg = await navigator.serviceWorker.register("./sw.js");
      await navigator.serviceWorker.ready;
      return { supported: true, scope: reg.scope, active: Boolean(reg.active || navigator.serviceWorker.controller) };
    });
    await page.reload({ waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForTimeout(400);
    isDeliberateOffline = true;
    await ctx.setOffline(true);
    let offlineLoaded = false;
    let offlineTitle = "";
    try {
      await page.reload({ waitUntil: "domcontentloaded", timeout: 15000 });
      offlineTitle = await page.title();
      offlineLoaded = offlineTitle.includes("JANUS");
    } catch (_) {
      offlineLoaded = false;
    } finally {
      await ctx.setOffline(false);
      isDeliberateOffline = false;
    }
    report.v20.serviceWorker = { ...swReg, offlineLoaded, offlineTitle };
    if (!swReg.supported || !swReg.active || !offlineLoaded) {
      errors.push(`Track B.3 Service Worker offline check failed: ${JSON.stringify(report.v20.serviceWorker)}`);
    }

    if (intErrs.length) errors.push(`Interactive console/network errors: ${intErrs.join("; ")}`);
    await ctx.close();
  } finally {
    if (browser) await browser.close();
    srv.close();
  }

  console.log(JSON.stringify({ ok: errors.length === 0, errorCount: errors.length, errors, report }, null, 2));
  if (errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
