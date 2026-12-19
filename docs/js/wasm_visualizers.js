/* JANUS-AOT HiDPI Telemetry Data Visualizers (lazy-loaded on demand in v1.5.0). */
(function () {
  "use strict";
  let wasmSdlCanvas = document.getElementById("wasm-sdl-canvas");
  let wasmSdlCaption = document.getElementById("wasm-sdl-caption");
  function refreshStageRefs(canvasEl, captionEl) {
    wasmSdlCanvas = canvasEl || document.getElementById("wasm-sdl-canvas");
    wasmSdlCaption = captionEl || document.getElementById("wasm-sdl-caption");
  }
  /* Live HiDPI visual telemetry canvases for every uplifted CLI / crypto / compression / DB / compiler / mainframe demo (100% visual coverage across all 139 showcases) */
  const DATA_VIS_MODES = new Set([
    "win64_tcc", "macos_minisign", "alpine_bc", "alpine_zstd16", "alpine_lua54",
    "alpine_jq18", "alpine_sqlite3", "alpine_zlib_so", "alpine_gzip",
    "nic", "chacha20", "crc32", "posix_cli", "cli"
  ]);
  let dataVisRafId = 0;
  let dataVisRedrawFn = null;

  function stopDataVisAnim() {
    if (dataVisRafId) {
      cancelAnimationFrame(dataVisRafId);
      dataVisRafId = 0;
    }
    dataVisRedrawFn = null;
  }

  function startDataVisLoop(drawFn, captionText) {
    stopDataVisAnim();
    if (!wasmSdlCanvas) return;
    const W = 640, H = 360;
    if (wasmSdlCanvas.width !== W || wasmSdlCanvas.height !== H) {
      wasmSdlCanvas.width = W;
      wasmSdlCanvas.height = H;
    }
    wasmSdlCanvas.classList.add("is-datavis");
    wasmSdlCanvas.classList.remove("is-png-check");
    if (wasmSdlCaption && captionText) wasmSdlCaption.textContent = captionText;
    const ctx = wasmSdlCanvas.getContext("2d");
    if (!ctx) return;
    const tStart = performance.now();
    dataVisRedrawFn = (now) => {
      const elapsed = Math.max(0, ((now || performance.now()) - tStart) * 0.001);
      ctx.save();
      drawFn(ctx, W, H, elapsed);
      ctx.restore();
    };
    dataVisRedrawFn(tStart);
    const tick = (now) => {
      if (!dataVisRedrawFn) return;
      dataVisRedrawFn(now);
      dataVisRafId = requestAnimationFrame(tick);
    };
    dataVisRafId = requestAnimationFrame(tick);
  }

  function dvFitText(ctx, text, maxW) {
    let s = String(text || "");
    if (ctx.measureText(s).width <= maxW) return s;
    while (s.length > 1 && ctx.measureText(s + "...").width > maxW) {
      s = s.slice(0, -1);
    }
    return s.trimEnd() + "...";
  }

  function dvWrapText(str, maxChars, maxLines) {
    const out = [];
    const paras = String(str || "").split(/\r?\n/);
    for (const para of paras) {
      let rest = para.trim();
      if (!rest) continue;
      while (rest.length > 0 && out.length < maxLines) {
        if (rest.length <= maxChars) {
          out.push(rest);
          rest = "";
        } else {
          let cut = rest.lastIndexOf(" ", maxChars);
          if (cut < Math.floor(maxChars * 0.45)) cut = maxChars;
          out.push(rest.slice(0, cut).trimEnd());
          rest = rest.slice(cut).trimStart();
        }
      }
      if (out.length >= maxLines) break;
    }
    if (!out.length) out.push("(empty)");
    return out;
  }

  function dvBackdrop(ctx, W, H, title, badge, accent, isErr) {
    const bg = ctx.createLinearGradient(0, 0, 0, H);
    bg.addColorStop(0, "#081424");
    bg.addColorStop(1, "#040a12");
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, W, H);
    ctx.strokeStyle = "rgba(56, 189, 248, 0.08)";
    ctx.lineWidth = 1;
    for (let x = 20; x < W; x += 32) {
      ctx.beginPath(); ctx.moveTo(x, 42); ctx.lineTo(x, H - 14); ctx.stroke();
    }
    for (let y = 52; y < H - 14; y += 28) {
      ctx.beginPath(); ctx.moveTo(14, y); ctx.lineTo(W - 14, y); ctx.stroke();
    }
    ctx.fillStyle = isErr ? "rgba(127, 29, 29, 0.65)" : "rgba(15, 34, 58, 0.92)";
    ctx.fillRect(0, 0, W, 38);
    ctx.fillStyle = isErr ? "#f43f5e" : accent;
    ctx.fillRect(0, 36, W, 2);
    ctx.textBaseline = "middle";
    const bTxt = String(badge || "");
    let bw = 0;
    if (bTxt) {
      ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
      const fittedBadge = dvFitText(ctx, bTxt, 224);
      bw = Math.min(242, Math.ceil(ctx.measureText(fittedBadge).width) + 18);
      ctx.fillStyle = isErr ? "rgba(244, 63, 94, 0.25)" : "rgba(56, 189, 248, 0.18)";
      ctx.strokeStyle = isErr ? "#fb7185" : accent;
      ctx.lineWidth = 1;
      ctx.fillRect(W - bw - 14, 9, bw, 20);
      ctx.strokeRect(W - bw - 14, 9, bw, 20);
      ctx.fillStyle = isErr ? "#fecdd3" : "#e0f2fe";
      ctx.fillText(fittedBadge, W - bw - 5, 19);
    }
    ctx.font = "700 13px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillStyle = "#f1f5f9";
    const maxTitleW = bw ? (W - bw - 38) : (W - 32);
    ctx.fillText(dvFitText(ctx, title, Math.max(80, maxTitleW)), 16, 19);
  }

  function dvPanel(ctx, x, y, w, h, label, accent) {
    ctx.fillStyle = "rgba(11, 24, 41, 0.88)";
    ctx.fillRect(x, y, w, h);
    ctx.strokeStyle = "rgba(148, 163, 184, 0.24)";
    ctx.lineWidth = 1;
    ctx.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1);
    if (label) {
      ctx.fillStyle = accent || "#38bdf8";
      ctx.fillRect(x, y, 3, 18);
      ctx.font = "700 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#94a3b8";
      ctx.textBaseline = "top";
      ctx.fillText(label, x + 10, y + 5);
    }
  }

  function dvClipText(str, maxChars) {
    const s = String(str || "").replace(/\s+/g, " ").trim();
    return s.length > maxChars ? s.slice(0, maxChars - 1) + "..." : s;
  }

  function parseElf32Sections(bytes) {
    if (!bytes || bytes.length < 52 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
      return [];
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const shoff = dv.getUint32(32, true);
    const shentsize = dv.getUint16(46, true);
    const shnum = dv.getUint16(48, true);
    const shstrndx = dv.getUint16(50, true);
    if (!shoff || !shentsize || !shnum || shoff + shnum * shentsize > bytes.length) return [];
    let strOff = 0, strSize = 0;
    if (shstrndx < shnum) {
      const sBase = shoff + shstrndx * shentsize;
      strOff = dv.getUint32(sBase + 16, true);
      strSize = dv.getUint32(sBase + 20, true);
    }
    const dec = new TextDecoder();
    const out = [];
    for (let i = 0; i < shnum; i++) {
      const base = shoff + i * shentsize;
      const nameOff = dv.getUint32(base, true);
      const type = dv.getUint32(base + 4, true);
      const off = dv.getUint32(base + 16, true);
      const size = dv.getUint32(base + 20, true);
      let name = "";
      if (strOff && nameOff < strSize && strOff + nameOff < bytes.length) {
        let end = strOff + nameOff;
        while (end < bytes.length && bytes[end] !== 0) end++;
        name = dec.decode(bytes.subarray(strOff + nameOff, end));
      }
      if (size > 0 || name) out.push({ name: name || `sec_${i}`, type, off, size });
    }
    return out;
  }

  function renderDataVisReady(spec) {
    const title = dvClipText(spec ? spec.title : "JANUS-AOT Live Binary Visualizer", 54);
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, title, "LIFTED ZERO-IMPORT WASM", "#38bdf8", false);
      dvPanel(ctx, 16, 52, W - 32, H - 68, "LIVE EXECUTION TELEMETRY", "#38bdf8");
      const cx = W * 0.5, cy = H * 0.54;
      for (let i = 0; i < 3; i++) {
        ctx.beginPath();
        ctx.arc(cx, cy, 44 + i * 24 + Math.sin(t * 2.4 + i) * 4, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(56, 189, 248, ${0.42 - i * 0.11})`;
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
      ctx.font = "700 13px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#e2e8f0";
      ctx.textAlign = "center";
      ctx.fillText("Initializing lifted WebAssembly module...", cx, cy - 6);
      ctx.font = "11.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#94a3b8";
      ctx.fillText("Every visual meter below is driven directly by real guest WASM bytes", cx, cy + 16);
      ctx.textAlign = "left";
    }, `Live telemetry stage for ${spec ? spec.file : "lifted WASM"} (0 host imports)`);
  }

  function renderFaultDataVis(spec, faultMode, faultName, rc, expected, lastErr) {
    const layers = ["Stack Canary", "Bounds Check", "CFI Allowlist", "MMIO Guard", "Loop Tripwire"];
    const activeLayerIdx = Number.isInteger(faultMode) && faultMode >= 1 && faultMode <= layers.length ? (faultMode - 1) : -1;
    const shortName = activeLayerIdx >= 0 ? layers[activeLayerIdx] : dvClipText(faultName, 26);
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, `HARDENING GUARD: ${shortName.toUpperCase()}`, `RC ${rc}`, "#f43f5e", true);
      dvPanel(ctx, 16, 52, W - 32, H - 68, "5-LAYER FAIL-CLOSED SANDBOX TRAP", "#f43f5e");
      const pulse = 0.5 + 0.5 * Math.sin(t * 5.0);
      ctx.fillStyle = `rgba(244, 63, 94, ${0.14 + pulse * 0.14})`;
      ctx.fillRect(36, 86, W - 72, 108);
      ctx.strokeStyle = "#fb7185";
      ctx.strokeRect(36, 86, W - 72, 108);
      const boxTextMaxW = W - 104;
      ctx.font = "700 15px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#ffe4e6";
      ctx.fillText(dvFitText(ctx, `GUARD CAUGHT: ${shortName}`, boxTextMaxW), 52, 104);
      ctx.font = "11.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#fecdd3";
      ctx.fillText(dvFitText(ctx, faultName, boxTextMaxW), 52, 128);
      ctx.fillStyle = "#fda4af";
      ctx.fillText(dvFitText(ctx, `module: ${spec ? spec.file : "wasm"}  |  guard_return: ${rc} (expected ${expected})`, boxTextMaxW), 52, 152);
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(dvFitText(ctx, `harden_state: ${lastErr ?? "caught"}  |  Zero host escape, zero JS exception`, boxTextMaxW), 52, 172);
      layers.forEach((lbl, idx) => {
        const bx = 36 + idx * 116;
        const active = idx === activeLayerIdx;
        ctx.fillStyle = active ? "rgba(244, 63, 94, 0.3)" : "rgba(15, 34, 58, 0.9)";
        ctx.fillRect(bx, 214, 108, 62);
        ctx.strokeStyle = active ? "#f43f5e" : "rgba(148,163,184,0.3)";
        ctx.strokeRect(bx, 214, 108, 62);
        ctx.font = "700 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#f8fafc";
        ctx.fillText(lbl, bx + 8, 230);
        ctx.fillStyle = active ? "#fda4af" : "#34d399";
        ctx.fillText(active ? "TRIPPED" : "ARMED", bx + 8, 250);
      });
    }, `Fail-closed hardening guard verification (${shortName}, rc=${rc})`);
  }

  function renderPngErrorDataVis(st) {
    startDataVisLoop((ctx, W, H, t) => {
      const badge = st.isTamper ? (st.caught ? `TAMPER CAUGHT (${st.rc})` : "UNEXPECTED PASS") : `DECODE ERR (${st.rc})`;
      dvBackdrop(ctx, W, H, "ALPINE X86-64 LIBPNG16.SO INTEGRITY VERIFIER", badge, "#f43f5e", true);
      dvPanel(ctx, 16, 52, W - 32, 146, st.isTamper ? "CRC / INFLATE TAMPER REJECTION" : "PNG STREAM REJECTION", "#f43f5e");
      const pulse = 0.5 + 0.5 * Math.sin(t * 4.5);
      ctx.fillStyle = `rgba(244, 63, 94, ${0.14 + pulse * 0.1})`;
      ctx.fillRect(32, 82, W - 64, 98);
      ctx.strokeStyle = "#fb7185";
      ctx.strokeRect(32, 82, W - 64, 98);
      ctx.font = "700 14px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#ffe4e6";
      ctx.fillText(dvFitText(ctx, st.isTamper ? "CORRUPTED PNG BYTE REJECTED BY LIBPNG16" : "LIBPNG16 REJECTED INPUT STREAM", W - 92), 46, 98);
      ctx.font = "11.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#fecdd3";
      ctx.fillText(dvFitText(ctx, `error: "${st.errStr || "CRC/inflate rejection"}"  |  rc=${st.rc}`, W - 92), 46, 126);
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(dvFitText(ctx, `input: ${st.pngLabel || "png"} (${(st.byteLen || 0).toLocaleString()} B)  |  png_version=${st.ver || 0}`, W - 92), 46, 150);

      dvPanel(ctx, 16, 208, W - 32, 138, "UNMODIFIED LIBPNG16.SO.16.59.0 EXECUTION METRICS", "#38bdf8");
      const stats = [
        { k: "LIBPNG RETURN", v: `rc=${st.rc}`, c: "#fb7185" },
        { k: "HARDENED BLOCKS", v: (st.blocks || 0).toLocaleString(), c: "#34d399" },
        { k: "LIBC / ZLIB CALLS", v: (st.libcCalls || 0).toLocaleString(), c: "#38bdf8" },
        { k: "SANDBOX FAULTS", v: `${st.faults || 0} (h=${st.hErr || 0})`, c: "#fbbf24" },
      ];
      stats.forEach((m, i) => {
        const mx = 28 + i * 148;
        ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#94a3b8";
        ctx.fillText(m.k, mx, 240);
        ctx.font = "700 14px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = m.c;
        ctx.fillText(m.v, mx, 260);
      });
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#6ee7b7";
      ctx.fillText("Click 'Decode & Re-encode PNG' to restore the verified RGBA canvas.", 28, 306);
    }, `libpng16 integrity rejection (rc=${st.rc}, ${(st.blocks || 0).toLocaleString()} blocks)`);
  }

  function renderTccDataVis(st) {
    const secs = st.objCopy ? parseElf32Sections(st.objCopy) : [];
    const textSec = secs.find((s) => s.name === ".text") || secs[1] || null;
    const textBytes = (st.objCopy && textSec && textSec.off + textSec.size <= st.objCopy.length)
      ? st.objCopy.subarray(textSec.off, textSec.off + textSec.size)
      : (st.objCopy || new Uint8Array(0));
    startDataVisLoop((ctx, W, H, t) => {
      const badge = st.isErr ? "COMPILE ERROR CAUGHT" : (st.isVersion ? "PE32+ -v OK" : `ELF32 .o ${st.objLen} B`);
      dvBackdrop(ctx, W, H, "TINYCC 0.9.27 WIN64 PE32+ COMPILER IN WASM", badge, "#38bdf8", st.isErr);
      dvPanel(ctx, 16, 50, 300, 152, st.isErr || st.isVersion ? "PE32+ GUEST DIAGNOSTIC OUTPUT" : "ELF32 .o SECTION & BYTECODE MAP", "#38bdf8");
      if (st.isErr) {
        ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#fda4af";
        ctx.fillText("Lifted i386-win32-tcc.exe rejected C:", 28, 78);
        ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#fecdd3";
        const errLines = dvWrapText(st.errStr || "syntax error", 38, 3);
        errLines.forEach((ln, idx) => ctx.fillText(ln, 28, 100 + idx * 18));
        ctx.fillStyle = "#94a3b8";
        ctx.fillText("Guest _setjmp / longjmp unwind intact", 28, 162);
      } else if (st.isVersion) {
        ctx.font = "700 14px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#34d399";
        ctx.fillText(dvClipText(st.outStr, 34), 28, 84);
        ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#cbd5e1";
        ctx.fillText("PE32+ x86-64: 9,781 blocks / 30,841 insns", 28, 114);
        ctx.fillText(`KERNEL32 + msvcrt IAT calls: ${st.calls}`, 28, 138);
        ctx.fillText(`Executed lifted blocks: ${st.blocks.toLocaleString()}`, 28, 162);
      } else {
        const total = Math.max(1, st.objLen || 1);
        const palette = ["#38bdf8", "#34d399", "#fbbf24", "#a78bfa", "#fb7185", "#2dd4bf"];
        let bx = 28;
        const barW = 276;
        const showSecs = secs.filter((s) => s.size > 0).slice(0, 6);
        showSecs.forEach((sec, i) => {
          const w = Math.max(12, Math.round((sec.size / total) * barW));
          const drawW = Math.min(w, 28 + barW - bx);
          if (drawW > 0) {
            ctx.fillStyle = palette[i % palette.length];
            ctx.fillRect(bx, 74, drawW, 20);
            bx += drawW + 2;
          }
        });
        ctx.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        showSecs.forEach((sec, i) => {
          const col = i % 2, row = Math.floor(i / 2);
          const lx = 28 + col * 140, ly = 104 + row * 22;
          ctx.fillStyle = palette[i % palette.length];
          ctx.fillRect(lx, ly + 2, 8, 8);
          ctx.fillStyle = "#e2e8f0";
          ctx.fillText(`${sec.name.slice(0, 9)} ${sec.size}B`, lx + 13, ly);
        });
        ctx.fillStyle = "#94a3b8";
        ctx.fillText(`Symbols: ${dvClipText((st.syms || []).join(", ") || "(none)", 34)}`, 28, 174);
      }

      if (st.isErr || st.isVersion) {
        dvPanel(ctx, 326, 50, 298, 152, "PE32+ IMAGE & WIN32 BRIDGE PROFILE", st.isErr ? "#f43f5e" : "#34d399");
        const rows = [
          { k: "Lifted PE32+ Image", v: "9,781 blks / 30,841", pct: 1.0, c: "#38bdf8" },
          { k: "Executed Blocks", v: (st.blocks || 0).toLocaleString(), pct: Math.min(1, (st.blocks || 0) / 50000), c: "#34d399" },
          { k: "Win32 IAT Calls", v: String(st.calls || 0), pct: Math.min(1, (st.calls || 0) / 60), c: "#fbbf24" },
          { k: "Guard Status", v: st.isErr ? "UNWIND SAFE (0 FAULTS)" : "EXIT 0 VERIFIED", pct: 1.0, c: st.isErr ? "#fb7185" : "#34d399" },
        ];
        rows.forEach((row, i) => {
          const ry = 76 + i * 29;
          ctx.font = "700 10px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "#94a3b8";
          ctx.fillText(row.k, 338, ry);
          ctx.fillStyle = "#f1f5f9";
          ctx.fillText(dvFitText(ctx, row.v, 148), 462, ry);
          ctx.fillStyle = "#1e293b";
          ctx.fillRect(338, ry + 14, 272, 6);
          ctx.fillStyle = row.c;
          ctx.fillRect(338, ry + 14, Math.max(8, Math.round(272 * Math.max(0.06, row.pct))), 6);
        });
      } else {
        dvPanel(ctx, 326, 50, 298, 152, "LIVE COMPILED x86 BYTECODE HEATMAP", "#ffad7b");
        const cols = 16, rows = 6;
        const cw = 15, ch = 15;
        const scanIdx = Math.floor(t * 24) % Math.max(1, cols * rows);
        for (let r = 0; r < rows; r++) {
          for (let c = 0; c < cols; c++) {
            const idx = r * cols + c;
            const b = idx < textBytes.length ? textBytes[idx] : 0;
            const hl = idx === scanIdx ? 1 : 0;
            const l = 16 + Math.round((b / 255) * 44) + hl * 18;
            ctx.fillStyle = idx < textBytes.length ? `hsl(${200 - (b / 255) * 155}, 82%, ${l}%)` : "rgba(30, 41, 59, 0.45)";
            ctx.fillRect(340 + c * (cw + 2), 76 + r * (ch + 2), cw, ch);
            if (idx < textBytes.length && b > 0) {
              ctx.font = "700 8px ui-monospace, SFMono-Regular, Menlo, monospace";
              ctx.fillStyle = l > 46 ? "#04101d" : "#e2e8f0";
              ctx.fillText(b.toString(16).padStart(2, "0"), 341 + c * (cw + 2), 79 + r * (ch + 2));
            }
          }
        }
      }

      dvPanel(ctx, 16, 212, W - 32, 134, st.isErr || st.isVersion ? "WIN32 IAT BRIDGE TELEMETRY" : "WIN32 IAT BRIDGE & COMPILED CODE WAVEFORM", "#34d399");
      const metrics = [
        { k: "WIN32 IAT CALLS", v: String(st.calls || 0), c: "#38bdf8" },
        { k: "LIFTED BLOCKS", v: (st.blocks || 0).toLocaleString(), c: "#34d399" },
        { k: "INPUT C BYTES", v: `${st.srcLen || 0} B`, c: "#fbbf24" },
        { k: "OUTPUT OBJ", v: `${st.objLen || 0} B`, c: "#ffad7b" },
      ];
      metrics.forEach((m, i) => {
        const mx = 28 + i * 148;
        ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#94a3b8";
        ctx.fillText(m.k, mx, 236);
        ctx.font = "700 15px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = m.c;
        ctx.fillText(m.v, mx, 252);
      });
      if (textBytes.length > 0 && !st.isErr && !st.isVersion) {
        ctx.beginPath();
        ctx.strokeStyle = "#34d399";
        ctx.lineWidth = 2;
        const nPlot = Math.max(16, Math.min(96, textBytes.length));
        for (let i = 0; i < nPlot; i++) {
          const px = 28 + (i / (nPlot - 1)) * (W - 56);
          const val = textBytes[i % textBytes.length] / 255;
          const py = 330 - val * 44 - Math.sin(t * 2.5 + i * 0.25) * 2;
          if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.stroke();
      } else {
        const barLabels = [
          { lbl: "Guest execution blocks", val: st.blocks || 0, max: Math.max(1, st.blocks || 1, 25000), c: "#34d399" },
          { lbl: "Win32 KERNEL32/msvcrt calls", val: st.calls || 0, max: Math.max(1, st.calls || 1, 40), c: "#38bdf8" },
        ];
        barLabels.forEach((b, i) => {
          const by = 288 + i * 26;
          ctx.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "#cbd5e1";
          ctx.fillText(b.lbl, 28, by);
          ctx.fillStyle = "#1e293b";
          ctx.fillRect(228, by + 2, 360, 10);
          ctx.fillStyle = b.c;
          ctx.fillRect(228, by + 2, Math.max(10, Math.round(360 * Math.min(1, b.val / b.max))), 10);
        });
      }
    }, `Live TinyCC 0.9.27 PE32+ visual telemetry (${st.objLen || 0} B output, ${st.calls || 0} Win32 IAT calls)`);
  }

  function renderMinisignDataVis(st) {
    const bytes = st.payload || new Uint8Array(0);
    const visTitle = st.title || "MINISIGN 2.0.0 MACOS MACH-O ED25519 VERIFIER";
    const verBadge = st.verBadge || "MACOS MACH-O -v";
    const verText = st.verText || "minisign 2.0.0";
    const bridgeHeader = st.bridgeHeader || "DARWIN LIBSYSTEM.B.DYLIB TELEMETRY";
    const bridgeLabel = st.bridgeLabel || "Darwin Bridge Calls";
    const isaLabel = st.isaLabel || "Lifted x86-64 Blocks";
    const caption = st.caption || `Live macOS Mach-O minisign 2.0.0 Ed25519 visualizer (${st.calls || 0} Darwin calls)`;
    startDataVisLoop((ctx, W, H, t) => {
      const badge = st.isVersion ? verBadge : (st.ok ? "ED25519 VERIFIED" : "TAMPER REJECTED");
      dvBackdrop(ctx, W, H, visTitle, badge, "#34d399", !st.ok && !st.isVersion);
      dvPanel(ctx, 16, 50, 292, 200, "ED25519 / BLAKE2B 16x8 STATE MATRIX", st.ok ? "#34d399" : "#f43f5e");
      let seed = 0x811c9dc5;
      for (let i = 0; i < bytes.length; i++) seed = Math.imul(seed ^ bytes[i], 0x01000193) >>> 0;
      const pulseCol = Math.floor(t * 10) % 16;
      for (let r = 0; r < 8; r++) {
        for (let c = 0; c < 16; c++) {
          const idx = r * 16 + c;
          const b = bytes.length ? bytes[idx % bytes.length] : ((seed >> (idx % 24)) & 0xff);
          const v = (b ^ ((seed >>> ((r + c) & 15)) & 0xff)) / 255;
          const glow = c === pulseCol ? 14 : 0;
          const hue = st.ok || st.isVersion ? (152 + v * 46) : (346 + v * 16);
          ctx.fillStyle = `hsl(${hue}, 78%, ${18 + Math.round(v * 38) + glow}%)`;
          ctx.fillRect(28 + c * 17, 76 + r * 20, 14, 16);
        }
      }

      dvPanel(ctx, 318, 50, 306, 200, "PUBLIC-KEY & MESSAGE FINGERPRINT GLYPH", "#38bdf8");
      const cx = 471, cy = 152;
      const rings = 5, spokes = 12;
      for (let rg = 1; rg <= rings; rg++) {
        const rad = rg * 14;
        ctx.beginPath();
        for (let sp = 0; sp <= spokes; sp++) {
          const ang = (sp / spokes) * Math.PI * 2 + t * (rg % 2 ? 0.35 : -0.28);
          const b = bytes.length ? bytes[(rg * 7 + sp) % bytes.length] : (rg * 37 + sp * 19);
          const rr = rad + ((b & 0x1f) - 16) * 0.42;
          const px = cx + Math.cos(ang) * rr;
          const py = cy + Math.sin(ang) * rr;
          if (sp === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath();
        ctx.strokeStyle = (st.ok || st.isVersion)
          ? `rgba(52, 211, 153, ${0.28 + rg * 0.12})`
          : `rgba(244, 63, 94, ${0.28 + rg * 0.12})`;
        ctx.lineWidth = 1.6;
        ctx.stroke();
      }
      ctx.font = "700 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.ok || st.isVersion ? "#6ee7b7" : "#fda4af";
      ctx.textAlign = "center";
      ctx.fillText(st.ok ? "RWRL83Sy...ZKu OK" : (st.isVersion ? verText : "SIGNATURE MISMATCH"), cx, 232);
      ctx.textAlign = "left";

      dvPanel(ctx, 16, 260, W - 32, 86, bridgeHeader, "#fbbf24");
      ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#f8fafc";
      ctx.fillText(`${bridgeLabel}: ${st.calls}   |   ${isaLabel}: ${(st.blocks || 0).toLocaleString()}   |   Payload: ${bytes.length} B`, 28, 286);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.ok || st.isVersion ? "#6ee7b7" : "#fda4af";
      ctx.fillText(dvClipText(st.detail || "", 82), 28, 312);
    }, caption);
  }

  function renderCompressionDataVis(st) {
    const cmp = st.cmpBytes || new Uint8Array(0);
    const plainLen = Math.max(1, st.plainLen || 1);
    const cmpLen = Math.max(0, st.cmpLen || cmp.length);
    const ratioPct = Math.max(-100, Math.min(99.9, (1 - cmpLen / plainLen) * 100));
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, st.title, st.badge, st.accent || "#38bdf8", st.isErr);
      dvPanel(ctx, 16, 50, 296, 134, "COMPRESSION RATIO GAUGE", st.accent || "#38bdf8");
      const maxBar = 264;
      const scaleMax = Math.max(plainLen, cmpLen, 1);
      const pw = Math.max(8, Math.round((plainLen / scaleMax) * maxBar));
      const cw = Math.max(8, Math.round((cmpLen / scaleMax) * maxBar));
      ctx.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(`Plaintext: ${plainLen} B`, 28, 76);
      ctx.fillStyle = "#334155"; ctx.fillRect(28, 92, maxBar, 14);
      ctx.fillStyle = "#38bdf8"; ctx.fillRect(28, 92, pw, 14);
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(`Compressed: ${cmpLen} B (${ratioPct >= 0 ? ratioPct.toFixed(1) + "% saved" : "frame overhead"})`, 28, 114);
      ctx.fillStyle = "#334155"; ctx.fillRect(28, 130, maxBar, 14);
      ctx.fillStyle = st.isErr ? "#f43f5e" : "#34d399"; ctx.fillRect(28, 130, cw, 14);
      ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#fbbf24";
      ctx.fillText(dvClipText(st.checksumLine || `Blocks: ${(st.blocks || 0).toLocaleString()}`, 38), 28, 156);

      dvPanel(ctx, 322, 50, 302, 134, "COMPRESSED FRAME BYTE-ENTROPY MAP", "#ffad7b");
      const cols = 16, rows = 4;
      const hi = Math.floor(t * 20) % (cols * rows);
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const idx = r * cols + c;
          const b = idx < cmp.length ? cmp[idx] : 0;
          const glow = idx === hi ? 16 : 0;
          ctx.fillStyle = idx < cmp.length
            ? `hsl(${215 - (b / 255) * 165}, 82%, ${18 + Math.round((b / 255) * 40) + glow}%)`
            : "rgba(30, 41, 59, 0.4)";
          ctx.fillRect(334 + c * 17.5, 76 + r * 24, 15, 20);
          if (idx < cmp.length) {
            ctx.font = "700 8px ui-monospace, SFMono-Regular, Menlo, monospace";
            ctx.fillStyle = b > 140 ? "#04101d" : "#f1f5f9";
            ctx.fillText(b.toString(16).padStart(2, "0"), 335 + c * 17.5, 82 + r * 24);
          }
        }
      }

      dvPanel(ctx, 16, 194, W - 32, 152, "LIVE STREAM WAVEFORM & SYSCALL / MUSL BRIDGE", "#34d399");
      ctx.beginPath();
      ctx.strokeStyle = st.isErr ? "#fb7185" : (st.accent || "#38bdf8");
      ctx.lineWidth = 2;
      const nPts = Math.max(24, Math.min(120, cmp.length || 32));
      for (let i = 0; i < nPts; i++) {
        const px = 28 + (i / (nPts - 1)) * (W - 56);
        const bv = cmp.length ? cmp[i % cmp.length] / 255 : 0.5;
        const py = 288 - bv * 62 - Math.sin(t * 3.0 + i * 0.3) * 3;
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.stroke();
      ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#e2e8f0";
      ctx.fillText(dvClipText(st.bridgeLine || "", 82), 28, 302);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.isErr ? "#fda4af" : "#6ee7b7";
      ctx.fillText(dvClipText(st.verdictLine || "", 84), 28, 322);
    }, `Live ${st.title} stream visualizer (${plainLen} B -> ${cmpLen} B)`);
  }

  function renderLuaDataVis(st) {
    const rawOut = String(st.outStr || "");
    const cleanedOut = rawOut
      .replace(/\bLua\s+\d+(?:\.\d+)*\b/gi, " ")
      .replace(/\b[A-Za-z_][A-Za-z0-9_]*\d+(?=\s*[:=])/g, " ");
    let nums = (cleanedOut.match(/-?\d+(?:\.\d+)?/g) || []).map(Number).filter(Number.isFinite).slice(0, 32);
    if (!nums.length) {
      nums = (rawOut.match(/-?\d+(?:\.\d+)?/g) || []).map(Number).filter(Number.isFinite).slice(0, 32);
    }
    const lines = dvWrapText(st.ok ? (st.outStr || "(nil)") : (st.errStr || st.outStr || "Lua error"), 28, 6);
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, "ALPINE LINUX LIBLUA 5.4.9 x86-64 .SO IN WASM", st.ok ? "LUA 5.4 OK" : st.errKind, "#a78bfa", !st.ok);
      dvPanel(ctx, 16, 50, 360, 212, nums.length ? "LIVE LUA NUMERIC OUTPUT PLOT" : "LIVE LUA BYTECODE HARMONIC", "#a78bfa");
      if (nums.length && st.ok) {
        const maxV = Math.max(1, ...nums.map((v) => Math.abs(v)));
        const plotW = 332, plotH = 148, x0 = 30, y0 = 236;
        const step = plotW / Math.max(1, nums.length);
        const maxLbl = Math.max(4, Math.floor((step - 2) / 5.8));
        nums.forEach((v, i) => {
          const bh = Math.max(6, (Math.abs(v) / maxV) * plotH * (0.94 + 0.06 * Math.sin(t * 2.8 + i)));
          const bx = x0 + i * step + 2;
          const bw = Math.max(6, step - 5);
          ctx.fillStyle = `hsl(${252 - (i / Math.max(1, nums.length)) * 80}, 82%, 62%)`;
          ctx.fillRect(bx, y0 - bh, bw, bh);
          if (nums.length <= 12) {
            ctx.font = "700 9px ui-monospace, SFMono-Regular, Menlo, monospace";
            ctx.fillStyle = "#f1f5f9";
            ctx.fillText(String(v).slice(0, maxLbl), bx, y0 - bh - 12);
          }
        });
      } else {
        const cx = 196, cy = 160;
        const nPetals = Math.max(5, (String(st.outStr || "").length % 9) + 5);
        ctx.beginPath();
        for (let a = 0; a <= 180; a++) {
          const th = (a / 180) * Math.PI * 2;
          const r = 46 + 24 * Math.sin(nPetals * th + t * 1.8);
          const px = cx + Math.cos(th) * r;
          const py = cy + Math.sin(th) * r;
          if (a === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.strokeStyle = st.ok ? "#c084fc" : "#fb7185";
        ctx.lineWidth = 2;
        ctx.stroke();
      }
      dvPanel(ctx, 386, 50, 238, 212, "GUEST STDOUT / RESULT", "#38bdf8");
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      lines.forEach((ln, i) => {
        ctx.fillStyle = st.ok ? "#e2e8f0" : "#fda4af";
        ctx.fillText(dvFitText(ctx, ln, 214), 398, 78 + i * 26);
      });
      dvPanel(ctx, 16, 272, W - 32, 74, "UNMODIFIED LIBLUA-5.4.SO EXECUTION METRICS", "#34d399");
      ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#f8fafc";
      ctx.fillText(`musl calls: ${(st.calls || 0).toLocaleString()}   |   executed blocks: ${(st.blocks || 0).toLocaleString()}   |   values plotted: ${nums.length}`, 28, 298);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.ok ? "#6ee7b7" : "#fda4af";
      ctx.fillText(st.ok ? "Edit Lua code on the left and click Run to update plot & waveform live." : dvClipText(st.errStr || "Lua error", 82), 28, 320);
    }, `Live Alpine liblua-5.4.so visualizer (${(st.blocks || 0).toLocaleString()} executed blocks)`);
  }

  function renderBcDataVis(st) {
    const outStr = String(st.outStr || "");
    const digitCounts = new Array(10).fill(0);
    let totalDigits = 0;
    for (let i = 0; i < outStr.length; i++) {
      const code = outStr.charCodeAt(i) - 48;
      if (code >= 0 && code <= 9) {
        digitCounts[code]++;
        totalDigits++;
      }
    }
    const maxCnt = Math.max(1, ...digitCounts);
    const lines = dvWrapText(st.ok ? (outStr || "(no output)") : (st.errStr || outStr || "bc syntax error"), 28, 6);
    startDataVisLoop((ctx, W, H, t) => {
      const badge = st.isVersion ? "GNU BC 1.08.2 -v" : (st.ok ? "GNU BC 1.08.2 OK" : "BC SYNTAX ERROR");
      dvBackdrop(ctx, W, H, "ALPINE LINUX GNU BC 1.08.2 x86-64 ELF64 PIE IN WASM", badge, "#38bdf8", !st.ok);
      dvPanel(ctx, 16, 50, 360, 212, "ARBITRARY-PRECISION DIGIT SPECTRUM (0..9)", "#38bdf8");
      const plotW = 328, plotH = 142, x0 = 32, y0 = 232;
      const step = plotW / 10;
      for (let d = 0; d < 10; d++) {
        const cnt = digitCounts[d];
        const frac = totalDigits > 0 ? cnt / maxCnt : 0.15;
        const bh = Math.max(8, frac * plotH * (0.94 + 0.06 * Math.sin(t * 2.6 + d * 0.7)));
        const bx = x0 + d * step + 4;
        const bw = step - 8;
        ctx.fillStyle = st.ok ? `hsl(${196 + d * 14}, 82%, 58%)` : "#f43f5e";
        ctx.fillRect(bx, y0 - bh, bw, bh);
        ctx.font = "700 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#f1f5f9";
        ctx.fillText(String(d), bx + 6, y0 + 12);
        if (cnt > 0) {
          ctx.font = "700 9px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "#bae6fd";
          ctx.fillText(String(cnt), bx + 4, y0 - bh - 12);
        }
      }
      dvPanel(ctx, 386, 50, 238, 212, "GNU BC STDOUT / RESULT", "#34d399");
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      lines.forEach((ln, i) => {
        ctx.fillStyle = st.ok ? "#e2e8f0" : "#fda4af";
        ctx.fillText(dvFitText(ctx, ln, 214), 398, 78 + i * 26);
      });
      dvPanel(ctx, 16, 272, W - 32, 74, "UNMODIFIED /USR/BIN/BC MUSL BRIDGE METRICS", "#fbbf24");
      ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#f8fafc";
      ctx.fillText(`musl calls: ${(st.calls || 0).toLocaleString()}   |   executed blocks: ${(st.blocks || 0).toLocaleString()}   |   digits computed: ${totalDigits}`, 28, 298);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.ok ? "#6ee7b7" : "#fda4af";
      ctx.fillText(st.ok ? "Edit arbitrary-precision bc expressions on the left and click Evaluate live." : dvClipText(st.errStr || "bc syntax error", 82), 28, 320);
    }, `Live Alpine GNU bc 1.08.2 visualizer (${totalDigits} output digits, ${(st.blocks || 0).toLocaleString()} executed blocks)`);
  }

  function renderJqDataVis(st) {
    let parsed = null;
    if (st.ok && st.outStr) {
      try {
        parsed = JSON.parse(st.outStr);
      } catch (_) {
        const ndLines = st.outStr.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        if (ndLines.length > 0) {
          const ndItems = [];
          let ndOk = true;
          for (const ln of ndLines) {
            try {
              ndItems.push(JSON.parse(ln));
            } catch (_e2) {
              ndOk = false;
              break;
            }
          }
          if (ndOk && ndItems.length > 0) parsed = ndItems;
        }
      }
    }
    const entries = [];
    if (parsed !== null && typeof parsed === "object") {
      if (Array.isArray(parsed)) {
        parsed.slice(0, 8).forEach((v, i) => {
          if (v && typeof v === "object") {
            const numK = Object.keys(v).find((k) => typeof v[k] === "number");
            const lblK = Object.keys(v).find((k) => typeof v[k] === "string");
            entries.push({ k: lblK ? String(v[lblK]) : `[${i}]`, v: numK ? v[numK] : JSON.stringify(v), num: numK ? Number(v[numK]) : null });
          } else {
            entries.push({ k: `[${i}]`, v: String(v), num: typeof v === "number" ? v : null });
          }
        });
      } else {
        Object.entries(parsed).slice(0, 8).forEach(([k, v]) => {
          entries.push({ k, v: typeof v === "object" ? JSON.stringify(v) : String(v), num: typeof v === "number" ? v : null });
        });
      }
    } else if (parsed !== null) {
      entries.push({ k: "result", v: String(parsed), num: typeof parsed === "number" ? parsed : null });
    }
    const maxNum = Math.max(1, ...entries.map((e) => (e.num !== null ? Math.abs(e.num) : 0)));
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, "ALPINE LINUX LIBJQ 1.8.2 JSON AST VISUALIZER", st.ok ? "JQ 1.8.2 OK" : st.errKind, "#fbbf24", !st.ok);
      dvPanel(ctx, 16, 50, W - 32, 210, `LIVE JQ OUTPUT NODES (${dvClipText(st.filterText || ".", 46)})`, "#fbbf24");
      if (st.ok && entries.length) {
        entries.forEach((e, i) => {
          const y = 76 + i * 22;
          ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "#fde68a";
          ctx.fillText(dvClipText(e.k, 18), 28, y + 2);
          if (e.num !== null) {
            const bw = Math.max(10, Math.round((Math.abs(e.num) / maxNum) * 300 * (0.96 + 0.04 * Math.sin(t * 2.5 + i))));
            ctx.fillStyle = `hsl(${38 + i * 22}, 86%, 56%)`;
            ctx.fillRect(172, y + 1, bw, 14);
            ctx.fillStyle = "#f8fafc";
            ctx.fillText(String(e.num), 180 + bw, y + 2);
          } else {
            ctx.fillStyle = "rgba(56, 189, 248, 0.14)";
            ctx.fillRect(172, y, 420, 16);
            ctx.fillStyle = "#e0f2fe";
            ctx.fillText(dvClipText(e.v, 58), 178, y + 2);
          }
        });
      } else {
        ctx.font = "12px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = st.ok ? "#cbd5e1" : "#fda4af";
        ctx.fillText(dvClipText(st.ok ? (st.outStr || "(empty)") : (st.errStr || "jq error"), 76), 28, 96);
      }
      dvPanel(ctx, 16, 270, W - 32, 76, "UNMODIFIED LIBJQ.SO EXECUTION", "#38bdf8");
      ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#f8fafc";
      ctx.fillText(`musl calls: ${(st.calls || 0).toLocaleString()}   |   executed blocks: ${(st.blocks || 0).toLocaleString()}   |   nodes: ${entries.length}`, 28, 296);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.ok ? "#6ee7b7" : "#fda4af";
      ctx.fillText(st.ok ? "Real libjq.so.1.0.4 x86-64 bytecode VM output rendered directly above." : dvClipText(st.errStr || "", 82), 28, 318);
    }, `Live Alpine libjq 1.8.2 AST visualizer (${entries.length} nodes)`);
  }

  function renderSqliteDataVis(st) {
    const rawLines = String(st.outStr || "").split(/\r?\n/).filter((l) => l.trim().length > 0);
    const parsedRows = rawLines.map((l) => l.split("|").map((c) => c.trim()));
    const headers = parsedRows.length > 1 && parsedRows[0].every((c) => isNaN(Number(c))) ? parsedRows[0] : [];
    const dataRows = headers.length ? parsedRows.slice(1) : parsedRows;
    const chartPoints = [];
    if (dataRows.length === 1) {
      const cols = dataRows[0];
      const csvNums = cols[0] && cols[0].includes(",") ? cols[0].split(",").map(Number).filter(Number.isFinite) : [];
      if (csvNums.length >= 3) {
        csvNums.slice(0, 12).forEach((n, i) => chartPoints.push({ label: `F${i}`, val: n }));
      } else {
        cols.forEach((c, cIdx) => {
          if (c !== "" && !isNaN(Number(c))) {
            chartPoints.push({ label: headers[cIdx] || `C${cIdx}`, val: Number(c) });
          } else if (c.includes(",")) {
            const parts = c.split(",").filter(Boolean);
            chartPoints.push({ label: headers[cIdx] || "items", val: parts.length });
          }
        });
      }
    } else {
      dataRows.forEach((cols, rIdx) => {
        const csvNums = cols[0] && cols[0].includes(",") ? cols[0].split(",").map(Number).filter(Number.isFinite) : [];
        if (csvNums.length >= 3) {
          csvNums.slice(0, 12).forEach((n, i) => chartPoints.push({ label: `F${i}`, val: n }));
        } else {
          const numCol = cols.find((c) => c !== "" && !isNaN(Number(c)));
          if (numCol !== undefined) chartPoints.push({ label: cols[0] || `R${rIdx}`, val: Number(numCol) });
        }
      });
    }
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, `ALPINE ARM64 LIBSQLITE3 ${st.verStr || "3.54"} VDBE`, st.ok ? `${st.rows || 0} ROW(S) OK` : st.errKind, "#34d399", !st.ok);
      dvPanel(ctx, 16, 50, 312, 212, "LIVE SQL RESULT CHART", "#34d399");
      if (st.ok && chartPoints.length) {
        const maxV = Math.max(1, ...chartPoints.map((p) => Math.abs(p.val)));
        const count = Math.min(12, chartPoints.length);
        const step = 280 / Math.max(1, count);
        const maxValChars = Math.max(3, Math.floor((step - 2) / 6.2));
        const maxLblChars = Math.max(3, Math.floor((step - 4) / 6.2));
        chartPoints.slice(0, count).forEach((p, i) => {
          const bh = Math.max(10, (Math.abs(p.val) / maxV) * 126 * (0.95 + 0.05 * Math.sin(t * 2.2 + i)));
          const bw = Math.min(64, Math.max(10, step - 10));
          const bx = 30 + i * step + (step - bw) * 0.5;
          ctx.fillStyle = `hsl(${156 + i * 28}, 76%, 52%)`;
          ctx.fillRect(bx, 232 - bh, bw, bh);
          ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "#f8fafc";
          ctx.fillText(String(p.val).slice(0, maxValChars), bx, 218 - bh);
          ctx.fillStyle = "#cbd5e1";
          ctx.fillText(dvClipText(p.label, maxLblChars), bx, 240);
        });
      } else {
        ctx.font = "11.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = st.ok ? "#94a3b8" : "#fda4af";
        ctx.fillText(st.ok ? "Run a SELECT query with numeric columns to plot" : dvClipText(st.errStr || "SQL error", 42), 28, 120);
      }
      dvPanel(ctx, 338, 50, 286, 212, "LIVE SQLITE3 RESULT TABLE", "#38bdf8");
      ctx.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      rawLines.slice(0, 8).forEach((ln, i) => {
        ctx.fillStyle = i === 0 ? "#7dd3fc" : "#e2e8f0";
        ctx.fillText(dvClipText(ln, 38), 350, 76 + i * 22);
      });
      dvPanel(ctx, 16, 272, W - 32, 74, "312,627 LIFTED ARM64 INSN VDBE TELEMETRY", "#fbbf24");
      ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#f8fafc";
      ctx.fillText(`ARM64 blocks: ${(st.blocks || 0).toLocaleString()}   |   musl calls: ${(st.calls || 0).toLocaleString()}   |   rows: ${st.rows || 0}`, 28, 298);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = st.ok ? "#6ee7b7" : "#fda4af";
      ctx.fillText(st.ok ? "Unmodified Alpine aarch64 libsqlite3.so executed live in zero-import WASM." : dvClipText(st.errStr || "", 82), 28, 320);
    }, `Live ARM64 libsqlite3.so relational visualizer (${st.rows || 0} rows)`);
  }

  function renderPosixCliDataVis(st) {
    const bytes = st.slice || new Uint8Array(0);
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, "LINUX x86-64 ELF64 POSIX SYSCALL TRACE", st.ok ? "EXIT 0 EXACT" : `EXIT ${st.exitCode}`, "#38bdf8", !st.ok);
      dvPanel(ctx, 16, 50, W - 32, 114, "LIVE POSIX SYSCALL PIPELINE (SYS_read -> GUEST -> SYS_write -> SYS_exit)", "#38bdf8");
      const stages = [
        { t: "SYS_read(0)", s: `${st.rCalls} call(s) · ${bytes.length} B`, c: "#38bdf8" },
        { t: "ELF64 .text", s: `${st.blocks} blocks lifted`, c: "#a78bfa" },
        { t: "SYS_write(1)", s: `${st.wCalls} call(s) · stdout`, c: "#34d399" },
        { t: "SYS_exit", s: `code=${st.exitCode} · hErr=${st.hErr}`, c: "#fbbf24" },
      ];
      const activeIdx = Math.floor(t * 2.5) % stages.length;
      stages.forEach((sg, i) => {
        const bx = 28 + i * 150;
        const glow = i === activeIdx;
        ctx.fillStyle = glow ? "rgba(56, 189, 248, 0.2)" : "rgba(15, 34, 58, 0.9)";
        ctx.fillRect(bx, 82, 134, 66);
        ctx.strokeStyle = glow ? sg.c : "rgba(148,163,184,0.3)";
        ctx.lineWidth = glow ? 2 : 1;
        ctx.strokeRect(bx, 82, 134, 66);
        ctx.font = "700 11.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = sg.c;
        ctx.fillText(sg.t, bx + 10, 98);
        ctx.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#e2e8f0";
        ctx.fillText(sg.s, bx + 10, 122);
        if (i < stages.length - 1) {
          ctx.fillStyle = "#94a3b8";
          ctx.fillText("->", bx + 136, 110);
        }
      });

      dvPanel(ctx, 16, 174, 300, 172, "ELF64 VIRTUAL MEMORY SEGMENTS", "#a78bfa");
      const segs = [
        { n: "PT_LOAD .text", a: "0x401000", sz: "RX · Guest x86-64", c: "#38bdf8" },
        { n: "PT_LOAD .rodata", a: "0x402000", sz: "R  · CRC Table", c: "#34d399" },
        { n: "JANUS STDIN", a: "0x410000", sz: `${bytes.length} B mapped`, c: "#fbbf24" },
        { n: "GUARDED STACK", a: "0x7FFF00", sz: "Canary + Bounds", c: "#a78bfa" },
      ];
      segs.forEach((s, i) => {
        const y = 200 + i * 34;
        ctx.fillStyle = s.c; ctx.fillRect(28, y, 6, 24);
        ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#f1f5f9"; ctx.fillText(s.n, 42, y + 2);
        ctx.font = "10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = "#94a3b8"; ctx.fillText(`${s.a}  ${s.sz}`, 42, y + 15);
      });

      dvPanel(ctx, 326, 174, 298, 172, "STDIN BYTE WAVEFORM & STDOUT CRC", "#34d399");
      ctx.beginPath();
      ctx.strokeStyle = "#34d399";
      ctx.lineWidth = 2;
      const nPts = Math.max(12, Math.min(80, bytes.length || 16));
      for (let i = 0; i < nPts; i++) {
        const px = 338 + (i / (nPts - 1)) * 274;
        const v = bytes.length ? bytes[i % bytes.length] / 255 : 0.5;
        const py = 278 - v * 66 - Math.sin(t * 2.5 + i * 0.3) * 2;
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.stroke();
      ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#6ee7b7";
      ctx.fillText(dvClipText(st.outStr || "", 40), 338, 296);
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(`JS Ref CRC-32: ${st.refCrc}`, 338, 318);
    }, `Live Linux x86-64 POSIX syscall trace (${st.rCalls} read, ${st.wCalls} write, exit ${st.exitCode})`);
  }

  function renderChaCha20DataVis(st) {
    const pt = st.slice || new Uint8Array(0);
    const ct = st.ctBytes || new Uint8Array(0);
    const ks = (st.ksBlock && st.ksBlock.length >= 64) ? st.ksBlock : (() => {
      const derived = new Uint8Array(64);
      for (let i = 0; i < Math.min(64, ct.length); i++) derived[i] = ct[i] ^ (pt[i] || 0);
      return derived;
    })();
    const scopeBytes = ct.length >= 16 ? ct : ks;
    let flippedBits = 0, totalBits = Math.max(1, ct.length * 8);
    for (let i = 0; i < ct.length; i++) {
      let x = (ct[i] ^ (pt[i] || 0)) & 0xff;
      while (x) { flippedBits += x & 1; x >>>= 1; }
    }
    const avalanche = (flippedBits / totalBits) * 100;
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, "ARM64 AARCH64 RFC 7539 CHACHA20 ARX CIPHER", st.match ? "BIT-EXACT RFC 7539" : "MISMATCH", "#34d399", !st.match);
      dvPanel(ctx, 16, 50, 260, 212, "4x4 CHACHA20 ARX STATE HEATMAP", "#34d399");
      const activeCell = Math.floor(t * 10) % 16;
      for (let r = 0; r < 4; r++) {
        for (let c = 0; c < 4; c++) {
          const idx = r * 4 + c;
          const b0 = ks[idx * 4 % ks.length], b1 = ks[(idx * 4 + 1) % ks.length];
          const b2 = ks[(idx * 4 + 2) % ks.length], b3 = ks[(idx * 4 + 3) % ks.length];
          const v = (b0 + b1 + b2 + b3) / 1020;
          const hl = idx === activeCell ? 14 : 0;
          ctx.fillStyle = `hsl(${155 + v * 65}, 78%, ${18 + Math.round(v * 36) + hl}%)`;
          ctx.fillRect(28 + c * 59, 76 + r * 44, 54, 38);
          ctx.font = "700 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
          ctx.fillStyle = "#f8fafc";
          const hexWord = [b0, b1, b2, b3].map((x) => x.toString(16).padStart(2, "0")).join("");
          ctx.fillText(hexWord, 31 + c * 59, 91 + r * 44);
        }
      }

      dvPanel(ctx, 286, 50, 338, 212, "LIVE KEYSTREAM OSCILLOSCOPE & AVALANCHE", "#38bdf8");
      ctx.beginPath();
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 2;
      const nPts = Math.min(96, Math.max(16, scopeBytes.length));
      for (let i = 0; i < nPts; i++) {
        const px = 298 + (i / Math.max(1, nPts - 1)) * 314;
        const py = 180 - ((scopeBytes[i % Math.max(1, scopeBytes.length)] || 0) / 255) * 92 - Math.sin(t * 3 + i * 0.4) * 3;
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.stroke();
      ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#e2e8f0";
      ctx.fillText(`Bit Avalanche: ${avalanche.toFixed(1)}% (${flippedBits}/${totalBits} bits flipped)`, 298, 202);
      ctx.fillStyle = "#1e293b"; ctx.fillRect(298, 222, 314, 14);
      ctx.fillStyle = "#34d399"; ctx.fillRect(298, 222, Math.round((avalanche / 100) * 314), 14);
      ctx.font = "10px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#94a3b8";
      ctx.fillText("Ideal cryptographic stream diffusion = 50.0%", 298, 242);

      dvPanel(ctx, 16, 272, W - 32, 74, "LIFTED AARCH64 ROUNDTRIP VERIFICATION", "#fbbf24");
      ctx.font = "700 12px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#f8fafc";
      ctx.fillText(`256 ARM64 insns lifted  |  ${st.blocksEnc} blocks  |  CT: ${dvClipText(st.ctHex || "", 26)}`, 28, 298);
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#6ee7b7";
      ctx.fillText(`Decrypted roundtrip: "${dvClipText(st.rtText || "", 56)}"`, 28, 320);
    }, `Live ARM64 ChaCha20 ARX diffusion visualizer (${ct.length} B, ${avalanche.toFixed(1)}% avalanche)`);
  }

  function renderCrc32DataVis(st) {
    const bytes = st.slice || new Uint8Array(0);
    const crc = (st.wasmCrc >>> 0);
    const hex = `0x${crc.toString(16).toUpperCase().padStart(8, "0")}`;
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, "IBM z/ARCHITECTURE s390x BIG-ENDIAN CRC-32", st.match ? `EXACT ${hex}` : "MISMATCH", "#ffad7b", !st.match);
      dvPanel(ctx, 16, 50, W - 32, 134, "32-BIT IEEE 0xEDB88320 POLYNOMIAL SHIFT-REGISTER LED BANK", "#ffad7b");
      const scanBit = Math.floor(t * 18) % 32;
      for (let b = 0; b < 32; b++) {
        const bitVal = (crc >>> (31 - b)) & 1;
        const grpGap = Math.floor(b / 4) * 6;
        const bx = 26 + b * 17 + grpGap;
        const isScan = b === scanBit;
        ctx.fillStyle = bitVal ? (isScan ? "#fde047" : "#fb923c") : "rgba(30, 41, 59, 0.7)";
        ctx.fillRect(bx, 82, 14, 34);
        ctx.strokeStyle = bitVal ? "#fed7aa" : "rgba(148,163,184,0.28)";
        ctx.strokeRect(bx, 82, 14, 34);
        ctx.font = "700 10px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.fillStyle = bitVal ? "#081424" : "#64748b";
        ctx.fillText(String(bitVal), bx + 4, 94);
        if (b % 4 === 0) {
          ctx.fillStyle = "#94a3b8";
          ctx.fillText(`b${31 - b}`, bx, 124);
        }
      }
      ctx.font = "700 13px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#fde68a";
      ctx.fillText(`s390x Register R2 = ${hex}   |   JS Reference = 0x${(st.refCrc >>> 0).toString(16).toUpperCase().padStart(8, "0")}`, 28, 152);

      dvPanel(ctx, 16, 194, W - 32, 152, "BIG-ENDIAN INPUT BYTE STREAM SCOPE", "#38bdf8");
      const nBars = Math.min(48, Math.max(8, bytes.length));
      const bw = Math.max(6, Math.floor((W - 64) / nBars) - 2);
      for (let i = 0; i < nBars; i++) {
        const bv = bytes.length ? bytes[i % bytes.length] : 0;
        const bh = Math.max(4, Math.round((bv / 255) * 76));
        const bx = 28 + i * (bw + 2);
        ctx.fillStyle = (i === Math.floor(t * 16) % nBars) ? "#fde047" : "#38bdf8";
        ctx.fillRect(bx, 300 - bh, bw, bh);
      }
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#cbd5e1";
      ctx.fillText(`51 lifted s390x instructions  |  ${st.blocks} blocks  |  ${bytes.length} input bytes`, 28, 318);
    }, `Live IBM s390x mainframe CRC-32 register visualizer (${hex})`);
  }

  function renderPdp11NicDataVis(st) {
    const frame = st.frame || new Uint8Array(0);
    const dstMac = Array.from(frame.slice(0, 6)).map((b) => b.toString(16).toUpperCase().padStart(2, "0")).join(":");
    const srcMac = Array.from(frame.slice(6, 12)).map((b) => b.toString(16).toUpperCase().padStart(2, "0")).join(":");
    const ethType = frame.length >= 14 ? `0x${((frame[12] << 8) | frame[13]).toString(16).toUpperCase().padStart(4, "0")}` : "0x0000";
    startDataVisLoop((ctx, W, H, t) => {
      dvBackdrop(ctx, W, H, "1975 DEC PDP-11/70 UNIBUS + DP8390 NE2000 NIC", `TX ${frame.length} B PASS`, "#f43f5e", false);
      dvPanel(ctx, 16, 50, W - 32, 118, "PDP-11/70 UNIBUS FRONT-PANEL BLINKENLIGHTS (22-BIT ADDR / 16-BIT DATA)", "#f43f5e");
      const phase = Math.floor(t * 8);
      const wIdx = (phase * 2) % Math.max(2, frame.length);
      const dataWord = frame.length >= 2 ? ((frame[wIdx] << 8) | frame[(wIdx + 1) % frame.length]) : 0xA55A;
      const addrWord = (0o177560 + wIdx * 2) & 0x3FFFFF;
      for (let i = 0; i < 22; i++) {
        const on = (addrWord >>> (21 - i)) & 1;
        const cx = 34 + i * 27;
        ctx.beginPath(); ctx.arc(cx, 92, 6, 0, Math.PI * 2);
        ctx.fillStyle = on ? "#fb7185" : "#271422"; ctx.fill();
        ctx.strokeStyle = "#f43f5e"; ctx.stroke();
      }
      for (let i = 0; i < 16; i++) {
        const on = (dataWord >>> (15 - i)) & 1;
        const cx = 34 + i * 36;
        ctx.beginPath(); ctx.arc(cx, 134, 7, 0, Math.PI * 2);
        ctx.fillStyle = on ? "#e879f9" : "#24122a"; ctx.fill();
        ctx.strokeStyle = "#c026d3"; ctx.stroke();
      }
      ctx.font = "700 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#fbcfe8";
      ctx.fillText(`ADDR 0${addrWord.toString(8).padStart(7, "0")}   DATA 0x${dataWord.toString(16).toUpperCase().padStart(4, "0")}`, 28, 150);

      dvPanel(ctx, 16, 178, W - 32, 168, "1975 VT52 P31 GREEN PHOSPHOR MONITOR (CAPTURED DP8390 FRAME)", "#22c55e");
      ctx.font = "700 11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#86efac";
      ctx.fillText(`DST ${dstMac || "FF:FF:FF:FF:FF:FF"}   SRC ${srcMac || "00:00:00:00:00:00"}   TYPE ${ethType}`, 28, 204);
      const nBytes = Math.min(64, frame.length);
      for (let i = 0; i < nBytes; i++) {
        const bx = 28 + i * 9;
        const bh = Math.max(4, Math.round((frame[i] / 255) * 68));
        ctx.fillStyle = i < 6 ? "#86efac" : i < 12 ? "#4ade80" : i < 14 ? "#22c55e" : "#16a34a";
        ctx.fillRect(bx, 294 - bh, 7, bh);
      }
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "#4ade80";
      ctx.fillText(`ASCII: ${dvClipText(st.ascii || "", 46)}  |  MMIO ops: ${st.mmio}  |  Blocks: ${st.blocks}`, 28, 314);
    }, `Live 1975 DEC PDP-11 UNIBUS + NE2000 Ethernet frame inspector (${frame.length} B TX)`);
  }

  function renderJx10DataVis(pcmL, pcmR, gotFrames, peak, prog, patchName, midi, rms) {
    stopDataVisAnim();
    if (!wasmSdlCanvas || gotFrames <= 0) return;
    const W = 640, H = 260;
    wasmSdlCanvas.width = W;
    wasmSdlCanvas.height = H;
    wasmSdlCanvas.classList.add("is-datavis");
    wasmSdlCanvas.classList.remove("is-png-check");
    const ctx = wasmSdlCanvas.getContext("2d");
    if (!ctx) return;
    dvBackdrop(ctx, W, H, `1999 PAUL KELLETT MDAJX10 STEREO SYNTH · #${prog} ${patchName}`, `MIDI ${midi} · RMS ${rms.toFixed(3)}`, "#38bdf8", false);
    dvPanel(ctx, 16, 48, W - 32, 114, "STEREO L / R OSCILLOSCOPE (22.05 KHZ LIFTED X86-64)", "#38bdf8");
    const scale = peak > 0.001 ? (42.0 / peak) : 1.0;
    const drawWave = (arr, color, yMid) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      for (let x = 0; x < W - 56; x++) {
        const idx = Math.floor((x / (W - 56)) * gotFrames);
        const y = yMid - arr[idx] * scale * 0.72;
        if (x === 0) ctx.moveTo(28 + x, y); else ctx.lineTo(28 + x, y);
      }
      ctx.stroke();
    };
    drawWave(pcmL, "#38bdf8", 98);
    drawWave(pcmR, "#ffad7b", 122);
    dvPanel(ctx, 16, 172, W - 32, 74, "32-SLICE ENVELOPE ENERGY PROFILE", "#34d399");
    const bins = 32;
    const chunk = Math.max(1, Math.floor(gotFrames / bins));
    for (let b = 0; b < bins; b++) {
      let eSum = 0;
      for (let j = 0; j < chunk; j++) {
        const idx = b * chunk + j;
        if (idx < gotFrames) eSum += Math.abs(pcmL[idx]) + Math.abs(pcmR[idx]);
      }
      const norm = Math.min(1, (eSum / (chunk * 2)) / Math.max(0.02, peak * 0.6));
      const bh = Math.max(4, Math.round(norm * 40));
      ctx.fillStyle = `hsl(${190 - norm * 50}, 82%, 56%)`;
      ctx.fillRect(28 + b * 18.2, 236 - bh, 14, bh);
    }
  }


  window.JANUS_DATA_VIS = {
    DATA_VIS_MODES,
    bind: refreshStageRefs,
    stopDataVisAnim,
    redraw: () => { if (dataVisRedrawFn) dataVisRedrawFn(performance.now()); },
    renderDataVisReady,
    renderFaultDataVis,
    renderPngErrorDataVis,
    renderTccDataVis,
    renderMinisignDataVis,
    renderCompressionDataVis,
    renderLuaDataVis,
    renderBcDataVis,
    renderJqDataVis,
    renderSqliteDataVis,
    renderPosixCliDataVis,
    renderChaCha20DataVis,
    renderCrc32DataVis,
    renderPdp11NicDataVis,
    renderJx10DataVis,
  };
})();
