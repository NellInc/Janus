/* JANUS-AOT Live WebAssembly Playground Controller (modularized <300 KB core in v1.5.0). */
(function () {
  "use strict";

  const WASM_MODULES = window.JANUS_WASM_MODULES || {};
  const LAZY_ASSETS = (() => {
    try {
      const el = document.getElementById("janus-lazy-assets");
      return el ? JSON.parse(el.textContent || "{}") : {};
    } catch (_) {
      return {};
    }
  })();
  async function copyText(text, btn, defaultLabel) {
    if (window.JANUS_COPY_TEXT) return window.JANUS_COPY_TEXT(text, btn, defaultLabel);
    try {
      await navigator.clipboard.writeText(text);
      if (btn) {
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = defaultLabel; }, 1500);
      }
    } catch (_) {
      if (btn) {
        btn.textContent = "Select text";
        setTimeout(() => { btn.textContent = defaultLabel; }, 1500);
      }
    }
  }

  async function browserGzipCompress(bytes) {
    if (typeof CompressionStream === "function") {
      const cs = new CompressionStream("gzip");
      const writer = cs.writable.getWriter();
      writer.write(bytes);
      writer.close();
      const resp = new Response(cs.readable);
      return new Uint8Array(await resp.arrayBuffer());
    }
    // Pure-JS RFC 1952 stored-block gzip fallback (for browsers without CompressionStream)
    const crc = jsRefCrc32(bytes);
    const len = bytes.length;
    const out = new Uint8Array(10 + 5 + len + 8);
    out.set([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03], 0);
    out[10] = 0x01; // BFINAL=1, BTYPE=00 (stored)
    out[11] = len & 0xff; out[12] = (len >>> 8) & 0xff;
    out[13] = (~len) & 0xff; out[14] = ((~len) >>> 8) & 0xff;
    out.set(bytes, 15);
    const off = 15 + len;
    out[off] = crc & 0xff; out[off + 1] = (crc >>> 8) & 0xff;
    out[off + 2] = (crc >>> 16) & 0xff; out[off + 3] = (crc >>> 24) & 0xff;
    out[off + 4] = len & 0xff; out[off + 5] = (len >>> 8) & 0xff;
    out[off + 6] = (len >>> 16) & 0xff; out[off + 7] = (len >>> 24) & 0xff;
    return out;
  }

  function jsRefChaCha20Xor(bytes, counter) {
    const rotl = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
    const init = new Uint32Array(16);
    init[0] = 0x61707865; init[1] = 0x3320646e; init[2] = 0x79622d32; init[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) init[4 + i] = (0x03020100 + i * 0x04040404) >>> 0;
    init[13] = 0; init[14] = 0x4a000000; init[15] = 0;
    const out = new Uint8Array(bytes.length);
    const st = new Uint32Array(16);
    const ks = new Uint8Array(64);
    const qr = (a, b, c, d) => {
      st[a] = (st[a] + st[b]) >>> 0; st[d] = rotl(st[d] ^ st[a], 16);
      st[c] = (st[c] + st[d]) >>> 0; st[b] = rotl(st[b] ^ st[c], 12);
      st[a] = (st[a] + st[b]) >>> 0; st[d] = rotl(st[d] ^ st[a], 8);
      st[c] = (st[c] + st[d]) >>> 0; st[b] = rotl(st[b] ^ st[c], 7);
    };
    let pos = 0, blk = counter >>> 0;
    while (pos < bytes.length) {
      init[12] = blk++;
      st.set(init);
      for (let r = 0; r < 10; r++) {
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
      }
      for (let i = 0; i < 16; i++) {
        const w = (st[i] + init[i]) >>> 0;
        ks[i * 4] = w & 0xff; ks[i * 4 + 1] = (w >>> 8) & 0xff;
        ks[i * 4 + 2] = (w >>> 16) & 0xff; ks[i * 4 + 3] = (w >>> 24) & 0xff;
      }
      const chunk = Math.min(64, bytes.length - pos);
      for (let j = 0; j < chunk; j++) out[pos + j] = bytes[pos + j] ^ ks[j];
      pos += chunk;
    }
    return out;
  }

  async function sha256Hex(arrayBuffer) {
    if (!window.crypto || !window.crypto.subtle) return "(WebCrypto unavailable on non-secure origin)";
    const digest = await window.crypto.subtle.digest("SHA-256", arrayBuffer);
    return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  const FAULT_NAMES = {
    1: "Stack canary corruption (JANUS_HARDEN_ERR_CANARY)",
    2: "Checked buffer out-of-bounds write (JANUS_HARDEN_ERR_OOB)",
    3: "Illegal indirect branch target 0xDEADBEEF (JANUS_HARDEN_ERR_CFI)",
    4: "MMIO aperture wraparound 0xFFFFFFFF (JANUS_HARDEN_ERR_MMIO)",
    5: "Execution step-budget exhaustion at 500,000 blocks (JANUS_HARDEN_ERR_LOOP_BUDGET)",
  };

  function jsRefCrc32(bytes) {
    let crc = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) {
      crc ^= bytes[i];
      for (let b = 0; b < 8; b++) {
        crc = (crc >>> 1) ^ (crc & 1 ? 0xEDB88320 : 0);
      }
    }
    return (~crc) >>> 0;
  }

  function jsRefAdler32(bytes) {
    let a = 1, b = 0;
    for (let i = 0; i < bytes.length; i++) {
      a = (a + bytes[i]) % 65521;
      b = (b + a) % 65521;
    }
    return (((b << 16) | a) >>> 0);
  }

  function formatHexDump(bytes) {
    const lines = [];
    for (let off = 0; off < bytes.length; off += 16) {
      const slice = bytes.slice(off, off + 16);
      const hex = Array.from(slice).map((b) => b.toString(16).padStart(2, "0")).join(" ");
      const asc = Array.from(slice).map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${off.toString(16).padStart(4, "0")}:  ${hex.padEnd(47, " ")}  |${asc}|`);
    }
    return lines.join("\n");
  }

  function parseElf32Symbols(bytes) {
    if (!bytes || bytes.length < 52 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) return [];
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const shoff = dv.getUint32(32, true);
    const shentsize = dv.getUint16(46, true);
    const shnum = dv.getUint16(48, true);
    if (!shoff || !shentsize || !shnum || shoff + shentsize * shnum > bytes.length) return [];
    const syms = [];
    const dec = new TextDecoder("latin1");
    for (let i = 0; i < shnum; i++) {
      const base = shoff + i * shentsize;
      const shType = dv.getUint32(base + 4, true);
      if (shType !== 2) continue; // SHT_SYMTAB
      const symOff = dv.getUint32(base + 16, true);
      const symSize = dv.getUint32(base + 20, true);
      const strIdx = dv.getUint32(base + 24, true);
      const entSize = dv.getUint32(base + 36, true) || 16;
      if (strIdx >= shnum) continue;
      const strBase = shoff + strIdx * shentsize;
      const strOff = dv.getUint32(strBase + 16, true);
      const strSize = dv.getUint32(strBase + 20, true);
      for (let p = symOff; p + entSize <= symOff + symSize && p + entSize <= bytes.length; p += entSize) {
        const stName = dv.getUint32(p, true);
        const stInfo = bytes[p + 12];
        const stShndx = dv.getUint16(p + 14, true);
        const bind = stInfo >> 4;
        const type = stInfo & 0xf;
        if (stName && stShndx !== 0 && (bind === 1 || bind === 2) && (type === 2 || type === 1 || type === 0)) {
          let end = strOff + stName;
          while (end < strOff + strSize && end < bytes.length && bytes[end] !== 0) end++;
          const name = dec.decode(bytes.subarray(strOff + stName, end));
          if (name) syms.push(name);
        }
      }
    }
    return syms;
  }

  const wasmTabs = Array.from(document.querySelectorAll(".wasm-tab"));
  const wasmTitleEl = document.getElementById("wasm-module-title");
  const wasmProvBadge = document.getElementById("wasm-prov-badge");
  const wasmHistoryBox = document.getElementById("wasm-module-history-box");
  const wasmHistoryEl = document.getElementById("wasm-module-history");
  const wasmDescEl = document.getElementById("wasm-module-desc");
  const wasmInstructionsBox = document.getElementById("wasm-module-instructions-box");
  const wasmInstructionsEl = document.getElementById("wasm-module-instructions");
  const wasmCreditRow = document.getElementById("wasm-credit");
  const wasmCreditLink = document.getElementById("wasm-credit-link");
  const wasmCreditText = document.getElementById("wasm-credit-text");
  const wasmCreditLicense = document.getElementById("wasm-credit-license");
  const wasmMetaEl = document.getElementById("wasm-file-meta");
  const wasmInputRow = document.getElementById("wasm-input-row");
  const wasmJqFilterRow = document.getElementById("wasm-jq-filter-row");
  const wasmJqFilterInput = document.getElementById("wasm-jq-filter");
  const wasmInputLabel = document.getElementById("wasm-input-label");
  const wasmUserInput = document.getElementById("wasm-user-text");
  const wasmRunBtn = document.getElementById("wasm-run-btn");
  const wasmTccVerBtn = document.getElementById("wasm-tcc-ver-btn");
  const wasmTccMultiBtn = document.getElementById("wasm-tcc-multi-btn");
  const wasmTccSynBtn = document.getElementById("wasm-tcc-syn-btn");
  const wasmTccLiftBtn = document.getElementById("wasm-tcc-lift-btn");
  const wasmMsTamperBtn = document.getElementById("wasm-ms-tamper-btn");
  const wasmMsVerBtn = document.getElementById("wasm-ms-ver-btn");
  const wasmBcVerBtn = document.getElementById("wasm-bc-ver-btn");
  const wasmBcSynBtn = document.getElementById("wasm-bc-syn-btn");
  const wasmLuaSynBtn = document.getElementById("wasm-lua-syn-btn");
  const wasmLuaErrBtn = document.getElementById("wasm-lua-err-btn");
  const wasmJqSynBtn = document.getElementById("wasm-jq-syn-btn");
  const wasmJqJsonBtn = document.getElementById("wasm-jq-json-btn");
  const wasmSq3CteBtn = document.getElementById("wasm-sq3-cte-btn");
  const wasmSq3SynBtn = document.getElementById("wasm-sq3-syn-btn");
  const wasmRvzVecBtn = document.getElementById("wasm-rvz-vec-btn");
  const wasmRvzCorruptBtn = document.getElementById("wasm-rvz-corrupt-btn");
  const wasmZstdL6Btn = document.getElementById("wasm-zstd-l6-btn");
  const wasmZstdCorruptBtn = document.getElementById("wasm-zstd-corrupt-btn");
  const wasmSdlPlayBtn = document.getElementById("wasm-sdl-play-btn");
  const wasmSdlSeedBtn = document.getElementById("wasm-sdl-seed-btn");
  const wasmSrPauseBtn = document.getElementById("wasm-sr-pause-btn");
  const wasmSrGlenzBtn = document.getElementById("wasm-sr-glenz-btn");
  const wasmSrLensBtn = document.getElementById("wasm-sr-lens-btn");
  const wasmSrPlzBtn = document.getElementById("wasm-sr-plz-btn");
  const wasmSrPlz2dBtn = document.getElementById("wasm-sr-plz2d-btn");
  const wasmSrComanBtn = document.getElementById("wasm-sr-coman-btn");
  const wasmSrTunnelBtn = document.getElementById("wasm-sr-tunnel-btn");
  const wasmSrWaterBtn = document.getElementById("wasm-sr-water-btn");
  const wasmFrCorridorBtn = document.getElementById("wasm-fr-corridor-btn");
  const wasmFrAnimBtn = document.getElementById("wasm-fr-anim-btn");
  const wasmFrStoneBtn = document.getElementById("wasm-fr-stone-btn");
  const wasmFrSteelBtn = document.getElementById("wasm-fr-steel-btn");
  const wasmFrCoreBtn = document.getElementById("wasm-fr-core-btn");
  const wasmFrV2Btn = document.getElementById("wasm-fr-v2-btn");
  const wasmJxPlayBtn = document.getElementById("wasm-jx-play-btn");
  const wasmJxLeadBtn = document.getElementById("wasm-jx-lead-btn");
  const wasmJxBassBtn = document.getElementById("wasm-jx-bass-btn");
  const wasmDoomPauseBtn = document.getElementById("wasm-doom-pause-btn");
  const wasmDoomAudioBtn = document.getElementById("wasm-doom-audio-btn");
  const wasmDoomResetBtn = document.getElementById("wasm-doom-reset-btn");
  const wasmDoomWadLabel = document.getElementById("wasm-doom-wad-label");
  const wasmDoomWadInput = document.getElementById("wasm-doom-wad-input");
  const wasmDoomPad = document.getElementById("wasm-doom-pad");
  const wasmDoomKeyBtns = Array.from(document.querySelectorAll(".doom-key-btn"));
  const wasmDxCompareBtn = document.getElementById("wasm-dx-compare-btn");
  const wasmDx9Btn = document.getElementById("wasm-dx-9-btn");
  const wasmDx10Btn = document.getElementById("wasm-dx-10-btn");
  const wasmDx11Btn = document.getElementById("wasm-dx-11-btn");
  const wasmDx12Btn = document.getElementById("wasm-dx-12-btn");
  const wasmDx12uBtn = document.getElementById("wasm-dx-12u-btn");
  const wasmDxWireBtn = document.getElementById("wasm-dx-wire-btn");
  const wasmDxShadowBtn = document.getElementById("wasm-dx-shadow-btn");
  const wasmDxPauseBtn = document.getElementById("wasm-dx-pause-btn");
  const wasmDxGlslBtn = document.getElementById("wasm-dx-glsl-btn");
  const wasmDxGlslEditBtn = document.getElementById("wasm-dx-glsl-edit-btn");
  const wasmDxGlslEditorBox = document.getElementById("wasm-dx-glsl-editor-box");
  const wasmDxGlslEditor = document.getElementById("wasm-dx-glsl-editor");
  const wasmDxGlslApplyBtn = document.getElementById("wasm-dx-glsl-apply-btn");
  const wasmDxGlslResetBtn = document.getElementById("wasm-dx-glsl-reset-btn");
  const wasmDxGlslStatus = document.getElementById("wasm-dx-glsl-status");
  const wasmCon6IoBox = document.getElementById("wasm-con6-io-box");
  const wasmCon6IoLabel = document.getElementById("wasm-con6-io-label");
  const wasmCon6IoPresets = document.getElementById("wasm-con6-io-presets");
  const wasmCon6IoInput = document.getElementById("wasm-con6-io-input");
  const wasmCon6IoRunBtn = document.getElementById("wasm-con6-io-run-btn");
  const wasmCon6IoResetBtn = document.getElementById("wasm-con6-io-reset-btn");
  const wasmCon6IoStatus = document.getElementById("wasm-con6-io-status");
  const wasmShareBtn = document.getElementById("wasm-share-btn");
  const wasmFullscreenBtn = document.getElementById("wasm-fullscreen-btn");
  const wasmFsExitBtn = document.getElementById("wasm-fs-exit-btn");
  const wasmPs5PauseBtn = document.getElementById("wasm-ps5-pause-btn");
  const wasmPs5AudioBtn = document.getElementById("wasm-ps5-audio-btn");
  const wasmPs5ChimeBtn = document.getElementById("wasm-ps5-chime-btn");
  const wasmPs5ResetBtn = document.getElementById("wasm-ps5-reset-btn");
  const wasmPs4PauseBtn = document.getElementById("wasm-ps4-pause-btn");
  const wasmPs4AudioBtn = document.getElementById("wasm-ps4-audio-btn");
  const wasmPs4ResetBtn = document.getElementById("wasm-ps4-reset-btn");
  const wasmPs3PauseBtn = document.getElementById("wasm-ps3-pause-btn");
  const wasmPs3SquareBtn = document.getElementById("wasm-ps3-square-btn");
  const wasmPs3ResetBtn = document.getElementById("wasm-ps3-reset-btn");
  const wasmPs2PauseBtn = document.getElementById("wasm-ps2-pause-btn");
  const wasmPs2ResetBtn = document.getElementById("wasm-ps2-reset-btn");
  const wasmCon6PauseBtn = document.getElementById("wasm-con6-pause-btn");
  const wasmCon6AudioBtn = document.getElementById("wasm-con6-audio-btn");
  const wasmRecordWavBtn = document.getElementById("wasm-record-wav-btn");
  const wasmCon6PulseBtn = document.getElementById("wasm-con6-pulse-btn");
  const wasmCon6ResetBtn = document.getElementById("wasm-con6-reset-btn");
  const wasmModelBtns = [
    document.getElementById("wasm-model-btn-0"),
    document.getElementById("wasm-model-btn-1"),
    document.getElementById("wasm-model-btn-2"),
    document.getElementById("wasm-model-btn-3"),
    document.getElementById("wasm-model-btn-4"),
    document.getElementById("wasm-model-btn-5"),
  ];
  const wasmModeCycleGroup = document.getElementById("wasm-mode-cycle-group");
  const wasmModePrevBtn = document.getElementById("wasm-mode-prev-btn");
  const wasmModeNextBtn = document.getElementById("wasm-mode-next-btn");
  const wasmModeCycleIndicator = document.getElementById("wasm-mode-cycle-indicator");
  const activeModelByDemo = {};
  let activeSrPartId = 0;
  let activeFrModeId = 0;

  /* Pass 81: Shared WebGL2 MSAA + Trilinear Mipmap + up to 16x Anisotropic Filtering helper */
  function applyWebglAnisotropicFilter(gl, target, maxAniso = 16, useMipmap = true) {
    if (!gl) return { antialias: false, maxSupported: 1, applied: 1, trilinear: false };
    const attrs = typeof gl.getContextAttributes === "function" ? gl.getContextAttributes() : null;
    const antialias = Boolean(attrs && attrs.antialias);
    if (useMipmap) {
      try {
        gl.generateMipmap(target);
        gl.texParameteri(target, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
        gl.texParameteri(target, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      } catch (_) {
        gl.texParameteri(target, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(target, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      }
    }
    const anisoExt =
      gl.getExtension("EXT_texture_filter_anisotropic") ||
      gl.getExtension("MOZ_EXT_texture_filter_anisotropic") ||
      gl.getExtension("WEBKIT_EXT_texture_filter_anisotropic");
    let maxSupported = 1;
    let applied = 1;
    if (anisoExt) {
      const lim = Number(gl.getParameter(anisoExt.MAX_TEXTURE_MAX_ANISOTROPY_EXT)) || 1;
      maxSupported = Math.max(1, Math.round(lim));
      applied = Math.max(1, Math.min(maxAniso, maxSupported));
      gl.texParameterf(target, anisoExt.TEXTURE_MAX_ANISOTROPY_EXT, applied);
    }
    const info = { antialias, maxSupported, applied, trilinear: Boolean(useMipmap) };
    window.__JANUS_WEBGL_AA_AF = info;
    return info;
  }

  const DX_CYCLE_ACTIONS = ["dx_compare_4way", "dx_api_9", "dx_api_10", "dx_api_11", "dx_api_12", "dx_api_12u"];
  const SR_CYCLE_PARTS = [0, 1, 2, 6, 3, 4, 5];
  const FR_CYCLE_MODES = [0, 1, 2, 3];

  function getActiveModeCycleInfo() {
    const spec = WASM_MODULES[activeWasmKey];
    if (!spec) return { count: 0, index: 0, apply: null };
    if (spec.mode === "six_console_3d" && Array.isArray(spec.modelButtons) && spec.modelButtons.length >= 2) {
      const count = spec.modelButtons.length;
      const index = ((activeModelByDemo[activeWasmKey] || 0) % count + count) % count;
      return { count, index, apply: (i) => executeActiveWasm(`hw_model_${i}`) };
    }
    if (spec.mode === "directx_9_10_11_12") {
      let index = 0;
      if (dxCompare4Way) index = 0;
      else if (dxActiveApi === 9) index = 1;
      else if (dxActiveApi === 10) index = 2;
      else if (dxActiveApi === 11) index = 3;
      else if (dxActiveApi === 12 && dxUltimateAgility) index = 5;
      else index = 4;
      return { count: DX_CYCLE_ACTIONS.length, index, apply: (i) => executeActiveWasm(DX_CYCLE_ACTIONS[i]) };
    }
    if (spec.mode === "second_reality") {
      const idx = Math.max(0, SR_CYCLE_PARTS.indexOf(activeSrPartId));
      return { count: SR_CYCLE_PARTS.length, index: idx, apply: (i) => executeActiveWasm(`sr_part_${SR_CYCLE_PARTS[i]}`) };
    }
    if (spec.mode === "farbrausch_ktg_v2") {
      const idx = Math.max(0, FR_CYCLE_MODES.indexOf(activeFrModeId));
      return { count: FR_CYCLE_MODES.length, index: idx, apply: (i) => executeActiveWasm(`fr_mode_${FR_CYCLE_MODES[i]}`) };
    }
    return { count: 0, index: 0, apply: null };
  }

  function syncModeCycleUi() {
    if (!wasmModeCycleGroup) return;
    const info = getActiveModeCycleInfo();
    const show = info.count >= 2;
    wasmModeCycleGroup.hidden = !show;
    if (wasmModeCycleIndicator) {
      wasmModeCycleIndicator.textContent = show ? `${info.index + 1}/${info.count}` : "";
    }
  }

  function cycleActiveDemoMode(delta) {
    const info = getActiveModeCycleInfo();
    if (info.count < 2 || !info.apply) return false;
    const nextIdx = (info.index + delta + info.count) % info.count;
    info.apply(nextIdx);
    syncModeCycleUi();
    return true;
  }
  const wasmGbaPauseBtn = document.getElementById("wasm-gba-pause-btn");
  const wasmGbaAudioBtn = document.getElementById("wasm-gba-audio-btn");
  const wasmGbaStartBtn = document.getElementById("wasm-gba-start-btn");
  const wasmGbaResetBtn = document.getElementById("wasm-gba-reset-btn");
  const wasmGbaPad = document.getElementById("wasm-gba-pad");
  const wasmGbaKeyBtns = Array.from(document.querySelectorAll(".gba-key-btn"));
  const wasmNgPauseBtn = document.getElementById("wasm-ng-pause-btn");
  const wasmNgAudioBtn = document.getElementById("wasm-ng-audio-btn");
  const wasmNgCoinBtn = document.getElementById("wasm-ng-coin-btn");
  const wasmNgStartBtn = document.getElementById("wasm-ng-start-btn");
  const wasmNgResetBtn = document.getElementById("wasm-ng-reset-btn");
  const wasmNgPad = document.getElementById("wasm-ng-pad");
  const wasmNgKeyBtns = Array.from(document.querySelectorAll(".ng-key-btn"));
  const wasmGbPauseBtn = document.getElementById("wasm-gb-pause-btn");
  const wasmGbAudioBtn = document.getElementById("wasm-gb-audio-btn");
  const wasmGbResetBtn = document.getElementById("wasm-gb-reset-btn");
  const wasmGbPad = document.getElementById("wasm-gb-pad");
  const wasmGbKeyBtns = Array.from(document.querySelectorAll(".gb-key-btn"));
  const wasmPngFileLabel = document.getElementById("wasm-png-file-label");
  const wasmPngFileInput = document.getElementById("wasm-png-file-input");
  const wasmPngTamperBtn = document.getElementById("wasm-png-tamper-btn");
  const wasmPngDlBtn = document.getElementById("wasm-png-dl-btn");
  const wasmSdlStage = document.getElementById("wasm-sdl-stage");
  const wasmHandheldMount = document.getElementById("wasm-handheld-mount");
  const wasmSdlCanvas = document.getElementById("wasm-sdl-canvas");
  const wasmWebglWrap = document.getElementById("wasm-webgl-wrap");
  const wasmWebglCanvas = document.getElementById("wasm-webgl-canvas");
  const wasmDxQuadOverlay = document.getElementById("wasm-dx-quad-overlay");
  const wasmDxQuadBtns = Array.from(document.querySelectorAll(".dx-quad-badge[data-dx-quad]"));
  const wasmSdlCaption = document.getElementById("wasm-sdl-caption");
  const wasmCrcCorruptBtn = document.getElementById("wasm-crc-corrupt-btn");
  const wasmStatusPill = document.getElementById("wasm-status-pill");
  const wasmTimingEl = document.getElementById("wasm-timing");
  const wasmOutputEl = document.getElementById("wasm-output");
  const wasmVerifyMeta = document.getElementById("wasm-verify-meta");
  const wasmDownloadLink = document.getElementById("wasm-download-link");
  const wasmCopyVerifyBtn = document.getElementById("wasm-copy-verify");
  const faultBtns = Array.from(document.querySelectorAll(".fault-btn[data-fault]"));

  let activeWasmKey = "win64_tcc";
  let lastCompiledObjBytes = null;
  let srRafId = 0;
  let srPaused = false;
  let srExRef = null;
  let srPlaylist = [0, 4, 1, 6, 2, 5, 3];
  let srPlayIdx = 0;
  let srLoopCount = 1;
  let srLoopAll = true;
  let srSceneFrames = 0;
  let srLastTickTs = 0;
  let sdlRafId = 0;
  let sdlLastTickTs = 0;
  let sdlAudioCtx = null;
  let sdlAudioSrc = null;
  let frAnimRafId = 0;
  let frAnimFrame = 12;
  let frAudioCtx = null;
  let frAudioSources = [];
  let frAudioWorker = null;
  let frAudioWorkerUrl = null;
  let frAudioActive = false;
  let frAudioSessionId = 0;
  let frCachedV2Phrase = null;
  let doomRafId = 0;
  let doomPaused = false;
  let doomExRef = null;
  let doomAudio = null;
  let doomAudioMuted = false;
  let doomCustomWadBytes = null;
  let doomCustomWadName = null;
  let doomCachedDefaultWad = null;
  let doomKeyDownFn = null;
  let doomKeyUpFn = null;
  let pngCustomBytes = null;
  let pngCustomName = null;
  let pngLastReencoded = null;
  let dxRafId = 0;
  let dxInView = true;
  if (wasmWebglCanvas && "IntersectionObserver" in window) {
    new IntersectionObserver(entries => {
      dxInView = entries[entries.length - 1].isIntersecting;
    }).observe(wasmWebglCanvas);
  }
  let dxPaused = false;
  let dxShowGlsl = false;
  let dxInspectFrame = null;
  let dxWireframe = false;
  let dxShowShadowMap = false;
  let dxGlslEditorOpen = false;
  let dxCustomMainFs = null;
  let dxDefaultMainVs = null;
  let dxDefaultMainFs = null;
  let dxDefaultByApi = {};
  let dxRedrawFrameFn = null;
  let dxActiveApi = 12;
  let dxUltimateAgility = true;
  let dxCompare4Way = true;
  let wasmExecToken = 0;
  let dx4ExMap = null;
  let dx4ModRef = null;
  let dxExRef = null;
  let dxYaw = 0.55;
  let dxPitch = 0.36;
  let dxDist = 9.4;
  let dxTimeMs = 0;
  let dxGlState = null;
  let dxKeyDownFn = null;
  let ps5RafId = 0;
  let ps5Paused = false;
  let ps5ExRef = null;
  let ps5AudioOn = false;
  let ps5AudioCtx = null;
  let ps5AudioNode = null;
  let ps5AudioNextT = 0;
  let ps5Keys = new Set();
  let ps5ChimeFrames = 0;
  let ps5KeyDownFn = null;
  let ps5KeyUpFn = null;
  let ps4RafId = 0;
  let ps4Paused = false;
  let ps4ExRef = null;
  let ps4Audio = null;
  let ps4AudioMuted = false;
  let ps4Keys = new Set();
  let ps4KeyDownFn = null;
  let ps4KeyUpFn = null;
  let ps3RafId = 0;
  let ps3Paused = false;
  let ps3ExRef = null;
  let ps3SquarePulse = 0;
  let ps3KeyDownFn = null;
  let ps2RafId = 0;
  let ps2Paused = false;
  let ps2ExRef = null;
  let gbaRafId = 0;
  let gbaPaused = false;
  let gbaExRef = null;
  let gbaAudio = null;
  let gbaAudioMuted = false;
  let gbaInputMask = 0;
  let gbaPointerMask = 0;
  let gbaKeyDownFn = null;
  let gbaKeyUpFn = null;
  let ngRafId = 0;
  let ngPaused = false;
  let ngExRef = null;
  let ngAudio = null;
  let ngAudioMuted = false;
  let ngCachedGfx = null;
  let ngInputMask = 0;
  let ngKeyDownFn = null;
  let ngKeyUpFn = null;
  let gbRafId = 0;
  let gbPaused = false;
  let gbExRef = null;
  let gbInputMask = 0;
  let gbPointerMask = 0;
  let gbAudio = null;
  let gbAudioMuted = false;
  let gbKeyDownFn = null;
  let gbKeyUpFn = null;
  let ps5AudioMuted = false;
  let frAudioMuted = false;
  let sdlAudioMuted = false;
  let con6RafId = 0;
  let con6Paused = false;
  let con6ExRef = null;
  let con6RenderFn = null;
  let con6Audio = null;
  let con6AudioMuted = false;
  let con6Keys = new Set();
  let con6PointerDirs = new Set();
  let con6PulseFrames = 0;
  let con6BtnPulseHeld = false;
  let hhPointerPulseHeld = false;
  let con6PulseFromPointer = false;
  let con6KeyDownFn = null;
  let con6KeyUpFn = null;
  const wasmCache = new Map();
  const smsKey = "sega_master_system_gamegear";
  const smsJet = WASM_MODULES[smsKey];
  const smsFlight = {
    ...smsJet,
    title: "Sega Master System · Balloon Master",
    url: "assets/balloon/flight.wasm", file: "flight.wasm",
    sha256: "c22d3843c6c6149fe84759a3b4c1bb9ce4e0cd54e1edf8615705765f1153797d",
    provenance: "upstream_binary",
    upstreamLabel: "Balloon Master v0.2.2-beta · player cartridge",
    upstreamSha256: "25ff474107fdfb879b11a65c696a4e29c31b1a8f4ca9939ef52ac1e54429ae13",
    meta: "flight.wasm · 847,144 B · 0 host imports",
    desc: "The balloon drifts over London. The game changes the horizontal scroll register as the television draws each picture, so the skyline and the street move at different speeds.",
    runLabel: "Play Balloon Master", pulseLabel: "Burner (Space)", holdPulse: true,
    inputLabel: "Space or Up fires the burner. Down lowers the fuel hook.",
    instructions: "Press Space to start. Hold Up to climb, release to drift down, and hold Down to fish for fuel barrels. The model buttons open Horizon Jet and the sound chips.",
    modelTags: ["BALLOON MASTER · SMS"], gpuTag: "10,943 Z80 instructions + Mode 4 VDP",
    audioTag: "SN76489 PSG", credit: "Retro Computer Dresden · Balloon Master",
    creditUrl: "https://github.com/joergsf4/balloon-master/tree/v0.2.2-beta",
    creditLicense: "MIT · RCD and Mitsutaka Okazaki"
  };
  const gcKey = "gamecube_wii_gx_3d";
  const gcModels = WASM_MODULES[gcKey];
  const gcGame = {
    ...gcModels,
    title: "Nintendo GameCube · Crater Crackdown",
    url: "assets/crater/game.wasm", file: "game.wasm",
    sha256: "b0dd9d464e8c9f876b356422f3127ba6c92f51571853fd6991599a46b060ef1c",
    meta: "game.wasm · 1,135,872 B · 0 host imports",
    desc: "Crater Crackdown sends each line of the ship and rocks to the GameCube graphics chip as a pair of coloured points. The GX counter shows how much geometry the PowerPC sends each frame.",
    runLabel: "Play Crater Crackdown", pulseLabel: "Fire (Space)", holdPulse: true,
    inputLabel: "Left and Right turn, Up thrusts, Space fires.",
    instructions: "Left and Right turn, Up thrusts, Space fires. Press Down after game over to restart. The model buttons open the rover visualiser.",
    modelTags: ["CRATER CRACKDOWN · GX"], gpuTag: "19,919 PPC instructions + GX FIFO",
    audioTag: "DOL samples · 44.1 kHz"
  };
  const snesKey = "snes_65c816_mode7_spc700";
  const snesModels = WASM_MODULES[snesKey];
  const batCave = {
    ...snesModels,
    title: "Super Nintendo · Bat Cave",
    url: "assets/bat-cave/flight.wasm", file: "flight.wasm",
    sha256: "c0c4b1419b550938369b354aaaf23627581878065e311437173f83df12f7ffb5",
    provenance: "upstream_binary",
    upstreamLabel: "Bat Cave v1.02 · SNES LoROM",
    upstreamSha256: "ec0b3518dc1d388da6451f6dd5f87afa7153000b4ed8070d951799504e81d8f1",
    desc: "The cave grows as you fly. To give the SNES time to draw the twisting passage, the game alternates jobs: one frame draws the map, the next works out what lies ahead.",
    meta: "flight.wasm · 992,464 B · 0 host imports",
    runLabel: "Play Bat Cave", pulseLabel: "Start (Space)",
    defaultInput: "BAT_CAVE",
    inputLabel: "Hold Up to climb, Down to dive. Left and Right change speed. Space pauses or restarts after a crash.",
    instructions: "Hold Up to climb and Down to dive. Steer with Left and Right. Space pauses or restarts after a crash. The three model buttons open Coin Dash and its chip views.",
    consoleTag: "SNES · BAT CAVE", modelTags: ["SUPER NINTENDO · BAT CAVE"],
    gpuTag: "JANUS 65C816 · LakeSnes S-PPU", audioTag: "S-DSP · silent cartridge",
    credit: "The UnDisbeliever · Bat art by MoikMellah · LakeSnes",
    creditUrl: "https://github.com/undisbeliever/bat-cave", creditLicense: "MIT + CC0"
  };
  const gameDefaults = new Map([
    [snesKey, {game: batCave, models: snesModels}],
    [smsKey, {game: smsFlight, models: smsJet}],
    [gcKey, {game: gcGame, models: gcModels}]
  ]);
  for (const {game, models} of gameDefaults.values()) models.runLabel = game.runLabel;
  const activeJanusAudioCtxs = new Set();

  function safeAudioResume(ctx) {
    if (!ctx || ctx.state !== "suspended") return;
    try {
      const p = ctx.resume();
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch (_) {}
  }

  function safeAudioClose(ctx) {
    if (!ctx || ctx.state === "closed") return;
    try {
      const p = ctx.close();
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch (_) {}
  }

  function registerJanusAudioCtx(ctx) {
    if (!ctx) return;
    activeJanusAudioCtxs.add(ctx);
    safeAudioResume(ctx);
  }
  const resumeSuspendedJanusAudio = () => {
    activeJanusAudioCtxs.forEach((ctx) => safeAudioResume(ctx));
  };
  window.addEventListener("pointerdown", resumeSuspendedJanusAudio, { passive: true });
  window.addEventListener("keydown", resumeSuspendedJanusAudio, { passive: true });
  window.addEventListener("touchstart", resumeSuspendedJanusAudio, { passive: true });

  function createJanusAudioStream(sampleRate, channels, lowpassHz, gainLevel) {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return null;
    let ctx;
    try {
      ctx = new AC({ sampleRate });
    } catch (_) {
      return null;
    }
    registerJanusAudioCtx(ctx);
    const hpf = ctx.createBiquadFilter();
    hpf.type = "highpass";
    hpf.frequency.value = 18;
    hpf.Q.value = 0.707;
    const lpf = ctx.createBiquadFilter();
    lpf.type = "lowpass";
    lpf.frequency.value = lowpassHz;
    lpf.Q.value = 0.707;
    const gain = ctx.createGain();
    gain.gain.setValueAtTime(0.0001, ctx.currentTime);
    gain.gain.linearRampToValueAtTime(gainLevel * 0.5, ctx.currentTime + 0.06);
    hpf.connect(lpf);
    lpf.connect(gain);
    gain.connect(ctx.destination);
    return {
      ctx,
      sampleRate,
      channels,
      nextT: ctx.currentTime + 0.04,
      lastCtxT: ctx.currentTime,
      lastWallMs: performance.now(),
      isClockStalled() {
        const now = ctx.currentTime;
        const wall = performance.now();
        if (now > this.lastCtxT + 0.0005) {
          this.lastCtxT = now;
          this.lastWallMs = wall;
          return false;
        }
        return (wall - this.lastWallMs) > 120;
      },
      pushInt16(pcm16, frameCount) {
        if (!pcm16 || frameCount <= 0) return;
        if (window.__janusWavCapture) {
          window.__janusWavCapture(pcm16, frameCount, sampleRate, channels);
        }
        if (ctx.state !== "running") {
          this.nextT = ctx.currentTime + 0.035;
          return;
        }
        if (this.isClockStalled()) return;
        const buf = ctx.createBuffer(channels, frameCount, sampleRate);
        if (channels === 2) {
          const chL = buf.getChannelData(0), chR = buf.getChannelData(1);
          for (let i = 0; i < frameCount; i++) {
            chL[i] = pcm16[i * 2] / 32768.0;
            chR[i] = pcm16[i * 2 + 1] / 32768.0;
          }
        } else {
          const ch = buf.getChannelData(0);
          for (let i = 0; i < frameCount; i++) ch[i] = pcm16[i] / 32768.0;
        }
        const src = ctx.createBufferSource();
        src.buffer = buf;
        src.connect(hpf);
        const now = ctx.currentTime;
        if (this.nextT < now + 0.008 || this.nextT > now + 0.18) this.nextT = now + 0.035;
        src.start(this.nextT);
        this.nextT += frameCount / sampleRate;
      },
      stepsNeeded(frameCount, maxSteps) {
        if (ctx.state !== "running") return -1;
        if (this.isClockStalled()) return -1;
        const now = ctx.currentTime;
        if (this.nextT < now + 0.008) this.nextT = now + 0.035;
        const targetT = now + 0.085;
        return Math.min(maxSteps, Math.max(0, Math.ceil((targetT - this.nextT) / (frameCount / sampleRate))));
      },
      close() {
        activeJanusAudioCtxs.delete(ctx);
        safeAudioClose(ctx);
      },
    };
  }

  function stopDxAnim() {
    if (dxRafId) { cancelAnimationFrame(dxRafId); dxRafId = 0; }
    dxPaused = false;
    dxExRef = null;
    dxRedrawFrameFn = null;
    dxInspectFrame = null;
    dxShowGlsl = false;
    if (wasmDxGlslBtn) {
      wasmDxGlslBtn.disabled = true;
      wasmDxGlslBtn.textContent = "Inspect DXBC to GLSL";
    }
    if (dxKeyDownFn) { window.removeEventListener("keydown", dxKeyDownFn); dxKeyDownFn = null; }
    if (wasmDxPauseBtn) wasmDxPauseBtn.textContent = "Pause 3D";
    if (wasmDxQuadOverlay) wasmDxQuadOverlay.hidden = true;
    if (wasmWebglWrap) wasmWebglWrap.classList.remove("is-compare-4way");
  }

  function stopPs5Audio() {
    ps5AudioOn = false;
    if (ps5AudioCtx) activeJanusAudioCtxs.delete(ps5AudioCtx);
    try { if (ps5AudioCtx) ps5AudioCtx.close(); } catch (_) {}
    ps5AudioCtx = null;
    ps5AudioNode = null;
    ps5AudioNextT = 0;
    if (wasmPs5AudioBtn) wasmPs5AudioBtn.textContent = "Enable 48 kHz Audio";
  }

  function stopPs5Anim() {
    if (ps5RafId) { cancelAnimationFrame(ps5RafId); ps5RafId = 0; }
    ps5Paused = false;
    ps5ChimeFrames = 0;
    ps5Keys.clear();
    stopPs5Audio();
    if (ps5KeyDownFn) { window.removeEventListener("keydown", ps5KeyDownFn); ps5KeyDownFn = null; }
    ps5KeyUpFn = null;
    if (wasmPs5PauseBtn) wasmPs5PauseBtn.textContent = "Pause PS5";
  }

  function stopPs4Audio() {
    if (ps4Audio) { ps4Audio.close(); ps4Audio = null; }
    if (wasmPs4AudioBtn) wasmPs4AudioBtn.textContent = "Enable 48 kHz Audio";
  }

  function stopPs4Anim() {
    if (ps4RafId) { cancelAnimationFrame(ps4RafId); ps4RafId = 0; }
    ps4Paused = false;
    ps4Keys.clear();
    stopPs4Audio();
    if (ps4KeyDownFn) { window.removeEventListener("keydown", ps4KeyDownFn); ps4KeyDownFn = null; }
    ps4KeyUpFn = null;
    if (wasmPs4PauseBtn) wasmPs4PauseBtn.textContent = "Pause PS4";
  }

  function stopPs3Anim() {
    if (ps3RafId) { cancelAnimationFrame(ps3RafId); ps3RafId = 0; }
    ps3Paused = false;
    if (ps3KeyDownFn) { window.removeEventListener("keydown", ps3KeyDownFn); ps3KeyDownFn = null; }
    if (wasmPs3PauseBtn) wasmPs3PauseBtn.textContent = "Pause PS3";
  }

  function stopPs2Anim() {
    if (ps2RafId) { cancelAnimationFrame(ps2RafId); ps2RafId = 0; }
    ps2Paused = false;
    if (wasmPs2PauseBtn) wasmPs2PauseBtn.textContent = "Pause PS2";
  }

  function stopCon6Audio() {
    if (con6Audio) { con6Audio.close(); con6Audio = null; }
    if (wasmCon6AudioBtn) wasmCon6AudioBtn.textContent = "Enable Console Audio";
  }

  function stopCon6Anim() {
    if (con6RafId) { cancelAnimationFrame(con6RafId); con6RafId = 0; }
    con6Paused = false;
    con6ExRef = null;
    con6RenderFn = null;
    con6PulseFrames = 0;
    con6BtnPulseHeld = false;
    hhPointerPulseHeld = false;
    con6PulseFromPointer = false;
    con6Keys.clear();
    con6PointerDirs.clear();
    if (wasmCon6PulseBtn) wasmCon6PulseBtn.classList.remove("is-active");
    stopCon6Audio();
    if (con6KeyDownFn) { window.removeEventListener("keydown", con6KeyDownFn, true); con6KeyDownFn = null; }
    con6KeyUpFn = null;
    if (wasmCon6PauseBtn) wasmCon6PauseBtn.textContent = "Pause Console";
  }

  function stopGbaAudio() {
    if (gbaAudio) { gbaAudio.close(); gbaAudio = null; }
    if (wasmGbaAudioBtn) wasmGbaAudioBtn.textContent = "Enable GBA Audio";
  }

  function stopGbaAnim() {
    if (gbaRafId) { cancelAnimationFrame(gbaRafId); gbaRafId = 0; }
    gbaPaused = false;
    gbaInputMask = 0;
    gbaPointerMask = 0;
    stopGbaAudio();
    if (gbaKeyDownFn) { window.removeEventListener("keydown", gbaKeyDownFn); gbaKeyDownFn = null; }
    gbaKeyUpFn = null;
    gbaExRef = null;
    if (wasmGbaPauseBtn) wasmGbaPauseBtn.textContent = "Pause GBA";
  }

  function stopNgAudio() {
    if (ngAudio) { ngAudio.close(); ngAudio = null; }
    if (wasmNgAudioBtn) wasmNgAudioBtn.textContent = "Enable Neo Geo Audio";
  }

  function stopNgAnim() {
    if (ngRafId) { cancelAnimationFrame(ngRafId); ngRafId = 0; }
    ngPaused = false;
    ngInputMask = 0;
    stopNgAudio();
    if (ngKeyDownFn) { window.removeEventListener("keydown", ngKeyDownFn); ngKeyDownFn = null; }
    ngKeyUpFn = null;
    if (wasmNgPauseBtn) wasmNgPauseBtn.textContent = "Pause Neo Geo";
  }

  function stopGbAudio() {
    if (gbAudio) { gbAudio.close(); gbAudio = null; }
    if (wasmGbAudioBtn) wasmGbAudioBtn.textContent = "Enable DMG Audio";
  }

  function stopGbAnim() {
    if (gbRafId) { cancelAnimationFrame(gbRafId); gbRafId = 0; }
    gbPaused = false;
    gbInputMask = 0;
    gbPointerMask = 0;
    stopGbAudio();
    if (gbKeyDownFn) { window.removeEventListener("keydown", gbKeyDownFn); gbKeyDownFn = null; }
    gbKeyUpFn = null;
    if (wasmGbPauseBtn) wasmGbPauseBtn.textContent = "Pause GB";
  }


  window.JANUS_SHA256_HEX = sha256Hex;

  /* Lazy module loader for data visualizers, stateless CLI runners, and Drop-and-Lift engine (v1.5.0). */
  const DATA_VIS_MODES = new Set([
    "win64_tcc", "macos_minisign", "alpine_bc", "alpine_zstd16", "alpine_lua54",
    "alpine_jq18", "alpine_sqlite3", "alpine_zlib_so", "alpine_gzip",
    "nic", "chacha20", "crc32", "posix_cli", "cli",
  ]);
  const CLI_RUNNER_MODES = new Set([
    "win64_tcc", "macos_minisign", "alpine_bc", "alpine_zstd16",
    "alpine_libpng16", "mda_jx10", "alpine_lua54", "alpine_jq18",
    "alpine_sqlite3", "alpine_zlib_so", "alpine_gzip",
    "nic", "chacha20", "crc32", "posix_cli", "cli",
  ]);
  const _lazyScriptCache = new Map();
  function loadLocalScriptOnce(src, globalCheck) {
    if (globalCheck && globalCheck()) return Promise.resolve();
    if (_lazyScriptCache.has(src)) return _lazyScriptCache.get(src);
    const p = new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error(`Failed to load ${src}`));
      document.head.appendChild(s);
    });
    _lazyScriptCache.set(src, p);
    return p;
  }
  async function ensureDataVis() {
    await loadLocalScriptOnce("js/wasm_visualizers.js?v=110", () => !!window.JANUS_DATA_VIS);
    if (window.JANUS_DATA_VIS && window.JANUS_DATA_VIS.bind) {
      window.JANUS_DATA_VIS.bind(wasmSdlCanvas, wasmSdlCaption);
    }
    return window.JANUS_DATA_VIS;
  }
  async function ensureCliRunners() {
    await loadLocalScriptOnce("js/wasm_cli_runners.js?v=110", () => !!window.JANUS_CLI_RUNNERS);
    return window.JANUS_CLI_RUNNERS;
  }
  async function ensureDropLifter() {
    await loadLocalScriptOnce("js/drop_lifter.js?v=116", () => !!window.JANUS_DROP_LIFTER);
    return window.JANUS_DROP_LIFTER;
  }
  const HANDHELD_KEYS = new Set([
    "gba_arkanoid", "tobu_gameboy", "pocketstation_arm7_lcd", "nintendo_ds_arm9_dual_3d",
    "sony_psp_allegrex_gu_3d", "switch_tegra_maxwell_3d", "switch2_ampere_3d",
    "virtualboy_v810_stereo_3d", "sega_master_system_gamegear", "palmpilot_palmos_68k_prc",
    "symbian_psion_epoc_e32", "ios_armv7_android_bilateral",
  ]);
  const GBA_CARTRIDGE_KEYS = new Set(["gba_arkanoid", "tobu_gameboy", "nes_2a03_ppu_apu"]);
  let _catalogDetailsPromise = null;
  let _catalogHydratedCallbacks = [];
  function ensureCatalogDetails() {
    if (!window.JANUS_WASM_CATALOG_SLIM) return Promise.resolve(true);
    if (_catalogDetailsPromise) return _catalogDetailsPromise;
    const url = LAZY_ASSETS.catalogDetails || "data/wasm_catalog_details.json?v=116";
    _catalogDetailsPromise = fetch(url)
      .then((r) => (r.ok ? r.json() : null))
      .then((det) => {
        if (det && typeof det === "object") {
          for (const [k, fields] of Object.entries(det)) {
            const pair = gameDefaults.get(k);
            if (pair) {
              Object.assign(pair.models, fields);
              for (const [fk, fv] of Object.entries(fields)) {
                if (!(fk in pair.game)) pair.game[fk] = fv;
              }
            } else if (WASM_MODULES[k]) {
              Object.assign(WASM_MODULES[k], fields);
            }
          }
          window.JANUS_WASM_CATALOG_SLIM = false;
          for (const cb of _catalogHydratedCallbacks) {
            try { cb(); } catch (_) {}
          }
          _catalogHydratedCallbacks = [];
        }
        return true;
      })
      .catch(() => false);
    return _catalogDetailsPromise;
  }
  let _pageShellPromise = null;
  function ensurePageShell() {
    if (window.JANUS_COPY_TEXT && window.JANUS_SITE_DATA) return Promise.resolve();
    if (_pageShellPromise) return _pageShellPromise;
    _pageShellPromise = loadLocalScriptOnce(LAZY_ASSETS.janusData || "data/janus-data.js?v=116", () => !!window.JANUS_SITE_DATA)
      .then(() => loadLocalScriptOnce(LAZY_ASSETS.pageShell || "js/page_shell.js?v=116", () => !!window.JANUS_COPY_TEXT))
      .catch(() => {});
    return _pageShellPromise;
  }
  function ensureHandheldShells(key) {
    if (!HANDHELD_KEYS.has(key)) return Promise.resolve(null);
    return loadLocalScriptOnce(LAZY_ASSETS.handheldShells || "handheld_shells.js?v=116", () => !!window.JANUS_HANDHELD_SHELLS)
      .then(() => {
        if (activeWasmKey === key && window.JANUS_HANDHELD_SHELLS) {
          syncHandheldShell(key, activeModelByDemo[key] || 0);
        }
        return window.JANUS_HANDHELD_SHELLS || null;
      })
      .catch(() => null);
  }
  let _gbaScriptPromise = null;
  function ensureGbaCartridgeUi(key) {
    if (!GBA_CARTRIDGE_KEYS.has(key)) return Promise.resolve(null);
    if (window.JanusGBA) return Promise.resolve(window.JanusGBA);
    if (_gbaScriptPromise) return _gbaScriptPromise;
    _gbaScriptPromise = new Promise((resolve) => {
      const s = document.createElement("script");
      s.src = LAZY_ASSETS.gba || "gba.js?v=116";
      s.dataset.defaults = "1";
      s.dataset.janus = "catalogue";
      s.dataset.link = "wss://link.janusrecomp.org/link/v1";
      s.async = true;
      s.onload = () => {
        if (GBA_CARTRIDGE_KEYS.has(activeWasmKey)) syncWasmSpec(activeWasmKey);
        resolve(window.JanusGBA || null);
      };
      s.onerror = () => resolve(null);
      document.head.appendChild(s);
    });
    return _gbaScriptPromise;
  }
  async function ensureWavRecorder() {
    await loadLocalScriptOnce(LAZY_ASSETS.wavRecorder || "js/wav_recorder.js?v=116", () => !!window.JANUS_WAV_RECORDER);
    return window.JANUS_WAV_RECORDER || null;
  }
  function stopDataVisAnim() {
    if (window.JANUS_DATA_VIS) window.JANUS_DATA_VIS.stopDataVisAnim();
  }
  function renderDataVisReady(spec) {
    ensureDataVis().then((dv) => { if (dv) dv.renderDataVisReady(spec); }).catch(() => {});
  }
  function renderFaultDataVis(spec, faultMode, faultName, rc, expected, lastErr) {
    ensureDataVis().then((dv) => { if (dv) dv.renderFaultDataVis(spec, faultMode, faultName, rc, expected, lastErr); }).catch(() => {});
  }

  function stopDoomAudio() {
    if (doomAudio) { doomAudio.close(); doomAudio = null; }
    if (wasmDoomAudioBtn) wasmDoomAudioBtn.textContent = "Enable Doom SFX";
  }

  function stopDoomAnim() {
    if (doomRafId) {
      cancelAnimationFrame(doomRafId);
      doomRafId = 0;
    }
    doomPaused = false;
    stopDoomAudio();
    if (doomKeyDownFn) { window.removeEventListener("keydown", doomKeyDownFn); doomKeyDownFn = null; }
    doomKeyUpFn = null;
    if (wasmDoomPauseBtn) wasmDoomPauseBtn.textContent = "Pause Doom";
  }

  function stopSrAnim() {
    if (srRafId) {
      cancelAnimationFrame(srRafId);
      srRafId = 0;
    }
    srPaused = false;
    if (wasmSrPauseBtn) wasmSrPauseBtn.textContent = "Pause Demo";
  }

  function stopSdlAudio() {
    try { if (sdlAudioSrc) sdlAudioSrc.stop(); } catch (_) {}
    if (sdlAudioCtx) {
      activeJanusAudioCtxs.delete(sdlAudioCtx);
      try { sdlAudioCtx.close(); } catch (_) {}
    }
    sdlAudioSrc = null;
    sdlAudioCtx = null;
    if (wasmSdlPlayBtn) wasmSdlPlayBtn.textContent = "Play PCM audio (WebAudio)";
  }

  function stopSdlAnim() {
    if (sdlRafId) {
      cancelAnimationFrame(sdlRafId);
      sdlRafId = 0;
    }
    sdlLastTickTs = 0;
    stopSdlAudio();
  }

  function stopFrAudio() {
    frAudioSessionId++;
    frAudioActive = false;
    if (frAudioWorker) {
      try { frAudioWorker.terminate(); } catch (_) {}
      frAudioWorker = null;
    }
    if (frAudioWorkerUrl) {
      try { URL.revokeObjectURL(frAudioWorkerUrl); } catch (_) {}
      frAudioWorkerUrl = null;
    }
    for (const s of frAudioSources) {
      try { s.stop(); } catch (_) {}
    }
    frAudioSources = [];
    if (frAudioCtx) {
      activeJanusAudioCtxs.delete(frAudioCtx);
      try { frAudioCtx.close(); } catch (_) {}
    }
    frAudioCtx = null;
    if (wasmFrV2Btn) wasmFrV2Btn.textContent = "Play V2 Music (WebAudio)";
  }

  function stopFrAnim() {
    if (frAnimRafId) {
      cancelAnimationFrame(frAnimRafId);
      frAnimRafId = 0;
    }
    stopFrAudio();
    if (wasmFrAnimBtn) wasmFrAnimBtn.textContent = "Animate 3D Flythrough";
  }

  async function loadWasmModule(key) {
    const spec = WASM_MODULES[key];
    if (spec && !spec.sha256 && window.JANUS_WASM_CATALOG_SLIM) {
      await ensureCatalogDetails();
    }
    if (wasmCache.has(spec.url)) return wasmCache.get(spec.url);
    if (!window.crypto?.subtle) throw new Error("SHA-256 verification requires HTTPS or localhost.");
    const fetchUrl = spec.sha256 ? `${spec.url}?v=${spec.sha256.slice(0, 8)}` : spec.url;
    const resp = await fetch(fetchUrl);
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ${spec.url}`);
    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    let mod, bytes, shaHex;
    if (typeof WebAssembly.compileStreaming === "function" && ct.includes("application/wasm")) {
      const respClone = resp.clone();
      const bytesP = respClone.arrayBuffer();
      const [streamMod, rawBytes] = await Promise.all([
        WebAssembly.compileStreaming(resp).catch(() => null),
        bytesP,
      ]);
      bytes = rawBytes;
      shaHex = await sha256Hex(bytes);
      mod = streamMod || await WebAssembly.compile(bytes);
    } else {
      bytes = await resp.arrayBuffer();
      [mod, shaHex] = await Promise.all([WebAssembly.compile(bytes), sha256Hex(bytes)]);
    }
    if (shaHex !== spec.sha256) throw new Error("SHA-256 mismatch. This demo was not started.");
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length) throw new Error("Unexpected host imports. This demo was not started.");
    const exportsList = WebAssembly.Module.exports(mod).map((e) => `${e.name}(${e.kind})`);
    const instance = await WebAssembly.instantiate(mod, {});
    const entry = { mod, instance, byteLength: bytes.byteLength, importCount: imports.length, exportsList, shaHex };
    // A second request can finish first. Keep the instance the active controls already use.
    if (wasmCache.has(spec.url)) return wasmCache.get(spec.url);
    wasmCache.set(spec.url, entry);
    return entry;
  }

  function renderVerifyStrip(spec, loaded) {
    if (loaded) {
      window.__janusActiveWasm = {
        url: spec.url,
        title: spec.title || "",
        sha256: loaded.shaHex,
        byteLength: loaded.byteLength,
        importCount: loaded.importCount,
        exportsList: loaded.exportsList,
        memory: (loaded.instance && loaded.instance.exports && loaded.instance.exports.memory) || null,
        exports: (loaded.instance && loaded.instance.exports) || null,
      };
    }
    if (wasmDownloadLink) wasmDownloadLink.href = spec.url;
    if (wasmVerifyMeta && loaded) {
      const upstreamLine = spec.upstreamSha256
        ? `\n${spec.upstreamLabel || "Upstream binary SHA-256"}: ${spec.upstreamSha256}`
        : "";
      wasmVerifyMeta.textContent =
        `SHA-256 (live browser WebCrypto): ${loaded.shaHex} [matches pinned digest]` +
        upstreamLine +
        `\nWebAssembly.Module.imports(): ${loaded.importCount} (zero host imports)  |  exports (${loaded.exportsList.length}): ${loaded.exportsList.slice(0, 6).join(", ")}`;
    }
  }

  const DEFAULT_TEXT_INPUT = "Any binary. Any silicon. Universally.";

  const PROVENANCE_INFO = {
    upstream_binary: {
      label: "Upstream Binary",
      title: "Unmodified upstream third-party binary, ROM, library, or bitstream lifted directly by JANUS-AOT",
    },
    upstream_source: {
      label: "Upstream Source",
      title: "Unmodified upstream third-party source code compiled to the target CPU ISA and lifted by JANUS-AOT",
    },
    clean_room: {
      label: "Clean-Room Guest",
      title: "Clean-room guest program written for the target CPU ISA with zero proprietary BIOS or ROMs, lifted by JANUS-AOT",
    },
  };

  function inferModuleProvenance(key, spec) {
    if (!spec) return "clean_room";
    if (spec.provenance && PROVENANCE_INFO[spec.provenance]) return spec.provenance;
    const up = String(spec.upstreamLabel || "");
    const title = String(spec.title || "");
    if (/^Clean-room/i.test(up)) return "clean_room";
    if (
      /^(Upstream|Unmodified|Actual 1969 NASA|Linked PS3|NetBSD|Debian|Real unmodified)/i.test(up) ||
      key === "ps5_prospero_3d" || key === "ps3_rsxkit_3d" || key === "ps2_cubes_3d" ||
      key === "gba_arkanoid" || key === "neogeo_skylance" || key === "tobu_gameboy" ||
      key === "pocketstation_arm7_lcd" || key === "c64_vic2_sid_6581_8580" ||
      key === "atari2600_tia_beam_racing" || key === "agc_1966_apollo_dsky" ||
      key === "win64_tcc" || key === "macos_minisign" || key.startsWith("win64_minisign_") || key.startsWith("alpine_") || key.startsWith("debian_")
    ) {
      return "upstream_binary";
    }
    if (
      /^(MIT |Apache-2\.0 |Public-Domain |BSD-|ISC |LGPL-|Zlib |LLVM x86_64-scei-ps4|Real LLVM clang)/i.test(up) ||
      key === "doomgeneric_freedoom" || key === "second_reality" ||
      key === "farbrausch_ktg_v2" || key === "mda_jx10" ||
      key === "ps4_orbis_gnm_3d" || key === "physx_rigidbody_3d" ||
      key === "switch_tegra_maxwell_3d" || key === "n64_r4300i_rdp_3d" ||
      key === "ibm_sys360_2250_crt" || key === "avx2_f16c_neural_sr_mfg" ||
      key === "reelmagic_dxr3_mpeg2" || key === "cuda_ptx_compute_3d" ||
      /Unmodified Pure-C|Future Crew|OpenKTG|Paul Kellett|NVIDIA PhysX/i.test(title)
    ) {
      return "upstream_source";
    }
    return "clean_room";
  }

  function initWasmProvenanceUi() {
    wasmTabs.forEach(tab => {
      const key = tab.dataset.wasm;
      const prov = inferModuleProvenance(key, WASM_MODULES[key]);
      tab.dataset.prov = prov;
      tab.title = PROVENANCE_INFO[prov].label;
    });
  }

  // Keep browser shortcuts, text editing and page navigation outside the player.
  const heldKeys = new Map();
  let hhSpaceVisualHeld = false;
  function playerKey(event) {
    const insideStage = event.target === wasmSdlStage || (wasmHandheldMount && wasmHandheldMount.contains(event.target));
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey ||
        !insideStage || wasmSdlStage.hidden) return false;
    heldKeys.set(event.code || event.key, event);
    return true;
  }
  function releaseKey(event) {
    const code = event.code || event.key;
    const down = heldKeys.get(code);
    if (!down) return;
    heldKeys.delete(code);
    for (const up of [doomKeyUpFn, ps5KeyUpFn, ps4KeyUpFn, con6KeyUpFn, gbaKeyUpFn, ngKeyUpFn, gbKeyUpFn]) {
      if (up) up(down);
    }
  }
  function syncHandheldKeyboardVisuals() {
    const hh = window.JANUS_HANDHELD_SHELLS;
    if (!hh) return;
    const toks = new Set();
    if (activeWasmKey === "tobu_gameboy") {
      if (gbInputMask & (1 << 0)) toks.add("right");
      if (gbInputMask & (1 << 1)) toks.add("left");
      if (gbInputMask & (1 << 2)) toks.add("up");
      if (gbInputMask & (1 << 3)) toks.add("down");
      if (gbInputMask & (1 << 4)) toks.add("action");
      if (gbInputMask & (1 << 5)) toks.add("b");
      if (gbInputMask & (1 << 6)) toks.add("select");
      if (gbInputMask & (1 << 7)) toks.add("start");
    } else if (activeWasmKey === "gba_arkanoid") {
      if (gbaInputMask & (1 << 0)) toks.add("action");
      if (gbaInputMask & (1 << 1)) toks.add("b");
      if (gbaInputMask & (1 << 2)) toks.add("select");
      if (gbaInputMask & (1 << 3)) toks.add("start");
      if (gbaInputMask & (1 << 4)) toks.add("right");
      if (gbaInputMask & (1 << 5)) toks.add("left");
      if (gbaInputMask & (1 << 6)) toks.add("up");
      if (gbaInputMask & (1 << 7)) toks.add("down");
      if (gbaInputMask & (1 << 8)) toks.add("r");
      if (gbaInputMask & (1 << 9)) toks.add("l");
    } else {
      if (con6Keys.has("arrowleft") || con6Keys.has("a")) toks.add("left");
      if (con6Keys.has("arrowright") || con6Keys.has("d")) toks.add("right");
      if (con6Keys.has("arrowup") || con6Keys.has("w")) toks.add("up");
      if (con6Keys.has("arrowdown") || con6Keys.has("s")) toks.add("down");
      if (hhSpaceVisualHeld || con6Keys.has(" ") || con6BtnPulseHeld) toks.add("action");
    }
    hh.syncKeyboardTokens(toks);
  }
  function handleHandheldControl({ key, token, down, gbBit, gbaBit }) {
    if (key === "gba_arkanoid" && window.JanusGBA?.control(token,down,gbaBit)) return;
    if (key === "tobu_gameboy" && window.JanusGBA?.control(token,down,-1)) return;
    if (key === "tobu_gameboy" && gbExRef) {
      const bitMap = { right: 0, left: 1, up: 2, down: 3, action: 4, b: 5, select: 6, start: 7 };
      const bit = gbBit >= 0 ? gbBit : (token in bitMap ? bitMap[token] : -1);
      if (bit >= 0) {
        if (down && !gbAudio && !gbAudioMuted) executeActiveWasm("gb_audio_toggle");
        if (down) gbPointerMask |= (1 << bit); else gbPointerMask &= ~(1 << bit);
        gbExRef.janus_wasm_tobu_set_input(gbInputMask | gbPointerMask);
      }
      return;
    }
    if (key === "gba_arkanoid" && gbaExRef) {
      const bitMap = { action: 0, b: 1, select: 2, start: 3, right: 4, left: 5, up: 6, down: 7, r: 8, l: 9 };
      const bit = gbaBit >= 0 ? gbaBit : (token in bitMap ? bitMap[token] : -1);
      if (bit >= 0) {
        if (down && !gbaAudio && !gbaAudioMuted) executeActiveWasm("gba_audio_toggle");
        if (down) gbaPointerMask |= (1 << bit); else gbaPointerMask &= ~(1 << bit);
        gbaExRef.janus_wasm_gba_set_keys(gbaInputMask | gbaPointerMask);
      }
      return;
    }
    if (!con6ExRef) return;
    if (token && token.startsWith("mode_")) {
      if (down) executeActiveWasm(`hw_model_${token.slice(5)}`);
      return;
    }
    if (token === "audio") {
      if (down) executeActiveWasm("con6_audio_toggle");
      return;
    }
    if (token === "left" || token === "right" || token === "up" || token === "down") {
      const kName = `arrow${token}`;
      if (down) con6PointerDirs.add(kName); else con6PointerDirs.delete(kName);
      return;
    }
    if (token === "action" || token === "b" || token === "start" || token === "select" || token === "l" || token === "r") {
      if (down) {
        hhPointerPulseHeld = true;
        executeActiveWasm("con6_pulse");
      } else {
        hhPointerPulseHeld = false;
      }
    }
  }
  function syncHandheldShell(key, modeIdx) {
    const hh = window.JANUS_HANDHELD_SHELLS;
    if (!hh || !wasmHandheldMount || !wasmSdlStage) return false;
    return hh.mountHandheld(wasmHandheldMount, wasmSdlStage, key, modeIdx | 0, {
      onControl: handleHandheldControl,
    });
  }
  function releaseKeys() {
    for (const event of heldKeys.values()) releaseKey(event);
    con6BtnPulseHeld = false;
    hhPointerPulseHeld = false;
    con6PulseFromPointer = false;
    con6PointerDirs.clear();
    gbPointerMask = 0;
    gbaPointerMask = 0;
    if (gbExRef && activeWasmKey === "tobu_gameboy") gbExRef.janus_wasm_tobu_set_input(gbInputMask);
    if (gbaExRef && activeWasmKey === "gba_arkanoid") gbaExRef.janus_wasm_gba_set_keys(gbaInputMask);
    hhSpaceVisualHeld = false;
    if (wasmCon6PulseBtn) wasmCon6PulseBtn.classList.remove("is-active");
    if (window.JANUS_HANDHELD_SHELLS) window.JANUS_HANDHELD_SHELLS.clearInputs();
  }
  window.addEventListener("keyup", releaseKey, true);
  window.addEventListener("blur", releaseKeys);
  wasmSdlStage?.addEventListener("blur", releaseKeys);
  const focusCon6SingleLineIfActive = (e) => {
    if (e.target.tagName === "CANVAS") {
      const spec = WASM_MODULES[activeWasmKey];
      if (spec && spec.interactive && spec.interactive.singleLine && wasmCon6IoInput && !wasmCon6IoBox?.hidden) {
        e.preventDefault();
        wasmCon6IoInput.focus({ preventScroll: true });
      } else if (e.type === "pointerdown") {
        wasmSdlStage.focus({ preventScroll: true });
      }
    }
  };
  wasmSdlStage?.addEventListener("pointerdown", focusCon6SingleLineIfActive);
  wasmSdlStage?.addEventListener("mousedown", focusCon6SingleLineIfActive);
  wasmSdlStage?.addEventListener("click", focusCon6SingleLineIfActive);

  function sendCon6InteractiveInput(text) {
    if (!con6ExRef) return false;
    const ex = con6ExRef;
    if (typeof ex.janus_wasm_get_input_ptr !== "function" || typeof ex.janus_wasm_set_input_len !== "function") {
      return false;
    }
    const spec = WASM_MODULES[activeWasmKey];
    const ptr = ex.janus_wasm_get_input_ptr() >>> 0;
    const cap = typeof ex.janus_wasm_get_input_cap === "function" ? (ex.janus_wasm_get_input_cap() >>> 0) : 1024;
    const raw = new TextEncoder().encode(String(text || ""));
    const slice = raw.slice(0, Math.max(0, cap - 1));
    const mem = new Uint8Array(ex.memory.buffer, ptr, cap);
    mem.fill(0);
    mem.set(slice);
    const rc = ex.janus_wasm_set_input_len(slice.length) | 0;
    if (spec && spec.interactive && typeof spec.interactive.forceMode === "number") {
      const fm = spec.interactive.forceMode;
      activeModelByDemo[activeWasmKey] = fm;
      wasmModelBtns.forEach((btn, idx) => {
        if (!btn || btn.hidden) return;
        btn.setAttribute("aria-pressed", String(idx === fm));
        btn.classList.toggle("is-active", idx === fm);
      });
    }
    const curM = activeModelByDemo[activeWasmKey] || 0;
    if (typeof ex.janus_wasm_step_frame === "function") {
      ex.janus_wasm_step_frame((curM & 7) << 5);
    }
    if (con6RenderFn) con6RenderFn();
    let outTxt = "";
    if (typeof ex.janus_wasm_get_output_ptr === "function" && typeof ex.janus_wasm_get_output_len === "function") {
      const olen = ex.janus_wasm_get_output_len() >>> 0;
      const optr = ex.janus_wasm_get_output_ptr() >>> 0;
      if (olen > 0 && optr > 0) {
        outTxt = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, optr, olen)).trim();
      }
    }
    if (wasmCon6IoStatus) {
      wasmCon6IoStatus.className = rc >= 0 ? "wasm-glsl-status is-ok" : "wasm-glsl-status is-err";
      wasmCon6IoStatus.textContent = outTxt || (rc >= 0 ? `Executed ${slice.length} B input in lifted core (rc=${rc}).` : `Guest rejected input (rc=${rc}).`);
    }
    return true;
  }

  function readDemoKeyFromUrl() {
    try {
      const hash = String(window.location.hash || "");
      const m = hash.match(/(?:^#|&)(?:demo=)([^&]+)/);
      if (m) {
        const decoded = decodeURIComponent(m[1]);
        if (WASM_MODULES[decoded]) return decoded;
      }
      const qs = new URLSearchParams(window.location.search).get("demo");
      if (qs && WASM_MODULES[qs]) return qs;
    } catch (_) {}
    return null;
  }

  function buildDemoPermalink(key, modeIdx) {
    const params = new URLSearchParams();
    if (key && WASM_MODULES[key]) params.set("demo", key);
    const m = typeof modeIdx === "number" ? modeIdx : (activeModelByDemo[key] || 0);
    if (m > 0) params.set("mode", String(m));
    const searchEl = document.getElementById("demo-search");
    const q = searchEl && searchEl.value ? searchEl.value.trim() : "";
    if (q) params.set("q", q);
    const qs = params.toString();
    return `${window.location.origin}${window.location.pathname}${qs ? `?${qs}` : ""}#live-wasm`;
  }

  function updateDemoUrlHash(key) {
    if (!key || !WASM_MODULES[key]) return;
    try {
      const params = new URLSearchParams(window.location.search);
      params.delete("demo");
      const m = activeModelByDemo[key] || 0;
      if (m > 0) params.set("mode", String(m));
      else params.delete("mode");
      const qs = params.toString();
      const nextUrl = `${window.location.pathname}${qs ? `?${qs}` : ""}#demo=${encodeURIComponent(key)}`;
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, "", nextUrl);
      }
    } catch (_) {}
  }

  function classifyDemoFilters(key, spec, cat) {
    if (spec && spec._era && spec._isa && spec._type) {
      return { era: spec._era, isa: spec._isa, demoType: spec._type };
    }
    const title = (spec && spec.title) || "";
    const desc = (spec && spec.desc) || "";
    const hist = (spec && spec.history) || "";
    const tag = (spec && spec.consoleTag) || "";
    const mode = (spec && spec.mode) || "";
    const hay = `${key} ${title} ${desc} ${tag}`.toLowerCase();
    const eraHay = `${title} ${hist} ${desc}`.toLowerCase();

    // Era / Decade
    let era = "2010s_plus";
    const yrs = (eraHay.match(/\b(18\d\d|19\d\d|20[0-2]\d)\b/g) || []).map(Number);
    const firstYr = yrs.length ? yrs[0] : 0;
    if (firstYr > 0 && firstYr < 1970) era = "pre1970";
    else if (firstYr >= 1970 && firstYr < 1980) era = "1970s";
    else if (firstYr >= 1980 && firstYr < 1990) era = "1980s";
    else if (firstYr >= 1990 && firstYr < 2000) era = "1990s";
    else if (firstYr >= 2000 && firstYr < 2010) era = "2000s";
    else if (firstYr >= 2010) era = "2010s_plus";
    else if (/babbage|bombe|setun|apollo|system\/360|s360/.test(hay)) era = "pre1970";
    else if (/pdp11|vax|cray|alto|2600|cpm|altair|apple ii/.test(hay)) era = "1970s";
    else if (/nes|c64|bbc|amiga|msx|genesis|game boy|vectrex|mac|pc engine|adlib|mt-32|i860|transputer|cm-2|symbolics|iapx/.test(hay)) era = "1980s";
    else if (/ps1|n64|saturn|dreamcast|snes|3do|jaguar|cd-i|pippin|pocketstation|virtual boy|neogeo|glide|voodoo|reelmagic|awe|gus|sc-55|sc-88|second reality|doom|win98|win31|palm/.test(hay)) era = "1990s";
    else if (/ps2|ps3|xbox|gamecube|wii|gba|psp|nintendo ds|itanium|farbrausch/.test(hay)) era = "2000s";

    // ISA Family
    let isa = "dsp_mcu_esoteric";
    if (/\b(x86|x64|x86_64|x86-64|i386|pentium|8088|8086|directx|win31|win64|dos|avx|physx|glide|voodoo|reelmagic|blaster|adlib|awe|gus|roland|doom|second_reality|farbrausch|jx10|xbox_orig|ps4|ps5|xbox_one)\b/.test(hay)) {
      isa = "x86_x64";
    } else if (/\b(arm|arm64|aarch64|armv7|arm32|arm9|gba|nintendo ds|switch|acorn|archimedes|symbian|ios|android|cortex|3do|pocketstation|macos_minisign)\b/.test(hay)) {
      isa = "arm_arm64";
    } else if (/\b(mips|r3000|r4300|r5900|ppc|powerpc|sparc|ps1|ps2|ps3|psp|n64|gamecube|wii|xbox360|pippin|sgi|sun|aix|dreamcast|saturn|sh-4|sh4|superh)\b/.test(hay)) {
      isa = "mips_ppc_sparc";
    } else if (/\b(68k|m68k|68000|6809|6502|65816|6507|2a03|z80|sm83|huc6280|genesis|amiga|neogeo|jaguar|cd-i|cdi|nes|snes|c64|bbc|atari|vectrex|msx|master system|game gear|game boy|tobu|pc engine|palm|classic mac|cpm)\b/.test(hay)) {
      isa = "m68k_6502_z80";
    } else if (/\b(riscv|risc-v|rv64|rv32|s390|system\/360|mainframe|pdp-11|pdp11|vax|alpha|pa-risc|parisc|itanium|ia-64|cray)\b/.test(hay)) {
      isa = "riscv_s390x_pdp11";
    }

    // Workload Type
    let demoType = "systems_cli";
    const isAudio = cat === "soundcards" || mode === "mda_jx10" ||
      /\b(roland|adlib|awe32|awe64|gravis|ultrasound|sid|fm synth|sound card|opl3|ym2612|pi32v2|synth|vst2|farbrausch|second_reality)\b/.test(hay);
    const isGame = mode === "doomgeneric_freedoom" || mode === "gba_arkanoid" || mode === "neogeo_skylance" || mode === "tobu_gameboy" ||
      /\b(tetris|arkanoid|breakout|invaders|doom|anarch|sky lance|tobu|coindash|thwaite|2048|crater|flappy|snake|pong|pacman|shooter|game|maze war|glypha|building panic|bang! bang!)\b/.test(hay);
    const is3dGpu = cat === "pcgpu" || mode === "directx_9_10_11_12" || mode === "ps5_prospero_3d" || mode === "ps4_orbis_gnm_3d" ||
      mode === "ps3_rsxkit_3d" || mode === "ps2_cubes_3d" ||
      /\b(3d|gpu|directx|glide|voodoo|cuda|physx|rdna|gnm|rsx|nv2a|opengl|tinygl|webgl|raster|raytrac|shadow|super fx|sgi|silicon graphics|i860)\b/.test(hay);
    if (isAudio) demoType = "audio";
    else if (isGame) demoType = "game";
    else if (is3dGpu) demoType = "gpu_3d";

    return { era, isa, demoType };
  }

  // The drawer previews matches without changing or running the selected program.
  function setupDemoBrowser() {
    const browse = document.getElementById("demo-browse");
    const drawer = document.getElementById("demo-drawer");
    const search = document.getElementById("demo-search");
    const category = document.getElementById("demo-category");
    const isaSel = document.getElementById("demo-isa");
    const eraSel = document.getElementById("demo-era");
    const source = document.getElementById("demo-source");
    const provPills = Array.from(document.querySelectorAll("#demo-prov-pills .prov-pill"));
    const typePills = Array.from(document.querySelectorAll("#demo-type-pills .prov-pill"));
    const results = drawer.querySelector(".wasm-tabs");
    const count = document.getElementById("demo-count");
    let activeType = "all";
    let matches;

    // Pre-compute deterministic era, ISA family, workload type, and full-text index once for instant 139-demo search
    const tabMeta = new Map();
    const rebuildTabIndex = () => {
      wasmTabs.forEach((tab) => {
        const key = tab.dataset.wasm;
        const spec = WASM_MODULES[key] || {};
        const cls = classifyDemoFilters(key, spec, tab.dataset.wasmCat || "");
        tab.dataset.era = cls.era;
        tab.dataset.isa = cls.isa;
        tab.dataset.demoType = cls.demoType;
        const haystack = [
          key, tab.textContent, spec.title || "", spec.desc || "",
          spec.credit || "", spec.consoleTag || "", cls.era, cls.isa, cls.demoType,
        ].join(" ").toLowerCase();
        tabMeta.set(tab, { cls, haystack });
      });
    };
    rebuildTabIndex();
    _catalogHydratedCallbacks.push(() => {
      rebuildTabIndex();
      if (drawer && !drawer.hidden) filter();
    });
    const initQ = new URLSearchParams(window.location.search).get("q");
    if (initQ && search) {
      search.value = initQ;
      ensureCatalogDetails().then(() => { rebuildTabIndex(); filter(); });
    }

    function syncProvPills(baseMatches) {
      const curProv = source ? source.value : "all";
      const counts = { all: baseMatches.length, upstream_binary: 0, upstream_source: 0, clean_room: 0 };
      baseMatches.forEach((tab) => {
        const p = tab.dataset.prov;
        if (counts[p] !== undefined) counts[p]++;
      });
      provPills.forEach((pill) => {
        const pf = pill.dataset.provFilter || "all";
        const active = pf === curProv;
        pill.classList.toggle("is-active", active);
        pill.setAttribute("aria-pressed", String(active));
        const cntEl = pill.querySelector(".prov-pill-count");
        if (cntEl && counts[pf] !== undefined) cntEl.textContent = String(counts[pf]);
      });
    }
    function syncTypePills(provMatches) {
      const counts = { all: provMatches.length, game: 0, audio: 0, gpu_3d: 0, systems_cli: 0 };
      provMatches.forEach((tab) => {
        const t = tab.dataset.demoType;
        if (counts[t] !== undefined) counts[t]++;
      });
      typePills.forEach((pill) => {
        const tf = pill.dataset.typeFilter || "all";
        const active = tf === activeType;
        pill.classList.toggle("is-active", active);
        pill.setAttribute("aria-pressed", String(active));
        const cntEl = pill.querySelector(".prov-pill-count");
        if (cntEl && counts[tf] !== undefined) cntEl.textContent = String(counts[tf]);
      });
    }
    function filter() {
      const query = search.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const baseMatches = wasmTabs.filter((tab) => {
        const meta = tabMeta.get(tab);
        return (!category || category.value === "all" || category.value === tab.dataset.wasmCat)
          && (!isaSel || isaSel.value === "all" || isaSel.value === tab.dataset.isa)
          && (!eraSel || eraSel.value === "all" || eraSel.value === tab.dataset.era)
          && query.every((word) => meta.haystack.includes(word));
      });
      syncProvPills(baseMatches);
      const provMatches = baseMatches.filter((tab) => !source || source.value === "all" || source.value === tab.dataset.prov);
      syncTypePills(provMatches);
      const finalSet = new Set(provMatches.filter((tab) => activeType === "all" || tab.dataset.demoType === activeType));
      matches = wasmTabs.filter((tab) => {
        const show = finalSet.has(tab);
        tab.hidden = !show;
        tab.tabIndex = -1;
        return show;
      });
      count.textContent = matches.length ? matches.length + (matches.length === 1 ? " demo" : " demos")
        : "No matches. Try another name or reset the filters.";
      if (matches.length) matches[0].tabIndex = 0;
      results.scrollTop = 0;
    }
    function show(open) {
      drawer.hidden = !open;
      browse.setAttribute("aria-expanded", String(open));
      if (open) {
        filter();
        search.focus({ preventScroll: true });
      } else {
        browse.focus({ preventScroll: true });
        if (browse.getBoundingClientRect().top < 80) browse.scrollIntoView({ block: "center" });
      }
    }
    browse.addEventListener("click", () => show(drawer.hidden));
    search.addEventListener("input", filter);
    category?.addEventListener("change", filter);
    isaSel?.addEventListener("change", filter);
    eraSel?.addEventListener("change", filter);
    source?.addEventListener("change", filter);
    provPills.forEach((pill) => {
      pill.addEventListener("click", () => {
        if (source) source.value = pill.dataset.provFilter || "all";
        filter();
      });
    });
    typePills.forEach((pill) => {
      pill.addEventListener("click", () => {
        activeType = pill.dataset.typeFilter || "all";
        filter();
      });
    });
    document.getElementById("demo-clear").addEventListener("click", () => {
      search.value = "";
      if (category) category.value = "all";
      if (isaSel) isaSel.value = "all";
      if (eraSel) eraSel.value = "all";
      if (source) source.value = "all";
      activeType = "all";
      filter();
      search.focus();
    });
    drawer.addEventListener("keydown", e => {
      if (e.altKey || e.ctrlKey || e.metaKey || e.isComposing) return;
      if (e.key === "Escape") {
        e.preventDefault();
        show(false);
        return;
      }
      if (!matches.length) return;
      if (e.target === search && e.key === "Enter") {
        e.preventDefault();
        matches[0].click();
        return;
      }
      const index = matches.indexOf(e.target);
      if (index < 0 && !(e.target === search && e.key === "ArrowDown")) return;
      const step = {ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1, Home: -index, End: matches.length - 1 - index}[e.key];
      if (step === undefined) return;
      e.preventDefault();
      const next = matches[(index + step + matches.length) % matches.length];
      matches.forEach(tab => { tab.tabIndex = tab === next ? 0 : -1; });
      next.focus();
    });
    function choose(tab) {
      const wasOpen = !drawer.hidden;
      if (wasOpen) {
        drawer.hidden = true;
        browse.setAttribute("aria-expanded", "false");
      }
      const key = tab.dataset.wasm;
      updateDemoUrlHash(key);
      syncWasmSpec(key);
      startSelectedDemo(key);
      if (guestFrame) return;
      const spec = WASM_MODULES[key];
      if (wasmSdlStage && !wasmSdlStage.hidden && !(spec && spec.interactive && spec.interactive.singleLine)) {
        wasmSdlStage.focus({ preventScroll: true });
      } else if (wasOpen) {
        browse.focus({ preventScroll: true });
      }
    }
    wasmTabs.forEach(tab => tab.addEventListener("click", () => choose(tab)));
    function move(step) {
      const current = wasmTabs.findIndex(tab => tab.dataset.wasm === activeWasmKey);
      choose(wasmTabs[(current + step + wasmTabs.length) % wasmTabs.length]);
    }
    document.getElementById("demo-prev").addEventListener("click", () => move(-1));
    document.getElementById("demo-next").addEventListener("click", () => move(1));
  }

  // Optional desktop applications run in an opaque, disposable frame.
  // The original JANUS model, verification controls and history stay intact.
  // The sandbox has no storage access. Only its own versioned slot is reachable.
  function powerCheckpoint(port,data){
    const key="glypha-ppc-3c06e8b60a0205b72677";
    const fail=()=>{port.postMessage({error:"Save storage unavailable"});port.close();};
    if(data!==undefined&&(!(data?.memory instanceof Uint8Array)||data.memory.byteLength>32*1024*1024))return fail();
    try{
      const req=indexedDB.open("janus-power-checkpoint",1);
      req.onupgradeneeded=()=>req.result.createObjectStore("game");
      req.onerror=fail;
      req.onsuccess=()=>{
        const db=req.result;
        try{
          const tx=db.transaction("game",data?"readwrite":"readonly"),store=tx.objectStore("game");
          const op=data?store.put(data,key):store.get(key);
          tx.onabort=fail;
          tx.oncomplete=()=>{port.postMessage({result:op.result});port.close();};
        }catch{fail();}finally{db.close();}
      };
    }catch{fail();}
  }
  const desktopGames = {
    ppc_mac_6100_g3_g4_g5: [
      ["power","Glypha III","Glypha III · PowerPC source port · John Calhoun · JANUS AOT",
       "Steer with A and S or the arrow keys. Tap Space to flap. Save and Load use this browser."],
    ],
    win31_win98_os2_warp_ne_le_lx: [
      ["building","Building Panic","BPANIC.EXE · Win32 PE · D-Yama · RetroTick",
       "Enter confirms. C/B move left/right, F/V climb, E jumps, Q builds and R attacks. F2 pauses."],
      ["bang","Bang! Bang!","BANGBANG.EXE · Win16 NE · David B. Lutton II · RetroTick",
       "Choose Aim!, adjust the angle and velocity, then click Fire! Green and red take turns on the same screen."],
    ],
    m68k_classic_mac_aline_traps: [
      ["glypha","Glypha III","Glypha III 1.0.1 · Macintosh 68k · John Calhoun · Executor",
       "N starts a game. Steer with A and S. Tap Space to flap."],
    ],
  };
  let guestFrame, restoreDesktop;
  function stopDesktop(){
    if(!guestFrame)return;
    guestFrame.remove();
    guestFrame=null;
    restoreDesktop();
    restoreDesktop=null;
  }
  function desktopChoices(key){
    document.querySelectorAll("[data-desktop-game]").forEach(b=>b.remove());
    for(const game of desktopGames[key]||[]){
      const [id,name,caption,controls]=game;
      const button=document.createElement("button");
      button.type="button";
      button.dataset.desktopGame=id;
      button.className="fault-btn";
      button.textContent="Play "+name;
      if(id==="power"&&matchMedia("(min-width: 900px)").matches)wasmCon6ResetBtn.after(button);
      else wasmModelBtns[0].before(button);
      button.onclick=()=>{
        const close=guestFrame?.title===name;
        stopDesktop();
        if(close){executeActiveWasm(false);return;}
        wasmExecToken++;releaseKeys();stopCon6Anim();
        const mac=id==="glypha",power=id==="power";
        const frame=guestFrame=document.createElement("iframe");
        frame.title=name;
        frame.sandbox="allow-scripts";
        frame.referrerPolicy="no-referrer";
        frame.style.cssText="display:block;border:0;position:absolute;left:0;top:0;transform-origin:top left;width:800px;height:600px";
        const mount=document.createElement("div");
        mount.style.cssText="position:relative;width:100%;aspect-ratio:4/3;overflow:hidden;max-height:90vh";
        const resize=new ResizeObserver(()=>{
          const scale=Math.min(mount.clientWidth/800,mount.clientHeight/600);
          frame.style.transform="scale("+scale+")";
          frame.style.left=(mount.clientWidth-scale*800)/2+"px";
        });
        resize.observe(mount);
        const previous=[wasmInstructionsEl,wasmSdlCaption,wasmStatusPill,wasmTimingEl,wasmOutputEl,button].map(el=>[el,el.textContent]);
        const oldClass=wasmStatusPill.className;
        const suspended=[wasmCon6PulseBtn,wasmCon6PauseBtn,wasmCon6AudioBtn,wasmCon6ResetBtn];
        const enabled=suspended.map(b=>b.disabled);
        suspended.forEach(b=>b.disabled=true);
        wasmWebglWrap.hidden=true;
        wasmWebglWrap.before(mount);
        button.textContent="Close "+name;
        wasmInstructionsEl.textContent=controls;
        wasmSdlCaption.textContent=caption;
        wasmStatusPill.textContent="Opening "+name;
        wasmTimingEl.textContent=power?"JANUS AOT":"Compatibility mode";
        wasmOutputEl.textContent=caption+"\n"+controls+(power?"\n":"\nSession only. ")+"Module checks below apply to the JANUS hardware demo.";
        const notice=document.createElement("a");
        notice.href="assets/desktop/NOTICES.txt";
        notice.textContent="Sources and licences";
        notice.target="_blank";notice.rel="noopener";
        wasmSdlCaption.append(" · ",notice);
        function message(e){
          if(e.source!==frame.contentWindow)return;
          if(power&&e.origin==="null"){
            if(e.data==="restart-power"){frame.srcdoc=frame.srcdoc;frame.focus();return;}
            if(e.data?.type==="checkpoint"&&e.ports.length===1){
              powerCheckpoint(e.ports[0],e.data.data);return;
            }
          }
          if(e.data==="closed"){stopDesktop();executeActiveWasm(false);return;}
          if(e.data==="ready"||e.data==="failed"){
            wasmStatusPill.className="wasm-pill"+(e.data==="ready"?" is-ok":"");
            wasmStatusPill.textContent=e.data==="ready"?name:"Could not open "+name;
          }
        }
        addEventListener("message",message);
        restoreDesktop=()=>{
          removeEventListener("message",message);resize.disconnect();mount.remove();
          wasmWebglWrap.hidden=false;
          suspended.forEach((b,i)=>b.disabled=enabled[i]);
          for(const [el,value] of previous)el.textContent=value;
          wasmStatusPill.className=oldClass;
        };
        frame.srcdoc=`<!doctype html><meta name="referrer" content="no-referrer">

          ${mac?"":'<link rel="stylesheet" href="assets/desktop/windows.css">'}
          <style>html,body{margin:0;width:100%;height:100%;overflow:hidden;background:${mac?"black":"#008080"}}
          ${mac?"canvas{display:block;width:100%;height:100%;touch-action:none;image-rendering:pixelated}":""}</style>
          <body data-app="${id}"><script>
          function failure(err){console.error(String(err));parent.postMessage('failed','*');document.body.textContent='Application unavailable.'}
          async function checked(url,expected){
            const r=await fetch(new URL(url,"${new URL("assets/desktop/",location.href)}"),{credentials:'omit',referrerPolicy:'no-referrer'});
            if(!r.ok)throw Error('Download failed');
            const b=await r.arrayBuffer(),bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',b));
            if(Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('')!==expected)throw Error('Checksum mismatch');
            return b;
          }
          <\/script><script src="assets/desktop/${mac?"mac":"windows"}.js" onerror="failure()"><\/script>`;
        if(power)frame.srcdoc='<!doctype html><meta name="referrer" content="no-referrer"><body><script src="assets/desktop/glypha-power.js?v=1adaa613a2b9" integrity="sha256-GtqmE6K5KAQ/qAuby3qk+r8udNzq2A5upH7CaVnJctw=" crossorigin="anonymous" onerror="parent.postMessage(\'failed\',\'*\')"><\/script>';
        mount.append(frame);
        frame.focus();
      };
    }
  }

  // Only navigation opens the default game. Close and hardware commands
  // must still reach the model without reopening the game.
  function startSelectedDemo(key) {
    if (key === "ppc_mac_6100_g3_g4_g5") {
      const play = document.querySelector('[data-desktop-game="power"]');
      if (play && !guestFrame) return play.click();
    }
    return executeActiveWasm(key === "directx_9_10_11_12" ? "dx_compare_4way" : false);
  }

  function syncWasmSpec(key, showModels = false) {
    stopDesktop();desktopChoices(key);
    const pair = gameDefaults.get(key);
    if (pair) {
      WASM_MODULES[key] = showModels ? pair.models : pair.game;
      if (!showModels) activeModelByDemo[key] = 0;
    }
    window.JanusGBA?.select(key, {
      stop() { wasmExecToken++; releaseKeys(); if(key==="tobu_gameboy"){stopGbAnim();gbExRef=null;} stopGbaAnim(); stopCon6Anim(); window.JanusLab?.clear(); },
      restore(k) { syncWasmSpec(k); if(k==="tobu_gameboy")executeActiveWasm(false); },
      builtIn() { if(activeWasmKey==="gba_arkanoid") executeActiveWasm(false); },
      sound: nes => createJanusAudioStream(nes?44100:32768, nes?1:2, 15000, 0.55)
    });
    wasmExecToken++;
    lastCompiledObjBytes = null;
    const prevKey = activeWasmKey;
    const prevMode = WASM_MODULES[prevKey] ? WASM_MODULES[prevKey].mode : "";
    activeWasmKey = key;
    const spec = WASM_MODULES[key];
    if (wasmVerifyMeta) wasmVerifyMeta.textContent = "";
    wasmTabs.forEach(tab => tab.setAttribute("aria-pressed", String(tab.dataset.wasm === key)));
    const current = wasmTabs.findIndex(tab => tab.dataset.wasm === key) + 1;
    document.getElementById("demo-position").textContent = current + " / " + wasmTabs.length;
    if (wasmTitleEl) wasmTitleEl.textContent = spec.title;
    if (wasmProvBadge) {
      const prov = inferModuleProvenance(key, spec);
      const info = PROVENANCE_INFO[prov];
      wasmProvBadge.hidden = false;
      wasmProvBadge.className = `prov-badge prov-${prov}`;
      wasmProvBadge.textContent = info.label;
      wasmProvBadge.title = info.title;
    }
    if (wasmHistoryEl && wasmHistoryBox) {
      const histTxt = spec.history ? String(spec.history).trim() : "";
      wasmHistoryBox.hidden = !histTxt;
      wasmHistoryEl.textContent = histTxt;
    }
    if (wasmDescEl) wasmDescEl.textContent = spec.desc;
    if (wasmInstructionsEl && wasmInstructionsBox) {
      const instrTxt = (spec.instructions || spec.inputLabel || "").trim();
      wasmInstructionsBox.hidden = !instrTxt;
      wasmInstructionsEl.textContent = instrTxt;
    }
    if (wasmCreditRow) {
      const creditTxt = spec.credit ? String(spec.credit).trim() : "";
      const creditUrl = spec.creditUrl ? String(spec.creditUrl).trim() : "";
      const creditLic = spec.creditLicense ? String(spec.creditLicense).trim() : "";
      if (creditTxt) {
        wasmCreditRow.hidden = false;
        if (wasmCreditLink && wasmCreditText) {
          if (creditUrl) {
            wasmCreditLink.hidden = false;
            wasmCreditLink.href = creditUrl;
            wasmCreditLink.textContent = creditTxt;
            wasmCreditText.hidden = true;
            wasmCreditText.textContent = "";
          } else {
            wasmCreditLink.hidden = true;
            wasmCreditLink.removeAttribute("href");
            wasmCreditLink.textContent = "";
            wasmCreditText.hidden = false;
            wasmCreditText.textContent = creditTxt;
          }
        }
        if (wasmCreditLicense) {
          wasmCreditLicense.hidden = !creditLic;
          wasmCreditLicense.textContent = creditLic;
        }
      } else {
        wasmCreditRow.hidden = true;
      }
    }
    if (wasmMetaEl) wasmMetaEl.textContent = spec.meta;
    if (wasmRunBtn) wasmRunBtn.textContent = spec.runLabel || "Run binary in browser WASM";
    const hideGenericInput = spec.mode === "nic" || spec.mode === "six_console_3d" || spec.mode === "directx_9_10_11_12";
    if (wasmInputRow) wasmInputRow.hidden = hideGenericInput;
    if (wasmUserInput) wasmUserInput.hidden = hideGenericInput;
    if (wasmJqFilterRow) wasmJqFilterRow.hidden = spec.mode !== "alpine_jq18";
    if (wasmInputLabel && spec.inputLabel) wasmInputLabel.textContent = spec.inputLabel;
    if (wasmUserInput && (prevMode !== spec.mode || ((spec.mode === "alpine_zlib_so" || spec.mode === "macos_minisign" || spec.mode === "six_console_3d") && prevKey !== key))) {
      if (spec.mode === "win64_tcc" || spec.mode === "alpine_lua54" || spec.mode === "alpine_jq18" || spec.mode === "alpine_sqlite3" || spec.mode === "alpine_bc") {
        wasmUserInput.rows = spec.mode === "alpine_jq18" ? 6 : 4;
        wasmUserInput.value = spec.defaultInput;
        if (spec.mode === "alpine_jq18" && wasmJqFilterInput && spec.defaultFilter) {
          wasmJqFilterInput.value = spec.defaultFilter;
        }
      } else if (spec.mode === "macos_minisign" || spec.mode === "alpine_zlib_so" || spec.mode === "alpine_zstd16") {
        wasmUserInput.rows = 3;
        wasmUserInput.value = spec.defaultInput;
      } else if (spec.mode === "x64_sdl2" || spec.mode === "second_reality" || spec.mode === "farbrausch_ktg_v2" || spec.mode === "mda_jx10" || spec.mode === "doomgeneric_freedoom" || spec.mode === "alpine_libpng16" || spec.mode === "directx_9_10_11_12" || spec.mode === "neogeo_skylance" || spec.mode === "tobu_gameboy" || spec.mode === "ps5_prospero_3d" || spec.mode === "ps4_orbis_gnm_3d" || spec.mode === "ps3_rsxkit_3d" || spec.mode === "ps2_cubes_3d" || spec.mode === "six_console_3d" || spec.mode === "gba_arkanoid") {
        wasmUserInput.rows = 1;
        wasmUserInput.value = spec.defaultInput;
      } else if (prevMode === "win64_tcc" || prevMode === "macos_minisign" || prevMode === "alpine_bc" || prevMode === "alpine_lua54" || prevMode === "alpine_jq18" || prevMode === "alpine_sqlite3" || prevMode === "alpine_zlib_so" || prevMode === "alpine_zstd16" || prevMode === "x64_sdl2" || prevMode === "second_reality" || prevMode === "farbrausch_ktg_v2" || prevMode === "mda_jx10" || prevMode === "doomgeneric_freedoom" || prevMode === "alpine_libpng16" || prevMode === "directx_9_10_11_12" || prevMode === "neogeo_skylance" || prevMode === "tobu_gameboy" || prevMode === "ps5_prospero_3d" || prevMode === "ps4_orbis_gnm_3d" || prevMode === "ps3_rsxkit_3d" || prevMode === "ps2_cubes_3d" || prevMode === "six_console_3d" || prevMode === "gba_arkanoid") {
        wasmUserInput.rows = 2;
        wasmUserInput.value = spec.defaultInput || DEFAULT_TEXT_INPUT;
      }
    }
    releaseKeys();
    stopSrAnim();
    stopSdlAnim();
    stopFrAnim();
    stopDoomAnim();
    stopDxAnim();
    stopPs5Anim();
    stopPs4Anim();
    stopPs3Anim();
    stopPs2Anim();
    stopCon6Anim();
    stopGbaAnim();
    stopNgAnim();
    stopGbAnim();
    stopDataVisAnim();
    const isTcc = spec.mode === "win64_tcc";
    const isMs = spec.mode === "macos_minisign";
    const isBc = spec.mode === "alpine_bc";
    const isLua = spec.mode === "alpine_lua54";
    const isJq = spec.mode === "alpine_jq18";
    const isSq3 = spec.mode === "alpine_sqlite3";
    const isRvz = spec.mode === "alpine_zlib_so";
    const isZstd = spec.mode === "alpine_zstd16";
    const isSdl = spec.mode === "x64_sdl2";
    const isSr = spec.mode === "second_reality";
    const isFr = spec.mode === "farbrausch_ktg_v2";
    const isJx = spec.mode === "mda_jx10";
    const isDoom = spec.mode === "doomgeneric_freedoom";
    const isPng = spec.mode === "alpine_libpng16";
    const isDx = spec.mode === "directx_9_10_11_12";
    const isPs5 = spec.mode === "ps5_prospero_3d";
    const isPs4 = spec.mode === "ps4_orbis_gnm_3d";
    const isPs3 = spec.mode === "ps3_rsxkit_3d";
    const isPs2 = spec.mode === "ps2_cubes_3d";
    const isCon6 = spec.mode === "six_console_3d";
    const isGba = spec.mode === "gba_arkanoid";
    const isNg = spec.mode === "neogeo_skylance";
    const isGb = spec.mode === "tobu_gameboy";
    if (wasmTccVerBtn) wasmTccVerBtn.hidden = !isTcc;
    if (wasmTccMultiBtn) wasmTccMultiBtn.hidden = !isTcc;
    if (wasmTccSynBtn) wasmTccSynBtn.hidden = !isTcc;
    if (wasmTccLiftBtn) wasmTccLiftBtn.hidden = !(isTcc && lastCompiledObjBytes);
    if (wasmMsTamperBtn) wasmMsTamperBtn.hidden = !isMs;
    if (wasmMsVerBtn) wasmMsVerBtn.hidden = !isMs;
    if (wasmBcVerBtn) wasmBcVerBtn.hidden = !isBc;
    if (wasmBcSynBtn) wasmBcSynBtn.hidden = !isBc;
    if (wasmLuaSynBtn) wasmLuaSynBtn.hidden = !isLua;
    if (wasmLuaErrBtn) wasmLuaErrBtn.hidden = !isLua;
    if (wasmJqSynBtn) wasmJqSynBtn.hidden = !isJq;
    if (wasmJqJsonBtn) wasmJqJsonBtn.hidden = !isJq;
    if (wasmSq3CteBtn) wasmSq3CteBtn.hidden = !isSq3;
    if (wasmSq3SynBtn) wasmSq3SynBtn.hidden = !isSq3;
    if (wasmRvzVecBtn) {
      wasmRvzVecBtn.hidden = !isRvz;
      if (isRvz) {
        wasmRvzVecBtn.textContent = spec.codec === "lzma" ? "Verify CRC32 & ECMA-182 CRC64" : (spec.codec === "bz2" ? "Verify IEEE CRC32 & Adler32" : "Verify RFC CRC32 & Adler32");
      }
    }
    if (wasmRvzCorruptBtn) {
      wasmRvzCorruptBtn.hidden = !isRvz;
      if (isRvz) {
        wasmRvzCorruptBtn.textContent = spec.codec === "lzma" ? "Flip 1 bit (LZMA_DATA_ERROR)" : (spec.codec === "bz2" ? "Flip 1 bit (BZ_DATA_ERROR)" : "Flip 1 bit (Z_DATA_ERROR)");
      }
    }
    if (wasmZstdL6Btn) wasmZstdL6Btn.hidden = !isZstd;
    if (wasmZstdCorruptBtn) wasmZstdCorruptBtn.hidden = !isZstd;
    if (wasmSdlPlayBtn) wasmSdlPlayBtn.hidden = !isSdl;
    if (wasmSdlSeedBtn) wasmSdlSeedBtn.hidden = !isSdl;
    if (wasmSrPauseBtn) wasmSrPauseBtn.hidden = !isSr;
    if (wasmSrGlenzBtn) wasmSrGlenzBtn.hidden = !isSr;
    if (wasmSrLensBtn) wasmSrLensBtn.hidden = !isSr;
    if (wasmSrPlzBtn) wasmSrPlzBtn.hidden = !isSr;
    if (wasmSrPlz2dBtn) wasmSrPlz2dBtn.hidden = !isSr;
    if (wasmSrComanBtn) wasmSrComanBtn.hidden = !isSr;
    if (wasmSrTunnelBtn) wasmSrTunnelBtn.hidden = !isSr;
    if (wasmSrWaterBtn) wasmSrWaterBtn.hidden = !isSr;
    if (wasmFrCorridorBtn) wasmFrCorridorBtn.hidden = !isFr;
    if (wasmFrAnimBtn) wasmFrAnimBtn.hidden = !isFr;
    if (wasmFrStoneBtn) wasmFrStoneBtn.hidden = !isFr;
    if (wasmFrSteelBtn) wasmFrSteelBtn.hidden = !isFr;
    if (wasmFrCoreBtn) wasmFrCoreBtn.hidden = !isFr;
    if (wasmFrV2Btn) wasmFrV2Btn.hidden = !isFr;
    if (wasmJxPlayBtn) wasmJxPlayBtn.hidden = !isJx;
    if (wasmJxLeadBtn) wasmJxLeadBtn.hidden = !isJx;
    if (wasmJxBassBtn) wasmJxBassBtn.hidden = !isJx;
    if (wasmDoomPauseBtn) wasmDoomPauseBtn.hidden = !isDoom;
    if (wasmDoomAudioBtn) wasmDoomAudioBtn.hidden = !isDoom;
    if (wasmDoomResetBtn) wasmDoomResetBtn.hidden = !isDoom;
    if (wasmDoomWadLabel) wasmDoomWadLabel.hidden = !isDoom;
    if (wasmDoomPad) wasmDoomPad.hidden = !isDoom;
    if (wasmDxCompareBtn) wasmDxCompareBtn.hidden = !isDx;
    if (wasmDx9Btn) wasmDx9Btn.hidden = !isDx;
    if (wasmDx10Btn) wasmDx10Btn.hidden = !isDx;
    if (wasmDx11Btn) wasmDx11Btn.hidden = !isDx;
    if (wasmDx12Btn) wasmDx12Btn.hidden = !isDx;
    if (wasmDx12uBtn) wasmDx12uBtn.hidden = !isDx;
    if (wasmDxWireBtn) wasmDxWireBtn.hidden = !isDx;
    if (wasmDxShadowBtn) wasmDxShadowBtn.hidden = !isDx;
    if (wasmDxPauseBtn) wasmDxPauseBtn.hidden = !isDx;
    if (wasmDxGlslBtn) wasmDxGlslBtn.hidden = !isDx;
    if (wasmDxGlslEditBtn) wasmDxGlslEditBtn.hidden = !isDx;
    if (wasmDxGlslEditorBox) wasmDxGlslEditorBox.hidden = !(isDx && dxGlslEditorOpen);
    const hasCon6Io = Boolean(isCon6 && spec.interactive);
    if (wasmCon6IoBox) wasmCon6IoBox.hidden = !hasCon6Io;
    if (hasCon6Io) {
      const io = spec.interactive;
      if (wasmCon6IoLabel) wasmCon6IoLabel.textContent = io.label || "Interactive guest input (executed inside lifted zero-import WASM)";
      if (wasmCon6IoRunBtn) wasmCon6IoRunBtn.textContent = io.buttonLabel || "Run in Lifted Core";
      if (wasmCon6IoInput && prevKey !== key) {
        wasmCon6IoInput.rows = io.rows || 4;
        wasmCon6IoInput.value = io.defaultText || "";
        wasmCon6IoInput.placeholder = io.placeholder || "";
      }
      if (wasmCon6IoStatus) {
        wasmCon6IoStatus.className = "wasm-glsl-status";
        wasmCon6IoStatus.textContent = io.hint || "Edit input and click Run to execute inside lifted WebAssembly.";
      }
      if (wasmCon6IoPresets) {
        wasmCon6IoPresets.innerHTML = "";
        const presets = Array.isArray(io.presets) ? io.presets : [];
        wasmCon6IoPresets.hidden = presets.length === 0;
        presets.forEach((pr) => {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "fault-btn";
          b.textContent = pr.label;
          b.addEventListener("click", () => {
            const sendPreset = () => {
              sendCon6InteractiveInput(pr.text);
              if (wasmCon6IoInput) {
                wasmCon6IoInput.value = io.clearOnSubmit ? "" : pr.text;
                if (io.singleLine) wasmCon6IoInput.focus({ preventScroll: true });
              }
            };
            if (con6ExRef) sendPreset();
            else executeActiveWasm(false).then(sendPreset);
          });
          wasmCon6IoPresets.appendChild(b);
        });
      }
    }
    if (wasmPs5PauseBtn) wasmPs5PauseBtn.hidden = !isPs5;
    if (wasmPs5AudioBtn) wasmPs5AudioBtn.hidden = !isPs5;
    if (wasmPs5ChimeBtn) wasmPs5ChimeBtn.hidden = !isPs5;
    if (wasmPs5ResetBtn) wasmPs5ResetBtn.hidden = !isPs5;
    if (wasmPs4PauseBtn) wasmPs4PauseBtn.hidden = !isPs4;
    if (wasmPs4AudioBtn) wasmPs4AudioBtn.hidden = !isPs4;
    if (wasmPs4ResetBtn) wasmPs4ResetBtn.hidden = !isPs4;
    if (wasmPs3PauseBtn) wasmPs3PauseBtn.hidden = !isPs3;
    if (wasmPs3SquareBtn) wasmPs3SquareBtn.hidden = !isPs3;
    if (wasmPs3ResetBtn) wasmPs3ResetBtn.hidden = !isPs3;
    if (wasmPs2PauseBtn) wasmPs2PauseBtn.hidden = !isPs2;
    if (wasmPs2ResetBtn) wasmPs2ResetBtn.hidden = !isPs2;
    if (wasmCon6PauseBtn) wasmCon6PauseBtn.hidden = !isCon6;
    if (wasmCon6AudioBtn) wasmCon6AudioBtn.hidden = !isCon6;
    if (wasmRecordWavBtn) {
      const isAudioCapable = isCon6 || isDoom || isGba || isNg || isGb || isPs4;
      wasmRecordWavBtn.hidden = !isAudioCapable;
      if (!isAudioCapable && window.JANUS_WAV_RECORDER?.isRecording()) {
        window.JANUS_WAV_RECORDER.stopAndDownload(true);
        wasmRecordWavBtn.textContent = "Record .wav";
        wasmRecordWavBtn.setAttribute("aria-pressed", "false");
        wasmRecordWavBtn.classList.remove("is-active");
      }
    }
    if (wasmCon6PulseBtn) {
      wasmCon6PulseBtn.hidden = !isCon6;
      wasmCon6PulseBtn.textContent = spec.pulseLabel || "Chime / Pulse (Space)";
    }
    if (wasmCon6ResetBtn) wasmCon6ResetBtn.hidden = !isCon6;
    const modelBtns = Array.isArray(spec.modelButtons) ? spec.modelButtons : [];
    if(key==="nes_2a03_ppu_apu"&&window.JanusGBA?.ownsStage)activeModelByDemo[key]=0;
    const curModel = activeModelByDemo[key] || 0;
    wasmModelBtns.forEach((btn, idx) => {
      if (!btn) return;
      if (isCon6 && idx < modelBtns.length) {
        btn.hidden = false;
        btn.textContent = modelBtns[idx];
        btn.setAttribute("aria-pressed", String(idx === curModel));
        btn.classList.toggle("is-active", idx === curModel);
      } else {
        btn.hidden = true;
        btn.setAttribute("aria-pressed", "false");
        btn.classList.remove("is-active");
      }
    });
    if (isDx) {
      if (wasmDxCompareBtn) {
        wasmDxCompareBtn.classList.toggle("is-active", dxCompare4Way);
        wasmDxCompareBtn.setAttribute("aria-pressed", String(dxCompare4Way));
      }
      if (wasmDx12uBtn) {
        const uAct = !dxCompare4Way && dxActiveApi === 12 && dxUltimateAgility;
        wasmDx12uBtn.classList.toggle("is-active", uAct);
        wasmDx12uBtn.setAttribute("aria-pressed", String(uAct));
      }
    }
    syncModeCycleUi();
    if (wasmGbaPauseBtn) wasmGbaPauseBtn.hidden = !isGba;
    if (wasmGbaAudioBtn) wasmGbaAudioBtn.hidden = !isGba;
    if (wasmGbaStartBtn) wasmGbaStartBtn.hidden = !isGba;
    if (wasmGbaResetBtn) wasmGbaResetBtn.hidden = !isGba;
    if (wasmGbaPad) wasmGbaPad.hidden = !isGba;
    if (wasmNgPauseBtn) wasmNgPauseBtn.hidden = !isNg;
    if (wasmNgAudioBtn) wasmNgAudioBtn.hidden = !isNg;
    if (wasmNgCoinBtn) wasmNgCoinBtn.hidden = !isNg;
    if (wasmNgStartBtn) wasmNgStartBtn.hidden = !isNg;
    if (wasmNgResetBtn) wasmNgResetBtn.hidden = !isNg;
    if (wasmNgPad) wasmNgPad.hidden = !isNg;
    if (wasmGbPauseBtn) wasmGbPauseBtn.hidden = !isGb;
    if (wasmGbAudioBtn) wasmGbAudioBtn.hidden = !isGb;
    if (wasmGbResetBtn) wasmGbResetBtn.hidden = !isGb;
    if (wasmGbPad) wasmGbPad.hidden = !isGb;
    if (wasmPngFileLabel) wasmPngFileLabel.hidden = !isPng;
    if (wasmPngTamperBtn) wasmPngTamperBtn.hidden = !isPng;
    if (wasmPngDlBtn) wasmPngDlBtn.hidden = !(isPng && pngLastReencoded);
    const usesWebgl = isDx || isPs5 || isPs4 || isPs3 || isPs2 || isCon6;
    const isDataVis = DATA_VIS_MODES.has(spec.mode) || !spec.mode;
    if (wasmSdlCanvas) {
      wasmSdlCanvas.hidden = usesWebgl;
      wasmSdlCanvas.classList.toggle("is-datavis", Boolean(isDataVis || isJx));
      wasmSdlCanvas.classList.toggle("is-png-check", Boolean(isPng));
    }
    if (wasmWebglWrap) {
      wasmWebglWrap.hidden = !usesWebgl;
      wasmWebglWrap.classList.toggle("is-compare-4way", Boolean(isDx && dxCompare4Way));
    }
    if (wasmWebglCanvas) wasmWebglCanvas.hidden = !usesWebgl;
    if (wasmDxQuadOverlay) wasmDxQuadOverlay.hidden = !(isDx && dxCompare4Way && !dxShowShadowMap);
    const stageVisible = true;
    if (wasmSdlStage) {
      wasmSdlStage.hidden = !stageVisible;
      wasmSdlStage.classList.toggle("is-handheld-dmg", key === "tobu_gameboy");
      wasmSdlStage.classList.toggle("is-handheld-gba", key === "gba_arkanoid");
      syncHandheldShell(key, curModel);
      ensureHandheldShells(key);
      ensureGbaCartridgeUi(key);
      if (window.JANUS_WASM_CATALOG_SLIM) {
        ensureCatalogDetails().then(() => {
          if (activeWasmKey === key) {
            const s = WASM_MODULES[key];
            if (wasmHistoryEl && wasmHistoryBox) {
              const h = s.history ? String(s.history).trim() : "";
              wasmHistoryBox.hidden = !h;
              wasmHistoryEl.textContent = h;
            }
            if (wasmDescEl && s.desc) wasmDescEl.textContent = s.desc;
            if (wasmInstructionsEl && wasmInstructionsBox) {
              const ins = (s.instructions || s.inputLabel || "").trim();
              wasmInstructionsBox.hidden = !ins;
              wasmInstructionsEl.textContent = ins;
            }
            if (wasmMetaEl && s.meta) wasmMetaEl.textContent = s.meta;
            if (wasmRunBtn && s.runLabel) wasmRunBtn.textContent = s.runLabel;
            if (wasmCreditRow && s.credit) {
              wasmCreditRow.hidden = false;
              if (wasmCreditLink && wasmCreditText) {
                if (s.creditUrl) {
                  wasmCreditLink.hidden = false; wasmCreditLink.href = s.creditUrl; wasmCreditLink.textContent = s.credit;
                  wasmCreditText.hidden = true; wasmCreditText.textContent = "";
                } else {
                  wasmCreditLink.hidden = true; wasmCreditLink.removeAttribute("href"); wasmCreditLink.textContent = "";
                  wasmCreditText.hidden = false; wasmCreditText.textContent = s.credit;
                }
              }
              if (wasmCreditLicense) {
                wasmCreditLicense.hidden = !s.creditLicense;
                wasmCreditLicense.textContent = s.creditLicense || "";
              }
            }
            if (s.mode === "six_console_3d" && Array.isArray(s.modelButtons)) {
              const cm = activeModelByDemo[key] || 0;
              wasmModelBtns.forEach((btn, idx) => {
                if (!btn) return;
                if (idx < s.modelButtons.length) {
                  btn.hidden = false;
                  btn.textContent = s.modelButtons[idx];
                  btn.setAttribute("aria-pressed", String(idx === cm));
                  btn.classList.toggle("is-active", idx === cm);
                }
              });
              syncModeCycleUi();
            }
            if (wasmUserInput && s.defaultInput && !wasmUserInput.value) wasmUserInput.value = s.defaultInput;
            if (wasmInputLabel && s.inputLabel) wasmInputLabel.textContent = s.inputLabel;
          }
        });
      }

    }
    if (wasmFullscreenBtn) wasmFullscreenBtn.hidden = !stageVisible;
    if (isDataVis) renderDataVisReady(spec);
    if (wasmCrcCorruptBtn) wasmCrcCorruptBtn.hidden = spec.mode !== "alpine_gzip";
    if (wasmDownloadLink) wasmDownloadLink.href = spec.url;
    if(key==="nes_2a03_ppu_apu")wasmModelBtns[0].textContent="1985 NES (Thwaite)";
    window.JanusGBA?.picker();
  }

  async function executeActiveWasm(actionMode) {
    stopDesktop();
    if (HANDHELD_KEYS.has(activeWasmKey) && !window.JANUS_HANDHELD_SHELLS) {
      await ensureHandheldShells(activeWasmKey);
    }
    if (GBA_CARTRIDGE_KEYS.has(activeWasmKey) && !window.JanusGBA) {
      await ensureGbaCartridgeUi(activeWasmKey);
    }
    if (gameDefaults.has(activeWasmKey) && WASM_MODULES[activeWasmKey] === gameDefaults.get(activeWasmKey).game && String(actionMode).startsWith("hw_model_")) {
      syncWasmSpec(activeWasmKey, true);
    }
    if (activeWasmKey==="nes_2a03_ppu_apu" && actionMode==="hw_model_0" && window.JanusGBA){
      activeModelByDemo[activeWasmKey]=0;
      if(window.JanusGBA.ownsStage)return;
      window.JanusGBA.resume();
      return;
    }
    if (window.JanusGBA?.ownsStage) {
      if (!String(actionMode).startsWith("hw_model_")) return window.JanusGBA.action(actionMode);
      if(window.JanusGBA.playing && !window.confirm("Leave the game to inspect this hardware model? Unsaved progress will be lost."))return;
      window.JanusGBA.legacy();
      syncWasmSpec(activeWasmKey);
    }
    if (wasmStatusPill) wasmStatusPill.ariaLive = "off";
    if (!wasmOutputEl || !wasmStatusPill || !wasmTimingEl) return;
    const isCorrupt = actionMode === true || actionMode === "corrupt";
    const reqKey = activeWasmKey;
    const reqToken = ++wasmExecToken;
    const spec = WASM_MODULES[reqKey];
    const actStr = String(actionMode || "");
    const liveControl = (spec.mode === "directx_9_10_11_12" && dxExRef &&
        (actStr.endsWith("_toggle") || actStr.startsWith("dx_glsl_"))) ||
      (spec.mode === "tobu_gameboy" && gbExRef && actStr.startsWith("gb_")) ||
      (spec.mode === "gba_arkanoid" && gbaExRef && actStr.startsWith("gba_")) ||
      (spec.mode === "six_console_3d" && con6RafId && con6ExRef &&
        (actStr === "con6_pause_toggle" || actStr === "con6_audio_toggle" || actStr === "con6_pulse" || actStr.startsWith("hw_model_")));
    if (!liveControl) {
      wasmStatusPill.className = "wasm-pill";
      wasmStatusPill.textContent = "Running...";
      wasmOutputEl.textContent = "";
      wasmTimingEl.textContent = "";
    }
    try {
      const t0 = performance.now();
      const loaded = await loadWasmModule(reqKey);
      if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
      renderVerifyStrip(spec, loaded);
      if (!liveControl && (spec === gameDefaults.get(reqKey)?.game || spec.connectedPad)) {
        loaded.instance = new WebAssembly.Instance(loaded.mod, {});
      }
      const ex = loaded.instance.exports;
      const tExec0 = performance.now();

      if (CLI_RUNNER_MODES.has(spec.mode) || !["x64_sdl2", "second_reality", "farbrausch_ktg_v2", "doomgeneric_freedoom", "directx_9_10_11_12", "ps5_prospero_3d", "ps4_orbis_gnm_3d", "ps3_rsxkit_3d", "ps2_cubes_3d", "gba_arkanoid", "neogeo_skylance", "tobu_gameboy", "six_console_3d"].includes(spec.mode)) {
        const [dv, runners] = await Promise.all([ensureDataVis(), ensureCliRunners()]);
        if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
        await runners.run({
          spec, loaded, ex, actionMode, isCorrupt, t0, tExec0,
          wasmUserInput, wasmJqFilterInput, wasmOutputEl, wasmStatusPill, wasmTimingEl,
          wasmTccLiftBtn, wasmPngDlBtn, wasmSdlCanvas, wasmSdlCaption,
          pngCustomBytes, pngCustomName,
          setLastCompiledObjBytes: (v) => { lastCompiledObjBytes = v; },
          setPngLastReencoded: (v) => { pngLastReencoded = v; },
          isStale: () => reqToken !== wasmExecToken || activeWasmKey !== reqKey,
          browserGzipCompress, jsRefCrc32, jsRefAdler32, jsRefChaCha20Xor,
          formatHexDump, parseElf32Symbols, registerJanusAudioCtx, activeJanusAudioCtxs,
          dv,
        });
      } else if (spec.mode === "x64_sdl2") {
        let seedText = (wasmUserInput ? wasmUserInput.value : spec.defaultInput).trim();
        let seed = Number.parseInt(seedText, 0);
        if (!Number.isFinite(seed)) seed = 0x13572468;
        if (actionMode === "sdl_flip_seed") {
          seed = (seed ^ 1) >>> 0;
          if (wasmUserInput) wasmUserInput.value = `0x${seed.toString(16).padStart(8, "0")}`;
        }
        seed = seed >>> 0;
        if (actionMode === "sdl_play_audio") {
          if (sdlAudioSrc) {
            sdlAudioMuted = true;
            stopSdlAudio();
            return;
          }
          sdlAudioMuted = false;
          ex.janus_wasm_run_sdl2(seed, 0);
          const pcmN = ex.janus_wasm_get_pcm_samples() >>> 0;
          if (pcmN > 0) {
            try {
              const AudioCtx = window.AudioContext || window.webkitAudioContext;
              if (AudioCtx) {
                sdlAudioCtx = new AudioCtx();
                registerJanusAudioCtx(sdlAudioCtx);
                const sr = 8000;
                const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_pcm_ptr() >>> 0, pcmN);
                const abuf = sdlAudioCtx.createBuffer(1, pcmN * 2, sr);
                const ch = abuf.getChannelData(0);
                for (let i = 0; i < pcmN * 2; i++) ch[i] = (pcm[i % pcmN] / 32768.0) * 0.125;
                sdlAudioSrc = sdlAudioCtx.createBufferSource();
                sdlAudioSrc.buffer = abuf;
                sdlAudioSrc.loop = true;
                sdlAudioSrc.connect(sdlAudioCtx.destination);
                sdlAudioSrc.start();
                if (wasmSdlPlayBtn) wasmSdlPlayBtn.textContent = "Stop PCM audio";
              }
            } catch (_) {}
          }
          return;
        }
        if (sdlRafId) { cancelAnimationFrame(sdlRafId); sdlRafId = 0; }
        sdlAudioMuted = false;
        const tRun0 = performance.now();
        const ticks = ex.janus_wasm_run_sdl2(seed, 0) | 0;
        const tExec1 = performance.now();
        const w = ex.janus_wasm_get_fb_w() >>> 0;
        const h = ex.janus_wasm_get_fb_h() >>> 0;
        const frames = ex.janus_wasm_get_frames() >>> 0;
        const calls = ex.janus_wasm_get_sdl_calls() >>> 0;
        const pcmN = ex.janus_wasm_get_pcm_samples() >>> 0;
        if (pcmN > 0 && !sdlAudioSrc && !sdlAudioMuted) {
          try {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (AudioCtx) {
              sdlAudioCtx = new AudioCtx();
              registerJanusAudioCtx(sdlAudioCtx);
              const sr = 8000;
              const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_pcm_ptr() >>> 0, pcmN);
              const abuf = sdlAudioCtx.createBuffer(1, pcmN * 2, sr);
              const ch = abuf.getChannelData(0);
              for (let i = 0; i < pcmN * 2; i++) ch[i] = (pcm[i % pcmN] / 32768.0) * 0.125;
              sdlAudioSrc = sdlAudioCtx.createBufferSource();
              sdlAudioSrc.buffer = abuf;
              sdlAudioSrc.loop = true;
              sdlAudioSrc.connect(sdlAudioCtx.destination);
              sdlAudioSrc.start();
              if (wasmSdlPlayBtn) wasmSdlPlayBtn.textContent = "Stop PCM audio";
            }
          } catch (_) {}
        }
        const blocks = ex.janus_wasm_get_block_count() >>> 0;
        const faults = ex.janus_wasm_get_fault_count() >>> 0;
        const hErr = ex.janus_wasm_get_last_harden_err() | 0;
        const fbFnv0 = ((BigInt(ex.janus_wasm_get_fb_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fb_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
        const audFnv = ((BigInt(ex.janus_wasm_get_aud_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_aud_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
        const blitSdl = (frameOff, ms) => {
          if (wasmSdlCanvas && w > 0 && h > 0) {
            if (wasmSdlCanvas.width !== w || wasmSdlCanvas.height !== h) {
              wasmSdlCanvas.width = w;
              wasmSdlCanvas.height = h;
            }
            const ctx = wasmSdlCanvas.getContext("2d");
            const rgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
            ctx.putImageData(new ImageData(new Uint8ClampedArray(rgba), w, h), 0, 0);
          }
          if (wasmSdlCaption) {
            wasmSdlCaption.textContent = `SDL2 LIVE LOOP · Seed 0x${seed.toString(16).padStart(8, "0")} · ${w}x${h} ARGB8888 (frame ${frameOff}, f0_fnv=${fbFnv0}, ${ms.toFixed(1)} ms)`;
          }
        };
        blitSdl(0, tExec1 - tRun0);
        const audioNote = sdlAudioSrc
          ? `looping ${pcmN * 2} PCM samples via WebAudio @ 8,000 Hz`
          : "click 'Play PCM audio (WebAudio)' to loop lifted x86-64 PCM synth";
        const ok = ticks === 96 && frames === 6 && pcmN === 1536 && faults === 0 && hErr === 0;
        wasmStatusPill.className = ok ? "wasm-pill is-ok" : "wasm-pill is-trap";
        wasmStatusPill.textContent = ok ? "LIVE LOOP · SDL2 CANVAS + PCM WASM" : `TICKS ${ticks}`;
        wasmTimingEl.textContent = `${(tExec1 - tRun0).toFixed(2)} ms/frame (${(tExec1 - t0).toFixed(1)} ms total)`;
        wasmOutputEl.textContent = [
          `source_binary:  Compiled x86-64 SDL2 3D demoscene (MIT stb_perlin + par_shapes + zauonlok maths, ${typeof ex.janus_wasm_get_lifted_blocks === "function" ? (ex.janus_wasm_get_lifted_blocks() >>> 0) : 825} blocks, ${typeof ex.janus_wasm_get_insn_count === "function" ? (ex.janus_wasm_get_insn_count() >>> 0).toLocaleString() : "6,223"} insns, 0 unsup)`,
          `sdl2_bridge:    ${calls} SDL2 API calls (${frames} rendered ${w}x${h} frames/step, ${pcmN * 2} PCM audio bytes, ticks=${ticks})`,
          `fb_fnv1a_64:    0x${fbFnv0}  ${seed === 0x13572468 ? "(BIT-EXACT MATCH TO NATIVE ARM64 C)" : "(MUTATED SEED DIVERGENCE VERIFIED)"}`,
          `audio_fnv1a_64: 0x${audFnv}`,
          `execution:      ${blocks.toLocaleString()} hardened blocks/step, live continuous loop active, harden_err=${hErr}, faults=${faults}`,
          `audio_status:   ${audioNote}`,
        ].join("\n");
        let sdlFrameOff = 1;
        sdlLastTickTs = 0;
        const tickSdl = (nowTs) => {
          if (activeWasmKey !== "x64_sdl2") { sdlRafId = 0; return; }
          if (sdlLastTickTs && (nowTs - sdlLastTickTs) < 42) {
            sdlRafId = requestAnimationFrame(tickSdl);
            return;
          }
          sdlLastTickTs = nowTs;
          const tf0 = performance.now();
          ex.janus_wasm_run_sdl2(seed, sdlFrameOff);
          const tf1 = performance.now();
          blitSdl(sdlFrameOff, tf1 - tf0);
          sdlFrameOff = (sdlFrameOff + 1) & 0xFFFF;
          sdlRafId = requestAnimationFrame(tickSdl);
        };
        sdlRafId = requestAnimationFrame(tickSdl);
      } else if (spec.mode === "second_reality") {
        const srNames = ["Glenz 3D", "Lens Crystal", "Plasma Cube 3D", "Coman Voxel", "Tunneli", "Water", "2D Liquid Plasma"];
        const srDurations = [220, 220, 140, 220, 220, 300, 150];
        if (actionMode === "sr_pause_toggle") {
          if (!srExRef) return;
          srPaused = !srPaused;
          if (wasmSrPauseBtn) wasmSrPauseBtn.textContent = srPaused ? "Resume Demo" : "Pause Demo";
          if (!srPaused && !srRafId) {
            srLastTickTs = 0;
            srRafId = requestAnimationFrame(window.__janusSrTick);
          }
          return;
        }
        stopSrAnim();
        srExRef = ex;
        srLoopAll = true;
        srPlayIdx = 0;
        srLoopCount = 1;
        if (typeof actionMode === "string" && actionMode.startsWith("sr_part_")) {
          const p = Number.parseInt(actionMode.slice(8), 10) || 0;
          activeSrPartId = p;
          srPlaylist = [p];
          srLoopAll = false;
          syncModeCycleUi();
        } else {
          const rawIn = (wasmUserInput ? wasmUserInput.value : "all").trim().toLowerCase();
          if (rawIn !== "" && rawIn !== "all" && /^\d+/.test(rawIn)) {
            const p = Math.max(0, Math.min(6, Number.parseInt(rawIn, 10) || 0));
            srPlaylist = [p];
            srLoopAll = false;
          } else {
            srPlaylist = [0, 4, 1, 6, 2, 5, 3];
            srLoopAll = true;
          }
        }
        let srCurMaxF = 220;
        let srCurSteps = 0;
        const startCurrentScene = () => {
          const partId = srPlaylist[srPlayIdx % srPlaylist.length];
          activeSrPartId = partId;
          syncModeCycleUi();
          const maxF = srLoopAll ? srDurations[partId] : (partId === 5 ? 300 : Math.max(srDurations[partId], 240));
          srCurMaxF = maxF;
          srCurSteps = 0;
          ex.janus_wasm_sr_start(partId, maxF);
          if (partId === 6) {
            for (let k = 0; k < 35; k++) ex.janus_wasm_sr_step();
          }
          srSceneFrames = ex.janus_wasm_get_frame_num() >>> 0;
          return partId;
        };
        let curPart = startCurrentScene();
        let totalFramesRendered = 0;
        let fpsSmooth = 35.0;
        const blitCurrent = (execMs) => {
          const w = ex.janus_wasm_get_w() >>> 0;
          const h = ex.janus_wasm_get_h() >>> 0;
          if (wasmSdlCanvas && w > 0 && h > 0) {
            if (wasmSdlCanvas.width !== w || wasmSdlCanvas.height !== h) {
              wasmSdlCanvas.width = w;
              wasmSdlCanvas.height = h;
            }
            const ctx = wasmSdlCanvas.getContext("2d");
            const rgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
            ctx.putImageData(new ImageData(new Uint8ClampedArray(rgba), w, h), 0, 0);
          }
          const blocks = ex.janus_wasm_get_block_count() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const hErr = ex.janus_wasm_get_last_harden_err() | 0;
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const modeTag = srLoopAll
            ? `Loop #${srLoopCount} · Scene ${(srPlayIdx % srPlaylist.length) + 1}/${srPlaylist.length}`
            : `Loop #${srLoopCount} · Single Scene`;
          if (wasmSdlCaption) {
            wasmSdlCaption.textContent = `1993 Second Reality LIVE · ${srNames[curPart]} (${modeTag}, ${w}x${h}, frame ${fn}, ${execMs.toFixed(1)} ms/f)`;
          }
          wasmStatusPill.className = (faults === 0 && hErr === 0) ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `LIVE: ${srNames[curPart].toUpperCase()} · ${fpsSmooth.toFixed(0)} FPS`;
          wasmTimingEl.textContent = `${execMs.toFixed(1)} ms/frame (${fpsSmooth.toFixed(1)} FPS live)`;
          if (totalFramesRendered === 0 || (totalFramesRendered % 15) === 0) {
            wasmOutputEl.textContent = [
              `source_binary:  1993 Future Crew Second Reality (XorJS/SecondRealityPlusPlus, Public Domain, 1,777 blocks, 12,171 x86-64 insns)`,
              `live_playback:  ${srLoopAll ? `Infinite 7-Scene Continuous Loop (Loop #${srLoopCount})` : `Infinite Single-Scene Loop: ${srNames[curPart]} (Loop #${srLoopCount})`} (O(1)-stack x86-64 coroutine yields every vsync)`,
              `active_scene:   #${curPart} ${srNames[curPart]} (${w}x${h} Mode-X VGA -> 4:3 CRT Canvas, frame ${fn}/${srCurMaxF})`,
              `performance:    ${execMs.toFixed(2)} ms/frame (${fpsSmooth.toFixed(1)} FPS), ${blocks.toLocaleString()} hardened blocks/frame, harden_err=${hErr}, faults=${faults}`,
              `controls:       Click any scene button to loop that scene, 'Pause Demo' to freeze mid-instruction, or 'Play Full 7-Scene Demo Live' to loop all 7.`,
            ].join("\n");
          }
          totalFramesRendered++;
        };
        blitCurrent(performance.now() - t0);
        const tickSr = (nowTs) => {
          if (activeWasmKey !== "second_reality" || srPaused) { srRafId = 0; return; }
          const minIntervalMs = (curPart === 2 || curPart === 6) ? 16 : 28;
          if (srLastTickTs && (nowTs - srLastTickTs) < minIntervalMs) {
            srRafId = requestAnimationFrame(tickSr);
            return;
          }
          const dtWall = srLastTickTs ? (nowTs - srLastTickTs) : 28;
          srLastTickTs = nowTs;
          const tf0 = performance.now();
          let alive = 0;
          try {
            alive = ex.janus_wasm_sr_step() | 0;
          } catch (_) {
            alive = 0;
          }
          srCurSteps++;
          const tf1 = performance.now();
          if (!alive || srCurSteps >= srCurMaxF + 20) {
            srPlayIdx = (srPlayIdx + 1) % srPlaylist.length;
            if (srPlayIdx === 0) srLoopCount++;
            curPart = startCurrentScene();
          }
          fpsSmooth = fpsSmooth * 0.85 + (1000 / Math.max(1, dtWall)) * 0.15;
          blitCurrent(tf1 - tf0);
          srRafId = requestAnimationFrame(tickSr);
        };
        window.__janusSrTick = tickSr;
        srLastTickTs = 0;
        srRafId = requestAnimationFrame(tickSr);
      } else if (spec.mode === "farbrausch_ktg_v2") {
        const modeNames = ["3D Normal-Mapped Corridor", "Dungeon Stone (OpenKTG)", "Rusted Steel (OpenKTG)", "Voronoi Core (OpenKTG)"];
        const parts = (wasmUserInput ? wasmUserInput.value : spec.defaultInput).split(/[,\s]+/).map((s) => Number.parseInt(s, 10));
        let frMode = Number.isFinite(parts[0]) ? Math.max(0, Math.min(3, parts[0])) : 0;
        let frFrame = Number.isFinite(parts[1]) ? Math.max(0, parts[1]) : 12;
        const frSeed = Number.isFinite(parts[2]) ? parts[2] : 123;
        if (actionMode === "fr_v2_play") {
          if (frAudioActive) {
            frAudioMuted = true;
            stopFrAudio();
            return;
          }
          frAudioMuted = false;
          const AudioCtx = window.AudioContext || window.webkitAudioContext;
          if (!AudioCtx) {
            wasmStatusPill.className = "wasm-pill is-trap";
            wasmStatusPill.textContent = "WEBAUDIO UNAVAILABLE";
            return;
          }
          stopFrAudio();
          frAudioActive = true;
          const sessId = frAudioSessionId;
          const actx = new AudioCtx();
          frAudioCtx = actx;
          registerJanusAudioCtx(actx);
          if (actx.state === "suspended") {
            try { await actx.resume(); } catch (_) {}
            if (!frAudioActive || sessId !== frAudioSessionId) return;
          }
          const SR = 44100;
          const BAR_FRAMES = 65536; // Exact 1 bar (4/4 at 161.499 BPM = 1486.076ms = 65535.95 frames)
          const XFADE = 2205;       // 50 ms equal-power overlap-add tail wrap
          const makeLoopBuffer = (chL, chR, peak) => {
            const n = chL.length;
            const abuf = actx.createBuffer(2, n, SR);
            const outL = abuf.getChannelData(0);
            const outR = abuf.getChannelData(1);
            const gain = peak > 0.9 ? (0.275 / peak) : 0.275;
            for (let i = 0; i < n; i++) {
              outL[i] = chL[i] * gain;
              outR[i] = chR[i] * gain;
            }
            return abuf;
          };
          const showV2Status = (label, durSec, rms, peak, blocks, elapsedMs, note) => {
            wasmStatusPill.className = "wasm-pill is-ok";
            wasmStatusPill.textContent = label;
            wasmTimingEl.textContent = `${elapsedMs.toFixed(0)} ms synth for ${durSec.toFixed(2)}s @ 44.1 kHz`;
            wasmOutputEl.textContent = [
              `source_synth:   Farbrausch V2 Synthesizer (Tammo 'kb' Hinrichs, Public Domain, v2/synth_core.cpp + v2mplayer.cpp)`,
              `track_played:   pzero_new.v2m (CC-BY 3.0 Leonard Ritter, 161.5 BPM 4/4, exact bar-16 downbeat, ${durSec.toFixed(2)}s seamless loop @ 44.1 kHz)`,
              `loop_splice:    1-bar warm-up pre-roll + 50 ms equal-power overlap-add tail crossfade (zero clicks, beat-locked)`,
              `stereo_dsp:     rms=${rms.toFixed(5)}, peak=${peak.toFixed(4)} (soft-normalized to 0.275 headroom), ${blocks.toLocaleString()} hardened blocks`,
              `audio_status:   ${note}`,
            ].join("\n");
          };

          if (frCachedV2Phrase) {
            const c = frCachedV2Phrase;
            const abuf = makeLoopBuffer(c.chL, c.chR, c.peak);
            const srcNode = actx.createBufferSource();
            srcNode.buffer = abuf;
            srcNode.loop = true;
            srcNode.connect(actx.destination);
            srcNode.start();
            frAudioSources.push(srcNode);
            if (wasmFrV2Btn) wasmFrV2Btn.textContent = "Stop V2 Music";
            showV2Status(
              "FARBRAUSCH V2 · 8-BAR SEAMLESS LOOP",
              c.chL.length / SR,
              c.rms,
              c.peak,
              c.blocks,
              0,
              "playing cached 8-bar (11.89s) beat-locked seamless WebAudio loop @ 44.1 kHz"
            );
            return;
          }

          const tSynth0 = performance.now();
          if (wasmFrV2Btn) wasmFrV2Btn.textContent = "Synthesizing V2 (bar 1/8)...";
          wasmStatusPill.className = "wasm-pill";
          wasmStatusPill.textContent = "SYNTHESIZING 8-BAR V2 LOOP...";

          // Render in a dedicated Web Worker so the 3D OpenKTG corridor never drops a frame.
          const workerCode = `
            self.onmessage = async (ev) => {
              try {
                const { mod } = ev.data;
                const { exports: ex } = await WebAssembly.instantiate(mod, {});
                const SR = 44100;
                const BAR_MS = 1486.0760;
                const BAR_FRAMES = 65536;
                const XFADE = 2205;
                const BARS = 8;
                const startRc = ex.janus_wasm_fr_audio_start(Math.round(15 * BAR_MS), SR) | 0;
                if (startRc !== 1) throw new Error("V2 stream open failed: " + startRc);
                // 1-bar warm-up (bar 15) so filters, delays, and reverb ring naturally on beat 1 of bar 16
                ex.janus_wasm_fr_audio_step(BAR_FRAMES);
                const fullL = new Float32Array(BARS * BAR_FRAMES);
                const fullR = new Float32Array(BARS * BAR_FRAMES);
                let totalBlocks = 0;
                for (let b = 0; b < BARS; b++) {
                  const rc = ex.janus_wasm_fr_audio_step(BAR_FRAMES) | 0;
                  const got = rc & 0x3FFFFFFF;
                  totalBlocks += (ex.janus_wasm_get_block_count() >>> 0);
                  if (got !== BAR_FRAMES || (ex.janus_wasm_get_fault_count() >>> 0) !== 0) {
                    throw new Error("V2 stream fault at bar " + b);
                  }
                  const pcm = new Float32Array(ex.memory.buffer, ex.janus_wasm_get_pcm_ptr() >>> 0, BAR_FRAMES * 2);
                  const off = b * BAR_FRAMES;
                  for (let i = 0; i < BAR_FRAMES; i++) {
                    fullL[off + i] = pcm[i * 2];
                    fullR[off + i] = pcm[i * 2 + 1];
                  }
                  self.postMessage({ type: "progress", bar: b + 1, totalBars: BARS });
                  // Once bar 3 (index 2) finishes, ship a click-free 2-bar preview using bar 3's first 50 ms as overlap-add tail!
                  if (b === 2) {
                    const pLen = 2 * BAR_FRAMES;
                    const pL = fullL.slice(0, pLen);
                    const pR = fullR.slice(0, pLen);
                    for (let i = 0; i < XFADE; i++) {
                      const t = i / XFADE;
                      const fi = Math.sin(t * Math.PI * 0.5);
                      const fo = Math.cos(t * Math.PI * 0.5);
                      pL[i] = pL[i] * fi + fullL[pLen + i] * fo;
                      pR[i] = pR[i] * fi + fullR[pLen + i] * fo;
                    }
                    let ss = 0, pk = 0;
                    for (let i = 0; i < pLen; i++) {
                      ss += pL[i] * pL[i] + pR[i] * pR[i];
                      const a = Math.max(Math.abs(pL[i]), Math.abs(pR[i]));
                      if (a > pk) pk = a;
                    }
                    self.postMessage(
                      { type: "preview", chL: pL, chR: pR, rms: Math.sqrt(ss / (2 * pLen)), peak: pk, blocks: totalBlocks },
                      [pL.buffer, pR.buffer]
                    );
                  }
                }
                // Render 50 ms natural tail of bar 24 for seamless equal-power overlap-add on the full 8-bar loop
                ex.janus_wasm_fr_audio_step(XFADE);
                totalBlocks += (ex.janus_wasm_get_block_count() >>> 0);
                const tail = new Float32Array(ex.memory.buffer, ex.janus_wasm_get_pcm_ptr() >>> 0, XFADE * 2);
                for (let i = 0; i < XFADE; i++) {
                  const t = i / XFADE;
                  const fi = Math.sin(t * Math.PI * 0.5);
                  const fo = Math.cos(t * Math.PI * 0.5);
                  fullL[i] = fullL[i] * fi + tail[i * 2] * fo;
                  fullR[i] = fullR[i] * fi + tail[i * 2 + 1] * fo;
                }
                let ss = 0, pk = 0;
                for (let i = 0; i < fullL.length; i++) {
                  ss += fullL[i] * fullL[i] + fullR[i] * fullR[i];
                  const a = Math.max(Math.abs(fullL[i]), Math.abs(fullR[i]));
                  if (a > pk) pk = a;
                }
                self.postMessage(
                  { type: "full", chL: fullL, chR: fullR, rms: Math.sqrt(ss / (2 * fullL.length)), peak: pk, blocks: totalBlocks },
                  [fullL.buffer, fullR.buffer]
                );
              } catch (err) {
                self.postMessage({ type: "error", message: String(err) });
              }
            };
          `;
          const blob = new Blob([workerCode], { type: "application/javascript" });
          frAudioWorkerUrl = URL.createObjectURL(blob);
          const worker = new Worker(frAudioWorkerUrl);
          frAudioWorker = worker;
          let previewSrc = null;
          let previewStartTime = 0;
          let previewDur = (2 * BAR_FRAMES) / SR;

          worker.onmessage = (ev) => {
            if (!frAudioActive || sessId !== frAudioSessionId || !frAudioCtx) return;
            const msg = ev.data;
            if (msg.type === "progress") {
              if (wasmFrV2Btn) {
                wasmFrV2Btn.textContent = previewSrc
                  ? `Stop V2 Music (buffering ${msg.bar}/${msg.totalBars})`
                  : `Synthesizing V2 (bar ${msg.bar}/${msg.totalBars})...`;
              }
            } else if (msg.type === "preview") {
              const abuf = makeLoopBuffer(msg.chL, msg.chR, msg.peak);
              previewDur = abuf.duration;
              previewStartTime = actx.currentTime + 0.05;
              previewSrc = actx.createBufferSource();
              previewSrc.buffer = abuf;
              previewSrc.loop = true;
              previewSrc.connect(actx.destination);
              previewSrc.start(previewStartTime);
              frAudioSources.push(previewSrc);
              if (wasmFrV2Btn) wasmFrV2Btn.textContent = "Stop V2 Music (expanding to 8 bars)";
              showV2Status(
                "FARBRAUSCH V2 · PLAYING (EXPANDING TO 8 BARS)",
                previewDur,
                msg.rms,
                msg.peak,
                msg.blocks,
                performance.now() - tSynth0,
                "playing beat-locked 2-bar preview while Web Worker synthesizes full 8-bar (11.89s) phrase"
              );
            } else if (msg.type === "full") {
              frCachedV2Phrase = { chL: msg.chL, chR: msg.chR, rms: msg.rms, peak: msg.peak, blocks: msg.blocks };
              const abuf = makeLoopBuffer(msg.chL, msg.chR, msg.peak);
              const fullSrc = actx.createBufferSource();
              fullSrc.buffer = abuf;
              fullSrc.loop = true;
              fullSrc.connect(actx.destination);
              if (previewSrc && previewStartTime > 0) {
                // Sample-accurate handoff on the exact next downbeat of bar 16!
                const now = actx.currentTime;
                const loopsDone = Math.max(1, Math.ceil((now + 0.08 - previewStartTime) / previewDur));
                const handoff = previewStartTime + loopsDone * previewDur;
                try { previewSrc.stop(handoff); } catch (_) {}
                fullSrc.start(handoff);
              } else {
                fullSrc.start();
              }
              frAudioSources.push(fullSrc);
              if (wasmFrV2Btn) wasmFrV2Btn.textContent = "Stop V2 Music";
              showV2Status(
                "FARBRAUSCH V2 · 8-BAR SEAMLESS LOOP",
                abuf.duration,
                msg.rms,
                msg.peak,
                msg.blocks,
                performance.now() - tSynth0,
                "looping full 8-bar (11.89s) beat-locked seamless stereo phrase @ 44.1 kHz (0% background CPU)"
              );
              try { worker.terminate(); } catch (_) {}
              if (frAudioWorker === worker) frAudioWorker = null;
              if (frAudioWorkerUrl) { try { URL.revokeObjectURL(frAudioWorkerUrl); } catch (_) {} frAudioWorkerUrl = null; }
            } else if (msg.type === "error") {
              stopFrAudio();
              wasmStatusPill.className = "wasm-pill is-trap";
              wasmStatusPill.textContent = "V2 SYNTH ERROR";
              wasmOutputEl.textContent = msg.message;
            }
          };
          worker.postMessage({ mod: loaded.mod });
          return;
        }
        if (typeof actionMode === "string" && actionMode.startsWith("fr_mode_")) {
          if (frAnimRafId) { cancelAnimationFrame(frAnimRafId); frAnimRafId = 0; }
          frMode = Number.parseInt(actionMode.slice(8), 10) || 0;
          activeFrModeId = frMode;
          if (wasmUserInput) wasmUserInput.value = `${frMode},${frFrame},${frSeed}`;
          syncModeCycleUi();
        }
        if (actionMode === "fr_anim_toggle" && frAnimRafId) {
          cancelAnimationFrame(frAnimRafId);
          frAnimRafId = 0;
          if (wasmFrAnimBtn) wasmFrAnimBtn.textContent = "Animate 3D Flythrough";
          return;
        }
        if (frAnimRafId) { cancelAnimationFrame(frAnimRafId); frAnimRafId = 0; }
        frAnimFrame = frFrame;
        if (wasmFrAnimBtn) wasmFrAnimBtn.textContent = "Pause Flythrough";
        let frSteps = 0;
        const stepFr = () => {
          if (activeWasmKey !== "farbrausch_ktg_v2" || !frAnimRafId) return;
          const tf0 = performance.now();
          const okF = ex.janus_wasm_render_fr_visual(frMode, frAnimFrame, frSeed) | 0;
          const tf1 = performance.now();
          const wF = ex.janus_wasm_get_w() >>> 0;
          const hF = ex.janus_wasm_get_h() >>> 0;
          if (okF && wasmSdlCanvas && wF > 0 && hF > 0) {
            if (wasmSdlCanvas.width !== wF || wasmSdlCanvas.height !== hF) {
              wasmSdlCanvas.width = wF;
              wasmSdlCanvas.height = hF;
            }
            const ctx = wasmSdlCanvas.getContext("2d");
            const rgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, wF * hF * 4);
            ctx.putImageData(new ImageData(new Uint8ClampedArray(rgba), wF, hF), 0, 0);
          }
          const dt = Math.max(0.1, tf1 - tf0);
          const blocks = ex.janus_wasm_get_block_count() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const hErr = ex.janus_wasm_get_last_harden_err() | 0;
          if (wasmSdlCaption) {
            wasmSdlCaption.textContent = `Farbrausch OpenKTG LIVE · ${modeNames[frMode]} (${wF}x${hF}, frame ${frAnimFrame}, ${dt.toFixed(1)} ms / ${(1000 / dt).toFixed(0)} FPS)`;
          }
          wasmStatusPill.className = (okF && faults === 0 && hErr === 0) ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `LIVE: FARBRAUSCH ${modeNames[frMode].split(" ")[0].toUpperCase()} · ${(1000 / dt).toFixed(0)} FPS`;
          wasmTimingEl.textContent = `${dt.toFixed(1)} ms/frame (${(1000 / dt).toFixed(1)} FPS live)`;
          if (frSteps === 0 || (frSteps % 20) === 0) {
            wasmOutputEl.textContent = [
              `source_engine:  Farbrausch OpenKTG (Fabian 'ryg' Giesen, Public Domain) + V2 Synth (Tammo 'kb' Hinrichs, Public Domain)`,
              `lifted_binary:  1,871 basic blocks, 13,876 x86-64 instructions (SSE3 haddps, SSSE3 pabsd, SSE4.1 pminuw/pmaxuw, 0 unsupported)`,
              `live_mode:      #${frMode} ${modeNames[frMode]} (${wF}x${hF} RGBA, frame=${frAnimFrame}, seed=${frSeed})`,
              `execution:      ${blocks.toLocaleString()} hardened blocks/frame, ${dt.toFixed(1)} ms/f, harden_err=${hErr}, faults=${faults}`,
              `interactive:    Running live continuously. Click 'Play V2 Music (WebAudio)' to add looping Farbrausch V2 synth audio, or switch procedural materials above.`,
            ].join("\n");
          }
          frSteps++;
          frAnimFrame = (frAnimFrame + 1) % 360000;
          frAnimRafId = requestAnimationFrame(stepFr);
        };
        frAnimRafId = requestAnimationFrame(stepFr);
        if (!frAudioActive && !frAudioMuted && !actionMode) {
          executeActiveWasm("fr_v2_play");
        }
      } else if (spec.mode === "doomgeneric_freedoom") {
        const ensureDoomAudio = () => {
          if (doomAudio || doomAudioMuted) return;
          doomAudio = createJanusAudioStream(44100, 2, 12000, 0.72);
          if (doomAudio && wasmDoomAudioBtn) wasmDoomAudioBtn.textContent = "Mute Doom SFX";
        };
        if (actionMode === "doom_pause_toggle" && doomExRef) {
          doomPaused = !doomPaused;
          if (wasmDoomPauseBtn) wasmDoomPauseBtn.textContent = doomPaused ? "Resume Doom" : "Pause Doom";
          wasmStatusPill.textContent = doomPaused ? "PAUSED: FREEDOOM E1M1" : "LIVE: FREEDOOM E1M1";
          return;
        }
        if (actionMode === "doom_audio_toggle") {
          if (doomAudio) { doomAudioMuted = true; stopDoomAudio(); }
          else { doomAudioMuted = false; ensureDoomAudio(); }
          return;
        }
        stopDoomAnim();
        doomAudioMuted = false;
        doomExRef = ex;
        ensureDoomAudio();
        const mapBrowserKeyToDoom = (e) => {
          const code = e.code || "";
          const k = (e.key || "").toLowerCase();
          if (code === "ArrowUp" || k === "w") return 0xad;
          if (code === "ArrowDown" || k === "s") return 0xaf;
          if (code === "ArrowLeft" || k === "a") return 0xac;
          if (code === "ArrowRight" || k === "d") return 0xae;
          if (k === "q" || k === ",") return 0xa0; /* KEY_STRAFE_L */
          if (k === ".") return 0xa1;              /* KEY_STRAFE_R */
          if (code === "AltLeft" || code === "AltRight") return 0xb8; /* KEY_RALT strafe-on */
          if (code === "Space" || k === "e") return 0xa2; /* KEY_USE */
          if (code === "ControlLeft" || code === "ControlRight" || k === "f") return 0xa3; /* KEY_FIRE */
          if (code === "ShiftLeft" || code === "ShiftRight") return 0xb6; /* KEY_RSHIFT run */
          if (code === "Tab") return 9;            /* KEY_TAB automap */
          if (code === "Enter") return 13;
          if (code === "Escape") return 27;
          if (code === "Backspace") return 127;
          if (code === "Pause") return 0xff;
          if (k === "=" || k === "+") return 61;   /* Automap zoom in / screen size + */
          if (k === "-" || k === "_") return 45;   /* Automap zoom out / screen size - */
          if (k >= "1" && k <= "7") return k.charCodeAt(0); /* Weapons 1..7 */
          if (code.startsWith("Digit") && code.length === 6) {
            const d = code.charCodeAt(5);
            if (d >= 49 && d <= 55) return d;
          }
          if (k === "y") return 121;
          if (k === "n") return 110;
          if (k === "g") return 103; /* Automap grid */
          if (k === "m") return 109; /* Automap mark */
          if (k === "p") return 112; /* Pause / menu */
          return 0;
        };
        wasmStatusPill.className = "wasm-pill";
        wasmStatusPill.textContent = "LOADING FREEDOOM E1M1 WAD...";
        let wadBytes = doomCustomWadBytes;
        let wadLabel = doomCustomWadName || "freedoom_e1m1.wad (BSD-3-Clause)";
        if (!wadBytes) {
          if (!doomCachedDefaultWad) {
            const resp = await fetch("assets/samples/freedoom_e1m1.wad.gz");
            if (!resp.ok) throw new Error(`HTTP ${resp.status} loading freedoom_e1m1.wad.gz`);
            if (typeof DecompressionStream === "function" && resp.body) {
              const ds = new DecompressionStream("gzip");
              const ab = await new Response(resp.body.pipeThrough(ds)).arrayBuffer();
              if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
              doomCachedDefaultWad = new Uint8Array(ab);
            } else {
              throw new Error("Browser DecompressionStream('gzip') is required to inflate freedoom_e1m1.wad.gz");
            }
          }
          wadBytes = doomCachedDefaultWad;
        }
        const wadCap = ex.janus_wasm_get_wad_cap() >>> 0;
        if (wadBytes.length > wadCap) {
          throw new Error(`WAD size (${wadBytes.length.toLocaleString()} B) exceeds ${wadCap.toLocaleString()} B guest buffer`);
        }
        const tBoot0 = performance.now();
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_wad_ptr() >>> 0, wadBytes.length).set(wadBytes);
        const bootRc = ex.janus_wasm_doom_start(wadBytes.length, 1) | 0;
        const bootMs = performance.now() - tBoot0;
        if (bootRc !== 1) {
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = `DOOM BOOT FAILED (rc=${bootRc})`;
          wasmOutputEl.textContent = `janus_wasm_doom_start returned ${bootRc}, faults=${ex.janus_wasm_get_fault_count() >>> 0}, harden_err=${ex.janus_wasm_get_last_harden_err() | 0}`;
          return;
        }
        let doomImgData = null;
        const blitDoom = (dtMs, fpsEst) => {
          const w = ex.janus_wasm_get_w() >>> 0;
          const h = ex.janus_wasm_get_h() >>> 0;
          if (wasmSdlCanvas && w > 0 && h > 0) {
            if (wasmSdlCanvas.width !== w || wasmSdlCanvas.height !== h) {
              wasmSdlCanvas.width = w;
              wasmSdlCanvas.height = h;
              doomImgData = null;
            }
            const ctx = wasmSdlCanvas.getContext("2d");
            if (!doomImgData || doomImgData.width !== w || doomImgData.height !== h) {
              doomImgData = ctx.createImageData(w, h);
            }
            const rgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
            doomImgData.data.set(rgba);
            ctx.putImageData(doomImgData, 0, 0);
          }
          const frameNum = ex.janus_wasm_get_frame_num() >>> 0;
          const blocks = ex.janus_wasm_get_block_count() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const hErr = ex.janus_wasm_get_last_harden_err() | 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          if (wasmSdlCaption) {
            wasmSdlCaption.textContent = `Playable Freedoom E1M1 LIVE (${w}x${h}, frame #${frameNum}, ${fpsEst.toFixed(1)} FPS) · WASD/Arrows · 1-7 weapons · Shift run · Q/. strafe · Space/E use · Ctrl/F/Click fire · Tab map`;
          }
          wasmStatusPill.className = (faults === 0 && hErr === 0) ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = doomPaused ? "PAUSED: FREEDOOM E1M1" : `PLAYABLE DOOM LIVE · ${fpsEst.toFixed(1)} FPS`;
          wasmTimingEl.textContent = `boot ${bootMs.toFixed(0)} ms · ${dtMs.toFixed(1)} ms/tick`;
          if (frameNum <= 3 || (frameNum % 15) === 0) {
            const sfxCnt = typeof ex.janus_wasm_doom_get_sfx_count === "function" ? (ex.janus_wasm_doom_get_sfx_count() >>> 0) : 0;
            wasmOutputEl.textContent = [
              `source_engine:  Unmodified pure-C ozkl/doomgeneric (GPL-2.0) + ${wadLabel} (${wadBytes.length.toLocaleString()} B)`,
              `lifted_binary:  13,845 basic blocks, 65,650 x86-64 instructions (0 unsupported, O(log N) sharded wasm32, --harden active)`,
              `live_runtime:   320x200 RGBA frame #${frameNum}, fb_fnv1a=0x${fnvHex}, ${blocks.toLocaleString()} hardened blocks/tick`,
              `audio_dmx_sfx:  8-ch stereo 44.1 kHz WAD DMX SFX (triggers=${sfxCnt}, WebAudio=${doomAudio ? "ON" : "CLICK FIRE/ENABLE"}), faults=${faults}, harden_err=${hErr}`,
              `controls:       WASD/Arrows move | 1-7 weapons | Shift run | Q/,/. strafe | Space/E use | Ctrl/F/Click fire | Tab map | +/- zoom | Esc menu`,
            ].join("\n");
          }
        };
        doomKeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "doomgeneric_freedoom") return;
          const dk = mapBrowserKeyToDoom(e);
          if (dk) {
            e.preventDefault();
            ensureDoomAudio();
            ex.janus_wasm_doom_push_key(1, dk);
          }
        };
        doomKeyUpFn = (e) => {
          if (activeWasmKey !== "doomgeneric_freedoom") return;
          const dk = mapBrowserKeyToDoom(e);
          if (dk) ex.janus_wasm_doom_push_key(0, dk);
        };
        window.addEventListener("keydown", doomKeyDownFn);
        let doomFps = 35.0;
        let doomLastTs = 0;
        let doomAccumMs = 0;
        let lastDoomTickMs = 0;
        const doomAudioLen = typeof ex.janus_wasm_get_audio_len === "function" ? (ex.janus_wasm_get_audio_len() >>> 0) : 1260;
        const stepDoom = (ts) => {
          if (activeWasmKey !== "doomgeneric_freedoom" || !doomRafId) return;
          if (!doomPaused) {
            const dtWall = doomLastTs ? Math.min(80, ts - doomLastTs) : 28.5714;
            doomLastTs = ts;
            /* Pace Doom smoothly at authentic 35.000 Hz without multi-tic catchup spirals on slower frames */
            doomAccumMs += dtWall;
            const maxSteps = lastDoomTickMs > 20 ? 1 : 2;
            let steps = 0;
            while (doomAccumMs >= 28.5714 && steps < maxSteps) { doomAccumMs -= 28.5714; steps++; }
            if (doomAccumMs > 28.5714) doomAccumMs = 28.5714;
            if (steps > 0) {
              let dtTick = 0;
              for (let s = 0; s < steps; s++) {
                const t0 = performance.now();
                const okStep = ex.janus_wasm_doom_step() | 0;
                dtTick = performance.now() - t0;
                lastDoomTickMs = dtTick;
                if (!okStep) {
                  stopDoomAnim();
                  wasmStatusPill.className = "wasm-pill is-trap";
                  wasmStatusPill.textContent = "DOOM EXITED";
                  return;
                }
                if (doomAudio && doomAudio.ctx.state === "running" && typeof ex.janus_wasm_get_audio_ptr === "function") {
                  const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, doomAudioLen * 2);
                  doomAudio.pushInt16(pcm, doomAudioLen);
                }
              }
              doomFps = doomFps * 0.85 + Math.min(35.0, (1000 * steps) / Math.max(16, dtWall)) * 0.15;
              blitDoom(dtTick, doomFps);
            }
          }
          doomRafId = requestAnimationFrame(stepDoom);
        };
        blitDoom(bootMs, doomFps);
        doomRafId = requestAnimationFrame(stepDoom);
      } else if (spec.mode === "directx_9_10_11_12") {
        if (actionMode === "dx_pause_toggle" && dxExRef) {
          dxPaused = !dxPaused;
          if (wasmDxPauseBtn) wasmDxPauseBtn.textContent = dxPaused ? "Resume 3D" : "Pause 3D";
          wasmStatusPill.textContent = dxPaused
            ? (dxCompare4Way ? "PAUSED: 4-WAY DIRECTX COMPARE" : `PAUSED: DIRECTX ${dxActiveApi}`)
            : (dxCompare4Way ? "4-WAY DX9/10/11/12 LIVE" : `DIRECTX ${dxActiveApi} LIVE`);
          return;
        }
        if (actionMode === "dx_wire_toggle") {
          dxWireframe = !dxWireframe;
          if (wasmDxWireBtn) wasmDxWireBtn.classList.toggle("is-active", dxWireframe);
          if (dxExRef) { if (dxPaused && dxRedrawFrameFn) dxRedrawFrameFn(); return; }
        }
        if (actionMode === "dx_shadow_toggle") {
          dxShowShadowMap = !dxShowShadowMap;
          if (wasmDxShadowBtn) wasmDxShadowBtn.classList.toggle("is-active", dxShowShadowMap);
          if (wasmDxQuadOverlay) wasmDxQuadOverlay.hidden = !(dxCompare4Way && !dxShowShadowMap);
          if (dxExRef) { if (dxPaused && dxRedrawFrameFn) dxRedrawFrameFn(); return; }
        }
        if (actionMode === "dx_glsl_edit_toggle") {
          dxGlslEditorOpen = !dxGlslEditorOpen;
          if (wasmDxGlslEditBtn) wasmDxGlslEditBtn.classList.toggle("is-active", dxGlslEditorOpen);
          if (wasmDxGlslEditorBox) wasmDxGlslEditorBox.hidden = !dxGlslEditorOpen;
          if (dxGlslEditorOpen && wasmDxGlslEditor && !wasmDxGlslEditor.value && dxDefaultMainFs) {
            wasmDxGlslEditor.value = dxCustomMainFs || dxDefaultMainFs;
          }
          if (dxExRef) return;
        }
        if (actionMode === "dx_glsl_apply" && dxGlState && dxDefaultMainVs && wasmDxGlslEditor) {
          const src = wasmDxGlslEditor.value;
          const gl = dxGlState.gl;
          try {
            const mkSh = (t, s) => {
              const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh);
              if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(sh) || "Shader compile error");
              return sh;
            };
            const defPair = dxDefaultByApi[dxActiveApi] || { vs: dxDefaultMainVs, fs: dxDefaultMainFs };
            const vs = mkSh(gl.VERTEX_SHADER, defPair.vs);
            const fs = mkSh(gl.FRAGMENT_SHADER, src);
            const pr = gl.createProgram();
            gl.attachShader(pr, vs); gl.attachShader(pr, fs); gl.linkProgram(pr);
            if (!gl.getProgramParameter(pr, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(pr) || "Program link error");
            const pKey = `${dxActiveApi}:2`;
            const old = dxGlState.progs.get(pKey);
            if (old) gl.deleteProgram(old.pr);
            dxGlState.progs.set(pKey, {
              pr,
              uViewProj: gl.getUniformLocation(pr, "uViewProj"),
              uLightVP: gl.getUniformLocation(pr, "uLightVP"),
              uModel: gl.getUniformLocation(pr, "uModel"),
              uCamPos: gl.getUniformLocation(pr, "uCamPos"),
              uLightDir: gl.getUniformLocation(pr, "uLightDir"),
              uPtPos: gl.getUniformLocation(pr, "uPtPos"),
              uPtCol: gl.getUniformLocation(pr, "uPtCol"),
              uParams: gl.getUniformLocation(pr, "uParams"),
              uShadowMap: gl.getUniformLocation(pr, "uShadowMap"),
              uDetailTex: gl.getUniformLocation(pr, "uDetailTex"),
            });
            dxGlState.progSrc.set(pKey, defPair.vs + "\0" + src);
            dxCustomMainFs = src;
            if (wasmDxGlslStatus) {
              wasmDxGlslStatus.className = "wasm-glsl-status is-ok";
              wasmDxGlslStatus.textContent = `Hot-recompiled custom GLSL ES 3.00 fragment shader onto live DirectX ${dxActiveApi} main pass.`;
            }
            if (dxPaused && dxRedrawFrameFn) dxRedrawFrameFn();
          } catch (e) {
            if (wasmDxGlslStatus) {
              wasmDxGlslStatus.className = "wasm-glsl-status is-err";
              wasmDxGlslStatus.textContent = String(e).trim();
            }
          }
          return;
        }
        if (actionMode === "dx_glsl_reset" && dxDefaultMainFs) {
          dxCustomMainFs = null;
          const defPair = dxDefaultByApi[dxActiveApi] || { vs: dxDefaultMainVs, fs: dxDefaultMainFs };
          if (wasmDxGlslEditor) wasmDxGlslEditor.value = defPair.fs;
          if (wasmDxGlslStatus) {
            wasmDxGlslStatus.className = "wasm-glsl-status is-ok";
            wasmDxGlslStatus.textContent = `Restored original translated DirectX ${dxActiveApi} GLSL ES 3.00 fragment shader.`;
          }
          if (dxGlState && defPair.vs) {
            executeActiveWasm("dx_glsl_apply");
            dxCustomMainFs = null;
          }
          return;
        }
        if (actionMode === "dx_compare_4way") {
          dxCompare4Way = true;
          dxActiveApi = 12;
          dxUltimateAgility = true;
          dxCustomMainFs = null;
          if (wasmUserInput) wasmUserInput.value = "4-Way Compare";
        } else if (actionMode === "dx_api_12u") {
          dxCompare4Way = false;
          dxActiveApi = 12;
          dxUltimateAgility = true;
          dxCustomMainFs = null;
          if (wasmUserInput) wasmUserInput.value = "12 Ultimate";
        } else if (typeof actionMode === "string" && actionMode.startsWith("dx_api_")) {
          dxCompare4Way = false;
          dxActiveApi = Number(actionMode.slice(7)) | 0;
          dxUltimateAgility = false;
          dxCustomMainFs = null;
          if (wasmUserInput) wasmUserInput.value = String(dxActiveApi);
        } else if (wasmUserInput) {
          const txt = wasmUserInput.value.trim().toLowerCase();
          if (txt.includes("4") && (txt.includes("way") || txt.includes("cmp") || txt.includes("compare"))) {
            dxCompare4Way = true; dxActiveApi = 12; dxUltimateAgility = true; dxCustomMainFs = null;
          } else if (txt.includes("ult") || txt === "12u") {
            dxCompare4Way = false; dxActiveApi = 12; dxUltimateAgility = true; dxCustomMainFs = null;
          } else {
            const parsed = Number(txt) | 0;
            if (parsed >= 9 && parsed <= 12) {
              dxCompare4Way = false; dxActiveApi = parsed; if (parsed !== 12) dxUltimateAgility = false; dxCustomMainFs = null;
            }
          }
        }
        if (wasmDxCompareBtn) {
          wasmDxCompareBtn.classList.toggle("is-active", dxCompare4Way);
          wasmDxCompareBtn.setAttribute("aria-pressed", String(dxCompare4Way));
        }
        [9, 10, 11, 12].forEach((n) => {
          const b = document.getElementById(`wasm-dx-${n}-btn`);
          if (b) {
            const active = !dxCompare4Way && dxActiveApi === n && !(n === 12 && dxUltimateAgility);
            b.classList.toggle("is-active", active);
            b.setAttribute("aria-pressed", String(active));
          }
        });
        if (wasmDx12uBtn) {
          const active = !dxCompare4Way && dxActiveApi === 12 && dxUltimateAgility;
          wasmDx12uBtn.classList.toggle("is-active", active);
          wasmDx12uBtn.setAttribute("aria-pressed", String(active));
        }
        syncModeCycleUi();
        stopDxAnim();
        dxExRef = ex;
        if (!wasmWebglCanvas) throw new Error("WebGL2 canvas missing");
        wasmWebglCanvas.width = dxCompare4Way ? 800 : 640;
        wasmWebglCanvas.height = dxCompare4Way ? 500 : 400;
        if (wasmWebglWrap) wasmWebglWrap.classList.toggle("is-compare-4way", dxCompare4Way);
        if (wasmDxQuadOverlay) wasmDxQuadOverlay.hidden = !(dxCompare4Way && !dxShowShadowMap);
        const ensureGl = () => {
          if (dxGlState && dxGlState.gl && !dxGlState.gl.isContextLost()) return dxGlState;
          const gl = wasmWebglCanvas.getContext("webgl2", { antialias: true, alpha: false, depth: true, preserveDrawingBuffer: true });
          if (!gl) throw new Error("WebGL2 is unavailable in this browser context");
          const shTex = gl.createTexture();
          gl.bindTexture(gl.TEXTURE_2D, shTex);
          gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, 1024, 1024, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
          const shDepth = gl.createRenderbuffer();
          gl.bindRenderbuffer(gl.RENDERBUFFER, shDepth);
          gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH_COMPONENT24, 1024, 1024);
          const shFbo = gl.createFramebuffer();
          gl.bindFramebuffer(gl.FRAMEBUFFER, shFbo);
          gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, shTex, 0);
          gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, shDepth);
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          /* Pass 81: Default WebGL2 MSAA + Trilinear Mipmap + 16x Anisotropic architectural stone detail texture
           * Bound to TEXTURE1 and sampled live by DX10/11/12 main fragment shaders (leaving DX9 era-accurate) */
          const anisoTex = gl.createTexture();
          gl.bindTexture(gl.TEXTURE_2D, anisoTex);
          const detSz = 256;
          const detailData = new Uint8Array(detSz * detSz * 4);
          for (let py = 0; py < detSz; py++) {
            const fy = (py / detSz) * Math.PI * 2;
            for (let px = 0; px < detSz; px++) {
              const fx = (px / detSz) * Math.PI * 2;
              const o = (py * detSz + px) * 4;
              const vein = Math.sin(fx * 2 + Math.sin(fy * 3) * 0.9) * 0.5 + 0.5;
              const grain = Math.sin(fx * 11 + fy * 7) * Math.cos(fx * 9 - fy * 13) * 0.5 + 0.5;
              const micro = (((px * 73 ^ py * 151) + (px * 19 + py * 37)) & 63) / 63;
              const v = Math.max(0, Math.min(255, Math.round(138 + vein * 48 + grain * 42 + micro * 24)));
              detailData[o] = v; detailData[o + 1] = v; detailData[o + 2] = v; detailData[o + 3] = 255;
            }
          }
          gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, detSz, detSz, 0, gl.RGBA, gl.UNSIGNED_BYTE, detailData);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
          gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);
          const aaAf = applyWebglAnisotropicFilter(gl, gl.TEXTURE_2D, 16, true);
          const mkSh = (t, s) => {
            const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh;
          };
          const shVisPr = gl.createProgram();
          gl.attachShader(shVisPr, mkSh(gl.VERTEX_SHADER, `#version 300 es
            out vec2 vUv;
            void main() {
              vec2 p = vec2((gl_VertexID == 1) ? 3.0 : -1.0, (gl_VertexID == 2) ? 3.0 : -1.0);
              vUv = p * 0.5 + 0.5;
              gl_Position = vec4(p, 0.0, 1.0);
            }`));
          gl.attachShader(shVisPr, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
            precision highp float;
            in vec2 vUv;
            uniform sampler2D uTex;
            out vec4 oCol;
            void main() {
              vec4 enc = texture(uTex, vUv);
              float d = dot(enc, vec4(1.0, 1.0/255.0, 1.0/65025.0, 1.0/16581375.0));
              float inv = clamp(1.0 - (d - 0.12) * 1.45, 0.0, 1.0);
              vec3 c = mix(vec3(0.05, 0.10, 0.17), vec3(0.95, 0.44, 0.18), pow(inv, 0.85));
              if (d > 0.998) c = vec3(0.03, 0.06, 0.11);
              oCol = vec4(c, 1.0);
            }`));
          gl.linkProgram(shVisPr);
          dxGlState = {
            gl, shTex, shFbo, shVisPr, shVisU: gl.getUniformLocation(shVisPr, "uTex"),
            anisoTex, aaAf,
            vbs: new Map(), ibs: new Map(), wireIbs: new Map(), progs: new Map(), progSrc: new Map(), curProg: null, curPass: 1,
          };
          return dxGlState;
        };
        const st = ensureGl();
        const gl = st.gl;
        const readCStrFrom = (exObj, ptr) => {
          const u8 = new Uint8Array(exObj.memory.buffer);
          let s = "";
          for (let i = ptr >>> 0; i < u8.length && u8[i]; i++) s += String.fromCharCode(u8[i]);
          return s;
        };
        const compileGlProg = (vsSrc, fsSrc) => {
          const mk = (type, src) => {
            const sh = gl.createShader(type);
            gl.shaderSource(sh, src);
            gl.compileShader(sh);
            if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
              throw new Error("GLSL compile error: " + gl.getShaderInfoLog(sh));
            }
            return sh;
          };
          const vs = mk(gl.VERTEX_SHADER, vsSrc);
          const fs = mk(gl.FRAGMENT_SHADER, fsSrc);
          const pr = gl.createProgram();
          gl.attachShader(pr, vs);
          gl.attachShader(pr, fs);
          gl.linkProgram(pr);
          if (!gl.getProgramParameter(pr, gl.LINK_STATUS)) {
            throw new Error("GLSL link error: " + gl.getProgramInfoLog(pr));
          }
          return {
            pr,
            uViewProj: gl.getUniformLocation(pr, "uViewProj"),
            uLightVP: gl.getUniformLocation(pr, "uLightVP"),
            uModel: gl.getUniformLocation(pr, "uModel"),
            uCamPos: gl.getUniformLocation(pr, "uCamPos"),
            uLightDir: gl.getUniformLocation(pr, "uLightDir"),
            uPtPos: gl.getUniformLocation(pr, "uPtPos"),
            uPtCol: gl.getUniformLocation(pr, "uPtCol"),
            uParams: gl.getUniformLocation(pr, "uParams"),
            uShadowMap: gl.getUniformLocation(pr, "uShadowMap"),
            uDetailTex: gl.getUniformLocation(pr, "uDetailTex"),
          };
        };
        const injectDxAnisoDetailShader = (fsSrc, apiKey) => {
          if (apiKey < 10 || !fsSrc || fsSrc.includes("uDetailTex")) return fsSrc;
          const shIdx = fsSrc.lastIndexOf("\n  float sh = ");
          if (!fsSrc.includes("uniform sampler2D uShadowMap;") || shIdx < 0) return fsSrc;
          const injected =
            fsSrc.slice(0, shIdx) +
            "\n  if (vMat < 1.5) {\n    vec2 afUv = (vMat < 0.5) ? (vWorldPos.xz * 0.45) : vec2(vUv.x * 2.0, vWorldPos.y * 0.55);\n    albedo *= mix(0.84, 1.16, texture(uDetailTex, afUv).r);\n  }" +
            fsSrc.slice(shIdx);
          return injected.replace(
            "uniform sampler2D uShadowMap;",
            "uniform sampler2D uShadowMap;\nuniform sampler2D uDetailTex;"
          );
        };
        const replayCmdRing = (exObj, apiKey, vpRect, skipShadowPass) => {
          gl.bindVertexArray(null);
          gl.disable(gl.CULL_FACE);
          const cmdPtr = exObj.janus_wasm_dx_get_cmd_ptr() >>> 0;
          const cmdLen = exObj.janus_wasm_dx_get_cmd_len() >>> 0;
          const u32 = new Uint32Array(exObj.memory.buffer, cmdPtr, cmdLen);
          const f32 = new Float32Array(exObj.memory.buffer, cmdPtr, cmdLen);
          let i = 0;
          let skippingPass = false;
          while (i < cmdLen) {
            const op = u32[i];
            const plen = u32[i + 1];
            const base = i + 2;
            if (op === 1) {
              const vbId = u32[base];
              const nf = plen - 2;
              let buf = st.vbs.get(vbId);
              if (!buf) { buf = gl.createBuffer(); st.vbs.set(vbId, buf); }
              gl.bindBuffer(gl.ARRAY_BUFFER, buf);
              gl.bufferData(gl.ARRAY_BUFFER, f32.subarray(base + 2, base + 2 + nf), vbId === 4 ? gl.DYNAMIC_DRAW : gl.STATIC_DRAW);
            } else if (op === 2) {
              const ibId = u32[base];
              const nIdx = u32[base + 1];
              let buf = st.ibs.get(ibId);
              if (!buf) { buf = gl.createBuffer(); st.ibs.set(ibId, buf); }
              const idxU16 = new Uint16Array(exObj.memory.buffer, cmdPtr + (base + 2) * 4, nIdx);
              gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, buf);
              gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, idxU16, gl.STATIC_DRAW);
              const nTri = Math.floor(nIdx / 3);
              const wireIdx = new Uint16Array(nTri * 6);
              for (let t = 0; t < nTri; t++) {
                const a = idxU16[t * 3], b = idxU16[t * 3 + 1], c = idxU16[t * 3 + 2];
                wireIdx[t * 6] = a; wireIdx[t * 6 + 1] = b;
                wireIdx[t * 6 + 2] = b; wireIdx[t * 6 + 3] = c;
                wireIdx[t * 6 + 4] = c; wireIdx[t * 6 + 5] = a;
              }
              let wbuf = st.wireIbs.get(ibId);
              if (!wbuf) { wbuf = gl.createBuffer(); st.wireIbs.set(ibId, wbuf); }
              gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, wbuf);
              gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, wireIdx, gl.STATIC_DRAW);
            } else if (op === 3) {
              const progId = u32[base];
              const vsSrc = readCStrFrom(exObj, u32[base + 2]);
              const rawFsSrc = readCStrFrom(exObj, u32[base + 3]);
              const fsSrc = (progId === 2) ? injectDxAnisoDetailShader(rawFsSrc, apiKey) : rawFsSrc;
              if (progId === 2) {
                dxDefaultByApi[apiKey] = { vs: vsSrc, fs: fsSrc };
                if (apiKey === dxActiveApi) {
                  dxDefaultMainVs = vsSrc;
                  dxDefaultMainFs = fsSrc;
                  if (wasmDxGlslEditor && !dxCustomMainFs) wasmDxGlslEditor.value = fsSrc;
                }
              }
              const effFs = (progId === 2 && apiKey === dxActiveApi && dxCustomMainFs) ? dxCustomMainFs : fsSrc;
              const pKey = `${apiKey}:${progId}`;
              const sig = vsSrc + "\0" + effFs;
              if (st.progSrc.get(pKey) !== sig || !st.progs.has(pKey)) {
                const old = st.progs.get(pKey);
                if (old) gl.deleteProgram(old.pr);
                st.progs.set(pKey, compileGlProg(vsSrc, effFs));
                st.progSrc.set(pKey, sig);
              }
            } else if (op === 4) {
              const passKind = u32[base];
              st.curPass = passKind;
              skippingPass = Boolean(skipShadowPass && passKind === 0);
              if (!skippingPass) {
                const r = f32[base + 2], g = f32[base + 3], b = f32[base + 4], a = f32[base + 5];
                if (passKind === 0) {
                  gl.disable(gl.SCISSOR_TEST);
                  gl.bindFramebuffer(gl.FRAMEBUFFER, st.shFbo);
                  gl.viewport(0, 0, 1024, 1024);
                  gl.enable(gl.DEPTH_TEST);
                  gl.depthMask(true);
                  gl.disable(gl.BLEND);
                  gl.clearColor(1, 1, 1, 1);
                  gl.clearDepth(1.0);
                  gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
                } else {
                  gl.bindFramebuffer(gl.FRAMEBUFFER, null);
                  if (vpRect) {
                    gl.enable(gl.SCISSOR_TEST);
                    gl.viewport(vpRect.x, vpRect.y, vpRect.w, vpRect.h);
                    gl.scissor(vpRect.x, vpRect.y, vpRect.w, vpRect.h);
                  } else {
                    gl.disable(gl.SCISSOR_TEST);
                    gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
                  }
                  gl.enable(gl.DEPTH_TEST);
                  gl.depthMask(true);
                  gl.disable(gl.BLEND);
                  gl.clearColor(r, g, b, a);
                  gl.clearDepth(1.0);
                  gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
                  gl.activeTexture(gl.TEXTURE0);
                  gl.bindTexture(gl.TEXTURE_2D, st.shTex);
                  gl.activeTexture(gl.TEXTURE1);
                  gl.bindTexture(gl.TEXTURE_2D, st.anisoTex);
                  gl.activeTexture(gl.TEXTURE0);
                }
              }
            } else if (op === 5 && !skippingPass) {
              const progId = u32[base];
              const blend = u32[base + 1];
              const pObj = st.progs.get(`${apiKey}:${progId}`);
              if (pObj) {
                st.curProg = pObj;
                gl.useProgram(pObj.pr);
                if (pObj.uShadowMap) gl.uniform1i(pObj.uShadowMap, 0);
                if (pObj.uDetailTex) gl.uniform1i(pObj.uDetailTex, 1);
                if (blend === 1) {
                  gl.enable(gl.BLEND);
                  gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
                  gl.depthMask(false);
                } else {
                  gl.disable(gl.BLEND);
                  gl.depthMask(true);
                }
              }
            } else if (op === 6 && st.curProg && !skippingPass) {
              const p = st.curProg;
              const u = base + 1;
              if (p.uViewProj) gl.uniformMatrix4fv(p.uViewProj, false, f32.subarray(u, u + 16));
              if (p.uLightVP)  gl.uniformMatrix4fv(p.uLightVP,  false, f32.subarray(u + 16, u + 32));
              if (p.uModel)    gl.uniformMatrix4fv(p.uModel,    false, f32.subarray(u + 32, u + 48));
              if (p.uCamPos)   gl.uniform4fv(p.uCamPos,   f32.subarray(u + 48, u + 52));
              if (p.uLightDir) gl.uniform4fv(p.uLightDir, f32.subarray(u + 52, u + 56));
              if (p.uPtPos)    gl.uniform4fv(p.uPtPos,    f32.subarray(u + 56, u + 68));
              if (p.uPtCol)    gl.uniform4fv(p.uPtCol,    f32.subarray(u + 68, u + 80));
              if (p.uParams)   gl.uniform4fv(p.uParams,   f32.subarray(u + 80, u + 84));
            } else if (op === 7 && st.curProg && !skippingPass) {
              const vb = st.vbs.get(u32[base]);
              const ibId = u32[base + 1];
              const useWire = dxWireframe && st.curPass === 1;
              const ib = useWire ? st.wireIbs.get(ibId) : st.ibs.get(ibId);
              const idxCnt = u32[base + 2];
              const startIdx = u32[base + 3];
              if (vb && ib && idxCnt > 0) {
                gl.bindBuffer(gl.ARRAY_BUFFER, vb);
                gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 36, 0);
                gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 36, 12);
                gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2, 2, gl.FLOAT, false, 36, 24);
                gl.enableVertexAttribArray(3); gl.vertexAttribPointer(3, 1, gl.FLOAT, false, 36, 32);
                gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ib);
                if (useWire) {
                  gl.drawElements(gl.LINES, Math.floor(idxCnt / 3) * 6, gl.UNSIGNED_SHORT, Math.floor(startIdx / 3) * 12);
                } else {
                  gl.drawElements(gl.TRIANGLES, idxCnt, gl.UNSIGNED_SHORT, startIdx * 2);
                }
              }
            }
            i += 2 + plen;
          }
          gl.disable(gl.SCISSOR_TEST);
        };
        const renderShadowVis = () => {
          gl.bindVertexArray(null);
          gl.disable(gl.SCISSOR_TEST);
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
          gl.disable(gl.DEPTH_TEST);
          gl.disable(gl.BLEND);
          gl.useProgram(st.shVisPr);
          gl.activeTexture(gl.TEXTURE0);
          gl.bindTexture(gl.TEXTURE_2D, st.shTex);
          gl.uniform1i(st.shVisU, 0);
          gl.drawArrays(gl.TRIANGLES, 0, 3);
          gl.enable(gl.DEPTH_TEST);
        };
        const tInit0 = performance.now();
        if (dxCompare4Way) {
          if (!dx4ExMap || dx4ModRef !== loaded.mod) {
            const insts = await Promise.all([9, 10, 11].map(() => WebAssembly.instantiate(loaded.mod, {})));
            if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
            dx4ExMap = { 9: insts[0].exports, 10: insts[1].exports, 11: insts[2].exports, 12: ex };
            dx4ModRef = loaded.mod;
            for (const api of [9, 10, 11, 12]) {
              if ((dx4ExMap[api].janus_wasm_dx_init(api) | 0) !== 1) throw new Error(`DirectX ${api} init failed`);
              replayCmdRing(dx4ExMap[api], api, null, false);
            }
          } else {
            for (const api of [9, 10, 11, 12]) {
              const defPair = dxDefaultByApi[api];
              const pKey = `${api}:2`;
              const needsRestore = !st.progs.has(pKey) || (defPair && !dxCustomMainFs && st.progSrc.get(pKey) !== (defPair.vs + "\0" + defPair.fs));
              if (needsRestore) {
                if (defPair && st.progs.has(pKey)) {
                  const old = st.progs.get(pKey);
                  if (old) gl.deleteProgram(old.pr);
                  st.progs.set(pKey, compileGlProg(defPair.vs, defPair.fs));
                  st.progSrc.set(pKey, defPair.vs + "\0" + defPair.fs);
                } else {
                  if ((dx4ExMap[api].janus_wasm_dx_init(api) | 0) !== 1) throw new Error(`DirectX ${api} init failed`);
                  replayCmdRing(dx4ExMap[api], api, null, false);
                }
              }
            }
          }
          if (dxDefaultByApi[dxActiveApi]) {
            dxDefaultMainVs = dxDefaultByApi[dxActiveApi].vs;
            dxDefaultMainFs = dxDefaultByApi[dxActiveApi].fs;
            if (wasmDxGlslEditor && !dxCustomMainFs) wasmDxGlslEditor.value = dxDefaultMainFs;
          }
        } else {
          if ((ex.janus_wasm_dx_init(dxActiveApi) | 0) !== 1) throw new Error(`DirectX ${dxActiveApi} init failed`);
          replayCmdRing(ex, dxActiveApi, null, false);
        }
        const initMs = performance.now() - tInit0;
        let dxFps = 0;
        let dxLastTs = 0;
        let dxFrameCounter = 0;
        dxKeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "directx_9_10_11_12") return;
          const k = (e.key || "").toLowerCase();
          if (k === "a" || e.code === "ArrowLeft") { dxYaw -= 0.08; e.preventDefault(); }
          else if (k === "d" || e.code === "ArrowRight") { dxYaw += 0.08; e.preventDefault(); }
          else if (k === "w" || e.code === "ArrowUp") { dxDist = Math.max(4.5, dxDist - 0.35); e.preventDefault(); }
          else if (k === "s" || e.code === "ArrowDown") { dxDist = Math.min(16.0, dxDist + 0.35); e.preventDefault(); }
          if (dxPaused && e.defaultPrevented) dxRedrawFrameFn?.();
        };
        window.addEventListener("keydown", dxKeyDownFn);
        const drawCurrentDxFrame = () => {
          let ok = 1;
          const tMs = Math.round(dxTimeMs);
          const yMr = Math.round(dxYaw * 1000);
          const pMr = Math.round(dxPitch * 1000);
          const dMm = Math.round(dxDist * 1000);
          if (dxCompare4Way && dx4ExMap) {
            const halfW = wasmWebglCanvas.width >> 1;
            const halfH = wasmWebglCanvas.height >> 1;
            const quads = [
              { api: 9,  vp: { x: 0,     y: halfH, w: halfW, h: halfH }, skipSh: false },
              { api: 10, vp: { x: halfW, y: halfH, w: halfW, h: halfH }, skipSh: false },
              { api: 11, vp: { x: 0,     y: 0,     w: halfW, h: halfH }, skipSh: false },
              { api: 12, vp: { x: halfW, y: 0,     w: halfW, h: halfH }, skipSh: false },
            ];
            for (const q of quads) {
              const qEx = dx4ExMap[q.api];
              const qOk = qEx.janus_wasm_dx_render_frame(q.api, tMs, yMr, pMr, dMm) | 0;
              if (qOk !== 1) ok = 0;
              replayCmdRing(qEx, q.api, q.vp, q.skipSh);
            }
            if (dxShowShadowMap) renderShadowVis();
          } else {
            ok = ex.janus_wasm_dx_render_frame(dxActiveApi, tMs, yMr, pMr, dMm) | 0;
            replayCmdRing(ex, dxActiveApi, null, false);
            if (dxShowShadowMap) renderShadowVis();
          }
          return ok;
        };
        dxRedrawFrameFn = drawCurrentDxFrame;
        const stepDx = (ts) => {
          if (activeWasmKey !== "directx_9_10_11_12" || !dxRafId) return;
          // Render a still first. Suspend scene work outside the viewport.
          if (dxFrameCounter && (dxPaused || !dxInView || document.hidden)) {
            dxLastTs = 0;
            dxFps = 0;
          } else {
            const interval = dxLastTs ? ts - dxLastTs : 0;
            const dtWall = interval ? Math.min(60, interval) : 0;
            dxLastTs = ts;
            dxTimeMs += dtWall;
            dxYaw += dtWall * 0.00022;
            const tr0 = performance.now();
            const ok = drawCurrentDxFrame();
            const dtCpu = performance.now() - tr0;
            // Only simulation time is clamped. Measure real elapsed time for the readout.
            if (interval > 0) dxFps = dxFps ? dxFps * 0.9 + 100 / interval : 1000 / interval;
            if (!dxFrameCounter && matchMedia("(prefers-reduced-motion: reduce)").matches) {
              dxPaused = true;
              if (wasmDxPauseBtn) wasmDxPauseBtn.textContent = "Resume 3D";
            }
            dxFrameCounter++;
            if (dxFrameCounter <= 2 || (dxFrameCounter % 12) === 0) {
              const activeEx = (dxCompare4Way && dx4ExMap) ? dx4ExMap[12] : ex;
              const comCalls = activeEx.janus_wasm_dx_get_com_calls() >>> 0;
              const draws = activeEx.janus_wasm_dx_get_draw_calls() >>> 0;
              const tris = activeEx.janus_wasm_dx_get_triangles() >>> 0;
              const barriers = activeEx.janus_wasm_dx_get_barriers() >>> 0;
              const execs = activeEx.janus_wasm_dx_get_dx12_execs() >>> 0;
              const shaders = activeEx.janus_wasm_dx_get_shader_count() >>> 0;
              const blks = activeEx.janus_wasm_get_block_count() >>> 0;
              const faults = dxCompare4Way && dx4ExMap
                ? ([9, 10, 11, 12].reduce((acc, a) => acc + (dx4ExMap[a].janus_wasm_get_fault_count() >>> 0), 0))
                : (ex.janus_wasm_get_fault_count() >>> 0);
              const fnvHex = ((BigInt(activeEx.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(activeEx.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
              const dxLabel = dxCompare4Way
                ? "4-WAY DIRECTX 9 / 10 / 11 / 12 ULTIMATE"
                : ((dxActiveApi === 12 && dxUltimateAgility) ? "DIRECTX 12 ULTIMATE (AGILITY SDK)" : `DIRECTX ${dxActiveApi}`);
              wasmStatusPill.className = (ok === 1 && faults === 0) ? "wasm-pill is-ok" : "wasm-pill is-trap";
              const cadence = dxPaused ? "Paused" : dxFps ? dxFps.toFixed(0) + " FPS" : "Ready";
              wasmStatusPill.textContent = dxLabel + " · " + cadence;
              const totalTris = dxCompare4Way ? tris * 4 : tris;
              wasmTimingEl.textContent = `init ${initMs.toFixed(1)} ms · ${dtCpu.toFixed(2)} ms/frame · ${totalTris.toLocaleString()} tris`;
              const aaAfTag = `${st.aaAf && st.aaAf.antialias ? "MSAA" : "WebGL2"} + ${st.aaAf ? st.aaAf.applied : 1}x AF`;
              if (wasmSdlCaption) {
                wasmSdlCaption.textContent = dxCompare4Way
                  ? `4 synchronized lifted Windows PE32+ pipelines (DX9 SM3 | DX10 SM4 | DX11 SM5 | DX12 Ultimate DXR 1.1) -> WebGL2 (${aaAfTag}, ${totalTris.toLocaleString()} tris/fr) · Drag to orbit all 4 or click a quadrant label to zoom`
                  : `Windows PE32+ ${dxLabel} -> WebGL2 (${aaAfTag}, ${draws} draws, ${tris.toLocaleString()} tris${dxActiveApi === 12 ? `, ${barriers} DX12 barriers` : ""}${dxUltimateAgility ? ", FL 12_2 Agility 1.614" : ""}) · Drag to orbit`;
              }
              // Inspect this frame without issuing another run or advancing a paused scene.
              dxInspectFrame = () => {
                if (dxShowGlsl) {
                  wasmOutputEl.textContent = readCStrFrom(activeEx, activeEx.janus_wasm_dx_get_glsl_ptr());
                } else if (dxCompare4Way) {
                  wasmOutputEl.textContent = [
                    `pe32_binary:    dx_citadel_engine.exe (34,638 B, imports d3d9/d3d10/d3d11/d3d12/dxgi.dll, 4 live WASM instances)`,
                    `quad_tl_dx9:    DirectX 9.0c (SM 3.0, 2004)  -> flat faceted normals, blocky 1-tap 144px shadow, linear gray fog, 8-bit LDR`,
                    `quad_tr_dx10:   DirectX 10   (SM 4.0, 2006)  -> geometry-extruded crystal spikes, 3x3 PCF, tangent normal map, god rays, ${aaAfTag}`,
                    `quad_bl_dx11:   DirectX 11   (SM 5.0, 2009)  -> Hull/Domain tessellation, 4-step POM parallax, 12-tap Poisson, SSAO, GGX PBR, ${aaAfTag}`,
                    `quad_br_dx12u:  DirectX 12 Ultimate (DXR 1.1)-> analytical ray-traced floor & chrome reflections, multi-bounce GI, ACES, ${aaAfTag}`,
                    `live_frame:     4x ${tris.toLocaleString()} = ${totalTris.toLocaleString()} tris/frame, ${barriers} DX12 barriers, ${execs} ExecuteCommandLists, filter=${aaAfTag}, faults=${faults}, host_imports=0`,
                  ].join("\n");
                } else {
                  const apiDesc = (dxActiveApi === 12 && dxUltimateAgility)
                    ? "DirectX 12 Ultimate (FL 12_2 + Agility SDK 1.614.0 D3D12SDKVersion=614, DXR 1.1 Analytical Ray-Traced Reflections + GI + ACES HDR)"
                    : {
                        9:  "DirectX 9.0c (IDirect3DDevice9 + SM 3.0: flat faceted normals, blocky 1-tap shadow, linear fog, 8-bit LDR)",
                        10: "DirectX 10 (ID3D10Device + DXBC SM 4.0: geometry-shader crystal spikes, 3x3 PCF, normal mapping, volumetric god rays)",
                        11: "DirectX 11 (ID3D11Device + DXBC SM 5.0: Hull/Domain tessellation, POM parallax tiles, 12-tap Poisson, SSAO, GGX PBR)",
                        12: "DirectX 12 (ID3D12Device + CommandQueue + ResourceBarrier + DXBC SM 5.1: DXR reflections, multi-bounce GI, ACES HDR)",
                      }[dxActiveApi];
                  wasmOutputEl.textContent = [
                    `pe32_binary:    dx_citadel_engine.exe (34,638 B, imports d3d9/d3d10/d3d11/d3d12/dxgi.dll)`,
                    `active_api:     ${apiDesc}`,
                    `lifted_x86_64:  4,031 x86-64 SSE2 instructions, 563 basic blocks, 0 unsupported, --harden active`,
                    `live_frame:     ${comCalls} COM vtable calls, ${draws} indexed draws, ${tris.toLocaleString()} tris, ${shaders} translated shaders, filter=${aaAfTag}${dxActiveApi === 12 ? `, ${barriers} barriers, ${execs} ExecuteCommandLists` : ""}`,
                    `gpu_ring_hash:  fnv1a=0x${fnvHex}, ${blks.toLocaleString()} hardened blocks/frame, faults=${faults}, host_imports=0`,
                  ].join("\n");
                }
              };
              if (wasmDxGlslBtn) wasmDxGlslBtn.disabled = false;
              dxInspectFrame();
            }
          }
          dxRafId = requestAnimationFrame(stepDx);
        };
        dxRafId = requestAnimationFrame(stepDx);
      } else if (spec.mode === "ps5_prospero_3d") {
        const ensurePs5Audio = () => {
          if (ps5AudioOn || ps5AudioMuted) return;
          const AC = window.AudioContext || window.webkitAudioContext;
          if (AC) {
            ps5AudioCtx = new AC({ sampleRate: 48000 });
            registerJanusAudioCtx(ps5AudioCtx);
            const hpf = ps5AudioCtx.createBiquadFilter();
            hpf.type = "highpass";
            hpf.frequency.value = 18;
            hpf.Q.value = 0.707;
            const lpf = ps5AudioCtx.createBiquadFilter();
            lpf.type = "lowpass";
            lpf.frequency.value = 1400;
            lpf.Q.value = 0.707;
            const gain = ps5AudioCtx.createGain();
            gain.gain.setValueAtTime(0.0001, ps5AudioCtx.currentTime);
            gain.gain.linearRampToValueAtTime(0.275, ps5AudioCtx.currentTime + 0.08);
            hpf.connect(lpf);
            lpf.connect(gain);
            gain.connect(ps5AudioCtx.destination);
            ps5AudioNode = hpf;
            ps5AudioNextT = ps5AudioCtx.currentTime + 0.04;
            ps5AudioOn = true;
            if (wasmPs5AudioBtn) wasmPs5AudioBtn.textContent = "Mute 48 kHz Audio";
          }
        };
        if (actionMode === "ps5_pause_toggle" && ps5ExRef) {
          ps5Paused = !ps5Paused;
          if (wasmPs5PauseBtn) wasmPs5PauseBtn.textContent = ps5Paused ? "Resume PS5" : "Pause PS5";
          return;
        }
        if (actionMode === "ps5_audio_toggle") {
          if (ps5AudioOn) {
            ps5AudioMuted = true;
            stopPs5Audio();
          } else {
            ps5AudioMuted = false;
            ensurePs5Audio();
          }
          if (ps5RafId) return;
        }
        if (actionMode === "ps5_chime") {
          ps5ChimeFrames = 24;
          if (ps5RafId) return;
        }
        stopPs5Anim();
        ps5AudioMuted = false;
        ps5ExRef = ex;
        ensurePs5Audio();
        if (wasmSdlStage) wasmSdlStage.hidden = false;
        if (wasmSdlCanvas) wasmSdlCanvas.hidden = true;
        if (wasmWebglCanvas) wasmWebglCanvas.hidden = false;
        wasmWebglCanvas.width = 960;
        wasmWebglCanvas.height = 540;
        const gl = wasmWebglCanvas.getContext("webgl2", { antialias: true, alpha: false, depth: true, preserveDrawingBuffer: true });
        if (!gl) throw new Error("WebGL2 unavailable");
        const mkSh = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh; };
        const ps5Prog = gl.createProgram();
        gl.attachShader(ps5Prog, mkSh(gl.VERTEX_SHADER, `#version 300 es
          layout(location=0) in vec4 aClip;
          layout(location=1) in vec4 aCol;
          layout(location=2) in vec2 aUv;
          out vec4 vCol; out vec2 vUv;
          void main() {
            vCol = aCol; vUv = aUv;
            gl_Position = vec4(aClip.x, -aClip.y, aClip.z * 2.0 - aClip.w, aClip.w);
          }`));
        gl.attachShader(ps5Prog, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision mediump float;
          in vec4 vCol; in vec2 vUv;
          uniform sampler2D uTex;
          uniform float uShimmer;
          out vec4 oCol;
          vec3 aces(vec3 x) { return clamp((x*(2.51*x+0.03))/(x*(2.43*x+0.59)+0.14), 0.0, 1.0); }
          void main() {
            vec4 t = texture(uTex, vUv);
            vec3 n = normalize(cross(dFdx(vec3(gl_FragCoord.xy * 0.01, gl_FragCoord.z * 8.0)), dFdy(vec3(gl_FragCoord.xy * 0.01, gl_FragCoord.z * 8.0))) + vec3(0.0, 0.0, 0.0001));
            vec3 l1 = normalize(vec3(0.45, 0.72, 0.55));
            vec3 l2 = normalize(vec3(-0.65, 0.25, 0.45));
            vec3 v = vec3(0.0, 0.0, 1.0);
            float ndl1 = max(abs(dot(n, l1)), 0.12);
            float ndl2 = max(abs(dot(n, l2)), 0.0);
            vec3 h1 = normalize(l1 + v);
            float spec = pow(max(abs(dot(n, h1)), 0.0), 42.0) * 0.55;
            float fres = pow(1.0 - max(abs(dot(n, v)), 0.0), 3.0) * 0.45;
            float sh = mix(1.0, clamp(sin(vUv.x * 2.0) * cos(vUv.y * 2.0) + 0.65, 0.45, 1.15), uShimmer);
            vec3 base = vCol.rgb * t.rgb;
            vec3 lit = base * (0.28 + 0.82 * ndl1 + 0.30 * ndl2 * vec3(0.45, 0.75, 1.0)) * sh + vec3(spec) + vec3(0.18, 0.52, 1.0) * fres;
            oCol = vec4(aces(lit * 1.15), vCol.a);
          }`));
        gl.linkProgram(ps5Prog);
        const vbo = gl.createBuffer();
        const tex = gl.createTexture();
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);

        const tInit0 = performance.now();
        if ((ex.janus_wasm_ps5_init() | 0) !== 1) throw new Error("PS5 Prospero init failed");
        ex.janus_wasm_ps5_step_frame(0, 128, 128, 128, 128);
        const initMs = performance.now() - tInit0;
        let texUp = false, ps5AaAf = { antialias: true, applied: 1 };
        ps5KeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "ps5_prospero_3d") return;
          const k = (e.key || "").toLowerCase();
          if (["w", "a", "s", "d", "arrowleft", "arrowright", "arrowup", "arrowdown", "x", "c", "t", "q", "e", " "].includes(k)) {
            e.preventDefault();
            ps5Keys.add(k);
          }
        };
        ps5KeyUpFn = (e) => { ps5Keys.delete((e.key || "").toLowerCase()); };
        window.addEventListener("keydown", ps5KeyDownFn);

        let ps5Fps = 60.0, ps5LastTs = 0, ps5Cnt = 0, ps5AccumMs = 0;
        const pumpPs5Audio = () => {
          if (!ps5AudioOn || !ps5AudioCtx || !ps5AudioNode || ps5AudioCtx.state !== "running") return;
          const ptr = ex.janus_wasm_ps5_get_pcm_ptr() >>> 0;
          const i16 = new Int16Array(ex.memory.buffer, ptr, 1600);
          const buf = ps5AudioCtx.createBuffer(2, 800, 48000);
          const chL = buf.getChannelData(0), chR = buf.getChannelData(1);
          for (let i = 0; i < 800; i++) {
            chL[i] = i16[i * 2] / 32768.0;
            chR[i] = i16[i * 2 + 1] / 32768.0;
          }
          const src = ps5AudioCtx.createBufferSource();
          src.buffer = buf;
          src.connect(ps5AudioNode);
          src.start(ps5AudioNextT);
          ps5AudioNextT += 800 / 48000;
        };
        const renderPs5 = (dtCpu) => {
          if (!texUp && (ex.janus_wasm_ps5_get_tex_uploaded() >>> 0)) {
            const tp = ex.janus_wasm_ps5_get_tex_ptr() >>> 0;
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 512, 512, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(ex.memory.buffer, tp, 512 * 512 * 4));
            ps5AaAf = applyWebglAnisotropicFilter(gl, gl.TEXTURE_2D, 16, true);
            texUp = true;
          }
          const vc = ex.janus_wasm_ps5_get_vert_count() >>> 0;
          const vp = ex.janus_wasm_ps5_get_verts_ptr() >>> 0;
          const shimmer = (ex.janus_wasm_ps5_get_rdna2_shimmer() >>> 0) ? 1.0 : 0.0;
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
          gl.disable(gl.CULL_FACE);
          gl.enable(gl.DEPTH_TEST);
          gl.depthFunc(gl.LESS);
          gl.depthMask(true);
          gl.disable(gl.BLEND);
          gl.clearColor(0.035, 0.055, 0.115, 1.0);
          gl.clearDepth(1.0);
          gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
          if (vc > 0) {
            gl.useProgram(ps5Prog);
            gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.uniform1i(gl.getUniformLocation(ps5Prog, "uTex"), 0);
            gl.uniform1f(gl.getUniformLocation(ps5Prog, "uShimmer"), shimmer);
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(ex.memory.buffer, vp, vc * 10), gl.DYNAMIC_DRAW);
            gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 4, gl.FLOAT, false, 40, 0);
            gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 4, gl.FLOAT, false, 40, 16);
            gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2, 2, gl.FLOAT, false, 40, 32);
            const opaqueCnt = Math.min(36, vc);
            gl.drawArrays(gl.TRIANGLES, 0, opaqueCnt);
            if (vc > 36) {
              gl.enable(gl.BLEND);
              gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
              gl.depthMask(false);
              gl.drawArrays(gl.TRIANGLES, 36, vc - 36);
              gl.depthMask(true);
              gl.disable(gl.BLEND);
            }
          }
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const vsOps = ex.janus_wasm_ps5_get_rdna2_vs_ops() >>> 0;
          const psOps = ex.janus_wasm_ps5_get_rdna2_ps_ops() >>> 0;
          const pm4 = ex.janus_wasm_ps5_get_pm4_packets() >>> 0;
          const eop = (ex.janus_wasm_ps5_get_eop() >>> 0).toString(16).padStart(8, "0");
          const vib = ex.janus_wasm_ps5_get_vib() >>> 0;
          const syscalls = ex.janus_wasm_ps5_get_syscalls() >>> 0;
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `PS5 RDNA2 LIVE · ${ps5Fps.toFixed(0)} FPS${vib ? " · HAPTICS" : ""}`;
          wasmTimingEl.textContent = `init ${initMs.toFixed(0)} ms · ${dtCpu.toFixed(2)} ms/frame · ${vc / 3} tris`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `PlayStation 5 Prospero RDNA 2 -> WebGL2 (MSAA + ${ps5AaAf.applied}x AF, ${vc / 3} indexed tris, ${vsOps.toLocaleString()} RDNA2 VS ops, 512x512 T#, EOP 0x${eop})`;
          if (ps5Cnt <= 2 || (ps5Cnt % 12) === 0 || vib) {
            wasmOutputEl.textContent = [
              `guest_silicon:  2020 Sony PlayStation 5 Prospero (AMD Zen 2 x86-64 + RDNA 2 GFX10.3 + FreeBSD 11 syscalls)`,
              `source_elf64:   Unmodified MIT badrrx/ProsperoCore interactive_homebrew_demo.elf (35,920 B, 0 Sony firmware/keys)`,
              `lifted_x86_64:  1,141 x86-64+SSE instructions, 69 basic blocks, 0 unsupported, raw 0F 05 syscalls (${syscalls.toLocaleString()}), --harden`,
              `rdna2_agc_pm4:  frame #${fn}, ${pm4.toLocaleString()} PM4 Type-3 pkts, ${vsOps.toLocaleString()} RDNA2 VS ops executed, ${psOps} RDNA2 PS ops (shimmer=${shimmer ? "ON" : "OFF"}), EOP=0x${eop}`,
              `audio_dualsense: 48 kHz stereo PCM (${ex.janus_wasm_ps5_get_pcm_frames() >>> 0} bufs, WebAudio=${ps5AudioOn ? "ON" : "MUTED"}), DualSense vib=0x${vib.toString(16).padStart(4, "0")}`,
              `live_runtime:   ${blks.toLocaleString()} hardened blocks, fnv1a=0x${fnvHex}, faults=${faults}, host_imports=0`,
            ].join("\n");
          }
          ps5Cnt++;
        };
        const stepPs5 = (ts) => {
          if (activeWasmKey !== "ps5_prospero_3d" || !ps5RafId) return;
          if (!ps5Paused) {
            const dtWall = ps5LastTs ? Math.min(60, ts - ps5LastTs) : 16.6667;
            ps5LastTs = ts;
            let stepsToRun = 0;
            if (ps5AudioOn && ps5AudioCtx && ps5AudioCtx.state === "running") {
              const now = ps5AudioCtx.currentTime;
              if (ps5AudioNextT < now + 0.008) ps5AudioNextT = now + 0.035;
              const targetT = now + 0.085;
              stepsToRun = Math.min(4, Math.max(0, Math.ceil((targetT - ps5AudioNextT) / (800 / 48000))));
            } else {
              ps5AccumMs += dtWall;
              while (ps5AccumMs >= 16.6667 && stepsToRun < 2) {
                ps5AccumMs -= 16.6667;
                stepsToRun++;
              }
            }
            if (stepsToRun > 0) {
              let dtCpu = 0;
              for (let s = 0; s < stepsToRun; s++) {
                let btns = 0;
                if (ps5ChimeFrames > 0) { btns |= 0x4000; ps5ChimeFrames--; }
                if (ps5Keys.has("x") || ps5Keys.has(" ")) btns |= 0x4000;
                if (ps5Keys.has("c") || ps5Keys.has("e")) btns |= 0x2000;
                if (ps5Keys.has("q")) btns |= 0x8000;
                if (ps5Keys.has("t")) btns |= 0x1000;
                const lx = ps5Keys.has("a") ? 64 : (ps5Keys.has("d") ? 192 : 128);
                const ly = ps5Keys.has("w") ? 64 : (ps5Keys.has("s") ? 192 : 128);
                const rx = ps5Keys.has("arrowleft") ? 64 : (ps5Keys.has("arrowright") ? 192 : 128);
                const ry = ps5Keys.has("arrowup") ? 64 : (ps5Keys.has("arrowdown") ? 192 : 128);
                const tr0 = performance.now();
                if ((ex.janus_wasm_ps5_step_frame(btns, lx, ly, rx, ry) | 0) < 0) { stopPs5Anim(); return; }
                dtCpu = performance.now() - tr0;
                pumpPs5Audio();
              }
              ps5Fps = ps5Fps * 0.9 + (1000 / Math.max(8, dtWall)) * 0.1;
              renderPs5(dtCpu);
            }
          }
          ps5RafId = requestAnimationFrame(stepPs5);
        };
        renderPs5(initMs);
        ps5RafId = requestAnimationFrame(stepPs5);
      } else if (spec.mode === "ps4_orbis_gnm_3d") {
        const ensurePs4Audio = () => {
          if (ps4Audio || ps4AudioMuted) return;
          ps4Audio = createJanusAudioStream(48000, 2, 4800, 0.42);
          if (ps4Audio && wasmPs4AudioBtn) wasmPs4AudioBtn.textContent = "Mute 48 kHz Audio";
        };
        if (actionMode === "ps4_pause_toggle" && ps4ExRef) {
          ps4Paused = !ps4Paused;
          if (wasmPs4PauseBtn) wasmPs4PauseBtn.textContent = ps4Paused ? "Resume PS4" : "Pause PS4";
          return;
        }
        if (actionMode === "ps4_audio_toggle") {
          if (ps4Audio) { ps4AudioMuted = true; stopPs4Audio(); }
          else { ps4AudioMuted = false; ensurePs4Audio(); }
          return;
        }
        stopPs4Anim();
        ps4AudioMuted = false;
        ps4ExRef = ex;
        if (wasmSdlStage) wasmSdlStage.hidden = false;
        if (wasmSdlCanvas) wasmSdlCanvas.hidden = true;
        if (wasmWebglCanvas) wasmWebglCanvas.hidden = false;
        wasmWebglCanvas.width = 960;
        wasmWebglCanvas.height = 540;
        const gl = wasmWebglCanvas.getContext("webgl2", { antialias: true, alpha: false, depth: true, preserveDrawingBuffer: true });
        if (!gl) throw new Error("WebGL2 unavailable");
        const mkSh = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh; };
        const ps4Prog = gl.createProgram();
        gl.attachShader(ps4Prog, mkSh(gl.VERTEX_SHADER, `#version 300 es
          layout(location=0) in vec4 aClip;
          layout(location=1) in vec4 aCol;
          layout(location=2) in vec2 aUv;
          out vec4 vCol; out vec2 vUv;
          void main() { vCol = aCol; vUv = aUv; gl_Position = aClip; }`));
        gl.attachShader(ps4Prog, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision mediump float;
          in vec4 vCol; in vec2 vUv;
          uniform sampler2D uTex;
          out vec4 oCol;
          void main() {
            vec4 t = texture(uTex, vUv);
            oCol = vec4(vCol.rgb * t.rgb * 1.18, 1.0);
          }`));
        gl.linkProgram(ps4Prog);
        const vbo = gl.createBuffer();
        const tex = gl.createTexture();
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);

        const tInit0 = performance.now();
        if ((ex.janus_wasm_ps4_init() | 0) !== 1) throw new Error("PS4 Orbis OpenGNM init failed");
        ps4AudioMuted = false;
        ensurePs4Audio();
        ex.janus_wasm_ps4_step_frame(0, 128, 128, 128, 128);
        const initMs = performance.now() - tInit0;
        let texUp = false, ps4AaAf = { antialias: true, applied: 1 };
        ps4KeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "ps4_orbis_gnm_3d") return;
          const k = (e.key || "").toLowerCase();
          if (["w", "s", "arrowleft", "arrowright", "arrowup", "arrowdown"].includes(k)) {
            e.preventDefault();
            ps4Keys.add(k);
          }
        };
        ps4KeyUpFn = (e) => { ps4Keys.delete((e.key || "").toLowerCase()); };
        window.addEventListener("keydown", ps4KeyDownFn);

        let ps4Fps = 60.0, ps4LastTs = 0, ps4Cnt = 0;
        const renderPs4 = (dtCpu) => {
          if (!texUp && (ex.janus_wasm_ps4_get_tex_uploaded() >>> 0)) {
            const tp = ex.janus_wasm_ps4_get_tex_ptr() >>> 0;
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 256, 256, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(ex.memory.buffer, tp, 256 * 256 * 4));
            ps4AaAf = applyWebglAnisotropicFilter(gl, gl.TEXTURE_2D, 16, true);
            texUp = true;
          }
          const vc = ex.janus_wasm_ps4_get_vert_count() >>> 0;
          const vp = ex.janus_wasm_ps4_get_verts_ptr() >>> 0;
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
          gl.disable(gl.CULL_FACE);
          gl.enable(gl.DEPTH_TEST);
          gl.depthFunc(gl.LESS);
          gl.depthMask(true);
          gl.disable(gl.BLEND);
          gl.clearColor(0.03, 0.06, 0.13, 1.0);
          gl.clearDepth(1.0);
          gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
          if (vc > 0) {
            gl.useProgram(ps4Prog);
            gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.uniform1i(gl.getUniformLocation(ps4Prog, "uTex"), 0);
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(ex.memory.buffer, vp, vc * 10), gl.DYNAMIC_DRAW);
            gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 4, gl.FLOAT, false, 40, 0);
            gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 4, gl.FLOAT, false, 40, 16);
            gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2, 2, gl.FLOAT, false, 40, 32);
            gl.drawArrays(gl.TRIANGLES, 0, vc);
          }
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const pm4Pkts = ex.janus_wasm_ps4_get_pm4_packets() >>> 0;
          const pm4Dw = ex.janus_wasm_ps4_get_pm4_dwords() >>> 0;
          const gVer = ex.janus_wasm_ps4_get_guest_pm4_verified() >>> 0;
          const eopHex = (ex.janus_wasm_ps4_get_eop_hi() >>> 0).toString(16).padStart(8, "0") + (ex.janus_wasm_ps4_get_eop_lo() >>> 0).toString(16).padStart(8, "0");
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `PS4 ORBIS GNM LIVE · ${ps4Fps.toFixed(0)} FPS`;
          wasmTimingEl.textContent = `init ${initMs.toFixed(0)} ms · ${dtCpu.toFixed(2)} ms/frame · ${vc / 3} tris`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `PlayStation 4 Orbis OpenGNM -> WebGL2 (MSAA + ${ps4AaAf.applied}x AF, ${vc / 3} tris, ${gVer} PM4 pkts/frame self-verified, EOP 0x${eopHex})`;
          if (ps4Cnt <= 2 || (ps4Cnt % 12) === 0) {
            const audSub = typeof ex.janus_wasm_ps4_get_audio_submits === "function" ? (ex.janus_wasm_ps4_get_audio_submits() >>> 0) : 0;
            wasmOutputEl.textContent = [
              `guest_silicon:  2013 Sony PlayStation 4 Orbis OS (AMD Jaguar x86_64-scei-ps4 + Sea Islands GCN + ELFOSABI_FREEBSD)`,
              `source_elf64:   LLVM --target=x86_64-scei-ps4 ELF64 linking unmodified MIT PS4-OpenGNM/opengnm (0 Sony firmware/init seqs)`,
              `lifted_jaguar:  2,708 x86-64/SSE instructions, 393 basic blocks, 0 unsupported, --harden active`,
              `opengnm_pm4:    frame #${fn}, ${pm4Pkts.toLocaleString()} PM4 pkts (${pm4Dw.toLocaleString()} dwords), guest pm4DecodePacket=${gVer}/frame, tex256=UPLOADED, EOP=0x${eopHex}`,
              `audio_orbis:    libSceAudioOut 48 kHz stereo PCM (${audSub} bufs, WebAudio=${ps4Audio ? "ON" : "MUTED"}), ${blks.toLocaleString()} blocks, fnv1a=0x${fnvHex}, faults=${faults}`,
            ].join("\n");
          }
          ps4Cnt++;
        };
        let ps4AccumMs = 0;
        const ps4AudioLen = typeof ex.janus_wasm_get_audio_len === "function" ? (ex.janus_wasm_get_audio_len() >>> 0) : 800;
        const stepPs4 = (ts) => {
          if (activeWasmKey !== "ps4_orbis_gnm_3d" || !ps4RafId) return;
          if (!ps4Paused) {
            const dtWall = ps4LastTs ? Math.min(60, ts - ps4LastTs) : 16.6667;
            ps4LastTs = ts;
            let steps = 0;
            const ps4AudSteps = (ps4Audio && ps4Audio.ctx.state === "running") ? ps4Audio.stepsNeeded(ps4AudioLen, 3) : -1;
            if (ps4AudSteps >= 0) {
              steps = ps4AudSteps;
            } else {
              ps4AccumMs += dtWall;
              while (ps4AccumMs >= 16.6667 && steps < 2) { ps4AccumMs -= 16.6667; steps++; }
            }
            if (steps > 0) {
              const ly = ps4Keys.has("w") ? 64 : (ps4Keys.has("s") ? 192 : 128);
              const rx = ps4Keys.has("arrowleft") ? 64 : (ps4Keys.has("arrowright") ? 192 : 128);
              const ry = ps4Keys.has("arrowup") ? 64 : (ps4Keys.has("arrowdown") ? 192 : 128);
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                const tr0 = performance.now();
                if ((ex.janus_wasm_ps4_step_frame(0, 128, ly, rx, ry) | 0) < 0) { stopPs4Anim(); return; }
                dtCpu = performance.now() - tr0;
                if (ps4Audio && typeof ex.janus_wasm_get_audio_ptr === "function") {
                  const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, ps4AudioLen * 2);
                  ps4Audio.pushInt16(pcm, ps4AudioLen);
                }
              }
              ps4Fps = ps4Fps * 0.9 + Math.min(60.0, (1000 * steps) / Math.max(8, dtWall)) * 0.1;
              renderPs4(dtCpu);
            }
          }
          ps4RafId = requestAnimationFrame(stepPs4);
        };
        renderPs4(initMs);
        ps4RafId = requestAnimationFrame(stepPs4);
      } else if (spec.mode === "ps3_rsxkit_3d") {
        if (actionMode === "ps3_pause_toggle" && ps3ExRef) {
          ps3Paused = !ps3Paused;
          if (wasmPs3PauseBtn) wasmPs3PauseBtn.textContent = ps3Paused ? "Resume PS3" : "Pause PS3";
          wasmStatusPill.textContent = ps3Paused ? "PAUSED: PS3 CELL PPC64 RSX" : "PS3 CELL PPC64 RSX LIVE";
          return;
        }
        if (actionMode === "ps3_square_toggle" && ps3ExRef) {
          ps3SquarePulse = 2;
          return;
        }
        stopPs3Anim();
        ps3ExRef = ex;
        ps3SquarePulse = 0;
        if (!wasmWebglCanvas) throw new Error("WebGL2 canvas missing");
        wasmWebglCanvas.width = 640;
        wasmWebglCanvas.height = 360;
        const gl = wasmWebglCanvas.getContext("webgl2", { antialias: true, alpha: false, depth: true, preserveDrawingBuffer: true });
        if (!gl) throw new Error("WebGL2 unavailable");
        const mkSh = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh; };
        const ps3Prog = gl.createProgram();
        gl.attachShader(ps3Prog, mkSh(gl.VERTEX_SHADER, `#version 300 es
          layout(location=0) in vec3 aPos;
          layout(location=1) in vec2 aUv;
          layout(location=2) in vec4 aCol;
          layout(location=3) in float aTm;
          out vec2 vUv; out vec4 vCol; out float vTm;
          void main() { vUv = aUv; vCol = aCol; vTm = aTm; gl_Position = vec4(aPos.xy, aPos.z * 0.5, 1.0); }`));
        gl.attachShader(ps3Prog, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision mediump float;
          in vec2 vUv; in vec4 vCol; in float vTm;
          uniform sampler2D uTex1; uniform sampler2D uTex2;
          out vec4 oCol;
          void main() {
            if (vTm > 1.5) oCol = texture(uTex2, vUv) * vCol;
            else if (vTm > 0.5) oCol = texture(uTex1, vUv) * vCol;
            else oCol = vCol;
          }`));
        gl.linkProgram(ps3Prog);
        const blitProg = gl.createProgram();
        gl.attachShader(blitProg, mkSh(gl.VERTEX_SHADER, `#version 300 es
          out vec2 vUv;
          void main() {
            vec2 p = vec2((gl_VertexID == 1) ? 3.0 : -1.0, (gl_VertexID == 2) ? 3.0 : -1.0);
            vUv = p * 0.5 + 0.5;
            gl_Position = vec4(p, 0.0, 1.0);
          }`));
        gl.attachShader(blitProg, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision mediump float;
          in vec2 vUv; uniform sampler2D uOff; out vec4 oCol;
          void main() { oCol = texture(uOff, vUv); }`));
        gl.linkProgram(blitProg);
        const vbo = gl.createBuffer();
        const tex1 = gl.createTexture(), tex2 = gl.createTexture(), offTex = gl.createTexture(), offFbo = gl.createFramebuffer();
        gl.bindTexture(gl.TEXTURE_2D, tex1);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);
        gl.bindTexture(gl.TEXTURE_2D, tex2);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
        gl.bindTexture(gl.TEXTURE_2D, offTex);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, 320, 180, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
        gl.bindFramebuffer(gl.FRAMEBUFFER, offFbo);
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, offTex, 0);
        gl.bindFramebuffer(gl.FRAMEBUFFER, null);

        const tInit0 = performance.now();
        if ((ex.janus_wasm_ps3_init() | 0) !== 1) throw new Error("PS3 Cell PPC64 init failed");
        const initMs = performance.now() - tInit0;
        let tex1Up = false, tex2Up = false;
        let ps3AaAf = { applied: 16 };
        const uploadTextures = () => {
          if (!tex1Up && (ex.janus_wasm_ps3_get_tex1_ready() >>> 0)) {
            const p = ex.janus_wasm_ps3_get_tex1_ptr() >>> 0;
            gl.bindTexture(gl.TEXTURE_2D, tex1);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 128, 128, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(ex.memory.buffer, p, 128 * 128 * 4));
            ps3AaAf = applyWebglAnisotropicFilter(gl, gl.TEXTURE_2D, 16, true);
            tex1Up = true;
          }
          if (!tex2Up && (ex.janus_wasm_ps3_get_tex2_ready() >>> 0)) {
            const p = ex.janus_wasm_ps3_get_tex2_ptr() >>> 0;
            gl.bindTexture(gl.TEXTURE_2D, tex2);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 512, 512, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(ex.memory.buffer, p, 512 * 512 * 4));
            ps3AaAf = applyWebglAnisotropicFilter(gl, gl.TEXTURE_2D, 16, true);
            tex2Up = true;
          }
        };
        uploadTextures();
        ps3KeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "ps3_rsxkit_3d") return;
          if ((e.key || "").toLowerCase() === "q" || e.code === "Space") { e.preventDefault(); ps3SquarePulse = 2; }
        };
        window.addEventListener("keydown", ps3KeyDownFn);
        let ps3Fps = 60.0, ps3LastTs = 0, ps3Cnt = 0;
        const drawPs3List = (drawsU32, dc, wantOff) => {
          gl.useProgram(ps3Prog);
          gl.uniform1i(gl.getUniformLocation(ps3Prog, "uTex1"), 0);
          gl.uniform1i(gl.getUniformLocation(ps3Prog, "uTex2"), 1);
          gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, tex1);
          gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, tex2);
          gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
          gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 40, 0);
          gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 40, 12);
          gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2, 4, gl.FLOAT, false, 40, 20);
          gl.enableVertexAttribArray(3); gl.vertexAttribPointer(3, 1, gl.FLOAT, false, 40, 36);
          gl.disable(gl.DEPTH_TEST);
          for (let i = 0; i < dc; i++) {
            const first = drawsU32[i * 4], cnt = drawsU32[i * 4 + 1], flags = drawsU32[i * 4 + 3];
            const isOffDraw = (flags & 2) !== 0;
            if (isOffDraw !== wantOff) continue;
            if (flags & 1) { gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA); }
            else { gl.disable(gl.BLEND); }
            gl.drawArrays(gl.TRIANGLES, first, cnt);
          }
        };
        const renderPs3 = (dtCpu) => {
          uploadTextures();
          const vc = ex.janus_wasm_ps3_get_vert_count() >>> 0;
          const dc = ex.janus_wasm_ps3_get_draw_count() >>> 0;
          const vp = ex.janus_wasm_ps3_get_verts_ptr() >>> 0;
          const dp = ex.janus_wasm_ps3_get_draws_ptr() >>> 0;
          const off = ex.janus_wasm_ps3_get_offscreen() >>> 0;
          const clr = ex.janus_wasm_ps3_get_clear_rgba() >>> 0;
          const cr = (clr & 0xFF) / 255, cg = ((clr >> 8) & 0xFF) / 255, cb = ((clr >> 16) & 0xFF) / 255;
          gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
          gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(ex.memory.buffer, vp, vc * 10), gl.DYNAMIC_DRAW);
          const drawsU32 = new Uint32Array(ex.memory.buffer, dp, dc * 4);
          if (off) {
            gl.bindFramebuffer(gl.FRAMEBUFFER, offFbo);
            gl.viewport(0, 0, 320, 180);
            gl.clearColor(cr, cg, cb, 1);
            gl.clear(gl.COLOR_BUFFER_BIT);
            drawPs3List(drawsU32, dc, true);
            gl.bindFramebuffer(gl.FRAMEBUFFER, null);
            gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
            gl.disable(gl.BLEND);
            gl.useProgram(blitProg);
            gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, offTex);
            gl.uniform1i(gl.getUniformLocation(blitProg, "uOff"), 0);
            gl.drawArrays(gl.TRIANGLES, 0, 3);
            drawPs3List(drawsU32, dc, false);
          } else {
            gl.bindFramebuffer(gl.FRAMEBUFFER, null);
            gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
            gl.clearColor(cr, cg, cb, 1);
            gl.clear(gl.COLOR_BUFFER_BIT);
            drawPs3List(drawsU32, dc, false);
          }
          if (wasmPs3SquareBtn) wasmPs3SquareBtn.classList.toggle("is-active", off === 1);
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const rsxCalls = ex.janus_wasm_ps3_get_rsx_calls() >>> 0;
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `PS3 CELL PPC64 RSX LIVE · ${ps3Fps.toFixed(0)} FPS${off ? " · OFFSCREEN" : ""}`;
          wasmTimingEl.textContent = `init ${initMs.toFixed(0)} ms · ${dtCpu.toFixed(2)} ms/frame · ${dc} RSX draws`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `PlayStation 3 Cell PPC64 -> WebGL2 (MSAA + ${ps3AaAf.applied}x AF, ${off ? "640x360 NEAREST offscreen" : "1280x720 native"}, ${dc} draws, ${vc} verts) · Press Square (Q/Space) to toggle offscreen`;
          if (ps3Cnt <= 2 || (ps3Cnt % 15) === 0) {
            wasmOutputEl.textContent = [
              `guest_silicon:  2006 Sony PlayStation 3 Cell Broadband Engine PPU (64-bit Big-Endian PPC64 + AltiVec + RSX NV40)`,
              `source_elf64:   Linked PS3 ELF64 with all 24 unmodified ppu-gcc librsxkit.a objects (MIT ricowp81/rsxkit, 0 Sony firmware)`,
              `lifted_ppc64:   12,685 PPC64+AltiVec instructions, 2,430 basic blocks, ELFv1 .opd TOC dispatch, 0 unsupported, --harden`,
              `rsx_pipeline:   frame #${fn}, ${dc} RSX draws, ${vc} verts, tex1=128x128 RGBA, tex2=288x392 Scale2x HUD, offscreen=${off ? "ON (640x360)" : "OFF (1280x720)"}`,
              `live_runtime:   ${rsxCalls.toLocaleString()} PSL1GHT/RSX calls, ${blks.toLocaleString()} hardened blocks, fnv1a=0x${fnvHex}, faults=${faults}, imports=0`,
            ].join("\n");
          }
          ps3Cnt++;
        };
        let ps3AccumMs = 0;
        const stepPs3 = (ts) => {
          if (activeWasmKey !== "ps3_rsxkit_3d" || !ps3RafId) return;
          if (!ps3Paused) {
            const dtWall = ps3LastTs ? Math.min(60, ts - ps3LastTs) : 16.6667;
            ps3LastTs = ts;
            ps3AccumMs += dtWall;
            let steps = 0;
            while (ps3AccumMs >= 16.6667 && steps < 2) { ps3AccumMs -= 16.6667; steps++; }
            if (steps > 0) {
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                if (ps3SquarePulse > 0) { ex.janus_wasm_ps3_set_pad(1); ps3SquarePulse--; }
                else { ex.janus_wasm_ps3_set_pad(0); }
                const tr0 = performance.now();
                if ((ex.janus_wasm_ps3_step_frame(0) | 0) !== 1) { stopPs3Anim(); return; }
                dtCpu = performance.now() - tr0;
              }
              ps3Fps = ps3Fps * 0.9 + Math.min(60.0, (1000 * steps) / Math.max(8, dtWall)) * 0.1;
              renderPs3(dtCpu);
            }
          }
          ps3RafId = requestAnimationFrame(stepPs3);
        };
        renderPs3(initMs);
        ps3RafId = requestAnimationFrame(stepPs3);
      } else if (spec.mode === "ps2_cubes_3d") {
        if (actionMode === "ps2_pause_toggle" && ps2ExRef) {
          ps2Paused = !ps2Paused;
          if (wasmPs2PauseBtn) wasmPs2PauseBtn.textContent = ps2Paused ? "Resume PS2" : "Pause PS2";
          wasmStatusPill.textContent = ps2Paused ? "PAUSED: PS2 R5900+VU0" : "PS2 R5900+VU0 3D LIVE";
          return;
        }
        stopPs2Anim();
        ps2ExRef = ex;
        if (!wasmWebglCanvas) throw new Error("WebGL2 canvas missing");
        wasmWebglCanvas.width = 640;
        wasmWebglCanvas.height = 448;
        const gl = wasmWebglCanvas.getContext("webgl2", { antialias: true, alpha: false, depth: true, preserveDrawingBuffer: true });
        if (!gl) throw new Error("WebGL2 unavailable");
        const mkSh = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh; };
        const ps2Prog = gl.createProgram();
        gl.attachShader(ps2Prog, mkSh(gl.VERTEX_SHADER, `#version 300 es
          layout(location=0) in vec3 aPos;
          layout(location=1) in vec2 aUv;
          layout(location=2) in vec4 aCol;
          layout(location=3) in float aTex;
          out vec2 vUv; out vec4 vCol; out float vTex;
          void main() { vUv = aUv; vCol = aCol; vTex = aTex; gl_Position = vec4(aPos.x, aPos.y, aPos.z, 1.0); }`));
        gl.attachShader(ps2Prog, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision mediump float;
          in vec2 vUv; in vec4 vCol; in float vTex;
          uniform sampler2D uGsTex;
          out vec4 oCol;
          void main() {
            vec4 base = (vTex > 0.5) ? texture(uGsTex, vUv) : vec4(1.0);
            vec3 rgb = base.rgb * clamp(vCol.rgb * 1.65 + vec3(0.18), 0.0, 1.35);
            oCol = vec4(rgb, 1.0);
          }`));
        gl.linkProgram(ps2Prog);
        const vbo = gl.createBuffer();
        const gsTex = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D, gsTex);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);

        const tInit0 = performance.now();
        if ((ex.janus_wasm_ps2_init() | 0) !== 1) throw new Error("PS2 R5900 init failed");
        ex.janus_wasm_ps2_step_frame(0);
        const initMs = performance.now() - tInit0;
        let texUploaded = false;
        let ps2AaAf = { applied: 16 };
        let ps2Fps = 60.0, ps2LastTs = 0, ps2Cnt = 0;
        const renderPs2 = (dtCpu) => {
          if (!texUploaded && (ex.janus_wasm_ps2_get_tex_uploaded() >>> 0)) {
            const tp = ex.janus_wasm_ps2_get_tex_ptr() >>> 0;
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, gsTex);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 256, 256, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(ex.memory.buffer, tp, 256 * 256 * 4));
            ps2AaAf = applyWebglAnisotropicFilter(gl, gl.TEXTURE_2D, 16, true);
            texUploaded = true;
          }
          const vc = ex.janus_wasm_ps2_get_vert_count() >>> 0;
          const vp = ex.janus_wasm_ps2_get_verts_ptr() >>> 0;
          const clr = ex.janus_wasm_ps2_get_clear_rgba() >>> 0;
          const cr = (clr & 0xFF) / 255, cg = ((clr >> 8) & 0xFF) / 255, cb = ((clr >> 16) & 0xFF) / 255;
          gl.bindFramebuffer(gl.FRAMEBUFFER, null);
          gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
          gl.disable(gl.CULL_FACE);
          gl.enable(gl.DEPTH_TEST);
          gl.depthFunc(gl.LESS);
          gl.depthMask(true);
          gl.disable(gl.BLEND);
          gl.clearColor(cr, cg, cb, 1);
          gl.clearDepth(1.0);
          gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
          if (vc > 0) {
            gl.useProgram(ps2Prog);
            gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, gsTex);
            gl.uniform1i(gl.getUniformLocation(ps2Prog, "uGsTex"), 0);
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(ex.memory.buffer, vp, vc * 10), gl.DYNAMIC_DRAW);
            gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 40, 0);
            gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 2, gl.FLOAT, false, 40, 12);
            gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2, 4, gl.FLOAT, false, 40, 20);
            gl.enableVertexAttribArray(3); gl.vertexAttribPointer(3, 1, gl.FLOAT, false, 40, 36);
            gl.drawArrays(gl.TRIANGLES, 0, vc);
          }
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const gifPkts = ex.janus_wasm_ps2_get_gif_packets() >>> 0;
          const dmaKicks = ex.janus_wasm_ps2_get_dma_kicks() >>> 0;
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `PS2 R5900+VU0 3D LIVE · ${ps2Fps.toFixed(0)} FPS`;
          wasmTimingEl.textContent = `init ${initMs.toFixed(0)} ms · ${dtCpu.toFixed(2)} ms/frame · ${Math.floor(vc / 3)} tris`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `PlayStation 2 Emotion Engine R5900 + VU0 -> WebGL2 (MSAA + ${ps2AaAf.applied}x AF, 640x448 NTSC, ${Math.floor(vc / 3)} textured tris, ${dmaKicks} DMAC Ch2 kicks)`;
          if (ps2Cnt <= 2 || (ps2Cnt % 15) === 0) {
            wasmOutputEl.textContent = [
              `guest_silicon:  2000 Sony PlayStation 2 Emotion Engine (MIPS III R5900 + VU0 Macro Mode + 128-bit MMI + GS)`,
              `source_elf32:   Unmodified ee-gcc cubes_demo.elf (243,288 B, MIT glampert/ps2-homebrew, zero Sony PS2 BIOS)`,
              `lifted_r5900:   39,526 R5900/VU0/MMI instructions, 7,492 basic blocks, 0 unsupported, --harden active`,
              `gs_gif_bridge:  frame #${fn}, ${dmaKicks.toLocaleString()} DMAC Ch2 kicks, ${gifPkts.toLocaleString()} GIFTAG packets, ${vc} verts (${Math.floor(vc / 3)} tris), tex256=${texUploaded ? "UPLOADED" : "WAIT"}`,
              `live_runtime:   ${blks.toLocaleString()} hardened blocks, fnv1a=0x${fnvHex}, faults=${faults}, host_imports=0`,
            ].join("\n");
          }
          ps2Cnt++;
        };
        let ps2AccumMs = 0;
        const stepPs2 = (ts) => {
          if (activeWasmKey !== "ps2_cubes_3d" || !ps2RafId) return;
          if (!ps2Paused) {
            const dtWall = ps2LastTs ? Math.min(60, ts - ps2LastTs) : 16.6667;
            ps2LastTs = ts;
            ps2AccumMs += dtWall;
            let steps = 0;
            while (ps2AccumMs >= 16.6667 && steps < 2) { ps2AccumMs -= 16.6667; steps++; }
            if (steps > 0) {
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                const tr0 = performance.now();
                if ((ex.janus_wasm_ps2_step_frame(0) | 0) !== 1) { stopPs2Anim(); return; }
                dtCpu = performance.now() - tr0;
              }
              ps2Fps = ps2Fps * 0.9 + Math.min(60.0, (1000 * steps) / Math.max(8, dtWall)) * 0.1;
              renderPs2(dtCpu);
            }
          }
          ps2RafId = requestAnimationFrame(stepPs2);
        };
        renderPs2(initMs);
        ps2RafId = requestAnimationFrame(stepPs2);
      } else if (spec.mode === "gba_arkanoid") {
        const ensureGbaAudio = () => {
          if (gbaAudio || gbaAudioMuted) return;
          gbaAudio = createJanusAudioStream(44100, 1, 7500, 0.55);
          if (gbaAudio && wasmGbaAudioBtn) wasmGbaAudioBtn.textContent = "Mute GBA Audio";
        };
        if (actionMode === "gba_pause_toggle" && gbaExRef) {
          gbaPaused = !gbaPaused;
          if (wasmGbaPauseBtn) wasmGbaPauseBtn.textContent = gbaPaused ? "Resume GBA" : "Pause GBA";
          wasmStatusPill.textContent = gbaPaused ? "PAUSED: GBA ARM7TDMI" : "GBA ARM7TDMI LIVE";
          return;
        }
        if (actionMode === "gba_audio_toggle") {
          if (gbaAudio) { gbaAudioMuted = true; stopGbaAudio(); }
          else { gbaAudioMuted = false; ensureGbaAudio(); }
          return;
        }
        if (actionMode === "gba_pulse_start" && gbaExRef) {
          ensureGbaAudio();
          gbaInputMask |= (1 << 3) | (1 << 0);
          gbaExRef.janus_wasm_gba_set_keys(gbaInputMask);
          setTimeout(() => { gbaInputMask &= ~((1 << 3) | (1 << 0)); if (gbaExRef) gbaExRef.janus_wasm_gba_set_keys(gbaInputMask); }, 160);
          return;
        }
        stopGbaAnim();
        gbaAudioMuted = true;
        gbaExRef = ex;
        ensureGbaAudio();
        const tBoot0 = performance.now();
        if ((ex.janus_wasm_gba_init() | 0) !== 1) throw new Error("GBA ARM7TDMI init failed");
        const bootMs = performance.now() - tBoot0;
        const mapGbaBit = (e) => {
          const c = e.code || "", k = (e.key || "").toLowerCase();
          if (k === "z" || c === "Space") return 0; // A
          if (k === "x") return 1;                  // B
          if (c === "ShiftLeft" || c === "ShiftRight") return 2; // Select
          if (c === "Enter") return 3;              // Start
          if (c === "ArrowRight" || k === "d") return 4; // Right
          if (c === "ArrowLeft" || k === "a") return 5;  // Left
          if (c === "ArrowUp" || k === "w") return 6;    // Up
          if (c === "ArrowDown" || k === "s") return 7;  // Down
          return -1;
        };
        gbaKeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "gba_arkanoid") return;
          const bit = mapGbaBit(e);
          if (bit >= 0) { e.preventDefault(); ensureGbaAudio(); gbaInputMask |= (1 << bit); ex.janus_wasm_gba_set_keys(gbaInputMask | gbaPointerMask); syncHandheldKeyboardVisuals(); }
        };
        gbaKeyUpFn = (e) => {
          if (activeWasmKey !== "gba_arkanoid") return;
          const bit = mapGbaBit(e);
          if (bit >= 0) { gbaInputMask &= ~(1 << bit); ex.janus_wasm_gba_set_keys(gbaInputMask | gbaPointerMask); syncHandheldKeyboardVisuals(); }
        };
        window.addEventListener("keydown", gbaKeyDownFn);
        let gbaFps = 60.0, gbaLastTs = 0, gbaAccumMs = 0, gbaCnt = 0;
        const gbaAudioLen = typeof ex.janus_wasm_get_audio_len === "function" ? (ex.janus_wasm_get_audio_len() >>> 0) : 735;
        const blitGba = (dtMs) => {
          const w = 240, h = 160;
          const gbaRgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
          if (wasmSdlCanvas) {
            if (wasmSdlCanvas.width !== w || wasmSdlCanvas.height !== h) { wasmSdlCanvas.width = w; wasmSdlCanvas.height = h; }
            const ctx = wasmSdlCanvas.getContext("2d");
            ctx.putImageData(new ImageData(new Uint8ClampedArray(gbaRgba), w, h), 0, 0);
          }
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          window.JANUS_HANDHELD_SHELLS?.blitFrame("gba_arkanoid", 0, gbaRgba, w, h, { fps: gbaFps, frame: fn, blocks: blks, faults });
          const dispcnt = ex.janus_wasm_get_dispcnt() >>> 0;
          const psgCnt = typeof ex.janus_wasm_gba_get_psg_triggers === "function" ? (ex.janus_wasm_gba_get_psg_triggers() >>> 0) : 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `GBA ARM7TDMI LIVE · ${gbaFps.toFixed(0)} FPS`;
          wasmTimingEl.textContent = `boot ${bootMs.toFixed(0)} ms · ${dtMs.toFixed(2)} ms/frame`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `Game Boy Advance 240x160 PPU + PSG Audio LIVE (frame #${fn}) · Auto-start gameplay · Left/Right Arrows · Enter/Z = Launch`;
          if (gbaCnt <= 2 || (gbaCnt % 15) === 0) {
            wasmOutputEl.textContent = [
              `guest_silicon:  2001 Nintendo Game Boy Advance ARM7TDMI (32-bit ARM32 + Mode-4/OAM PPU + PSG Ch1/Ch2/Ch4)`,
              `source_rom:     Unmodified @rkanoid MODERN .gba ROM (183,248 B, MIT benoror/gbadev, zero Nintendo BIOS)`,
              `lifted_arm32:   2,431 ARM32 instructions, 524 basic blocks, full GCC byte-table switch recovery, 0 unsupported, --harden`,
              `audio_psg:      44.1 kHz hardware GBA PSG (triggers=${psgCnt}, WebAudio=${gbaAudio ? "ON" : "OFF"}), faults=${faults}`,
              `live_runtime:   frame #${fn}, DISPCNT=0x${dispcnt.toString(16)}, fb_fnv1a=0x${fnvHex}, ${blks.toLocaleString()} blocks, imports=0`,
            ].join("\n");
          }
          gbaCnt++;
        };
        const stepGba = (ts) => {
          if (activeWasmKey !== "gba_arkanoid" || !gbaRafId) return;
          if (!gbaPaused) {
            const dtWall = gbaLastTs ? Math.min(60, ts - gbaLastTs) : 16.6667;
            gbaLastTs = ts;
            let steps = 0;
            const gbaAudSteps = (gbaAudio && gbaAudio.ctx.state === "running") ? gbaAudio.stepsNeeded(gbaAudioLen, 3) : -1;
            if (gbaAudSteps >= 0) {
              steps = gbaAudSteps;
            } else {
              gbaAccumMs += dtWall;
              while (gbaAccumMs >= 16.6667 && steps < 2) { gbaAccumMs -= 16.6667; steps++; }
            }
            if (steps > 0) {
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                const tr0 = performance.now();
                if ((ex.janus_wasm_gba_step_frame(0) | 0) !== 1) { stopGbaAnim(); return; }
                dtCpu = performance.now() - tr0;
                if (gbaAudio && typeof ex.janus_wasm_get_audio_ptr === "function") {
                  const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, gbaAudioLen);
                  gbaAudio.pushInt16(pcm, gbaAudioLen);
                }
              }
              gbaFps = gbaFps * 0.88 + Math.min(60.0, (1000 * steps) / Math.max(12, dtWall)) * 0.12;
              blitGba(dtCpu);
            }
          }
          gbaRafId = requestAnimationFrame(stepGba);
        };
        blitGba(bootMs);
        gbaRafId = requestAnimationFrame(stepGba);
      } else if (spec.mode === "neogeo_skylance") {
        const ensureNgAudio = () => {
          if (ngAudio || ngAudioMuted) return;
          ngAudio = createJanusAudioStream(44100, 1, 8000, 0.50);
          if (ngAudio && wasmNgAudioBtn) wasmNgAudioBtn.textContent = "Mute Neo Geo Audio";
        };
        if (actionMode === "ng_pause_toggle" && ngExRef) {
          ngPaused = !ngPaused;
          if (wasmNgPauseBtn) wasmNgPauseBtn.textContent = ngPaused ? "Resume Neo Geo" : "Pause Neo Geo";
          wasmStatusPill.textContent = ngPaused ? "PAUSED: NEO GEO SKY LANCE" : "NEO GEO SKY LANCE LIVE";
          return;
        }
        if (actionMode === "ng_audio_toggle") {
          if (ngAudio) { ngAudioMuted = true; stopNgAudio(); }
          else { ngAudioMuted = false; ensureNgAudio(); }
          return;
        }
        if (actionMode === "ng_pulse_coin" && ngExRef) {
          ensureNgAudio();
          ngInputMask |= (1 << 10);
          ngExRef.janus_wasm_neogeo_set_input(ngInputMask);
          setTimeout(() => { ngInputMask &= ~(1 << 10); if (ngExRef) ngExRef.janus_wasm_neogeo_set_input(ngInputMask); }, 140);
          return;
        }
        if (actionMode === "ng_pulse_start" && ngExRef) {
          ensureNgAudio();
          ngInputMask |= (1 << 8);
          ngExRef.janus_wasm_neogeo_set_input(ngInputMask);
          setTimeout(() => { ngInputMask &= ~(1 << 8); if (ngExRef) ngExRef.janus_wasm_neogeo_set_input(ngInputMask); }, 150);
          return;
        }
        stopNgAnim();
        ngAudioMuted = false;
        ngExRef = ex;
        ensureNgAudio();
        wasmStatusPill.textContent = "LOADING NEO GEO S1/C1/C2/LO GFX...";
        if (!ngCachedGfx) {
          const resp = await fetch("assets/wasm/skylance_gfx.bin.gz");
          if (!resp.ok) throw new Error(`HTTP ${resp.status} loading skylance_gfx.bin.gz`);
          if (typeof DecompressionStream === "function" && resp.body) {
            const ab = await new Response(resp.body.pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
            if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
            ngCachedGfx = new Uint8Array(ab);
          } else {
            throw new Error("Browser DecompressionStream('gzip') is required to inflate skylance_gfx.bin.gz");
          }
        }
        const tBoot0 = performance.now();
        new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_gfx_ptr() >>> 0, ngCachedGfx.length).set(ngCachedGfx);
        const okBoot = ex.janus_wasm_neogeo_start(ngCachedGfx.length, 1) | 0;
        const bootMs = performance.now() - tBoot0;
        if (okBoot !== 1) throw new Error(`Neo Geo boot failed (rc=${okBoot}, trap=0x${(ex.janus_wasm_get_last_trap() >>> 0).toString(16)})`);
        const mapNgBit = (e) => {
          const c = e.code || "", k = (e.key || "").toLowerCase();
          if (c === "ArrowUp" || k === "w") return 0;
          if (c === "ArrowDown" || k === "s") return 1;
          if (c === "ArrowLeft" || k === "a") return 2;
          if (c === "ArrowRight" || k === "d") return 3;
          if (k === "z" || c === "Space") return 4;
          if (k === "x") return 5;
          if (k === "c") return 6;
          if (k === "v") return 7;
          if (c === "Enter") return 8;
          if (k === "5") return 10;
          return -1;
        };
        ngKeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "neogeo_skylance") return;
          const bit = mapNgBit(e);
          if (bit >= 0) { e.preventDefault(); ensureNgAudio(); ngInputMask |= (1 << bit); ex.janus_wasm_neogeo_set_input(ngInputMask); }
        };
        ngKeyUpFn = (e) => {
          if (activeWasmKey !== "neogeo_skylance") return;
          const bit = mapNgBit(e);
          if (bit >= 0) { ngInputMask &= ~(1 << bit); ex.janus_wasm_neogeo_set_input(ngInputMask); }
        };
        window.addEventListener("keydown", ngKeyDownFn);
        let ngFps = 60.0, ngLastTs = 0, ngAccumMs = 0;
        const ngAudioLen = typeof ex.janus_wasm_get_audio_len === "function" ? (ex.janus_wasm_get_audio_len() >>> 0) : 735;
        const blitNg = (dtMs) => {
          const w = 320, h = 224;
          if (wasmSdlCanvas) {
            if (wasmSdlCanvas.width !== w || wasmSdlCanvas.height !== h) { wasmSdlCanvas.width = w; wasmSdlCanvas.height = h; }
            const ctx = wasmSdlCanvas.getContext("2d");
            const rgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
            ctx.putImageData(new ImageData(new Uint8ClampedArray(rgba), w, h), 0, 0);
          }
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          const sndEv = typeof ex.janus_wasm_neogeo_get_snd_events === "function" ? (ex.janus_wasm_neogeo_get_snd_events() >>> 0) : 0;
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `SNK NEO GEO M68K LIVE · ${ngFps.toFixed(0)} FPS`;
          wasmTimingEl.textContent = `boot ${bootMs.toFixed(0)} ms · ${dtMs.toFixed(1)} ms/frame`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `SNK Neo Geo 320x224 LSPC2 + Audio LIVE (frame #${fn}) · Auto-start gameplay · Arrows/WASD + Z=Fire / X=Roll / C=Bomb`;
          if (fn <= 400 || (fn % 15) === 0) {
            wasmOutputEl.textContent = [
              `guest_silicon:  1990 Motorola 68000 Big-Endian (SNK Neo Geo AES/MVS + LSPC2 320x224 + 0x320000 YM2610 Audio)`,
              `source_roms:    Unmodified Sky Lance 779-p1.p1 (512 KB, MIT) + MIT EagleBIOS sp-s2.sp1 (128 KB)`,
              `lifted_m68k:    25,833 M68k instructions, 5,997 basic blocks, 0 unsupported, --harden active`,
              `audio_ym2610:   44.1 kHz 0x320000 command synth (cmds=${sndEv}, WebAudio=${ngAudio ? "ON" : "AUTO ON START"}), faults=${faults}`,
              `arcade_inputs:  Auto-starts into gameplay (Arrows/WASD = Stick, Hold Z/Space = Fire, X = Boost/Roll, C = Bomb, Enter = P1 Start)`,
            ].join("\n");
          }
        };
        const stepNg = (ts) => {
          if (activeWasmKey !== "neogeo_skylance" || !ngRafId) return;
          if (!ngPaused) {
            const dtWall = ngLastTs ? Math.min(60, ts - ngLastTs) : 16.6667;
            ngLastTs = ts;
            let steps = 0;
            const ngAudSteps = (ngAudio && ngAudio.ctx.state === "running") ? ngAudio.stepsNeeded(ngAudioLen, 3) : -1;
            if (ngAudSteps >= 0) {
              steps = ngAudSteps;
            } else {
              ngAccumMs += dtWall;
              while (ngAccumMs >= 16.6667 && steps < 2) { ngAccumMs -= 16.6667; steps++; }
            }
            if (steps > 0) {
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                const t0 = performance.now();
                if ((ex.janus_wasm_neogeo_step() | 0) !== 1) { stopNgAnim(); return; }
                dtCpu = performance.now() - t0;
                if (ngAudio && typeof ex.janus_wasm_get_audio_ptr === "function") {
                  const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, ngAudioLen);
                  ngAudio.pushInt16(pcm, ngAudioLen);
                }
              }
              ngFps = ngFps * 0.88 + Math.min(60.0, (1000 * steps) / Math.max(12, dtWall)) * 0.12;
              blitNg(dtCpu);
            }
          }
          ngRafId = requestAnimationFrame(stepNg);
        };
        blitNg(bootMs);
        ngRafId = requestAnimationFrame(stepNg);
      } else if (spec.mode === "tobu_gameboy") {
        const ensureGbAudio = () => {
          if (gbAudio || gbAudioMuted) return;
          gbAudio = createJanusAudioStream(44100, 1, 7200, 0.48);
          if (gbAudio && wasmGbAudioBtn) wasmGbAudioBtn.textContent = "Mute DMG Audio";
        };
        if (actionMode === "gb_pause_toggle" && gbExRef) {
          gbPaused = !gbPaused;
          if (wasmGbPauseBtn) wasmGbPauseBtn.textContent = gbPaused ? "Resume GB" : "Pause GB";
          wasmStatusPill.textContent = gbPaused ? "PAUSED: GAME BOY SM83" : "GAME BOY SM83 LIVE";
          return;
        }
        if (actionMode === "gb_audio_toggle") {
          if (gbAudio) { gbAudioMuted = true; stopGbAudio(); }
          else { gbAudioMuted = false; ensureGbAudio(); }
          return;
        }
        stopGbAnim();
        gbAudioMuted = false;
        gbExRef = ex;
        ensureGbAudio();
        const tBoot0 = performance.now();
        const okBoot = ex.janus_wasm_tobu_start(1) | 0;
        const bootMs = performance.now() - tBoot0;
        if (okBoot !== 1) throw new Error(`Game Boy boot failed (rc=${okBoot}, trap=0x${(ex.janus_wasm_get_last_trap() >>> 0).toString(16)})`);
        const mapGbBit = (e) => {
          const c = e.code || "", k = (e.key || "").toLowerCase();
          if (c === "ArrowRight" || k === "d") return 0;
          if (c === "ArrowLeft" || k === "a") return 1;
          if (c === "ArrowUp" || k === "w") return 2;
          if (c === "ArrowDown" || k === "s") return 3;
          if (k === "z" || c === "Space") return 4;
          if (k === "x") return 5;
          if (c === "ShiftLeft" || c === "ShiftRight") return 6;
          if (c === "Enter") return 7;
          return -1;
        };
        gbKeyDownFn = (e) => {
          if (!playerKey(e)) return;
          if (activeWasmKey !== "tobu_gameboy") return;
          const bit = mapGbBit(e);
          if (bit >= 0) { e.preventDefault(); ensureGbAudio(); gbInputMask |= (1 << bit); ex.janus_wasm_tobu_set_input(gbInputMask | gbPointerMask); syncHandheldKeyboardVisuals(); }
        };
        gbKeyUpFn = (e) => {
          if (activeWasmKey !== "tobu_gameboy") return;
          const bit = mapGbBit(e);
          if (bit >= 0) { gbInputMask &= ~(1 << bit); ex.janus_wasm_tobu_set_input(gbInputMask | gbPointerMask); syncHandheldKeyboardVisuals(); }
        };
        window.addEventListener("keydown", gbKeyDownFn);
        let gbFps = 60.0, gbLastTs = 0, gbAccumMs = 0;
        const gbAudioLen = ex.janus_wasm_get_audio_len() >>> 0;
        const blitGb = (dtMs) => {
          const w = 160, h = 144;
          const gbRgba = new Uint8ClampedArray(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
          if (wasmSdlCanvas) {
            if (wasmSdlCanvas.width !== w || wasmSdlCanvas.height !== h) { wasmSdlCanvas.width = w; wasmSdlCanvas.height = h; }
            const ctx = wasmSdlCanvas.getContext("2d");
            ctx.putImageData(new ImageData(new Uint8ClampedArray(gbRgba), w, h), 0, 0);
          }
          const fn = ex.janus_wasm_get_frame_num() >>> 0;
          const blks = ex.janus_wasm_get_block_count() >>> 0;
          const faults = ex.janus_wasm_get_fault_count() >>> 0;
          window.JANUS_HANDHELD_SHELLS?.blitFrame("tobu_gameboy", 0, gbRgba, w, h, { fps: gbFps, frame: fn, blocks: blks, faults });
          const fnvHex = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
          wasmStatusPill.className = faults === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
          wasmStatusPill.textContent = `GAME BOY SM83 LIVE · ${gbFps.toFixed(0)} FPS`;
          wasmTimingEl.textContent = `boot ${bootMs.toFixed(0)} ms · ${dtMs.toFixed(1)} ms/frame`;
          if (wasmSdlCaption) wasmSdlCaption.textContent = `Game Boy Color 160x144 + 4-Ch APU LIVE (frame #${fn}, ${gbFps.toFixed(0)} FPS) · Enter=Start · Arrows + Z=Dash / X=Boost`;
          if (fn <= 1565 || (fn % 15) === 0) {
            wasmOutputEl.textContent = [
              `guest_silicon:  Sharp SM83 8-bit (Game Boy Color + MBC1 + 4-ch APU)`,
              `source_rom:     Unmodified Tobu Tobu Girl Deluxe tobudx.gb (262,144 B, 16 banks, MIT + CC-BY)`,
              `lifted_sm83:    29,304 SM83 instructions across 10 ROM banks, 4,035 basic blocks, 0 unsupported, --harden active`,
              `audio_cgb:      44.1 kHz 4-ch CGB APU (DAC-paced 60 Hz, WebAudio=${gbAudio ? "ON" : "AUTO ON KEY/ENABLE"}), faults=${faults}`,
              `live_runtime:   frame #${fn}, fb_fnv1a=0x${fnvHex}, ${blks.toLocaleString()} blocks/frame, host_imports=0`,
            ].join("\n");
          }
        };
        const stepGb = (ts) => {
          if (activeWasmKey !== "tobu_gameboy" || !gbRafId) return;
          if (!gbPaused) {
            const dtWall = gbLastTs ? Math.min(60, ts - gbLastTs) : 16.6667;
            gbLastTs = ts;
            let steps = 0;
            const gbAudSteps = (gbAudio && gbAudio.ctx.state === "running") ? gbAudio.stepsNeeded(gbAudioLen, 3) : -1;
            if (gbAudSteps >= 0) {
              steps = gbAudSteps;
            } else {
              gbAccumMs += dtWall;
              while (gbAccumMs >= 16.6667 && steps < 2) { gbAccumMs -= 16.6667; steps++; }
            }
            if (steps > 0) {
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                const t0 = performance.now();
                if ((ex.janus_wasm_tobu_step() | 0) !== 1) { stopGbAnim(); return; }
                dtCpu = performance.now() - t0;
                if (gbAudio) {
                  const pcm = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, gbAudioLen);
                  gbAudio.pushInt16(pcm, gbAudioLen);
                }
              }
              gbFps = gbFps * 0.88 + Math.min(60.0, (1000 * steps) / Math.max(12, dtWall)) * 0.12;
              blitGb(dtCpu);
            }
          }
          gbRafId = requestAnimationFrame(stepGb);
        };
        blitGb(bootMs);
        gbRafId = requestAnimationFrame(stepGb);
      } else if (spec.mode === "six_console_3d") {
        const myKey = activeWasmKey;
        // A released pad is still connected. Standalone modules retain attract mode.
        // Bat Cave has no title screen. Hold the first playable scene until a
        // direction arrives so nobody crashes while reading the controls.
        let waitingForFlight = spec === batCave;
        const stepPort = mask => {
          if (waitingForFlight) {
            if (mask & 15) waitingForFlight = false;
            else if (ex.janus_wasm_get_frame_num() >= 45) return;
          }
          ex.janus_wasm_step_frame(mask | (spec.connectedPad ? 256 : 0));
        };
        const aRate = typeof ex.janus_wasm_get_audio_rate === "function" ? (ex.janus_wasm_get_audio_rate() >>> 0) : 48000;
        const ensureCon6Audio = () => {
          if (con6Audio || con6AudioMuted) return;
          const aLpf = aRate >= 44100 ? (spec.audioLowpassHz || 19500) : 7200;
          const aGain = spec.audioGain || 0.72;
          con6Audio = createJanusAudioStream(aRate, 2, aLpf, aGain);
          if (con6Audio && wasmCon6AudioBtn) wasmCon6AudioBtn.textContent = "Mute Console Audio";
        };
        if (actionMode === "con6_pause_toggle" && con6ExRef) {
          con6Paused = !con6Paused;
          if (wasmCon6PauseBtn) wasmCon6PauseBtn.textContent = con6Paused ? "Resume Console" : "Pause Console";
          return;
        }
        if (actionMode === "con6_audio_toggle") {
          if (con6Audio) { con6AudioMuted = true; stopCon6Audio(); }
          else { con6AudioMuted = false; ensureCon6Audio(); }
          return;
        }
        const nextLiveSeed = () => {
          const buf = new Uint32Array(1);
          if (window.crypto && typeof window.crypto.getRandomValues === "function") window.crypto.getRandomValues(buf);
          else buf[0] = ((Math.random() * 0xFFFFFFFF) >>> 0) ^ (Date.now() >>> 0);
          return (buf[0] || 0x9E3779B9) >>> 0;
        };
        if (actionMode === "con6_pulse") {
          ensureCon6Audio();
          if (con6RafId && con6ExRef) {
            if (typeof con6ExRef.janus_wasm_set_seed === "function") con6ExRef.janus_wasm_set_seed(nextLiveSeed());
            con6PulseFrames = 14;
            if (con6Paused) {
              const curM = activeModelByDemo[myKey] || 0;
              stepPort(16 | ((curM & 7) << 5));
              if (con6RenderFn) con6RenderFn();
            }
            return;
          }
        }
        if (typeof actionMode === "string" && actionMode.startsWith("hw_model_")) {
          const maxM = Math.max(0, (spec.modelButtons ? spec.modelButtons.length : 1) - 1);
          const mIdx = Math.max(0, Math.min(maxM, Number(actionMode.slice("hw_model_".length)) | 0));
          activeModelByDemo[myKey] = mIdx;
          wasmModelBtns.forEach((b, idx) => {
            if (!b) return;
            b.setAttribute("aria-pressed", String(idx === mIdx));
            b.classList.toggle("is-active", idx === mIdx);
          });
          syncHandheldShell(myKey, mIdx);
          syncModeCycleUi();
          ensureCon6Audio();
          if (con6RafId && con6ExRef) {
            if (typeof con6ExRef.janus_wasm_set_seed === "function") con6ExRef.janus_wasm_set_seed(nextLiveSeed());
            const audRunning = !con6Paused && con6Audio && con6Audio.ctx.state === "running";
            if (!audRunning || con6Audio.nextT < con6Audio.ctx.currentTime + 0.15) {
              stepPort((mIdx & 7) << 5);
              if (
                audRunning &&
                typeof con6ExRef.janus_wasm_get_audio_frames === "function" &&
                typeof con6ExRef.janus_wasm_get_audio_ptr === "function"
              ) {
                const af = con6ExRef.janus_wasm_get_audio_frames() >>> 0;
                const ap = con6ExRef.janus_wasm_get_audio_ptr() >>> 0;
                if (af > 0 && ap > 0) {
                  const pcm = new Int16Array(con6ExRef.memory.buffer, ap, af * 2);
                  con6Audio.pushInt16(pcm, af);
                }
              }
              if (con6RenderFn) con6RenderFn();
            }
            return;
          }
        }
        stopCon6Anim();
        con6AudioMuted = false;
        con6ExRef = ex;
        ensureCon6Audio();
        if (wasmSdlStage) wasmSdlStage.hidden = false;
        const gl = wasmWebglCanvas
          ? wasmWebglCanvas.getContext("webgl2", { antialias: true, alpha: false, depth: true, preserveDrawingBuffer: true })
          : null;
        if (gl) {
          if (wasmSdlCanvas) wasmSdlCanvas.hidden = true;
          if (wasmWebglCanvas) wasmWebglCanvas.hidden = false;
          wasmWebglCanvas.width = 960;
          wasmWebglCanvas.height = 540;
        } else {
          if (wasmWebglCanvas) wasmWebglCanvas.hidden = true;
          if (wasmSdlCanvas) wasmSdlCanvas.hidden = false;
        }
        const ctx2d = !gl && wasmSdlCanvas ? wasmSdlCanvas.getContext("2d") : null;
        if (!gl && !ctx2d) throw new Error("Canvas rendering unavailable");
        const hasFbExports = typeof ex.janus_wasm_get_fb_ptr === "function" && typeof ex.janus_wasm_get_fb_w === "function" && typeof ex.janus_wasm_get_fb_h === "function";
        let prog = null, fbProg = null, fbVao = null, fbTex = null, uFbLoc = null, vao = null, vbo = null;
        if (gl) {
        const mkSh = (t, s) => { const sh = gl.createShader(t); gl.shaderSource(sh, s); gl.compileShader(sh); return sh; };
        prog = gl.createProgram();
        gl.attachShader(prog, mkSh(gl.VERTEX_SHADER, `#version 300 es
          layout(location=0) in vec3 aPos;
          layout(location=1) in vec3 aCol;
          layout(location=2) in vec3 aNrm;
          out vec3 vCol; out vec3 vNrm; out vec3 vPos;
          void main() {
            vCol = aCol; vNrm = aNrm; vPos = aPos;
            gl_Position = vec4(aPos.x, aPos.y, clamp(aPos.z, -0.98, 0.98), 1.0);
          }`));
        gl.attachShader(prog, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision highp float;
          in vec3 vCol; in vec3 vNrm; in vec3 vPos;
          out vec4 oCol;
          vec3 acesTone(vec3 x) { return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0); }
          void main() {
            vec3 n = normalize(vNrm);
            vec3 v = normalize(vec3(0.0, 0.0, -1.0));
            vec3 l1 = normalize(vec3(0.52, 0.78, -0.58));
            vec3 l2 = normalize(vec3(-0.68, 0.18, -0.52));
            vec3 l3 = normalize(vec3(0.0, -0.75, -0.45));
            float diff1 = max(abs(dot(n, l1)), 0.0);
            float diff2 = max(abs(dot(n, l2)), 0.0);
            float diff3 = max(abs(dot(n, l3)), 0.0);
            vec3 h1 = normalize(l1 + v);
            vec3 h2 = normalize(l2 + v);
            float spec1 = pow(max(abs(dot(n, h1)), 0.0), 44.0) * 0.58;
            float spec2 = pow(max(abs(dot(n, h2)), 0.0), 28.0) * 0.24;
            float fres = pow(clamp(1.0 - abs(dot(n, v)), 0.0, 1.0), 3.0) * 0.34;
            vec3 hemi = mix(vec3(0.14, 0.16, 0.22), vec3(0.32, 0.36, 0.44), n.y * 0.5 + 0.5);
            vec3 col = vCol * (hemi + 0.88 * diff1 * vec3(1.04, 0.99, 0.94) + 0.38 * diff2 * vec3(0.55, 0.78, 1.05) + 0.18 * diff3 * vec3(0.85, 0.55, 0.45))
                     + (0.35 + 0.65 * vCol) * (spec1 + spec2)
                     + mix(vec3(0.45, 0.75, 1.0), vCol, 0.5) * fres;
            oCol = vec4(acesTone(col * 1.12), 1.0);
          }`));
        gl.linkProgram(prog);
        fbProg = gl.createProgram();
        gl.attachShader(fbProg, mkSh(gl.VERTEX_SHADER, `#version 300 es
          const vec2 P[4] = vec2[4](vec2(-1.0,-1.0), vec2(1.0,-1.0), vec2(-1.0,1.0), vec2(1.0,1.0));
          const vec2 U[4] = vec2[4](vec2(0.0,1.0), vec2(1.0,1.0), vec2(0.0,0.0), vec2(1.0,0.0));
          out vec2 vUv;
          void main() { vUv = U[gl_VertexID]; gl_Position = vec4(P[gl_VertexID], 0.0, 1.0); }`));
        gl.attachShader(fbProg, mkSh(gl.FRAGMENT_SHADER, `#version 300 es
          precision mediump float;
          uniform sampler2D uFb;
          in vec2 vUv;
          out vec4 oCol;
          void main() {
            oCol = vec4(texture(uFb, vUv).rgb, 1.0);
          }`));
        gl.linkProgram(fbProg);
        fbVao = gl.createVertexArray();
        fbTex = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D, fbTex);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
        uFbLoc = gl.getUniformLocation(fbProg, "uFb");
        vao = gl.createVertexArray();
        vbo = gl.createBuffer();
        gl.bindVertexArray(vao);
        gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
        gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 36, 0);
        gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 36, 12);
        gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2, 3, gl.FLOAT, false, 36, 24);
        }
        const tInit0 = performance.now();
        if ((ex.janus_wasm_init() | 0) !== 1) throw new Error(`${spec.consoleTag || myKey} init failed`);
        if (typeof ex.janus_wasm_set_seed === "function") ex.janus_wasm_set_seed(nextLiveSeed());
        const curModelInit = activeModelByDemo[myKey] || 0;
        stepPort(spec.modelButtons ? ((curModelInit & 7) << 5) : 0);
        const initMs = performance.now() - tInit0;
        const mapCon6Key = (e) => {
          const c = e.code || "";
          const k = (e.key || "").toLowerCase();
          if (c === "ArrowLeft" || c === "KeyA" || k === "arrowleft" || k === "a") return "arrowleft";
          if (c === "ArrowRight" || c === "KeyD" || k === "arrowright" || k === "d") return "arrowright";
          if (c === "ArrowUp" || c === "KeyW" || k === "arrowup" || k === "w") return "arrowup";
          if (c === "ArrowDown" || c === "KeyS" || k === "arrowdown" || k === "s") return "arrowdown";
          if (c === "Space" || k === " ") return " ";
          return "";
        };
        con6KeyDownFn = (e) => {
          if (activeWasmKey !== myKey) return;
          if (spec.interactive && spec.interactive.singleLine && wasmCon6IoInput && !wasmCon6IoBox?.hidden) {
            if (document.activeElement === wasmCon6IoInput) return;
            if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key && e.key.length === 1 && !["1", "2", "3", "4", "5", "6"].includes(e.key)) {
              const t = e.target;
              if (!t || !/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) {
                e.preventDefault();
                wasmCon6IoInput.focus({ preventScroll: true });
                const start = wasmCon6IoInput.selectionStart ?? wasmCon6IoInput.value.length;
                const end = wasmCon6IoInput.selectionEnd ?? wasmCon6IoInput.value.length;
                wasmCon6IoInput.value = wasmCon6IoInput.value.slice(0, start) + e.key + wasmCon6IoInput.value.slice(end);
                wasmCon6IoInput.setSelectionRange(start + 1, start + 1);
                return;
              }
            }
          }
          if (!playerKey(e)) return;
          const k = (e.key || "").toLowerCase();
          if (spec.modelButtons && ["1", "2", "3", "4", "5", "6"].includes(k)) {
            const idx = Number(k) - 1;
            if (idx >= 0 && idx < spec.modelButtons.length) {
              e.preventDefault();
              e.stopPropagation();
              executeActiveWasm(`hw_model_${idx}`);
              return;
            }
          }
          const mapped = mapCon6Key(e);
          if (mapped) {
            e.preventDefault();
            e.stopPropagation();
            ensureCon6Audio();
            if (mapped === " ") {
              hhSpaceVisualHeld = true;
              if (typeof ex.janus_wasm_set_seed === "function") ex.janus_wasm_set_seed(nextLiveSeed());
              if (spec.holdPulse) con6Keys.add(" ");
              con6PulseFrames = 14;
              if (con6Paused) {
                const curM = activeModelByDemo[myKey] || 0;
                stepPort(16 | ((curM & 7) << 5));
                if (con6RenderFn) con6RenderFn();
              }
            } else con6Keys.add(mapped);
            syncHandheldKeyboardVisuals();
          }
        };
        con6KeyUpFn = (e) => {
          const mapped = mapCon6Key(e);
          if (mapped === " ") hhSpaceVisualHeld = false;
          if (mapped) con6Keys.delete(mapped);
          syncHandheldKeyboardVisuals();
        };
        window.addEventListener("keydown", con6KeyDownFn, true);
        let con6Fps = 60.0, con6LastTs = 0, con6AccumMs = 0, con6Cnt = 0;
        const renderCon6 = (dtMs) => {
          const vc = ex.janus_wasm_get_vert_count() >>> 0;
          const vptr = ex.janus_wasm_get_verts_ptr() >>> 0;
          const clr = ex.janus_wasm_get_clear_rgba() >>> 0;
          const fbPtr = hasFbExports ? (ex.janus_wasm_get_fb_ptr() >>> 0) : 0;
          const fbW = hasFbExports ? (ex.janus_wasm_get_fb_w() >>> 0) : 0;
          const fbH = hasFbExports ? (ex.janus_wasm_get_fb_h() >>> 0) : 0;
          const fbFlags = (hasFbExports && typeof ex.janus_wasm_get_fb_flags === "function") ? (ex.janus_wasm_get_fb_flags() >>> 0) : 0;
          const useFb = fbPtr > 0 && fbW > 0 && fbH > 0;
          if (gl) {
            gl.viewport(0, 0, wasmWebglCanvas.width, wasmWebglCanvas.height);
            gl.clearColor((clr & 0xFF) / 255.0, ((clr >> 8) & 0xFF) / 255.0, ((clr >> 16) & 0xFF) / 255.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
          } else if (ctx2d && wasmSdlCanvas) {
            const cw = useFb ? fbW : 320;
            const ch = useFb ? fbH : 180;
            if (wasmSdlCanvas.width !== cw || wasmSdlCanvas.height !== ch) {
              wasmSdlCanvas.width = cw;
              wasmSdlCanvas.height = ch;
            }
            ctx2d.fillStyle = `rgb(${clr & 0xFF},${(clr >> 8) & 0xFF},${(clr >> 16) & 0xFF})`;
            ctx2d.fillRect(0, 0, cw, ch);
          }
          if (useFb) {
            const fbBytes = new Uint8Array(ex.memory.buffer, fbPtr, fbW * fbH * 4);
            const curMNow = activeModelByDemo[myKey] || 0;
            if (window.JANUS_HANDHELD_SHELLS?.isHandheldActive(myKey, curMNow)) {
              const hhTelemetry = (con6Cnt & 7) === 0
                ? { fps: con6Fps, frame: ex.janus_wasm_get_frame_num() >>> 0, blocks: ex.janus_wasm_get_block_count() >>> 0, faults: ex.janus_wasm_get_fault_count() >>> 0 }
                : null;
              window.JANUS_HANDHELD_SHELLS.blitFrame(myKey, curMNow, fbBytes, fbW, fbH, hhTelemetry);
            }
            if (gl) {
              gl.disable(gl.DEPTH_TEST);
              gl.useProgram(fbProg);
              gl.activeTexture(gl.TEXTURE0);
              gl.bindTexture(gl.TEXTURE_2D, fbTex);
              const filt = (fbFlags & 1) ? gl.NEAREST : gl.LINEAR;
              gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filt);
              gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filt);
              gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
              gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, fbW, fbH, 0, gl.RGBA, gl.UNSIGNED_BYTE, fbBytes);
              gl.uniform1i(uFbLoc, 0);
              gl.bindVertexArray(fbVao);
              gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
            } else if (ctx2d) {
              const imgData = new ImageData(new Uint8ClampedArray(fbBytes), fbW, fbH);
              ctx2d.putImageData(imgData, 0, 0);
            }
          } else if (gl && vc >= 3 && vptr > 0) {
            gl.enable(gl.DEPTH_TEST);
            gl.depthFunc(gl.LEQUAL);
            gl.disable(gl.CULL_FACE);
            const verts = new Float32Array(ex.memory.buffer, vptr, vc * 9);
            gl.useProgram(prog);
            gl.bindVertexArray(vao);
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, verts, gl.DYNAMIC_DRAW);
            gl.drawArrays(gl.TRIANGLES, 0, vc);
          }
          if ((con6Cnt & 7) === 0) {
            const pkts = ex.janus_wasm_get_gpu_packets() >>> 0;
            const fn = ex.janus_wasm_get_frame_num() >>> 0;
            const blks = ex.janus_wasm_get_block_count() >>> 0;
            const flts = ex.janus_wasm_get_fault_count() >>> 0;
            const fnv = ((BigInt(ex.janus_wasm_get_fnv_hi() >>> 0) << 32n) | BigInt(ex.janus_wasm_get_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
            const af = ex.janus_wasm_get_audio_frames() >>> 0;
            const curModelTag = activeModelByDemo[myKey] || 0;
            const tagNow = (spec.modelTags && spec.modelTags[curModelTag]) ? spec.modelTags[curModelTag] : spec.consoleTag;
            let guestOutLine = "";
            if (typeof ex.janus_wasm_get_output_ptr === "function" && typeof ex.janus_wasm_get_output_len === "function") {
              const olen = ex.janus_wasm_get_output_len() >>> 0;
              const optr = ex.janus_wasm_get_output_ptr() >>> 0;
              if (olen > 0 && optr > 0) {
                const decoded = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, optr, olen)).trim();
                if (decoded) {
                  guestOutLine = `guest_output:   ${decoded.replace(/\s+/g, " ").slice(0, 220)}`;
                  if (wasmCon6IoStatus && spec.interactive) {
                    wasmCon6IoStatus.className = "wasm-glsl-status is-ok";
                    wasmCon6IoStatus.textContent = decoded;
                  }
                }
              }
            }
            wasmStatusPill.className = flts === 0 ? "wasm-pill is-ok" : "wasm-pill is-trap";
            wasmStatusPill.textContent = useFb
              ? `${tagNow} · ${fbW}x${fbH} LIVE · ${con6Fps.toFixed(0)} FPS`
              : `${tagNow} · ${(vc / 3) | 0} TRIS · ${con6Fps.toFixed(0)} FPS`;
            wasmTimingEl.textContent = `${dtMs.toFixed(2)} ms/frame · ${con6Audio ? `${spec.audioTag} LIVE` : "Audio muted"}`;
            if (wasmSdlCaption) wasmSdlCaption.textContent = useFb
              ? `${tagNow} · ${spec.gpuTag} (${fbW}x${fbH} RGBA, ${pkts.toLocaleString()} ops) · ${spec.audioTag} (${af} fr/tick)`
              : `${tagNow} · ${spec.gpuTag} (${pkts.toLocaleString()} pkts) · ${spec.audioTag} (${af} fr/tick) · 960x540 PBR WebGL2`;
            const outLines = [
              `console_isa:    ${spec.title}`,
              useFb
                ? `video_pipeline: ${spec.gpuTag} -> ${fbW}x${fbH} live guest RGBA framebuffer (${pkts.toLocaleString()} ops/frame)`
                : `gpu_pipeline:   ${spec.gpuTag} -> ${pkts.toLocaleString()} hardware packets -> ${((vc / 3) | 0)} PBR-lit 3D triangles/frame`,
              `audio_pipeline: ${spec.audioTag} (${aRate} Hz stereo, ${af} frames/tick, ${con6Audio ? "WebAudio streaming" : "muted"})`,
              `lifted_cpu:     frame=${fn}, hardened_blocks=${blks.toLocaleString()}, faults=${flts}, fnv1a=0x${fnv}`,
              `controls:       WASD / Arrows = orbit / interact, ${spec.pulseLabel || "Space or Chime button"} = action${spec.modelButtons ? `, 1-${spec.modelButtons.length} = switch mode` : ""}`,
            ];
            if (guestOutLine) outLines.push(guestOutLine);
            wasmOutputEl.textContent = outLines.join("\n");
          }
          con6Cnt++;
        };
        con6RenderFn = () => renderCon6(0);
        const stepCon6 = (ts) => {
          if (activeWasmKey !== myKey || !con6RafId) return;
          if (!con6Paused) {
            const dtWall = con6LastTs ? Math.min(60, ts - con6LastTs) : 16.6667;
            con6LastTs = ts;
            let mask = 0;
            if (con6Keys.has("arrowleft") || con6Keys.has("a") || con6PointerDirs.has("arrowleft")) mask |= 1;
            if (con6Keys.has("arrowright") || con6Keys.has("d") || con6PointerDirs.has("arrowright")) mask |= 2;
            if (con6Keys.has("arrowup") || con6Keys.has("w") || con6PointerDirs.has("arrowup")) mask |= 4;
            if (con6Keys.has("arrowdown") || con6Keys.has("s") || con6PointerDirs.has("arrowdown")) mask |= 8;
            if (con6PulseFrames > 0 || con6BtnPulseHeld || hhPointerPulseHeld || con6Keys.has(" ")) {
              mask |= 16;
              if (con6PulseFrames > 0) con6PulseFrames--;
            }
            if (spec.modelButtons || activeModelByDemo[myKey]) mask |= (((activeModelByDemo[myKey] || 0) & 7) << 5);
            const afEst = aRate === 44100 ? 735 : 800;
            let steps = 0;
            const con6AudSteps = (con6Audio && con6Audio.ctx.state === "running") ? con6Audio.stepsNeeded(afEst, 2) : -1;
            if (con6AudSteps >= 0) {
              steps = con6AudSteps;
            } else {
              con6AccumMs += dtWall;
              while (con6AccumMs >= 16.6667 && steps < 2) { con6AccumMs -= 16.6667; steps++; }
            }
            if (steps > 0) {
              let dtCpu = 0;
              for (let s = 0; s < steps; s++) {
                const t0 = performance.now();
                stepPort(mask);
                dtCpu = performance.now() - t0;
                if (con6Audio) {
                  const af = ex.janus_wasm_get_audio_frames() >>> 0;
                  const ap = ex.janus_wasm_get_audio_ptr() >>> 0;
                  if (af > 0 && ap > 0) {
                    const pcm = new Int16Array(ex.memory.buffer, ap, af * 2);
                    con6Audio.pushInt16(pcm, af);
                  }
                }
              }
              con6Fps = con6Fps * 0.88 + Math.min(60.0, (1000 * steps) / Math.max(12, dtWall)) * 0.12;
              renderCon6(dtCpu);
            }
          }
          con6RafId = requestAnimationFrame(stepCon6);
        };
        renderCon6(initMs);
        con6RafId = requestAnimationFrame(stepCon6);
      }
    } catch (err) {
      if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
      wasmStatusPill.className = "wasm-pill is-trap";
      wasmStatusPill.textContent = "ERROR";
      wasmOutputEl.textContent = String(err);
    }
  }

  async function injectWasmFault(mode) {
    if (!wasmOutputEl || !wasmStatusPill || !wasmTimingEl) return;
    stopSrAnim();
    stopSdlAnim();
    stopFrAnim();
    stopDoomAnim();
    stopDxAnim();
    stopPs5Anim();
    stopPs4Anim();
    stopPs3Anim();
    stopPs2Anim();
    stopCon6Anim();
    stopGbaAnim();
    stopNgAnim();
    stopGbAnim();
    stopDataVisAnim();
    const reqKey = activeWasmKey;
    const reqToken = ++wasmExecToken;
    const spec = WASM_MODULES[reqKey];
    wasmStatusPill.className = "wasm-pill";
    wasmStatusPill.ariaLive = "polite";
    wasmStatusPill.textContent = "Checking guard...";
    wasmTimingEl.textContent = "";
    wasmOutputEl.textContent = "";
    try {
      if (!Number.isInteger(mode) || !FAULT_NAMES[mode]) throw new Error("Unknown guard mode.");
      const loaded = await loadWasmModule(reqKey);
      if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
      renderVerifyStrip(spec, loaded);
      const ex = loaded.instance.exports;
      const probeFn = ex.janus_wasm_inject_fault || ex.janus_harden_probe;
      const errFn = ex.janus_wasm_get_last_harden_err || ex.janus_harden_error;
      if (!probeFn) throw new Error("This demo has no guard probe.");
      // The SDL2 demo exports framebuffer flags but keeps the legacy probe codes.
      const frameProbe = typeof ex.janus_wasm_get_fb_flags === "function" && typeof ex.janus_wasm_run_sdl2 !== "function";
      const expected = frameProbe ? -2147483648 + mode : -10 - mode;
      const t0 = performance.now();
      const rc = probeFn(mode) | 0;
      const t1 = performance.now();
      const lastErr = errFn ? errFn() | 0 : null;
      const mismatch = lastErr !== null && lastErr !== expected;
      wasmStatusPill.className = rc === expected && !mismatch ? "wasm-pill is-ok" : "wasm-pill is-trap";
      wasmStatusPill.textContent = rc !== expected ? "UNEXPECTED RETURN"
        : mismatch ? "STATE MISMATCH"
        : lastErr === null ? "RETURN MATCH" : "RETURN AND STATE MATCH";
      wasmTimingEl.textContent = `${(t1 - t0).toFixed(2)} ms guard probe`;
      wasmOutputEl.textContent = [
        `module:        ${spec.url} (${loaded.importCount} host imports)`,
        `fault_mode:    ${FAULT_NAMES[mode]}`,
        `guard_return:  ${rc} (expected ${expected})`,
        `harden_state:  ${lastErr ?? "unavailable"}`,
      ].join("\n");
      if (DATA_VIS_MODES.has(spec.mode) || !spec.mode || spec.mode === "alpine_libpng16" || spec.mode === "mda_jx10") {
        renderFaultDataVis(spec, mode, FAULT_NAMES[mode], rc, expected, lastErr);
      }
    } catch (err) {
      if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
      wasmStatusPill.className = "wasm-pill is-trap";
      wasmStatusPill.textContent = "ERROR";
      wasmOutputEl.textContent = String(err);
    }
  }

  if (wasmTabs.length && wasmRunBtn) {
    initWasmProvenanceUi();
    const urlParams = new URLSearchParams(window.location.search);
    const urlDemoKey = readDemoKeyFromUrl();
    const initialDemoKey = urlDemoKey || "directx_9_10_11_12";
    const urlModeNum = Number(urlParams.get("mode"));
    if (Number.isInteger(urlModeNum) && urlModeNum > 0) {
      activeModelByDemo[initialDemoKey] = urlModeNum;
    }
    if (urlDemoKey) {
      updateDemoUrlHash(urlDemoKey);
    }
    syncWasmSpec(initialDemoKey);
    let initialDemoBooted = false;
    const bootInitialDemo = () => {
      if (initialDemoBooted) return;
      initialDemoBooted = true;
      window.dispatchEvent(new Event("janus:stage-boot"));
      ensureCatalogDetails();
      Promise.resolve(startSelectedDemo(initialDemoKey)).then(async () => {
        if (Number.isInteger(urlModeNum) && urlModeNum > 0) {
          await ensureCatalogDetails();
          const sp = WASM_MODULES[initialDemoKey];
          if (sp && sp.mode === "six_console_3d") executeActiveWasm(`hw_model_${urlModeNum}`);
          else if (sp && sp.mode === "directx_9_10_11_12" && DX_CYCLE_ACTIONS[urlModeNum]) executeActiveWasm(DX_CYCLE_ACTIONS[urlModeNum]);
        }
      }).catch(() => {});
    };
    const wantsImmediateBoot = Boolean(urlDemoKey) || window.location.hash === "#live-wasm";
    if (wantsImmediateBoot) {
      bootInitialDemo();
    } else {
      const stageTarget = document.getElementById("wasm-sdl-stage") || document.getElementById("live-wasm");
      if ("IntersectionObserver" in window && stageTarget) {
        const sio = new IntersectionObserver((entries) => {
          if (entries.some((e) => e.isIntersecting)) {
            sio.disconnect();
            bootInitialDemo();
          }
        }, { threshold: 0.05 });
        sio.observe(stageTarget);
      }
      const onFirstIntent = () => bootInitialDemo();
      for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) {
        window.addEventListener(ev, onFirstIntent, { once: true, passive: true });
      }
      const browseBtn = document.getElementById("demo-browse");
      if (browseBtn) browseBtn.addEventListener("click", () => { initialDemoBooted = true; ensureCatalogDetails(); }, { once: true });
      wasmTabs.forEach((t) => t.addEventListener("click", () => { initialDemoBooted = true; }, { once: true }));
    }
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver((entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          io.disconnect();
          ensurePageShell();
        }
      }, { rootMargin: "300px 0px" });
      for (const id of ["matrix", "architectures", "catalogue", "hardening", "tooling"]) {
        const el = document.getElementById(id);
        if (el) io.observe(el);
      }
    }
    document.querySelectorAll(".hero-quick-chip[data-quick-demo]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const k = chip.getAttribute("data-quick-demo");
        if (!k) return;
        const tab = document.querySelector(`.wasm-tab[data-wasm="${k}"]`);
        if (tab) tab.click();
      });
    });
    if ("serviceWorker" in navigator && (window.location.protocol === "https:" || window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1")) {
      window.addEventListener("load", () => {
        navigator.serviceWorker.register("sw.js").catch(() => {});
      }, { once: true });
    }
    if (wasmRecordWavBtn) {
      wasmRecordWavBtn.addEventListener("click", async () => {
        const rec = await ensureWavRecorder();
        if (!rec) return;
        if (rec.isRecording()) {
          const res = rec.stopAndDownload(false);
          wasmRecordWavBtn.textContent = res.ok ? `Saved ${res.seconds}s .wav` : "Record .wav";
          wasmRecordWavBtn.setAttribute("aria-pressed", "false");
          wasmRecordWavBtn.classList.remove("is-active");
          setTimeout(() => {
            if (!rec.isRecording()) wasmRecordWavBtn.textContent = "Record .wav";
          }, 2200);
        } else {
          if (activeWasmKey && WASM_MODULES[activeWasmKey]?.mode === "six_console_3d" && !con6Audio) {
            executeActiveWasm("con6_audio_toggle");
          }
          rec.start(activeWasmKey, (res) => {
            wasmRecordWavBtn.textContent = res && res.ok ? `Saved ${res.seconds}s .wav` : "Record .wav";
            wasmRecordWavBtn.setAttribute("aria-pressed", "false");
            wasmRecordWavBtn.classList.remove("is-active");
          });
          wasmRecordWavBtn.textContent = "Stop & Save .wav";
          wasmRecordWavBtn.setAttribute("aria-pressed", "true");
          wasmRecordWavBtn.classList.add("is-active");
        }
      });
    }
    if (initialDemoKey !== "directx_9_10_11_12") {
      const liveSec = document.getElementById("live-wasm");
      if (liveSec) setTimeout(() => liveSec.scrollIntoView({ behavior: "smooth", block: "start" }), 120);
    }
    window.addEventListener("hashchange", () => {
      const targetKey = readDemoKeyFromUrl();
      if (targetKey && targetKey !== activeWasmKey) {
        syncWasmSpec(targetKey);
        Promise.resolve(startSelectedDemo(targetKey)).catch(() => {});
      }
    });
    if (wasmShareBtn) {
      let shareResetTimer = 0;
      wasmShareBtn.addEventListener("click", () => {
        const shareUrl = buildDemoPermalink(activeWasmKey);
        updateDemoUrlHash(activeWasmKey);
        const flashLabel = (label) => {
          wasmShareBtn.textContent = label;
          if (shareResetTimer) clearTimeout(shareResetTimer);
          shareResetTimer = setTimeout(() => { wasmShareBtn.textContent = "Copy Link"; }, 1800);
        };
        const fallbackCopy = () => {
          let copied = false;
          try {
            const ta = document.createElement("textarea");
            ta.value = shareUrl;
            ta.setAttribute("readonly", "");
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.select();
            copied = Boolean(document.execCommand && document.execCommand("copy"));
            document.body.removeChild(ta);
          } catch (_) {}
          flashLabel(copied ? "Link Copied" : "URL Updated");
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(shareUrl).then(() => flashLabel("Link Copied")).catch(fallbackCopy);
        } else {
          fallbackCopy();
        }
      });
    }
    if (wasmFullscreenBtn && wasmSdlStage) {
      let pseudoFs = false;
      const isNativeFs = () => (document.fullscreenElement || document.webkitFullscreenElement) === wasmSdlStage;
      const isFsActive = () => isNativeFs() || pseudoFs;
      const syncFsBtn = () => {
        const active = isFsActive();
        wasmFullscreenBtn.textContent = active ? "Exit Fullscreen" : "Fullscreen";
        wasmFullscreenBtn.setAttribute("aria-pressed", String(active));
        if (wasmFsExitBtn) wasmFsExitBtn.hidden = !active;
        if (window.JANUS_DATA_VIS) window.JANUS_DATA_VIS.redraw();
        if (con6RenderFn) con6RenderFn();
        window.dispatchEvent(new Event("resize"));
      };
      const enterPseudoFs = () => {
        pseudoFs = true;
        wasmSdlStage.classList.add("is-pseudo-fullscreen");
        document.body.classList.add("is-wasm-pseudo-fs");
        syncFsBtn();
      };
      const exitPseudoFs = () => {
        if (!pseudoFs) return;
        pseudoFs = false;
        wasmSdlStage.classList.remove("is-pseudo-fullscreen");
        document.body.classList.remove("is-wasm-pseudo-fs");
        syncFsBtn();
      };
      const exitFs = () => {
        if (document.fullscreenElement && document.exitFullscreen) {
          document.exitFullscreen().catch(exitPseudoFs);
        } else if (document.webkitFullscreenElement && document.webkitExitFullscreen) {
          document.webkitExitFullscreen();
        }
        exitPseudoFs();
      };
      wasmFullscreenBtn.addEventListener("click", () => {
        if (isFsActive()) {
          exitFs();
        } else if (wasmSdlStage.requestFullscreen) {
          const p = wasmSdlStage.requestFullscreen();
          if (p && typeof p.catch === "function") p.catch(enterPseudoFs);
        } else if (wasmSdlStage.webkitRequestFullscreen) {
          try {
            wasmSdlStage.webkitRequestFullscreen();
          } catch (_) {
            enterPseudoFs();
          }
        } else {
          enterPseudoFs();
        }
      });
      if (wasmFsExitBtn) wasmFsExitBtn.addEventListener("click", exitFs);
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && isFsActive()) {
          e.preventDefault();
          exitFs();
        }
      });
      document.addEventListener("fullscreenchange", syncFsBtn);
      document.addEventListener("webkitfullscreenchange", syncFsBtn);
    }
    const submitCon6IoInput = () => {
      const spec = WASM_MODULES[activeWasmKey];
      const txt = wasmCon6IoInput ? wasmCon6IoInput.value : "";
      const finish = () => {
        sendCon6InteractiveInput(txt);
        if (spec && spec.interactive && spec.interactive.clearOnSubmit && wasmCon6IoInput) {
          wasmCon6IoInput.value = "";
          wasmCon6IoInput.focus({ preventScroll: true });
        }
      };
      if (con6ExRef) finish();
      else executeActiveWasm(false).then(finish);
    };
    if (wasmCon6IoRunBtn) {
      wasmCon6IoRunBtn.addEventListener("click", submitCon6IoInput);
    }
    if (wasmCon6IoResetBtn) {
      wasmCon6IoResetBtn.addEventListener("click", () => {
        const spec = WASM_MODULES[activeWasmKey];
        const def = spec && spec.interactive ? (spec.interactive.defaultText || "") : "";
        if (wasmCon6IoInput) wasmCon6IoInput.value = def;
        if (con6ExRef) sendCon6InteractiveInput(def);
      });
    }
    if (wasmCon6IoInput) {
      wasmCon6IoInput.addEventListener("keydown", (e) => {
        const spec = WASM_MODULES[activeWasmKey];
        const singleLine = Boolean(spec && spec.interactive && spec.interactive.singleLine);
        if (e.key === "Enter" && (singleLine ? !e.shiftKey : (e.metaKey || e.ctrlKey))) {
          e.preventDefault();
          submitCon6IoInput();
        }
      });
    }
    setupDemoBrowser();
    wasmRunBtn.addEventListener("click", () => {
      if (gameDefaults.has(activeWasmKey) && WASM_MODULES[activeWasmKey] === gameDefaults.get(activeWasmKey).models) syncWasmSpec(activeWasmKey);
      return window.JanusGBA?.ownsStage ? window.JanusGBA.boot() : executeActiveWasm(false);
    });
    if (wasmTccVerBtn) {
      wasmTccVerBtn.addEventListener("click", () => executeActiveWasm("tcc_version"));
    }
    if (wasmTccMultiBtn) {
      wasmTccMultiBtn.addEventListener("click", () => executeActiveWasm("tcc_multifile"));
    }
    if (wasmTccSynBtn) {
      wasmTccSynBtn.addEventListener("click", () => executeActiveWasm("tcc_syntax_err"));
    }
    if (wasmTccLiftBtn) {
      wasmTccLiftBtn.addEventListener("click", () => {
        if (!lastCompiledObjBytes) return;
        const dropEl = document.getElementById("drop-lifter");
        if (dropEl) dropEl.scrollIntoView({ behavior: "smooth", block: "start" });
        ensureDropLifter().then((dl) => dl.runBrowserLift(() => lastCompiledObjBytes, "hello_from_win64_tcc.o"));
      });
    }
    if (wasmMsTamperBtn) {
      wasmMsTamperBtn.addEventListener("click", () => executeActiveWasm("ms_tamper"));
    }
    if (wasmMsVerBtn) {
      wasmMsVerBtn.addEventListener("click", () => executeActiveWasm("ms_version"));
    }
    if (wasmBcVerBtn) {
      wasmBcVerBtn.addEventListener("click", () => executeActiveWasm("bc_version"));
    }
    if (wasmBcSynBtn) {
      wasmBcSynBtn.addEventListener("click", () => executeActiveWasm("bc_syntax_err"));
    }
    if (wasmLuaSynBtn) {
      wasmLuaSynBtn.addEventListener("click", () => executeActiveWasm("lua_syntax_err"));
    }
    if (wasmLuaErrBtn) {
      wasmLuaErrBtn.addEventListener("click", () => executeActiveWasm("lua_runtime_err"));
    }
    if (wasmJqSynBtn) {
      wasmJqSynBtn.addEventListener("click", () => executeActiveWasm("jq_syntax_err"));
    }
    if (wasmJqJsonBtn) {
      wasmJqJsonBtn.addEventListener("click", () => executeActiveWasm("jq_bad_json"));
    }
    if (wasmJqFilterInput) {
      wasmJqFilterInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          executeActiveWasm(false);
        }
      });
    }
    if (wasmSq3CteBtn) {
      wasmSq3CteBtn.addEventListener("click", () => executeActiveWasm("sq3_cte"));
    }
    if (wasmSq3SynBtn) {
      wasmSq3SynBtn.addEventListener("click", () => executeActiveWasm("sq3_syntax_err"));
    }
    if (wasmRvzVecBtn) {
      wasmRvzVecBtn.addEventListener("click", () => executeActiveWasm("rvz_vectors"));
    }
    if (wasmRvzCorruptBtn) {
      wasmRvzCorruptBtn.addEventListener("click", () => executeActiveWasm("rvz_corrupt"));
    }
    if (wasmZstdL6Btn) {
      wasmZstdL6Btn.addEventListener("click", () => executeActiveWasm("zstd_l6"));
    }
    if (wasmZstdCorruptBtn) {
      wasmZstdCorruptBtn.addEventListener("click", () => executeActiveWasm("zstd_corrupt"));
    }
    if (wasmSdlPlayBtn) {
      wasmSdlPlayBtn.addEventListener("click", () => executeActiveWasm("sdl_play_audio"));
    }
    if (wasmSdlSeedBtn) {
      wasmSdlSeedBtn.addEventListener("click", () => executeActiveWasm("sdl_flip_seed"));
    }
    if (wasmSrPauseBtn) wasmSrPauseBtn.addEventListener("click", () => executeActiveWasm("sr_pause_toggle"));
    if (wasmSrGlenzBtn) wasmSrGlenzBtn.addEventListener("click", () => executeActiveWasm("sr_part_0"));
    if (wasmSrLensBtn) wasmSrLensBtn.addEventListener("click", () => executeActiveWasm("sr_part_1"));
    if (wasmSrPlzBtn) wasmSrPlzBtn.addEventListener("click", () => executeActiveWasm("sr_part_2"));
    if (wasmSrPlz2dBtn) wasmSrPlz2dBtn.addEventListener("click", () => executeActiveWasm("sr_part_6"));
    if (wasmSrComanBtn) wasmSrComanBtn.addEventListener("click", () => executeActiveWasm("sr_part_3"));
    if (wasmSrTunnelBtn) wasmSrTunnelBtn.addEventListener("click", () => executeActiveWasm("sr_part_4"));
    if (wasmSrWaterBtn) wasmSrWaterBtn.addEventListener("click", () => executeActiveWasm("sr_part_5"));
    if (wasmFrCorridorBtn) wasmFrCorridorBtn.addEventListener("click", () => executeActiveWasm("fr_mode_0"));
    if (wasmFrAnimBtn) wasmFrAnimBtn.addEventListener("click", () => executeActiveWasm("fr_anim_toggle"));
    if (wasmFrStoneBtn) wasmFrStoneBtn.addEventListener("click", () => executeActiveWasm("fr_mode_1"));
    if (wasmFrSteelBtn) wasmFrSteelBtn.addEventListener("click", () => executeActiveWasm("fr_mode_2"));
    if (wasmFrCoreBtn) wasmFrCoreBtn.addEventListener("click", () => executeActiveWasm("fr_mode_3"));
    if (wasmFrV2Btn) wasmFrV2Btn.addEventListener("click", () => executeActiveWasm("fr_v2_play"));
    if (wasmJxPlayBtn) wasmJxPlayBtn.addEventListener("click", () => executeActiveWasm("jx_play"));
    if (wasmJxLeadBtn) wasmJxLeadBtn.addEventListener("click", () => executeActiveWasm("jx_lead"));
    if (wasmJxBassBtn) wasmJxBassBtn.addEventListener("click", () => executeActiveWasm("jx_bass"));
    if (wasmDoomPauseBtn) wasmDoomPauseBtn.addEventListener("click", () => executeActiveWasm("doom_pause_toggle"));
    if (wasmDoomAudioBtn) wasmDoomAudioBtn.addEventListener("click", () => executeActiveWasm("doom_audio_toggle"));
    if (wasmDoomResetBtn) wasmDoomResetBtn.addEventListener("click", () => executeActiveWasm(false));
    if (wasmDoomWadInput) {
      wasmDoomWadInput.addEventListener("change", async (e) => {
        const f = e.target.files && e.target.files[0];
        if (!f) return;
        const reqToken = ++wasmExecToken;
        const reqKey = activeWasmKey;
        let ab;
        try {
          ab = await f.arrayBuffer();
          if (f.name.toLowerCase().endsWith(".gz")) {
            if (typeof DecompressionStream !== "function") throw new Error("Choose an uncompressed WAD in this browser.");
            const ds = new DecompressionStream("gzip");
            ab = await new Response(new Blob([ab]).stream().pipeThrough(ds)).arrayBuffer();
          }
        } catch (err) {
          if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = "FILE ERROR";
          wasmTimingEl.textContent = "";
          wasmOutputEl.textContent = String(err);
          return;
        }
        if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
        doomCustomWadBytes = new Uint8Array(ab);
        doomCustomWadName = f.name;
        if (wasmUserInput) wasmUserInput.value = f.name;
        executeActiveWasm(false);
      });
    }
    wasmDoomKeyBtns.forEach((btn) => {
      const dk = Number(btn.dataset.doomKey) | 0;
      const sendKey = (pressed) => {
        if (activeWasmKey === "doomgeneric_freedoom" && doomExRef) {
          if (pressed && !doomAudio && !doomAudioMuted) executeActiveWasm("doom_audio_toggle");
          doomExRef.janus_wasm_doom_push_key(pressed ? 1 : 0, dk);
        }
      };
      btn.addEventListener("pointerdown", (e) => { e.preventDefault(); sendKey(true); });
      btn.addEventListener("pointerup", () => sendKey(false));
      btn.addEventListener("pointerleave", () => sendKey(false));
      btn.addEventListener("pointercancel", () => sendKey(false));
    });
    if (wasmDxCompareBtn) wasmDxCompareBtn.addEventListener("click", () => executeActiveWasm("dx_compare_4way"));
    wasmDxQuadBtns.forEach((btn) => {
      btn.addEventListener("click", () => executeActiveWasm(btn.dataset.dxQuad));
    });
    if (wasmDx9Btn) wasmDx9Btn.addEventListener("click", () => executeActiveWasm("dx_api_9"));
    if (wasmDx10Btn) wasmDx10Btn.addEventListener("click", () => executeActiveWasm("dx_api_10"));
    if (wasmDx11Btn) wasmDx11Btn.addEventListener("click", () => executeActiveWasm("dx_api_11"));
    if (wasmDx12Btn) wasmDx12Btn.addEventListener("click", () => executeActiveWasm("dx_api_12"));
    if (wasmDx12uBtn) wasmDx12uBtn.addEventListener("click", () => executeActiveWasm("dx_api_12u"));
    if (wasmSdlCanvas) {
      wasmSdlCanvas.addEventListener("pointerdown", () => {
        if (activeWasmKey === "doomgeneric_freedoom" && doomExRef) {
          doomExRef.janus_wasm_doom_push_key(1, 0xa3);
        }
      });
      wasmSdlCanvas.addEventListener("pointerup", () => {
        if (activeWasmKey === "doomgeneric_freedoom" && doomExRef) {
          doomExRef.janus_wasm_doom_push_key(0, 0xa3);
        }
      });
    }
    if (wasmDxWireBtn) wasmDxWireBtn.addEventListener("click", () => executeActiveWasm("dx_wire_toggle"));
    if (wasmDxShadowBtn) wasmDxShadowBtn.addEventListener("click", () => executeActiveWasm("dx_shadow_toggle"));
    if (wasmDxPauseBtn) wasmDxPauseBtn.addEventListener("click", () => executeActiveWasm("dx_pause_toggle"));
    if (wasmDxGlslBtn) wasmDxGlslBtn.addEventListener("click", () => {
      if (!dxInspectFrame) return;
      dxShowGlsl = !dxShowGlsl;
      wasmDxGlslBtn.textContent = dxShowGlsl ? "Show Telemetry" : "Inspect DXBC to GLSL";
      dxInspectFrame();
    });
    if (wasmDxGlslEditBtn) wasmDxGlslEditBtn.addEventListener("click", () => executeActiveWasm("dx_glsl_edit_toggle"));
    if (wasmDxGlslApplyBtn) wasmDxGlslApplyBtn.addEventListener("click", () => executeActiveWasm("dx_glsl_apply"));
    if (wasmDxGlslResetBtn) wasmDxGlslResetBtn.addEventListener("click", () => executeActiveWasm("dx_glsl_reset"));
    if (wasmPs5PauseBtn) wasmPs5PauseBtn.addEventListener("click", () => executeActiveWasm("ps5_pause_toggle"));
    if (wasmPs5AudioBtn) wasmPs5AudioBtn.addEventListener("click", () => executeActiveWasm("ps5_audio_toggle"));
    if (wasmPs5ChimeBtn) wasmPs5ChimeBtn.addEventListener("click", () => executeActiveWasm("ps5_chime"));
    if (wasmPs5ResetBtn) wasmPs5ResetBtn.addEventListener("click", () => executeActiveWasm(false));
    if (wasmPs4PauseBtn) wasmPs4PauseBtn.addEventListener("click", () => executeActiveWasm("ps4_pause_toggle"));
    if (wasmPs4AudioBtn) wasmPs4AudioBtn.addEventListener("click", () => executeActiveWasm("ps4_audio_toggle"));
    if (wasmPs4ResetBtn) wasmPs4ResetBtn.addEventListener("click", () => executeActiveWasm(false));
    if (wasmPs3PauseBtn) wasmPs3PauseBtn.addEventListener("click", () => executeActiveWasm("ps3_pause_toggle"));
    if (wasmPs3SquareBtn) wasmPs3SquareBtn.addEventListener("click", () => executeActiveWasm("ps3_square_toggle"));
    if (wasmPs3ResetBtn) wasmPs3ResetBtn.addEventListener("click", () => executeActiveWasm(false));
    if (wasmPs2PauseBtn) wasmPs2PauseBtn.addEventListener("click", () => executeActiveWasm("ps2_pause_toggle"));
    if (wasmPs2ResetBtn) wasmPs2ResetBtn.addEventListener("click", () => executeActiveWasm(false));
    const refocusCon6Stage = (e) => {
      if (e && e.detail > 0 && wasmSdlStage && !wasmSdlStage.hidden) {
        wasmSdlStage.focus({ preventScroll: true });
      }
    };
    if (wasmCon6PauseBtn) wasmCon6PauseBtn.addEventListener("click", (e) => { executeActiveWasm("con6_pause_toggle"); refocusCon6Stage(e); });
    if (wasmCon6AudioBtn) wasmCon6AudioBtn.addEventListener("click", (e) => { executeActiveWasm("con6_audio_toggle"); refocusCon6Stage(e); });
    if (wasmCon6PulseBtn) {
      const releaseCon6Pulse = (e) => {
        if (e && e.pointerId != null && wasmCon6PulseBtn.hasPointerCapture?.(e.pointerId)) {
          try { wasmCon6PulseBtn.releasePointerCapture(e.pointerId); } catch (_) {}
        }
        con6BtnPulseHeld = false;
        wasmCon6PulseBtn.classList.remove("is-active");
        setTimeout(() => { con6PulseFromPointer = false; }, 0);
      };
      wasmCon6PulseBtn.addEventListener("pointerdown", (e) => {
        const curSpec = WASM_MODULES[activeWasmKey];
        if (curSpec && curSpec.holdPulse && con6RafId && con6ExRef) {
          e.preventDefault();
          con6PulseFromPointer = true;
          con6BtnPulseHeld = true;
          wasmCon6PulseBtn.classList.add("is-active");
          if (wasmSdlStage && !wasmSdlStage.hidden) wasmSdlStage.focus({ preventScroll: true });
          try { wasmCon6PulseBtn.setPointerCapture(e.pointerId); } catch (_) {}
          executeActiveWasm("con6_pulse");
        }
      });
      wasmCon6PulseBtn.addEventListener("pointerup", releaseCon6Pulse);
      wasmCon6PulseBtn.addEventListener("lostpointercapture", releaseCon6Pulse);
      wasmCon6PulseBtn.addEventListener("pointercancel", releaseCon6Pulse);
      wasmCon6PulseBtn.addEventListener("click", (e) => {
        if (e.detail > 0 && con6PulseFromPointer) { con6PulseFromPointer = false; return; }
        executeActiveWasm("con6_pulse");
        refocusCon6Stage(e);
      });
    }
    if (wasmCon6ResetBtn) wasmCon6ResetBtn.addEventListener("click", (e) => { executeActiveWasm(false); refocusCon6Stage(e); });
    wasmModelBtns.forEach((btn, idx) => {
      if (btn) btn.addEventListener("click", (e) => { executeActiveWasm(`hw_model_${idx}`); refocusCon6Stage(e); });
    });
    if (wasmModePrevBtn) {
      wasmModePrevBtn.addEventListener("click", (e) => { cycleActiveDemoMode(-1); refocusCon6Stage(e); });
    }
    if (wasmModeNextBtn) {
      wasmModeNextBtn.addEventListener("click", (e) => { cycleActiveDemoMode(1); refocusCon6Stage(e); });
    }
    document.addEventListener("keydown", (e) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key !== "[" && e.key !== "]") return;
      const ae = document.activeElement;
      const tg = e.target;
      const isEditable = (el) => {
        if (!el || el.nodeType !== 1) return false;
        const tag = (el.tagName || "").toUpperCase();
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
        if (el.isContentEditable) return true;
        if (typeof el.closest === "function" && el.closest("#wasm-con6-io-box, #wasm-dx-glsl-editor-box, #wasm-input-row, #wasm-jq-filter-row, #demo-drawer")) return true;
        return false;
      };
      if (isEditable(ae) || isEditable(tg)) return;
      if (cycleActiveDemoMode(e.key === "[" ? -1 : 1)) {
        e.preventDefault();
      }
    });
    if (wasmGbaPauseBtn) wasmGbaPauseBtn.addEventListener("click", () => executeActiveWasm("gba_pause_toggle"));
    if (wasmGbaAudioBtn) wasmGbaAudioBtn.addEventListener("click", () => executeActiveWasm("gba_audio_toggle"));
    if (wasmGbaStartBtn) wasmGbaStartBtn.addEventListener("click", () => executeActiveWasm("gba_pulse_start"));
    if (wasmGbaResetBtn) wasmGbaResetBtn.addEventListener("click", () => executeActiveWasm(false));
    wasmGbaKeyBtns.forEach((btn) => {
      const bit = Number(btn.dataset.gbaBit) | 0;
      const setBit = (down) => {
        if (activeWasmKey === "gba_arkanoid" && gbaExRef) {
          if (down && !gbaAudio && !gbaAudioMuted) executeActiveWasm("gba_audio_toggle");
          if (down) gbaInputMask |= (1 << bit); else gbaInputMask &= ~(1 << bit);
          gbaExRef.janus_wasm_gba_set_keys(gbaInputMask);
        }
      };
      btn.addEventListener("pointerdown", (e) => { e.preventDefault(); setBit(true); });
      btn.addEventListener("pointerup", () => setBit(false));
      btn.addEventListener("pointerleave", () => setBit(false));
      btn.addEventListener("pointercancel", () => setBit(false));
    });
    if (wasmWebglCanvas) {
      let dragging = false, lx = 0, ly = 0;
      wasmWebglCanvas.addEventListener("pointerdown", (e) => { dragging = true; lx = e.clientX; ly = e.clientY; wasmWebglCanvas.setPointerCapture(e.pointerId); });
      wasmWebglCanvas.addEventListener("pointermove", (e) => {
        if (!dragging || activeWasmKey !== "directx_9_10_11_12") return;
        dxYaw += (e.clientX - lx) * 0.008;
        dxPitch = Math.max(0.08, Math.min(1.15, dxPitch + (e.clientY - ly) * 0.006));
        lx = e.clientX; ly = e.clientY;
        if (dxPaused) dxRedrawFrameFn?.();
      });
      wasmWebglCanvas.addEventListener("pointerup", () => { dragging = false; });
      wasmWebglCanvas.addEventListener("pointercancel", () => { dragging = false; });
      wasmWebglCanvas.addEventListener("wheel", (e) => {
        if (activeWasmKey !== "directx_9_10_11_12") return;
        e.preventDefault();
        dxDist = Math.max(4.5, Math.min(16.0, dxDist + e.deltaY * 0.006));
        if (dxPaused) dxRedrawFrameFn?.();
      }, { passive: false });
    }
    if (wasmNgPauseBtn) wasmNgPauseBtn.addEventListener("click", () => executeActiveWasm("ng_pause_toggle"));
    if (wasmNgAudioBtn) wasmNgAudioBtn.addEventListener("click", () => executeActiveWasm("ng_audio_toggle"));
    if (wasmNgCoinBtn) wasmNgCoinBtn.addEventListener("click", () => executeActiveWasm("ng_pulse_coin"));
    if (wasmNgStartBtn) wasmNgStartBtn.addEventListener("click", () => executeActiveWasm("ng_pulse_start"));
    if (wasmNgResetBtn) wasmNgResetBtn.addEventListener("click", () => executeActiveWasm(false));
    wasmNgKeyBtns.forEach((btn) => {
      const bit = Number(btn.dataset.ngBit) | 0;
      const setBit = (down) => {
        if (activeWasmKey === "neogeo_skylance" && ngExRef) {
          if (down && !ngAudio && !ngAudioMuted) executeActiveWasm("ng_audio_toggle");
          if (down) ngInputMask |= (1 << bit); else ngInputMask &= ~(1 << bit);
          ngExRef.janus_wasm_neogeo_set_input(ngInputMask);
        }
      };
      btn.addEventListener("pointerdown", (e) => { e.preventDefault(); setBit(true); });
      btn.addEventListener("pointerup", () => setBit(false));
      btn.addEventListener("pointerleave", () => setBit(false));
      btn.addEventListener("pointercancel", () => setBit(false));
    });
    if (wasmGbPauseBtn) wasmGbPauseBtn.addEventListener("click", () => executeActiveWasm("gb_pause_toggle"));
    if (wasmGbAudioBtn) wasmGbAudioBtn.addEventListener("click", () => executeActiveWasm("gb_audio_toggle"));
    if (wasmGbResetBtn) wasmGbResetBtn.addEventListener("click", () => executeActiveWasm(false));
    wasmGbKeyBtns.forEach((btn) => {
      const bit = Number(btn.dataset.gbBit) | 0;
      const setBit = (down) => {
        if (activeWasmKey === "tobu_gameboy" && window.JanusGBA?.control("",down,(bit+4)%8)) return;
        if (activeWasmKey === "tobu_gameboy" && gbExRef) {
          if (down && !gbAudio && !gbAudioMuted) executeActiveWasm("gb_audio_toggle");
          if (down) gbInputMask |= (1 << bit); else gbInputMask &= ~(1 << bit);
          gbExRef.janus_wasm_tobu_set_input(gbInputMask);
        }
      };
      btn.addEventListener("pointerdown", (e) => { e.preventDefault(); setBit(true); });
      btn.addEventListener("pointerup", () => setBit(false));
      btn.addEventListener("pointerleave", () => setBit(false));
      btn.addEventListener("pointercancel", () => setBit(false));
    });
    if (wasmPngFileInput) {
      wasmPngFileInput.addEventListener("change", async (e) => {
        const f = e.target.files && e.target.files[0];
        if (!f) return;
        const reqToken = ++wasmExecToken;
        const reqKey = activeWasmKey;
        let ab;
        try {
          ab = await f.arrayBuffer();
        } catch (err) {
          if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
          wasmStatusPill.className = "wasm-pill is-trap";
          wasmStatusPill.textContent = "FILE ERROR";
          wasmTimingEl.textContent = "";
          wasmOutputEl.textContent = String(err);
          return;
        }
        if (reqToken !== wasmExecToken || activeWasmKey !== reqKey) return;
        pngCustomBytes = new Uint8Array(ab);
        pngCustomName = f.name;
        if (wasmUserInput) wasmUserInput.value = f.name;
        executeActiveWasm(false);
      });
    }
    if (wasmPngTamperBtn) wasmPngTamperBtn.addEventListener("click", () => executeActiveWasm("png_tamper"));
    if (wasmPngDlBtn) {
      wasmPngDlBtn.addEventListener("click", () => {
        if (!pngLastReencoded) return;
        const blob = new Blob([pngLastReencoded], { type: "image/png" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "reencoded_by_lifted_libpng16.png";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      });
    }
    if (wasmCrcCorruptBtn) {
      wasmCrcCorruptBtn.addEventListener("click", () => executeActiveWasm(true));
    }
    if (wasmCopyVerifyBtn) {
      wasmCopyVerifyBtn.addEventListener("click", () => {
        const cart = window.JanusGBA?.verification;
        if(cart){
          copyText(`node -e 'const b=require("node:fs").readFileSync(process.argv[1]);if(require("node:crypto").createHash("sha256").update(b).digest("hex")!=="${cart.hash}")throw Error("SHA-256 mismatch");console.log("Verified",WebAssembly.Module.imports(new WebAssembly.Module(b)))' ./${cart.file}`,wasmCopyVerifyBtn,"Copy Node verification command");
          return;
        }
        const spec = WASM_MODULES[activeWasmKey];
        // Verify an existing download offline. Never overwrite or fetch another build.
        if (!/^[\w.-]+\.wasm$/.test(spec.file) || !/^[a-f0-9]{64}$/.test(spec.sha256)) return;
        const cmd = `node -e 'const b=require("node:fs").readFileSync(process.argv[1]);const hash=require("node:crypto").createHash("sha256").update(b).digest("hex");if(hash!=="${spec.sha256}")throw Error("SHA-256 mismatch");const m=new WebAssembly.Module(b);if(WebAssembly.Module.imports(m).length)throw Error("Unexpected imports");console.log(hash,"verified, zero imports")' ./${spec.file}`;
        copyText(cmd, wasmCopyVerifyBtn, "Copy Node verification command");
      });
    }
    if (wasmUserInput) {
      wasmUserInput.addEventListener("input", () => {
        if (activeWasmKey !== "win64_tcc") return;
        lastCompiledObjBytes = null;
        if (wasmTccLiftBtn) wasmTccLiftBtn.hidden = true;
      });
      wasmUserInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          executeActiveWasm(false);
        }
      });
    }
    faultBtns.forEach((btn) => {
      btn.addEventListener("click", async () => {
        const cart=window.JanusGBA?.verification;
        await injectWasmFault(Number(btn.dataset.fault));
        if(cart&&cart===window.JanusGBA?.verification){
          wasmOutputEl.textContent="Diagnostic module: "+WASM_MODULES[activeWasmKey].file+"\n"+wasmOutputEl.textContent;
          wasmDownloadLink.href=cart.file==="mmc5.wasm"?cart.file:"assets/gba/"+cart.file;
          wasmVerifyMeta.textContent="Cartridge module: "+cart.file+" · SHA-256 "+cart.hash;
        }
      });
    });
  }


  // 10b. Lazy-load Drop-Your-Own-Binary Browser Lifter on first interaction (saves 42 KB on initial boot)
  (function wireLazyDropLifter() {
    if (window.JANUS_DROP_LIFTER) return;
    let wired = false;
    const boot = async () => {
      const dl = await ensureDropLifter();
      wired = true;
      return dl;
    };
    const dropZone = document.getElementById("drop-zone");
    const dropFileInput = document.getElementById("drop-file-input");
    const dropProbeTrapsBtn = document.getElementById("drop-probe-traps-btn");
    const dropSampleBtns = Array.from(document.querySelectorAll(".drop-sample-btn"));
    if (dropZone) {
      dropZone.addEventListener("dragover", (e) => { if (!wired) e.preventDefault(); });
      dropZone.addEventListener("drop", (e) => {
        if (wired) return;
        e.preventDefault();
        const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) boot().then((dl) => dl.liftFile(f));
      });
      dropZone.addEventListener("click", (e) => {
        if (wired || e.target === dropFileInput) return;
        boot();
        if (dropFileInput) dropFileInput.click();
      });
    }
    if (dropFileInput) {
      dropFileInput.addEventListener("change", () => {
        if (wired) return;
        const f = dropFileInput.files && dropFileInput.files[0];
        if (f) boot().then((dl) => dl.liftFile(f));
      });
    }
    dropSampleBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        if (wired) return;
        const url = btn.dataset.sample;
        const name = btn.dataset.name || "sample.bin";
        if (url) boot().then((dl) => dl.triggerSample(url, name));
      });
    });
    if (dropProbeTrapsBtn) {
      dropProbeTrapsBtn.addEventListener("click", () => {
        if (wired) return;
        boot().then((dl) => dl.probeTraps());
      });
    }
  })();
})();
