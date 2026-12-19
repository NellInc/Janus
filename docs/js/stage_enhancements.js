// JANUS Sprint 84/95/96: Modular ES Stage Enhancements Bootstrapper (T019, T147-T155)
// Lazily imports Power Tools, WebMIDI/Drop-In, W3C Gamepad, and Rack/Mainframe Shells
// while adding '/' fuzzy search, URL deep-linking, and the dismissible 60-second tour.

import { mountPointerLockBar } from "./controls.js";

const TOUR_STOPS = [
  { key: "alpine_bc", label: "1. Unmodified GNU bc (WebCrypto SHA-256)" },
  { key: "doomgeneric_freedoom", label: "2. Playable 1993 Freedoom (35 Hz)" },
  { key: "directx_9_10_11_12", label: "3. DirectX 9/10/11/12 WebGL2 3D" },
  { key: "jieli_pi32v2_fm1_synth", label: "4. M-VAVE FM-1 Pi32v2 Synth" },
  { key: "roland_mt32_sc88_studio", label: "5. Roland MT-32 / SC-88 Pro Studio" },
];

function getActiveDemoKey() {
  const activeTab = document.querySelector(".wasm-tab[aria-pressed='true'], .wasm-tab.is-active, .wasm-tab[aria-selected='true']");
  return activeTab ? (activeTab.getAttribute("data-wasm") || "") : "";
}

function selectDemoByKey(key) {
  if (!key) return false;
  const tab = document.querySelector(`.wasm-tab[data-wasm="${CSS.escape(key)}"]`);
  if (!tab) return false;
  const drawer = document.getElementById("demo-drawer");
  const browseBtn = document.getElementById("demo-browse");
  if (drawer && drawer.hidden && browseBtn) browseBtn.click();
  tab.click();
  const u = new URL(location.href);
  u.searchParams.set("demo", key);
  history.replaceState(null, "", u.toString());
  return true;
}

function fuzzyMatch(query, haystack) {
  if (!query) return 1;
  const q = query.toLowerCase().trim();
  const h = haystack.toLowerCase();
  const idx = h.indexOf(q);
  if (idx >= 0) return 100 - idx;
  let qi = 0;
  for (let i = 0; i < h.length && qi < q.length; i++) {
    if (h[i] === q[qi]) qi++;
  }
  return qi === q.length ? 10 : 0;
}

function injectStyles() {
  if (document.getElementById("janus-enh-style")) return;
  const st = document.createElement("style");
  st.id = "janus-enh-style";
  st.textContent = `
    .janus-enh-bar { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin:10px 0; padding:8px 10px; border:1px solid rgba(148,163,184,0.28); border-radius:10px; background:rgba(15,23,42,0.55); }
    .janus-enh-btn { min-height:44px; min-width:44px; padding:8px 12px; border-radius:8px; border:1px solid rgba(148,163,184,0.35); background:#132030; color:#e6edf5; font:600 12px/1.2 var(--mono, monospace); cursor:pointer; display:inline-flex; align-items:center; gap:6px; }
    .janus-enh-btn:hover { border-color:#38bdf8; }
    .janus-enh-btn:focus-visible, .janus-rack-key:focus-visible { outline:2px solid #38bdf8; outline-offset:2px; }
    .janus-enh-status { font:500 12px/1.3 var(--mono, monospace); color:#93c5fd; margin-left:4px; }
    .janus-enh-drawer { width:100%; display:flex; flex-wrap:wrap; align-items:center; gap:8px; padding-top:8px; border-top:1px solid rgba(148,163,184,0.18); }
    .janus-enh-drawer[hidden] { display:none; }
    .janus-tour-bar { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin:8px 0; padding:8px 10px; border-radius:10px; background:rgba(14,116,144,0.16); border:1px solid rgba(56,189,248,0.35); }
    .janus-tour-bar[hidden] { display:none; }
    .janus-search-modal { position:fixed; inset:0; background:rgba(2,6,23,0.72); z-index:9999; display:flex; align-items:flex-start; justify-content:center; padding-top:8vh; }
    .janus-search-modal[hidden] { display:none; }
    .janus-search-box { width:min(680px,92vw); background:#0f172a; border:1px solid #38bdf8; border-radius:12px; padding:14px; color:#e6edf5; box-shadow:0 20px 50px rgba(0,0,0,0.6); }
    .janus-search-input { width:100%; min-height:44px; padding:10px 12px; border-radius:8px; border:1px solid #334155; background:#020617; color:#f8fafc; font:500 14px var(--mono, monospace); }
    .janus-search-list { list-style:none; margin:10px 0 0; padding:0; max-height:52vh; overflow:auto; }
    .janus-search-item { min-height:44px; padding:8px 10px; border-radius:6px; cursor:pointer; display:flex; justify-content:space-between; align-items:center; gap:8px; font:500 13px/1.3 sans-serif; }
    .janus-search-item:hover, .janus-search-item[aria-selected="true"] { background:#1e293b; color:#38bdf8; }
    .janus-rack-shell { margin:10px 0; padding:10px 12px; border-radius:10px; border:1px solid rgba(148,163,184,0.35); background:#111827; color:#f1f5f9; }
    .janus-rack-shell.rack-roland { background:linear-gradient(180deg,#1e2229,#14171c); border-color:#4b5563; }
    .janus-rack-shell.rack-pdp11 { background:linear-gradient(180deg,#4a154b,#241029); border-color:#d946ef; }
    .janus-rack-shell.rack-altair { background:linear-gradient(180deg,#172554,#0f172a); border-color:#60a5fa; }
    .janus-rack-shell.rack-dsky { background:linear-gradient(180deg,#1f2937,#111827); border-color:#22c55e; }
    .janus-rack-top { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px; }
    .janus-rack-lcd { font:600 13px/1.4 var(--mono, monospace); padding:8px 10px; border-radius:6px; background:#052e16; color:#4ade80; border:1px solid #166534; margin-bottom:8px; }
    .janus-rack-keys { display:flex; flex-wrap:wrap; gap:6px; }
    .janus-rack-key { min-height:44px; min-width:56px; padding:8px 10px; border-radius:6px; border:1px solid #475569; background:#1e293b; color:#f8fafc; font:700 12px var(--mono, monospace); cursor:pointer; }
    @media (prefers-reduced-motion: reduce) { .janus-enh-bar *, .janus-rack-shell * { transition:none !important; animation:none !important; } }
  `;
  document.head.appendChild(st);
}

function mountFuzzySearch() {
  const tabs = Array.from(document.querySelectorAll(".wasm-tab")).map((el) => ({
    key: el.getAttribute("data-wasm") || "",
    prov: el.getAttribute("data-prov") || el.getAttribute("data-wasm-cat") || "featured",
    cat: el.getAttribute("data-wasm-cat") || el.getAttribute("data-cat") || "",
    label: (el.textContent || "").replace(/\s+/g, " ").trim(),
  })).filter((t) => t.key);

  const modal = document.createElement("div");
  modal.className = "janus-search-modal";
  modal.hidden = true;
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");
  modal.setAttribute("aria-label", "Fuzzy search JANUS WebAssembly demos");
  modal.innerHTML = `
    <div class="janus-search-box">
      <input class="janus-search-input" type="search" role="combobox" aria-expanded="true" aria-controls="janus-fuzzy-list" placeholder="Search ${tabs.length} demos by architecture, game, OS, or provenance (Esc to close)">
      <ul id="janus-fuzzy-list" class="janus-search-list" role="listbox"></ul>
    </div>
  `;
  document.body.appendChild(modal);

  const input = modal.querySelector(".janus-search-input");
  const list = modal.querySelector(".janus-search-list");
  let matches = [];
  let selIdx = 0;
  let lastFocus = null;

  const render = () => {
    const q = input.value;
    matches = tabs
      .map((t) => ({ t, score: fuzzyMatch(q, `${t.label} ${t.key} ${t.cat} ${t.prov}`) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 24);
    selIdx = Math.min(selIdx, Math.max(0, matches.length - 1));
    list.innerHTML = "";
    matches.forEach(({ t }, idx) => {
      const li = document.createElement("li");
      li.className = "janus-search-item";
      li.setAttribute("role", "option");
      li.setAttribute("aria-selected", idx === selIdx ? "true" : "false");
      const sp = document.createElement("span");
      sp.textContent = t.label;
      const cd = document.createElement("code");
      cd.textContent = t.prov;
      li.append(sp, cd);
      li.addEventListener("click", () => { close(); selectDemoByKey(t.key); });
      list.appendChild(li);
    });
  };

  const open = () => {
    lastFocus = document.activeElement;
    modal.hidden = false;
    input.value = "";
    selIdx = 0;
    render();
    input.focus();
  };
  const close = () => {
    modal.hidden = true;
    if (lastFocus && typeof lastFocus.focus === "function") lastFocus.focus();
  };

  input.addEventListener("input", () => { selIdx = 0; render(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); selIdx = Math.min(matches.length - 1, selIdx + 1); render(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); selIdx = Math.max(0, selIdx - 1); render(); }
    else if (e.key === "Home") { e.preventDefault(); selIdx = 0; render(); }
    else if (e.key === "End") { e.preventDefault(); selIdx = Math.max(0, matches.length - 1); render(); }
    else if (e.key === "Enter" && matches[selIdx]) { e.preventDefault(); const k = matches[selIdx].t.key; close(); selectDemoByKey(k); }
  });
  modal.addEventListener("click", (e) => { if (e.target === modal) close(); });

  window.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || (e.target && e.target.isContentEditable)) return;
    if ((e.key === "/" && !e.metaKey && !e.ctrlKey) || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k")) {
      e.preventDefault();
      open();
    }
  });
  return { open };
}

function boot() {
  const stageRoot = document.getElementById("live-wasm");
  if (!stageRoot) return;
  injectStyles();
  const fuzzy = mountFuzzySearch();

  const bar = document.createElement("div");
  bar.className = "janus-enh-bar";
  bar.setAttribute("aria-label", "Stage tools, MIDI, Gamepad, and Search");

  const searchBtn = document.createElement("button");
  searchBtn.type = "button";
  searchBtn.className = "janus-enh-btn";
  searchBtn.textContent = "Search Demos (/)";
  searchBtn.addEventListener("click", fuzzy.open);

  const tourBtn = document.createElement("button");
  tourBtn.type = "button";
  tourBtn.className = "janus-enh-btn";
  tourBtn.textContent = "60s Highlights Tour";

  const powerBtn = document.createElement("button");
  powerBtn.type = "button";
  powerBtn.className = "janus-enh-btn";
  powerBtn.textContent = "Power Tools";

  const midiBtn = document.createElement("button");
  midiBtn.type = "button";
  midiBtn.className = "janus-enh-btn";
  midiBtn.textContent = "MIDI & File Drop-In";

  const retroBtn = document.createElement("button");
  retroBtn.type = "button";
  retroBtn.id = "janus-retro-btn";
  retroBtn.className = "janus-enh-btn";
  retroBtn.textContent = "CRT & Drive Audio";

  const padBadge = document.createElement("span");
  padBadge.className = "janus-enh-status";
  padBadge.textContent = "Gamepad: Press pad button";

  const powerDrawer = document.createElement("div");
  powerDrawer.className = "janus-enh-drawer";
  powerDrawer.hidden = true;

  const midiDrawer = document.createElement("div");
  midiDrawer.className = "janus-enh-drawer";
  midiDrawer.hidden = true;

  const retroDrawer = document.createElement("div");
  retroDrawer.className = "janus-enh-drawer";
  retroDrawer.hidden = true;

  const tourBar = document.createElement("div");
  tourBar.className = "janus-tour-bar";
  tourBar.hidden = true;
  TOUR_STOPS.forEach((stop) => {
    const sb = document.createElement("button");
    sb.type = "button";
    sb.className = "janus-enh-btn";
    sb.textContent = stop.label;
    sb.addEventListener("click", () => selectDemoByKey(stop.key));
    tourBar.appendChild(sb);
  });
  const closeTour = document.createElement("button");
  closeTour.type = "button";
  closeTour.className = "janus-enh-btn";
  closeTour.textContent = "Dismiss Tour";
  closeTour.addEventListener("click", () => { tourBar.hidden = true; });
  tourBar.appendChild(closeTour);

  tourBtn.addEventListener("click", () => { tourBar.hidden = !tourBar.hidden; });

  powerBtn.addEventListener("click", async () => {
    powerDrawer.hidden = !powerDrawer.hidden;
    if (!powerDrawer.hidden && powerDrawer.dataset.mounted !== "1") {
      const mod = await import("./power_tools.js");
      mod.mountPowerTools(powerDrawer, getActiveDemoKey);
    }
  });

  midiBtn.addEventListener("click", async () => {
    midiDrawer.hidden = !midiDrawer.hidden;
    if (!midiDrawer.hidden && midiDrawer.dataset.mounted !== "1") {
      const mod = await import("./webmidi_dropin.js");
      mod.mountWebMidiAndDropIn(midiDrawer);
    }
  });

  const MAC_DEMO_KEYS = new Set(["m68k_classic_mac_aline_traps", "ppc_mac_6100_g3_g4_g5"]);
  let retroPanelMod = null;
  const openRetroDrawer = async () => {
    if (!retroPanelMod) {
      retroPanelMod = await import("./retro_polish_panel.js?v=118");
    }
    return retroPanelMod.mountRetroPolish(retroDrawer);
  };
  const syncRetroForDemo = async (demoKey, modelIdx = null) => {
    if (!demoKey) return;
    if (MAC_DEMO_KEYS.has(demoKey)) {
      const api = await openRetroDrawer();
      if (api) await api.syncMacDemo(demoKey, modelIdx);
    } else if (retroDrawer.dataset.mounted === "1" && window.JANUS_RETRO_PANEL) {
      await window.JANUS_RETRO_PANEL.syncMacDemo(demoKey, null);
    }
  };

  retroBtn.addEventListener("click", async () => {
    retroDrawer.hidden = !retroDrawer.hidden;
    if (!retroDrawer.hidden) await openRetroDrawer();
  });

  bar.append(searchBtn, tourBtn, powerBtn, midiBtn, retroBtn, padBadge, powerDrawer, midiDrawer, retroDrawer);

  const rackHost = document.createElement("div");
  rackHost.id = "janus-rack-shell-host";
  rackHost.hidden = true;

  const progHost = document.createElement("div");
  progHost.id = "janus-programmable-host";
  progHost.hidden = true;

  const anchor = document.getElementById("wasm-status-pill") || stageRoot.firstElementChild;
  if (anchor && anchor.parentElement) {
    anchor.parentElement.insertAdjacentElement("afterend", bar);
    bar.insertAdjacentElement("afterend", tourBar);
    tourBar.insertAdjacentElement("afterend", rackHost);
    rackHost.insertAdjacentElement("afterend", progHost);
  } else {
    stageRoot.prepend(bar, tourBar, rackHost, progHost);
  }

  // Freedoom Pointer Lock mouse-look with sensitivity slider & clean Escape release (T033)
  const doomLookBar = mountPointerLockBar(progHost, getActiveDemoKey);

  // Lazy-load W3C Gamepad module when any gamepad wakes
  const loadPad = async () => {
    const mod = await import("./controls_gamepad.js");
    mod.initGamepad(padBadge);
  };
  window.addEventListener("gamepadconnected", loadPad, { once: true });

  // Sync rack/mainframe interactive shell strip + Wave 2 programmable guest panels whenever active demo changes
  const PROG_KEYS = new Set([
    "philips_cdi_mcd212", "xerox_alto_parc_gui", "mil1750a_avionics_hud",
    "turing_1940_bletchley_bombe", "setun_1958_balanced_ternary", "babbage_1837_analytical_engine",
    "i860_1989_dual_issue_pipeline", "cm2_1987_hypercube_simd", "cray1_vector_supercomputer",
    "tms320_ultrasound_doppler_dsp", "tricore_aurix_ecu_etcs",
  ]);
  const refreshRack = async () => {
    const k = getActiveDemoKey();
    if (!k) return;
    doomLookBar.hidden = (k !== "doomgeneric_freedoom");
    if (["roland_mt32_sc88_studio", "pdp11", "pdp11_70_unix_v7_rt11", "cpm80_altair_imsai_z80", "agc_1966_apollo_dsky"].includes(k)) {
      const mod = await import("./shells_racks.js");
      mod.renderRackShell(rackHost, k);
    } else {
      rackHost.hidden = true;
    }
    if (PROG_KEYS.has(k)) {
      const pmod = await import("./programmable_guests.js");
      pmod.renderProgrammableGuest(progHost, k);
    } else {
      progHost.hidden = true;
      progHost.innerHTML = "";
    }
    syncRetroForDemo(k);
  };
  document.addEventListener("click", (e) => {
    const tgt = e.target && e.target.closest ? e.target : null;
    if (!tgt) return;
    if (tgt.closest(".wasm-tab, #demo-prev, #demo-next")) {
      setTimeout(refreshRack, 120);
      if (window.JANUS_DRIVESYNTH && window.JANUS_DRIVESYNTH.enabled && window.JANUS_DRIVESYNTH.mode === 0) {
        window.JANUS_DRIVESYNTH.triggerBurst(96, 24, 393216, 98304);
      }
      return;
    }
    const modelBtn = tgt.closest("#wasm-model-btn-0, #wasm-model-btn-1, #wasm-model-btn-2, #wasm-model-btn-3");
    if (modelBtn) {
      const mIdx = Number(modelBtn.id.slice(-1));
      const k = getActiveDemoKey();
      if (MAC_DEMO_KEYS.has(k)) {
        setTimeout(() => syncRetroForDemo(k, mIdx), 100);
      } else if (window.JANUS_DRIVESYNTH && window.JANUS_DRIVESYNTH.enabled) {
        window.JANUS_DRIVESYNTH.triggerBurst(72, 18, 294912, 73728);
      }
      return;
    }
    if (tgt.closest("[data-desktop-game], #wasm-con6-pulse-btn")) {
      const k = getActiveDemoKey();
      if (MAC_DEMO_KEYS.has(k)) {
        setTimeout(() => syncRetroForDemo(k), 120);
      }
      if (window.JANUS_DRIVESYNTH && window.JANUS_DRIVESYNTH.enabled) {
        window.JANUS_DRIVESYNTH.triggerBurst(110, 32, 450560, 131072);
      }
    }
  });
  const tabsWrap = document.querySelector(".wasm-tabs");
  if (tabsWrap && typeof MutationObserver !== "undefined") {
    let lastKey = "";
    const obs = new MutationObserver(() => {
      const k = getActiveDemoKey();
      if (k && k !== lastKey) {
        lastKey = k;
        refreshRack();
      }
    });
    obs.observe(tabsWrap, { subtree: true, attributes: true, attributeFilter: ["aria-pressed"] });
  }
  setTimeout(refreshRack, 200);

  // Honor `?demo=<key>` and `?crt=lottes|hyllian|beam` deep links cleanly
  const params = new URLSearchParams(location.search);
  const deepDemo = params.get("demo");
  if (deepDemo) {
    setTimeout(() => {
      if (getActiveDemoKey() !== deepDemo) selectDemoByKey(deepDemo);
      refreshRack();
    }, 350);
  }
  const deepCrt = (params.get("crt") || "").toLowerCase();
  if (["lottes", "hyllian", "beam"].includes(deepCrt)) {
    setTimeout(async () => {
      retroDrawer.hidden = false;
      await openRetroDrawer();
      if (window.JANUS_RETRO_CRT) window.JANUS_RETRO_CRT.setMode(deepCrt);
    }, 500);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot, { once: true });
} else {
  boot();
}
