// SPDX-License-Identifier: Apache-2.0
(() => {
  "use strict";
  const programs = window.JANUS_PROGRAMS;
  const byId = id => document.getElementById(id);
  const frame = byId("program-view"), drawer = byId("demo-drawer");
  const browse = byId("demo-browse"), search = byId("demo-search");
  const tabs = document.querySelector(".wasm-tabs");
  const filters = ["category", "isa", "era", "source"];
  const field = key => byId("demo-" + key);
  const controls = [];
  const legacy = new Map(), ids = new Map();
  let group = "", active, visible, observer;

  // Selecting by D-number is unambiguous even where earlier slots shared a key.
  for (const [index, p] of programs.entries()) {
    p.number = index;
    ids.set(p.id, p);
    if (!legacy.has(p.key)) legacy.set(p.key, p);
    p.term = [p.id, p.key, p.title, p.ref, p.isa, p.category, p.era, p.mode, p.source]
      .join(" ").toLowerCase().replaceAll("_", " ");
    const b = document.createElement("button");
    b.type = "button";
    b.className = "wasm-tab";
    b.dataset.wasm = p.key;
    b.dataset.slot = p.id;
    b.dataset.wasmCat = p.category;
    b.textContent = p.id + " · " + p.title + " / " + p.isa;
    b.addEventListener("click", () => {
      if (b.hidden) reset();
      const wasOpen = !drawer.hidden;
      show(p, true);
      toggle(false);
      if (wasOpen) browse.focus();
    });
    p.button = b;
    tabs.append(b);
  }
  legacy.set("turing_1940_bletchley_bombe", ids.get("D050"));
  window.JANUS_WASM_MODULES = Object.fromEntries(programs.map(p => [p.id, {title:p.title, sha256:p.sha256}]));

  function toggle(open) {
    drawer.hidden = !open;
    browse.setAttribute("aria-expanded", String(open));
    if (open) search.focus();
  }
  function filter() {
    const terms = search.value.toLowerCase().trim().split(/[\s_]+/);
    visible = programs.filter(p => {
      const include = (!group || group === p.mode) && terms.every(t => p.term.includes(t)) &&
        filters.every(k => !field(k).value || p[k] === field(k).value);
      p.button.hidden = !include;
      return include;
    });
    for (const [b, k, value] of controls) {
      const on = (k === "source" ? field(k).value : group) === value;
      b.setAttribute("aria-pressed", String(on));
      b.classList.toggle("is-active", on);
    }
    byId("demo-count").textContent = visible.length ?
      visible.length + " of " + programs.length + " programs. Categories and decades refer to historical context." :
      "No programs match. Reset the filters to see all 145.";
    for (const btn of ["demo-next","demo-prev"]) byId(btn).disabled = !visible.length ||
      (visible.length === 1 && visible[0] === active);
    tabs.scrollTop = 0;
  }
  function reset() {
    group = search.value = "";
    for (const k of filters) field(k).value = "";
    filter();
  }
  for (const k of filters) {
    for (const text of [...new Set(programs.map(p => p[k]))].sort()) field(k).add(new Option(text, text));
    field(k).addEventListener("change", filter);
  }
  for (const [k, container, label] of [["source","demo-prov-pills","All origins"],["mode","demo-type-pills","All types"]]) {
    for (const name of new Set(["", ...programs.map(p => p[k])])) {
      const b = document.createElement("button"), count = document.createElement("span");
      b.type = "button";
      b.className = "prov-pill";
      b.textContent = (name || label) + " ";
      count.className = "prov-pill-count";
      count.textContent = programs.filter(p => !name || p[k] === name).length;
      b.append(count);
      b.addEventListener("click", () => {
        if (k === "source") field(k).value = name;
        else group = name;
        filter();
      });
      controls.push([b,k,name]);
      byId(container).append(b);
    }
  }
  browse.addEventListener("click", () => toggle(drawer.hidden));
  search.addEventListener("input", filter);
  byId("demo-clear").addEventListener("click", () => { reset(); search.focus(); });
  drawer.addEventListener("keydown", e => {
    if (e.key === "Escape") { toggle(false); browse.focus(); }
    if (e.target === search && e.key === "Enter" && visible.length) { e.preventDefault(); visible[0].button.click(); }
    if (e.target.classList.contains("wasm-tab") && /^Arrow(Up|Down|Right|Left)$/.test(e.key)) {
      e.preventDefault();
      const i = visible.findIndex(p => p.button === e.target);
      visible[(i + (/Left|Up/.test(e.key) ? -1 : 1) + visible.length) % visible.length].button.focus();
    }
  });
  function advance(step) {
    const i = visible.indexOf(active);
    const next = i < 0 ? (step > 0 ? 0 : visible.length - 1) : (i + step + visible.length) % visible.length;
    if (visible[next]) show(visible[next], true);
  }
  byId("demo-prev").addEventListener("click", () => advance(-1));
  byId("demo-next").addEventListener("click", () => advance(1));

  // Only the embedded layout changes. Both independently downloadable viewers
  // own their entire rendering surface, input handling and verification logic.
  frame.addEventListener("load", () => {
    const doc = frame.contentDocument;
    if (!doc || !doc.querySelector("main")) return;
    const style = doc.createElement("style");
    style.textContent = [
      "#catalog,#paging,#tabs,header .brand,header a,header b,header b+span{display:none}",
      "header .wrap,header>div{min-height:0;display:flex;justify-content:flex-end;flex-wrap:wrap;padding:10px 16px;gap:10px}",
      ".layout,body>main{display:block;width:100%;padding:18px 0 0;margin:auto}",
      "body>main{padding:18px}header button{margin:0}#title,#heading{margin-top:4px}",
      "header{position:static}body{display:flow-root;min-height:0}",
      "header>div::before{content:'" + (doc.getElementById("verify") ? "137 originals" : "8 retained builds") + "';margin-right:auto;color:#cde7ff;font-weight:600;font-size:.9rem}",
      "@media(max-width:335px){header>div::before{display:none}}"
    ].join("\n");
    doc.head.append(style);
    observer?.disconnect();
    observer = new ResizeObserver(() => {
      if (doc === frame.contentDocument) frame.style.height = Math.ceil(doc.body.getBoundingClientRect().height + 4) + "px";
    });
    observer.observe(doc.body);
    downloadFor(active);
  });
  const download = byId("wasm-download-link"), verify = byId("wasm-copy-verify");
  const fallback = byId("verify-fallback");
  let embedded, downloadUrl, generation = 0;
  async function downloadFor(p) {
    const ticket = ++generation;
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    download.removeAttribute("href");
    download.textContent = "Preparing download";
    verify.disabled = true;
    fallback.hidden = true;
    let pin, filename;
    if (p.source === "Retained") {
      // The eight selected modules travel with their notices.
      filename = "Selected modules.zip";
      pin = "16714051740d076f796e40aaefa26e826f5c5cf1bdb079f9684a44eed2fff6eb";
      download.href = "source-edition/Selected%20modules.zip";
      download.textContent = "Download selected modules and notices";
    } else {
      const el = frame.contentDocument?.getElementById("data");
      if (!el) return;
      try {
        embedded ??= JSON.parse(el.textContent);
        const card = embedded.find(c => c.id === p.number);
        const bytes = Uint8Array.from(atob(card.wasm), ch => ch.charCodeAt(0));
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
        if (ticket !== generation) return;
        pin = Array.from(digest, b => b.toString(16).padStart(2,"0")).join("");
        if (pin !== p.sha256) throw Error("Module mismatch");
        filename = p.id + ".wasm";
        downloadUrl = URL.createObjectURL(new Blob([bytes], {type:"application/wasm"}));
        download.href = downloadUrl;
        download.textContent = "Download " + filename;
      } catch {
        if (ticket === generation) download.textContent = "Module could not be verified";
        return;
      }
    }
    download.download = filename;
    fallback.textContent = "printf '%s\\n' '" + pin + "  " + filename + "' | shasum -a 256 -c -";
    verify.disabled = false;
  }
  verify.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(fallback.textContent);
      verify.textContent = "Copied";
      setTimeout(() => { verify.textContent = "Copy verification command"; }, 1500);
    } catch { fallback.hidden = false; }
  });
  function show(p, write) {
    const retained = p.source === "Retained";
    const path = "source-edition/" + (retained ? "Selected" : "index") + ".html#" + p.number;
    const link = "#demo=" + p.id;
    if (write) {
      const u = new URL(location.href);
      u.searchParams.delete("demo");
      u.hash = link;
      history.replaceState(null, "", u);
    }
    if (active === p) return;
    active = p;
    for (const row of programs) row.button.setAttribute("aria-pressed", String(row === p));
    byId("demo-position").textContent = (p.number + 1) + " / " + programs.length;
    byId("wasm-module-title").textContent = p.title + " · " + p.isa + " · " + p.source;
    byId("program-page").href = path;
    byId("state-page").href = retained ? "collection/index.html#retained" : "source-coverage/index.html#" + p.id;
    byId("state-page").textContent = retained ? "Rebuild and check" : "Explore states";
    const canonical = new URL(location.pathname, location.href);
    canonical.hash = link;
    byId("permalink").value = canonical.href;
    byId("permalink").hidden = true;
    byId("wasm-module-desc").textContent = p.id + " · Earlier gallery reference: " + p.ref +
      ". The " + p.isa + " guest runs " + p.title + ".";
    byId("wasm-module-history").textContent = p.history ? "From the earlier gallery: " + p.history : "";
    byId("wasm-module-instructions").textContent = retained ?
      "Use the viewer to compare recorded cases and inspect the module credits." :
      "This is a new program. Compare its guest C source, move trace and reachable states using the controls above.";
    byId("wasm-sha").textContent = "WebAssembly SHA-256 " + p.sha256;
    downloadFor(p);
    frame.title = p.title + " · controls and verification";
    if (!frame.hasAttribute("src")) frame.src = path;
    else frame.contentWindow.location.replace(new URL(path, location.href).href);
    filter();
  }
  const copy = byId("wasm-share-btn"), urlBox = byId("permalink"), full = byId("wasm-fullscreen-btn");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(urlBox.value);
      copy.textContent = "Copied";
      setTimeout(() => { copy.textContent = "Copy link"; }, 1400);
    } catch {
      urlBox.hidden = false;
      urlBox.select();
    }
  });
  full.hidden = !document.fullscreenEnabled;
  full.addEventListener("click", async () => {
    try { await frame.requestFullscreen(); }
    catch { byId("program-page").focus(); }
  });
  function follow(initial) {
    const target = new URLSearchParams(location.hash.slice(1)).get("demo") ||
      new URLSearchParams(location.search).get("demo");
    const p = ids.get(target) || legacy.get(target);
    if (p) {
      if (p.button.hidden) reset();
      show(p, false);
      byId("live-wasm").scrollIntoView();
    } else if (initial) show(ids.get("D013"), false);
  }
  follow(true);
  window.addEventListener("hashchange", () => follow(false));
})();
