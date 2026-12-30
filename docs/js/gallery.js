// SPDX-License-Identifier: Apache-2.0
(() => {
  "use strict";
  // JANUS_PROGRAMS indexes the two legacy viewer payloads by position. An
  // independent exhibit has its own player and kit, outside those records.
  const skala = {
    id:"D145",key:"skala",title:"Twin tapes",system:"SKALA",topic:"Chernobyl Unit 4",
    ref:"Chornobyl RBMK СКАЛА В-3М V-3M VNIIEM-3 ВНИИЭМ-3 Tartu 1968 24-bit Soviet satellite telemetry",
    era:"1980s",mode:"Exhibit",category:"Computing history",source:"New original",
    chip:"VNIIEM-3",isa:"vniiem3",path:"skala/index.html",
    sha256:"f0fb2f22825c0d2c7ad5780cdf04832d2c8b1dbbb2cf2e71790fd7e892cd54be"
  };
  const programs = [...window.JANUS_PROGRAMS,skala];
  window.JANUS_GALLERY = programs;
  const byId = id => document.getElementById(id);
  const frame = byId("program-view"), drawer = byId("demo-drawer");
  const browse = byId("demo-browse"), search = byId("demo-search");
  const tabs = document.querySelector(".wasm-tabs");
  const filters = ["category", "isa", "era", "source"];
  const field = key => byId("demo-" + key);
  const controls = [];
  const legacy = new Map(), ids = new Map();
  let group = "", active, visible, observer, requestedPreview;
  const previewSets=new Map();
  function loadPreviews(){
    const choice=field("isa").value;
    const games=/^(game|gcpu):/.test(choice) ||
      !/^(arc|play):/.test(choice) && new URL(location.href).searchParams.get("play")==="games";
    const file=games?"data/game-previews.json":"data/previews.json?v=3";
    if(requestedPreview===file)return;
    requestedPreview=file;
    for(const p of programs)p.describe?.(games);
    if(!previewSets.has(file))previewSets.set(file,fetch(file).then(response=>{
      if(!response.ok)throw Error("Previews unavailable");
      return response.json();
    }));
    previewSets.get(file).then(rows=>{
      if(requestedPreview!==file)return;
      for(const p of window.JANUS_PROGRAMS){
        const entry=rows[p.number];
        if(!entry)continue;
        if(/^data:image\/(png|webp);base64,/.test(entry.image)){
          const img=new Image(88,55);img.src=entry.image;img.alt="";
          p.button.querySelector(".view").replaceChildren(img);
        }else if(entry.text)p.button.querySelector(".view").textContent=entry.text;
      }
    }).catch(()=>{
      previewSets.delete(file);
      if(requestedPreview===file)requestedPreview=null;
    });
  }

  // Selecting by D-number is unambiguous even where earlier slots shared a key.
  for (const [index, p] of programs.entries()) {
    p.number = index;
    ids.set(p.id, p);
    if (!legacy.has(p.key)) legacy.set(p.key, p);
    p.term = [...(window.JANUS_GAMES?.[index]||[]), ...(window.JANUS_ROSTER?.[index]||[]),p.id, p.key, p.title, p.system, p.topic, p.secondCPU, p.ref, p.isa, p.chip, p.category, p.era, p.mode, p.source]
      .join(" ").toLowerCase().replaceAll("_", " ");
    const b = document.createElement("button");
    b.type = "button";
    b.className = "wasm-tab";
    b.dataset.wasm = p.key;
    b.dataset.slot = p.id;
    b.dataset.wasmCat = p.category;
    b.dataset.label=p.title+" · "+p.chip;
    const view=document.createElement("span"), label=document.createElement("span");
    const line=document.createElement("strong"), detail=document.createElement("small");
    view.className=p===skala ? "exhibit-preview" : "view";view.setAttribute("aria-hidden","true");
    line.textContent=p.topic ? p.system+" · "+p.topic : p.title;
    const note=p.mode==="Handheld" ? "Handheld" : p.moves ? p.moves+(p.moves===1?" move to win":" moves to win") :
      [50,54,88,89,142].includes(index)?"Live controls":"Inspect output";
    detail.textContent=p.id+" · "+p.chip+(p.secondCPU?" + "+p.secondCPU:"")+" · "+(p.topic?p.title:note);
    label.append(line,detail);
    const cartridge=window.JANUS_GAMES?.[index];
    if(cartridge){
      const more=document.createElement("small");
      more.textContent="Game · "+cartridge[0]+" · "+cartridge[2];
      label.append(more);
    }
    const arcade=window.JANUS_ROSTER?.[index];
    if(arcade){
      const game=document.createElement("small");
      game.textContent="Arcade · "+arcade[1]+" · "+arcade[0];
      label.append(game);
    }
    if(cartridge&&arcade){
      const [title,rule,cpu]=cartridge;
      const [more,course]=[label.children[2],label.children[3]];
      const fields=[line,detail,more,course];
      const companion=fields.map(el=>el.textContent);
      const playing=[title+" · "+p.system,p.id+" · "+cpu,
        "Game · "+rule+(p.topic?" · Study · "+p.topic:""),"Arcade · "+arcade[1]];
      p.describe=games=>fields.forEach((el,i)=>{el.textContent=(games?playing:companion)[i]});
    }
    if (p===skala) {
      const info=document.createElement("small");
      info.textContent="V-3M history · Tartu 1968";
      label.append(info);
    }
    b.append(view,label);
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

  for(const p of programs)if(p.studyDigest){
    if(p.secondCPU)window.JANUS_WASM_MODULES[p.id+"-comparison"]={title:p.secondCPU+" / "+p.topic,sha256:p.secondDigest};
    window.JANUS_WASM_MODULES[p.id+"-study"]={title:p.topic,sha256:p.studyDigest};
  }

  function toggle(open) {
    drawer.hidden = !open;
    browse.setAttribute("aria-expanded", String(open));
    if (open) {
      loadPreviews();
      search.focus();
      if(active&&!active.button.hidden)tabs.scrollTop=active.button.offsetTop-tabs.offsetTop;
    }
  }
  function filter() {
    if(!drawer.hidden)loadPreviews();
    const terms = search.value.toLowerCase().trim().split(/[\s_]+/);
    visible = programs.filter(p => {
      const include = (!group || group === p.mode) && terms.every(t => p.term.includes(t)) &&
        filters.every(k => {
          const value=field(k).value;
          if(!value)return true;
          if(k!=="isa")return p[k]===value;
          if(value.startsWith("arc:"))return window.JANUS_ROSTER?.[p.number]?.[0]===value.slice(4);
          if(value.startsWith("gcpu:"))return window.JANUS_GAMES?.[p.number]?.[2]===value.slice(5);
          if(value.startsWith("game:"))return window.JANUS_GAMES?.[p.number]?.[1]===value.slice(5);
          if(value.startsWith("play:"))return window.JANUS_ROSTER?.[p.number]?.[2]===value.slice(5);
          if(value==="paired")return Boolean(p.secondCPU);
          return p.chip===value||p.secondCPU===value;
        });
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
      "No programs match. Reset the filters to see all " + programs.length + ".";
    const pos=visible.indexOf(active);
    byId("demo-position").textContent=pos>=0 ? (pos+1)+" / "+visible.length :
      visible.length+" "+(visible.length===1?"match":"matches");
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
    const names=programs.flatMap(p => k==="isa" ? [p.chip,p.secondCPU].filter(Boolean) : [p[k]]);
    if(k==="isa")field(k).add(new Option("Compare CPUs ("+programs.filter(p=>p.secondCPU).length+")","paired"));
    for (const text of [...new Set(names)].sort()) field(k).add(new Option(text, text));
    if(k==="isa"&&window.JANUS_GAMES){
      const group=document.createElement("optgroup");group.label="Game rules";
      const entries=Object.values(window.JANUS_GAMES);
      for(const name of [...new Set(entries.map(x=>x[1]))].sort()){
        group.append(new Option(name[0].toUpperCase()+name.slice(1)+" ("+entries.filter(x=>x[1]===name).length+")","game:"+name));
      }
      field(k).append(group);
      const chips=document.createElement("optgroup");chips.label="Game processors and inputs";
      for(const cpu of [...new Set(entries.map(x=>x[2]))].sort()){
        chips.append(new Option(cpu+" ("+entries.filter(x=>x[2]===cpu).length+")","gcpu:"+cpu));
      }
      field(k).append(chips);
    }
    if(k==="isa"&&window.JANUS_ROSTER){
      const records=Object.values(window.JANUS_ROSTER);
      for(const [label,col,prefix] of [["Arcade courses",2,"play:"],["Arcade processors and inputs",0,"arc:"]]){
        const group=document.createElement("optgroup");group.label=label;
        for(const text of [...new Set(records.map(v=>v[col]))].sort()){
          const count=records.filter(v=>v[col]===text).length;
          group.append(new Option(text.charAt(0).toUpperCase()+text.slice(1)+" ("+count+")",prefix+text));
        }
        field(k).append(group);
      }
    }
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

  // Keep the downloadable viewers independent. Install the hosted tools only
  // in the embedded document, after the viewer has initialized.
  frame.addEventListener("load", () => {
    const doc = frame.contentDocument;
    if (!doc || !doc.querySelector("main")) return;
    observer?.disconnect();
    observer = new ResizeObserver(() => {
      if (doc === frame.contentDocument) frame.style.height = Math.ceil(doc.body.getBoundingClientRect().height + 4) + "px";
    });
    observer.observe(doc.body);
    if (doc.documentElement.dataset.janus==="D145") return;
    const style = doc.createElement("style");
    style.textContent = [
      "#catalog,#paging,#tabs,header .brand,header a,header b,header b+span{display:none}",
      "header .wrap,header>div{min-height:0;display:flex;justify-content:flex-end;flex-wrap:wrap;padding:10px 16px;gap:10px}",
      ".layout,body>main{display:block;width:100%;padding:18px 0 0;margin:auto}",
      "body>main{padding:18px}header button{margin:0}#title,#heading{margin-top:4px}",
      "header{position:static}body{display:flow-root;min-height:0}",
      "header>div::before{content:'" + (doc.getElementById("verify") ? "Games · studies · puzzles" : "8 retained builds") + "';margin-right:auto;color:#cde7ff;font-weight:600;font-size:.9rem}",
      "@media(max-width:335px){header>div::before{display:none}}"
    ].join("\n");
    doc.head.append(style);
    downloadFor(active);
    if(window.JANUS_TOOLS)window.JANUS_TOOLS(frame,window.JANUS_PROGRAMS,doc.getElementById("data") ? embedded : null);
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
    if (p===skala) {
      filename="D145.wasm";
      pin=p.sha256;
      download.href="skala/D145.wasm";
      download.textContent="Download D145.wasm";
    } else if (p.source === "Retained") {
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
    const path = p===skala ? p.path : ("source-edition/" + (retained ? "Selected" : "index") + ".html#" + p.number);
    const link = "#demo=" + p.id;
    if (write) {
      const u = new URL(location.href);
      u.searchParams.delete("demo");
      if(/^(arc|play):/.test(field("isa").value))u.searchParams.set("play","arcade");
      if(/^(game|gcpu):/.test(field("isa").value))u.searchParams.set("play","games");
      u.hash = link;
      history.replaceState(null, "", u);
    }
    if (active === p) {
      if(write&&/^(game|gcpu):/.test(field("isa").value))frame.contentDocument?.getElementById("cart-select")?.click();
      if(write&&/^(arc|play):/.test(field("isa").value))frame.contentDocument?.getElementById("arc-select")?.click();
      return;
    }
    active = p;
    for (const row of programs) row.button.setAttribute("aria-pressed", String(row === p));

    if (p===skala) {
      byId("wasm-module-title").textContent = "D145 · SKALA · VNIIEM-3 reconstruction";
      byId("program-page").href = path;
      byId("program-page").textContent = "Open exhibit";
      byId("state-page").href = "collection/JANUS-SKALA.zip";
      byId("state-page").textContent = "Source and checks";
      byId("wasm-module-desc").textContent = "Recover fictional tape records in an original 24-bit game. JANUS recompiled 412 instruction words using the 1968 Tartu guide.";
      byId("wasm-module-history").textContent = "SKALA at Chernobyl Unit 4 used the V-3M. This game targets the earlier VNIIEM-3. Binary compatibility with the V-3M remains unverified.";
      byId("wasm-module-instructions").textContent = "Open the inspector and select group 009 to trace the first six bits of REF through the octal instructions.";
      byId("wasm-sha").textContent = "WebAssembly SHA-256 " + p.sha256;
    } else {
      byId("wasm-module-title").textContent = (p.system || p.title) + " · " + p.chip + " · " + (p.states ? p.states.toLocaleString("en-US")+" puzzle states" : "Retained");
      byId("program-page").href = path;
      byId("program-page").textContent=retained ? "Open reference" : "Open puzzle";
      byId("state-page").href = retained ? "collection/index.html#retained" : "source-coverage/index.html#" + p.id;
      byId("state-page").textContent = retained ? "Rebuild and check" : "Puzzle states";
      byId("wasm-module-desc").textContent = p.id + " · " + p.title + " runs on the " + p.chip +
        " guest. The earlier gallery listed " + p.ref + " in this slot.";
      byId("wasm-module-history").textContent = p.history ? "From the earlier gallery: " + p.history : "";
      byId("wasm-module-instructions").textContent = retained ?
        "Open the reference to compare recorded cases and inspect the module credits." :
        "This download is the companion puzzle. Select Game, Arcade or Live study for the other programs, their source and the native checks.";
      byId("wasm-sha").textContent = (retained ? "WebAssembly" : "Puzzle") + " SHA-256 " + p.sha256;
    }
    const canonical = new URL(location.pathname, location.href);
    canonical.hash = link;
    byId("permalink").value = canonical.href;
    byId("permalink").hidden = true;
    downloadFor(p);
    frame.title = (p.topic || p.title) + " · controls and verification";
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
      toggle(false);
      show(p, false);
      frame.scrollIntoView({block:"start"});
    } else if (initial) show(ids.get("D013"), false);
  }
  document.querySelectorAll('a[href^="#demo="]').forEach(a=>a.addEventListener("click",()=>{
    if (a.hash===location.hash) follow(false);
  }));
  byId("open-programs").addEventListener("click",e=>{
    e.preventDefault();
    reset();
    toggle(true);
    document.querySelector(".demo-browser").scrollIntoView({block:"start"});
  });
  follow(true);
  window.addEventListener("hashchange", () => follow(false));
})();
