// User-selected files never leave the page. Network sessions are explicit.
(() => {
  "use strict";
  const defaults = document.currentScript.dataset.defaults === "1";
  const janus = document.currentScript.dataset.janus;
  const bundled = document.currentScript.dataset.apotris === "1";
  // Static deployments opt in only after a dedicated relay has been provisioned.
  const relay = document.currentScript.dataset.link || (bundled ? "/link/v1" : "");
  const titles = {
    nes_2a03_ppu_apu:{name:"Breathing Earth", ext:".nes", url:"https://www.bxfoundry.com/breathing-earth-nes/",
      hash:"58b0b4829f004db72c5dbe35f47feab196c0d847eead3b0962a9a3211b52eed6"},
    gba_arkanoid:{name:"Apotris", ext:".gba", url:"https://akouzoukos.com/apotris/downloads",
      hash:"4691845d1b45608f162479b5e7d1eed56088dc7720d2591d74b274d5c103f83b"}
  };
  let title, selectedKey, nes, stored=false, generation=0;
  async function store(hash,action,bytes){
    const {cartridge}=await import("./cartridge-store.js");
    return cartridge(hash,action,bytes);
  }
  const bench = document.querySelector(".wasm-workbench");
  const el = name => document.getElementById("gba-" + name);
  const gbaLaunch=document.createElement("span"), nesLaunch=document.createElement("span");
  nesLaunch.id="nes-launch";
  nesLaunch.hidden=true;
  let launcher=gbaLaunch;
  function storageAvailable(){
    try{return !!window.indexedDB;}catch{return false;}
  }
  launcher.id = "gba-launch";
  launcher.hidden = true;
  launcher.innerHTML = `
    <button type="button" id="gba-apotris" class="cta-primary">Play Apotris</button>
    <button type="button" id="gba-play" class="cta-primary" hidden></button>
    <button type="button" id="gba-open" class="fault-btn">Open .gba</button>
    <a id="gba-download" href="https://akouzoukos.com/apotris/downloads" target="_blank" rel="noopener">Get Apotris 4.2</a>
    <input type="file" id="gba-file" accept=".gba" hidden>`;
  document.getElementById("wasm-stage-controls").prepend(gbaLaunch,nesLaunch);
  el("apotris").hidden = !bundled;
  el("download").hidden = bundled;
  const info = document.createElement("section");
  info.id = "gba-notes";
  info.innerHTML = `
    <h3 id="gba-title"></h3>
    <p class="prose-sm"><span id="gba-platform">Game Boy Advance</span> · <span id="gba-engine"></span><a id="gba-attribution" href="assets/gba/NOTICE.txt" target="_blank" rel="noopener">mGBA</a></p>
    <p id="gba-privacy" class="prose-sm">Your cartridge stays in this browser. Linked players exchange controls and a cartridge fingerprint.</p>
    <p class="prose-sm">Arrows move. Z and X press A and B. <span id="gba-shoulders">Q and E press L and R.</span> Enter is Start, Backspace is Select.</p>`;
  bench.querySelector(".wasm-controls").prepend(info);
  const panel = document.createElement("section");
  panel.id = "gba-player";
  panel.innerHTML = `
    <div class="wasm-run-bar wasm-stage-controls">
      <button type="button" class="fault-btn" id="gba-exit">Return</button>
      <button type="button" class="fault-btn" id="gba-sound">Sound on</button>
      <button type="button" class="fault-btn" id="gba-keep" hidden></button>
      <button type="button" class="fault-btn" id="gba-solo">Restart solo</button>
    </div>
    <canvas id="gba-display" width="240" height="160" tabindex="0" aria-label="Game Boy Advance"></canvas>
    <div id="gba-pad" role="group" aria-label="Game Boy Advance controls"></div>
    <output id="gba-status"></output>
    <form id="gba-link" class="wasm-run-bar wasm-stage-controls" aria-label="Link cable">
      <button type="button" class="fault-btn" id="gba-ready" hidden>Press A together</button>
      <button type="button" id="gba-2" class="fault-btn">Host 2 players</button>
      <button type="button" id="gba-4" class="fault-btn">Host 4 players</button>
      <input id="gba-code" aria-label="Room code" placeholder="Code" maxlength="6"
        autocomplete="off" autocapitalize="characters" spellcheck="false" pattern="[A-Za-z0-9]{6}" required>
      <button type="submit" id="gba-join" class="fault-btn">Join</button>
    </form>`;
  bench.querySelector(".wasm-console").prepend(panel);
  const status = el("status"), sound = el("sound"), code = el("code");
  const keyMap = ["KeyZ","KeyX","Backspace","Enter","ArrowRight","ArrowLeft","ArrowUp","ArrowDown","KeyE","KeyQ"];
  const labels = ["A","B","Select","Start","→","←","↑","↓","R","L"];
  const held = new Map();
  let taps = 0, hooks, active, rom, audio;
  function press(id, i) {
    held.set(id, 1 << i);
    taps |= 1 << i;
  }
  function release() { held.clear(); taps = 0; }
  function keys() {
    let mask = taps;
    taps = 0;
    for (const value of held.values()) mask |= value;
    return mask;
  }
  for (const type of ["keydown","keyup"]) panel.addEventListener(type, e => {
    if (e.target !== el("display") || e.altKey || e.metaKey || e.ctrlKey) return;
    const i = keyMap.indexOf(e.code);
    if (i < 0) return;
    e.preventDefault();
    e.stopPropagation();
    if (type === "keyup") held.delete(e.code);
    else if (!e.repeat) press(e.code, i);
  });
  function focusGame() { el("display").focus({preventScroll:true}); }
  for (const i of [5,6,7,4,9,8,1,0,2,3]) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "fault-btn";
    b.textContent = labels[i];
    b.onpointerdown = e => {
      e.preventDefault();
      focusGame();
      b.setPointerCapture(e.pointerId);
      press(e.pointerId, i);
    };
    b.onpointerup = b.onpointercancel = b.onlostpointercapture = e => held.delete(e.pointerId);
    b.onclick = e => { if (!e.detail) taps |= 1 << i; };
    el("pad").append(b);
  }
  function mute() {
    audio?.close();
    audio = null;
    sound.textContent = "Sound on";
  }
  sound.onclick = () => {
    if (audio) mute();
    else {
      audio = hooks.sound(nes);
      audio?.ctx.resume();
      sound.textContent = audio ? "Mute" : "Audio unavailable";
    }
    focusGame();
  };
  sound.onmousedown = e => e.preventDefault();
  function close() {
    active?.abort();
    active = rom = null;
    code.value = "";
    release();
    mute();
    bench.classList.remove("is-gba-player");
  }
  window.addEventListener("blur", () => { release(); mute(); });
  window.addEventListener("pagehide", () => {generation++;close();});
  document.addEventListener("visibilitychange", () => { if (document.hidden) { release(); mute(); } });
  el("exit").onclick = () => {
    close();
    if(defaults){
      el("play").hidden?el("open").focus({preventScroll:true}):el("play").focus({preventScroll:true});
    }else hooks.restore(selectedKey);
  };
  async function run(create = 0, join = "", source) {
    active?.abort();
    release();
    const {signal} = active = new AbortController();
    hooks.stop();
    bench.classList.add("is-gba-player");
    const canvas = el("display").cloneNode(false);
    el("display").replaceWith(canvas);
    canvas.width=nes?256:240;
    canvas.height=nes?240:160;
    canvas.setAttribute("aria-label",nes?"Nintendo NES":"Game Boy Advance");
    canvas.onblur = release;
    focusGame();
    const onStatus = text => { if (!signal.aborted) status.textContent = text; };
    const onError = msg => {
      if (signal.aborted) return;
      onStatus(msg);
      active.abort();
      mute();
    };
    if (source) {
      rom = null;
      el("keep").hidden=true;
      el("title").textContent = source.name;
      el("solo").disabled = true;
      el("link").hidden = true;
    }
    el("engine").textContent="";
    onStatus("Loading…");
    try {
      if (source) {
        const bytes = await source.read(signal);
        if (signal.aborted) return;
        if(!bytes)throw Error("Reopen the cartridge from your device.");
        rom = new Uint8Array(bytes);
        const digest=crypto.subtle && await crypto.subtle.digest("SHA-256",rom);
        if(signal.aborted)return;
        const match=digest && Array.from(new Uint8Array(digest),n=>n.toString(16).padStart(2,"0")).join("")===title.hash;
        if(nes&&!match)throw Error("Choose Breathing Earth v17 for NES.");
        if(match){
          el("title").textContent=title.name;
          el("keep").hidden=!storageAvailable() || (!nes&&bundled);
        }
        el("solo").disabled = false;
        el("link").hidden = nes || !relay;
      }
      const {play} = await (nes?import("./mmc5.js"):import("./gba-session.js"));
      if (signal.aborted) return;
      await play({rom, create, join, relay, janus, engine:el("engine"), canvas, keys, onStatus, signal, onError, ready:el("ready"),
        onPCM: pcm => { if (!signal.aborted) audio?.pushInt16(pcm, nes?pcm.length:pcm.length/2); }});
    } catch (err) { onError(err.message || "Could not open the cartridge."); }
  }
  el("solo").onclick = () => run();
  for (const size of [2,4]) el(size).onclick = () => run(size);
  el("link").onsubmit = e => { e.preventDefault(); run(0, code.value.toUpperCase()); };
  el("open").onclick = () => el("file").click();
  el("file").onchange = e => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file || launcher.hidden) return;
    run(0, "", {name:file.name, read() {
      if (file.size < 192 || file.size > 32 * 1024 * 1024 || !file.name.toLowerCase().endsWith(title.ext))
        throw Error("Choose a "+title.ext+" cartridge up to 32 MiB.");
      return file.arrayBuffer();
    }});
  };
  if (bundled) el("apotris").onclick = () => run(0, "", {name:"Apotris", async read(signal) {
    const response = await fetch("/local/apotris.gba", {signal});
    if (!response.ok) throw Error("Apotris is unavailable.");
    return response.arrayBuffer();
  }});
  function showStored(has) {
    stored=has;
    if(defaults)queueMicrotask(picker);
    el("play").hidden=!has;
    el("download").hidden=has||(!nes&&bundled);
    el("keep").textContent=has?"Forget cartridge":"Keep in this browser";
  }
  el("play").onclick=()=>{
    const {hash,name}=title;
    run(0,"",{name,read:()=>store(hash,"get")});
  };
  el("keep").onclick=async()=>{
    const id=++generation, next=!stored;
    el("keep").disabled=true;
    try {
      await store(title.hash,next?"put":"delete",rom);
      if(id===generation)showStored(next);
    }catch{
      if(id===generation)status.textContent="Browser storage unavailable.";
    }finally{el("keep").disabled=false;}
  };
  const mainScreen=document.getElementById("wasm-sdl-canvas");
  const displayLabel=mainScreen.getAttribute("aria-label");
  function picker(){
    if(!defaults||!title)return;
    const screen=nes?document.getElementById("wasm-sdl-canvas"):
      document.querySelector("#wasm-handheld-mount .hh-screen-canvas");
    if(!screen)return;
    // A functional file selector in the handheld display, never a game frame.
    if(nes){screen.hidden=false;screen.width=256;screen.height=144;}
    const ctx=screen.getContext("2d"), w=screen.width, h=screen.height;
    ctx.fillStyle=nes?"#191b24":"#101b30";
    ctx.fillRect(0,0,w,h);
    ctx.fillStyle=nes?"#ffae70":"#8ae6ce";
    ctx.textAlign="center";
    ctx.font="bold 12px monospace";
    ctx.fillText(nes?"NES  /  MMC5":"GAME BOY ADVANCE",w/2,h/2-32);
    ctx.fillStyle="#fff4db";
    ctx.font="bold 23px sans-serif";
    ctx.fillText(title.name,w/2,h/2+2);
    ctx.font="13px monospace";
    ctx.fillText(stored?"▶ Play":"Open "+title.ext+" cartridge",w/2,h/2+35);
  }
  document.getElementById("wasm-sdl-stage").addEventListener("click",e=>{
    if(defaults&&title&&!active&&e.target.closest(".hh-screen-canvas,#wasm-sdl-canvas,[data-hh-ctrl=action],[data-hh-ctrl=start]"))
      el(stored?"play":"open").click();
  });
  window.JanusGBA = {
    picker,
    get ownsStage(){return !!active || (defaults&&!!title);},
    select(key, callbacks) {
      close();
      hooks = callbacks;
      const id=++generation;
      selectedKey=key;
      title=titles[key];
      gbaLaunch.hidden=nesLaunch.hidden=true;
      bench.classList.toggle("cartridge-default",defaults&&!!title);
      if(defaults)mainScreen.setAttribute("aria-label",key==="nes_2a03_ppu_apu"?"Choose a Breathing Earth cartridge":displayLabel);
      if(!title)return;
      nes=key==="nes_2a03_ppu_apu";
      bench.classList.toggle("nes-default",nes);
      const target=nes?nesLaunch:gbaLaunch;
      if(launcher!==target)target.append(...launcher.childNodes);
      launcher=target;
      launcher.hidden=false;
      el("platform").textContent=nes?"Nintendo NES":"Game Boy Advance";
      el("privacy").textContent=nes?
        "Each view was ray-traced in advance. The cartridge switches tile banks as the NES draws down the screen.":
        "Your cartridge stays in this browser. Linked players exchange controls and a cartridge fingerprint.";
      el("attribution").hidden=el("shoulders").hidden=nes;
      el("solo").textContent=nes?"Restart":"Restart solo";
      el("apotris").hidden=nes||!bundled;
      el("file").accept=title.ext;
      el("open").textContent="Open "+title.ext;
      el("play").textContent="Play "+title.name;
      el("download").textContent="Get "+title.name+(nes?"":" 4.2");
      el("download").href=title.url;
      el("pad").setAttribute("aria-label",nes?"NES controls":"Game Boy Advance controls");
      for(const b of el("pad").children)b.hidden=nes&&["L","R"].includes(b.textContent);
      showStored(false);
      if(defaults)el("open").className="cta-primary";
      if(storageAvailable()&&(nes||!bundled))store(title.hash,"get").then(bytes=>{
        if(id!==generation)return;
        showStored(!!bytes);
        if(defaults&&bytes&&!active)run(0,"",{name:title.name,read:()=>bytes});
      }).catch(()=>{});

    },
    get playing() { return !!active; }
  };
})();
