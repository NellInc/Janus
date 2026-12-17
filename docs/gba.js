// User-selected files never leave the page. Network sessions are explicit.
(() => {
  "use strict";
  const defaults = document.currentScript.dataset.defaults === "1";
  const janus = document.currentScript.dataset.janus;
  const bundled = document.currentScript.dataset.apotris === "1";
  // Static deployments opt in only after a dedicated relay has been provisioned.
  const relay = document.currentScript.dataset.link || (bundled ? "/link/v1" : "");
  const titles = {
    tobu_gameboy:{name:"Game Boy",ext:".gb",url:"assets/gba/NOTICE.txt"},
    nes_2a03_ppu_apu:{name:"Breathing Earth", ext:".nes", url:"https://www.bxfoundry.com/breathing-earth-nes/",
      hash:"58b0b4829f004db72c5dbe35f47feab196c0d847eead3b0962a9a3211b52eed6"},
    gba_arkanoid:{name:"Apotris", ext:".gba", url:"https://akouzoukos.com/apotris/downloads",
      hash:"4691845d1b45608f162479b5e7d1eed56088dc7720d2591d74b274d5c103f83b"}
  };
  let gb=false, classic=false, cartHash, currentBattery;
  let builtIn=false, returning=false;
  let title, selectedKey, nes, stored=false, generation=0;
  async function store(hash,action,bytes){
    const {cartridge}=await import("./cartridge-store.js");
    return cartridge(hash,action,bytes);
  }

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
    <button type="button" class="cta-primary" id="gba-remote" aria-controls="gba-link" aria-expanded="false" hidden>Remote multiplayer</button>
    <button type="button" class="fault-btn" id="gba-saves" aria-controls="gba-battery" hidden>Saves</button>
    <a id="gba-download" href="https://akouzoukos.com/apotris/downloads" target="_blank" rel="noopener">Get Apotris 4.2</a>
    <input type="file" id="gba-file" accept=".gba" hidden>`;
  document.getElementById("wasm-stage-controls").prepend(gbaLaunch,nesLaunch);
  el("apotris").hidden = !bundled;
  el("download").hidden = bundled;
  const ui=id=>document.getElementById("wasm-"+id);
  const stage=ui("sdl-stage");
  const mainScreen=ui("sdl-canvas");
  const engine=document.createElement("span");
  engine.id="gba-engine";
  let paused=false,linked=false,legacy=false,verification,canvas,frames=0;
  const button=action=>ui((nes?"con6":gb?"gb":"gba")+"-"+action+"-btn");
  const tokens=["action","b","select","start","right","left","up","down","r","l"];
  function visuals(){
    if(!nes&&active)window.JANUS_HANDHELD_SHELLS?.syncKeyboardTokens([...held.values()].map(v=>tokens[Math.log2(v)]));
  }
  const panel = document.createElement("section");
  panel.id = "gba-player";
  panel.innerHTML = `
    <div class="wasm-run-bar wasm-stage-controls">
      <span id="gba-title"></span>
      <output id="gba-local"></output>
      <button type="button" class="fault-btn" id="gba-save" hidden>Download my .sav</button>
      <button type="button" class="fault-btn" id="gba-exit">Return</button>

      <button type="button" class="fault-btn" id="gba-keep" hidden></button>
      <button type="button" class="fault-btn" id="gba-solo">Restart solo</button>
    </div>

    <div id="gba-pad" role="group" aria-label="Game Boy Advance controls"></div>
    <output id="gba-status"></output>
    <form id="gba-link" class="wasm-run-bar wasm-stage-controls" aria-label="Remote multiplayer" hidden>
      <span id="gba-link-note"></span>
      <details id="gba-battery">
        <summary>Save files (.sav)</summary>
        <span id="gba-auto">Local saves resume automatically.</span>
        <label><span id="gba-owner">My save</span> <input id="gba-p1" type="file" accept=".sav"></label>
        <label>Player 2 <input id="gba-p2" type="file" accept=".sav"></label>
        <label>Player 3 <input id="gba-p3" type="file" accept=".sav"></label>
        <label>Player 4 <input id="gba-p4" type="file" accept=".sav"></label>
        <label><input id="gba-resume" type="checkbox"> Resume last link on this device</label>
        <button id="gba-import" type="button" class="fault-btn">Import solo save</button>
        <button id="gba-previous" type="button" class="fault-btn" hidden>Download previous .sav</button>
        <button id="gba-clear" type="button" class="fault-btn">Clear files</button>
        <label class="link-only"><input id="gba-shared" type="checkbox"> Shared simulation (same game and saves on every device)</label>
      </details>
      <button type="button" class="fault-btn" id="gba-ready" hidden>Press A together</button>
      <button type="button" id="gba-2" class="fault-btn">Host 2 players</button>
      <button type="button" id="gba-4" class="fault-btn">Host 4 players</button>
      <input id="gba-code" aria-label="Room code" placeholder="Code" maxlength="6"
        autocomplete="off" autocapitalize="characters" spellcheck="false" pattern="[A-Za-z0-9]{6}" required>
      <button type="submit" id="gba-join" class="fault-btn">Join</button>
    </form>`;
  ui("sdl-stage").after(panel);
  const link=el("link"), remote=el("remote");
  ui("stage-controls").after(link);
  const batteries=[1,2,3,4].map(n=>el("p"+n));
  el("saves").onclick=()=>{
    const expand=link.hidden||!link.classList.contains("solo-files");
    showLink(expand,true);
    el("battery").open=expand;
  };
  el("import").onclick=()=>{
    if(!batteries[0].files.length)return batteries[0].click();
    if(!rom)return choose();
    run();
  };
  el("previous").onclick=async()=>{
    const {previousSave}=await import("./battery.js?v=96");
    try{await previousSave(cartHash,currentBattery?.shared,currentBattery?.player||0);}
    catch(e){el("local").textContent=e.message;}
  };
  function updateImport(){
    el("import").hidden=!batteries[0].files.length;
    el("import").textContent=rom?"Import and restart solo":"Open game with save";
  }
  batteries[0].onchange=updateImport;
  function clearFiles(){ for(const input of batteries)input.value="";el("resume").checked=false;updateImport(); }
  el("clear").onclick=clearFiles;
  function showLink(show,solo=false) {
    el("4").hidden=gb||classic;
    const shared=!solo && el("shared").checked;
    el("auto").hidden=shared;
    el("owner").textContent=shared?"Player 1":"My save";
    el("resume").parentElement.hidden=!shared;
    for(const [i,input] of batteries.entries())input.parentElement.hidden=i>0 && (!shared || (i>1 && (gb||classic)));
    updateImport();
    const visible=!!(show && relay && !nes);
    link.hidden=!visible;
    link.classList.toggle("solo-files",solo);
    remote.setAttribute("aria-expanded",String(visible&&!solo));
    el("saves").setAttribute("aria-expanded",String(visible&&solo));
    el("link-note").textContent=!shared ? "Open your own game and save. Cable data can include trainer and party details." : rom
      ? "Each player needs the same game and revision. Share the six-character room code."
      : "Host or join, then open the same "+(gb?".gb or .gbc":".gba, .gb or .gbc")+" on each device. ZIPs accepted.";
  }
  el("shared").onchange=()=>showLink(true);
  remote.onclick=()=>showLink(link.hidden||link.classList.contains("solo-files"));
  let pendingRoom=null;
  function choose(create=0,join=""){
    pendingRoom={create,join};
    el("file").click();
  }
  function connect(create,join=""){
    if(!rom)return choose(create,join);
    if(classic&&create===4)return;
    run(create,join);
  }
  stage.append(el("pad"));
  el("pad").hidden=true;
  panel.hidden=true;
  ui("output").before(engine);
  engine.hidden=true;
  el("title").hidden=true;
  const status = el("status"), code = el("code");
  status.hidden=true;
  const keyMap = ["KeyZ","KeyX","Backspace","Enter","ArrowRight","ArrowLeft","ArrowUp","ArrowDown","KeyE","KeyQ"];
  const labels = ["A","B","Select","Start","→","←","↑","↓","R","L"];
  const held = new Map();
  let taps = 0, hooks, active, rom, audio;
  function press(id, i) {
    held.set(id, 1 << i);
    taps |= 1 << i;
  }
  function release() { held.clear(); taps = 0; visuals(); }
  function keys() {
    let mask = taps;
    taps = 0;
    for (const value of held.values()) mask |= value;
    return mask;
  }
  for (const type of ["keydown","keyup"]) stage.addEventListener(type, e => {
    if (!active || e.altKey || e.metaKey || e.ctrlKey) return;
    const i = e.code==="Space"?3:keyMap.indexOf(e.code);
    if (i < 0) return;
    e.preventDefault();
    e.stopPropagation();
    if (type === "keyup") held.delete(e.code);
    else if (!e.repeat) press(e.code, i);
    visuals();
  });
  function focusGame() { stage.focus({preventScroll:true}); }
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
    if(title)button("audio").textContent=nes?"Enable Console Audio":gb?"Enable DMG Audio":"Enable GBA Audio";
  }
  function toggleAudio() {
    if (audio) mute();
    else {
      audio = hooks.sound(nes);

      button("audio").textContent = audio ? "Mute" : "Audio unavailable";
    }
    focusGame();
  };

  function close() {
    active?.abort();
    active = rom = null;
    classic=false;
    currentBattery=cartHash=null;
    el("local").textContent="";
    clearFiles();
    el("battery").open=false;
    code.value = "";
    release();
    mute();
    panel.hidden=true;
    pendingRoom=null;
    showLink(false);
    el("pad").hidden=true;
    if(title){button("pause").disabled=false;button("pause").textContent=nes?"Pause Console":gb?"Pause GB":"Pause GBA";}
    paused=linked=false;
  }
  window.addEventListener("blur", () => { release(); mute(); });
  window.addEventListener("pagehide", () => {generation++;close();});
  document.addEventListener("visibilitychange", () => { if (document.hidden) { release(); mute(); } });
  el("exit").onclick = () => {
    if(defaults){
      returning=true;
      try {hooks.restore(selectedKey);} finally {returning=false;}
      return;
    }
    close();
    picker();
    el(stored?"play":"open").focus({preventScroll:true});
  };
  async function run(create = 0, join = "", source) {
    builtIn=false;
    active?.abort();
    release();
    const {signal} = active = new AbortController();
    hooks.stop();
    if(audio)button("audio").textContent="Mute";
    panel.hidden=false;
    paused=false;linked=!!(create||join);frames=0;
    const shared=linked && el("shared").checked;
    button("pause").disabled=linked;
    button("pause").textContent=nes?"Pause Console":gb?"Pause GB":"Pause GBA";
    canvas=display();
    canvas.width=nes?256:gb?160:240;
    canvas.height=nes?240:gb?144:160;
    canvas.tabIndex=-1;
    el("solo").hidden=!linked;
    el("pad").hidden=!nes;
    stage.onblur=release;
    focusGame();
    let stamp=performance.now();
    const onStatus = text => { if (!signal.aborted) {
      status.textContent=text;
      ui("status-pill").textContent=text;
      ui("timing").textContent="";
    } };
    const onError = (msg,recoverable=false) => {
      if (signal.aborted) return;
      onStatus(msg);
      if(!recoverable)active.abort();
      if(!rom){active=null;builtIn=gb;showLink(!nes);}
      ui("status-pill").className="wasm-pill";
      mute();
    };
    if (source) {
      rom = null;
      if(nes)el("exit").hidden=false;
      el("keep").hidden=true;
      el("title").textContent = source.name;
      el("solo").disabled = true;
      showLink(false);
    }
    engine.textContent="";
    el("local").textContent="";
    el("previous").hidden=true;
    onStatus("Loading…");
    try {
      if (source) {
        const payload=await source.read(signal);
        const bytes=payload?.bytes||payload;
        const filename=payload?.name||source.name;
        if (signal.aborted) return;
        if(!bytes)throw Error("Reopen the cartridge from your device.");
        classic=!nes && /\.gbc?$/i.test(filename);
        if(classic && (bytes.byteLength<0x150||bytes.byteLength>8388608))throw Error("Choose a GB or GBC cartridge up to 8 MiB.");

        const candidate = new Uint8Array(bytes);
        const digest=crypto.subtle && await crypto.subtle.digest("SHA-256",candidate);
        if(signal.aborted)return;
        const sha=digest && Array.from(new Uint8Array(digest),n=>n.toString(16).padStart(2,"0")).join("");
        cartHash=sha;
        const match=!!title.hash && sha===title.hash;
        const thwaite=nes&&sha==="3543ebf804f80abb19acfde4630a909a7485e2d69487900fd93b5698c412adc5";
        if(nes&&!match&&!thwaite)throw Error("Choose Thwaite 0.03 or Breathing Earth v17 for NES.");
        rom=candidate;
        describe(match,thwaite?"Thwaite":source.name);
        if(!nes && !classic && /^(AWRE|AW2E|AWRP|AW2P)$/.test(String.fromCharCode(...candidate.subarray(172,176)))) {
          ui("module-instructions").textContent+=" For remote play, choose Link Mode or Link → Multi-Pak in the game. Player 1 presses Start once everyone joins.";
        }
        if(nes){
          el("exit").hidden=thwaite;
          el("play").hidden=!thwaite||!stored;
        }
        if(thwaite)el("title").textContent="Thwaite";
        if(match){
          el("title").textContent=title.name;
          el("keep").hidden=!storageAvailable() || (!nes&&bundled);
        }
        el("solo").disabled = false;
        showLink(!nes);
      }
      if(!nes){
        const {battery}=await import("./battery.js?v=96");
        if(signal.aborted)return;
        const imports=await Promise.all(batteries.map(async(input,i)=>{
          const file=input.files[0];
          if(!file || (!shared && i>0) || (classic&&i>1))return null;
          if(!file.size||file.size>131072)throw Error("Choose a raw battery save up to 128 KiB.");
          return file.arrayBuffer();
        }));
        if(signal.aborted)return;
        const state=await battery({hash:cartHash,linked:shared,imports,resume:el("resume").checked,signal,accepted:()=>{clearFiles();el("battery").open=false;},
          report:text=>{if(!signal.aborted)el("local").textContent=text;},
          recovery:has=>{if(!signal.aborted)el("previous").hidden=!has;}});
        if(signal.aborted)return;
        state.shared=shared;currentBattery=state;
      }
      if(signal.aborted)return;
      const {play} = await (nes?import("./mmc5.js?v=89-nes"):import("./gba-session.js?v=97"));
      if (signal.aborted) return;
      await play({independent:linked&&!shared,rom, classic, battery:currentBattery, download:el("save"), create, join, relay, janus, engine, paused:()=>paused, canvas, keys, onStatus, signal, onError, ready:el("ready"),
        onPCM: pcm => {
          if(signal.aborted)return;
          if(++frames===1){
            ui("status-pill").className="wasm-pill is-ok";
            ui("sdl-caption").textContent=el("title").textContent+" · "+(classic?"160 × 144":canvas.width+" × "+canvas.height);
            ui("output").textContent=engine.textContent+" · "+rom.length+" cartridge bytes";
          }
          if(!nes&&frames%30===0){
            const metric=ui("handheld-mount").querySelector('[data-hh-spec="live"]');
            const now=performance.now();
            if(metric)metric.textContent=Math.round(30000/(now-stamp))+" FPS";
            stamp=now;
          }
          if(frames%30===0||frames===1)ui("timing").textContent="Frame "+frames;
          audio?.pushInt16(pcm, nes?pcm.length:pcm.length/2);
        }});
    } catch (err) { onError(err.message || "Could not open the cartridge."); }
  }
  el("solo").onclick = () => run();
  for (const size of [2,4]) el(size).onclick = () => connect(size);
  el("link").onsubmit = e => { e.preventDefault();if(link.classList.contains("solo-files"))return; connect(0, code.value.toUpperCase()); };
  el("open").onclick = () => choose();
  el("file").oncancel = () => { pendingRoom=null; };
  el("file").onchange = e => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file || launcher.hidden) return;
    const {create,join}=pendingRoom || {create:0,join:""};
    pendingRoom=null;
    const accept=nes?/\.nes$/i:gb?/\.gbc?$/i:/\.gb[ac]?$/i;
    const zipped=!nes && /\.zip$/i.test(file.name);
    run(create, join, {name:file.name.replace(/\.zip$/i,""), async read(signal) {
      if(zipped){
        const {unpackCartridge}=await import("./gba-zip.js?v=95");
        return unpackCartridge(file,signal,accept);
      }
      if (file.size < 192 || file.size > 32 * 1024 * 1024 || !accept.test(file.name))
        throw Error(nes?"Choose a .nes file.":gb?"Choose a .gb, .gbc or ZIP file.":"Choose a .gba, .gb, .gbc or ZIP file.");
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

    el("play").hidden=true;
    el("download").hidden=gb||has||(!nes&&bundled);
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
      if(id===generation)ui("status-pill").textContent="Browser storage unavailable.";
    }finally{el("keep").disabled=false;}
  };
  const display=()=>nes?mainScreen:ui("handheld-mount").querySelector(".hh-screen-canvas");
  function describe(match,name){
    const thwaite=nes&&!match;
    const url=classic?"assets/gba/gb.wasm?v=97":thwaite?"nrom.wasm":nes?"mmc5.wasm":match?"assets/gba/janus.wasm?v=97":"assets/gba/mgba.wasm?v=97";
    const hash=classic?"b6e2a7d438f8121e1df27317c695b6f0457d7f8db0c7ef45d64add09e41457e6":thwaite?"a66b09dd17c2defc3cfac876958ea95b3a01e9943a77744ab7e8b03d0d48a439":nes?"17cc0933ce64b0d5bb19ab413e8888b735cac976c4f95fe06b8eed6601fbc372":match?
      "1caaaaba10085de4d80b784210d922d2376a3e706b35c868051c4e67b9747a0f":"be4484d74988cc72acdd2bd2af4f36ab1138bc39c34cab97d87151f1aaa8a771";
    const file=url.split("/").pop().split("?")[0];
    const check=verification={file,hash};
    ui("download-link").href=url;
    ui("file-meta").textContent=file;
    ui("verify-meta").textContent="Checking "+file;
    fetch(url).then(r=>r.arrayBuffer()).then(async bytes=>{
      const digest=await crypto.subtle.digest("SHA-256",bytes);
      if(verification!==check)return;
      const value=Array.from(new Uint8Array(digest),n=>n.toString(16).padStart(2,"0")).join("");
      ui("verify-meta").textContent=(value===hash?"SHA-256 verified: ":"SHA-256 mismatch: ")+value;
    }).catch(()=>{if(verification===check)ui("verify-meta").textContent="Verification unavailable";});
    ui("module-title").textContent=(nes?"Nintendo NES / Famicom · ":classic?(rom[0x143]&128?"Game Boy Color · ":"Game Boy · "):"Game Boy Advance · ")+(match?title.name:name);
    ui("module-desc").textContent=nes?"Breathing Earth switches tile banks while the NES draws the screen. The MMC5 cartridge holds 1 MiB of program ROM and 512 KiB of graphics.":match?"JANUS binds ARM and Thumb operations to your Apotris 4.2 cartridge. mGBA provides hardware, sound and cable emulation.":"mGBA compatibility mode";
    ui("module-instructions").textContent="Arrows move. Z and X press A and B. Enter is Start, Backspace is Select."+(nes||classic?"":" Q and E press L and R.");
    ui("input-label").textContent=ui("module-instructions").textContent;
    ui("credit-link").textContent=nes?"Benj Edwards · BX Foundry":match?"Apotris · akouzoukos":"mGBA";
    ui("credit-link").href=match?title.url:"assets/gba/NOTICE.txt";
    ui("credit-license").textContent=nes?"© BX Foundry":"mGBA · MPL 2.0";
    ui("prov-badge").textContent="Local cartridge";
    ui("prov-badge").title="Opened in this browser";
    if(nes)ui("model-btn-0").textContent=thwaite?"1985 NES (Thwaite)":"1985 NES (Breathing Earth)";
    if(thwaite){
      ui("module-desc").textContent="Defend the town for seven nights with fireworks. Thwaite fits its entire program into 16 KiB, with another 8 KiB for the tiles that make up the houses, missiles and night sky.";
      ui("module-instructions").textContent=ui("input-label").textContent="Enter or Space starts the game. Aim with the arrows. X fires from the left silo, Z from the right.";
      ui("credit-link").textContent="Damian Yerrick · Thwaite 0.03 (source)";
      ui("credit-link").href="assets/thwaite/thwaite-0.03.zip";
      ui("credit-license").textContent="GPL-3.0-or-later";
      ui("prov-badge").textContent="Original cartridge";
      ui("prov-badge").title="Thwaite 0.03 · pineight.com";
    }
    if(!nes){
      const metric=id=>ui("handheld-mount").querySelector('[data-hh-spec="'+id+'"]');
      if(metric("lifted")){
        metric("lifted").textContent=match?"ARM + Thumb":"Compatibility";
        metric("hint").textContent="Z / X · A / B · Enter · Start";
        metric("live").textContent="Idle";
        for(const chip of ui("handheld-mount").querySelectorAll(".hh-spec-chip.is-ok"))chip.hidden=true;
      }
    }
    ui("run-btn").textContent="Boot "+(match?title.name:name);
  }
  function picker(){
    if(!title||legacy||(!nes&&defaults))return;
    ui("gba-pad").setAttribute("aria-label","Game Boy Advance controls");
    describe(true,title.name);
    ui("webgl-wrap").hidden=true;
    if(nes){
      ui("model-btn-0").textContent="1985 NES (Breathing Earth)";
      for(let i=0;i<3;i++){
        ui("model-btn-"+i).classList.toggle("is-active",i===0);
        ui("model-btn-"+i).setAttribute("aria-pressed",String(i===0));
      }
      ui("mode-cycle-indicator").textContent="1/3";
    }
    stage.classList.toggle("mmc5-running",nes);
    ui("con6-pulse-btn").textContent=nes?"Start (Space)":ui("con6-pulse-btn").textContent;
    button("audio").textContent=nes?"Enable Console Audio":gb?"Enable DMG Audio":"Enable GBA Audio";
    mainScreen.hidden=!nes;
    ui("run-btn").textContent="Boot "+title.name;
    ui("status-pill").className="wasm-pill";
    ui("status-pill").textContent="Ready";
    ui("timing").textContent="";
    ui("sdl-caption").textContent=nes?"Nintendo NES · Ricoh 2A03 · MMC5":"Game Boy Advance · ARM7TDMI";
    ui("output").textContent=title.name+" · "+(nes?"v17":"v4.2.0");
    const screen=display();
    if(!screen)return;
    screen.width=nes?256:240;screen.height=nes?240:160;
    const ctx=screen.getContext("2d");
    ctx.fillStyle="#0a121c";ctx.fillRect(0,0,screen.width,screen.height);
    ctx.fillStyle="#becbd5";ctx.font="12px monospace";ctx.textAlign="center";
    ctx.fillText("Insert cartridge",screen.width/2,screen.height/2);
  }
  window.JanusGBA = {
    picker,
    boot(){
      if(active&&rom)run();
      else el(stored?"play":"open").click();
    },
    get verification(){return verification;},
    get ownsStage(){return !!title&&!legacy&&!builtIn;},
    legacy(){legacy=true;close();},
    resume(){legacy=false;hooks.restore(selectedKey);},
    control(token,down,bit){
      if(!active||nes)return false;
      const i=bit>=0?bit:tokens.indexOf(token);
      if(i<0)return false;
      if(down){focusGame();press("shell"+i,i);}else held.delete("shell"+i);
      return true;
    },
    action(mode){
      if(!active){
        if(/pulse/.test(mode))el(stored?"play":"open").click();
        return;
      }
      if(/audio_toggle/.test(mode))toggleAudio();
      else if(/pause_toggle/.test(mode)&&!linked){
        paused=!paused;
        button("pause").textContent=(paused?"Resume ":"Pause ")+(nes?"Console":gb?"GB":"GBA");
        release();
      }else if(/pulse/.test(mode)) taps|=8;
      else if(mode===false&&rom)run();
      focusGame();
    },
    select(key, callbacks) {
      close();
      builtIn=false;
      verification=null;
      stage.classList.remove("mmc5-running");
      stage.onblur=null;
      legacy=legacy&&selectedKey===key;
      hooks = callbacks;
      const id=++generation;
      selectedKey=key;
      title=titles[key];
      gbaLaunch.hidden=nesLaunch.hidden=true;
      if(!title||legacy)return;
      gb=key==="tobu_gameboy";
      nes=key==="nes_2a03_ppu_apu";
      const target=nes?nesLaunch:gbaLaunch;
      if(launcher!==target)target.append(...launcher.childNodes);
      launcher=target;
      launcher.hidden=false;
      el("exit").hidden=false;
      el("solo").textContent=nes?"Restart":"Restart solo";
      el("apotris").hidden=gb||nes||!bundled;
      el("saves").hidden=nes;
      remote.hidden=nes||!relay;
      el("file").accept=nes?title.ext:gb?".gb,.gbc,.zip":".gba,.gb,.gbc,.zip";
      el("open").textContent=!nes && relay ? "Open game" : "Open "+title.ext;
      el("open").title=!nes && relay ? (gb?"Open .gb, .gbc or ZIP":"Open .gba, .gb, .gbc or ZIP") : "Open "+title.ext;
      el("play").textContent="Play "+title.name;
      el("download").textContent="Get "+title.name+(nes?"":" 4.2");
      el("download").href=title.url;
      el("pad").setAttribute("aria-label",nes?"NES controls":gb?"Game Boy controls":"Game Boy Advance controls");
      for(const b of el("pad").children)b.hidden=(gb||nes)&&["L","R"].includes(b.textContent);
      const keep=returning&&stored;
      showStored(keep);
      if(gb){builtIn=true;return;}
      function resolved(bytes){
        if(id!==generation||active)return;
        showStored(keep||!!bytes);
        if(!defaults)return;
        if(bytes)return run(0,"",{name:title.name,read:()=>bytes});
        if(nes){
          return run(0,"",{name:"Thwaite",async read(signal){
            const response=await fetch("assets/thwaite/thwaite.nes",{signal});
            if(!response.ok)throw Error("Thwaite is unavailable.");
            return response.arrayBuffer();
          }});
        }
        if(bundled)return;
        builtIn=true;
        el("play").hidden=!keep;
        for(const chip of ui("handheld-mount").querySelectorAll(".hh-spec-chip.is-ok"))chip.hidden=false;
        hooks.builtIn();
      }
      if(!returning&&storageAvailable()&&(nes||!bundled)){
        store(title.hash,"get").then(resolved,()=>resolved(null));
      }else queueMicrotask(()=>resolved(null));

    },
    get playing() { return !!active; }
  };
})();
