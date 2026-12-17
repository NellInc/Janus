// User-selected files never leave the page. Network sessions are explicit.
(() => {
  "use strict";
  const janus = document.currentScript.dataset.janus;
  const bundled = document.currentScript.dataset.apotris === "1";
  // Static deployments opt in only after a dedicated relay has been provisioned.
  const relay = document.currentScript.dataset.link || (bundled ? "/link/v1" : "");
  const bench = document.querySelector(".wasm-workbench");
  const el = name => document.getElementById("gba-" + name);
  const launcher = document.createElement("span");
  launcher.id = "gba-launch";
  launcher.hidden = true;
  launcher.innerHTML = `
    <button type="button" id="gba-apotris" class="cta-primary">Play Apotris</button>
    <button type="button" id="gba-open" class="fault-btn">Open .gba</button>
    <a id="gba-download" href="https://akouzoukos.com/apotris/downloads" target="_blank" rel="noopener">Get Apotris 4.2</a>
    <input type="file" id="gba-file" accept=".gba" hidden>`;
  document.getElementById("wasm-stage-controls").prepend(launcher);
  el("apotris").hidden = !bundled;
  el("download").hidden = bundled;
  const info = document.createElement("section");
  info.id = "gba-notes";
  info.innerHTML = `
    <h3 id="gba-title"></h3>
    <p class="prose-sm">Game Boy Advance · <span id="gba-engine"></span><a href="assets/gba/NOTICE.txt" target="_blank" rel="noopener">mGBA</a></p>
    <p class="prose-sm">Your cartridge stays in this browser. Linked players exchange controls and a cartridge fingerprint.</p>
    <p class="prose-sm">Arrows move. Z and X press A and B. Q and E press L and R. Enter is Start, Backspace is Select.</p>`;
  bench.querySelector(".wasm-controls").prepend(info);
  const panel = document.createElement("section");
  panel.id = "gba-player";
  panel.innerHTML = `
    <div class="wasm-run-bar wasm-stage-controls">
      <button type="button" class="fault-btn" id="gba-exit">Return</button>
      <button type="button" class="fault-btn" id="gba-sound">Sound on</button>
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
      audio = hooks.sound();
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
  window.addEventListener("pagehide", close);
  document.addEventListener("visibilitychange", () => { if (document.hidden) { release(); mute(); } });
  el("exit").onclick = () => {
    close();
    hooks.restore("gba_arkanoid");
  };
  async function run(create = 0, join = "", source) {
    active?.abort();
    release();
    const {signal} = active = new AbortController();
    hooks.stop();
    bench.classList.add("is-gba-player");
    const canvas = el("display").cloneNode(false);
    el("display").replaceWith(canvas);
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
        rom = new Uint8Array(bytes);
        el("solo").disabled = false;
        el("link").hidden = !relay;
      }
      const {play} = await import("./gba-session.js");
      if (signal.aborted) return;
      await play({rom, create, join, relay, janus, engine:el("engine"), canvas, keys, onStatus, signal, onError, ready:el("ready"),
        onPCM: pcm => { if (!signal.aborted) audio?.pushInt16(pcm, pcm.length / 2); }});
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
      if (file.size < 192 || file.size > 32 * 1024 * 1024 || !/\.gba$/i.test(file.name))
        throw Error("Choose a .gba cartridge up to 32 MiB.");
      return file.arrayBuffer();
    }});
  };
  if (bundled) el("apotris").onclick = () => run(0, "", {name:"Apotris", async read(signal) {
    const response = await fetch("/local/apotris.gba", {signal});
    if (!response.ok) throw Error("Apotris is unavailable.");
    return response.arrayBuffer();
  }});
  window.JanusGBA = {
    select(key, callbacks) {
      close();
      hooks = callbacks;
      launcher.hidden = key !== "gba_arkanoid";
    },
    get playing() { return !!active; }
  };
})();
