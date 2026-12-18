// JANUS Sprint 84/86/95: Unified Controls, Pointer Lock & W3C Gamepad Bridge (T019, T033, T149)

export function mountPointerLockBar(parentEl, getActiveKey) {
  const bar = document.createElement("div");
  bar.id = "janus-doom-look-bar";
  bar.className = "janus-enh-bar";
  bar.hidden = true;
  bar.innerHTML = `
    <button type="button" class="janus-enh-btn" id="janus-doom-plock-btn">Enable Mouse-Look (Esc releases)</button>
    <label style="font:600 12px var(--mono,monospace);color:#cbd5e1;display:inline-flex;align-items:center;gap:6px;">
      Sensitivity
      <input type="range" id="janus-doom-sens" min="1" max="10" value="4" style="min-height:44px;width:110px;">
    </label>
    <span class="janus-enh-status" id="janus-doom-plock-status">Pointer Lock: Off</span>
  `;
  if (parentEl) parentEl.insertAdjacentElement("afterend", bar);

  const btn = bar.querySelector("#janus-doom-plock-btn");
  const sensEl = bar.querySelector("#janus-doom-sens");
  const statusEl = bar.querySelector("#janus-doom-plock-status");
  let timer = 0;
  let heldCode = "";

  const release = () => {
    if (heldCode) {
      window.dispatchEvent(new KeyboardEvent("keyup", { key: heldCode, code: heldCode, bubbles: true }));
      heldCode = "";
    }
  };
  if (btn) {
    btn.addEventListener("click", () => {
      const canvas = document.getElementById("wasm-sdl-canvas");
      if (canvas && canvas.requestPointerLock) canvas.requestPointerLock();
    });
  }
  document.addEventListener("pointerlockchange", () => {
    const locked = Boolean(document.pointerLockElement);
    if (statusEl) statusEl.textContent = locked ? "Pointer Lock: Active (Esc to release)" : "Pointer Lock: Off";
    if (!locked) release();
  });
  window.addEventListener("mousemove", (e) => {
    if (!document.pointerLockElement || getActiveKey() !== "doomgeneric_freedoom") return;
    const sens = Number(sensEl ? sensEl.value : 4) || 4;
    const thresh = Math.max(2, 12 - sens);
    if (Math.abs(e.movementX) < thresh) return;
    const code = e.movementX > 0 ? "ArrowRight" : "ArrowLeft";
    if (heldCode !== code) {
      release();
      heldCode = code;
      window.dispatchEvent(new KeyboardEvent("keydown", { key: code, code, bubbles: true }));
    }
    clearTimeout(timer);
    timer = setTimeout(release, 55);
  });
  return bar;
}
