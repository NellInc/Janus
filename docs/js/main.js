// JANUS Sprint 84: Modular ES Critical Boot Entrypoint (T019-T021)
// Boot payload stays well under <= 45 KB gzipped and lazily imports heavy panels on demand.
import { loadManifest, loadCategory, searchDemos } from "./catalog.js";
import { verifyWasmBytes, loadSha256Sums } from "./verifier.js";
import { StageLifecycle, createFixedAccumulator } from "./stage.js";

let _enhLoaded = false;
function loadStageEnhancements() {
  if (_enhLoaded) return;
  _enhLoaded = true;
  import("./stage_enhancements.js").catch(() => {});
}
if (typeof window !== "undefined") {
  const trigger = () => loadStageEnhancements();
  for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(ev, trigger, { once: true, passive: true });
  }
  window.addEventListener("janus:stage-boot", trigger, { once: true });
}

window.JANUS_MODULAR = {
  loadManifest,
  loadCategory,
  searchDemos,
  verifyWasmBytes,
  loadSha256Sums,
  StageLifecycle,
  createFixedAccumulator,
  lifecycle: new StageLifecycle(),
};
