// JANUS Sprint 84: Modular ES Critical Boot Entrypoint (T019-T021)
// Boot payload stays well under <= 45 KB gzipped and lazily imports heavy panels on demand.
import { loadManifest, loadCategory, searchDemos } from "./catalog.js";
import { verifyWasmBytes, loadSha256Sums } from "./verifier.js";
import { StageLifecycle, createFixedAccumulator } from "./stage.js";
import "./stage_enhancements.js?v=117";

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
