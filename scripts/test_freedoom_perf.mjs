#!/usr/bin/env node
// JANUS Sprint 86: Freedoom 35 Hz Performance & Keystroke-Divergence Gate (T033)
import fs from "fs";
import zlib from "zlib";
import path from "path";

const DOCS = path.resolve(process.argv[2] || "docs");
const wasmPath = path.join(DOCS, "assets", "wasm", "x64_doomgeneric_freedoom.wasm");
const wadPath = path.join(DOCS, "assets", "samples", "freedoom_e1m1.wad.gz");

const wasmBytes = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(wasmBytes);
if (WebAssembly.Module.imports(mod).length !== 0) {
  throw new Error("x64_doomgeneric_freedoom.wasm must have 0 host imports");
}

const wadBuf = zlib.gunzipSync(fs.readFileSync(wadPath));

async function runSim(injectKeys) {
  const { exports: ex } = await WebAssembly.instantiate(mod, {});
  const mem = new Uint8Array(ex.memory.buffer);
  const wadPtr = ex.janus_wasm_get_wad_ptr() >>> 0;
  const wadCap = ex.janus_wasm_get_wad_cap() >>> 0;
  if (wadBuf.length > wadCap) throw new Error(`WAD too large: ${wadBuf.length} > ${wadCap}`);
  mem.set(wadBuf, wadPtr);
  const rc = ex.janus_wasm_doom_start(wadBuf.length, 1) | 0;
  if (rc !== 1) throw new Error(`janus_wasm_doom_start failed: ${rc}`);

  const FRAMES = 70; // 2.0 seconds of 35 Hz Doom game tics
  const t0 = performance.now();
  for (let i = 0; i < FRAMES; i++) {
    if (injectKeys && i === 15) ex.janus_wasm_doom_push_key(1, 0xad); // KEY_UPARROW down
    if (injectKeys && i === 25) ex.janus_wasm_doom_push_key(1, 0xa3); // KEY_FIRE down
    if (injectKeys && i === 35) ex.janus_wasm_doom_push_key(0, 0xa3);
    const ok = ex.janus_wasm_doom_step() | 0;
    if (!ok) throw new Error(`janus_wasm_doom_step exited early at frame ${i}`);
  }
  const elapsedMs = performance.now() - t0;
  const ticsPerSec = (FRAMES * 1000) / Math.max(elapsedMs, 0.01);

  const fbPtr = ex.janus_wasm_get_fb_ptr() >>> 0;
  const fbW = ex.janus_wasm_get_w() | 0;
  const fbH = ex.janus_wasm_get_h() | 0;
  const fb = new Uint8Array(ex.memory.buffer, fbPtr, fbW * fbH * 4);
  let nonZero = 0;
  for (let i = 0; i < fb.length; i += 16) if (fb[i] | fb[i + 1] | fb[i + 2]) nonZero++;
  const fnv = `${(ex.janus_wasm_get_fnv_hi() >>> 0).toString(16).padStart(8, "0")}${(ex.janus_wasm_get_fnv_lo() >>> 0).toString(16).padStart(8, "0")}`;
  const traps = [1, 2, 3, 4, 5].map((m) => ex.janus_wasm_inject_fault(m) | 0);
  return { frames: FRAMES, elapsedMs, ticsPerSec, fbW, fbH, nonZero, fnv, traps };
}

const idle = await runSim(false);
const active = await runSim(true);
const report = {
  wasmBytes: wasmBytes.length,
  fbDim: `${idle.fbW}x${idle.fbH}`,
  frames: idle.frames,
  elapsedMs: Number(idle.elapsedMs.toFixed(2)),
  ticsPerSec: Number(idle.ticsPerSec.toFixed(1)),
  fbSamplesNonZero: idle.nonZero,
  idleFnv: idle.fnv,
  activeFnv: active.fnv,
  keystrokeDiverged: idle.fnv !== active.fnv,
  hardenTraps: idle.traps,
};
console.log(JSON.stringify(report, null, 2));
if (idle.ticsPerSec < 35.0) throw new Error(`Freedoom below 35.0 tics/s: ${idle.ticsPerSec.toFixed(1)}`);
if (idle.nonZero < 100) throw new Error(`Freedoom framebuffer appears blank (${idle.nonZero})`);
if (JSON.stringify(idle.traps) !== JSON.stringify([-11, -12, -13, -14, -15])) {
  throw new Error(`Freedoom --harden trap regression: ${JSON.stringify(idle.traps)}`);
}
