// JANUS v1.1.0: Lazy-Loaded Browser Stage Power Tools
// Provides Canvas PNG capture, synchronized WebM/MP4 MediaRecorder clip capture,
// real WebAssembly linear-memory .janus-state gzip save/load (JNST v1 with SHA-256 verification),
// live WASM export/memory inspector, Freedoom Pointer Lock toggle, and deep-link share.

let mediaRecorder = null;
let recordedChunks = [];

function pickCanvas() {
  for (const id of ["wasm-dx-canvas", "wasm-sdl-canvas"]) {
    const el = document.getElementById(id);
    if (el && !el.hidden && el.width > 0 && el.height > 0) return el;
  }
  return document.querySelector("#live-wasm canvas");
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function hexToBytes32(hex) {
  const out = new Uint8Array(32);
  const clean = String(hex || "").toLowerCase().replace(/[^0-9a-f]/g, "");
  for (let i = 0; i < 32 && i * 2 + 1 < clean.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytes32ToHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

// 56-byte JNST v1 header layout:
// [0..3]   "JNST" magic
// [4..7]   version (uint32 LE = 1)
// [8..39]  active WASM SHA-256 (32 raw bytes)
// [40..47] linear memory byte length (uint64 LE; 0 if metadata-only)
// [48..51] JSON metadata byte length (uint32 LE)
// [52..55] flags (uint32 LE: bit 0 = linear memory attached)
export async function exportStateSnapshot(activeKey, statusEl) {
  const active = window.__janusActiveWasm || null;
  const sha = active && active.sha256 ? active.sha256 : "";
  const memBuf = active && active.memory && active.memory.buffer ? new Uint8Array(active.memory.buffer) : null;
  const memBytes = memBuf ? memBuf.byteLength : 0;

  const meta = new TextEncoder().encode(JSON.stringify({
    demo: activeKey || "",
    title: active ? active.title : "",
    url: location.href,
    wasm_sha256: sha,
    memory_bytes: memBytes,
    ts: Date.now(),
  }));

  const header = new Uint8Array(56);
  const dv = new DataView(header.buffer);
  header.set([0x4A, 0x4E, 0x53, 0x54], 0); // "JNST"
  dv.setUint32(4, 1, true);
  header.set(hexToBytes32(sha), 8);
  dv.setUint32(40, memBytes >>> 0, true);
  dv.setUint32(44, Math.floor(memBytes / 0x100000000) >>> 0, true);
  dv.setUint32(48, meta.byteLength >>> 0, true);
  dv.setUint32(52, memBuf ? 1 : 0, true);

  const payload = new Uint8Array(56 + meta.byteLength + memBytes);
  payload.set(header, 0);
  payload.set(meta, 56);
  if (memBuf) payload.set(memBuf, 56 + meta.byteLength);

  let outBlob;
  if (typeof CompressionStream === "function") {
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    writer.write(payload);
    writer.close();
    outBlob = await new Response(cs.readable).blob();
  } else {
    outBlob = new Blob([payload], { type: "application/octet-stream" });
  }
  downloadBlob(outBlob, `${activeKey || "janus"}.janus-state`);
  if (statusEl) {
    const memLabel = memBytes > 0 ? `${(memBytes / 1024).toFixed(0)} KiB WASM RAM -> ${(outBlob.size / 1024).toFixed(1)} KiB gz` : "metadata snapshot";
    statusEl.textContent = `Saved ${activeKey || "stage"}.janus-state (${memLabel})`;
  }
}

export async function importStateSnapshot(file, statusEl) {
  const active = window.__janusActiveWasm || null;
  if (!active || !active.memory || !active.memory.buffer) {
    if (statusEl) statusEl.textContent = "Load a live WASM demo first before restoring a .janus-state snapshot";
    return;
  }
  let raw = new Uint8Array(await file.arrayBuffer());
  if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
    if (typeof DecompressionStream !== "function") {
      if (statusEl) statusEl.textContent = "Browser lacks DecompressionStream('gzip') to unpack .janus-state";
      return;
    }
    const ds = new DecompressionStream("gzip");
    const writer = ds.writable.getWriter();
    writer.write(raw);
    writer.close();
    raw = new Uint8Array(await new Response(ds.readable).arrayBuffer());
  }
  if (raw.length < 56 || raw[0] !== 0x4A || raw[1] !== 0x4E || raw[2] !== 0x53 || raw[3] !== 0x54) {
    if (statusEl) statusEl.textContent = `Rejected ${file.name}: invalid JNST snapshot header`;
    return;
  }
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const ver = dv.getUint32(4, true);
  if (ver !== 1) {
    if (statusEl) statusEl.textContent = `Rejected ${file.name}: unsupported JNST version ${ver}`;
    return;
  }
  const snapSha = bytes32ToHex(raw.subarray(8, 40));
  const activeSha = String(active.sha256 || "").toLowerCase();
  if (!activeSha || snapSha !== activeSha) {
    if (statusEl) statusEl.textContent = `Refused restore: snapshot SHA-256 (${snapSha.slice(0, 12)}...) does not match active demo (${activeSha.slice(0, 12)}...)`;
    return;
  }
  const memBytes = dv.getUint32(40, true) + dv.getUint32(44, true) * 0x100000000;
  const metaLen = dv.getUint32(48, true);
  const memOffset = 56 + metaLen;
  if (memBytes === 0 || memOffset + memBytes > raw.length) {
    if (statusEl) statusEl.textContent = `Rejected ${file.name}: truncated or metadata-only snapshot`;
    return;
  }
  const curBytes = active.memory.buffer.byteLength;
  if (memBytes > curBytes) {
    const extraPages = Math.ceil((memBytes - curBytes) / 65536);
    active.memory.grow(extraPages);
  }
  new Uint8Array(active.memory.buffer).set(raw.subarray(memOffset, memOffset + memBytes), 0);
  if (statusEl) statusEl.textContent = `Restored ${(memBytes / 1024).toFixed(0)} KiB WASM linear memory (SHA-256 verified)`;
}

export function mountPowerTools(container, getActiveKey) {
  if (!container || container.dataset.mounted === "1") return;
  container.dataset.mounted = "1";

  const status = document.createElement("span");
  status.className = "janus-enh-status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");

  const inspectorPre = document.createElement("pre");
  inspectorPre.hidden = true;
  inspectorPre.style.cssText = "width:100%;margin:6px 0 0;padding:8px 10px;border-radius:6px;background:#020617;border:1px solid #1e293b;color:#93c5fd;white-space:pre-wrap;font:500 12px/1.4 var(--mono,monospace);max-height:180px;overflow:auto;";

  const mkBtn = (label, onClick) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "janus-enh-btn";
    b.textContent = label;
    b.addEventListener("click", onClick);
    container.appendChild(b);
    return b;
  };

  mkBtn("Snapshot PNG", () => {
    const c = pickCanvas();
    if (!c) { status.textContent = "No active canvas to capture"; return; }
    c.toBlob((blob) => {
      if (!blob) return;
      downloadBlob(blob, `janus_${getActiveKey() || "stage"}.png`);
      status.textContent = "Saved lossless PNG snapshot";
    }, "image/png");
  });

  const recBtn = mkBtn("Record Clip", () => {
    if (mediaRecorder && mediaRecorder.state === "recording") {
      mediaRecorder.stop();
      recBtn.textContent = "Record Clip";
      return;
    }
    const c = pickCanvas();
    if (!c || typeof c.captureStream !== "function" || typeof MediaRecorder === "undefined") {
      status.textContent = "MediaRecorder unsupported in this browser";
      return;
    }
    const codecs = [
      "video/webm;codecs=vp9,opus",
      "video/webm;codecs=vp8,opus",
      "video/webm",
      "video/mp4",
    ];
    const mimeType = codecs.find((t) => MediaRecorder.isTypeSupported(t)) || "";
    const stream = c.captureStream(60);
    recordedChunks = [];
    mediaRecorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    mediaRecorder.ondataavailable = (ev) => { if (ev.data && ev.data.size > 0) recordedChunks.push(ev.data); };
    mediaRecorder.onstop = () => {
      const ext = mimeType.includes("mp4") ? "mp4" : "webm";
      const blob = new Blob(recordedChunks, { type: mimeType || "video/webm" });
      downloadBlob(blob, `janus_${getActiveKey() || "stage"}.${ext}`);
      status.textContent = `Saved ${ext.toUpperCase()} clip (${(blob.size / 1024).toFixed(1)} KB)`;
    };
    mediaRecorder.start();
    recBtn.textContent = "Stop Recording";
    status.textContent = `Recording ${mimeType || "video"}...`;
  });

  mkBtn("Save .janus-state", () => { exportStateSnapshot(getActiveKey(), status); });

  const loadInp = document.createElement("input");
  loadInp.type = "file";
  loadInp.accept = ".janus-state";
  loadInp.style.display = "none";
  loadInp.addEventListener("change", () => {
    const f = loadInp.files && loadInp.files[0];
    loadInp.value = "";
    if (f) importStateSnapshot(f, status);
  });
  container.appendChild(loadInp);
  mkBtn("Load .janus-state", () => { loadInp.click(); });

  mkBtn("Inspect Live WASM", () => {
    inspectorPre.hidden = !inspectorPre.hidden;
    if (!inspectorPre.hidden) {
      const active = window.__janusActiveWasm || null;
      if (!active) {
        inspectorPre.textContent = "No active WebAssembly module instantiated yet.";
      } else {
        const memBytes = active.memory && active.memory.buffer ? active.memory.buffer.byteLength : 0;
        inspectorPre.textContent = [
          `Demo    : ${getActiveKey() || active.url} (${active.title || active.url})`,
          `SHA-256 : ${active.sha256}`,
          `Binary  : ${active.byteLength.toLocaleString()} B | Imports: ${active.importCount} (zero host imports)`,
          `Memory  : ${(memBytes / 65536).toFixed(0)} pages (${(memBytes / 1024).toFixed(0)} KiB linear RAM)`,
          `Exports (${active.exportsList.length}): ${active.exportsList.join(", ")}`,
        ].join("\n");
      }
    }
  });

  mkBtn("Copy Deep Link", async () => {
    const k = getActiveKey();
    const u = new URL(location.href);
    if (k) u.searchParams.set("demo", k);
    const link = u.toString();
    try {
      await navigator.clipboard.writeText(link);
      status.textContent = `Copied ${link}`;
    } catch (_) {
      status.textContent = link;
    }
  });

  mkBtn("Mouse Look (Pointer Lock)", () => {
    const c = pickCanvas();
    if (!c || typeof c.requestPointerLock !== "function") {
      status.textContent = "Pointer Lock unavailable on this device";
      return;
    }
    c.requestPointerLock();
    status.textContent = "Pointer Lock requested (press Esc to release)";
  });

  container.appendChild(status);
  container.appendChild(inspectorPre);
}
