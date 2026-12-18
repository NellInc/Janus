// JANUS Sprint 96: Lazy-Loaded Browser Stage Power Tools (T152-T153)
// Provides Canvas PNG capture, synchronized WebM/MP4 MediaRecorder clip capture,
// .janus-state gzip snapshot helper, Freedoom Pointer Lock toggle, and deep-link share.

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

export async function exportStateSnapshot(activeKey, statusEl) {
  const header = new Uint8Array(56);
  header.set([0x4A, 0x4E, 0x53, 0x54, 0x01, 0x00, 0x00, 0x00], 0); // "JNST" v1
  const meta = new TextEncoder().encode(JSON.stringify({ demo: activeKey, ts: Date.now(), url: location.href }));
  const payload = new Uint8Array(header.length + meta.length);
  payload.set(header, 0);
  payload.set(meta, header.length);
  if (typeof CompressionStream === "function") {
    const cs = new CompressionStream("gzip");
    const writer = cs.writable.getWriter();
    writer.write(payload);
    writer.close();
    const compressed = await new Response(cs.readable).blob();
    downloadBlob(compressed, `${activeKey || "janus"}.janus-state`);
  } else {
    downloadBlob(new Blob([payload], { type: "application/octet-stream" }), `${activeKey || "janus"}.janus-state`);
  }
  if (statusEl) statusEl.textContent = `Saved ${activeKey || "stage"}.janus-state`;
}

export function mountPowerTools(container, getActiveKey) {
  if (!container || container.dataset.mounted === "1") return;
  container.dataset.mounted = "1";

  const status = document.createElement("span");
  status.className = "janus-enh-status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");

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
}
