// JANUS Sprint 95: WebMIDI API + Client-Side 4 MB Media Drop-In Validator (T147-T148)
const MAX_MEDIA_BYTES = 4 * 1024 * 1024;

export function detectMediaFormat(bytes) {
  if (!bytes || bytes.length < 4) return null;
  if (bytes[0] === 0x4D && bytes[1] === 0x54 && bytes[2] === 0x68 && bytes[3] === 0x64) {
    return { format: "MIDI", ext: ".mid", targets: ["roland_mt32_sc88_studio", "jieli_pi32v2_fm1_synth", "adlib_gold_opl3", "sbawe_32_64", "gus_max", "mda_jx10"] };
  }
  if (bytes[0] === 0xF0 && bytes[bytes.length - 1] === 0xF7) {
    return { format: "SYSEX", ext: ".syx", targets: ["jieli_pi32v2_fm1_synth", "roland_mt32_sc88_studio"] };
  }
  if (bytes[0] === 0x56 && bytes[1] === 0x67 && bytes[2] === 0x6D && bytes[3] === 0x20) {
    return { format: "VGM", ext: ".vgm", targets: ["genesis_ym2612", "adlib_gold_opl3"] };
  }
  if ((bytes[0] === 0x50 || bytes[0] === 0x52) && bytes[1] === 0x53 && bytes[2] === 0x49 && bytes[3] === 0x44) {
    return { format: "SID", ext: ".sid", targets: ["c64_vic2_sid"] };
  }
  if (bytes.length >= 1084) {
    const tag = String.fromCharCode(bytes[1080], bytes[1081], bytes[1082], bytes[1083]);
    if (tag === "M.K." || tag === "4CHN" || tag === "8CHN" || tag === "M!K!") {
      return { format: "MOD", ext: ".mod", targets: ["amiga_paula", "gus_max", "sbawe_32_64"] };
    }
  }
  return null;
}

export function mountWebMidiAndDropIn(container) {
  if (!container || container.dataset.mounted === "1") return;
  container.dataset.mounted = "1";

  const hasWebMidi = typeof navigator !== "undefined" && typeof navigator.requestMIDIAccess === "function";
  const status = document.createElement("span");
  status.className = "janus-enh-status";
  status.setAttribute("role", "status");
  status.setAttribute("aria-live", "polite");

  if (hasWebMidi) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "janus-enh-btn";
    btn.textContent = "Connect MIDI Keyboard";
    status.textContent = "WebMIDI ready (click to authorize)";
    btn.addEventListener("click", async () => {
      try {
        const access = await navigator.requestMIDIAccess({ sysex: true });
        const wireInputs = () => {
          let count = 0;
          for (const input of access.inputs.values()) {
            count++;
            input.onmidimessage = (ev) => {
              const d = ev.data || [];
              window.dispatchEvent(new CustomEvent("janus:midi", { detail: { status: d[0] || 0, d1: d[1] || 0, d2: d[2] || 0, raw: d } }));
              status.textContent = `MIDI ch=${((d[0] || 0) & 0x0F) + 1} cmd=0x${(d[0] || 0).toString(16)} note=${d[1] || 0} vel=${d[2] || 0}`;
            };
          }
          status.textContent = count > 0 ? `MIDI connected (${count} device${count > 1 ? "s" : ""})` : "MIDI authorized (0 devices attached; hot-plug active)";
        };
        access.onstatechange = wireInputs;
        wireInputs();
      } catch (err) {
        status.textContent = `WebMIDI unavailable: ${err && err.message ? err.message : "permission denied"}`;
      }
    });
    container.appendChild(btn);
  } else {
    status.textContent = "WebMIDI unsupported on this browser: QWERTY, Touch Keys & File Drop-In Active";
  }

  const label = document.createElement("label");
  label.className = "janus-enh-btn";
  label.textContent = "Drop .mid/.syx/.mod/.vgm/.sid";
  const inp = document.createElement("input");
  inp.type = "file";
  inp.accept = ".mid,.midi,.syx,.mod,.vgm,.sid";
  inp.style.display = "none";
  inp.addEventListener("change", () => {
    const file = inp.files && inp.files[0];
    if (!file) return;
    if (file.size > MAX_MEDIA_BYTES) {
      status.textContent = `Rejected ${file.name}: exceeds 4 MB local client-side limit`;
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const bytes = new Uint8Array(reader.result);
      const info = detectMediaFormat(bytes);
      if (!info) {
        status.textContent = `Unsupported magic bytes in ${file.name} (expected MThd, SysEx, M.K., Vgm, or PSID/RSID)`;
        return;
      }
      window.__janusDroppedMedia = { name: file.name, format: info.format, bytes };
      window.dispatchEvent(new CustomEvent("janus:media-drop", { detail: { name: file.name, format: info.format, size: bytes.length, bytes } }));
      status.textContent = `Loaded ${info.format} locally (${file.name}, ${bytes.length.toLocaleString()} B, zero server upload)`;
    };
    reader.readAsArrayBuffer(file);
  });
  label.appendChild(inp);
  container.appendChild(label);
  container.appendChild(status);
}
