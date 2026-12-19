// JANUS Retro CRT & DriveSynth Drawer UI (lazy-loaded on demand from stage_enhancements.js)
import { getRetroCRT } from "./retro_crt.js?v=117";
import { getDriveSynth, PROFILES, MODES } from "./drivesynth_audio.js?v=117";

const CRT_OPTIONS = [
  { key: "off",     label: "CRT: Off" },
  { key: "lottes",  label: "CRT-Lottes" },
  { key: "hyllian", label: "CRT-Hyllian" },
  { key: "beam",    label: "CRT Beam Sim" },
];

export function mountRetroPolish(drawer) {
  if (!drawer || drawer.dataset.mounted === "1") return;
  drawer.dataset.mounted = "1";
  drawer.id = "janus-retro-drawer";

  const crt = getRetroCRT();
  const ds = getDriveSynth();

  const crtBtns = new Map();
  const syncCrtButtons = (active) => {
    crtBtns.forEach((btn, key) => {
      const on = key === active;
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.style.borderColor = on ? "#38bdf8" : "";
      btn.style.background = on ? "#0c2d48" : "";
    });
  };

  CRT_OPTIONS.forEach(({ key, label }) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "janus-enh-btn";
    b.dataset.crtMode = key;
    b.textContent = label;
    b.addEventListener("click", () => {
      crt.setMode(key);
      syncCrtButtons(crt.getMode());
    });
    crtBtns.set(key, b);
    drawer.appendChild(b);
  });
  syncCrtButtons(crt.getMode());
  crt.listeners.add(syncCrtButtons);

  const driveSel = document.createElement("select");
  driveSel.id = "janus-drive-select";
  driveSel.className = "janus-enh-btn";
  driveSel.setAttribute("aria-label", "DriveSynth mechanical drive profile");
  const offOpt = document.createElement("option");
  offOpt.value = "off";
  offOpt.textContent = "Drive Audio: Off";
  driveSel.appendChild(offOpt);
  PROFILES.forEach((p) => {
    const o = document.createElement("option");
    o.value = String(p.id);
    o.textContent = p.label;
    driveSel.appendChild(o);
  });

  const modeSel = document.createElement("select");
  modeSel.id = "janus-drive-mode";
  modeSel.className = "janus-enh-btn";
  modeSel.setAttribute("aria-label", "DriveSynth activity mode");
  MODES.forEach((m) => {
    const o = document.createElement("option");
    o.value = String(m.id);
    o.textContent = m.label;
    modeSel.appendChild(o);
  });
  modeSel.hidden = true;

  const burstBtn = document.createElement("button");
  burstBtn.type = "button";
  burstBtn.id = "janus-drive-burst";
  burstBtn.className = "janus-enh-btn";
  burstBtn.textContent = "Seek Burst";
  burstBtn.hidden = true;

  const ledSpan = document.createElement("span");
  ledSpan.id = "janus-drive-leds";
  ledSpan.className = "janus-enh-status";
  ledSpan.hidden = true;
  ledSpan.setAttribute("aria-live", "polite");

  let ledTimer = 0;
  const updateLed = () => {
    if (!ds.enabled) {
      if (ledTimer) { clearInterval(ledTimer); ledTimer = 0; }
      ledSpan.hidden = true;
      return;
    }
    const st = ds.getStatus();
    const rd = st.readLED > 0.05 ? "#22c55e" : "#334155";
    const wr = st.writeLED > 0.05 ? "#f59e0b" : "#334155";
    const rpm = Math.round(st.spin * 100);
    ledSpan.hidden = false;
    ledSpan.innerHTML = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${rd};margin-right:4px"></span>RD <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${wr};margin:0 4px 0 6px"></span>WR ${rpm}%`;
  };

  driveSel.addEventListener("change", async () => {
    const val = driveSel.value;
    if (val === "off") {
      ds.disable();
      modeSel.hidden = true;
      burstBtn.hidden = true;
      updateLed();
      return;
    }
    const id = Number(val);
    const ok = await ds.enable(id);
    if (ok) {
      modeSel.hidden = false;
      burstBtn.hidden = false;
      updateLed();
      if (!ledTimer) ledTimer = window.setInterval(updateLed, 180);
    }
  });

  modeSel.addEventListener("change", () => {
    ds.setMode(Number(modeSel.value));
  });

  burstBtn.addEventListener("click", () => {
    ds.triggerBurst(120, 48, 491520, 196608);
    updateLed();
  });

  drawer.append(driveSel, modeSel, burstBtn, ledSpan);
}
