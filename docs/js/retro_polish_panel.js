// JANUS Retro CRT & DriveSynth Drawer UI (lazy-loaded on demand from stage_enhancements.js)
// Includes authentic era-matched Macintosh presets for Classic 68k Mac and PowerPC Macs.
import { getRetroCRT } from "./retro_crt.js?v=118";
import { getDriveSynth, PROFILES, MODES } from "./drivesynth_audio.js?v=118";

const CRT_OPTIONS = [
  { key: "off",     label: "CRT: Off" },
  { key: "lottes",  label: "CRT-Lottes" },
  { key: "hyllian", label: "CRT-Hyllian" },
  { key: "beam",    label: "CRT Beam Sim" },
];

// Era-matched Macintosh presets (auto-applied on Classic 68k Mac & PowerPC Macs)
export const MAC_PRESETS = {
  m68k_classic_mac_aline_traps: {
    crt: "lottes",
    models: [
      { profile: 0, label: 'Mac Plus: 3.5" Floppy + CRT-Lottes' },
      { profile: 2, label: "Mac SE/30: Stepper SCSI HDD + CRT-Lottes" },
      { profile: 2, label: "Classic II: Stepper SCSI HDD + CRT-Lottes" },
    ],
    defaultProfile: 0,
  },
  ppc_mac_6100_g3_g4_g5: {
    crt: "hyllian",
    models: [
      { profile: 3, label: "Power Mac 6100: IDE/SCSI HDD + CRT-Hyllian" },
      { profile: 3, label: "Power Mac G3 B&W: IDE HDD + CRT-Hyllian" },
      { profile: 4, label: "Power Mac G4 Cube: Desktop HDD + CRT-Hyllian" },
      { profile: 4, label: "Power Mac G5: Desktop HDD + CRT-Hyllian" },
    ],
    defaultProfile: 3,
  },
};

let panelApi = null;

export function mountRetroPolish(drawer) {
  if (!drawer) return panelApi;
  if (drawer.dataset.mounted === "1" && panelApi) return panelApi;
  drawer.dataset.mounted = "1";
  drawer.id = "janus-retro-drawer";

  const crt = getRetroCRT();
  const ds = getDriveSynth();
  let userTouchedCrt = false;
  let userTouchedDrive = false;
  let autoCrtActive = false;
  let autoDriveActive = false;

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
      userTouchedCrt = true;
      autoCrtActive = false;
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

  const presetBadge = document.createElement("span");
  presetBadge.id = "janus-mac-preset-badge";
  presetBadge.className = "janus-enh-status";
  presetBadge.hidden = true;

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

  const applyDriveProfile = async (profileId, isAuto = false) => {
    if (profileId === "off") {
      ds.disable();
      driveSel.value = "off";
      modeSel.hidden = true;
      burstBtn.hidden = true;
      updateLed();
      return false;
    }
    const id = Number(profileId);
    driveSel.value = String(id);
    const ok = await ds.enable(id);
    if (ok) {
      if (isAuto) autoDriveActive = true;
      modeSel.hidden = false;
      burstBtn.hidden = false;
      updateLed();
      if (!ledTimer) ledTimer = window.setInterval(updateLed, 180);
    }
    return ok;
  };

  driveSel.addEventListener("change", async () => {
    userTouchedDrive = true;
    autoDriveActive = false;
    await applyDriveProfile(driveSel.value, false);
  });

  modeSel.addEventListener("change", () => {
    ds.setMode(Number(modeSel.value));
  });

  burstBtn.addEventListener("click", () => {
    ds.triggerBurst(120, 48, 491520, 196608);
    updateLed();
  });

  drawer.append(driveSel, modeSel, burstBtn, ledSpan, presetBadge);

  const getActiveModelIndex = () => {
    for (let i = 0; i < 4; i++) {
      const b = document.getElementById(`wasm-model-btn-${i}`);
      if (b && !b.hidden && (b.getAttribute("aria-pressed") === "true" || b.classList.contains("is-active"))) {
        return i;
      }
    }
    return 0;
  };

  const syncMacDemo = async (demoKey, modelIndex = null) => {
    const preset = MAC_PRESETS[demoKey];
    if (!preset) {
      presetBadge.hidden = true;
      presetBadge.textContent = "";
      if (autoCrtActive && !userTouchedCrt) {
        crt.setMode("off");
        syncCrtButtons("off");
        autoCrtActive = false;
      }
      if (autoDriveActive && !userTouchedDrive) {
        await applyDriveProfile("off", false);
        autoDriveActive = false;
      }
      return false;
    }
    const idx = modelIndex === null ? getActiveModelIndex() : modelIndex;
    const modelCfg = preset.models[idx] || { profile: preset.defaultProfile, label: "" };
    drawer.hidden = false;
    presetBadge.hidden = !modelCfg.label;
    presetBadge.textContent = modelCfg.label;

    if (!userTouchedCrt) {
      crt.setMode(preset.crt);
      syncCrtButtons(preset.crt);
      autoCrtActive = true;
    }
    if (!userTouchedDrive) {
      await applyDriveProfile(modelCfg.profile, true);
    } else if (ds.enabled) {
      ds.triggerBurst(96, 24, 393216, 98304);
    }
    return true;
  };

  panelApi = { syncMacDemo, applyDriveProfile, getActiveModelIndex };
  window.JANUS_RETRO_PANEL = panelApi;
  return panelApi;
}
