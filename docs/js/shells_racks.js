// JANUS Sprint 95: Interactive Desktop, Rack & Mainframe Shell Strips (T151)
// Universal "Shell On / Raw Stage" localStorage toggle + >=44x44 CSS px hitboxes.

const SHELL_PREF_KEY = "janus_rack_shell_enabled";

const RACK_SPECS = {
  roland_mt32_sc88_studio: {
    title: "Roland MT-32 / SC-88 Pro Half-Rack Faceplate",
    theme: "rack-roland",
    readout: "MT-32 LA SYNTH | PART 1-5 + RHYTHM | 0 ROM BYTES",
    controls: [
      { label: "Rev 0", key: "1" },
      { label: "Rev 1", key: "2" },
      { label: "SC-55", key: "3" },
      { label: "SC-88 Pro", key: "4" },
      { label: "Prev [", key: "[" },
      { label: "Next ]", key: "]" },
    ],
  },
  pdp11: {
    title: "DEC PDP-11/70 Front Panel (22-Bit Octal Switch Register)",
    theme: "rack-pdp11",
    readout: "RUN | KERNEL | ADDR 00001000 | DATA 012700",
    controls: [
      { label: "LOAD ADRS", key: "1" },
      { label: "EXAM", key: "2" },
      { label: "DEP", key: "3" },
      { label: "CONT", key: "Space" },
      { label: "START", key: "Enter" },
    ],
  },
  pdp11_70_unix_v7_rt11: {
    title: "DEC PDP-11/70 Front Panel (Unix V7 / 22-Bit Switch Register)",
    theme: "rack-pdp11",
    readout: "RUN | USER | 22-BIT BUS | VT100 ACTIVE",
    controls: [
      { label: "LOAD ADRS", key: "1" },
      { label: "EXAM", key: "2" },
      { label: "DEP", key: "3" },
      { label: "START", key: "Enter" },
    ],
  },
  cpm80_altair_imsai_z80: {
    title: "MITS Altair 8800 Front Panel (16-Bit Address / 8-Bit Data)",
    theme: "rack-altair",
    readout: "INTE | MEMR | M1 | A15..A0 0x0100 | BDOS 0x0005",
    controls: [
      { label: "STOP/RUN", key: "Space" },
      { label: "STEP", key: "n" },
      { label: "EXAMINE", key: "1" },
      { label: "DEPOSIT", key: "2" },
      { label: "RESET", key: "r" },
    ],
  },
  agc_1966_apollo_dsky: {
    title: "Apollo AGC Block II Tactile DSKY (Channel 015)",
    theme: "rack-dsky",
    readout: "COMP ACTY | PROG 00 | VERB 16 | NOUN 36",
    controls: [
      { label: "VERB", key: "v" },
      { label: "NOUN", key: "n" },
      { label: "PRO", key: "p" },
      { label: "KEY REL", key: "k" },
      { label: "ENTR", key: "Enter" },
      { label: "RSET", key: "r" },
    ],
  },
};

export function renderRackShell(container, activeKey) {
  if (!container) return;
  const spec = RACK_SPECS[activeKey];
  if (!spec) {
    container.hidden = true;
    container.innerHTML = "";
    return;
  }
  const enabled = localStorage.getItem(SHELL_PREF_KEY) !== "0";
  container.hidden = false;
  container.innerHTML = "";
  container.className = `janus-rack-shell ${spec.theme}`;

  const top = document.createElement("div");
  top.className = "janus-rack-top";
  const title = document.createElement("strong");
  title.textContent = spec.title;
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "janus-enh-btn";
  toggle.textContent = enabled ? "Shell On (Switch to Raw Stage)" : "Raw Stage (Enable Shell)";
  toggle.addEventListener("click", () => {
    localStorage.setItem(SHELL_PREF_KEY, enabled ? "0" : "1");
    renderRackShell(container, activeKey);
  });
  top.append(title, toggle);
  container.appendChild(top);

  if (!enabled) return;

  const lcd = document.createElement("div");
  lcd.className = "janus-rack-lcd";
  lcd.textContent = spec.readout;
  container.appendChild(lcd);

  const row = document.createElement("div");
  row.className = "janus-rack-keys";
  for (const ctrl of spec.controls) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "janus-rack-key";
    b.textContent = ctrl.label;
    b.addEventListener("click", () => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: ctrl.key, bubbles: true }));
      setTimeout(() => window.dispatchEvent(new KeyboardEvent("keyup", { key: ctrl.key, bubbles: true })), 80);
    });
    row.appendChild(b);
  }
  container.appendChild(row);
}
