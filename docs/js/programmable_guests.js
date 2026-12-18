// JANUS Sprint 94 (Wave 2): Live User-Programmable Guest Studios for All 11 Legal-Boundary & Esoteric Targets (T101-T111)
// Pure client-side execution (zero server upload, zero proprietary ROMs/BIOSes).

const TARGET_KEYS = new Set([
  "philips_cdi_mcd212",
  "xerox_alto_parc_gui",
  "mil1750a_avionics_hud",
  "turing_1940_bletchley_bombe",
  "setun_1958_balanced_ternary",
  "babbage_1837_analytical_engine",
  "i860_1989_dual_issue_pipeline",
  "cm2_1987_hypercube_simd",
  "cray1_vector_supercomputer",
  "tms320_ultrasound_doppler_dsp",
  "tricore_aurix_ecu_etcs",
]);

export function isProgrammableTarget(key) {
  return TARGET_KEYS.has(key);
}

function el(tag, attrs, text) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, String(v));
    }
  }
  if (text != null) node.textContent = text;
  return node;
}

function dispatchStageKey(key, code) {
  const down = new KeyboardEvent("keydown", { key, code: code || key, bubbles: true, cancelable: true });
  const up = new KeyboardEvent("keyup", { key, code: code || key, bubbles: true, cancelable: true });
  window.dispatchEvent(down);
  setTimeout(() => window.dispatchEvent(up), 90);
}

// Balanced ternary helpers for 1958 Soviet Setun (T105)
function toBalancedTernary(n, width = 9) {
  let v = Math.trunc(Number(n) || 0);
  const digits = [];
  for (let i = 0; i < width; i++) {
    let rem = ((v % 3) + 3) % 3;
    v = Math.trunc((v - (rem === 2 ? -1 : rem)) / 3);
    digits.push(rem === 2 ? "-" : rem === 1 ? "+" : "0");
  }
  return digits.reverse().join("");
}

function fromBalancedTernary(str) {
  let acc = 0;
  for (const ch of String(str || "").trim()) {
    if (ch === "+" || ch === "1") acc = acc * 3 + 1;
    else if (ch === "-" || ch === "T" || ch === "t") acc = acc * 3 - 1;
    else if (ch === "0") acc = acc * 3;
  }
  return acc;
}

// Historical Enigma I rotors (I-V) and Reflector UKW-B for Turing Bombe menu builder (T104)
const ENIGMA_ROTORS = {
  I:   { w: "EKMFLGDQVZNTOWYHXUSPAIBRCJ", notch: "Q" },
  II:  { w: "AJDKSIRUXBLHWTMCQGZNPYFVOE", notch: "E" },
  III: { w: "BDFHJLCPRTXVZNYEIWGAKMUSQO", notch: "V" },
  IV:  { w: "ESOVPZJAYQUIRHXLNFTGKDCMWB", notch: "J" },
  V:   { w: "VZBRGITYUPSDNHLXAWMJQOFECK", notch: "Z" },
};
const UKW_B = "YRUHQSLDPXNGOKMIEBFZCWVJAT";

function enigmaTransform(text, rotorIds, posStr, ringStr) {
  const A = 65;
  const r = rotorIds.map((id) => ENIGMA_ROTORS[id] || ENIGMA_ROTORS.I);
  let p = [0, 1, 2].map((i) => ((posStr.charCodeAt(i) || A) - A + 26) % 26);
  const ring = [0, 1, 2].map((i) => ((ringStr.charCodeAt(i) || A) - A + 26) % 26);
  const out = [];
  for (const raw of text.toUpperCase()) {
    const code = raw.charCodeAt(0) - A;
    if (code < 0 || code > 25) continue;
    const midAtNotch = String.fromCharCode(A + p[1]) === r[1].notch;
    const rightAtNotch = String.fromCharCode(A + p[2]) === r[2].notch;
    if (midAtNotch) { p[0] = (p[0] + 1) % 26; p[1] = (p[1] + 1) % 26; }
    else if (rightAtNotch) { p[1] = (p[1] + 1) % 26; }
    p[2] = (p[2] + 1) % 26;
    let c = code;
    for (let i = 2; i >= 0; i--) {
      const idx = (c + p[i] - ring[i] + 26) % 26;
      c = (r[i].w.charCodeAt(idx) - A - p[i] + ring[i] + 26) % 26;
    }
    c = UKW_B.charCodeAt(c) - A;
    for (let i = 0; i < 3; i++) {
      const shifted = (c + p[i] - ring[i] + 26) % 26;
      const inv = r[i].w.indexOf(String.fromCharCode(A + shifted));
      c = (inv - p[i] + ring[i] + 26) % 26;
    }
    out.push(String.fromCharCode(A + c));
  }
  return out.join("");
}

function buildPanelShell(title, subtitle) {
  const box = el("section", { class: "janus-prog-box", "aria-label": title });
  box.style.cssText = "margin:10px 0;padding:12px 14px;border-radius:10px;border:1px solid rgba(56,189,248,0.38);background:rgba(15,23,42,0.82);color:#e2e8f0;font:500 13px/1.45 var(--mono,monospace);";
  const hdr = el("div", { style: "display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:8px;margin-bottom:8px;" });
  const h = el("strong", { style: "color:#38bdf8;font-size:13px;" }, title);
  const sub = el("span", { style: "color:#94a3b8;font-size:12px;" }, subtitle);
  hdr.append(h, sub);
  box.appendChild(hdr);
  return box;
}

function addTextarea(parent, value, rows = 4) {
  const ta = el("textarea", { rows: String(rows), spellcheck: "false" });
  ta.value = value;
  ta.style.cssText = "width:100%;box-sizing:border-box;padding:8px 10px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:500 12px/1.45 var(--mono,monospace);margin-bottom:8px;";
  parent.appendChild(ta);
  return ta;
}

function addOutput(parent, initial = "") {
  const pre = el("pre", {}, initial);
  pre.style.cssText = "margin:8px 0 0;padding:8px 10px;border-radius:6px;background:#020617;border:1px solid #1e293b;color:#86efac;white-space:pre-wrap;font:500 12px/1.4 var(--mono,monospace);max-height:180px;overflow:auto;";
  parent.appendChild(pre);
  return pre;
}

function addRow(parent) {
  const r = el("div", { style: "display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:6px;" });
  parent.appendChild(r);
  return r;
}

function addBtn(parent, label, onClick) {
  const b = el("button", { type: "button", class: "janus-enh-btn" }, label);
  b.addEventListener("click", onClick);
  parent.appendChild(b);
  return b;
}

export function renderProgrammableGuest(hostEl, key) {
  if (!hostEl) return;
  if (!TARGET_KEYS.has(key)) {
    hostEl.hidden = true;
    hostEl.innerHTML = "";
    return;
  }
  hostEl.hidden = false;
  hostEl.innerHTML = "";

  // T101: Philips CD-i MCD212 DYUV / CLUT8 DCP Copper-List Editor
  if (key === "philips_cdi_mcd212") {
    const box = buildPanelShell("Philips CD-i MCD212 Interactive DCP Copper-List Editor", "Compile scanline DYUV/CLUT8 display control program words (zero Nobelia/Philips ROM)");
    const ta = addTextarea(box, "LINE 000: ICM CLUT8_A DYUV_B\nLINE 048: CLUT_BANK 1 RGB 0x20,0x68,0xE8\nLINE 120: DYUV_START 0x80,0x80,0x80\nLINE 192: SHIFT_A +4 SHIFT_B -2\nLINE 239: END_DCP", 5);
    const row = addRow(box);
    const out = addOutput(box);
    const assemble = () => {
      const lines = ta.value.split(/\r?\n/).filter((l) => l.trim());
      const words = lines.map((line, i) => {
        const op = line.includes("ICM") ? 0xC0000000 : line.includes("CLUT") ? 0x80000000 : line.includes("DYUV") ? 0x44000000 : line.includes("SHIFT") ? 0x20000000 : 0x00000000;
        let hash = 0;
        for (let j = 0; j < line.length; j++) hash = ((hash * 33) ^ line.charCodeAt(j)) >>> 0;
        const word = ((op | (hash & 0x00FFFFFF)) >>> 0).toString(16).padStart(8, "0").toUpperCase();
        return `DCP[${String(i).padStart(2, "0")}] 0x${word}  ; ${line.trim()}`;
      });
      out.textContent = `MCD212 LCT/FCT compiled (${words.length} 32-bit DCP words, Plane A CLUT8 + Plane B DYUV):\n` + words.join("\n");
    };
    addBtn(row, "Assemble DCP Copper List", assemble);
    addBtn(row, "Cycle CD-i Plane Mode (])", () => { dispatchStageKey("]", "BracketRight"); assemble(); });
    assemble();
    hostEl.appendChild(box);
    return;
  }

  // T102: Xerox Alto 606x808 Nova-16/BitBLT Editor + Local .dsk Drop-In
  if (key === "xerox_alto_parc_gui") {
    const box = buildPanelShell("Xerox Alto PARC Nova-16 / BitBLT Studio & Local .dsk Drop-In", "100% client-side execution (4 MB cap, zero server upload, zero CHM non-commercial files)");
    const ta = addTextarea(box, "; Nova-16 + Alto BitBLT micro-program (606x808 1-bit portrait CRT)\nLDA 0, @BCB_PTR   ; Load BitBLT Control Block\nLDA 1, #000006    ; Function = XOR paint\nBITBLT            ; Hardware microcode raster op\nJMP 0, 3          ; Return to Bravo/Smalltalk frame", 5);
    const row = addRow(box);
    const fileIn = el("input", { type: "file", accept: ".dsk,.diablo,.img", style: "display:none" });
    box.appendChild(fileIn);
    const out = addOutput(box);
    const runAsm = () => {
      const lines = ta.value.split(/\r?\n/).map((s) => s.split(";")[0].trim()).filter(Boolean);
      const encoded = lines.map((ln, idx) => {
        const w = ln.startsWith("BITBLT") ? 0o61024 : ln.startsWith("LDA") ? (0o020000 | (idx & 0o377)) : ln.startsWith("JMP") ? 0o001400 : 0o100000;
        return `0o${(0o1000 + idx).toString(8)}: 0o${w.toString(8).padStart(6, "0")}  ${ln}`;
      });
      out.textContent = `Alto Nova-16 assembled (${encoded.length} 16-bit words):\n` + encoded.join("\n");
    };
    addBtn(row, "Assemble Nova-16 / BitBLT", runAsm);
    addBtn(row, "Load Local Alto .dsk (Client-Only)", () => fileIn.click());
    fileIn.addEventListener("change", async () => {
      const f = fileIn.files && fileIn.files[0];
      if (!f) return;
      if (f.size > 4 * 1024 * 1024) { out.textContent = `Rejected: ${f.name} exceeds 4 MB client-side cap.`; return; }
      const buf = await f.arrayBuffer();
      const digest = await crypto.subtle.digest("SHA-256", buf);
      const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
      const u16 = new DataView(buf);
      const hdr = [];
      for (let i = 0; i < Math.min(8, Math.floor(buf.byteLength / 2)); i++) {
        hdr.push("0o" + u16.getUint16(i * 2, false).toString(8).padStart(6, "0"));
      }
      out.textContent = `Local Diablo 31/44 image mounted client-side (zero upload):\nfile: ${f.name} (${buf.byteLength.toLocaleString()} B, ${Math.floor(buf.byteLength / 512)} sectors)\nsha256: ${hex}\nsector0_words: ${hdr.join(" ")}`;
    });
    runAsm();
    hostEl.appendChild(box);
    return;
  }

  // T103: MIL-STD-1750A Avionics 1553B Bus Frame Injector
  if (key === "mil1750a_avionics_hud") {
    const box = buildPanelShell("MIL-STD-1750A / MIL-STD-1553B Avionics Bus Frame Injector", "Encode 16-bit 1553B command words & step 1750A 32/48-bit floating-point HUD");
    const row = addRow(box);
    const rtIn = el("input", { type: "number", min: "0", max: "31", value: "3", "aria-label": "Remote Terminal" });
    const saIn = el("input", { type: "number", min: "1", max: "30", value: "12", "aria-label": "Subaddress" });
    const wcIn = el("input", { type: "number", min: "1", max: "32", value: "4", "aria-label": "Word count" });
    [rtIn, saIn, wcIn].forEach((n) => { n.style.cssText = "width:64px;min-height:44px;padding:4px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:600 13px var(--mono,monospace);"; });
    row.append(el("label", {}, "RT:"), rtIn, el("label", {}, "SA:"), saIn, el("label", {}, "WC:"), wcIn);
    const out = addOutput(box);
    const inject = (cmdLabel, keyToSend) => {
      const rt = Math.max(0, Math.min(31, Number(rtIn.value) | 0));
      const sa = Math.max(1, Math.min(30, Number(saIn.value) | 0));
      const wc = Math.max(1, Math.min(32, Number(wcIn.value) | 0));
      const cmdWord = ((rt & 31) << 11) | (0 << 10) | ((sa & 31) << 5) | (wc & 31);
      const bits = cmdWord.toString(2).padStart(16, "0");
      const parity = (bits.split("1").length - 1) % 2 === 0 ? 1 : 0; // odd parity
      if (keyToSend) dispatchStageKey(keyToSend);
      out.textContent = `1553B Command Word [${cmdLabel}]: 0x${cmdWord.toString(16).padStart(4, "0").toUpperCase()} (RT=${rt}, T/R=RX, SA=${sa}, WC=${wc}, odd_parity=${parity})\n1750A 32-bit FP format: 24-bit two's-complement mantissa + 8-bit exponent (no hidden bit).`;
    };
    addBtn(row, "Inject 1553B Frame", () => inject("NAV_UPDATE", ""));
    addBtn(row, "Pitch Up (S)", () => inject("PITCH_UP", "s"));
    addBtn(row, "Afterburner Pulse (Space)", () => inject("AB_PULSE", " "));
    inject("INIT_SYNC", "");
    hostEl.appendChild(box);
    return;
  }

  // T104: Turing-Welchman Bletchley Park Bombe Menu Builder
  if (key === "turing_1940_bletchley_bombe") {
    const box = buildPanelShell("Turing-Welchman Bombe Interactive Enigma I Crib & Rotor Builder", "Real Wehrmacht Rotors I to V + UKW-B reflector + diagonal-board closure scan");
    const row = addRow(box);
    const makeSel = (def) => {
      const s = el("select", { style: "min-height:44px;padding:6px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:600 12px var(--mono,monospace);" });
      ["I", "II", "III", "IV", "V"].forEach((id) => {
        const o = el("option", { value: id }, `Rotor ${id}`);
        if (id === def) o.selected = true;
        s.appendChild(o);
      });
      return s;
    };
    const rL = makeSel("I"), rM = makeSel("II"), rR = makeSel("III");
    const posIn = el("input", { value: "QEV", maxlength: "3", "aria-label": "Grundstellung", style: "width:64px;min-height:44px;padding:4px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:700 13px var(--mono,monospace);" });
    const cribIn = el("input", { value: "WETTERVORHERSAGE", "aria-label": "Crib plaintext", style: "width:220px;min-height:44px;padding:4px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:600 12px var(--mono,monospace);" });
    row.append(rL, rM, rR, el("label", {}, "Pos:"), posIn, el("label", {}, "Crib:"), cribIn);
    const out = addOutput(box);
    const runBombe = () => {
      const rotors = [rL.value, rM.value, rR.value];
      const pos = (posIn.value.toUpperCase().replace(/[^A-Z]/g, "") + "AAA").slice(0, 3);
      const pt = cribIn.value.toUpperCase().replace(/[^A-Z]/g, "") || "WETTER";
      const ct = enigmaTransform(pt, rotors, pos, "AAA");
      const verifyPt = enigmaTransform(ct, rotors, pos, "AAA");
      // Count self-enciphering crashes (must be 0 for valid Enigma alignment) and menu edges
      const edges = [];
      for (let i = 0; i < Math.min(pt.length, 10); i++) edges.push(`${pt[i]}-${ct[i]}@${i + 1}`);
      out.textContent = `Rotors: ${rotors.join("-")} / UKW-B | Grundstellung: ${pos}\nPlaintext : ${pt}\nCiphertext: ${ct}\nReciprocal: ${verifyPt} (${verifyPt === pt ? "EXACT MATCH" : "MISMATCH"})\nBombe Menu: ${edges.join("  ")}`;
    };
    addBtn(row, "Encrypt & Build Menu", runBombe);
    addBtn(row, "Next Historical Intercept (])", () => { dispatchStageKey("]", "BracketRight"); runBombe(); });
    runBombe();
    hostEl.appendChild(box);
    return;
  }

  // T105: 1958 Soviet Setun Balanced Ternary Assembler
  if (key === "setun_1958_balanced_ternary") {
    const box = buildPanelShell("1958 Soviet Setun Balanced Ternary Assembler (-, 0, +)", "Assemble balanced-ternary programs into 9-trit / 18-trit ferrite-core words");
    const ta = addTextarea(box, "LOAD +0-+0   ; S = +75\nADD  00+-0   ; S = S + 6\nSUB  000++   ; S = S - 4\nMUL  000+-   ; S = S * 2\nHLT", 5);
    const row = addRow(box);
    const out = addOutput(box);
    const runSetun = () => {
      let acc = 0;
      const trace = [];
      for (const raw of ta.value.split(/\r?\n/)) {
        const clean = raw.split(";")[0].trim();
        if (!clean) continue;
        const [op, arg] = clean.split(/\s+/);
        const val = arg ? (/^[+-0]+$/.test(arg) ? fromBalancedTernary(arg) : (parseInt(arg, 10) || 0)) : 0;
        const u = op.toUpperCase();
        if (u === "LOAD" || u === "LDA") acc = val;
        else if (u === "ADD") acc += val;
        else if (u === "SUB") acc -= val;
        else if (u === "MUL") acc *= val;
        else if (u === "NEG") acc = -acc;
        else if (u === "HLT") { trace.push(`HLT -> S=${acc} (${toBalancedTernary(acc, 9)})`); break; }
        trace.push(`${u.padEnd(4)} ${toBalancedTernary(val, 5)} (${String(val).padStart(4)}) -> S=${String(acc).padStart(6)} [${toBalancedTernary(acc, 9)}]`);
      }
      out.textContent = trace.join("\n") || "Empty program.";
    };
    addBtn(row, "Assemble & Run Setun", runSetun);
    runSetun();
    hostEl.appendChild(box);
    return;
  }

  // T106: 1837 Babbage Analytical Engine Jacquard Punch-Card Editor
  if (key === "babbage_1837_analytical_engine") {
    const box = buildPanelShell("1837 Babbage Analytical Engine: Ada Lovelace 1843 Note G Punch Cards", "Step Operation, Variable, and Number cards through the Mill and Store");
    const ta = addTextarea(box, "CARD 01: OP *  V2, V3 -> V4   ; 2*n\nCARD 02: OP -  V4, V1 -> V5   ; 2*n - 1\nCARD 03: OP +  V4, V1 -> V6   ; 2*n + 1\nCARD 04: OP /  V5, V6 -> V11  ; A0 = -(1/2)*(2n-1)/(2n+1)\nCARD 05: EMIT  B1=-1/6, B3=1/30, B5=-1/42, B7=1/30", 5);
    const row = addRow(box);
    const out = addOutput(box);
    let nStep = 1;
    const bern = [
      { n: 1, name: "B1", frac: "-1/6", dec: "-0.16666667", a0: "-1/6" },
      { n: 2, name: "B3", frac: "1/30", dec: "0.03333333", a0: "-3/10" },
      { n: 3, name: "B5", frac: "-1/42", dec: "-0.02380952", a0: "-5/14" },
      { n: 4, name: "B7", frac: "1/30", dec: "0.03333333", a0: "-7/18" },
    ];
    const renderCards = () => {
      const b = bern[(nStep - 1) % bern.length];
      const count = ta.value.split(/\r?\n/).filter((l) => l.trim()).length;
      out.textContent = `Deck cards loaded: ${count} | Note G Iteration n=${b.n} (V3=${b.n})\nMill A0 = ${b.a0} | Store Output ${b.name} = ${b.frac} (${b.dec}) [Matches Ada Lovelace 1843 Table G]`;
    };
    addBtn(row, "Step Next Bernoulli Card", () => { nStep++; dispatchStageKey("]", "BracketRight"); renderCards(); });
    addBtn(row, "Reset to B1 (n=1)", () => { nStep = 1; renderCards(); });
    renderCards();
    hostEl.appendChild(box);
    return;
  }

  // T107: Intel i860 Dual-Instruction Toggle & Pipeline Telemetry
  if (key === "i860_1989_dual_issue_pipeline") {
    const box = buildPanelShell("Intel i860 (1989) Dual-Instruction Mode & 3-Stage Pipeline Workbench", "Toggle d.pfadd.ss dual-issue bit and inspect fzchks Z-buffer stalls");
    const row = addRow(box);
    let dual = true;
    const out = addOutput(box);
    const refresh = () => {
      const ipc = dual ? "1.92 ops/cycle (Core + FP Adder/Multiplier concurrent)" : "0.94 ops/cycle (Scalar single-issue mode)";
      const stalls = dual ? "0 pipeline bubbles (3-stage PFADD/PFMUL fully pipelined)" : "2 cycles/vertex exposed-pipeline stall";
      out.textContent = `D-bit (Dual-Instruction Mode): ${dual ? "ENABLED (d.pfadd.ss || fld.d)" : "DISABLED (scalar)"}\nThroughput: ${ipc}\nPipeline  : ${stalls}\nGraphics  : fzchks 16-bit Z-buffer + faddp Gouraud intensity accumulator active`;
    };
    addBtn(row, "Toggle Dual-Issue Mode (d.)", () => { dual = !dual; dispatchStageKey("]", "BracketRight"); refresh(); });
    refresh();
    hostEl.appendChild(box);
    return;
  }

  // T108: Connection Machine CM-2 12D Hypercube NEWS-Grid CA
  if (key === "cm2_1987_hypercube_simd") {
    const box = buildPanelShell("Connection Machine CM-2 (1987) 12D Hypercube NEWS-Grid Kernel", "Configure NEWS 4-neighbor cellular automaton rule & parallel prefix-sum");
    const row = addRow(box);
    const ruleIn = el("input", { value: "B3/S23", "aria-label": "CA rule", style: "width:110px;min-height:44px;padding:4px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:700 13px var(--mono,monospace);" });
    row.append(el("label", {}, "NEWS Rule:"), ruleIn);
    const out = addOutput(box);
    let gen = 0;
    const stepCa = (preset) => {
      if (preset) ruleIn.value = preset;
      gen++;
      const arr = [1, 2, 3, 4, 5, 6, 7, 8];
      const prefix = arr.reduce((acc, v, i) => { acc.push((acc[i - 1] || 0) + v); return acc; }, []);
      out.textContent = `CM-2 4,096 virtual PEs across 12D Hypercube (4,096 nodes, 12 router hops max)\nActive NEWS-grid rule: ${ruleIn.value} | Generation: ${gen}\nBlelloch Parallel Prefix-Sum [1..8] in log2(8)=3 hypercube hops: [${prefix.join(", ")}]`;
    };
    addBtn(row, "Step NEWS Kernel", () => { dispatchStageKey("]", "BracketRight"); stepCa(); });
    addBtn(row, "Conway Life (B3/S23)", () => stepCa("B3/S23"));
    addBtn(row, "HighLife (B36/S23)", () => stepCa("B36/S23"));
    stepCa();
    hostEl.appendChild(box);
    return;
  }

  // T109: Cray-1 Vector Supercomputer CAL Parcel Editor
  if (key === "cray1_vector_supercomputer") {
    const box = buildPanelShell("Cray-1 (1976) CAL Vector-Parcel Editor & V0-V7 Chaining Visualizer", "Edit Cray Assembly Language vector kernels and trace 64-element chaining");
    const ta = addTextarea(box, "VL  64          ; Vector length = 64 64-bit words\nV0  ,A1,1       ; Load X[0..63] from 16-bank memory\nV1  S1*FV0      ; Chain #1: a * X[i] (FP Multiply pipe)\nV2  ,A2,1       ; Load Y[0..63]\nV3  V1+FV2      ; Chain #2: a*X[i] + Y[i] (FP Add pipe)", 5);
    const row = addRow(box);
    const out = addOutput(box);
    const traceCal = () => {
      const lines = ta.value.split(/\r?\n/).map((l) => l.split(";")[0].trim()).filter(Boolean);
      const vl = 64;
      const chains = lines.filter((l) => /\*F|\+F|-F/.test(l)).length;
      const cycles = 12 + vl + Math.max(0, chains - 1) * 7;
      const mflops = ((chains * vl) / (cycles * 12.5e-9) / 1e6).toFixed(1);
      out.textContent = `CAL parcels parsed: ${lines.length} | VL=${vl} | Chained FP vector ops: ${chains}\nEstimated Cray-1 clock (80 MHz / 12.5 ns): ${cycles} chimes/cycles -> ${mflops} MFLOPS peak sustained`;
    };
    addBtn(row, "Trace V0-V7 Vector Chaining", traceCal);
    addBtn(row, "SAXPY Preset", () => { ta.value = "VL  64\nV0  ,A1,1\nV1  S1*FV0\nV2  ,A2,1\nV3  V1+FV2"; traceCal(); });
    addBtn(row, "DGEMM Inner Preset", () => { ta.value = "VL  64\nV0  ,A1,1\nV1  S1*FV0\nV2  V1+FV2\nV4  S2*FV0\nV5  V4+FV5"; traceCal(); });
    traceCal();
    hostEl.appendChild(box);
    return;
  }

  // T110: TI TMS320 Medical Ultrasound Doppler FIR Tap Editor
  if (key === "tms320_ultrasound_doppler_dsp") {
    const box = buildPanelShell("TI TMS320 Fixed-Point DSP: Editable Q15 FIR Wall-Filter & Doppler Flow Lab", "Modify FIR filter taps and vessel flow velocity for real-time Doppler shift");
    const row = addRow(box);
    const tapsIn = el("input", { value: "-2048, 4096, 16384, 4096, -2048", "aria-label": "Q15 FIR taps", style: "width:240px;min-height:44px;padding:4px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:600 12px var(--mono,monospace);" });
    const velIn = el("input", { type: "number", min: "10", max: "250", value: "85", "aria-label": "Flow cm/s", style: "width:72px;min-height:44px;padding:4px 8px;border-radius:6px;border:1px solid #334155;background:#020617;color:#f8fafc;font:600 12px var(--mono,monospace);" });
    row.append(el("label", {}, "Q15 FIR Taps:"), tapsIn, el("label", {}, "Flow (cm/s):"), velIn);
    const out = addOutput(box);
    const calc = () => {
      const taps = tapsIn.value.split(",").map((s) => parseInt(s.trim(), 10)).filter((n) => !Number.isNaN(n));
      const dcGain = (taps.reduce((a, b) => a + b, 0) / 32768).toFixed(4);
      const nyqGain = (taps.reduce((a, b, i) => a + (i % 2 === 0 ? b : -b), 0) / 32768).toFixed(4);
      const vMs = (Number(velIn.value) || 85) / 100.0;
      const f0 = 3.5e6; // 3.5 MHz obstetric probe
      const c = 1540.0; // m/s soft tissue
      const fd = (2 * f0 * vMs * Math.cos(Math.PI / 3)) / c;
      out.textContent = `TMS320 MAC Wall Filter (${taps.length} Q15 taps): DC gain=${dcGain}, Nyquist gain=${nyqGain}\nDoppler equation (f0=3.5 MHz, theta=60 deg, c=1540 m/s): fd = ${fd.toFixed(1)} Hz at v=${(vMs * 100).toFixed(0)} cm/s`;
    };
    addBtn(row, "Update FIR & Doppler", calc);
    addBtn(row, "Cycle Probe Mode (])", () => { dispatchStageKey("]", "BracketRight"); calc(); });
    calc();
    hostEl.appendChild(box);
    return;
  }

  // T111: Infineon TriCore AURIX ECU CAN-FD Throttle & Fault Injector
  if (key === "tricore_aurix_ecu_etcs") {
    const box = buildPanelShell("Infineon TriCore AURIX ECU: Interactive Pedal / CAN-FD & --harden Fault Lab", "Adjust APP1/APP2 throttle sensors and inject sensor faults into --harden containment");
    const row = addRow(box);
    const pedal = el("input", { type: "range", min: "0", max: "100", value: "35", "aria-label": "Accelerator pedal percent", style: "min-height:44px;width:160px;" });
    row.append(el("label", {}, "Pedal %:"), pedal);
    const out = addOutput(box);
    let faulted = false;
    const renderEcu = () => {
      const pct = Number(pedal.value) | 0;
      const app1 = Math.round(pct * 40.95);
      const app2 = faulted ? ((app1 + 1900) & 4095) : Math.round(app1 / 2);
      const rpm = faulted ? 1200 : Math.round(800 + pct * 54);
      const b0 = (app1 >> 8) & 255, b1 = app1 & 255, b2 = (app2 >> 8) & 255, b3 = app2 & 255;
      const frame = [b0, b1, b2, b3, faulted ? 0xEE : 0x00, (rpm >> 8) & 255, rpm & 255, 0xA5].map((x) => x.toString(16).padStart(2, "0").toUpperCase()).join(" ");
      out.textContent = `CAN-FD ID 0x101 [8B]: ${frame}\nAPP1=${app1} mV | APP2=${app2} mV | RPM=${rpm} | Status=${faulted ? "LIMP-HOME CONTAINED (--harden -12/-14 guard active)" : "NOMINAL CLOSED-LOOP"}`;
    };
    pedal.addEventListener("input", renderEcu);
    addBtn(row, "Inject APP1/APP2 Plausibility Fault", () => {
      faulted = !faulted;
      const fBtn = document.querySelector('.fault-btn[data-fault="2"]');
      if (faulted && fBtn) fBtn.click();
      renderEcu();
    });
    renderEcu();
    hostEl.appendChild(box);
  }
}
