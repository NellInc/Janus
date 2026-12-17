/* ==========================================================================
   JANUS Pass 80: High-DPI Photorealistic Physical Handheld Hardware Shells
   Renders 12 bespoke tactile physical handhelds with pure cropped live LCD
   canvases, dual-canvas Nintendo DS clamshell, pointer-captured interactive
   buttons, bidirectional keyboard press sync, and dark-glass ISA telemetry.
   ========================================================================== */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  function mk(tag, cls, attrs) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) el.setAttribute(k, String(v));
      }
    }
    return el;
  }

  function mkSvg(viewBox, innerHtml, cls) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", viewBox);
    svg.setAttribute("aria-hidden", "true");
    if (cls) svg.setAttribute("class", cls);
    svg.innerHTML = innerHtml;
    return svg;
  }

  function mkScreenWell(role, extraClass, glassClass, ariaLabel) {
    const well = mk("div", `hh-screen-well ${extraClass || ""}`.trim());
    const canvas = mk("canvas", "hh-screen-canvas", {
      "data-hh-screen": role,
      "aria-label": ariaLabel || "Live handheld LCD screen",
    });
    const glass = mk("div", `hh-screen-glass ${glassClass || ""}`.trim(), { "aria-hidden": "true" });
    well.appendChild(canvas);
    well.appendChild(glass);
    return { well, canvas };
  }

  function mkSpeakerGrid(count, extraClass) {
    const g = mk("div", `hh-speaker-grid ${extraClass || ""}`.trim(), { "aria-hidden": "true" });
    for (let i = 0; i < count; i++) g.appendChild(mk("span", "hh-speaker-dot"));
    return g;
  }

  function mkCtrlBtn(cls, token, label, extraAttrs) {
    const attrs = Object.assign(
      {
        type: "button",
        tabindex: "-1",
        "data-hh-ctrl": token,
        "aria-label": label,
        title: label,
      },
      extraAttrs || {}
    );
    return mk("button", `hh-ctrl-btn ${cls}`.trim(), attrs);
  }

  function mkCrossDpad(opts) {
    const o = opts || {};
    const wrap = mk("div", `hh-dpad ${o.light ? "is-light" : ""} ${o.extraClass || ""}`.trim());
    if (o.size) wrap.style.setProperty("--dpad-size", `${o.size}px`);
    if (o.arm) wrap.style.setProperty("--dpad-arm", `${o.arm}px`);
    const cross = mk("div", "hh-dpad-cross", { "data-hh-dpad": o.dpadId || "1" });
    cross.appendChild(mk("div", "hh-dpad-bar-h"));
    cross.appendChild(mk("div", "hh-dpad-bar-v"));
    cross.appendChild(mk("div", "hh-dpad-center"));
    const dirs = [
      ["up", "is-up", "D-pad Up", o.upBit],
      ["down", "is-down", "D-pad Down", o.downBit],
      ["left", "is-left", "D-pad Left", o.leftBit],
      ["right", "is-right", "D-pad Right", o.rightBit],
    ];
    for (const [tok, dirCls, aria, bitAttr] of dirs) {
      const extra = {};
      if (bitAttr && o.bitAttrName) extra[o.bitAttrName] = bitAttr;
      if (o.kbSync === false) extra["data-hh-kb"] = "0";
      const b = mkCtrlBtn(`hh-dpad-hit ${dirCls}`, tok, aria, extra);
      cross.appendChild(b);
    }
    wrap.appendChild(cross);
    return wrap;
  }

  const PS_SVGS = {
    tri: `<polygon points="12,3 21,19 3,19" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/>`,
    cir: `<circle cx="12" cy="12" r="8" fill="none" stroke="currentColor" stroke-width="2.4"/>`,
    crs: `<line x1="5" y1="5" x2="19" y2="19" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/><line x1="19" y1="5" x2="5" y2="19" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/>`,
    sqr: `<rect x="5" y="5" width="14" height="14" rx="1.5" fill="none" stroke="currentColor" stroke-width="2.4"/>`,
  };

  const PALM_SVGS = {
    apps: `<path d="M2 7 L8 2 L14 7 V14 H10 V10 H6 V14 H2 Z"/>`,
    menu: `<line x1="2" y1="4" x2="14" y2="4"/><line x1="2" y1="8" x2="14" y2="8"/><line x1="2" y1="12" x2="14" y2="12"/>`,
    calc: `<rect x="3" y="2" width="10" height="12" rx="1.5"/><line x1="5" y1="5" x2="11" y2="5"/><circle cx="6" cy="8.5" r="0.8"/><circle cx="10" cy="8.5" r="0.8"/><circle cx="6" cy="11.5" r="0.8"/><circle cx="10" cy="11.5" r="0.8"/>`,
    find: `<circle cx="7" cy="7" r="4.2"/><line x1="10.2" y1="10.2" x2="14" y2="14"/>`,
    date: `<rect x="2" y="3" width="12" height="11" rx="1.5"/><line x1="2" y1="6.5" x2="14" y2="6.5"/><line x1="5" y1="1.5" x2="5" y2="4"/><line x1="11" y1="1.5" x2="11" y2="4"/>`,
    addr: `<circle cx="8" cy="5.5" r="2.5"/><path d="M3 13.5 C3.5 10.5 12.5 10.5 13 13.5"/>`,
    todo: `<polyline points="3,8 6.2,11.2 13,4.2"/>`,
    memo: `<rect x="3" y="2" width="10" height="12" rx="1.2"/><line x1="5.5" y1="5.5" x2="10.5" y2="5.5"/><line x1="5.5" y1="8.5" x2="10.5" y2="8.5"/><line x1="5.5" y1="11.5" x2="9" y2="11.5"/>`,
  };

  /* ==========================================================================
     12 Bespoke Handheld Chassis Builders
     ========================================================================== */

  // 1. 1989 Nintendo Game Boy DMG-01
  function buildDmg01() {
    const body = mk("div", "hh-dmg hh-grain");
    const grooves = mk("div", "hh-dmg-top-grooves");
    grooves.innerHTML = `<span class="hh-dmg-power-pill">OFF &#x2022; ON</span><span>DMG-01</span>`;
    body.appendChild(grooves);

    const bezel = mk("div", "hh-dmg-bezel");
    const hdr = mk("div", "hh-dmg-bezel-header");
    hdr.innerHTML = `<span class="hh-dmg-stripes"></span><span class="hh-dmg-header-txt">DOT MATRIX WITH STEREO SOUND</span><span class="hh-dmg-stripes is-right"></span>`;
    bezel.appendChild(hdr);

    const srow = mk("div", "hh-dmg-screen-row");
    const batt = mk("div", "hh-dmg-batt");
    batt.innerHTML = `<span class="hh-led is-red" aria-label="Battery LED active"></span><span>BATTERY</span>`;
    srow.appendChild(batt);
    const scr = mkScreenWell("main", "hh-dmg-screen", "is-dotmatrix", "Live 160x144 Game Boy DMG-01 LCD");
    srow.appendChild(scr.well);
    bezel.appendChild(srow);
    body.appendChild(bezel);

    const wm = mk("div", "hh-dmg-wordmark");
    wm.innerHTML = `<span class="hh-dmg-brand">NINTENDO</span><span class="hh-dmg-model">GAME BOY</span><span class="hh-dmg-tm">TM</span>`;
    body.appendChild(wm);

    const ctrls = mk("div", "hh-dmg-controls");
    ctrls.appendChild(mkCrossDpad({
      size: 86,
      arm: 26,
      bitAttrName: "data-gb-bit",
      upBit: "2",
      downBit: "3",
      leftBit: "1",
      rightBit: "0",
    }));

    const abWell = mk("div", "hh-dmg-ab-well");
    const colB = mk("div", "hh-dmg-ab-col");
    const btnB = mkCtrlBtn("hh-btn-dome hh-dmg-ab-btn", "b", "Game Boy B / Dash (X)", { "data-gb-bit": "5" });
    colB.appendChild(btnB);
    colB.appendChild(Object.assign(mk("span", "hh-dmg-ab-lbl"), { textContent: "B" }));
    const colA = mk("div", "hh-dmg-ab-col");
    const btnA = mkCtrlBtn("hh-btn-dome hh-dmg-ab-btn", "action", "Game Boy A / Jump (Z)", { "data-gb-bit": "4" });
    colA.appendChild(btnA);
    colA.appendChild(Object.assign(mk("span", "hh-dmg-ab-lbl"), { textContent: "A" }));
    abWell.appendChild(colB);
    abWell.appendChild(colA);
    ctrls.appendChild(abWell);
    body.appendChild(ctrls);

    const bottom = mk("div", "hh-dmg-bottom");
    const pills = mk("div", "hh-dmg-meta-pills");
    for (const [tok, lbl, bit] of [["select", "SELECT", "6"], ["start", "START", "7"]]) {
      const pw = mk("div", "hh-dmg-pill-wrap");
      const slot = mk("div", "hh-dmg-pill-slot");
      slot.appendChild(mkCtrlBtn("hh-pill-btn hh-dmg-pill-btn", tok, `Game Boy ${lbl}`, { "data-gb-bit": bit }));
      pw.appendChild(slot);
      pw.appendChild(Object.assign(mk("span", "hh-dmg-pill-lbl"), { textContent: lbl }));
      pills.appendChild(pw);
    }
    bottom.appendChild(pills);

    const louvers = mk("div", "hh-dmg-louvers", { "aria-hidden": "true" });
    for (let i = 0; i < 6; i++) louvers.appendChild(mk("span", "hh-dmg-louver"));
    bottom.appendChild(louvers);
    body.appendChild(bottom);

    return body;
  }

  // 2. 2001 Nintendo Game Boy Advance AGB-001 Indigo
  function buildGbaAgb001() {
    const wrap = mk("div", "hh-gba-wrap");
    const sh = mk("div", "hh-gba-shoulders");
    const shL = mkCtrlBtn("hh-gba-sh-btn is-l", "l", "GBA Left Shoulder (L)", { "data-gba-bit": "9" });
    shL.textContent = "L";
    const shR = mkCtrlBtn("hh-gba-sh-btn is-r", "r", "GBA Right Shoulder (R)", { "data-gba-bit": "8" });
    shR.textContent = "R";
    sh.appendChild(shL);
    sh.appendChild(shR);
    wrap.appendChild(sh);

    const body = mk("div", "hh-gba hh-grain");

    const leftW = mk("div", "hh-gba-wing");
    leftW.appendChild(mkCrossDpad({
      size: 78,
      arm: 24,
      light: true,
      bitAttrName: "data-gba-bit",
      upBit: "6",
      downBit: "7",
      leftBit: "5",
      rightBit: "4",
    }));
    const lPills = mk("div", "hh-gba-left-pills");
    for (const [tok, lbl, bit] of [["start", "START", "3"], ["select", "SELECT", "2"]]) {
      const row = mk("div", "hh-gba-pill-row");
      row.appendChild(mkCtrlBtn("hh-pill-btn hh-gba-pill", tok, `GBA ${lbl}`, { "data-gba-bit": bit }));
      row.appendChild(Object.assign(mk("span"), { textContent: lbl }));
      lPills.appendChild(row);
    }
    leftW.appendChild(lPills);
    body.appendChild(leftW);

    const lens = mk("div", "hh-gba-lens hh-clearcoat");
    const scr = mkScreenWell("main", "hh-gba-screen", "", "Live 240x160 Game Boy Advance LCD");
    lens.appendChild(scr.well);
    lens.appendChild(Object.assign(mk("div", "hh-gba-emblem"), { textContent: "GAME BOY ADVANCE" }));
    body.appendChild(lens);

    const rightW = mk("div", "hh-gba-wing");
    const pwr = mk("div", "hh-gba-power");
    pwr.innerHTML = `<span class="hh-led is-green" aria-label="Power LED on"></span><span>POWER</span>`;
    rightW.appendChild(pwr);
    const ab = mk("div", "hh-gba-ab");
    const btnB = mkCtrlBtn("hh-btn-dome hh-gba-btn", "b", "GBA B Button (X)", { "data-gba-bit": "1" });
    btnB.textContent = "B";
    const btnA = mkCtrlBtn("hh-btn-dome hh-gba-btn", "action", "GBA A / Launch (Z)", { "data-gba-bit": "0" });
    btnA.textContent = "A";
    ab.appendChild(btnB);
    ab.appendChild(btnA);
    rightW.appendChild(ab);
    rightW.appendChild(mkSpeakerGrid(20, "hh-gba-speaker"));
    body.appendChild(rightW);

    wrap.appendChild(body);
    return wrap;
  }

  // 3. 2006 Nintendo DS Lite Polar White (with Dual Live Canvases + DSi Mode 2 finish)
  function buildNdsClamshell(variant) {
    const isDsi = variant === "nds_dsi";
    const root = mk("div", `hh-nds ${isDsi ? "is-dsi" : ""}`.trim());

    const lid = mk("div", `hh-nds-lid ${isDsi ? "hh-grain" : "hh-clearcoat"}`);
    const sh = mk("div", "hh-nds-shoulders");
    sh.appendChild(mkCtrlBtn("hh-nds-sh", "l", "DS Left Shoulder (L)"));
    sh.appendChild(mkCtrlBtn("hh-nds-sh", "r", "DS Right Shoulder (R)"));
    lid.appendChild(sh);
    lid.appendChild(mk("span", "hh-nds-bumper is-l", { "aria-hidden": "true" }));
    lid.appendChild(mk("span", "hh-nds-bumper is-r", { "aria-hidden": "true" }));
    lid.appendChild(mkSpeakerGrid(6, "hh-nds-speaker"));
    const topFrame = mk("div", "hh-nds-top-frame");
    topFrame.appendChild(mkScreenWell("top", "hh-nds-top-screen", "", "Live Nintendo DS top 3D LCD").well);
    lid.appendChild(topFrame);
    lid.appendChild(mkSpeakerGrid(6, "hh-nds-speaker"));
    root.appendChild(lid);

    const hinge = mk("div", "hh-nds-hinge");
    hinge.appendChild(mk("span", "hh-nds-hinge-seam is-l", { "aria-hidden": "true" }));
    hinge.appendChild(mk("span", "hh-nds-hinge-seam is-r", { "aria-hidden": "true" }));
    const mic = mk("div", "hh-nds-mic");
    mic.innerHTML = `<span class="hh-nds-mic-hole"></span><span>MIC</span>`;
    hinge.appendChild(mic);
    const leds = mk("div", "hh-nds-leds");
    leds.innerHTML = `<span class="hh-led hh-nds-led-slit ${isDsi ? "is-cyan" : "is-green"}" title="Power LED"></span><span class="hh-led hh-nds-led-slit is-amber is-pulse" title="Charge / WLAN LED"></span>`;
    hinge.appendChild(leds);
    root.appendChild(hinge);

    const base = mk("div", `hh-nds-base ${isDsi ? "hh-grain" : "hh-clearcoat"}`);
    base.appendChild(mkCrossDpad({ size: 68, arm: 21, light: !isDsi }));
    const botFrame = mk("div", "hh-nds-bot-frame");
    const botScr = mkScreenWell("bottom", "hh-nds-bot-screen", "", "Live Nintendo DS bottom resistive touch LCD");
    botScr.canvas.setAttribute("data-hh-touch", "nds");
    botFrame.appendChild(botScr.well);
    base.appendChild(botFrame);

    const rightCol = mk("div", "hh-nds-right-col");
    const abxy = mk("div", "hh-nds-abxy");
    for (const [cls, tok, txt, aria, noKb] of [
      ["is-x", "mode_1", "X", "DS X Button (PictoChat Mode)", true],
      ["is-a", "action", "A", "DS A Button (Cycle Paint / Space)", false],
      ["is-b", "action", "B", "DS B Button (Cycle Paint / Space)", true],
      ["is-y", "mode_0", "Y", "DS Y Button (Touch Pad Mode)", true],
    ]) {
      const b = mkCtrlBtn(`hh-btn-dome hh-nds-face-btn ${cls}`, tok, aria, noKb ? { "data-hh-kb": "0" } : null);
      b.textContent = txt;
      abxy.appendChild(b);
    }
    rightCol.appendChild(abxy);

    const ss = mk("div", "hh-nds-startsel");
    for (const [tok, lbl] of [["start", "START"], ["select", "SELECT"]]) {
      const r = mk("div", "hh-nds-dot-row");
      r.appendChild(mkCtrlBtn("hh-nds-dot-btn", tok, `DS ${lbl} Button`));
      r.appendChild(Object.assign(mk("span"), { textContent: lbl }));
      ss.appendChild(r);
    }
    rightCol.appendChild(ss);
    base.appendChild(rightCol);
    base.appendChild(mk("span", "hh-nds-stylus-slot", { title: "DS Lite Stylus Bay", "aria-hidden": "true" }));
    root.appendChild(base);

    return root;
  }

  // 4. 2004 Sony PSP-1000 Piano Black & PSP-3000 Mystic Silver
  function buildPsp(variant) {
    const isSilver = variant === "psp_3000";
    const wrap = mk("div", "hh-psp-wrap");
    const sh = mk("div", "hh-psp-shoulders");
    const shL = mkCtrlBtn("hh-psp-sh is-l", "l", "PSP Left Trigger (L)");
    shL.textContent = "L";
    const shR = mkCtrlBtn("hh-psp-sh is-r", "r", "PSP Right Trigger (R)");
    shR.textContent = "R";
    sh.appendChild(shL);
    sh.appendChild(shR);
    wrap.appendChild(sh);

    const rim = mk("div", `hh-psp ${isSilver ? "is-silver" : ""}`.trim());
    const inner = mk("div", `hh-psp-inner ${isSilver ? "hh-brushed hh-clearcoat" : "hh-clearcoat"}`);

    // Left Wing: Segmented PlayStation 4-direction D-pad + textured analog nub
    const leftW = mk("div", "hh-psp-wing");
    const dpad = mk("div", "hh-ps-dpad");
    const arrows = [
      ["up", "is-up", "M6,2 L10,9 L2,9 Z", "PSP D-pad Up"],
      ["down", "is-down", "M6,10 L10,3 L2,3 Z", "PSP D-pad Down"],
      ["left", "is-left", "M2,6 L9,2 L9,10 Z", "PSP D-pad Left"],
      ["right", "is-right", "M10,6 L3,2 L3,10 Z", "PSP D-pad Right"],
    ];
    for (const [tok, cls, pathD, aria] of arrows) {
      const b = mkCtrlBtn(`hh-ps-dir ${cls}`, tok, aria);
      b.appendChild(mkSvg("0 0 12 12", `<path d="${pathD}"/>`));
      dpad.appendChild(b);
    }
    leftW.appendChild(dpad);
    const nubWell = mk("div", "hh-psp-nub-well", { title: "PSP Analog Nub" });
    nubWell.appendChild(mk("div", "hh-psp-nub", { "data-hh-stick": "left" }));
    leftW.appendChild(nubWell);
    inner.appendChild(leftW);

    // Center: Widescreen 16:9 glass bezel + bottom chrome pill bar
    const center = mk("div", "hh-psp-center");
    const sframe = mk("div", "hh-psp-screen-frame");
    sframe.appendChild(mkScreenWell("main", "hh-psp-screen", "", "Live Sony PSP widescreen TFT LCD").well);
    center.appendChild(sframe);

    const bar = mk("div", "hh-psp-bar");
    const gL = mk("div", "hh-psp-bar-grp");
    for (const [tok, txt, aria] of [
      ["mode_0", "HOME", "PSP Home (Piano Black Mode 0)"],
      ["left", "-", "Volume / Orbit Left"],
      ["right", "+", "Volume / Orbit Right"],
    ]) {
      const b = mkCtrlBtn("hh-psp-func-btn", tok, aria, { "data-hh-kb": "0" });
      b.textContent = txt;
      gL.appendChild(b);
    }
    const logo = mk("span", "hh-psp-logo");
    logo.textContent = "PSP";
    const gR = mk("div", "hh-psp-bar-grp");
    for (const [tok, txt, aria] of [
      ["mode_1", "DISP", "Display (PSP-3000 Mystic Silver Mode 1)"],
      ["audio", "NOTE", "Toggle PSP Audio"],
      ["mode_2", "SELECT", "Allegrex MIPS32 Telemetry Mode 2"],
      ["action", "START", "Boost & Zoom Cube (Space)"],
    ]) {
      const b = mkCtrlBtn("hh-psp-func-btn", tok, aria, { "data-hh-kb": "0" });
      b.textContent = txt;
      gR.appendChild(b);
    }
    bar.appendChild(gL);
    bar.appendChild(logo);
    bar.appendChild(gR);
    center.appendChild(bar);
    inner.appendChild(center);

    // Right Wing: Crystal Polycarbonate Tri / O / X / Sq buttons
    const rightW = mk("div", "hh-psp-wing");
    const diam = mk("div", "hh-ps-diamond");
    for (const [cls, sym, tok, aria, noKb] of [
      ["is-tri", "tri", "up", "PlayStation Triangle Button", true],
      ["is-cir", "cir", "action", "PlayStation Circle Button (Boost / Space)", true],
      ["is-crs", "crs", "action", "PlayStation Cross Button (Boost / Space)", false],
      ["is-sqr", "sqr", "down", "PlayStation Square Button", true],
    ]) {
      const b = mkCtrlBtn(`hh-btn-dome hh-ps-btn ${cls}`, tok, aria, noKb ? { "data-hh-kb": "0" } : null);
      b.appendChild(mkSvg("0 0 24 24", PS_SVGS[sym]));
      diam.appendChild(b);
    }
    rightW.appendChild(diam);
    inner.appendChild(rightW);

    const ledL = mk("div", "hh-psp-leds-l");
    ledL.innerHTML = `<span class="hh-led is-amber is-pulse" title="WLAN / Memory Stick"></span><span>WLAN</span>`;
    const ledR = mk("div", "hh-psp-leds-r");
    ledR.innerHTML = `<span class="hh-led is-green" title="Power LED"></span><span>PWR</span>`;
    inner.appendChild(ledL);
    inner.appendChild(ledR);

    rim.appendChild(inner);
    wrap.appendChild(rim);
    return wrap;
  }

  // 5. 1999 Sony PocketStation SCPH-4000
  function buildPocketStation(variant) {
    const cls = variant === "pks_crystal" ? "is-crystal" : (variant === "pks_indiglo" ? "is-indiglo" : "");
    const body = mk("div", `hh-pks hh-clearcoat ${cls}`.trim());
    body.appendChild(mk("div", "hh-pks-pcb", { "aria-hidden": "true" }));

    const ir = mk("div", "hh-pks-ir", { title: "IrDA Infrared Transceiver" });
    ir.innerHTML = `<span class="hh-led is-red is-pulse"></span>`;
    body.appendChild(ir);

    const fascia = mk("div", "hh-pks-fascia");
    fascia.innerHTML = `<span>SONY</span><span>POCKETSTATION</span>`;
    body.appendChild(fascia);

    const bezel = mk("div", "hh-pks-bezel");
    bezel.appendChild(mkScreenWell("main", "hh-pks-screen", "is-stn-grid", "Live 32x32 Sony PocketStation STN LCD").well);
    body.appendChild(bezel);

    const deck = mk("div", "hh-pks-deck");
    deck.appendChild(mkSpeakerGrid(12, "hh-pks-speaker"));
    const ring = mk("div", "hh-pks-ring");
    for (const [clsD, tok, txt, aria] of [
      ["is-up", "up", "\u25B2", "PocketStation Up"],
      ["is-down", "down", "\u25BC", "PocketStation Down"],
      ["is-left", "left", "\u25C0", "PocketStation Left"],
      ["is-right", "right", "\u25B6", "PocketStation Right"],
    ]) {
      const b = mkCtrlBtn(`hh-btn-dome hh-pks-dir ${clsD}`, tok, aria);
      b.textContent = txt;
      ring.appendChild(b);
    }
    const ent = mkCtrlBtn("hh-btn-dome hh-pks-enter", "action", "PocketStation Enter / Rotate (Space)");
    ent.textContent = "ENT";
    ring.appendChild(ent);
    deck.appendChild(ring);
    deck.appendChild(mk("span", "hh-pks-lanyard", { title: "Lanyard Eyelet", "aria-hidden": "true" }));
    body.appendChild(deck);

    return body;
  }

  // 6. 1990 Sega Game Gear (Active ONLY on Mode 1)
  function buildGameGear() {
    const body = mk("div", "hh-gg hh-grain");

    const leftW = mk("div", "hh-gg-wing");
    const pwr = mk("div", "hh-gg-power");
    pwr.innerHTML = `<span class="hh-led is-red"></span><span>POWER</span>`;
    leftW.appendChild(pwr);
    const dish = mk("div", "hh-gg-dish");
    dish.appendChild(mkCrossDpad({ size: 80, arm: 25 }));
    leftW.appendChild(dish);
    leftW.appendChild(mkSpeakerGrid(18, "hh-gg-speaker"));
    body.appendChild(leftW);

    const hood = mk("div", "hh-gg-hood hh-clearcoat");
    const brand = mk("div", "hh-gg-brand");
    brand.innerHTML = `<span class="hh-gg-ovals"><span class="hh-gg-oval is-r"></span><span class="hh-gg-oval is-g"></span><span class="hh-gg-oval is-b"></span></span><span class="hh-gg-title">GAME GEAR</span>`;
    hood.appendChild(brand);
    hood.appendChild(mkScreenWell("main", "hh-gg-screen", "", "Live Sega Game Gear 4,096-color backlit TFT LCD").well);
    body.appendChild(hood);

    const rightW = mk("div", "hh-gg-wing");
    const stWrap = mk("div", "hh-gg-start-wrap");
    stWrap.appendChild(Object.assign(mk("span", "hh-gg-start-lbl"), { textContent: "START" }));
    stWrap.appendChild(mkCtrlBtn("hh-btn-dome hh-gg-start-btn", "action", "Game Gear Start Button", { "data-hh-kb": "0" }));
    rightW.appendChild(stWrap);

    const b12 = mk("div", "hh-gg-12");
    for (const [tok, txt, aria, noKb] of [
      ["action", "1", "Game Gear Button 1 (Laser / Space)", false],
      ["action", "2", "Game Gear Button 2 (Fire / Space)", true],
    ]) {
      const col = mk("div", "hh-gg-btn-col");
      col.appendChild(mkCtrlBtn("hh-btn-dome hh-gg-12-btn", tok, aria, noKb ? { "data-hh-kb": "0" } : null));
      col.appendChild(Object.assign(mk("span"), { textContent: txt }));
      b12.appendChild(col);
    }
    rightW.appendChild(b12);
    body.appendChild(rightW);

    return body;
  }

  // 7 & 8. Nintendo Switch (Neon / Gray / OLED) & Nintendo Switch 2 (Matte Obsidian)
  function buildSwitch(variant) {
    const isSw2 = variant === "sw2";
    const cls = isSw2 ? "is-sw2" : (variant === "sw_gray" ? "is-gray" : (variant === "sw_oled" ? "is-oled" : ""));
    const wrap = mk("div", "hh-sw-wrap");

    const sh = mk("div", "hh-sw-shoulders");
    const shL = mkCtrlBtn("hh-sw-sh is-l", "l", "Left Joy-Con L / ZL Trigger");
    shL.textContent = "L / ZL";
    const shR = mkCtrlBtn("hh-sw-sh is-r", "r", "Right Joy-Con R / ZR Trigger");
    shR.textContent = "R / ZR";
    sh.appendChild(shL);
    sh.appendChild(shR);
    wrap.appendChild(sh);

    const sw = mk("div", `hh-sw ${cls}`.trim());

    // Left Joy-Con
    const jcL = mk("div", "hh-jc is-left hh-grain");
    jcL.appendChild(mk("span", "hh-jc-rail", { "aria-hidden": "true" }));
    const topL = mk("div", "hh-jc-top-row");
    topL.appendChild(mkCtrlBtn("hh-jc-minus", "mode_0", "Minus Button (Mode 0)"));
    jcL.appendChild(topL);

    const stickL = mk("div", "hh-stick-well", { title: "Left Analog Stick" });
    stickL.appendChild(mk("div", "hh-stick-cap", { "data-hh-stick": "left" }));
    jcL.appendChild(stickL);

    const dirCluster = mk("div", "hh-jc-cluster");
    for (const [dCls, tok, txt, aria] of [
      ["is-u", "up", "\u25B2", "Joy-Con Up"],
      ["is-d", "down", "\u25BC", "Joy-Con Down"],
      ["is-l", "left", "\u25C0", "Joy-Con Left"],
      ["is-r", "right", "\u25B6", "Joy-Con Right"],
    ]) {
      const b = mkCtrlBtn(`hh-btn-dome hh-jc-btn ${dCls}`, tok, aria);
      b.textContent = txt;
      dirCluster.appendChild(b);
    }
    jcL.appendChild(dirCluster);

    const subL = mk("div", "hh-jc-sub-row");
    subL.appendChild(mkCtrlBtn("hh-jc-capture", "mode_1", "Capture Button (Mode 1)"));
    jcL.appendChild(subL);
    sw.appendChild(jcL);

    // Center Glossy Glass Tablet
    const tab = mk("div", "hh-sw-tablet hh-clearcoat");
    tab.appendChild(mkScreenWell("main", "hh-sw-screen", "", isSw2 ? "Live Nintendo Switch 2 T239 LCD" : "Live Nintendo Switch Tegra X1 LCD").well);
    const foot = mk("div", "hh-sw-tablet-foot");
    foot.appendChild(mk("span", "hh-sw-spkr-slot", { "aria-hidden": "true" }));
    const pleds = mk("div", "hh-sw-pled-row", { title: "Player 1 Connected" });
    pleds.innerHTML = `<span class="hh-sw-pled is-on"></span><span class="hh-sw-pled"></span><span class="hh-sw-pled"></span><span class="hh-sw-pled"></span>`;
    foot.appendChild(pleds);
    foot.appendChild(mk("span", "hh-sw-spkr-slot", { "aria-hidden": "true" }));
    tab.appendChild(foot);
    sw.appendChild(tab);

    // Right Joy-Con
    const jcR = mk("div", "hh-jc is-right hh-grain");
    jcR.appendChild(mk("span", "hh-jc-rail", { "aria-hidden": "true" }));
    const topR = mk("div", "hh-jc-top-row");
    topR.appendChild(mkCtrlBtn("hh-jc-plus", "action", "Plus Button (Pulse / Space)", { "data-hh-kb": "0" }));
    jcR.appendChild(topR);

    const abxy = mk("div", "hh-jc-cluster");
    for (const [dCls, tok, txt, aria, noKb] of [
      ["is-u", "up", "X", "Joy-Con X Button", true],
      ["is-d", "action", "B", "Joy-Con B Button (Pulse / Space)", true],
      ["is-l", "left", "Y", "Joy-Con Y Button", true],
      ["is-r", "action", "A", "Joy-Con A Button (Pulse / Space)", false],
    ]) {
      const b = mkCtrlBtn(`hh-btn-dome hh-jc-btn ${dCls}`, tok, aria, noKb ? { "data-hh-kb": "0" } : null);
      b.textContent = txt;
      abxy.appendChild(b);
    }
    jcR.appendChild(abxy);

    const stickR = mk("div", "hh-stick-well", { title: "Right Analog Stick" });
    stickR.appendChild(mk("div", "hh-stick-cap", { "data-hh-stick": "right" }));
    jcR.appendChild(stickR);

    const subR = mk("div", "hh-jc-sub-row");
    const home = mkCtrlBtn("hh-jc-home", "mode_2", "Home Button (Mode 2)", { "data-hh-kb": "0" });
    home.textContent = "\u2302";
    subR.appendChild(home);
    if (isSw2) {
      const cbtn = mkCtrlBtn("hh-jc-cbtn", "action", "Switch 2 C Button", { "data-hh-kb": "0" });
      cbtn.textContent = "C";
      subR.appendChild(cbtn);
    }
    jcR.appendChild(subR);
    sw.appendChild(jcR);

    wrap.appendChild(sw);
    return wrap;
  }

  // 9. 1995 Nintendo Virtual Boy (Crimson Visor + Bipod + Dual-D-pad Controller)
  function buildVirtualBoy() {
    const root = mk("div", "hh-vb");

    const visor = mk("div", "hh-vb-visor hh-grain");
    const ribs = mk("div", "hh-vb-ribs");
    const rL = mk("div", "hh-vb-rib-set");
    const rR = mk("div", "hh-vb-rib-set");
    for (let i = 0; i < 4; i++) {
      rL.appendChild(mk("span", "hh-vb-rib"));
      rR.appendChild(mk("span", "hh-vb-rib"));
    }
    ribs.appendChild(rL);
    ribs.appendChild(Object.assign(mk("span", "hh-vb-badge"), { textContent: "VIRTUAL BOY" }));
    ribs.appendChild(rR);
    visor.appendChild(ribs);

    const eyecup = mk("div", "hh-vb-eyecup");
    eyecup.appendChild(mkScreenWell("main", "hh-vb-screen", "", "Live Virtual Boy 650nm Red LED stereoscopic viewport").well);
    visor.appendChild(eyecup);
    root.appendChild(visor);

    const bipod = mk("div", "hh-vb-bipod", { "aria-hidden": "true" });
    bipod.appendChild(mkSvg(
      "0 0 310 38",
      `<defs><linearGradient id="vbLeg" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#3c404a"/><stop offset="50%" stop-color="#191b22"/><stop offset="100%" stop-color="#484d58"/></linearGradient></defs>` +
      `<path d="M138,6 L58,36 L74,36 L148,12 Z" fill="url(#vbLeg)"/>` +
      `<path d="M172,6 L252,36 L236,36 L162,12 Z" fill="url(#vbLeg)"/>` +
      `<circle cx="155" cy="11" r="10" fill="#8f1220" stroke="#3c060c" stroke-width="2"/>` +
      `<circle cx="155" cy="11" r="4" fill="#d93242"/>`
    ));
    root.appendChild(bipod);

    const ctrl = mk("div", "hh-vb-ctrl hh-grain");
    ctrl.appendChild(mkCrossDpad({ size: 78, arm: 24, dpadId: "left" }));
    const mid = mk("div", "hh-vb-ctrl-mid");
    const ab = mk("div", "hh-vb-ab-row");
    const btnB = mkCtrlBtn("hh-btn-dome hh-vb-red-btn", "action", "Virtual Boy B Button", { "data-hh-kb": "0" });
    btnB.textContent = "B";
    const btnA = mkCtrlBtn("hh-btn-dome hh-vb-red-btn", "action", "Virtual Boy A Button (Beat Pulse)");
    btnA.textContent = "A";
    ab.appendChild(btnB);
    ab.appendChild(btnA);
    mid.appendChild(ab);
    const pills = mk("div", "hh-vb-mid-pills");
    const pSel = mkCtrlBtn("hh-pill-btn hh-vb-pill", "mode_1", "Select (Anaglyph Mode)", { "data-hh-kb": "0" });
    pSel.textContent = "SEL";
    const pStart = mkCtrlBtn("hh-pill-btn hh-vb-pill", "mode_0", "Start (Red LED Mode)", { "data-hh-kb": "0" });
    pStart.textContent = "STR";
    pills.appendChild(pSel);
    pills.appendChild(mk("span", "hh-led is-red", { title: "Virtual Boy Power LED" }));
    pills.appendChild(pStart);
    mid.appendChild(pills);
    ctrl.appendChild(mid);
    ctrl.appendChild(mkCrossDpad({ size: 78, arm: 24, dpadId: "right", kbSync: false }));
    root.appendChild(ctrl);

    return root;
  }

  // 10. 1996 3Com PalmPilot / Palm III
  function buildPalmPilot(variant) {
    const isIndiglo = variant === "palm_indiglo";
    const isTall = variant !== "palm_brick";
    const body = mk("div", `hh-palm hh-grain ${isIndiglo ? "is-indiglo" : ""} ${isTall ? "is-tall-lcd" : ""}`.trim());
    body.appendChild(mk("span", "hh-palm-stylus", { title: "Palm III Stylus", "aria-hidden": "true" }));

    const top = mk("div", "hh-palm-top");
    top.appendChild(mk("span", "hh-palm-ir", { title: "IrDA Infrared Port" }));
    const brand = mk("div", "hh-palm-brand");
    brand.innerHTML = `<strong>3Com</strong><span>Palm III</span>`;
    top.appendChild(brand);
    body.appendChild(top);

    const bezel = mk("div", "hh-palm-bezel");
    bezel.appendChild(mkScreenWell("main", "hh-palm-screen", "is-dotmatrix", "Live Palm OS 68k reflective LCD").well);

    // Authentic printed silkscreen Graffiti writing area directly below LCD
    const graf = mk("div", "hh-palm-graffiti", { title: "Click Graffiti writing area to advance stroke (Space)" });
    const gL = mk("div", "hh-palm-g-col");
    const icApp = mkCtrlBtn("hh-palm-g-icon", "mode_0", "Applications (Pocket Brick)");
    icApp.appendChild(mkSvg("0 0 16 16", PALM_SVGS.apps));
    icApp.appendChild(Object.assign(mk("span"), { textContent: "APPS" }));
    const icMenu = mkCtrlBtn("hh-palm-g-icon", "mode_1", "Menu (Graffiti Studio)");
    icMenu.appendChild(mkSvg("0 0 16 16", PALM_SVGS.menu));
    icMenu.appendChild(Object.assign(mk("span"), { textContent: "MENU" }));
    gL.appendChild(icApp);
    gL.appendChild(icMenu);
    graf.appendChild(gL);

    const gAbc = mkCtrlBtn("hh-palm-g-pad is-abc", "action", "Graffiti Alpha Writing Area (Space)");
    gAbc.innerHTML = `<span class="hh-palm-g-ticks">&#x25B4;</span><span>ABC</span><span class="hh-palm-g-ticks">&#x25BE;</span>`;
    const g123 = mkCtrlBtn("hh-palm-g-pad", "action", "Graffiti Numeric Writing Area (Space)", { "data-hh-kb": "0" });
    g123.innerHTML = `<span class="hh-palm-g-ticks">&#x25B4;</span><span>123</span><span class="hh-palm-g-ticks">&#x25BE;</span>`;
    graf.appendChild(gAbc);
    graf.appendChild(g123);

    const gR = mk("div", "hh-palm-g-col is-right");
    const icCalc = mkCtrlBtn("hh-palm-g-icon", "mode_2", "Calc / DragonBall Monitor", { "data-hh-kb": "0" });
    icCalc.appendChild(mkSvg("0 0 16 16", PALM_SVGS.calc));
    icCalc.appendChild(Object.assign(mk("span"), { textContent: "CALC" }));
    const icFind = mkCtrlBtn("hh-palm-g-icon", "action", "Find / Step Graffiti", { "data-hh-kb": "0" });
    icFind.appendChild(mkSvg("0 0 16 16", PALM_SVGS.find));
    icFind.appendChild(Object.assign(mk("span"), { textContent: "FIND" }));
    gR.appendChild(icCalc);
    gR.appendChild(icFind);
    graf.appendChild(gR);

    bezel.appendChild(graf);
    body.appendChild(bezel);

    const chin = mk("div", "hh-palm-chin");
    chin.appendChild(mkCtrlBtn("hh-palm-pwr", isIndiglo ? "mode_0" : "mode_2", "Palm Power / Backlight Toggle", { "data-hh-kb": "0" }));
    const bDate = mkCtrlBtn("hh-btn-dome hh-palm-app-btn", "left", "Date Book (Move Left)");
    bDate.appendChild(mkSvg("0 0 16 16", PALM_SVGS.date));
    const bAddr = mkCtrlBtn("hh-btn-dome hh-palm-app-btn", "left", "Address Book (Move Left)", { "data-hh-kb": "0" });
    bAddr.appendChild(mkSvg("0 0 16 16", PALM_SVGS.addr));

    const rocker = mk("div", "hh-palm-rocker");
    const rUp = mkCtrlBtn("hh-palm-rocker-half", "up", "Palm Scroll Up");
    rUp.textContent = "\u25B2";
    const rDn = mkCtrlBtn("hh-palm-rocker-half", "down", "Palm Scroll Down");
    rDn.textContent = "\u25BC";
    rocker.appendChild(rUp);
    rocker.appendChild(rDn);

    const bTodo = mkCtrlBtn("hh-btn-dome hh-palm-app-btn", "right", "To Do List (Move Right)", { "data-hh-kb": "0" });
    bTodo.appendChild(mkSvg("0 0 16 16", PALM_SVGS.todo));
    const bMemo = mkCtrlBtn("hh-btn-dome hh-palm-app-btn", "right", "Memo Pad (Move Right)");
    bMemo.appendChild(mkSvg("0 0 16 16", PALM_SVGS.memo));

    chin.appendChild(bDate);
    chin.appendChild(bAddr);
    chin.appendChild(rocker);
    chin.appendChild(bTodo);
    chin.appendChild(bMemo);
    body.appendChild(chin);

    return body;
  }

  // 11. 1997 Psion Series 5 & 2001 Nokia 9210 Communicator (Mode 1)
  function buildPsionNokia(variant) {
    const isNokia = variant === "nokia_9210";
    const isLdd = variant === "psion_ldd";
    const root = mk("div", `hh-psion ${isNokia ? "is-nokia" : ""} ${isLdd ? "is-ldd" : ""}`.trim());

    const lid = mk("div", `hh-psion-lid ${isNokia ? "hh-brushed" : "hh-grain"}`);
    const lidTop = mk("div", "hh-psion-lid-top");
    if (isNokia) {
      lidTop.innerHTML = `<span>NOKIA 9210 COMMUNICATOR</span><span>SYMBIAN S80</span>`;
    } else {
      lidTop.innerHTML = `<span>PSION SERIES 5</span><span>EPOC32 &#x2022; ARM710T</span>`;
    }
    lid.appendChild(lidTop);

    const drow = mk("div", "hh-psion-display-row");
    const bezel = mk("div", "hh-psion-bezel");
    bezel.appendChild(mkScreenWell("main", "hh-psion-screen", isNokia ? "" : "is-dotmatrix", isNokia ? "Live Nokia 9210 4096-color S80 LCD" : "Live Psion Series 5 EPOC32 monochrome LCD").well);
    drow.appendChild(bezel);

    if (isNokia) {
      const cba = mk("div", "hh-nokia-cba");
      for (const [tok, txt, aria] of [
        ["action", "OPEN", "Nokia Open / Switch EPOC App"],
        ["up", "MENU", "Nokia Menu / Cursor Up"],
        ["mode_0", "PSION", "Switch to Psion Series 5 Mode"],
        ["mode_2", "E32", "Switch to Symbian E32Image LDD Mode"],
      ]) {
        const sk = mkCtrlBtn("hh-nokia-softkey", tok, aria, { "data-hh-kb": "0" });
        sk.textContent = txt;
        cba.appendChild(sk);
      }
      drow.appendChild(cba);
    }
    lid.appendChild(drow);
    root.appendChild(lid);

    const hinge = mk("div", "hh-psion-hinge");
    hinge.innerHTML = `<span class="hh-led is-green" title="Power / EPOC Active LED"></span>`;
    root.appendChild(hinge);

    const deck = mk("div", `hh-psion-deck ${isNokia ? "hh-brushed" : "hh-grain"}`);
    const well = mk("div", "hh-qwerty-well");
    const rows = [
      [
        ["Esc", "mode_0", "is-accent"], ["1", "mode_0"], ["2", "mode_1"], ["3", "mode_2"], ["4", "action"],
        ["5", "action"], ["6", "action"], ["7", "action"], ["8", "action"], ["9", "action"], ["0", "action"], ["Del", "action", "is-wide"],
      ],
      [
        ["Tab", "action", "is-wide"], ["Q", "up"], ["W", "up"], ["E", "action"], ["R", "action"], ["T", "action"],
        ["Y", "action"], ["U", "action"], ["I", "action"], ["O", "action"], ["P", "action"], ["\u21B5", "action", "is-accent"],
      ],
      [
        ["Ctrl", "action", "is-wide"], ["A", "left"], ["S", "down"], ["D", "right"], ["F", "action"], ["G", "action"],
        ["H", "action"], ["J", "action"], ["K", "action"], ["L", "action"], ["\u25B2", "up", "is-accent"],
      ],
      [
        ["Shift", "action", "is-wide"], ["Z", "action"], ["X", "action"], ["Space", "action", "is-space"],
        ["\u25C0", "left", "is-accent"], ["\u25BC", "down", "is-accent"], ["\u25B6", "right", "is-accent"],
      ],
    ];
    const canonicalQwerty = new Set(["Space", "\u25B2", "\u25BC", "\u25C0", "\u25B6"]);
    for (const row of rows) {
      const rEl = mk("div", "hh-qwerty-row");
      for (const item of row) {
        const [txt, tok, extra] = item;
        const k = mkCtrlBtn(`hh-qkey ${extra || ""}`.trim(), tok, `Key ${txt}`, canonicalQwerty.has(txt) ? null : { "data-hh-kb": "0" });
        k.textContent = txt;
        rEl.appendChild(k);
      }
      well.appendChild(rEl);
    }
    deck.appendChild(well);
    root.appendChild(deck);

    return root;
  }

  // 12. Legacy iPhone (Mode 0) / Android Slate (Mode 1) / Compaq iPAQ Pocket PC (Mode 2)
  function buildMobileShell(variant) {
    if (variant === "android_slate") {
      const outer = mk("div", "hh-android hh-brushed");
      const face = mk("div", "hh-android-face hh-clearcoat");
      const top = mk("div", "hh-android-top");
      top.innerHTML = `<span>ANDROID 1.0 TO 16+ GKI</span><span class="hh-led is-green"></span>`;
      face.appendChild(top);
      face.appendChild(mkScreenWell("main", "hh-android-screen", "", "Live Android Bilateral GKI Screen").well);
      const nav = mk("div", "hh-android-nav");
      for (const [tok, txt, aria] of [
        ["down", "\u25C1 Back", "Back / Step API Down"],
        ["action", "\u25CB Step API", "Step Android API 1..36 (Space)"],
        ["mode_2", "\u25A1 Pocket PC", "Switch to Pocket PC WinCE Mode"],
      ]) {
        const b = mkCtrlBtn("hh-android-navbtn", tok, aria);
        b.textContent = txt;
        nav.appendChild(b);
      }
      face.appendChild(nav);
      outer.appendChild(face);
      return outer;
    }

    if (variant === "pocketpc_ipaq") {
      const body = mk("div", "hh-ipaq hh-brushed");
      const top = mk("div", "hh-ipaq-top");
      top.innerHTML = `<span class="hh-led is-amber is-pulse" title="Charge LED"></span><span class="hh-ipaq-brand">POCKET PC 2002 &#x2022; WINCE</span><span class="hh-led is-green" title="Power LED"></span>`;
      body.appendChild(top);

      const bezel = mk("div", "hh-ipaq-bezel");
      bezel.appendChild(mkScreenWell("main", "hh-ipaq-screen", "", "Live Pocket PC 2002 WinCE ARM32 LCD").well);
      body.appendChild(bezel);

      const deck = mk("div", "hh-ipaq-deck");
      const q1 = mkCtrlBtn("hh-btn-dome hh-ipaq-qbtn", "mode_0", "Calendar / Switch to iOS ARMv7", { "data-hh-kb": "0" });
      q1.textContent = "C";
      const q2 = mkCtrlBtn("hh-btn-dome hh-ipaq-qbtn", "left", "Contacts / Steer Left", { "data-hh-kb": "0" });
      q2.textContent = "T";

      const jring = mk("div", "hh-ipaq-joyring");
      for (const [clsD, tok, txt, aria] of [
        ["is-up", "up", "\u25B2", "Pocket PC Joypad Up"],
        ["is-down", "down", "\u25BC", "Pocket PC Joypad Down"],
        ["is-left", "left", "\u25C0", "Pocket PC Joypad Left"],
        ["is-right", "right", "\u25B6", "Pocket PC Joypad Right"],
      ]) {
        const b = mkCtrlBtn(`hh-ipaq-joy-hit ${clsD}`, tok, aria);
        b.textContent = txt;
        jring.appendChild(b);
      }
      jring.appendChild(mkCtrlBtn("hh-btn-dome hh-ipaq-joy-center", "action", "Pocket PC Center Action (Space)"));

      const q3 = mkCtrlBtn("hh-btn-dome hh-ipaq-qbtn", "right", "Tasks / Steer Right", { "data-hh-kb": "0" });
      q3.textContent = "M";
      const q4 = mkCtrlBtn("hh-btn-dome hh-ipaq-qbtn", "mode_1", "Inbox / Switch to Android Mode", { "data-hh-kb": "0" });
      q4.textContent = "I";

      deck.appendChild(q1);
      deck.appendChild(q2);
      deck.appendChild(jring);
      deck.appendChild(q3);
      deck.appendChild(q4);
      body.appendChild(deck);
      return body;
    }

    // Default Mode 0: Legacy iPhone (iOS ARMv7)
    const chrome = mk("div", "hh-iphone-chrome");
    const face = mk("div", "hh-iphone-face hh-clearcoat");
    const ear = mk("div", "hh-iphone-ear", { "aria-hidden": "true" });
    ear.innerHTML = `<span class="hh-iphone-sensor"></span><span class="hh-iphone-mesh"></span>`;
    face.appendChild(ear);
    face.appendChild(mkScreenWell("main", "hh-iphone-screen", "", "Live Legacy iPhone iOS ARMv7 Display").well);
    face.appendChild(mkCtrlBtn("hh-iphone-home", "action", "iPhone Home Button (Step API / Compass)"));
    chrome.appendChild(face);
    return chrome;
  }

  // 13. M-VAVE FM-1 Pocket FM Synthesizer (Zhuhai JieLi AC7911B / Pi32v2)
  function buildMvaveFm1(variant) {
    const body = mk("div", `hh-fm1 hh-grain is-${variant || "fm1_dx"}`);
    const topRim = mk("div", "hh-fm1-top-rim", { "aria-hidden": "true" });
    topRim.innerHTML =
      `<span class="hh-fm1-port">USB-C MIDI</span>` +
      `<span class="hh-fm1-port">BLE 5.0</span>` +
      `<span class="hh-fm1-port">TRS MIDI IN</span>` +
      `<span class="hh-fm1-port">3.5MM OUT</span>`;
    body.appendChild(topRim);

    const header = mk("div", "hh-fm1-header");
    header.innerHTML =
      `<div class="hh-fm1-brand-wrap">` +
      `<span class="hh-fm1-brand">M-VAVE</span>` +
      `<span class="hh-fm1-model">FM-1</span>` +
      `<span class="hh-fm1-sub">POCKET SYNTHESIZER · AC7911B PI32V2</span>` +
      `</div>` +
      `<div class="hh-fm1-status"><span class="hh-led is-green" aria-label="Power LED active"></span><span>PWR</span></div>`;
    body.appendChild(header);

    const deck = mk("div", "hh-fm1-deck");

    const screenBezel = mk("div", "hh-fm1-screen-bezel");
    const scr = mkScreenWell("main", "hh-fm1-screen", "is-lcd", "Live 1.54-inch M-VAVE FM-1 Color TFT");
    screenBezel.appendChild(scr.well);
    deck.appendChild(screenBezel);

    const panel = mk("div", "hh-fm1-panel");
    const knobs = mk("div", "hh-fm1-knobs");
    const knobDefs = [
      ["INDEX", "up", "Sweep FM Index / Cutoff Up (Up Arrow)"],
      ["TONE", "down", "Sweep FM Index / Cutoff Down (Down Arrow)"],
      ["OCT-", "left", "Transpose Down (Left Arrow)"],
      ["OCT+", "right", "Transpose Up (Right Arrow)"],
    ];
    for (const [lbl, tok, aria] of knobDefs) {
      const kw = mk("div", "hh-fm1-knob-wrap");
      const kb = mkCtrlBtn("hh-fm1-knob", tok, aria);
      kb.innerHTML = `<span class="hh-fm1-knob-cap"><span class="hh-fm1-knob-tick"></span></span>`;
      kw.appendChild(kb);
      kw.appendChild(Object.assign(mk("span", "hh-fm1-knob-lbl"), { textContent: lbl }));
      knobs.appendChild(kw);
    }
    panel.appendChild(knobs);

    const fnRow = mk("div", "hh-fm1-fn-row");
    const fnDefs = [
      ["OCT-", "left", "Transpose Down (Left)"],
      ["OCT+", "right", "Transpose Up (Right)"],
      ["IDX-", "down", "Decrease FM Index (Down)"],
      ["IDX+", "up", "Increase FM Index (Up)"],
      ["PATCH", "action", "Next Synth Patch (Space)"],
    ];
    for (const [lbl, tok, aria] of fnDefs) {
      const b = mkCtrlBtn(`hh-fm1-fn-btn ${tok === "action" ? "is-accent" : ""}`.trim(), tok, aria);
      b.textContent = lbl;
      fnRow.appendChild(b);
    }
    panel.appendChild(fnRow);
    deck.appendChild(panel);
    body.appendChild(deck);

    // Iconic 27-key DX-styled silicone mini keyboard (16 white keys + 11 black sharps/flats)
    const kbWrap = mk("div", "hh-fm1-keybed");
    const whiteRow = mk("div", "hh-fm1-white-keys");
    const whiteNotes = ["C3", "D3", "E3", "F3", "G3", "A3", "B3", "C4", "D4", "E4", "F4", "G4", "A4", "B4", "C5", "D5"];
    whiteNotes.forEach((n, i) => {
      const tok = i < 5 ? "left" : i < 10 ? "action" : "right";
      const k = mkCtrlBtn("hh-fm1-wkey", tok, `FM-1 Key ${n}`, { "data-hh-kb": "0" });
      k.innerHTML = `<span class="hh-fm1-kname">${n}</span>`;
      whiteRow.appendChild(k);
    });
    kbWrap.appendChild(whiteRow);

    const blackRow = mk("div", "hh-fm1-black-keys");
    const blackSlots = [0, 1, 3, 4, 5, 7, 8, 10, 11, 12, 14];
    const blackNames = ["C#3", "D#3", "F#3", "G#3", "A#3", "C#4", "D#4", "F#4", "G#4", "A#4", "C#5"];
    blackSlots.forEach((slotIdx, bi) => {
      const tok = bi < 5 ? "down" : "up";
      const k = mkCtrlBtn("hh-fm1-bkey", tok, `FM-1 Key ${blackNames[bi]}`, { "data-hh-kb": "0" });
      k.style.left = `${((slotIdx + 0.68) / 16) * 100}%`;
      blackRow.appendChild(k);
    });
    kbWrap.appendChild(blackRow);
    body.appendChild(kbWrap);

    return body;
  }

  /* ==========================================================================
     Registry of All 13 Handheld & Pocket Hardware Showcases
     ========================================================================== */
  const HANDHELD_SPECS = {
    tobu_gameboy: {
      isa: "Sharp SM83 8-bit · 4.19 MHz",
      lifted: "29,304 insns · 4,035 blks",
      controlsHint: "Arrows/WASD = D-Pad · Z = A · X = B · Enter = Start",
      isActive: () => true,
      variant: () => "dmg",
      modelName: () => "Game Boy Color (1998) · DMG shell",
      screens: () => [{ role: "main", sx: 0, sy: 0, sw: 160, sh: 144 }],
      build: () => buildDmg01(),
    },
    gba_arkanoid: {
      isa: "ARM7TDMI ARM32 · 16.78 MHz",
      lifted: "2,431 insns · 524 blks",
      controlsHint: "Left/Right = Paddle · Z/Space = A · X = B · Enter = Start",
      isActive: () => true,
      variant: () => "gba",
      modelName: () => "Game Boy Advance AGB-001 Indigo (2001)",
      screens: () => [{ role: "main", sx: 0, sy: 0, sw: 240, sh: 160 }],
      build: () => buildGbaAgb001(),
    },
    nintendo_ds_arm9_dual_3d: {
      isa: "ARM946E-S 67 MHz + ARM7TDMI",
      lifted: "1,832 insns · 290 blks",
      controlsHint: "Arrows/WASD/Touch = Slide 2048 · Space = New Board · 1-3 = Edition",
      isActive: () => true,
      variant: (m) => (m === 2 ? "nds_dsi" : "nds_lite"),
      modelName: (m) =>
        m === 1
          ? "Nintendo DS Lite Polar White (MIT 2048-nds)"
          : m === 2
            ? "Nintendo DSi Onyx Black (MIT 2048-nds)"
            : "Nintendo DS Phat (MIT 2048-nds · Dual LCD)",
      screens: () => [
        { role: "top", sx: 64, sy: 23, sw: 96, sh: 64 },
        { role: "bottom", sx: 64, sy: 106, sw: 96, sh: 56 },
      ],
      build: (v) => buildNdsClamshell(v),
    },
    sony_psp_allegrex_gu_3d: {
      isa: "MIPS32 Allegrex 333 MHz + VFPU",
      lifted: "3,652 insns · 637 blks",
      controlsHint: "D-Pad/Arrows = Steer Arena · Space/X = Boost · 1-3 = Edition",
      isActive: () => true,
      variant: (m) => (m === 0 ? "psp_1000" : "psp_3000"),
      modelName: (m) =>
        m === 0
          ? "Sony PSP-1000 Piano Black (MIT paper-psp)"
          : m === 1
            ? "Sony PSP-3000 Satin Silver (MIT paper-psp)"
            : "Sony PSP-3000 Satin Silver (Global Arena Map)",
      screens: (m) =>
        m === 2
          ? [{ role: "main", sx: 8, sy: 20, sw: 208, sh: 152 }]
          : [{ role: "main", sx: 42, sy: 42, sw: 140, sh: 84 }],
      build: (v) => buildPsp(v),
    },
    pocketstation_arm7_lcd: {
      isa: "ARM7TDMI 8 MHz · 32x32 STN LCD",
      lifted: "1,133 insns · 249 blks",
      controlsHint: "Arrows/WASD = Move · Space/ENT = Rotate · 1-3 = Edition",
      isActive: () => true,
      variant: (m) => (m === 1 ? "pks_crystal" : m === 2 ? "pks_indiglo" : "pks_pearl"),
      modelName: (m) =>
        m === 1
          ? "Sony PocketStation SCPH-4000C Crystal PCB"
          : m === 2
            ? "Sony PocketStation Indiglo Backlit MMIO"
            : "Sony PocketStation SCPH-4000 Pearl White (1999)",
      screens: () => [{ role: "main", sx: 18, sy: 42, sw: 128, sh: 128 }],
      build: (v) => buildPocketStation(v),
    },
    sega_master_system_gamegear: {
      isa: "Zilog Z80 3.58 MHz + 315-5377 VDP",
      lifted: "194 Z80 insns · 23 blks",
      controlsHint: "D-Pad/Arrows = Move · Space/1/2 = Laser · 1/3 = Master System TV",
      isActive: (m) => m === 1,
      variant: () => "gamegear",
      modelName: () => "Sega Game Gear (1990 · 4,096-Color TFT)",
      screens: () => [{ role: "main", sx: 54, sy: 40, sw: 116, sh: 98 }],
      build: () => buildGameGear(),
    },
    switch_tegra_maxwell_3d: {
      isa: "ARM64 Cortex-A57 · Tegra X1",
      lifted: "30,533 insns · TinyGL",
      controlsHint: "Arrows/Joy-Con = Orbit · Space/A/B = Pulse · 1-3 = Edition",
      isActive: () => true,
      variant: (m) => (m === 1 ? "sw_gray" : m === 2 ? "sw_oled" : "sw_neon"),
      modelName: (m) =>
        m === 1
          ? "Nintendo Switch (Matte Gray · Docked)"
          : m === 2
            ? "Nintendo Switch OLED (Polar White)"
            : "Nintendo Switch (Neon Blue / Neon Red)",
      screens: () => [{ role: "main", sx: 40, sy: 35, sw: 160, sh: 120 }],
      build: (v) => buildSwitch(v),
    },
    switch2_ampere_3d: {
      isa: "ARMv8.2 · Tegra T239 Ampere",
      lifted: "5,594 insns · 1,006 blks · 111 dk*",
      controlsHint: "Arrows/Joy-Con 2 = Orbit · Space/A/C = Pushbuffer · 1-3 = Shader",
      isActive: () => true,
      variant: () => "sw2",
      modelName: (m) =>
        m === 1
          ? "Nintendo Switch 2 (Matte Obsidian · RT Wire)"
          : m === 2
            ? "Nintendo Switch 2 (Matte Obsidian · DLSS Sunset)"
            : "Nintendo Switch 2 (Matte Obsidian · Chrome Studio)",
      screens: () => [{ role: "main", sx: 39, sy: 32, sw: 162, sh: 134 }],
      build: (v) => buildSwitch(v),
    },
    virtualboy_v810_stereo_3d: {
      isa: "NEC V810 32-bit RISC · 20 MHz",
      lifted: "272 V810 insns · VBeat16k",
      controlsHint: "Dual D-Pads/Arrows = Depth · Space/A/B = Pulse · 1-3 = Optics",
      isActive: () => true,
      variant: () => "vboy",
      modelName: (m) =>
        m === 1
          ? "Nintendo Virtual Boy (Red/Cyan Anaglyph 3D)"
          : m === 2
            ? "Nintendo Virtual Boy (Dual-Eye Mirror Split)"
            : "Nintendo Virtual Boy (1995 · 650nm Red LED)",
      screens: () => [{ role: "main", sx: 6, sy: 19, sw: 208, sh: 154 }],
      build: () => buildVirtualBoy(),
    },
    palmpilot_palmos_68k_prc: {
      isa: "Motorola 68328 DragonBall · .PRC",
      lifted: "103 M68k insns · 23 blks",
      controlsHint: "Left/Right = Paddle · Graffiti/Space = Stroke · 1-3 = Mode",
      isActive: () => true,
      variant: (m) => (m === 2 ? "palm_indiglo" : m === 1 ? "palm_graffiti" : "palm_brick"),
      modelName: (m) =>
        m === 1
          ? "3Com Palm III (Graffiti Unistroke Studio)"
          : m === 2
            ? "3Com Palm III (Indiglo Backlit MC68328)"
            : "3Com PalmPilot / Palm III (1996)",
      screens: (m) =>
        m === 0
          ? [{ role: "main", sx: 42, sy: 32, sw: 140, sh: 96 }]
          : [{ role: "main", sx: 42, sy: 32, sw: 140, sh: 114 }],
      build: (v) => buildPalmPilot(v),
    },
    symbian_psion_epoc_e32: {
      isa: "ARM710T / ARM920T · Symbian E32",
      lifted: "85 ARM32 insns · 23 blks",
      controlsHint: "Arrows/QWERTY = Stylus · Space = Switch App · 1-3 = Device",
      isActive: () => true,
      variant: (m) => (m === 1 ? "nokia_9210" : m === 2 ? "psion_ldd" : "psion_5"),
      modelName: (m) =>
        m === 1
          ? "Nokia 9210 Communicator (2001 · Symbian S80)"
          : m === 2
            ? "Psion Series 5 (Symbian E32Image Kernel LDD)"
            : "Psion Series 5 (1997 · EPOC32 Clamshell)",
      screens: (m) =>
        m === 1
          ? [{ role: "main", sx: 18, sy: 32, sw: 152, sh: 94 }]
          : m === 2
            ? [{ role: "main", sx: 14, sy: 25, sw: 196, sh: 142 }]
            : [{ role: "main", sx: 12, sy: 24, sw: 200, sh: 82 }],
      build: (v) => buildPsionNokia(v),
    },
    ios_armv7_android_bilateral: {
      isa: "ARM32 Thumb-2 · iOS / Android / WinCE",
      lifted: "93 ARM32 insns · 7 blks",
      controlsHint: "Arrows = Compass/API · Home/Space = Step · 1-3 = Handheld",
      isActive: () => true,
      variant: (m) => (m === 1 ? "android_slate" : m === 2 ? "pocketpc_ipaq" : "iphone_3gs"),
      modelName: (m) =>
        m === 1
          ? "Android 1.0 to 16+ Bilateral GKI Slate"
          : m === 2
            ? "Compaq iPAQ Pocket PC (2002 · WinCE ARM32)"
            : "Legacy iPhone (2009 · iOS ARMv7 Mach-O)",
      screens: (m) =>
        m === 1
          ? [{ role: "main", sx: 8, sy: 20, sw: 208, sh: 152 }]
          : m === 2
            ? [{ role: "main", sx: 30, sy: 28, sw: 164, sh: 120 }]
            : [{ role: "main", sx: 50, sy: 32, sw: 120, sh: 118 }],
      build: (v) => buildMobileShell(v),
    },
    jieli_pi32v2_fm1_synth: {
      isa: "Zhuhai JieLi Pi32v2 (EM_PI32V2=0xF1) · AC7911B 320 MHz",
      lifted: "104 Pi32v2 insns · 10 blks · 64b MAC",
      controlsHint: "Left/Right = Transpose · Up/Down = FM Index · Space/PATCH = Next Patch · 1-3 = Mode",
      isActive: () => true,
      variant: (m) => (m === 1 ? "fm1_la" : m === 2 ? "fm1_dsp" : "fm1_dx"),
      modelName: (m) =>
        m === 1
          ? "M-VAVE FM-1 (Clean-Room LA + Waveguide + Formant)"
          : m === 2
            ? "M-VAVE FM-1 (AC7911B Pi32v2 64-Bit DSP Trace)"
            : "M-VAVE FM-1 Pocket FM Synth (Zhuhai JieLi AC7911B)",
      screens: () => [{ role: "main", sx: 10, sy: 16, sw: 160, sh: 154 }],
      build: (v) => buildMvaveFm1(v),
    },
  };

  /* ==========================================================================
     Live Controller, Crop Blitter, Pointer Capture & Responsive Scaler
     ========================================================================== */
  let mountEl = null;
  let stageEl = null;
  let scalerEl = null;
  let chassisStageEl = null;
  let specStripEl = null;
  let specEls = null;
  let resizeObs = null;

  let activeKey = null;
  let activeMode = 0;
  let activeVariant = null;
  let activeHandlers = null;

  let screenMap = new Map(); // role -> { canvas, ctx, sw, sh, imgData }
  const pointerActive = new Map(); // pointerId -> { btn, tok, gbBit, gbaBit }
  let activeTouchCleanup = null;
  let keyboardTokens = new Set();

  function buildSpecStrip() {
    const strip = mk("div", "hh-spec-strip", { id: "hh-spec-strip", "aria-live": "off" });
    const top = mk("div", "hh-spec-top");
    const model = mk("span", "hh-spec-model");
    model.innerHTML = `<span class="hh-spec-dot" aria-hidden="true"></span><span data-hh-spec="model"></span>`;
    const isa = mk("span", "hh-spec-isa", { "data-hh-spec": "isa" });
    top.appendChild(model);
    top.appendChild(isa);

    const metrics = mk("div", "hh-spec-metrics");
    metrics.innerHTML =
      `<span class="hh-spec-chip">Lifted: <strong data-hh-spec="lifted"></strong></span>` +
      `<span class="hh-spec-chip is-ok">Unsup: <strong>0</strong></span>` +
      `<span class="hh-spec-chip is-ok" data-hh-spec="faults-chip">Faults: <strong data-hh-spec="faults">0</strong></span>` +
      `<span class="hh-spec-chip">Live: <strong data-hh-spec="live">60 FPS</strong></span>` +
      `<span class="hh-spec-chip" data-hh-spec="hint-chip"><strong data-hh-spec="hint"></strong></span>`;

    strip.appendChild(top);
    strip.appendChild(metrics);
    return {
      strip,
      model: strip.querySelector('[data-hh-spec="model"]'),
      isa: strip.querySelector('[data-hh-spec="isa"]'),
      lifted: strip.querySelector('[data-hh-spec="lifted"]'),
      faults: strip.querySelector('[data-hh-spec="faults"]'),
      faultsChip: strip.querySelector('[data-hh-spec="faults-chip"]'),
      live: strip.querySelector('[data-hh-spec="live"]'),
      hint: strip.querySelector('[data-hh-spec="hint"]'),
    };
  }

  function updateScale() {
    if (!mountEl || mountEl.hidden || !scalerEl || !chassisStageEl) return;
    const natW = chassisStageEl.offsetWidth;
    const natH = chassisStageEl.offsetHeight;
    if (natW <= 0 || natH <= 0) return;

    const isFs = Boolean(
      stageEl && (document.fullscreenElement === stageEl || stageEl.classList.contains("is-pseudo-fullscreen"))
    );
    const availW = Math.max(220, mountEl.clientWidth - 4);
    let scale = Math.min(isFs ? 1.38 : 1.0, availW / natW);
    if (isFs) {
      const specH = specStripEl ? specStripEl.offsetHeight : 96;
      const capEl = stageEl ? stageEl.querySelector(".wasm-sdl-caption") : null;
      const capH = capEl ? capEl.offsetHeight : 38;
      const chromeH = specH + capH + 88;
      const availH = Math.max(220, window.innerHeight - chromeH);
      scale = Math.min(scale, availH / natH);
    }
    scale = Math.max(0.32, Math.round(scale * 1000) / 1000);
    chassisStageEl.style.setProperty("--hh-scale", String(scale));
    scalerEl.style.height = `${Math.ceil(natH * scale)}px`;
  }

  function refreshPressedVisuals() {
    if (!chassisStageEl) return;
    const activeBtns = new Set();
    const pointerDirTokens = new Set();
    for (const entry of pointerActive.values()) {
      if (entry.btn) activeBtns.add(entry.btn);
      if (entry.tok === "up" || entry.tok === "down" || entry.tok === "left" || entry.tok === "right") {
        pointerDirTokens.add(entry.tok);
      }
    }

    const allBtns = chassisStageEl.querySelectorAll("[data-hh-ctrl]");
    allBtns.forEach((btn) => {
      const tok = btn.getAttribute("data-hh-ctrl");
      const kbAllowed = btn.getAttribute("data-hh-kb") !== "0";
      const pressed = activeBtns.has(btn) || (kbAllowed && keyboardTokens.has(tok));
      btn.classList.toggle("is-pressed", pressed);
    });

    // Scoped 3D directional D-pad rock tilt (never leaks across dual D-pads)
    chassisStageEl.querySelectorAll("[data-hh-dpad]").forEach((dp) => {
      const dpTokens = new Set();
      if (dp.getAttribute("data-hh-dpad") !== "right") {
        for (const k of keyboardTokens) dpTokens.add(k);
      }
      for (const entry of pointerActive.values()) {
        if (entry.btn && dp.contains(entry.btn)) dpTokens.add(entry.tok);
      }
      const rx = (dpTokens.has("up") ? 11 : 0) + (dpTokens.has("down") ? -11 : 0);
      const ry = (dpTokens.has("right") ? 11 : 0) + (dpTokens.has("left") ? -11 : 0);
      dp.style.setProperty("--dpad-rx", `${rx}deg`);
      dp.style.setProperty("--dpad-ry", `${ry}deg`);
    });

    // Analog stick live deflection (keyboard + directional pointer presses)
    const stickTokens = new Set(keyboardTokens);
    for (const d of pointerDirTokens) stickTokens.add(d);
    const sx = (stickTokens.has("right") ? 1 : 0) - (stickTokens.has("left") ? 1 : 0);
    const sy = (stickTokens.has("down") ? 1 : 0) - (stickTokens.has("up") ? 1 : 0);
    chassisStageEl.querySelectorAll("[data-hh-stick]").forEach((st) => {
      st.style.setProperty("--sx", String(sx));
      st.style.setProperty("--sy", String(sy));
    });
  }

  function dispatchControl(tok, down, btn) {
    if (!activeHandlers) return;
    const gbBit = btn && btn.hasAttribute("data-gb-bit") ? Number(btn.getAttribute("data-gb-bit")) : -1;
    const gbaBit = btn && btn.hasAttribute("data-gba-bit") ? Number(btn.getAttribute("data-gba-bit")) : -1;
    if (typeof activeHandlers.onControl === "function") {
      activeHandlers.onControl({ key: activeKey, token: tok, down, gbBit, gbaBit });
    }
  }

  function releaseAllPointers() {
    if (activeTouchCleanup) {
      const fn = activeTouchCleanup;
      activeTouchCleanup = null;
      fn();
    }
    for (const entry of pointerActive.values()) {
      dispatchControl(entry.tok, false, entry.btn);
    }
    pointerActive.clear();
    refreshPressedVisuals();
  }

  function bindInteractiveButtons(root) {
    // Keep keyboard focus on stage when clicking any shell surface
    root.addEventListener("pointerdown", () => {
      if (stageEl && !stageEl.hidden) stageEl.focus({ preventScroll: true });
    });

    const btns = root.querySelectorAll("[data-hh-ctrl]");
    btns.forEach((btn) => {
      const tok = btn.getAttribute("data-hh-ctrl");
      const release = (e) => {
        const pid = e && e.pointerId != null ? e.pointerId : -1;
        const entry = pointerActive.get(pid);
        if (!entry) return;
        pointerActive.delete(pid);
        if (pid >= 0 && btn.hasPointerCapture && btn.hasPointerCapture(pid)) {
          try { btn.releasePointerCapture(pid); } catch (_) {}
        }
        dispatchControl(tok, false, btn);
        refreshPressedVisuals();
      };
      btn.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (stageEl && !stageEl.hidden) stageEl.focus({ preventScroll: true });
        const pid = e.pointerId != null ? e.pointerId : -1;
        if (pid >= 0 && btn.setPointerCapture) {
          try { btn.setPointerCapture(pid); } catch (_) {}
        }
        pointerActive.set(pid, { btn, tok });
        dispatchControl(tok, true, btn);
        refreshPressedVisuals();
      });
      btn.addEventListener("pointerup", release);
      btn.addEventListener("pointercancel", release);
      btn.addEventListener("lostpointercapture", release);
    });

    // Interactive bottom resistive touch screen on Nintendo DS
    const ndsTouch = root.querySelector('[data-hh-touch="nds"]');
    if (ndsTouch) {
      let touchActive = false;
      let lastDir = null;
      let activeTouchPid = -1;
      const steerFromEvent = (e) => {
        const r = ndsTouch.getBoundingClientRect();
        const nx = (e.clientX - r.left) / Math.max(1, r.width) - 0.5;
        const ny = (e.clientY - r.top) / Math.max(1, r.height) - 0.5;
        const dir = Math.abs(nx) > Math.abs(ny) ? (nx < 0 ? "left" : "right") : (ny < 0 ? "up" : "down");
        if (lastDir && lastDir !== dir) dispatchControl(lastDir, false, null);
        lastDir = dir;
        dispatchControl(dir, true, null);
      };
      const endTouch = (e) => {
        if (!touchActive) return;
        touchActive = false;
        const pid = e && e.pointerId != null ? e.pointerId : activeTouchPid;
        activeTouchPid = -1;
        if (activeTouchCleanup === endTouch) activeTouchCleanup = null;
        if (lastDir) { dispatchControl(lastDir, false, null); lastDir = null; }
        if (pid >= 0 && ndsTouch.hasPointerCapture && ndsTouch.hasPointerCapture(pid)) {
          try { ndsTouch.releasePointerCapture(pid); } catch (_) {}
        }
      };
      ndsTouch.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (stageEl && !stageEl.hidden) stageEl.focus({ preventScroll: true });
        touchActive = true;
        activeTouchPid = e.pointerId != null ? e.pointerId : -1;
        activeTouchCleanup = endTouch;
        if (activeTouchPid >= 0 && ndsTouch.setPointerCapture) {
          try { ndsTouch.setPointerCapture(activeTouchPid); } catch (_) {}
        }
        steerFromEvent(e);
      });
      ndsTouch.addEventListener("pointermove", (e) => {
        if (touchActive) steerFromEvent(e);
      });
      ndsTouch.addEventListener("pointerup", endTouch);
      ndsTouch.addEventListener("pointercancel", endTouch);
      ndsTouch.addEventListener("lostpointercapture", endTouch);
    }
  }

  function ensureDom(mount, stage) {
    if (mountEl === mount && stageEl === stage && scalerEl && specStripEl) return;
    mountEl = mount;
    stageEl = stage;
    mountEl.innerHTML = "";

    // Shared SVG defs (<feTurbulence> micro-grain filter reference)
    const defs = mkSvg(
      "0 0 1 1",
      `<defs><filter id="hh-abs-noise"><feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="3" stitchTiles="stitch"/></filter></defs>`,
      "hh-svg-defs"
    );
    mountEl.appendChild(defs);

    scalerEl = mk("div", "hh-viewport-scaler");
    chassisStageEl = mk("div", "hh-chassis-stage");
    scalerEl.appendChild(chassisStageEl);
    mountEl.appendChild(scalerEl);

    specEls = buildSpecStrip();
    specStripEl = specEls.strip;
    mountEl.appendChild(specStripEl);

    if (resizeObs) resizeObs.disconnect();
    if (typeof ResizeObserver === "function") {
      resizeObs = new ResizeObserver(() => updateScale());
      resizeObs.observe(mountEl);
    }
    window.addEventListener("resize", updateScale);
    document.addEventListener("fullscreenchange", updateScale);
  }

  function isHandheldActive(key, modeIdx) {
    const spec = HANDHELD_SPECS[key];
    return Boolean(spec && spec.isActive(modeIdx | 0));
  }

  function mountHandheld(mount, stage, key, modeIdx, handlers) {
    const m = modeIdx | 0;
    const spec = HANDHELD_SPECS[key];
    const active = Boolean(spec && spec.isActive(m));
    activeHandlers = handlers || null;

    if (!active) {
      releaseAllPointers();
      keyboardTokens.clear();
      activeKey = null;
      activeMode = 0;
      activeVariant = null;
      screenMap.clear();
      if (chassisStageEl) chassisStageEl.innerHTML = "";
      if (mount) mount.hidden = true;
      if (stage) stage.classList.remove("is-handheld-shell-active");
      return false;
    }

    ensureDom(mount, stage);
    const variant = spec.variant(m);
    const needsRebuild = activeKey !== key || activeVariant !== variant;
    activeKey = key;
    activeMode = m;

    if (needsRebuild) {
      releaseAllPointers();
      activeVariant = variant;
      chassisStageEl.innerHTML = "";
      screenMap.clear();

      const shellEl = spec.build(variant);
      shellEl.setAttribute("data-hh-key", key);
      shellEl.setAttribute("data-hh-variant", variant);
      shellEl.setAttribute("data-hh-mode", String(m));
      chassisStageEl.appendChild(shellEl);
      bindInteractiveButtons(shellEl);

      const scrDefs = spec.screens(m);
      for (const sd of scrDefs) {
        const c = shellEl.querySelector(`canvas[data-hh-screen="${sd.role}"]`);
        if (c) {
          c.width = sd.sw;
          c.height = sd.sh;
          const ctx = c.getContext("2d");
          screenMap.set(sd.role, {
            canvas: c,
            ctx,
            sw: sd.sw,
            sh: sd.sh,
            imgData: ctx ? ctx.createImageData(sd.sw, sd.sh) : null,
          });
        }
      }
    } else if (chassisStageEl && chassisStageEl.firstElementChild) {
      chassisStageEl.firstElementChild.setAttribute("data-hh-mode", String(m));
    }

    // Update dark-glass hardware spec strip immediately
    if (specEls) {
      specEls.model.textContent = spec.modelName(m);
      specEls.isa.textContent = spec.isa;
      specEls.lifted.textContent = spec.lifted;
      specEls.hint.textContent = spec.controlsHint;
    }

    mountEl.hidden = false;
    stageEl.classList.add("is-handheld-shell-active");
    refreshPressedVisuals();
    requestAnimationFrame(updateScale);
    updateScale();
    return true;
  }

  function blitFrame(key, modeIdx, fbBytes, fbW, fbH, telemetry) {
    const m = modeIdx | 0;
    if (activeKey !== key || !fbBytes || !fbW || !fbH) return;
    const spec = HANDHELD_SPECS[key];
    if (!spec || !spec.isActive(m)) return;

    // Handle mode switch if called before mountHandheld synced
    const variant = spec.variant(m);
    if (activeVariant !== variant || activeMode !== m) {
      mountHandheld(mountEl, stageEl, key, m, activeHandlers);
    }

    const scrDefs = spec.screens(m);
    const srcStride = fbW * 4;
    for (const sd of scrDefs) {
      const entry = screenMap.get(sd.role);
      if (!entry || !entry.ctx) continue;
      if (entry.sw !== sd.sw || entry.sh !== sd.sh) {
        entry.canvas.width = sd.sw;
        entry.canvas.height = sd.sh;
        entry.sw = sd.sw;
        entry.sh = sd.sh;
        entry.imgData = entry.ctx.createImageData(sd.sw, sd.sh);
      }
      const dst = entry.imgData.data;
      const rowBytes = sd.sw * 4;
      if (sd.sx === 0 && sd.sy === 0 && sd.sw === fbW && sd.sh === fbH) {
        dst.set(fbBytes.subarray(0, rowBytes * sd.sh));
      } else {
        for (let row = 0; row < sd.sh; row++) {
          const srcY = sd.sy + row;
          if (srcY < 0 || srcY >= fbH) continue;
          const srcOff = srcY * srcStride + sd.sx * 4;
          dst.set(fbBytes.subarray(srcOff, srcOff + rowBytes), row * rowBytes);
        }
      }
      entry.ctx.putImageData(entry.imgData, 0, 0);
    }

    if (telemetry && specEls) {
      const faults = telemetry.faults | 0;
      specEls.faults.textContent = String(faults);
      if (specEls.faultsChip) {
        specEls.faultsChip.className = faults === 0 ? "hh-spec-chip is-ok" : "hh-spec-chip is-warn";
      }
      const fpsStr = typeof telemetry.fps === "number" ? `${telemetry.fps.toFixed(0)} FPS` : "LIVE";
      const extra =
        typeof telemetry.blocks === "number" && telemetry.blocks > 0
          ? ` · ${telemetry.blocks.toLocaleString()} blks`
          : typeof telemetry.frame === "number"
            ? ` · fr #${telemetry.frame}`
            : "";
      specEls.live.textContent = `${fpsStr}${extra}`;
    }
  }

  function syncKeyboardTokens(tokensIterable) {
    keyboardTokens = new Set(tokensIterable || []);
    refreshPressedVisuals();
  }

  function clearInputs() {
    releaseAllPointers();
    keyboardTokens.clear();
    refreshPressedVisuals();
  }

  window.JANUS_HANDHELD_SHELLS = {
    HANDHELD_KEYS: Object.keys(HANDHELD_SPECS),
    HANDHELD_SPECS,
    isHandheldActive,
    mountHandheld,
    blitFrame,
    syncKeyboardTokens,
    clearInputs,
    updateScale,
  };
})();
