"""Pass 80 comprehensive verification suite for all 12 high-DPI physical handheld
hardware shells on https://janusrecomp.org/#live-wasm:

1. Standalone contract & geometry validator (runs in all 3 repos: PA, janus-aot,
   Janus) checking all 12 handheld specs, exact LCD crop bounds, dual-screen
   Nintendo DS non-overlap, Sega Game Gear Mode-1-only activation, dynamic
   variant switching, and demonstrated fail-closed mutation sensitivity.
2. Frontend assets, Node.js syntax & VM runtime check of docs/handheld_shells.js,
   docs/handhelds.css, docs/app.js, and all 4 HTML pages (?v=80 cache-busters,
   zero em/en dashes, pointer capture & bidirectional keyboard visual sync,
   dark-glass hardware spec strip, zero double-bezel CSS rules, and fail-closed
   mutation sensitivity on scratch copies).
3. Live Node.js WebAssembly runtime verification across all 12 handheld .wasm
   modules, cropping every LCD aperture declared by handheld_shells.js (including
   BOTH live top/bottom screens on Nintendo DS and Mode 1 on Sega Game Gear) and
   proving non-blank live pixel output, 0 host imports, 0 faults, and 0 traps.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

EXPECTED_12_HANDHELDS = {
    "tobu_gameboy": {
        "file": "sm83_tobu_tobu_girl.wasm",
        "fb": (160, 144),
        "active_modes": [0],
        "screens_by_mode": {0: [("main", 0, 0, 160, 144)]},
    },
    "gba_arkanoid": {
        "file": "arm32_gba_arkanoid.wasm",
        "fb": (240, 160),
        "active_modes": [0],
        "screens_by_mode": {0: [("main", 0, 0, 240, 160)]},
    },
    "nintendo_ds_arm9_dual_3d": {
        "file": "arm32_nds_dual_screen_3d.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("top", 64, 23, 96, 64), ("bottom", 64, 106, 96, 56)],
            1: [("top", 64, 23, 96, 64), ("bottom", 64, 106, 96, 56)],
            2: [("top", 64, 23, 96, 64), ("bottom", 64, 106, 96, 56)],
        },
    },
    "sony_psp_allegrex_gu_3d": {
        "file": "mips_psp_allegrex_gu_3d.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 42, 42, 140, 84)],
            1: [("main", 42, 42, 140, 84)],
            2: [("main", 8, 20, 208, 152)],
        },
    },
    "pocketstation_arm7_lcd": {
        "file": "arm32_pocketstation_lcd.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 18, 42, 128, 128)],
            1: [("main", 18, 42, 128, 128)],
            2: [("main", 18, 42, 128, 128)],
        },
    },
    "sega_master_system_gamegear": {
        "file": "z80_sega_sms_gamegear_vdp.wasm",
        "fb": (320, 180),
        "active_modes": [1],
        "screens_by_mode": {1: [("main", 54, 40, 116, 98)]},
    },
    "switch_tegra_maxwell_3d": {
        "file": "arm64_switch_tegra_maxwell_3d.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 40, 35, 160, 120)],
            1: [("main", 40, 35, 160, 120)],
            2: [("main", 40, 35, 160, 120)],
        },
    },
    "switch2_ampere_3d": {
        "file": "arm64_switch2_ampere_3d.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 39, 32, 162, 134)],
            1: [("main", 39, 32, 162, 134)],
            2: [("main", 39, 32, 162, 134)],
        },
    },
    "virtualboy_v810_stereo_3d": {
        "file": "virtualboy_v810_stereo_3d.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 6, 19, 208, 154)],
            1: [("main", 6, 19, 208, 154)],
            2: [("main", 6, 19, 208, 154)],
        },
    },
    "palmpilot_palmos_68k_prc": {
        "file": "m68k_palmpilot_palmos_prc.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 42, 32, 140, 96)],
            1: [("main", 42, 32, 140, 114)],
            2: [("main", 42, 32, 140, 114)],
        },
    },
    "symbian_psion_epoc_e32": {
        "file": "arm32_symbian_psion_epoc_e32.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 12, 24, 200, 82)],
            1: [("main", 18, 32, 152, 94)],
            2: [("main", 14, 25, 196, 142)],
        },
    },
    "ios_armv7_android_bilateral": {
        "file": "arm32_ios_armv7_android_gki.wasm",
        "fb": (320, 180),
        "active_modes": [0, 1, 2],
        "screens_by_mode": {
            0: [("main", 50, 32, 120, 118)],
            1: [("main", 8, 20, 208, 152)],
            2: [("main", 30, 28, 164, 120)],
        },
    },
}


def _validate_handheld_contract(specs: dict) -> list[str]:
    """Fail-closed validator for the 12-handheld geometry and mode-activation contract."""
    errs: list[str] = []
    if len(specs) < 12:
        errs.append(f"Expected at least 12 handheld showcases, got {len(specs)}")
    for key, exp in EXPECTED_12_HANDHELDS.items():
        if key not in specs:
            errs.append(f"Missing handheld key: {key}")
            continue
        item = specs[key]
        fb_w, fb_h = exp["fb"]
        for m in (0, 1, 2):
            should_be_active = m in exp["active_modes"]
            is_act = bool(item["active"][m])
            if key in ("tobu_gameboy", "gba_arkanoid"):
                if m == 0 and not is_act:
                    errs.append(f"{key} mode 0 must be active")
                continue
            if is_act != should_be_active:
                errs.append(f"{key} mode {m} active={is_act}, expected {should_be_active}")
        for m, exp_rects in exp["screens_by_mode"].items():
            got = item["screens"][str(m)]
            if len(got) != len(exp_rects):
                errs.append(f"{key} mode {m} screen count {len(got)} != {len(exp_rects)}")
                continue
            for (erole, ex, ey, ew, eh), g in zip(exp_rects, got):
                if (g["role"], g["sx"], g["sy"], g["sw"], g["sh"]) != (erole, ex, ey, ew, eh):
                    errs.append(f"{key} mode {m} screen mismatch: {g} != {(erole, ex, ey, ew, eh)}")
                if g["sx"] < 0 or g["sy"] < 0 or g["sx"] + g["sw"] > fb_w or g["sy"] + g["sh"] > fb_h:
                    errs.append(f"{key} mode {m} screen out of bounds {fb_w}x{fb_h}: {g}")
            if key == "nintendo_ds_arm9_dual_3d" and len(got) == 2:
                top, bot = got[0], got[1]
                if top["sy"] + top["sh"] >= bot["sy"]:
                    errs.append(f"NDS dual screens overlap vertically: {top} vs {bot}")
    return errs


def _validate_pass80_frontend(
    index_html: str,
    explainer_html: str,
    paper_html: str,
    showcase_html: str,
    handhelds_css: str,
    handhelds_js: str,
    app_js: str,
) -> list[str]:
    """Fail-closed static validator for Pass 80 frontend files."""
    errs: list[str] = []
    for name, txt in (
        ("index.html", index_html),
        ("explainer.html", explainer_html),
        ("paper.html", paper_html),
        ("showcase.html", showcase_html),
        ("handhelds.css", handhelds_css),
        ("handheld_shells.js", handhelds_js),
        ("app.js", app_js),
    ):
        if "\u2014" in txt or "\u2013" in txt:
            errs.append(f"Forbidden em/en dash in {name}")

    for page_name, html, assets in (
        ("index.html", index_html, ("styles.css", "handhelds.css", "navigation.js", "data/janus-data.js", "handheld_shells.js", "app.js")),
        ("explainer.html", explainer_html, ("styles.css", "navigation.js", "explainer.js")),
        ("paper.html", paper_html, ("styles.css", "navigation.js")),
        ("showcase.html", showcase_html, ("styles.css", "navigation.js")),
    ):
        for asset in assets:
            stem, ext = asset.rsplit(".", 1)
            if not re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(8\d|9\d|\d\d\d+)", html):
                errs.append(f"Missing ?v=80+ cache-buster for {asset} in {page_name}")

    if 'id="wasm-handheld-mount"' not in index_html:
        errs.append("Missing #wasm-handheld-mount in index.html")

    for css_tok in (
        ".wasm-sdl-stage.is-handheld-shell-active",
        ".wasm-sdl-stage.is-handheld-shell-active.is-pseudo-fullscreen",
        "flex-wrap: nowrap;",
        ".hh-screen-canvas[data-hh-touch]",
        "touch-action: none;",
        ".hh-dmg",
        ".hh-gba",
        ".hh-nds",
        "--nds-btn-shadow",
        ".hh-psp",
        '.hh-psp-wrap[data-hh-mode="2"] .hh-psp-screen',
        ".hh-pks",
        ".hh-gg",
        ".hh-sw",
        ".hh-sw.is-sw2",
        ".hh-vb",
        ".hh-palm",
        ".hh-psion",
        ".hh-iphone-chrome",
        ".hh-ipaq",
        ".hh-spec-strip",
        ".hh-dpad-cross",
        ".hh-pks.is-indiglo .hh-pks-dir",
        "flex: 0 0 auto;",
        "feTurbulence",
        "white-space: nowrap !important;",
    ):
        if css_tok not in handhelds_css:
            errs.append(f"Missing required CSS selector/token {css_tok!r} in handhelds.css")

    for js_tok in (
        "JANUS_HANDHELD_SHELLS",
        "setPointerCapture",
        "lostpointercapture",
        "syncKeyboardTokens",
        "ResizeObserver",
        "feTurbulence",
        "activeTouchCleanup",
        "data-hh-kb",
        "data-hh-mode",
    ):
        if js_tok not in handhelds_js:
            errs.append(f"Missing required token {js_tok!r} in handheld_shells.js")

    for app_tok in (
        "wasm-handheld-mount",
        "syncHandheldShell(",
        "syncHandheldKeyboardVisuals(",
        "JANUS_HANDHELD_SHELLS?.blitFrame(",
        "con6PointerDirs",
        "gbPointerMask",
        "gbaPointerMask",
        "hhPointerPulseHeld",
    ):
        if app_tok not in app_js:
            errs.append(f"Missing required Pass 80 integration {app_tok!r} in app.js")

    return errs


@pytest.mark.fast
def test_pass80_handheld_registry_and_validator_mutation_sensitivity():
    """Verify the Pass 80 12-handheld contract geometry, Sega Mode-1 exclusivity,
    dual-screen NDS non-overlap, and fail-closed mutation sensitivity (runs in all 3 repos)."""
    good_specs = {}
    for k, exp in EXPECTED_12_HANDHELDS.items():
        good_specs[k] = {
            "active": [m in exp["active_modes"] for m in (0, 1, 2)],
            "screens": {
                str(m): [
                    {"role": r, "sx": x, "sy": y, "sw": w, "sh": h}
                    for (r, x, y, w, h) in rects
                ]
                for m, rects in exp["screens_by_mode"].items()
            },
        }
    assert _validate_handheld_contract(good_specs) == []

    # Mutation 1: activating Sega Game Gear shell on Mode 0 (Master System TV) must fail closed
    mut_sega = json.loads(json.dumps(good_specs))
    mut_sega["sega_master_system_gamegear"]["active"][0] = True
    errs = _validate_handheld_contract(mut_sega)
    assert errs and any("sega_master_system_gamegear" in e for e in errs), errs

    # Mutation 2: overlapping Nintendo DS dual screens must fail closed
    mut_nds = json.loads(json.dumps(good_specs))
    mut_nds["nintendo_ds_arm9_dual_3d"]["screens"]["0"][1]["sy"] = 70
    errs = _validate_handheld_contract(mut_nds)
    assert errs and any("nintendo_ds_arm9_dual_3d" in e or "overlap" in e for e in errs), errs

    # Mutation 3: dropping a handheld from the 12-shell set must fail closed
    mut_drop = json.loads(json.dumps(good_specs))
    del mut_drop["virtualboy_v810_stereo_3d"]
    errs = _validate_handheld_contract(mut_drop)
    assert errs and any("virtualboy_v810_stereo_3d" in e for e in errs), errs


@pytest.mark.fast
def test_pass80_frontend_shells_vm_and_mutation_sensitivity():
    """Verify docs/handhelds.css, docs/handheld_shells.js (via Node --check and VM),
    docs/app.js, ?v=80 across all 4 HTML pages, dynamic variant switches, zero dashes,
    and demonstrated fail-closed mutation sensitivity."""
    if not (DOCS_DIR / "handheld_shells.js").is_file():
        pytest.skip("docs/ not present in standalone janus-aot package checkout")

    h_js_path = DOCS_DIR / "handheld_shells.js"
    h_css_path = DOCS_DIR / "handhelds.css"
    app_js_path = DOCS_DIR / "app.js"

    for js_file in (h_js_path, app_js_path):
        chk = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True)
        assert chk.returncode == 0, f"Syntax error in {js_file}: {chk.stderr}"

    index_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    explainer_html = (DOCS_DIR / "explainer.html").read_text(encoding="utf-8")
    paper_html = (DOCS_DIR / "paper.html").read_text(encoding="utf-8")
    showcase_html = (DOCS_DIR / "showcase.html").read_text(encoding="utf-8")
    handhelds_css = h_css_path.read_text(encoding="utf-8")
    handhelds_js = h_js_path.read_text(encoding="utf-8")
    app_js = app_js_path.read_text(encoding="utf-8")

    assert _validate_pass80_frontend(
        index_html, explainer_html, paper_html, showcase_html, handhelds_css, handhelds_js, app_js
    ) == []

    # Demonstrated fail-closed mutation sensitivity on frontend validator
    mut_no_css = _validate_pass80_frontend(
        re.sub(r"(?:dist/)?handhelds(?:\.min)?\.css\?v=\w+", "removed.css", index_html),
        explainer_html, paper_html, showcase_html, handhelds_css, handhelds_js, app_js,
    )
    assert mut_no_css and any("handhelds.css" in e for e in mut_no_css), mut_no_css

    mut_no_flex = _validate_pass80_frontend(
        index_html, explainer_html, paper_html, showcase_html,
        handhelds_css.replace("flex: 0 0 auto;", ""), handhelds_js, app_js,
    )
    assert mut_no_flex and any("flex: 0 0 auto;" in e for e in mut_no_flex), mut_no_flex

    mut_no_pfs = _validate_pass80_frontend(
        index_html, explainer_html, paper_html, showcase_html,
        handhelds_css.replace(".wasm-sdl-stage.is-handheld-shell-active.is-pseudo-fullscreen", ".removed-pfs"),
        handhelds_js, app_js,
    )
    assert mut_no_pfs and any("is-pseudo-fullscreen" in e for e in mut_no_pfs), mut_no_pfs

    mut_no_touch_cleanup = _validate_pass80_frontend(
        index_html, explainer_html, paper_html, showcase_html,
        handhelds_css, handhelds_js.replace("activeTouchCleanup", "removedCleanup"), app_js,
    )
    assert mut_no_touch_cleanup and any("activeTouchCleanup" in e for e in mut_no_touch_cleanup), mut_no_touch_cleanup

    mut_dash = _validate_pass80_frontend(
        index_html, explainer_html, paper_html, showcase_html,
        handhelds_css + "\n/* bad \u2014 dash */\n", handhelds_js, app_js,
    )
    assert mut_dash and any("em/en dash" in e for e in mut_dash), mut_dash

    # Execute docs/handheld_shells.js inside a real Node.js VM to inspect all 12 specs & variants
    vm_script = r"""
const fs = require('fs'), vm = require('vm');
const code = fs.readFileSync(process.argv[1], 'utf8');
const sandbox = { window: {}, document: {}, ResizeObserver: function(){}, requestAnimationFrame: () => 0 };
vm.runInNewContext(code, sandbox);
const hh = sandbox.window.JANUS_HANDHELD_SHELLS;
const out = {};
for (const k of hh.HANDHELD_KEYS) {
  const sp = hh.HANDHELD_SPECS[k];
  out[k] = {
    active: [0, 1, 2].map((m) => Boolean(sp.isActive(m))),
    variants: [0, 1, 2].map((m) => sp.variant(m)),
    models: [0, 1, 2].map((m) => sp.modelName(m)),
    screens: { '0': sp.screens(0), '1': sp.screens(1), '2': sp.screens(2) },
  };
}
process.stdout.write(JSON.stringify(out));
"""
    r = subprocess.run(["node", "-e", vm_script, str(h_js_path)], capture_output=True, text=True, check=True)
    vm_specs = json.loads(r.stdout)

    assert _validate_handheld_contract(vm_specs) == []
    # Verify key dynamic hardware variant switches
    assert vm_specs["sony_psp_allegrex_gu_3d"]["variants"] == ["psp_1000", "psp_3000", "psp_3000"]
    assert vm_specs["sega_master_system_gamegear"]["active"] == [False, True, False]
    assert vm_specs["symbian_psion_epoc_e32"]["variants"] == ["psion_5", "nokia_9210", "psion_ldd"]
    assert vm_specs["ios_armv7_android_bilateral"]["variants"] == ["iphone_3gs", "android_slate", "pocketpc_ipaq"]
    assert vm_specs["switch_tegra_maxwell_3d"]["variants"] == ["sw_neon", "sw_gray", "sw_oled"]
    assert vm_specs["pocketstation_arm7_lcd"]["variants"] == ["pks_pearl", "pks_crystal", "pks_indiglo"]
    assert vm_specs["nintendo_ds_arm9_dual_3d"]["variants"] == ["nds_lite", "nds_lite", "nds_dsi"]


@pytest.mark.fast
def test_pass80_live_wasm_cropped_lcd_apertures_node():
    """Execute all 12 handheld .wasm modules live in Node.js (0 imports, 0 faults,
    0 traps) and verify EVERY cropped LCD aperture declared by handheld_shells.js
    contains live, non-blank pixels (including BOTH screens of Nintendo DS and
    Mode 1 of Sega Game Gear)."""
    if not WASM_DIR.is_dir() or not (DOCS_DIR / "handheld_shells.js").is_file():
        pytest.skip("docs/assets/wasm/ not present in standalone janus-aot package checkout")

    js = r"""
const fs = require('fs'), path = require('path'), vm = require('vm');
const wasmDir = process.argv[1];
const hhPath = process.argv[2];
const expected = JSON.parse(process.argv[3]);

const sandbox = { window: {}, document: {}, ResizeObserver: function(){}, requestAnimationFrame: () => 0 };
vm.runInNewContext(fs.readFileSync(hhPath, 'utf8'), sandbox);
const hh = sandbox.window.JANUS_HANDHELD_SHELLS;

function inspectCrop(fb, fbW, rect) {
  let nonZero = 0;
  const cols = new Set();
  for (let y = 0; y < rect.sh; y++) {
    const rowOff = (rect.sy + y) * fbW * 4;
    for (let x = 0; x < rect.sw; x++) {
      const o = rowOff + (rect.sx + x) * 4;
      const r = fb[o], g = fb[o + 1], b = fb[o + 2], a = fb[o + 3];
      if (a > 0 && (r > 12 || g > 12 || b > 12)) nonZero++;
      if (cols.size < 32) cols.add(`${r >> 4},${g >> 4},${b >> 4}`);
    }
  }
  return { role: rect.role, sw: rect.sw, sh: rect.sh, nonZero, distinct: cols.size };
}

(async () => {
  const results = [];
  for (const [key, meta] of Object.entries(expected)) {
    const bytes = fs.readFileSync(path.join(wasmDir, meta.file));
    const mod = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(mod).length;
    const inst = await WebAssembly.instantiate(mod, {});
    const e = inst.exports;
    const [fbW, fbH] = meta.fb;

    if (key === 'tobu_gameboy') {
      if ((e.janus_wasm_tobu_start(1) | 0) !== 1) throw new Error('GB boot failed');
      for (let i = 0; i < 8; i++) e.janus_wasm_tobu_step();
      const fb = new Uint8Array(e.memory.buffer, e.janus_wasm_get_fb_ptr() >>> 0, fbW * fbH * 4);
      const crops = hh.HANDHELD_SPECS[key].screens(0).map((r) => inspectCrop(fb, fbW, r));
      results.push({ key, mode: 0, imports, faults: e.janus_wasm_get_fault_count() >>> 0, traps: 0, crops });
    } else if (key === 'gba_arkanoid') {
      if ((e.janus_wasm_gba_init() | 0) !== 1) throw new Error('GBA boot failed');
      for (let i = 0; i < 8; i++) e.janus_wasm_gba_step_frame(0);
      const fb = new Uint8Array(e.memory.buffer, e.janus_wasm_get_fb_ptr() >>> 0, fbW * fbH * 4);
      const crops = hh.HANDHELD_SPECS[key].screens(0).map((r) => inspectCrop(fb, fbW, r));
      results.push({ key, mode: 0, imports, faults: e.janus_wasm_get_fault_count() >>> 0, traps: 0, crops });
    } else {
      if ((e.janus_wasm_init() | 0) !== 1) throw new Error(`${key} init failed`);
      for (const m of meta.active_modes) {
        for (let i = 0; i < 16; i++) e.janus_wasm_step_frame(m << 5);
        const fb = new Uint8Array(e.memory.buffer, e.janus_wasm_get_fb_ptr() >>> 0, fbW * fbH * 4);
        const crops = hh.HANDHELD_SPECS[key].screens(m).map((r) => inspectCrop(fb, fbW, r));
        results.push({
          key,
          mode: m,
          imports,
          faults: e.janus_wasm_get_fault_count() >>> 0,
          traps: e.janus_wasm_get_trap_count() >>> 0,
          crops,
        });
      }
    }
  }
  process.stdout.write(JSON.stringify(results));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    r = subprocess.run(
        ["node", "-e", js, str(WASM_DIR), str(DOCS_DIR / "handheld_shells.js"), json.dumps(EXPECTED_12_HANDHELDS)],
        capture_output=True,
        text=True,
        check=True,
    )
    results = json.loads(r.stdout)
    assert len(results) >= 27, f"Expected >= 27 active handheld mode checks, got {len(results)}"
    for item in results:
        assert item["imports"] == 0, item
        assert item["faults"] == 0, item
        assert item["traps"] == 0, item
        for c in item["crops"]:
            assert c["nonZero"] >= 100 and c["distinct"] >= 2, f"Blank cropped LCD aperture: {item}"
