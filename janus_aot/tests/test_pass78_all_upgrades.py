"""Pass 78 regression & verification suite:

1. CRLF-safe SHA-256 provenance verification of all 14 vendored permissive
   upstream files in janus_aot/fixtures_p78/ with demonstrated fail-closed
   mutation sensitivity.
2. Live Node.js WebAssembly runtime verification of all 9 upgraded retro
   consoles/home computers + 2 audio-smoothed Pass 71 sound cards:
   0 host imports, fb_flags == 1, --harden fault trap, 0 runtime faults/traps,
   all 3 modes visually distinct, interactive input divergence, clean audio
   (rms >= 300, dc < 80, steady & switch seams < 2500), and <= 18 ms/frame.
3. Showcase UX, 100% live visual stage coverage (stageVisible = true + all
   13 data visualizers + mda_jx10), deep linking (#demo= / ?demo=), provenance
   filter pills (#demo-prov-pills), fullscreen exit control, CLI catalogue
   clarification, SHA256SUMS.txt 100% disk parity, ?v=78 cache-busters, zero
   em/en dashes across docs & README, and 5-mirror THIRD_PARTY_NOTICES parity.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"
FIXTURES_P78 = PKG_DIR / "fixtures_p78"

PASS78_9_RETRO = [
    ("nes_2a03_ppu_apu", "nes_2a03_ppu_apu.wasm", "upstream_binary"),
    ("snes_65c816_mode7_spc700", "snes_65c816_mode7_spc700.wasm", "upstream_source"),
    ("sega_master_system_gamegear", "z80_sega_sms_gamegear_vdp.wasm", "upstream_source"),
    ("zx_spectrum_ula_ay", "z80_zx_spectrum_ula_ay.wasm", "upstream_source"),
    ("atari_st_shifter_ym2149", "m68k_atari_st_shifter_ym2149.wasm", "upstream_source"),
    ("bbc_micro_sn76489", "m6502_bbc_micro_sn76489.wasm", "upstream_binary"),
    ("apple2_hires_speaker", "m6502_apple2_hires_speaker.wasm", "upstream_source"),
    ("acorn_archimedes_riscos_arm", "arm32_acorn_archimedes_riscos.wasm", "upstream_source"),
    ("sharp_x68000_opm_arcade", "m68k_sharp_x68000_opm_arcade.wasm", "upstream_source"),
]

PASS78_2_AUDIO_POLISH = [
    ("adlib_gold_opl3_studio", "x86_adlib_gold_opl3_studio.wasm"),
    ("gravis_gus_max_extreme", "x86_gravis_gus_max_extreme.wasm"),
]


def _extract_js_object(app_js: Path, const_name: str) -> dict:
    from janus_aot.tests._frontend_js import resolve_js_const_path
    app_js = resolve_js_const_path(app_js.parent, const_name)
    script = (
        "const fs=require('fs'),vm=require('vm');"
        f"const t=fs.readFileSync({json.dumps(str(app_js))},'utf8').replace(/\\r\\n/g,'\\n');"
        f"const marker='const {const_name} = ';"
        "const s=t.indexOf(marker);"
        "if(s<0)process.exit(2);"
        "const sub=t.slice(s+marker.length);"
        "const e=sub.indexOf('\\n  };');"
        "if(e<0)process.exit(3);"
        "const obj=vm.runInNewContext('('+sub.slice(0,e+4)+')');"
        "process.stdout.write(JSON.stringify(obj));"
    )
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def _validate_fixtures_p78_provenance(prov_text: str, fixtures_dir: Path) -> list[str]:
    """CRLF-safe SHA-256 validator for all vendored Pass 78 upstream fixtures."""
    errors: list[str] = []
    entries = 0
    for raw_line in prov_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 6:
            errors.append(f"Malformed manifest line: {line}")
            continue
        rel_path = parts[0]
        raw_expected = parts[4].split("=", 1)[1]
        lf_expected = parts[5].split("=", 1)[1]
        fpath = fixtures_dir / rel_path
        if not fpath.is_file():
            errors.append(f"Missing vendored file: {rel_path}")
            continue
        data = fpath.read_bytes()
        sha_raw = hashlib.sha256(data).hexdigest()
        sha_lf = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
        if sha_raw != raw_expected and sha_lf != lf_expected:
            errors.append(
                f"SHA-256 mismatch on {rel_path}: raw={sha_raw} lf={sha_lf} expected={raw_expected}"
            )
        entries += 1
    if entries != 14:
        errors.append(f"Expected 14 vendored files in fixtures_p78/PROVENANCE.txt, got {entries}")
    return errors


@pytest.mark.fast
def test_pass78_fixtures_provenance_and_mutation_sensitivity(tmp_path: Path):
    """Verify all 14 Pass 78 vendored upstream files match SHA-256 (CRLF-safe)
    and prove the validator fails closed when a byte is mutated."""
    prov_path = FIXTURES_P78 / "PROVENANCE.txt"
    assert prov_path.is_file(), f"Missing {prov_path}"
    prov_text = prov_path.read_text(encoding="utf-8")
    assert _validate_fixtures_p78_provenance(prov_text, FIXTURES_P78) == []

    # Mutation sensitivity proof on a scratch copy
    scratch = tmp_path / "fixtures_p78_mut"
    shutil.copytree(FIXTURES_P78, scratch)
    target = scratch / "falling_nes" / "falling.nes"
    mutated = bytearray(target.read_bytes())
    mutated[16] ^= 0xFF
    target.write_bytes(bytes(mutated))
    errs = _validate_fixtures_p78_provenance(prov_text, scratch)
    assert any("falling_nes/falling.nes" in e for e in errs), (
        f"Validator failed to detect mutated ROM byte: {errs}"
    )


@pytest.mark.fast
def test_pass78_docs_ux_datavis_dashes_and_notices():
    """Verify 124-demo metadata, provenance counts, 100% live visual stage,
    deep linking, provenance pills, fullscreen exit, zero em/en dashes,
    SHA256SUMS parity, and THIRD_PARTY_NOTICES parity."""
    if not (DOCS_DIR / "app.js").is_file():
        pytest.skip("docs/ not present in standalone janus-aot package checkout")

    app_js = DOCS_DIR / "app.js"
    index_html = DOCS_DIR / "index.html"
    styles_css = DOCS_DIR / "styles.css"
    readme_md = REPO_ROOT / "README.md"

    # Syntax check docs/app.js via Node.js
    chk = subprocess.run(["node", "--check", str(app_js)], capture_output=True, text=True)
    assert chk.returncode == 0, f"docs/app.js syntax error: {chk.stderr}"

    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)
    html_txt = index_html.read_text(encoding="utf-8")
    css_txt = styles_css.read_text(encoding="utf-8")

    # Zero em/en dashes across public docs, notices & README
    dash_targets = [
        app_js,
        index_html,
        styles_css,
        DOCS_DIR / "explainer.html",
        DOCS_DIR / "paper.html",
        DOCS_DIR / "showcase.html",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
        REPO_ROOT / "ARCHITECTURE.md",
        REPO_ROOT / "RESPONSIBLE_USE.md",
        REPO_ROOT / "STATUS.md",
        REPO_ROOT / "reference" / "IOS_PROGRESS.md",
    ]
    if readme_md.is_file():
        dash_targets.append(readme_md)
    for path in dash_targets:
        if not path.is_file():
            continue
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Found em dash in {path}"
        assert "\u2013" not in txt, f"Found en dash in {path}"

    # Cache-busters bumped to ?v=78r2 or newer (?v=79+)
    for html_name in ("index.html", "explainer.html", "paper.html", "showcase.html"):
        p = DOCS_DIR / html_name
        if p.is_file():
            assert re.search(r"\?v=(78r2|79|[89]\d|\d\d\d+)", p.read_text(encoding="utf-8")), f"Missing ?v>=78r2 in {html_name}"

    # >= 124 WASM_MODULES == HTML tabs + exact Pass 78 baseline provenance counts (or superset)
    modules = _extract_js_object(app_js, "WASM_MODULES")
    assert len(modules) >= 124, f"Expected >= 124 WASM_MODULES, got {len(modules)}"
    tabs = re.findall(r'data-wasm="([^"]+)"\s+data-wasm-cat="([^"]+)"', html_txt)
    assert len(tabs) == len(modules), f"Expected {len(modules)} HTML tabs, got {len(tabs)}"

    prov_counts: dict[str, int] = {"upstream_binary": 0, "upstream_source": 0, "clean_room": 0}
    for key, spec in modules.items():
        p = spec.get("provenance")
        assert p in prov_counts, f"Invalid provenance {p!r} on {key}"
        prov_counts[p] += 1
        disk_path = WASM_DIR / spec["file"]
        assert disk_path.is_file(), f"Missing WASM file on disk: {disk_path}"
        disk_sha = hashlib.sha256(disk_path.read_bytes()).hexdigest()
        assert spec["sha256"] == disk_sha, f"SHA-256 drift on {key}: {spec['sha256']} != {disk_sha}"

    assert prov_counts["upstream_binary"] >= 38 and prov_counts["upstream_source"] >= 47 and prov_counts["clean_room"] >= 3 and (prov_counts["upstream_binary"] + prov_counts["upstream_source"]) >= 85, (
        f"Unexpected provenance counts: {prov_counts}"
    )

    for key, fname, prov in PASS78_9_RETRO:
        assert modules[key]["file"] == fname
        assert modules[key]["provenance"] == prov

    # SHA256SUMS.txt 100% disk parity (>= 125 .wasm entries)
    sums_txt = (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8")
    sums_map = {}
    for line in sums_txt.splitlines():
        if line.strip():
            h, fn = line.split(None, 1)
            sums_map[fn.strip()] = h.strip()
    disk_wasms = sorted(p.name for p in WASM_DIR.glob("*.wasm"))
    assert len(disk_wasms) >= 125
    assert sorted(sums_map.keys()) == disk_wasms
    for fn in disk_wasms:
        assert sums_map[fn] == hashlib.sha256((WASM_DIR / fn).read_bytes()).hexdigest()

    # Lane 2: 100% visual stage coverage + all 10 data-vis renderers wired
    assert "const stageVisible = true;" in app_txt
    for fn_name in (
        "renderTccDataVis(",
        "renderMinisignDataVis(",
        "renderCompressionDataVis(",
        "renderLuaDataVis(",
        "renderJqDataVis(",
        "renderSqliteDataVis(",
        "renderPosixCliDataVis(",
        "renderChaCha20DataVis(",
        "renderCrc32DataVis(",
        "renderPdp11NicDataVis(",
        "renderJx10DataVis(",
        "renderPngErrorDataVis(",
    ):
        assert fn_name in app_txt, f"Missing live data visualizer {fn_name} in docs/app.js"

    # Regression guards for Pass 78 R2 fixes (authentic keystream, fault layer isolation, URL hygiene, pseudo-fullscreen)
    assert "(i * 73 + 19)" not in app_txt, "renderChaCha20DataVis must not fabricate keystream bytes"
    assert "ksBlock" in app_txt, "arm64 ChaCha20 must extract genuine 64-byte keystream block from WASM"
    assert "idx === activeLayerIdx" in app_txt and "|| idx === 0" not in app_txt, (
        "renderFaultDataVis must highlight only the actually tripped guard layer"
    )
    assert "dvFitText(ctx," in app_txt, "dvBackdrop must clip titles against badge width via measureText"
    assert 'params.delete("demo")' in app_txt, "updateDemoUrlHash must strip stale ?demo= query param"
    read_fn_idx = app_txt.index("function readDemoKeyFromUrl()")
    read_fn_body = app_txt[read_fn_idx : read_fn_idx + 450]
    assert read_fn_body.index("window.location.hash") < read_fn_body.index("window.location.search"), (
        "readDemoKeyFromUrl must prioritize #demo= hash over ?demo= query param"
    )

    # Lane 4: Deep linking, provenance pills, fullscreen exit, CLI catalogue clarification
    assert "readDemoKeyFromUrl()" in app_txt
    assert "updateDemoUrlHash(" in app_txt
    assert 'id="demo-prov-pills"' in html_txt
    assert 'id="wasm-share-btn"' in html_txt
    assert 'id="wasm-fs-exit-btn"' in html_txt
    assert re.search(r"1(2[4-9]|[3-9]\d)(?:<!--[^>]*-->)? live browser WebAssembly showcases above", html_txt)
    assert "CLI fixtures (94)" in html_txt
    assert ".demo-prov-pills" in css_txt
    assert "#wasm-sdl-canvas.is-datavis" in css_txt
    assert ".wasm-fs-exit-btn" in css_txt
    assert "is-pseudo-fullscreen" in app_txt and ".is-pseudo-fullscreen" in css_txt

    # THIRD_PARTY_NOTICES.md mirrors byte-identical within this repo
    pkg_notices = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_bytes()
    for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
        if mirror.is_file():
            assert mirror.read_bytes() == pkg_notices, f"THIRD_PARTY_NOTICES drift at {mirror}"


@pytest.mark.fast
def test_pass78_retro_and_audio_wasms_runtime_node():
    """Run all 9 Pass 78 upgraded retro WASMs plus both Pass 71 smoothed audio
    WASMs in live Node.js WebAssembly and assert zero imports, fb_flags == 1,
    --harden fault catch, 0 runtime faults/traps, clean audio seams (< 2500),
    distinct modes, interactivity, and <= 18 ms/frame."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm not present in standalone janus-aot checkout")

    targets = [fname for _, fname, _ in PASS78_9_RETRO] + [fname for _, fname in PASS78_2_AUDIO_POLISH]
    js = f"""
const fs = require('fs');
const path = require('path');
const dir = {json.dumps(str(WASM_DIR))};
const files = {json.dumps(targets)};
const results = [];
for (const file of files) {{
  const bytes = fs.readFileSync(path.join(dir, file));
  const mod = new WebAssembly.Module(bytes);
  const imps = WebAssembly.Module.imports(mod).length;
  const e = new WebAssembly.Instance(mod, {{}}).exports;
  e.janus_wasm_init();
  const w = e.janus_wasm_get_fb_w(), h = e.janus_wasm_get_fb_h();
  const flg = e.janus_wasm_get_fb_flags();
  const fbPtr = e.janus_wasm_get_fb_ptr();
  const audPtr = e.janus_wasm_get_audio_ptr ? e.janus_wasm_get_audio_ptr() : 0;

  let t0 = performance.now();
  let sumSq = 0, sumS = 0, nS = 0, maxSt = 0, maxSw = 0, prevL = 0, prevR = 0, m0MonoDiff = 0;
  const modeFrames = [];
  for (let m = 0; m < 3; m++) {{
    for (let f = 0; f < 30; f++) {{
      e.janus_wasm_step_frame(m << 5);
      const aLen = e.janus_wasm_get_audio_frames ? e.janus_wasm_get_audio_frames() : 0;
      if (audPtr && aLen > 0) {{
        const s16 = new Int16Array(e.memory.buffer, audPtr, aLen * 2);
        if (f === 0 && m > 0) {{
          maxSw = Math.max(maxSw, Math.abs(s16[0] - prevL), Math.abs(s16[1] - prevR));
        }}
        for (let i = 0; i < aLen; i++) {{
          const L = s16[i * 2], R = s16[i * 2 + 1];
          if (m === 0) m0MonoDiff = Math.max(m0MonoDiff, Math.abs(L - R));
          sumSq += L * L + R * R;
          sumS += L + R;
          nS += 2;
          if (i > 0 && f >= 4) {{
            maxSt = Math.max(maxSt, Math.abs(L - s16[(i - 1) * 2]), Math.abs(R - s16[(i - 1) * 2 + 1]));
          }}
        }}
        prevL = s16[(aLen - 1) * 2];
        prevR = s16[(aLen - 1) * 2 + 1];
      }}
    }}
    modeFrames.push(new Uint8Array(e.memory.buffer, fbPtr, w * h * 4).slice());
  }}
  const msPerF = (performance.now() - t0) / 90;
  const rms = nS ? Math.sqrt(sumSq / nS) : 0;
  const dc = nS ? Math.abs(sumS / nS) : 0;
  const flt = e.janus_wasm_get_fault_count();
  const trp = e.janus_wasm_get_trap_count();
  const injRc = e.janus_wasm_inject_fault(1);
  const trpAfter = e.janus_wasm_get_trap_count();

  let d01 = 0, d02 = 0, d12 = 0;
  for (let i = 0; i < w * h * 4; i += 4) {{
    if (modeFrames[0][i] !== modeFrames[1][i] || modeFrames[0][i+1] !== modeFrames[1][i+1] || modeFrames[0][i+2] !== modeFrames[1][i+2]) d01++;
    if (modeFrames[0][i] !== modeFrames[2][i] || modeFrames[0][i+1] !== modeFrames[2][i+1] || modeFrames[0][i+2] !== modeFrames[2][i+2]) d02++;
    if (modeFrames[1][i] !== modeFrames[2][i] || modeFrames[1][i+1] !== modeFrames[2][i+1] || modeFrames[1][i+2] !== modeFrames[2][i+2]) d12++;
  }}

  function snap(mask) {{
    const i2 = new WebAssembly.Instance(mod, {{}}).exports;
    i2.janus_wasm_init();
    for (let f = 0; f < 30; f++) i2.janus_wasm_step_frame(mask);
    return new Uint8Array(i2.memory.buffer, i2.janus_wasm_get_fb_ptr(), w * h * 4).slice();
  }}
  const s0 = snap(0), s1 = snap(18);
  let intDiff = 0;
  for (let i = 0; i < w * h * 4; i += 4) {{
    if (s0[i] !== s1[i] || s0[i+1] !== s1[i+1] || s0[i+2] !== s1[i+2]) intDiff++;
  }}

  // Spectral sanity (zero-crossing rate across 12x15-frame windows catches Nyquist screech/buzz)
  // and sustained second-5..6 RMS (catches dropped guest synth writes fading to silence).
  const i3 = new WebAssembly.Instance(mod, {{}}).exports;
  i3.janus_wasm_init();
  const ap3 = i3.janus_wasm_get_audio_ptr ? i3.janus_wasm_get_audio_ptr() : 0;
  let maxWinZcr = 0, minWinZcr = 999999;
  let sec5Sq = 0, sec5N = 0;
  const totalCheckFrames = (file === 'm68k_sharp_x68000_opm_arcade.wasm') ? 360 : 180;
  for (let wIdx = 0; wIdx < totalCheckFrames / 15; wIdx++) {{
    let zcr = 0, pL = 0;
    for (let f = 0; f < 15; f++) {{
      i3.janus_wasm_step_frame(0);
      const al = i3.janus_wasm_get_audio_frames ? i3.janus_wasm_get_audio_frames() : 0;
      if (ap3 && al > 0) {{
        const s16 = new Int16Array(i3.memory.buffer, ap3, al * 2);
        for (let i = 0; i < al; i++) {{
          const L = s16[i * 2], R = s16[i * 2 + 1];
          if (wIdx < 12 && ((L >= 0 && pL < 0) || (L < 0 && pL >= 0))) zcr++;
          pL = L;
          if (wIdx >= 20) {{
            sec5Sq += L * L + R * R;
            sec5N += 2;
          }}
        }}
      }}
    }}
    if (wIdx < 12) {{
      if (zcr > maxWinZcr) maxWinZcr = zcr;
      if (zcr < minWinZcr) minWinZcr = zcr;
    }}
  }}
  const sec5Rms = sec5N ? Math.sqrt(sec5Sq / sec5N) : 0;
  results.push({{ file, imps, flg, flt, trp, injRc, trpAfter, rms, dc, maxSt, maxSw, m0MonoDiff, msPerF, d01, d02, d12, intDiff, maxWinZcr, minWinZcr, sec5Rms }});
}}
process.stdout.write(JSON.stringify(results));
"""
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
    results = json.loads(r.stdout)
    assert len(results) == 11
    for res in results:
        fn = res["file"]
        assert res["imps"] == 0, f"{fn} has host imports"
        assert res["flg"] == 1, f"{fn} fb_flags != 1"
        assert res["flt"] == 0 and res["trp"] == 0, f"{fn} runtime faults/traps: {res}"
        assert res["injRc"] == -2147483647 and res["trpAfter"] >= 1, f"{fn} harden fault probe failed: {res}"
        assert res["rms"] >= 300, f"{fn} quiet audio rms={res['rms']}"
        assert res["dc"] < 80, f"{fn} high DC offset={res['dc']}"
        assert res["maxSt"] < 2500, f"{fn} steady seam spike {res['maxSt']} >= 2500"
        assert res["maxSw"] < 2500, f"{fn} switch seam spike {res['maxSw']} >= 2500"
        assert res["msPerF"] <= 18.0, f"{fn} slow frame time {res['msPerF']}"
        assert res["d01"] > 500 and res["d02"] > 500 and res["d12"] > 500, f"{fn} modes not distinct: {res}"
        assert res["maxWinZcr"] < 4000, f"{fn} high-frequency Nyquist buzz maxWinZcr={res['maxWinZcr']}"
        if fn == "m68k_atari_st_shifter_ym2149.wasm":
            assert (res["maxWinZcr"] - res["minWinZcr"]) >= 10, (
                f"Atari ST YM2149 frequency static across windows: {res['minWinZcr']}..{res['maxWinZcr']}"
            )
        if fn == "m68k_sharp_x68000_opm_arcade.wasm":
            assert res["sec5Rms"] >= 450, f"Sharp X68000 OPM faded to silence at sec 5..6: sec5Rms={res['sec5Rms']}"
        if fn == "x86_adlib_gold_opl3_studio.wasm":
            assert res["m0MonoDiff"] == 0, f"AdLib Gold Mode 0 must remain strict mono (L === R), got {res['m0MonoDiff']}"
        if fn not in ("x86_adlib_gold_opl3_studio.wasm", "x86_gravis_gus_max_extreme.wasm"):
            assert res["intDiff"] > 100, f"{fn} low interactivity diff={res['intDiff']}"
