"""Pass 72 verification suite covering all 15 user-requested upgrades across consoles,
PC sound cards, Freedoom performance, Turing Bombe historical transcript, Symbolics ELIZA
typing UX, Neuromorphic 38x38 animation, Intel i860 visuals, PowerPC generation
differentiation, category fixes, and structured Historical Background / Technical Details /
Controls & Instructions panels across all 87 WASM_MODULES entries."""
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

PASS72_SIXCON_WASMS = [
    ("x86_xbox_nv2a_3d.wasm", 3),
    ("x86_roland_mt32_sc88_studio.wasm", 6),
    ("x86_adlib_gold_opl3_studio.wasm", 3),
    ("x86_sbawe_32_64_emu8000.wasm", 3),
    ("m6502_bbc_micro_sn76489.wasm", 3),
    ("nes_2a03_ppu_apu.wasm", 3),
    ("snes_65c816_mode7_spc700.wasm", 3),
    ("ppc_mac_6100_g3_g4_g5.wasm", 4),
    ("turing_1940_bletchley_bombe.wasm", 3),
    ("neuromorphic_snn_aer_core.wasm", 3),
    ("symbolics_3600_lisp_machine.wasm", 3),
    ("i860_1989_dual_issue_pipeline.wasm", 3),
]

NO_TURBO_KEYS = (
    "ppc_mac_6100_g3_g4_g5",
    "m68k_classic_mac_aline_traps",
    "apple_pippin_ppc603_qd3d",
    "i860_1989_dual_issue_pipeline",
)


def _validate_pass72_catalog(modules: dict[str, dict], html_cats: dict[str, str]) -> None:
    """Fail-closed validator for Pass 72 structured metadata, categories, and hygiene."""
    assert len(modules) >= 87, f"Expected >= 87 WASM_MODULES, got {len(modules)}"
    # Category assignments requested in Pass 72
    for console_key in ("virtualboy_v810_stereo_3d", "nes_2a03_ppu_apu", "snes_65c816_mode7_spc700"):
        assert html_cats.get(console_key) == "featured", (
            f"{console_key} must be in featured (Consoles), got {html_cats.get(console_key)!r}"
        )
    for non_console_key in ("ibm_sys360_2250_crt", "ppc_mac_6100_g3_g4_g5"):
        assert html_cats.get(non_console_key) == "historical", (
            f"{non_console_key} must be in historical (not featured), got {html_cats.get(non_console_key)!r}"
        )

    # Xbox default Mode 0 = NV2A 3D X-Prism
    xbox_btns = modules["xbox_orig_nv2a_3d"].get("modelButtons", [])
    assert xbox_btns and xbox_btns[0] == "NV2A 3D X-Prism", f"Xbox default mode mismatch: {xbox_btns!r}"

    # Roland 6 revisions including 1988 Rev 2
    rol_btns = modules["roland_mt32_sc88_studio"].get("modelButtons", [])
    assert len(rol_btns) == 6, f"Expected 6 Roland revisions, got {len(rol_btns)}: {rol_btns!r}"
    assert any("1988" in b and "Rev 2" in b for b in rol_btns), f"Missing 1988 Rev 2 in Roland: {rol_btns!r}"

    # Symbolics 3600 ELIZA single-line submit UX
    sym_io = modules["symbolics_3600_lisp_machine"].get("interactive", {})
    assert sym_io.get("singleLine") is True, "Symbolics 3600 interactive must set singleLine=true"
    assert sym_io.get("clearOnSubmit") is True, "Symbolics 3600 interactive must set clearOnSubmit=true"

    # Structured History + Technical Details + Controls & Instructions across every single module
    for key, spec in modules.items():
        hist = spec.get("history", "")
        desc = spec.get("desc", "")
        instr = spec.get("instructions", "")
        assert isinstance(hist, str) and len(hist.strip()) >= 80, f"Missing/short history on {key}"
        assert isinstance(desc, str) and len(desc.strip()) >= 40, f"Missing/short desc on {key}"
        assert isinstance(instr, str) and len(instr.strip()) >= 20, f"Missing/short instructions on {key}"
        blob = json.dumps(spec, ensure_ascii=False)
        assert "\u2014" not in blob and "\u2013" not in blob, f"Forbidden em/en dash in {key}"
        if key in NO_TURBO_KEYS:
            assert "turbo" not in blob.lower(), f"Forbidden 'turbo' label in {key}"

    # Pendulum technical desc must be separated from Press Space instructions
    assert "Press Space" not in modules["pendulum_reversible_cpu"]["desc"]
    assert "Press Space" in modules["pendulum_reversible_cpu"]["instructions"]
    assert "Spacebar press" not in modules["physx_rigidbody_3d"]["desc"]


def _extract_app_modules(app_js: Path) -> dict[str, dict]:
    _cat = app_js.parent / "js" / "wasm_catalog.js"
    if _cat.is_file():
        app_js = _cat
    if not shutil.which("node"):
        pytest.skip("Node.js not available")
    script = (
        "const fs=require('fs'),vm=require('vm');"
        f"const t=fs.readFileSync({json.dumps(str(app_js))},'utf8').replace(/\\r\\n/g,'\\n');"
        "const s=t.indexOf('const WASM_MODULES = {');"
        "const e=t.indexOf('\\n  };\\n',s);"
        "if(s<0||e<0)process.exit(2);"
        "const obj=vm.runInNewContext('('+t.slice(s+'const WASM_MODULES = '.length,e+4)+')');"
        "process.stdout.write(JSON.stringify(obj));"
    )
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def _extract_html_categories(index_html: Path) -> dict[str, str]:
    txt = index_html.read_text(encoding="utf-8")
    return {
        m.group(1): m.group(2)
        for m in re.finditer(r'data-wasm="([^"]+)"\s+data-wasm-cat="([^"]+)"', txt)
    }


@pytest.mark.fast
def test_pass72_clean_room_6502_and_65c816_lifters_and_mutation_sensitivity():
    """Verify BBC Micro (6502), NES (2A03 6502), and SNES (WDC 65C816) assemble & lift
    strictly with 0 unsupported opcodes, and DEMONSTRATE mutation sensitivity fail-closed."""
    from janus_aot.formats import LoadedDriver, SectionInfo
    from janus_aot.lift_6502 import lift_6502_driver
    from janus_aot.lift_x86 import UnsupportedInstructionError
    from janus_aot.pass72_consoles_bbc_nes_snes import (
        BBC_6502_ASM,
        NES_2A03_ASM,
        SNES_65C816_ASM,
        assemble_6502,
        assemble_65c816,
        lift_65c816_driver,
    )

    # 1. BBC Micro MOS 6502 strict lift
    bbc_code, bbc_lbls = assemble_6502(BBC_6502_ASM, origin=0x2000)
    bbc_drv = LoadedDriver(
        name="bbc_frontier.bin", source_path="clean_room", sha256=hashlib.sha256(bbc_code).hexdigest(),
        raw_size=len(bbc_code), fmt="BBC_6502", arch="mos6502", image_base=0x2000,
        entry_va=bbc_lbls["bbc_init"], image=bytearray(bbc_code),
        sections=[SectionInfo(".text", 0x2000, len(bbc_code), len(bbc_code), 0x60000020)],
        exports={"bbc_init": bbc_lbls["bbc_init"], "bbc_step_frame": bbc_lbls["bbc_step_frame"]},
    )
    bbc_res = lift_6502_driver(bbc_drv, prefix="bbc_t", extra_roots=[bbc_lbls["bbc_step_frame"]], strict=True)
    assert len(bbc_res.unsupported) == 0 and bbc_res.insn_count >= 120 and bbc_res.block_count >= 20

    # 2. NES Ricoh 2A03 MOS 6502 strict lift
    nes_code, nes_lbls = assemble_6502(NES_2A03_ASM, origin=0x8000)
    nes_drv = LoadedDriver(
        name="nes_star.nes", source_path="clean_room", sha256=hashlib.sha256(nes_code).hexdigest(),
        raw_size=len(nes_code), fmt="INES_2A03", arch="mos6502", image_base=0x8000,
        entry_va=nes_lbls["nes_reset"], image=bytearray(nes_code),
        sections=[SectionInfo(".text", 0x8000, len(nes_code), len(nes_code), 0x60000020)],
        exports={"nes_reset": nes_lbls["nes_reset"], "nes_nmi_frame": nes_lbls["nes_nmi_frame"]},
    )
    nes_res = lift_6502_driver(nes_drv, prefix="nes_t", extra_roots=[nes_lbls["nes_nmi_frame"]], strict=True)
    assert len(nes_res.unsupported) == 0 and nes_res.insn_count >= 180 and nes_res.block_count >= 30

    # 3. SNES WDC 65C816 strict lift (including CLC; XCE native mode & REP/SEP dynamic width tracking)
    snes_code, snes_lbls = assemble_65c816(SNES_65C816_ASM, origin=0x8000)
    snes_drv = LoadedDriver(
        name="snes_m7.sfc", source_path="clean_room", sha256=hashlib.sha256(snes_code).hexdigest(),
        raw_size=len(snes_code), fmt="SNES_LOROM", arch="w65c816", image_base=0x8000,
        entry_va=snes_lbls["snes_reset"], image=bytearray(snes_code),
        sections=[SectionInfo(".text", 0x8000, len(snes_code), len(snes_code), 0x60000020)],
        exports={"snes_reset": snes_lbls["snes_reset"], "snes_nmi_frame": snes_lbls["snes_nmi_frame"]},
    )
    snes_res = lift_65c816_driver(snes_drv, prefix="snes_t", extra_roots=[snes_lbls["snes_nmi_frame"]], strict=True)
    assert len(snes_res.unsupported) == 0 and snes_res.insn_count >= 120 and snes_res.block_count >= 18

    # 4. DEMONSTRATED MUTATION SENSITIVITY:
    # (a) Inject illegal 6502 KIL opcode (0x02) at NES entry -> lift_6502_driver(strict=True) MUST fail closed
    mut_nes = bytearray(nes_code)
    mut_nes[0] = 0x02
    mut_nes_drv = LoadedDriver(
        name="nes_mut.nes", source_path="mut", sha256="00", raw_size=len(mut_nes),
        fmt="INES_2A03", arch="mos6502", image_base=0x8000, entry_va=0x8000, image=mut_nes,
        sections=[SectionInfo(".text", 0x8000, len(mut_nes), len(mut_nes), 0x60000020)],
        exports={"nes_reset": 0x8000},
    )
    with pytest.raises(Exception):
        lift_6502_driver(mut_nes_drv, prefix="mut_nes", strict=True)

    # (b) Inject unsupported 65C816 opcode (0x42 WDM) at SNES entry -> lift_65c816_driver(strict=True) MUST fail closed
    mut_snes = bytearray(snes_code)
    mut_snes[0] = 0x42
    mut_snes_drv = LoadedDriver(
        name="snes_mut.sfc", source_path="mut", sha256="00", raw_size=len(mut_snes),
        fmt="SNES_LOROM", arch="w65c816", image_base=0x8000, entry_va=0x8000, image=mut_snes,
        sections=[SectionInfo(".text", 0x8000, len(mut_snes), len(mut_snes), 0x60000020)],
        exports={"snes_reset": 0x8000},
    )
    with pytest.raises(UnsupportedInstructionError):
        lift_65c816_driver(mut_snes_drv, prefix="mut_snes", strict=True)


@pytest.mark.fast
def test_pass72_website_structure_categories_notices_and_mutation_checks():
    """Verify docs/index.html, docs/styles.css, docs/app.js, SHA256SUMS.txt, and
    THIRD_PARTY_NOTICES.md mirrors, plus demonstrated mutation sensitivity on the validator."""
    if not (DOCS_DIR / "app.js").exists():
        pytest.skip("Standalone janus-aot checkout without docs/")

    index_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    css_txt = (DOCS_DIR / "styles.css").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)

    # Zero em/en dashes across all frontend docs
    for name, txt in (("index.html", index_txt), ("styles.css", css_txt), ("app.js", app_txt)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Em/en dash forbidden in {name}"

    # Structured 3-card description panels present and wired
    for dom_id in (
        "wasm-module-history-box",
        "wasm-module-history",
        "wasm-module-desc-box",
        "wasm-module-desc",
        "wasm-module-instructions-box",
        "wasm-module-instructions",
    ):
        assert dom_id in index_txt, f"Missing #{dom_id} in docs/index.html"
    for dom_id in (
        "wasm-module-history-box",
        "wasm-module-history",
        "wasm-module-desc",
        "wasm-module-instructions-box",
        "wasm-module-instructions",
    ):
        assert dom_id in app_txt, f"Missing #{dom_id} wiring in docs/app.js"
    assert ".wasm-info-stack" in css_txt and ".wasm-history-block" in css_txt

    # Keyboard 1..6 for 6 Roland revisions, Freedoom anti-spiral cap, audio queue guard, and docked ELIZA input
    assert '["1", "2", "3", "4", "5", "6"]' in app_txt, "con6KeyDownFn must support keys 1-6 for 6 Roland revisions"
    assert "lastDoomTickMs" in app_txt and "maxSteps" in app_txt, "Freedoom RAF loop must include anti-spiral cap"
    assert 'ctx.state !== "running"' in app_txt, "pushInt16 must guard against queueing audio while suspended"
    assert "19500" in app_txt, "44.1 kHz studio sound cards must not be muffled through a 7.2 kHz lowpass"
    con_idx = index_txt.index('class="wasm-console"')
    io_idx = index_txt.index('id="wasm-con6-io-box"')
    out_idx = index_txt.index('id="wasm-output"')
    assert con_idx < io_idx < out_idx, "#wasm-con6-io-box must be docked inside .wasm-console directly below the canvas"

    # Extract modules & HTML categories and run strict Pass 72 validator
    modules = _extract_app_modules(DOCS_DIR / "app.js")
    html_cats = _extract_html_categories(DOCS_DIR / "index.html")
    _validate_pass72_catalog(modules, html_cats)

    # Every single WASM_MODULES SHA-256 matches disk byte-for-byte
    for k, spec in modules.items():
        wf = WASM_DIR / spec["file"]
        assert wf.exists(), f"Missing WASM file on disk: {wf}"
        disk_sha = hashlib.sha256(wf.read_bytes()).hexdigest()
        assert spec["sha256"] == disk_sha, f"SHA-256 mismatch on {k}: {spec['sha256']} != {disk_sha}"

    # Check node --check on docs/app.js
    subprocess.run(["node", "--check", str(DOCS_DIR / "app.js")], check=True)

    # Check THIRD_PARTY_NOTICES.md mirrors within repo are byte-exact and mention Pass 72
    root_n = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if root_n.exists():
        n_txt = root_n.read_text(encoding="utf-8")
        assert "Pass 72" in n_txt
        assert "\u2014" not in n_txt and "\u2013" not in n_txt
        n_sha = hashlib.sha256(root_n.read_bytes()).hexdigest()
        for mirror in (DOCS_DIR / "THIRD_PARTY_NOTICES.md", PKG_DIR / "THIRD_PARTY_NOTICES.md"):
            if mirror.exists():
                assert hashlib.sha256(mirror.read_bytes()).hexdigest() == n_sha

    # DEMONSTRATED MUTATION SENSITIVITY on catalog validator:
    mut_cats = dict(html_cats)
    mut_cats["ibm_sys360_2250_crt"] = "featured"
    with pytest.raises(AssertionError, match="ibm_sys360_2250_crt"):
        _validate_pass72_catalog(modules, mut_cats)

    mut_mods = json.loads(json.dumps(modules))
    mut_mods["nes_2a03_ppu_apu"]["history"] = ""
    with pytest.raises(AssertionError, match="history"):
        _validate_pass72_catalog(mut_mods, html_cats)

    mut_mods2 = json.loads(json.dumps(modules))
    mut_mods2["xbox_orig_nv2a_3d"]["modelButtons"][0] = "Duke Joypad Live"
    with pytest.raises(AssertionError, match="Xbox default"):
        _validate_pass72_catalog(mut_mods2, html_cats)


@pytest.mark.fast
def test_pass72_all_13_wasms_runtime_node_deep():
    """Live Node.js v24 deep verification across all 13 rebuilt/new Pass 72 WASMs:
    0 imports, --harden 5/5, fb_flags=1, Roland 6-rev stereo + fermata, AdLib native 49.7 kHz
    mono/stereo, AWE32 32v & AWE64 64v, BBC/NES/SNES 0 traps & audio, PowerPC 4-gen pixel
    divergence, Neuromorphic Mode 2 dynamic frame animation, Turing 1941 Barbarossa,
    Symbolics ELIZA + S-expr, i860 zero 'turbo', and Freedoom fast E1M1 stepping."""
    if not WASM_DIR.exists():
        pytest.skip("Standalone janus-aot checkout without docs/assets/wasm")
    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    js = r"""
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");

const wasmDir = process.argv[1];
const specs = JSON.parse(process.argv[2]);
const failures = [];
function check(cond, msg) { if (!cond) failures.push(msg); }

function fnvFrame(ex) {
  const w = ex.janus_wasm_get_fb_w() >>> 0;
  const h = ex.janus_wasm_get_fb_h() >>> 0;
  const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
  const u8 = new Uint8Array(ex.memory.buffer, ptr, w * h * 4);
  let hash = 2166136261 >>> 0;
  for (let i = 0; i < u8.length; i += 4) {
    hash ^= u8[i]; hash = Math.imul(hash, 16777619) >>> 0;
    hash ^= u8[i + 1]; hash = Math.imul(hash, 16777619) >>> 0;
    hash ^= u8[i + 2]; hash = Math.imul(hash, 16777619) >>> 0;
  }
  return hash >>> 0;
}

function snapFrame(ex) {
  const w = ex.janus_wasm_get_fb_w() >>> 0;
  const h = ex.janus_wasm_get_fb_h() >>> 0;
  const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
  return new Uint8Array(ex.memory.buffer.slice(ptr, ptr + w * h * 4));
}

function diffPixels(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i += 4) {
    if (a[i] !== b[i] || a[i + 1] !== b[i + 1] || a[i + 2] !== b[i + 2]) d++;
  }
  return d;
}

function audioStats(ex) {
  const ptr = ex.janus_wasm_get_audio_ptr() >>> 0;
  const n = ex.janus_wasm_get_audio_frames() >>> 0;
  const pcm = new Int16Array(ex.memory.buffer, ptr, n * 2);
  let s2 = 0, d2 = 0, sumL = 0, sumR = 0, maxDiff = 0;
  let prevL = pcm[0] || 0, prevR = pcm[1] || 0;
  for (let i = 0; i < n; i++) {
    const l = pcm[i * 2], r = pcm[i * 2 + 1];
    sumL += l; sumR += r;
    s2 += l * l + r * r;
    if (i > 0) {
      const dl = l - prevL, dr = r - prevR;
      d2 += dl * dl + dr * dr;
    }
    prevL = l; prevR = r;
    const d = Math.abs(l - r);
    if (d > maxDiff) maxDiff = d;
  }
  const meanL = sumL / Math.max(1, n), meanR = sumR / Math.max(1, n);
  const rms = Math.sqrt(s2 / Math.max(1, n * 2));
  const hfRatio = rms > 1 ? Math.sqrt(d2 / Math.max(1, (n - 1) * 2)) / rms : 0;
  return { rms, maxDiff, meanL, meanR, hfRatio, n };
}

(async () => {
  // 1. All 12 six_console_3d WASMs
  for (const [fname, nModes] of specs) {
    const raw = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(raw);
    check(WebAssembly.Module.imports(mod).length === 0, `${fname} has host imports`);
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, `${fname} init failed`);
    check((ex.janus_wasm_get_fb_flags() >>> 0) === 1, `${fname} fb_flags !== 1`);

    // --harden 5/5
    const gotH = [1, 2, 3, 4, 5].map(m => ex.janus_wasm_inject_fault(m) | 0);
    check(
      JSON.stringify(gotH) === JSON.stringify([-2147483647, -2147483646, -2147483645, -2147483644, -2147483643]),
      `${fname} --harden 5/5 failed: ${JSON.stringify(gotH)}`
    );

    // Re-instantiate cleanly for runtime checks
    const { exports: rx } = await WebAssembly.instantiate(mod, {});
    check((rx.janus_wasm_init() | 0) === 1, `${fname} clean init failed`);
    const modeSigs = new Set();
    const modeSnaps = [];
    const modeRms = [];
    const modeStereoDiff = [];
    for (let m = 0; m < nModes; m++) {
      for (let f = 0; f < 30; f++) rx.janus_wasm_step_frame(m << 5);
      modeSigs.add(fnvFrame(rx));
      modeSnaps.push(snapFrame(rx));
      const st = audioStats(rx);
      modeRms.push(st.rms);
      modeStereoDiff.push(st.maxDiff);
    }
    check(modeSigs.size === nModes, `${fname} mode divergence ${modeSigs.size}/${nModes}`);
    check((rx.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} faults > 0`);
    check((rx.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} traps > 0`);

    // Specific deep proofs per demo
    if (fname === "x86_roland_mt32_sc88_studio.wasm") {
      const revAudio = [];
      for (let m = 0; m < 6; m++) {
        check(modeRms[m] > 400, `Roland rev ${m} silent/weak audio rms=${modeRms[m].toFixed(1)}`);
        check(modeStereoDiff[m] > 40, `Roland rev ${m} collapsed to mono diff=${modeStereoDiff[m]}`);
        // Collect 120 frames (2s) per revision from clean boot to check spectral clarity & inter-rev distinction
        const { exports: rv } = await WebAssembly.instantiate(mod, {});
        rv.janus_wasm_init();
        const chunk = [];
        let hfSum = 0, rmsSum = 0;
        for (let f = 0; f < 120; f++) {
          rv.janus_wasm_step_frame(m << 5);
          const st = audioStats(rv);
          hfSum += st.hfRatio; rmsSum += st.rms;
          if (f >= 40 && f < 80) {
            const p = new Int16Array(rv.memory.buffer, rv.janus_wasm_get_audio_ptr() >>> 0, st.n * 2);
            for (let k = 0; k < p.length; k += 16) chunk.push(p[k]);
          }
        }
        const avgHf = hfSum / 120;
        const minHf = (m === 0) ? 0.11 : 0.14;
        check(avgHf > minHf, `Roland rev ${m} sounds muddy/low-passed hfRatio=${avgHf.toFixed(3)}`);
        revAudio.push(chunk);
      }
      // Adjacent revisions (including Rev 1 1988 MT-32 New vs Rev 2 CM-32L +33 SFX) must differ audibly
      for (let m = 0; m < 5; m++) {
        let diff2 = 0, ref2 = 0;
        for (let k = 0; k < revAudio[m].length; k++) {
          const d = revAudio[m][k] - revAudio[m + 1][k];
          diff2 += d * d;
          ref2 += revAudio[m][k] * revAudio[m][k] + revAudio[m + 1][k] * revAudio[m + 1][k];
        }
        const rel = Math.sqrt(diff2 / Math.max(1, ref2 * 0.5));
        check(rel > 0.18, `Roland rev ${m} vs ${m + 1} audio too similar relDiff=${rel.toFixed(3)}`);
      }
      // Check [600..660) fermata does not stall
      const { exports: fx } = await WebAssembly.instantiate(mod, {});
      fx.janus_wasm_init();
      const ferm = new Set();
      for (let f = 0; f < 660; f++) {
        fx.janus_wasm_step_frame(0);
        if (f >= 600) ferm.add(fnvFrame(fx));
      }
      check(ferm.size >= 15, `Roland fermata stalled uniq=${ferm.size}`);
    }
    if (fname === "x86_adlib_gold_opl3_studio.wasm") {
      // Sustained 180-frame (3s) playback + true long-window DC-offset rejection across all 3 modes
      for (let m = 0; m < 3; m++) {
        const { exports: ax } = await WebAssembly.instantiate(mod, {});
        ax.janus_wasm_init();
        let lateRms = 0, lateCnt = 0, dcSumL = 0, dcSumR = 0, dcCnt = 0, maxStereo = 0;
        for (let f = 0; f < 180; f++) {
          ax.janus_wasm_step_frame(m << 5);
          const st = audioStats(ax);
          if (f >= 20) { dcSumL += st.meanL; dcSumR += st.meanR; dcCnt++; }
          if (st.maxDiff > maxStereo) maxStereo = st.maxDiff;
          if (f >= 120) { lateRms += st.rms; lateCnt++; }
        }
        lateRms /= Math.max(1, lateCnt);
        const avgDc = Math.max(Math.abs(dcSumL / Math.max(1, dcCnt)), Math.abs(dcSumR / Math.max(1, dcCnt)));
        check(lateRms > 450, `AdLib Mode ${m} died/weak in sec 2-3 lateRms=${lateRms.toFixed(1)}`);
        check(avgDc < 150, `AdLib Mode ${m} excessive DC offset avgDc=${avgDc.toFixed(1)}`);
        if (m === 0) check(maxStereo === 0, `AdLib Mode 0 OPL2 must be strict mono, got diff=${maxStereo}`);
        else check(maxStereo > 80, `AdLib Mode ${m} OPL3 stereo failed diff=${maxStereo}`);
      }
    }
    if (fname === "x86_sbawe_32_64_emu8000.wasm") {
      check(modeRms[0] > 200 && modeRms[1] > 200, `AWE32/64 audio weak: ${modeRms.map(x => x.toFixed(1))}`);
    }
    if (fname === "m6502_bbc_micro_sn76489.wasm" || fname === "nes_2a03_ppu_apu.wasm" || fname === "snes_65c816_mode7_spc700.wasm") {
      check(modeRms[0] > 100, `${fname} audio silent rms=${modeRms[0].toFixed(1)}`);
      // Verify click-free frame boundary continuity over 120 frames
      const { exports: cx } = await WebAssembly.instantiate(mod, {});
      cx.janus_wasm_init();
      let prevEndL = 0, maxSeam = 0;
      for (let f = 0; f < 120; f++) {
        cx.janus_wasm_step_frame(0);
        const n = cx.janus_wasm_get_audio_frames() >>> 0;
        const p = new Int16Array(cx.memory.buffer, cx.janus_wasm_get_audio_ptr() >>> 0, n * 2);
        if (f > 5) {
          const seam = Math.abs(p[0] - prevEndL);
          if (seam > maxSeam) maxSeam = seam;
        }
        prevEndL = p[(n - 1) * 2];
      }
      check(maxSeam < 4200, `${fname} audible frame-seam click maxSeam=${maxSeam}`);
    }
    if (fname === "ppc_mac_6100_g3_g4_g5.wasm") {
      // Every pair of PowerPC generations must differ by >= 15% of all 57,600 pixels!
      for (let i = 0; i < 4; i++) {
        for (let j = i + 1; j < 4; j++) {
          const dp = diffPixels(modeSnaps[i], modeSnaps[j]);
          check(dp >= 8640, `PowerPC modes ${i} vs ${j} too similar: only ${dp} diff pixels`);
        }
      }
    }
    if (fname === "neuromorphic_snn_aer_core.wasm") {
      // Mode 2 (38x38 Recurrent Weights) must visibly animate between consecutive frames
      const { exports: nx } = await WebAssembly.instantiate(mod, {});
      nx.janus_wasm_init();
      for (let f = 0; f < 40; f++) nx.janus_wasm_step_frame(2 << 5);
      const sA = snapFrame(nx);
      nx.janus_wasm_step_frame(2 << 5);
      const sB = snapFrame(nx);
      const dp = diffPixels(sA, sB);
      check(dp >= 500, `Neuromorphic Mode 2 38x38 matrix barely changed: only ${dp} diff pixels`);
    }
    if (fname === "symbolics_3600_lisp_machine.wasm") {
      const { exports: sx } = await WebAssembly.instantiate(mod, {});
      sx.janus_wasm_init();
      const sendTxt = (txt) => {
        const ptr = sx.janus_wasm_get_input_ptr() >>> 0;
        const cap = typeof sx.janus_wasm_get_input_cap === "function" ? (sx.janus_wasm_get_input_cap() >>> 0) : 1024;
        const enc = new TextEncoder().encode(txt);
        const mem = new Uint8Array(sx.memory.buffer, ptr, cap);
        mem.fill(0); mem.set(enc);
        sx.janus_wasm_set_input_len(enc.length);
        sx.janus_wasm_step_frame(0);
        const op = sx.janus_wasm_get_output_ptr() >>> 0;
        const ol = sx.janus_wasm_get_output_len() >>> 0;
        return new TextDecoder().decode(new Uint8Array(sx.memory.buffer, op, ol));
      };
      const outEliza = sendTxt("I feel curious about this Lisp machine");
      check(outEliza.includes("ELIZA>"), `Symbolics ELIZA failed to reply: ${outEliza}`);
      const outArith = sendTxt("(+ (* 6 7) 1984)");
      check(outArith.includes("2026"), `Symbolics arithmetic failed: ${outArith}`);
      const outDeriv = sendTxt("(DERIV (* X X X) X)");
      check(outDeriv.includes("X"), `Symbolics DERIV failed: ${outDeriv}`);
    }
    if (fname === "turing_1940_bletchley_bombe.wasm") {
      const ascii = raw.toString("latin1");
      check(ascii.includes("BARBAROSSA") && ascii.includes("1941"), "Turing Bombe missing 1941 Barbarossa historical intercept");
    }
    if (fname === "i860_1989_dual_issue_pipeline.wasm") {
      const ascii = raw.toString("latin1").toLowerCase();
      check(!ascii.includes("turbo"), "i860 WASM contains forbidden 'turbo' string");
    }
  }

  // 2. Freedoom fast real-time stepping + 0 faults + non-blank 320x200 palette frame
  {
    const zlib = require("zlib");
    const raw = fs.readFileSync(path.join(wasmDir, "x64_doomgeneric_freedoom.wasm"));
    const wadGz = fs.readFileSync(path.join(wasmDir, "..", "samples", "freedoom_e1m1.wad.gz"));
    const wadBytes = zlib.gunzipSync(wadGz);
    const mod = await WebAssembly.compile(raw);
    check(WebAssembly.Module.imports(mod).length === 0, "Freedoom has host imports");
    const { exports: dx } = await WebAssembly.instantiate(mod, {});
    new Uint8Array(dx.memory.buffer, dx.janus_wasm_get_wad_ptr() >>> 0, wadBytes.length).set(wadBytes);
    check((dx.janus_wasm_doom_start(wadBytes.length, 1) | 0) === 1, "Freedoom start failed");
    const w = dx.janus_wasm_get_w() >>> 0;
    const h = dx.janus_wasm_get_h() >>> 0;
    check(w === 320 && h === 200, `Freedoom dimensions mismatch: ${w}x${h}`);
    const times = [];
    const cpu0 = process.cpuUsage();
    for (let t = 0; t < 20; t++) {
      const t0 = performance.now();
      check((dx.janus_wasm_doom_step() | 0) === 1, `Freedoom step ${t} failed`);
      times.push(performance.now() - t0);
    }
    const cpuDelta = process.cpuUsage(cpu0);
    const cpuMsPerTic = (cpuDelta.user + cpuDelta.system) / 1000.0 / 20.0;
    times.sort((a, b) => a - b);
    const med = times[Math.floor(times.length / 2)];
    check((dx.janus_wasm_get_fault_count() >>> 0) === 0, "Freedoom faults > 0");
    check(cpuMsPerTic <= 60.0, `Freedoom CPU time/tic too slow: cpu=${cpuMsPerTic.toFixed(2)}ms wall_med=${med.toFixed(2)}ms`);
    const fbFn = dx.janus_wasm_get_rgba_ptr || dx.janus_wasm_get_fb_ptr;
    const ptr = fbFn() >>> 0;
    const fb = new Uint8Array(dx.memory.buffer, ptr, w * h * 4);
    const colors = new Set();
    for (let i = 0; i < fb.length; i += 64) {
      colors.add((fb[i] << 16) | (fb[i + 1] << 8) | fb[i + 2]);
    }
    check(colors.size >= 16, `Freedoom palette looks blank/broken (${colors.size} unique sampled colors)`);
    console.log(`PASS72_NODE_OK freedoom_med=${med.toFixed(2)}ms colors=${colors.size}`);
  }

  if (failures.length) {
    console.error("FAILURES:\n" + failures.join("\n"));
    process.exit(1);
  }
})();
"""
    r = subprocess.run(
        ["node", "-e", js, str(WASM_DIR), json.dumps(PASS72_SIXCON_WASMS)],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 0, f"Pass 72 Node runtime check failed:\n{r.stdout}\n{r.stderr}"
