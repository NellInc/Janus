"""Pass 74 verification suite covering:
  1. 4-Way DirectX Compare default boot (dx_compare_4way instead of dx_api_12u),
  2. Intel iAPX 432 CHERI historical summary rewrite,
  3. MIL-STD-1750A Avionics 5-stage latched supersonic afterburner + continuous Space/button hold
     while preserving Pass 69 reversed flight-stick pitch & bank horizon semantics,
  4. Sony PocketStation zero-click piezo audio smoothing (seam < 2500 across 300f),
  5. Three new clean-room bare-metal UNIX & 3D Graphics Workstations:
     1993 SGI Indy (MIPS32 BE), 1988 NeXTcube (M68030 + 1990 CERN WWW), and
     1989 Sun SPARCstation (SPARC V8 + GX + CWP Register Windows),
  6. Missing s390x HTML tab restored (93 WASM_MODULES == 93 HTML tabs, 94 SHA256SUMS),
     ?v=74 cache-busting, zero em/en dashes, 5-mirror THIRD_PARTY_NOTICES.md sync,
     universal 70-demo audio seam purity, and demonstrated fail-closed mutation sensitivity."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

PASS74_5_WASMS = [
    ("mil1750a_avionics_hud", "mil1750a_avionics_hud.wasm", 3),
    ("pocketstation_arm7_lcd", "arm32_pocketstation_lcd.wasm", 3),
    ("sgi_indy_mips_iris_gl", "mips_be_sgi_indy_iris_gl.wasm", 3),
    ("nextcube_m68k_dps_www", "m68k_nextcube_dps_dsp56k.wasm", 3),
    ("sun_sparcstation_gx_v8", "sparc_sun_sparcstation_gx.wasm", 3),
]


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


def _validate_pass74_frontend(
    index_txt: str, app_txt: str, modules: dict[str, dict], html_cats: dict[str, str]
) -> None:
    """Fail-closed validator for Pass 74 frontend defaults, copy, controls, tabs, and cache-busting."""
    assert len(modules) >= 93, f"Expected >= 93 WASM_MODULES, got {len(modules)}"
    assert len(html_cats) >= 93, f"Expected >= 93 HTML demo tabs, got {len(html_cats)}"
    assert set(modules.keys()) == set(html_cats.keys()), (
        f"1:1 mismatch between WASM_MODULES and HTML tabs: "
        f"missing_tabs={sorted(set(modules) - set(html_cats))}, "
        f"extra_tabs={sorted(set(html_cats) - set(modules))}"
    )

    for asset in ("styles.css", "navigation.js", "data/janus-data.js", "app.js"):
        stem, ext = asset.rsplit(".", 1)
        assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[4-9]|[89]\d|\d\d\d+)", index_txt), (
            f"Missing Pass 74+ cache-busting query string (?v>=74) for {asset}"
        )

    # 1. 4-Way DirectX Compare default on page load
    assert "let dxCompare4Way = true;" in app_txt, "dxCompare4Way must default to true"
    assert 'executeActiveWasm("dx_compare_4way")' in app_txt, "Initial boot must call dx_compare_4way"
    assert 'executeActiveWasm("dx_api_12u")' not in app_txt.split("initWasmProvenanceUi();", 1)[1][:200], (
        "Initial boot must not call dx_api_12u"
    )
    assert modules["directx_9_10_11_12"]["defaultInput"] == "4-Way Compare", (
        "directx_9_10_11_12 defaultInput must be '4-Way Compare'"
    )
    assert "DirectX 4-Way Compare" in index_txt, "First tab label must announce DirectX 4-Way Compare"

    # 2. Intel iAPX 432 CHERI history rewrite
    hist432 = modules["iapx432_1981_capability_cpu"]["history"]
    assert "ahead of its time" not in hist432.lower(), "Old iAPX 432 phrasing must be removed"
    assert "visionary" not in hist432.lower(), "Cliché 'visionary' must be removed from iAPX 432 history"
    assert "CHERI" in hist432 and "80286" in hist432 and "68000" in hist432, (
        "Rewritten iAPX 432 history must retain concrete historical comparison and CHERI lineage"
    )

    # 3. MIL-STD-1750A Afterburner continuous-hold, pointer capture, zero double-fire & stage focus preservation
    assert modules["mil1750a_avionics_hud"].get("holdPulse") is True, (
        "mil1750a_avionics_hud must enable holdPulse: true for continuous Space/button hold"
    )
    assert "let con6BtnPulseHeld = false;" in app_txt, "Missing con6BtnPulseHeld state"
    assert "let con6PulseFromPointer = false;" in app_txt, "Missing con6PulseFromPointer double-fire guard"
    assert 'con6Keys.has(" ")' in app_txt, "stepCon6 must honor held Space key"
    assert 'actStr === "con6_pulse"' in app_txt, "liveControl must include con6_pulse to avoid flashing Running..."
    assert 'wasmCon6PulseBtn.addEventListener("pointerdown"' in app_txt, (
        "Afterburner button must support press-and-hold pointerdown"
    )
    assert "wasmCon6PulseBtn.setPointerCapture(e.pointerId)" in app_txt, (
        "Afterburner button must capture pointer so hold releases cleanly even if cursor drifts"
    )
    assert "const refocusCon6Stage = (e) => {" in app_txt, (
        "Stage control buttons must restore stage focus on pointer clicks so Space/WASD never break"
    )
    assert "isClockStalled()" in app_txt, (
        "createJanusAudioStream must fall back to wall-clock pacing if AudioContext.currentTime stalls"
    )
    assert "Unmodified Upstream Windows PE32+ Tiny C Compiler" not in index_txt, (
        "docs/index.html fallback h3 must announce 4-Way DirectX Compare, not stale TCC title"
    )

    # 4. New Pass 74 workstation tabs & restored s390x tab
    for key in (
        "sgi_indy_mips_iris_gl",
        "nextcube_m68k_dps_www",
        "sun_sparcstation_gx_v8",
        "s390x",
    ):
        assert html_cats.get(key) == "historical", (
            f"{key} must be placed in historical category, got {html_cats.get(key)!r}"
        )

    # 5. Universal copy hygiene (zero em/en dashes, complete cards, attributions)
    for key, spec in modules.items():
        assert len(spec.get("history", "").strip()) >= 80, f"Short history on {key}"
        assert len(spec.get("desc", "").strip()) >= 40, f"Short desc on {key}"
        assert len(spec.get("instructions", "").strip()) >= 20, f"Short instructions on {key}"
        assert len(spec.get("credit", "").strip()) >= 5, f"Missing credit on {key}"
        blob = json.dumps(spec, ensure_ascii=False)
        assert "\u2014" not in blob and "\u2013" not in blob, f"Forbidden em/en dash in {key}"


@pytest.mark.fast
def test_pass74_four_arch_lifters_and_demonstrated_mutation_sensitivity():
    """Verify M68k (NeXTcube), MIPS32 BE (SGI Indy), SPARC V8 (Sun SPARCstation), and
    MIL-STD-1750A (Avionics) lift strictly with 0 unsupported opcodes AND fail closed
    when an illegal opcode mutation is reintroduced."""
    from janus_aot.formats import LoadedDriver, SectionInfo, load_driver_bytes
    from janus_aot.lift_dsp_and_avionics_isas import (
        MIL1750A_LOAD_ADDR_DEFAULT,
        Mil1750aAsm,
        lift_mil1750a_driver,
        package_mil1750a_bin,
    )
    from janus_aot.lift_m68k import lift_m68k_driver
    from janus_aot.lift_mips_be import lift_mips_be_driver
    from janus_aot.lift_sparc import lift_sparc_driver
    from janus_aot.pass74_workstations_and_polish import _assemble_nextcube_m68k

    # 1. NeXTcube M68030 clean-room binary strict lift + mutation sensitivity
    nx_code = _assemble_nextcube_m68k()
    nx_drv = LoadedDriver(
        name="nextcube_m68k.bin", source_path="clean_room",
        sha256=hashlib.sha256(nx_code).hexdigest(), raw_size=len(nx_code),
        fmt="NEXTCUBE_68K", arch="m68k", image_base=0x00010000, entry_va=0x00010000,
        image=bytearray(nx_code),
        sections=[SectionInfo(".text", 0x00010000, len(nx_code), len(nx_code), 0x60000020)],
    )
    nx_res = lift_m68k_driver(nx_drv, prefix="nx_t", strict=True)
    assert len(nx_res.unsupported) == 0 and nx_res.insn_count >= 100 and len(nx_res.discovered_vas) >= 25

    mut_nx = bytearray(nx_code)
    mut_nx[0:2] = b"\xF2\x00"  # Unsupported M68k F-line opcode
    mut_nx_drv = LoadedDriver(
        name="nx_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_nx),
        fmt="NEXTCUBE_68K", arch="m68k", image_base=0x00010000, entry_va=0x00010000,
        image=mut_nx,
        sections=[SectionInfo(".text", 0x00010000, len(mut_nx), len(mut_nx), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_m68k_driver(mut_nx_drv, prefix="mut_nx", strict=True)

    # 2. Big-Endian MIPS32 (SGI Indy R4400) strict lift + mutation sensitivity (pure Python, OS-independent)
    # addiu $v0, $a0, 7 ; addu $v0, $v0, $a1 ; jr $ra ; nop
    mips_be_words = [0x24820007, 0x00451021, 0x03E00008, 0x00000000]
    mips_code = b"".join(struct.pack(">I", w) for w in mips_be_words)
    mips_drv = LoadedDriver(
        name="sgi_mips_be.bin", source_path="clean_room",
        sha256=hashlib.sha256(mips_code).hexdigest(), raw_size=len(mips_code),
        fmt="SGI_MIPS_BE", arch="mips_be", image_base=0x00010000, entry_va=0x00010000,
        image=bytearray(mips_code),
        sections=[SectionInfo(".text", 0x00010000, len(mips_code), len(mips_code), 0x60000020)],
    )
    mips_res = lift_mips_be_driver(mips_drv, prefix="sgi_t", strict=True)
    assert len(mips_res.unsupported) == 0 and mips_res.insn_count >= 3

    mut_mips = bytearray(mips_code)
    mut_mips[0:4] = struct.pack(">I", 0x42000002)  # Privileged MIPS32 TLBWI (valid insn, unsupported in strict lift)
    mut_mips_drv = LoadedDriver(
        name="sgi_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_mips),
        fmt="SGI_MIPS_BE", arch="mips_be", image_base=0x00010000, entry_va=0x00010000,
        image=mut_mips,
        sections=[SectionInfo(".text", 0x00010000, len(mut_mips), len(mut_mips), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_mips_be_driver(mut_mips_drv, prefix="mut_sgi", strict=True)

    # 3. Big-Endian SPARC V8 (Sun SPARCstation) strict lift with SAVE/RESTORE + mutation sensitivity
    # save %sp, -96, %sp ; add %i0, %i1, %i0 ; ret ; restore
    sparc_words = [0x9DE3BFA0, 0xB0060019, 0x81C7E008, 0x81E80000]
    sparc_code = b"".join(struct.pack(">I", w) for w in sparc_words)
    sparc_drv = LoadedDriver(
        name="sun_sparc_v8.bin", source_path="clean_room",
        sha256=hashlib.sha256(sparc_code).hexdigest(), raw_size=len(sparc_code),
        fmt="SUN_SPARC_V8", arch="sparc", image_base=0x00010000, entry_va=0x00010000,
        image=bytearray(sparc_code),
        sections=[SectionInfo(".text", 0x00010000, len(sparc_code), len(sparc_code), 0x60000020)],
    )
    sparc_res = lift_sparc_driver(sparc_drv, prefix="sparc_t", strict=True)
    assert len(sparc_res.unsupported) == 0 and sparc_res.insn_count >= 3

    mut_sparc = bytearray(sparc_code)
    mut_sparc[0:4] = struct.pack(">I", 0x00000000)  # SPARC UNIMP 0 (unimplemented trap opcode)
    mut_sparc_drv = LoadedDriver(
        name="sparc_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_sparc),
        fmt="SUN_SPARC_V8", arch="sparc", image_base=0x00010000, entry_va=0x00010000,
        image=mut_sparc,
        sections=[SectionInfo(".text", 0x00010000, len(mut_sparc), len(mut_sparc), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_sparc_driver(mut_sparc_drv, prefix="mut_sparc", strict=True)

    # 4. MIL-STD-1750A 16-bit Big-Endian strict lift + mutation sensitivity
    a17 = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
    a17.label("start")
    a17.lim(1, 5)
    a17.aim(1, 3)
    a17.urs(15)
    payload_1750, lbls_1750 = a17.finish()
    m1750_bin = package_mil1750a_bin(
        payload_1750, entry_va=lbls_1750["start"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT
    )
    m1750_drv = load_driver_bytes(m1750_bin, name="mil1750a_t.1750a")
    m1750_res = lift_mil1750a_driver(m1750_drv, prefix="m1750_t", strict=True)
    assert len(m1750_res.unsupported) == 0 and m1750_res.insn_count >= 3

    mut_1750_words = bytearray(payload_1750)
    mut_1750_words[0:2] = b"\x4F\xFF"  # Reserved/unassigned MIL-STD-1750A opcode
    mut_1750_drv = load_driver_bytes(
        package_mil1750a_bin(bytes(mut_1750_words), entry_va=lbls_1750["start"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT),
        name="m1750_mut.1750a",
    )
    with pytest.raises(Exception):
        lift_mil1750a_driver(mut_1750_drv, prefix="mut_1750", strict=True)


@pytest.mark.fast
def test_pass74_website_defaults_copy_afterburner_notices_and_mutation():
    """Verify Pass 74 frontend defaults, CHERI rewrite, afterburner controls, 93/93 tabs,
    94 SHA256SUMS, zero em/en dashes, THIRD_PARTY_NOTICES.md parity, and mutation sensitivity."""
    for src_path in (
        PKG_DIR / "pass74_workstations_and_polish.py",
        PKG_DIR / "pass69_avionics_gpu_upgrades.py",
        PKG_DIR / "pass71_consoles_games.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
        Path(__file__),
    ):
        txt = src_path.read_text(encoding="utf-8")
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {src_path}"
    assert "Pass 74" in (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")

    if not (DOCS_DIR / "app.js").exists():
        pytest.skip("Standalone janus-aot checkout without docs/")

    index_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)
    for name, txt in (("index.html", index_txt), ("app.js", app_txt)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {name}"

    modules = _extract_app_modules(DOCS_DIR / "app.js")
    html_cats = _extract_html_categories(DOCS_DIR / "index.html")
    _validate_pass74_frontend(index_txt, app_txt, modules, html_cats)

    # 100% SHA-256 disk parity across every WASM_MODULES entry and SHA256SUMS.txt
    for k, spec in modules.items():
        wf = WASM_DIR / spec["file"]
        assert wf.exists(), f"Missing WASM file on disk: {wf}"
        disk_sha = hashlib.sha256(wf.read_bytes()).hexdigest()
        assert spec["sha256"] == disk_sha, f"SHA-256 mismatch on {k}: {spec['sha256']} != {disk_sha}"

    sums_lines = [
        ln.strip()
        for ln in (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(sums_lines) >= 94, f"Expected >= 94 entries in SHA256SUMS.txt, got {len(sums_lines)}"
    for ln in sums_lines:
        h, fn = ln.split()
        assert hashlib.sha256((WASM_DIR / fn).read_bytes()).hexdigest() == h, f"SHA256SUMS mismatch on {fn}"

    subprocess.run(["node", "--check", str(DOCS_DIR / "app.js")], check=True)

    root_n = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if root_n.exists():
        n_sha = hashlib.sha256(root_n.read_bytes()).hexdigest()
        for mirror in (DOCS_DIR / "THIRD_PARTY_NOTICES.md", PKG_DIR / "THIRD_PARTY_NOTICES.md"):
            if mirror.exists():
                assert hashlib.sha256(mirror.read_bytes()).hexdigest() == n_sha

    # DEMONSTRATED MUTATION SENSITIVITY on _validate_pass74_frontend:
    with pytest.raises(AssertionError, match="dxCompare4Way"):
        _validate_pass74_frontend(
            index_txt, app_txt.replace("let dxCompare4Way = true;", "let dxCompare4Way = false;"),
            modules, html_cats,
        )
    with pytest.raises(AssertionError, match=r"app\.js"):
        _validate_pass74_frontend(
            re.sub(r"(?:dist/)?app(?:\.min)?\.js\?v=[^\"]+", "app.js", index_txt), app_txt, modules, html_cats,
        )
    with pytest.raises(AssertionError, match="setPointerCapture"):
        _validate_pass74_frontend(
            index_txt,
            app_txt.replace("wasmCon6PulseBtn.setPointerCapture(e.pointerId)", "/* stripped */"),
            modules, html_cats,
        )
    with pytest.raises(AssertionError, match="refocusCon6Stage"):
        _validate_pass74_frontend(
            index_txt,
            app_txt.replace("const refocusCon6Stage = (e) => {", "const noop = (e) => {"),
            modules, html_cats,
        )
    with pytest.raises(AssertionError, match="isClockStalled"):
        _validate_pass74_frontend(
            index_txt,
            app_txt.replace("isClockStalled()", "false"),
            modules, html_cats,
        )
    mut_mods = json.loads(json.dumps(modules))
    mut_mods["iapx432_1981_capability_cpu"]["history"] = (
        "Though ahead of its time and outpaced by x86 and RISC, its hardware capability security inspired CHERI."
    )
    with pytest.raises(AssertionError, match="Old iAPX 432"):
        _validate_pass74_frontend(index_txt, app_txt, mut_mods, html_cats)
    mut_mods2 = json.loads(json.dumps(modules))
    mut_mods2["mil1750a_avionics_hud"]["holdPulse"] = False
    with pytest.raises(AssertionError, match="holdPulse"):
        _validate_pass74_frontend(index_txt, app_txt, mut_mods2, html_cats)
    mut_cats = dict(html_cats)
    mut_cats.pop("s390x")
    with pytest.raises(AssertionError, match="s390x|HTML demo tabs"):
        _validate_pass74_frontend(index_txt, app_txt, modules, mut_cats)


@pytest.mark.fast
def test_pass74_runtime_afterburner_pocketstation_workstations_and_universal_audio_seams():
    """Live Node.js deep verification across all 5 Pass 74 WASM binaries plus a universal
    audio seam / DC / scanline check across ALL 70 six_console_3d WASM modules."""
    if not WASM_DIR.exists():
        pytest.skip("Standalone janus-aot checkout without docs/assets/wasm")
    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    modules = _extract_app_modules(DOCS_DIR / "app.js")
    all_con6_files = sorted({
        spec["file"]
        for spec in modules.values()
        if spec.get("mode") == "six_console_3d"
    })
    assert len(all_con6_files) >= 70, f"Expected >= 70 six_console_3d WASMs, got {len(all_con6_files)}"

    js = r"""
const fs = require("fs");
const path = require("path");

const wasmDir = process.argv[1];
const p74Specs = JSON.parse(process.argv[2]);
const allCon6 = JSON.parse(process.argv[3]);
const failures = [];
function check(cond, msg) { if (!cond) failures.push(msg); }

function fnvFrame(ex) {
  const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
  const u8 = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
  let hash = 2166136261 >>> 0;
  for (let i = 0; i < u8.length; i += 4) {
    hash ^= u8[i]; hash = Math.imul(hash, 16777619) >>> 0;
    hash ^= u8[i+1]; hash = Math.imul(hash, 16777619) >>> 0;
    hash ^= u8[i+2]; hash = Math.imul(hash, 16777619) >>> 0;
  }
  return hash >>> 0;
}

function diffPixels(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i += 4) {
    if (a[i] !== b[i] || a[i+1] !== b[i+1] || a[i+2] !== b[i+2]) d++;
  }
  return d;
}

(async () => {
  // Part A: Deep verification of all 5 Pass 74 WASM binaries
  for (const [key, fname, nModes] of p74Specs) {
    const raw = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(raw);
    check(WebAssembly.Module.imports(mod).length === 0, `${fname} has host imports`);

    const { exports: hx } = await WebAssembly.instantiate(mod, {});
    check((hx.janus_wasm_init() | 0) === 1, `${fname} init failed`);
    check((hx.janus_wasm_get_fb_flags() >>> 0) === 1, `${fname} fb_flags !== 1`);
    const gotH = [1, 2, 3, 4, 5].map(m => hx.janus_wasm_inject_fault(m) | 0);
    check(
      JSON.stringify(gotH) === JSON.stringify([-2147483647, -2147483646, -2147483645, -2147483644, -2147483643]),
      `${fname} --harden 5/5 failed: ${JSON.stringify(gotH)}`
    );

    const { exports: rx } = await WebAssembly.instantiate(mod, {});
    check((rx.janus_wasm_init() | 0) === 1, `${fname} clean init failed`);
    const w = rx.janus_wasm_get_fb_w() >>> 0, h = rx.janus_wasm_get_fb_h() >>> 0;
    let sumL = 0, sumR = 0, s2 = 0, cntS = 0, maxSeam = 0, prevL = 0;
    const uniqM0 = new Set();
    let cpu0 = null;
    for (let f = 0; f < 100; f++) {
      if (f === 20) cpu0 = process.cpuUsage();
      rx.janus_wasm_step_frame(0);
      if (f >= 30 && f < 90) uniqM0.add(fnvFrame(rx));
      const af = rx.janus_wasm_get_audio_frames() >>> 0;
      const pcm = new Int16Array(rx.memory.buffer, rx.janus_wasm_get_audio_ptr() >>> 0, af * 2);
      if (f >= 20) {
        const seam = Math.abs(pcm[0] - prevL);
        if (seam > maxSeam) maxSeam = seam;
        for (let i = 0; i < af; i++) {
          const l = pcm[i*2], r = pcm[i*2+1];
          sumL += l; sumR += r; s2 += l*l + r*r; cntS++;
        }
      }
      prevL = pcm[(af - 1) * 2];
    }
    const cd = process.cpuUsage(cpu0);
    const cpuMsPerFrame = (cd.user + cd.system) / 1000.0 / 80.0;
    const dc = Math.max(Math.abs(sumL / cntS), Math.abs(sumR / cntS));
    const rms = Math.sqrt(s2 / (cntS * 2));
    check(dc < 80, `${fname} DC too high: ${dc.toFixed(1)}`);
    check(maxSeam < 2500, `${fname} audio seam too high: ${maxSeam}`);
    check(rms > 300, `${fname} audio too quiet: rms=${rms.toFixed(1)}`);
    check(cpuMsPerFrame <= 20.0, `${fname} CPU ms/f too slow: ${cpuMsPerFrame.toFixed(2)}ms`);

    const modeSigs = new Set();
    for (let m = 0; m < nModes; m++) {
      for (let f = 0; f < 15; f++) rx.janus_wasm_step_frame(m << 5);
      modeSigs.add(fnvFrame(rx));
    }
    check(modeSigs.size === nModes, `${fname} mode divergence ${modeSigs.size}/${nModes}`);
    check((rx.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} faults > 0`);
    check((rx.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} traps > 0`);

    if (key === "mil1750a_avionics_hud") {
      // Single 1-frame tap must latch supersonic dash while staying level!
      const { exports: tap } = await WebAssembly.instantiate(mod, {});
      tap.janus_wasm_init();
      tap.janus_wasm_step_frame(16);
      check((tap.janus_wasm_get_ab_stage() | 0) === 5, "1750A 1-frame tap did not ignite stage 5");
      let peakMach = 0, peakIas = 0;
      for (let f = 0; f < 70; f++) {
        tap.janus_wasm_step_frame(0);
        peakMach = Math.max(peakMach, tap.janus_wasm_get_mach() | 0);
        peakIas = Math.max(peakIas, tap.janus_wasm_get_ias() | 0);
      }
      check(peakMach >= 120, `1750A 1-frame tap failed to go supersonic: peakMach=${peakMach}`);
      check(peakIas >= 700, `1750A 1-frame tap IAS too low: peakIas=${peakIas}`);
      check((tap.janus_wasm_get_alt() | 0) === 24500, `1750A drifted altitude during level AB dash: ${tap.janus_wasm_get_alt() | 0}`);
      // Cool-down back toward cruise after latch expires
      for (let f = 0; f < 180; f++) tap.janus_wasm_step_frame(0);
      check((tap.janus_wasm_get_ab_stage() | 0) === 0, "1750A AB stage did not extinguish on cooldown");
      check((tap.janus_wasm_get_ias() | 0) < 550, `1750A IAS did not cool down: ${tap.janus_wasm_get_ias() | 0}`);

      // Continuous hold must hit M1.34 / 760 kt and stay cleanly smooth in audio
      const { exports: hold } = await WebAssembly.instantiate(mod, {});
      hold.janus_wasm_init();
      let abSeam = 0, abPrev = 0;
      for (let f = 0; f < 75; f++) {
        hold.janus_wasm_step_frame(16);
        const af = hold.janus_wasm_get_audio_frames() >>> 0;
        const p = new Int16Array(hold.memory.buffer, hold.janus_wasm_get_audio_ptr() >>> 0, af * 2);
        if (f > 2) abSeam = Math.max(abSeam, Math.abs(p[0] - abPrev));
        abPrev = p[(af - 1) * 2];
      }
      check((hold.janus_wasm_get_ias() | 0) === 760, `1750A hold did not reach 760 kt: ${hold.janus_wasm_get_ias() | 0}`);
      check((hold.janus_wasm_get_mach() | 0) >= 130, `1750A hold Mach < 1.30: ${hold.janus_wasm_get_mach() | 0}`);
      check(abSeam < 2500, `1750A afterburner audio seam too high: ${abSeam}`);

      // Mode 1 ILS TOGA go-around surge check AND unobstructed ILS localizer diamond at y=126..132!
      const { exports: ilsA } = await WebAssembly.instantiate(mod, {});
      const { exports: ilsB } = await WebAssembly.instantiate(mod, {});
      ilsA.janus_wasm_init(); ilsB.janus_wasm_init();
      for (let f = 0; f < 40; f++) { ilsA.janus_wasm_step_frame(1 << 5); ilsB.janus_wasm_step_frame((1 << 5) | 16); }
      const iasBase = ilsA.janus_wasm_get_ias() | 0;
      const iasToga = ilsB.janus_wasm_get_ias() | 0;
      check(iasToga > iasBase + 40, `1750A ILS TOGA surge too weak: ${iasBase} -> ${iasToga}`);
      const ilsFb = new Uint8Array(ilsB.memory.buffer, ilsB.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      let magDiamond = 0;
      for (let y = 126; y <= 132; y++) for (let x = 78; x <= 142; x++) {
        const o = (y * w + x) * 4;
        if (ilsFb[o] > 200 && ilsFb[o+2] > 200 && ilsFb[o+1] < 160) magDiamond++;
      }
      check(magDiamond >= 15, `1750A Mode 1 ILS localizer diamond obscured by TOGA pill: magPx=${magDiamond}`);

      // Mode 2 Shuttle Reentry OMS burn must NOT violently snap attitude to flat +2 deg (preserve reentry autopilot!)
      const { exports: shA } = await WebAssembly.instantiate(mod, {});
      const { exports: shB } = await WebAssembly.instantiate(mod, {});
      shA.janus_wasm_init(); shB.janus_wasm_init();
      for (let f = 0; f < 25; f++) { shA.janus_wasm_step_frame(2 << 5); shB.janus_wasm_step_frame(2 << 5); }
      shA.janus_wasm_step_frame(2 << 5);
      shB.janus_wasm_step_frame((2 << 5) | 16);
      for (let f = 0; f < 10; f++) { shA.janus_wasm_step_frame(2 << 5); shB.janus_wasm_step_frame(2 << 5); }
      // Check fiery horizon stays low in lower third (y=105..130), not snapped up to midline (y=80)!
      const shFb = new Uint8Array(shB.memory.buffer, shB.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      const midO = (80 * w + 110) * 4;
      check(shFb[midO + 2] >= shFb[midO], `1750A Mode 2 Shuttle OMS burn snapped nose down onto horizon at y=80: rgb=(${shFb[midO]},${shFb[midO+1]},${shFb[midO+2]})`);
    }

    if (key === "pocketstation_arm7_lcd") {
      const { exports: pk } = await WebAssembly.instantiate(mod, {});
      pk.janus_wasm_init();
      let pkSeam = 0, pkPrev = 0;
      for (let f = 0; f < 300; f++) {
        pk.janus_wasm_step_frame(0);
        const af = pk.janus_wasm_get_audio_frames() >>> 0;
        const p = new Int16Array(pk.memory.buffer, pk.janus_wasm_get_audio_ptr() >>> 0, af * 2);
        if (f > 5) pkSeam = Math.max(pkSeam, Math.abs(p[0] - pkPrev));
        pkPrev = p[(af - 1) * 2];
      }
      check(pkSeam < 2500, `PocketStation 300f seam click too high: ${pkSeam}`);
    }

    if (key === "sgi_indy_mips_iris_gl" || key === "nextcube_m68k_dps_www" || key === "sun_sparcstation_gx_v8") {
      check(uniqM0.size >= 55, `${fname} Mode 0 not smoothly animated: uniq=${uniqM0.size}/60`);
      // Mode 0 Space action must visibly change screen on ALL 3 workstations (including NeXTcube Mode 0 spin boost!)
      const { exports: a } = await WebAssembly.instantiate(mod, {});
      const { exports: b } = await WebAssembly.instantiate(mod, {});
      a.janus_wasm_init(); b.janus_wasm_init();
      for (let f = 0; f < 10; f++) {
        a.janus_wasm_step_frame(0);
        b.janus_wasm_step_frame(f === 4 ? 16 : 0);
      }
      const fba = new Uint8Array(a.memory.buffer, a.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      const fbb = new Uint8Array(b.memory.buffer, b.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      const dp = diffPixels(fba, fbb);
      check(dp > 500, `${fname} Mode 0 Space action did not change screen meaningfully: diffPx=${dp}`);

      if (key === "nextcube_m68k_dps_www") {
        // Mode 1 CERN WorldWideWeb link navigation check + Mode 0 clean titlebar (zero 3D cube bleed!)
        const { exports: nx } = await WebAssembly.instantiate(mod, {});
        nx.janus_wasm_init();
        for (let f = 0; f < 15; f++) nx.janus_wasm_step_frame(0);
        const fb0 = new Uint8Array(nx.memory.buffer, nx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
        // Title bar bottom row y=38 (wy+12), x=40..140 must remain pure black titlebar (no bright 2-bit cube bleed)
        let titleBleed = 0;
        for (let x = 40; x <= 140; x++) {
          const o = (38 * w + x) * 4;
          if (fb0[o] > 40 || fb0[o+1] > 40 || fb0[o+2] > 45) titleBleed++;
        }
        check(titleBleed === 0, `NeXTcube Mode 0 3D cube bled into black titlebar: bleedPx=${titleBleed}`);
        for (let f = 0; f < 5; f++) nx.janus_wasm_step_frame(1 << 5);
        const p1 = Buffer.from(new Uint8Array(nx.memory.buffer, nx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4));
        nx.janus_wasm_step_frame((1 << 5) | 16);
        nx.janus_wasm_step_frame(1 << 5);
        const p2 = Buffer.from(new Uint8Array(nx.memory.buffer, nx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4));
        check(diffPixels(p1, p2) > 400, "NeXTcube Mode 1 CERN WWW Space did not navigate pages");
      }

      if (key === "sun_sparcstation_gx_v8") {
        // Releasing arrow keys on OPEN LOOK XEYES must NOT snap pupils back on the next frame!
        const { exports: sx } = await WebAssembly.instantiate(mod, {});
        sx.janus_wasm_init();
        for (let f = 0; f < 15; f++) sx.janus_wasm_step_frame((1 << 5) | 1 | 4);
        const h1 = Buffer.from(new Uint8Array(sx.memory.buffer, sx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4));
        sx.janus_wasm_step_frame(1 << 5);
        const h2 = Buffer.from(new Uint8Array(sx.memory.buffer, sx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4));
        let eyeJump = 0;
        for (let y = 30; y < 95; y++) for (let x = 130; x < 195; x++) {
          const o = (y * w + x) * 4;
          if (h1[o] !== h2[o] || h1[o+1] !== h2[o+1] || h1[o+2] !== h2[o+2]) eyeJump++;
        }
        check(eyeJump === 0, `Sun SPARCstation XEYES snapped back on arrow key release: jumpPx=${eyeJump}`);
      }
    }
  }

  // Part B: Universal 70-demo six_console_3d audio seam, DC offset & scanline scan
  let scanned = 0;
  for (const fname of allCon6) {
    const raw = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(raw);
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, `Universal scan: ${fname} init failed`);
    check((ex.janus_wasm_get_fb_flags() >>> 0) === 1, `Universal scan: ${fname} fb_flags !== 1`);
    let sumL = 0, sumR = 0, s2 = 0, cnt = 0, maxSeam = 0, prevL = 0;
    for (let f = 0; f < 75; f++) {
      ex.janus_wasm_step_frame(0);
      const af = ex.janus_wasm_get_audio_frames() >>> 0;
      const p = new Int16Array(ex.memory.buffer, ex.janus_wasm_get_audio_ptr() >>> 0, af * 2);
      if (f >= 15) {
        const s = Math.abs(p[0] - prevL);
        if (s > maxSeam) maxSeam = s;
        for (let i = 0; i < af; i++) {
          const l = p[i*2], r = p[i*2+1];
          sumL += l; sumR += r; s2 += l*l + r*r; cnt++;
        }
      }
      prevL = p[(af - 1) * 2];
    }
    const dc = Math.max(Math.abs(sumL / cnt), Math.abs(sumR / cnt));
    const rms = Math.sqrt(s2 / (cnt * 2));
    check(dc < 80, `Universal scan: ${fname} DC too high: ${dc.toFixed(1)}`);
    check(maxSeam < 2500, `Universal scan: ${fname} seam click too high: ${maxSeam}`);
    check(rms > 200, `Universal scan: ${fname} silent/weak audio: rms=${rms.toFixed(1)}`);
    scanned++;
  }

  if (failures.length) {
    console.error("PASS 74 NODE FAILURES:\n" + failures.join("\n"));
    process.exit(1);
  }
  console.log(`PASS74_NODE_OK: 5 Pass 74 WASMs + all ${scanned} six_console_3d audio/seam checks passed!`);
})();
"""
    r = subprocess.run(
        ["node", "-e", js, str(WASM_DIR), json.dumps(PASS74_5_WASMS), json.dumps(all_con6_files)],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 0, f"Pass 74 Node verification failed:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    assert "PASS74_NODE_OK" in r.stdout
