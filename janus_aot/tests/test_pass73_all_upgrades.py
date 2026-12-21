"""Pass 73 verification suite covering 3 new clean-room bare-metal classic microcomputers
(Sinclair ZX Spectrum 48K/128K Z80, Apple II/IIe 6502, Atari 520ST/1040ST M68000),
universal DSP + WebAudio DC offset elimination, N64 / Xbox Series X|S / Apple Pippin speedups,
C64 continuous looping audio, Itanium 2 Mode 0 60fps animation, Virtual Boy / MSX2 / Xbox /
PC Engine / Genesis / IBM 5150 hardware upgrades, 120 Hz display pacing fix, ?v=73 cache
busting, category placement, and demonstrated mutation sensitivity."""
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

PASS73_21_WASMS = [
    ("zx_spectrum_ula_ay", "z80_zx_spectrum_ula_ay.wasm", 3),
    ("apple2_hires_speaker", "m6502_apple2_hires_speaker.wasm", 3),
    ("atari_st_shifter_ym2149", "m68k_atari_st_shifter_ym2149.wasm", 3),
    ("c64_vic2_sid_6581_8580", "m6502_c64_vic2_sid_6581_8580.wasm", 3),
    ("virtualboy_v810_stereo_3d", "virtualboy_v810_stereo_3d.wasm", 3),
    ("genesis_ym2612_vdp_stress", "m68k_genesis_ym2612_vdp_stress.wasm", 3),
    ("amiga_1000_4000_ocs_aga", "m68k_amiga_1000_4000_ocs_aga.wasm", 3),
    ("msx2_z80_v9938_ay8910", "z80_msx2_v9938_ay8910.wasm", 3),
    ("pc88_cga_composite_pwm", "x86_16_8088_cga_composite_pwm.wasm", 3),
    ("xbox_orig_nv2a_3d", "x86_xbox_nv2a_3d.wasm", 3),
    ("pce_huc6280_vdc_psg", "huc6280_pce_vdc_psg.wasm", 3),
    ("apple_pippin_ppc603_qd3d", "ppc32_apple_pippin_qd3d.wasm", 3),
    ("ia64_epic_nonstop_3d", "ia64_epic_nonstop_3d.wasm", 3),
    ("xbox_one_series_xs_3d", "x64_xbox_one_series_xs_3d.wasm", 3),
    ("n64_r4300i_rdp_3d", "mips_n64_r4300i_rdp_3d.wasm", 3),
    ("roland_mt32_sc88_studio", "x86_roland_mt32_sc88_studio.wasm", 6),
    ("sbawe_32_64_emu8000", "x86_sbawe_32_64_emu8000.wasm", 3),
    ("gravis_gus_max_extreme", "x86_gravis_gus_max_extreme.wasm", 3),
    ("physx_rigidbody_3d", "x64_physx_rigidbody_3d.wasm", 3),
    ("bbc_micro_sn76489", "m6502_bbc_micro_sn76489.wasm", 3),
    ("nes_2a03_ppu_apu", "nes_2a03_ppu_apu.wasm", 3),
]

NO_TURBO_KEYS = (
    "ppc_mac_6100_g3_g4_g5",
    "m68k_classic_mac_aline_traps",
    "apple_pippin_ppc603_qd3d",
    "i860_1989_dual_issue_pipeline",
)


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


def _validate_pass73_frontend(index_txt: str, app_txt: str, modules: dict[str, dict], html_cats: dict[str, str]) -> None:
    """Fail-closed validator for Pass 73 frontend hygiene, cache-busting, categories, and pacing."""
    assert len(modules) >= 90, f"Expected >= 90 WASM_MODULES, got {len(modules)}"
    assert len(html_cats) >= 89, f"Expected >= 89 HTML demo tabs, got {len(html_cats)}"

    for asset in ("styles.css", "navigation.js", "data/janus-data.js", "app.js"):
        stem, ext = asset.rsplit(".", 1)
        assert re.search(rf"(?:dist/)?{re.escape(stem)}(?:\.min)?\.{re.escape(ext)}\?v=(7[3-9]|[89]\d|\d\d\d+)", index_txt), (
            f"Missing cache-busting query string (?v>=73) for {asset}"
        )

    for key in (
        "zx_spectrum_ula_ay",
        "apple2_hires_speaker",
        "atari_st_shifter_ym2149",
        "atari2600_tia_beam_racing",
        "snes_superfx_gsu2_3d",
        "m6809_vectrex_vector_crt",
    ):
        assert html_cats.get(key) == "featured", f"{key} must be in featured, got {html_cats.get(key)!r}"

    assert html_cats.get("m68k_classic_mac_aline_traps") == "historical", (
        f"m68k_classic_mac_aline_traps must be in historical, got {html_cats.get('m68k_classic_mac_aline_traps')!r}"
    )

    # Browser-side 18 Hz DC-blocking highpass filter + 120 Hz suspended-audio pacing guards
    assert 'hpf.type = "highpass"' in app_txt and "hpf.frequency.value = 18" in app_txt, (
        "createJanusAudioStream must include 18 Hz DC-blocking highpass filter"
    )
    for var in ("ps4Audio", "gbaAudio", "ngAudio", "gbAudio"):
        assert f'{var} && {var}.ctx.state === "running"' in app_txt, (
            f"{var} pacing loop must check ctx.state === 'running' to avoid 2x speed on 120 Hz displays"
        )
    assert 'ps5AudioOn && ps5AudioCtx && ps5AudioCtx.state === "running"' in app_txt, (
        "ps5AudioCtx pacing loop must check ctx.state === 'running' to avoid freezing while suspended"
    )
    assert "4,252 PPC32 BE instructions, 564 basic blocks" in modules["apple_pippin_ppc603_qd3d"]["desc"], (
        "apple_pippin_ppc603_qd3d desc must reflect actual rebuilt 4,252 insns / 564 blocks"
    )

    # Stale metadata cleanup checks
    assert "Boot BBC Micro 1993 Onslaught" not in app_txt
    assert "1,568 x86-32 Insns" not in app_txt
    assert "256-entry direct-mapped hot block cache" not in app_txt
    assert "Turbo Cruise" not in app_txt

    for key, spec in modules.items():
        assert len(spec.get("history", "").strip()) >= 80, f"Missing/short history on {key}"
        assert len(spec.get("desc", "").strip()) >= 40, f"Missing/short desc on {key}"
        assert len(spec.get("instructions", "").strip()) >= 20, f"Missing/short instructions on {key}"
        assert len(spec.get("credit", "").strip()) >= 5, f"Missing credit on {key}"
        blob = json.dumps(spec, ensure_ascii=False)
        assert "\u2014" not in blob and "\u2013" not in blob, f"Forbidden em/en dash in {key}"
        if key in NO_TURBO_KEYS:
            assert "turbo" not in blob.lower(), f"Forbidden 'turbo' label in {key}"


@pytest.mark.fast
def test_pass73_clean_room_z80_6502_m68k_lifters_dsp_and_mutation_sensitivity():
    """Verify ZX Spectrum (Z80), Apple II (6502), and Atari ST (M68000) assemble and lift
    strictly with 0 unsupported instructions, DSP DC blocker is passive, and mutations fail closed."""
    from janus_aot.formats import LoadedDriver, SectionInfo
    from janus_aot.lift_6502 import assemble_6502, lift_6502_driver
    from janus_aot.lift_m68k import lift_m68k_driver
    from janus_aot.lift_z80 import assemble_z80, lift_z80_driver
    from janus_aot.pass62_fb_and_dsp import fb_canvas_c, studio_reverb_dsp_c
    from janus_aot.pass73_micros_and_polish import (
        APPLE2_6502_ASM,
        ZX_Z80_ASM,
        _assemble_atari_st_m68k,
    )

    # 1. Shared studio_reverb_dsp_c DC blocker + passive feedback tank + extended glyphs (@, &, ,, ;)
    dsp = studio_reverb_dsp_c()
    assert "g_dsp_dc_xl" in dsp and "0.996f" in dsp and "* 0.45f;" in dsp and "* 0.48f;" not in dsp
    fb_c = fb_canvas_c(320, 180, 1)
    for ch_tok in ("ch == '@'", "ch == '&'", "ch == ','", "ch == ';'"):
        assert ch_tok in fb_c, f"Missing glyph {ch_tok} in fb_canvas_c"
    p73_src = (PKG_DIR / "pass73_micros_and_polish.py").read_text(encoding="utf-8")
    assert "ST_CHORD" not in p73_src, "Atari ST YM2149 audio must be driven by 68000 $FF8800/$FF8802 writes, not hardcoded ST_CHORD"

    # 2. ZX Spectrum Zilog Z80 strict lift
    zx_code, zx_lbls = assemble_z80(ZX_Z80_ASM, origin=0x8000)
    zx_drv = LoadedDriver(
        name="zx_cavern_z80.bin", source_path="clean_room", sha256=hashlib.sha256(zx_code).hexdigest(),
        raw_size=len(zx_code), fmt="ZX_Z80", arch="z80", image_base=0x8000,
        entry_va=zx_lbls["zx_init"], image=bytearray(zx_code),
        sections=[SectionInfo(".text", 0x8000, len(zx_code), len(zx_code), 0x60000020)],
        exports={"zx_init": zx_lbls["zx_init"], "zx_step_frame": zx_lbls["zx_step_frame"]},
    )
    zx_res = lift_z80_driver(zx_drv, prefix="zx_t", extra_roots=[zx_lbls["zx_step_frame"]], strict=True)
    assert len(zx_res.unsupported) == 0 and zx_res.insn_count >= 200 and zx_res.block_count >= 30

    # 3. Apple II MOS 6502 strict lift
    a2_code, a2_lbls = assemble_6502(APPLE2_6502_ASM, origin=0x2000)
    a2_drv = LoadedDriver(
        name="apple2_brickout_6502.bin", source_path="clean_room", sha256=hashlib.sha256(a2_code).hexdigest(),
        raw_size=len(a2_code), fmt="APPLE2_6502", arch="mos6502", image_base=0x2000,
        entry_va=a2_lbls["a2_init"], image=bytearray(a2_code),
        sections=[SectionInfo(".text", 0x2000, len(a2_code), len(a2_code), 0x60000020)],
        exports={"a2_init": a2_lbls["a2_init"], "a2_step_frame": a2_lbls["a2_step_frame"]},
    )
    a2_res = lift_6502_driver(a2_drv, prefix="a2_t", extra_roots=[a2_lbls["a2_step_frame"]], strict=True)
    assert len(a2_res.unsupported) == 0 and a2_res.insn_count >= 180 and a2_res.block_count >= 35

    # 4. Atari 1040ST Motorola 68000 strict lift
    st_code = _assemble_atari_st_m68k()
    st_drv = LoadedDriver(
        name="atari_st_68k.bin", source_path="clean_room", sha256=hashlib.sha256(st_code).hexdigest(),
        raw_size=len(st_code), fmt="ATARI_ST_68K", arch="m68k", image_base=0x00010000,
        entry_va=0x00010000, image=bytearray(st_code),
        sections=[SectionInfo(".text", 0x00010000, len(st_code), len(st_code), 0x60000020)],
    )
    st_res = lift_m68k_driver(st_drv, prefix="st_t", strict=True)
    assert len(st_res.unsupported) == 0 and st_res.insn_count >= 100 and len(st_res.discovered_vas) >= 20

    # 5. DEMONSTRATED MUTATION SENSITIVITY:
    # (a) Illegal 6502 KIL opcode (0x02) at Apple II entry MUST fail closed
    mut_a2 = bytearray(a2_code)
    mut_a2[0] = 0x02
    mut_a2_drv = LoadedDriver(
        name="a2_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_a2),
        fmt="APPLE2_6502", arch="mos6502", image_base=0x2000, entry_va=0x2000, image=mut_a2,
        sections=[SectionInfo(".text", 0x2000, len(mut_a2), len(mut_a2), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_6502_driver(mut_a2_drv, prefix="mut_a2", strict=True)

    # (b) Unsupported M68k F-line opcode (0xF200) at Atari ST entry MUST fail closed
    mut_st = bytearray(st_code)
    mut_st[0:2] = b"\xF2\x00"
    mut_st_drv = LoadedDriver(
        name="st_mut.bin", source_path="mut", sha256="00", raw_size=len(mut_st),
        fmt="ATARI_ST_68K", arch="m68k", image_base=0x00010000, entry_va=0x00010000, image=mut_st,
        sections=[SectionInfo(".text", 0x00010000, len(mut_st), len(mut_st), 0x60000020)],
    )
    with pytest.raises(Exception):
        lift_m68k_driver(mut_st_drv, prefix="mut_st", strict=True)


@pytest.mark.fast
def test_pass73_website_catalog_cache_bust_audio_hpf_pacing_and_mutation():
    """Verify docs/index.html, docs/app.js, SHA256SUMS.txt, THIRD_PARTY_NOTICES.md mirrors,
    and demonstrated mutation sensitivity on _validate_pass73_frontend."""
    if not (DOCS_DIR / "app.js").exists():
        pytest.skip("Standalone janus-aot checkout without docs/")

    index_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)
    for name, txt in (("index.html", index_txt), ("app.js", app_txt)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Forbidden em/en dash in {name}"

    modules = _extract_app_modules(DOCS_DIR / "app.js")
    html_cats = _extract_html_categories(DOCS_DIR / "index.html")
    _validate_pass73_frontend(index_txt, app_txt, modules, html_cats)

    # 100% SHA-256 disk parity across every single WASM_MODULES entry and SHA256SUMS.txt
    for k, spec in modules.items():
        wf = WASM_DIR / spec["file"]
        assert wf.exists(), f"Missing WASM file on disk: {wf}"
        disk_sha = hashlib.sha256(wf.read_bytes()).hexdigest()
        assert spec["sha256"] == disk_sha, f"SHA-256 mismatch on {k}: {spec['sha256']} != {disk_sha}"

    sums_lines = [ln.strip() for ln in (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(sums_lines) >= 91, f"Expected >= 91 entries in SHA256SUMS.txt, got {len(sums_lines)}"
    for ln in sums_lines:
        h, fn = ln.split()
        assert hashlib.sha256((WASM_DIR / fn).read_bytes()).hexdigest() == h, f"SHA256SUMS mismatch on {fn}"

    subprocess.run(["node", "--check", str(DOCS_DIR / "app.js")], check=True)

    root_n = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if root_n.exists():
        n_txt = root_n.read_text(encoding="utf-8")
        assert "Pass 73" in n_txt
        assert "\u2014" not in n_txt and "\u2013" not in n_txt
        n_sha = hashlib.sha256(root_n.read_bytes()).hexdigest()
        for mirror in (DOCS_DIR / "THIRD_PARTY_NOTICES.md", PKG_DIR / "THIRD_PARTY_NOTICES.md"):
            if mirror.exists():
                assert hashlib.sha256(mirror.read_bytes()).hexdigest() == n_sha

    # DEMONSTRATED MUTATION SENSITIVITY:
    with pytest.raises(AssertionError, match=r"app\.js"):
        _validate_pass73_frontend(re.sub(r"(?:dist/)?app(?:\.min)?\.js\?v=[^\"]+", "app.js", index_txt), app_txt, modules, html_cats)
    mut_cats = dict(html_cats)
    mut_cats["atari2600_tia_beam_racing"] = "quantum"
    with pytest.raises(AssertionError, match="atari2600_tia_beam_racing"):
        _validate_pass73_frontend(index_txt, app_txt, modules, mut_cats)
    with pytest.raises(AssertionError, match="gbaAudio"):
        _validate_pass73_frontend(index_txt, app_txt.replace('gbaAudio && gbaAudio.ctx.state === "running"', "gbaAudio"), modules, html_cats)
    with pytest.raises(AssertionError, match="ps5AudioCtx"):
        _validate_pass73_frontend(index_txt, app_txt.replace('ps5AudioOn && ps5AudioCtx && ps5AudioCtx.state === "running"', "ps5AudioOn && ps5AudioCtx"), modules, html_cats)


@pytest.mark.fast
def test_pass73_all_21_wasms_runtime_audio_purity_perf_and_looping_node():
    """Live Node.js deep verification across all 21 new/upgraded Pass 73 WASM binaries:
    0 imports, --harden 5/5, fb_flags=1, full mode divergence, universal DC < 80, seam < 2500,
    CPU ms/f <= 20.0, Apple II real paddle physics, Atari ST Space-hold orb clamp,
    C64 900f continuous non-silent audio with O(1) warm reboot (< 50 ms single-frame CPU),
    Gravis GUS all-3-mode seam < 2500, Itanium 2 60fps Mode 0, Virtual Boy brightness >= 30,
    and zero 'turbo' in Apple Pippin."""
    if not WASM_DIR.exists():
        pytest.skip("Standalone janus-aot checkout without docs/assets/wasm")
    if not shutil.which("node"):
        pytest.skip("Node.js not available")

    js = r"""
const fs = require("fs");
const path = require("path");

const wasmDir = process.argv[1];
const specs = JSON.parse(process.argv[2]);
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

(async () => {
  for (const [key, fname, nModes] of specs) {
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
    let sumL = 0, sumR = 0, s2 = 0, cntS = 0, maxSeam = 0, prevL = 0, meanLuma = 0;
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
      if (f === 45) {
        const fb = new Uint8Array(rx.memory.buffer, rx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
        let lsum = 0;
        for (let i = 0; i < fb.length; i += 4) lsum += 0.299*fb[i] + 0.587*fb[i+1] + 0.114*fb[i+2];
        meanLuma = lsum / (w * h);
      }
    }
    const cd = process.cpuUsage(cpu0);
    const cpuMsPerFrame = (cd.user + cd.system) / 1000.0 / 80.0;
    const dc = Math.max(Math.abs(sumL / cntS), Math.abs(sumR / cntS));
    const rms = Math.sqrt(s2 / (cntS * 2));

    check(dc < 80, `${fname} DC offset too high: ${dc.toFixed(1)}`);
    check(maxSeam < 2500, `${fname} audible click seam too high: ${maxSeam}`);
    check(rms > 300, `${fname} audio silent/weak: rms=${rms.toFixed(1)}`);
    check(cpuMsPerFrame <= 20.0, `${fname} CPU ms/f too slow: ${cpuMsPerFrame.toFixed(2)}ms`);

    const modeSigs = new Set();
    for (let m = 0; m < nModes; m++) {
      for (let f = 0; f < 15; f++) rx.janus_wasm_step_frame(m << 5);
      modeSigs.add(fnvFrame(rx));
    }
    check(modeSigs.size === nModes, `${fname} mode divergence ${modeSigs.size}/${nModes}`);
    check((rx.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} faults > 0`);
    check((rx.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} traps > 0`);

    if (key === "ia64_epic_nonstop_3d") {
      check(uniqM0.size >= 45, `Itanium 2 Mode 0 static/slow: uniq=${uniqM0.size}/60`);
    }
    if (key === "virtualboy_v810_stereo_3d") {
      check(meanLuma >= 30, `Virtual Boy Mode 0 too dark: luma=${meanLuma.toFixed(1)}`);
    }
    if (key === "apple_pippin_ppc603_qd3d") {
      check(!raw.toString("latin1").toLowerCase().includes("turbo"), "Apple Pippin WASM contains forbidden 'turbo'");
    }
    if (key === "apple2_hires_speaker") {
      const { exports: a } = await WebAssembly.instantiate(mod, {});
      const { exports: b } = await WebAssembly.instantiate(mod, {});
      a.janus_wasm_init(); b.janus_wasm_init();
      for (let f = 0; f < 300; f++) { a.janus_wasm_step_frame(1); b.janus_wasm_step_frame(2); }
      const fba = new Uint8Array(a.memory.buffer, a.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      const fbb = new Uint8Array(b.memory.buffer, b.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      let brickDiff = 0;
      for (let y = 38; y < 92; y++) for (let x = 14; x < 208; x++) {
        const o = (y * w + x) * 4;
        if (fba[o] !== fbb[o] || fba[o+1] !== fbb[o+1] || fba[o+2] !== fbb[o+2]) brickDiff++;
      }
      check(brickDiff > 50, `Apple II Brick-Out paddle had no effect on ball/bricks: brickDiff=${brickDiff}`);
    }
    if (key === "atari_st_shifter_ym2149") {
      const { exports: sx } = await WebAssembly.instantiate(mod, {});
      sx.janus_wasm_init();
      for (let f = 0; f < 40; f++) sx.janus_wasm_step_frame(16);
      const fb = new Uint8Array(sx.memory.buffer, sx.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
      let orbPx = 0;
      for (let y = 20; y < 145; y++) for (let x = 6; x < 214; x++) {
        const o = (y * w + x) * 4;
        if (fb[o+2] > 220 && fb[o+1] > 170 && fb[o] > 100) orbPx++;
      }
      check(orbPx > 500, `Atari ST 3D chrome orb vanished while holding Space: orbPx=${orbPx}`);
    }
    if (key === "gravis_gus_max_extreme") {
      const { exports: gx } = await WebAssembly.instantiate(mod, {});
      gx.janus_wasm_init();
      for (let gm = 0; gm < 3; gm++) {
        let gSeam = 0, gPrevL = 0, gPrevR = 0;
        for (let f = 0; f < 90; f++) {
          gx.janus_wasm_step_frame(gm << 5);
          const af = gx.janus_wasm_get_audio_frames() >>> 0;
          const p = new Int16Array(gx.memory.buffer, gx.janus_wasm_get_audio_ptr() >>> 0, af * 2);
          if (f > 5) {
            const s = Math.max(Math.abs(p[0] - gPrevL), Math.abs(p[1] - gPrevR));
            if (s > gSeam) gSeam = s;
          }
          gPrevL = p[(af - 1) * 2]; gPrevR = p[(af - 1) * 2 + 1];
        }
        check(gSeam < 2500, `Gravis GUS Mode ${gm} click seam too high: ${gSeam}`);
      }
    }
    if (key === "c64_vic2_sid_6581_8580") {
      const { exports: cx } = await WebAssembly.instantiate(mod, {});
      cx.janus_wasm_init();
      let ls2 = 0, lcnt = 0, c64MaxCpu = 0, c64MaxSeam = 0, cPrevL = 0;
      for (let f = 0; f < 900; f++) {
        const fc0 = process.cpuUsage();
        cx.janus_wasm_step_frame(0);
        const fcd = process.cpuUsage(fc0);
        const fms = (fcd.user + fcd.system) / 1000.0;
        if (f >= 15 && fms > c64MaxCpu) c64MaxCpu = fms;
        const af = cx.janus_wasm_get_audio_frames() >>> 0;
        const p = new Int16Array(cx.memory.buffer, cx.janus_wasm_get_audio_ptr() >>> 0, af * 2);
        if (f > 5) {
          const s = Math.abs(p[0] - cPrevL);
          if (s > c64MaxSeam) c64MaxSeam = s;
        }
        cPrevL = p[(af - 1) * 2];
        if (f >= 840) {
          for (let i = 0; i < af * 2; i++) { ls2 += p[i] * p[i]; lcnt++; }
        }
      }
      const lateRms = Math.sqrt(ls2 / Math.max(1, lcnt));
      check(lateRms > 100, `C64 audio died by frame 900: lateRms=${lateRms.toFixed(1)}`);
      check(c64MaxCpu < 50.0, `C64 warm-boot frame spike too high: ${c64MaxCpu.toFixed(1)}ms`);
      check(c64MaxSeam < 2500, `C64 900f seam click too high: ${c64MaxSeam}`);
    }
  }
  if (failures.length) {
    console.error("PASS 73 NODE FAILURES:\n" + failures.join("\n"));
    process.exit(1);
  }
  console.log(`PASS73_NODE_OK: all ${specs.length} WASMs verified!`);
})();
"""
    r = subprocess.run(
        ["node", "-e", js, str(WASM_DIR), json.dumps(PASS73_21_WASMS)],
        capture_output=True, text=True, check=False,
    )
    assert r.returncode == 0, f"Pass 73 Node verification failed:\n{r.stdout}\n{r.stderr}"
