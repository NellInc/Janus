"""Pass 68 verification suite covering all 19 upgraded WASMs across PC GPU/Critical/Industrial/ASIC,
Quantum/Esoteric, and Consoles/Home-Computers lanes: OS-independent CRLF-safe SHA-256 provenance
verification across all 55 vendored permissive fixtures, zero em/en dashes, ST-to-C mutation
sensitivity, app.js + SHA256SUMS.txt byte-exact sync, and live Node.js runtime/perf/interactive checks."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from janus_aot.pass68_pcgpu_critical_upgrades import _compile_iec61131_st_to_c

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

PASS68_WASM_FILES = [
    # PC GPU & Critical/Industrial/ASIC (3)
    "x86_creative_3dblaster_verite.wasm",
    "plc_iec61131_scada_grid.wasm",
    "asic_jedec_gal22v10_pld.wasm",
    # Quantum & Esoteric (5)
    "transputer_t800_occam_mesh.wasm",
    "i860_1989_dual_issue_pipeline.wasm",
    "quantum_surface_code_qec.wasm",
    "setun_1958_balanced_ternary.wasm",
    "symbolics_3600_lisp_machine.wasm",
    # Consoles & Home Computers (11)
    "sh4_dreamcast_pvr2_3d.wasm",
    "huc6280_pce_vdc_psg.wasm",
    "snes_superfx_gsu2_3d.wasm",
    "m68k_jaguar_tom_jerry_3d.wasm",
    "arm32_3do_madam_cel_3d.wasm",
    "sh2_saturn_vdp1_quads_3d.wasm",
    "m68k_philips_cdi_mcd212.wasm",
    "ppc_mac_6100_g3_g4_g5.wasm",
    "ppc32_apple_pippin_qd3d.wasm",
    "x86_xbox_nv2a_3d.wasm",
    "ppc32_gamecube_wii_gx_3d.wasm",
]

TEXT_EXTS = {
    ".c", ".h", ".cpp", ".hpp", ".hlsl", ".hlsli", ".asm", ".s", ".lst",
    ".inc", ".gsu", ".py", ".st", ".jed", ".pld", ".html", ".stim", ".js",
    ".v", ".pcf", ".lisp", ".janus", ".i432", ".txt", ".md", ".json", ".inf", "",
}


def _sha256_matches_crlf_safe(path: Path, expected: str) -> bool:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    is_text = (
        path.suffix.lower() in TEXT_EXTS
        or path.name.upper().endswith("LICENSE")
        or path.name in ("COPYING", "UNLICENSE", "LICENSE.txt")
    )
    if is_text:
        lf = raw.replace(b"\r\n", b"\n")
        if hashlib.sha256(lf).hexdigest() == expected:
            return True
        crlf = lf.replace(b"\n", b"\r\n")
        if hashlib.sha256(crlf).hexdigest() == expected:
            return True
    return False


@pytest.mark.fast
def test_pass68_fixture_provenance_sha256_all_lanes():
    """Verify exact 1:1 coverage, CRLF-safe SHA-256 integrity, and strictly permissive licenses
    across all 55 vendored Pass 68 fixtures (0 extra files, 0 GPL, 0 proprietary ROMs)."""
    total_checked = 0
    for dirname, expected_count in [
        ("fixtures_p68_pcgpu", 18),
        ("fixtures_p68_esoteric", 13),
        ("fixtures_p68_consoles", 24),
    ]:
        fdir = PKG_DIR / dirname
        prov = fdir / "PROVENANCE.txt"
        assert prov.is_file(), f"Missing provenance manifest: {prov}"
        prov_txt = prov.read_text(encoding="utf-8")
        assert "\u2014" not in prov_txt and "\u2013" not in prov_txt, f"Dash in {prov}"

        seen_rels = set()
        for line in prov_txt.splitlines():
            m = re.match(r"^([0-9a-f]{64})\s+(\d+)\s+(.+)$", line.strip())
            if not m:
                continue
            expected_sha, _, rest = m.groups()
            # Ensure zero GPL licenses in any provenance entry
            assert "GPL" not in rest.upper(), f"Forbidden GPL entry in {prov}: {line}"
            rel = None
            for tok in rest.split():
                cand = fdir / tok
                if "/" in tok and cand.is_file():
                    rel = tok
                    break
            assert rel is not None, f"Could not resolve fixture path in {prov}: {line}"
            assert rel not in seen_rels, f"Duplicate entry {rel} in {prov}"
            seen_rels.add(rel)
            fpath = fdir / rel
            assert _sha256_matches_crlf_safe(fpath, expected_sha), f"SHA-256 mismatch for {fpath}"
            # Verify vendored license files are strictly permissive (zero GPL)
            if "LICENSE" in fpath.name.upper():
                lic_txt = fpath.read_text(encoding="utf-8", errors="ignore").upper()
                assert "GNU GENERAL PUBLIC LICENSE" not in lic_txt, f"GPL license file found: {fpath}"
                assert "GNU LESSER GENERAL PUBLIC LICENSE" not in lic_txt, f"LGPL license file found: {fpath}"
            total_checked += 1

        actual_rels = {
            p.relative_to(fdir).as_posix()
            for p in fdir.rglob("*")
            if p.is_file() and p.name != "PROVENANCE.txt" and p.name != ".DS_Store"
        }
        assert seen_rels == actual_rels, (
            f"PROVENANCE coverage mismatch in {dirname}: "
            f"unlisted={sorted(actual_rels - seen_rels)}, missing={sorted(seen_rels - actual_rels)}"
        )
        assert len(seen_rels) == expected_count, (
            f"Expected {expected_count} fixtures in {dirname}, got {len(seen_rels)}"
        )
    assert total_checked == 55


@pytest.mark.fast
def test_pass68_zero_em_en_dashes_and_notices_sync():
    """Enforce zero em/en dashes across Pass 68 builders, tests, notices, and website files,
    plus verify Pass 68 attribution in THIRD_PARTY_NOTICES.md and zero turbo labels on Mac/Pippin."""
    targets = [
        PKG_DIR / "pass68_pcgpu_critical_upgrades.py",
        PKG_DIR / "pass68_esoteric_upgrades.py",
        PKG_DIR / "pass68_consoles_upgrades.py",
        PKG_DIR / "tests" / "test_pass68_all_upgrades.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
    ]
    if (DOCS_DIR / "app.js").is_file():
        for extra in [
            DOCS_DIR / "index.html",
            DOCS_DIR / "app.js",
            DOCS_DIR / "THIRD_PARTY_NOTICES.md",
            REPO_ROOT / "THIRD_PARTY_NOTICES.md",
        ]:
            if extra.is_file():
                targets.append(extra)

    for path in targets:
        assert path.is_file(), f"Expected file missing: {path}"
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Found em dash (U+2014) in {path}"
        assert "\u2013" not in txt, f"Found en dash (U+2013) in {path}"

    notices_pkg = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "Pass 68" in notices_pkg
    for must_cite in (
        "prideout/par",
        "zauonlok/renderer",
        "1337leets/PMDC-Motor-PID-Control-Modbus-HMI-OpenPLC",
        "joyautomation/nautilus",
        "simon-frankau/galette",
        "bcg1976/coco_multipak_galette",
        "robsonde/gal_sim",
        "devzendo/transputer-emulator",
        "oscarhiggott/PyMatching",
        "jcedrik/backlog",
        "42Bastian/JaguarDemos",
        "keithadler/superfx-navier-stokes",
        "viteo/small3dlib",
        "buhman/saturn-examples",
        "vs-sr-dev/cdinet",
    ):
        assert must_cite in notices_pkg, f"Missing Pass 68 attribution for {must_cite} in THIRD_PARTY_NOTICES.md"

    if (DOCS_DIR / "app.js").is_file():
        for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
            assert mirror.read_text(encoding="utf-8") == notices_pkg, f"THIRD_PARTY_NOTICES.md out of sync: {mirror}"

        from janus_aot.tests._frontend_js import read_all_frontend_js
        app_txt = read_all_frontend_js(DOCS_DIR)
        for key in ("ppc_mac_6100_g3_g4_g5", "apple_pippin_ppc603_qd3d"):
            m = re.search(rf"^    {key}:\s*\{{.*?^    \}},", app_txt, re.M | re.S)
            assert m, f"Missing {key} in docs/app.js"
            assert "turbo" not in m.group(0).lower(), f"Forbidden 'turbo' label in docs/app.js entry {key}"


@pytest.mark.fast
def test_pass68_plc_st_to_c_transpiler_and_mutation_sensitivity():
    """Verify Pass 68 IEC 61131-3 ST-to-C compiler directly transpiles unmodified Apache-2.0
    motor_control.st & physics.st and reacts directly to source mutations."""
    plc_dir = PKG_DIR / "fixtures_p68_pcgpu" / "plc_iec61131"
    motor_st = (plc_dir / "motor_control.st").read_text(encoding="utf-8")
    physics_st = (plc_dir / "physics.st").read_text(encoding="utf-8")

    motor_c, motor_units = _compile_iec61131_st_to_c(motor_st)
    physics_c, physics_units = _compile_iec61131_st_to_c(physics_st)

    assert [u["name"] for u in motor_units] == ["motor_control"]
    assert [u["name"] for u in physics_units] == ["DoseLine", "JacketedTank"]
    assert "st_ton_step(&s->stall_timer" in motor_c and "10000u, dt_ms);" in motor_c
    assert "s->pid_integral = 0.0f;" in motor_c
    assert "st_ton_step(&s->travel" in physics_c and "500u, dt_ms);" in physics_c
    assert "* 0.01f" in physics_c and "* 0.002f" in physics_c and "st_limit_f" in physics_c

    # Mutation sensitivity: altering upstream ST constants directly changes emitted C
    mut_motor_c, _ = _compile_iec61131_st_to_c(motor_st.replace("3000.0", "3123.0", 1))
    assert "3123.0f" in mut_motor_c and "3123.0f" not in motor_c
    mut_phys_c, _ = _compile_iec61131_st_to_c(physics_st.replace("0.002", "0.009", 1))
    assert "0.009f" in mut_phys_c and "0.009f" not in physics_c


@pytest.mark.fast
def test_pass68_all_19_staged_wasms_runtime_perf_and_interactive():
    """Verify all 19 Pass 68 WASMs in docs/assets/wasm/ pass zero-import, <= 25 ms/f perf,
    mode divergence, --harden, Xbox live kernel calls, GameCube Flipper MMIO writes,
    Symbolics n-ary DERIV/ELIZA REPL, and 100% app.js + SHA256SUMS.txt byte-exact sync."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm not present in standalone package checkout")
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    # 1. Syntax-check docs/app.js
    chk = subprocess.run([node_bin, "--check", str(DOCS_DIR / "app.js")], capture_output=True, text=True)
    assert chk.returncode == 0, f"node --check docs/app.js failed:\n{chk.stderr}"

    # 2. Verify 100% of SHA256SUMS.txt and docs/app.js WASM_MODULES entries match disk byte-for-byte
    sums_path = WASM_DIR / "SHA256SUMS.txt"
    assert sums_path.is_file(), f"Missing {sums_path}"
    sums_map = {}
    for ln in sums_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        h, fn = ln.split()
        sums_map[fn] = h
        disk_p = WASM_DIR / fn
        assert disk_p.is_file(), f"SHA256SUMS.txt references missing file: {fn}"
        assert hashlib.sha256(disk_p.read_bytes()).hexdigest() == h, f"SHA256SUMS.txt mismatch: {fn}"

    all_disk_wasms = {p.name for p in WASM_DIR.glob("*.wasm")}
    assert all_disk_wasms <= set(sums_map.keys()), f"WASM files missing from SHA256SUMS.txt: {sorted(all_disk_wasms - set(sums_map.keys()))}"

    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_js = read_all_frontend_js(DOCS_DIR)
    entries = re.findall(
        r'^\s*"?([\w-]+)"?:\s*\{\s*url:\s*"assets/wasm/([^"]+)"(.*?)(?=\n    "?[\w-]+"?:\s*\{\s*url:|\n  \};)',
        app_js,
        re.M | re.S,
    )
    assert len(entries) >= 84
    for key, fname, blk in entries:
        sm = re.search(r'sha256:\s*"([0-9a-f]{64})"', blk)
        assert sm, f"Missing sha256 for {key} in docs/app.js"
        disk_sha = hashlib.sha256((WASM_DIR / fname).read_bytes()).hexdigest()
        assert sm.group(1) == disk_sha, f"app.js SHA-256 mismatch for {key} ({fname})"
        assert sums_map.get(fname) == disk_sha, f"SHA256SUMS.txt mismatch for {fname}"

    # 3. Node.js runtime, <= 25 ms/f perf, mode divergence, --harden, Xbox/GC live HW & Symbolics REPL
    js = r"""
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const { performance } = require("perf_hooks");
const wasmDir = process.argv[1];
const files = JSON.parse(process.argv[2]);

(async () => {
  for (const fname of files) {
    const buf = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(buf);
    assert.strictEqual(WebAssembly.Module.imports(mod).length, 0, `${fname} must have 0 imports`);
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    assert.strictEqual(ex.janus_wasm_init() | 0, 1, `${fname} init failed`);

    // Warmup for V8 Liftoff->TurboFan tier-up, then median steady-state frame time (<= 25 ms/f)
    for (let f = 0; f < 15; f++) ex.janus_wasm_step_frame(0);
    const times = [];
    for (let f = 0; f < 20; f++) {
      const t0 = performance.now();
      ex.janus_wasm_step_frame(0);
      times.push(performance.now() - t0);
    }
    times.sort((a, b) => a - b);
    const msPerFrame = times[Math.floor(times.length / 2)];
    assert(msPerFrame <= 25.0, `${fname} median steady frame time too slow: ${msPerFrame.toFixed(2)} ms/f (> 25 ms/f)`);

    // Mode divergence check across all modes
    const nModes = fname === "ppc_mac_6100_g3_g4_g5.wasm" ? 4 : 3;
    const hashes = new Set();
    for (let m = 0; m < nModes; m++) {
      for (let f = 0; f < 4; f++) ex.janus_wasm_step_frame(m << 5);
      hashes.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
    }
    assert.strictEqual(hashes.size, nModes, `${fname} modes did not all diverge (${hashes.size}/${nModes})`);
    assert.strictEqual(ex.janus_wasm_get_fault_count() >>> 0, 0, `${fname} had guest faults`);
    assert.strictEqual(ex.janus_wasm_get_trap_count() >>> 0, 0, `${fname} had guest traps`);
    assert.strictEqual(ex.janus_wasm_get_fb_flags() >>> 0, 1, `${fname} must report flags=1 (zero scanlines)`);
    assert.strictEqual(ex.janus_wasm_get_audio_frames() >>> 0, 735, `${fname} expected 735 stereo audio frames`);
    assert.deepStrictEqual(
      [1, 2, 3, 4, 5].map((k) => ex.janus_wasm_inject_fault(k) | 0),
      [-2147483647, -2147483646, -2147483645, -2147483644, -2147483643],
      `${fname} --harden fault injection failed`
    );

    if (fname === "x86_xbox_nv2a_3d.wasm") {
      const p1 = ex.janus_wasm_get_gpu_packets() >>> 0;
      ex.janus_wasm_step_frame(0);
      const p2 = ex.janus_wasm_get_gpu_packets() >>> 0;
      assert(p1 > 0 && p2 > p1, `Xbox default.xbe must advance live kernel calls (${p1} -> ${p2})`);
    }
    if (fname === "ppc32_gamecube_wii_gx_3d.wasm") {
      const hw = ex.janus_wasm_get_gpu_packets() >>> 0;
      assert(hw >= 1000, `GameCube crater_crackdown.dol must emit live Flipper MMIO writes (got ${hw})`);
    }
  }

  // Symbolics 3600 interactive Lisp S-expr (n-ary DERIV, arithmetic) + ELIZA verification
  const symMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "symbolics_3600_lisp_machine.wasm")));
  const { exports: sym } = await WebAssembly.instantiate(symMod, {});
  assert.strictEqual(sym.janus_wasm_init() | 0, 1);
  for (const [inp, expectSubstr] of [
    ["(DERIV (* X X X) X)", "(* 3 (* X X))"],
    ["(+ (* 6 7) 1984)", "2026"],
    ["I FEEL LONELY", "ELIZA>"],
  ]) {
    const ptr = sym.janus_wasm_get_input_ptr() >>> 0;
    const raw = Buffer.from(inp, "utf8");
    const mem = new Uint8Array(sym.memory.buffer, ptr, 1024);
    mem.fill(0);
    mem.set(raw);
    assert((sym.janus_wasm_set_input_len(raw.length) | 0) >= 0);
    sym.janus_wasm_step_frame(0);
    const out = Buffer.from(sym.memory.buffer, sym.janus_wasm_get_output_ptr() >>> 0, sym.janus_wasm_get_output_len() >>> 0).toString("utf8");
    assert(out.includes(expectSubstr), `Symbolics '${inp}' missing '${expectSubstr}': ${out}`);
  }
  console.log("PASS68_ALL_19_WASMS_VERIFIED_OK");
})();
"""
    proc = subprocess.run(
        [node_bin, "-e", js, str(WASM_DIR), json.dumps(PASS68_WASM_FILES)],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert proc.returncode == 0, f"Node Pass 68 verification failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "PASS68_ALL_19_WASMS_VERIFIED_OK" in proc.stdout
