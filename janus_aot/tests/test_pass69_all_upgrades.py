"""Pass 69 verification suite covering all 16 upgraded WASMs across Flagship 3D Consoles (6),
Reversed MIL-STD-1750A Avionics / CUDA SM_89 PTX / Super-Res / Enterprise (5), and Quantum /
Cryptanalysis / Esoteric (5), plus DX12-Ultimate-first page reorder, OS-independent CRLF-safe
SHA-256 provenance across all 109 vendored permissive fixtures, zero em/en dashes, notices sync,
and live Node.js runtime, performance, and domain-correctness checks."""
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

PASS69_WASM_FILES = [
    # Lane 1: Flagship 3D Consoles (6)
    "mips_ps2_cubes_3d.wasm",
    "x86_64_ps5_prospero_rdna2_3d.wasm",
    "x86_64_ps4_orbis_gnm_3d.wasm",
    "mips_ps1_r3000a_gte_3d.wasm",
    "ppc64_xbox360_xenon_xenos_3d.wasm",
    "x64_xbox_one_series_xs_3d.wasm",
    # Lane 2: Reversed MIL-STD-1750A Avionics + CUDA PTX + Super-Res + Enterprise (5)
    "mil1750a_avionics_hud.wasm",
    "ptx_cuda_compute_3d.wasm",
    "x64_avx2_f16c_neural_sr_mfg.wasm",
    "vax_openvms_banking_3d.wasm",
    "ia64_epic_nonstop_3d.wasm",
    # Lane 3: Quantum, Cryptanalysis & Esoteric (5)
    "quantum_openqasm3_statevector.wasm",
    "turing_1940_bletchley_bombe.wasm",
    "babbage_1837_analytical_engine.wasm",
    "pendulum_reversible_cpu.wasm",
    "cm2_1987_hypercube_simd.wasm",
]

TEXT_EXTS = {
    ".c", ".h", ".cpp", ".hpp", ".cuh", ".cu", ".hlsl", ".hlsli",
    ".asm", ".s", ".inc", ".qasm", ".janus", ".py", ".txt", ".md",
    ".json", "",
}


def _sha256_matches_crlf_safe(path: Path, expected: str) -> bool:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    is_text = (
        path.suffix.lower() in TEXT_EXTS
        or path.name.upper().endswith("LICENSE")
        or path.name in ("COPYING", "UNLICENSE", "LICENSE.txt", "+BUILD_INFO", "copyright")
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
def test_pass69_fixture_provenance_sha256_all_lanes():
    """Verify exact 1:1 coverage, CRLF-safe SHA-256 integrity, and strictly permissive licenses
    across all 109 vendored Pass 69 fixtures (0 extra files, 0 GPL/LGPL, 0 hwinit_sequences)."""
    total_checked = 0
    for dirname, expected_count in [
        ("fixtures_p69_consoles", 92),
        ("fixtures_p69_avionics_gpu", 8),
        ("fixtures_p69_esoteric", 9),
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
            assert "GPL" not in rest.upper(), f"Forbidden GPL entry in {prov}: {line}"
            rel = None
            for tok in rest.split():
                cand = fdir / tok
                if "/" in tok and cand.is_file():
                    rel = tok
                    break
            assert rel is not None, f"Could not resolve fixture path in {prov}: {line}"
            assert rel not in seen_rels, f"Duplicate entry {rel} in {prov}"
            assert "hwinit_sequences" not in rel.lower(), f"Forbidden hwinit_sequences fixture: {rel}"
            seen_rels.add(rel)
            fpath = fdir / rel
            assert _sha256_matches_crlf_safe(fpath, expected_sha), f"SHA-256 mismatch for {fpath}"
            if "LICENSE" in fpath.name.upper() or fpath.name == "copyright":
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
    assert total_checked == 109


@pytest.mark.fast
def test_pass69_zero_em_en_dashes_notices_and_dx12_first_layout():
    """Enforce zero em/en dashes across Pass 69 builders, tests, notices, and website files;
    verify THIRD_PARTY_NOTICES.md Pass 69 attribution & sync; and verify DX12-Ultimate-first
    page reorder + auto-load in docs/index.html and docs/app.js."""
    targets = [
        PKG_DIR / "pass69_consoles_upgrades.py",
        PKG_DIR / "pass69_avionics_gpu_upgrades.py",
        PKG_DIR / "pass69_esoteric_upgrades.py",
        PKG_DIR / "tests" / "test_pass69_all_upgrades.py",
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
    assert "## 9. Pass 69" in notices_pkg
    for must_cite in (
        "glampert/ps2-homebrew",
        "badrrx/ProsperoCore",
        "PS4-OpenGNM/opengnm",
        "spicyjpeg/ps1-bare-metal",
        "xenosworks/xsdk",
        "microsoft/Xbox-ATG-Samples",
        "siboehm/SGEMM_CUDA",
        "nothings/stb",
        "libbz2.so.0.0.0",
        "libz.so.1.2.7",
        "openqasm/openqasm",
        "yokoyama-lab/PyJanus2PISA",
    ):
        assert must_cite in notices_pkg, f"Missing Pass 69 attribution for {must_cite} in THIRD_PARTY_NOTICES.md"

    if (DOCS_DIR / "app.js").is_file():
        for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
            assert mirror.read_text(encoding="utf-8") == notices_pkg, f"THIRD_PARTY_NOTICES.md out of sync: {mirror}"

        idx_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
        pos_live = idx_txt.find('id="live-wasm"')
        pos_matrix = idx_txt.find('id="matrix"')
        assert pos_live > 0 and pos_matrix > 0 and pos_live < pos_matrix, (
            "#live-wasm section must appear BEFORE #matrix in docs/index.html"
        )
        assert '<a class="skip-link" href="#live-wasm">' in idx_txt
        nav_m = re.search(r'<nav class="site-nav"[^>]*>(.*?)</nav>', idx_txt, re.S)
        assert nav_m and nav_m.group(1).find('href="#live-wasm"') < nav_m.group(1).find('href="#matrix"')
        bands = re.findall(r'<section class="band (band-[a-z]+)" id="([^"]+)"', idx_txt)
        assert len(bands) >= 6 and bands[0][1] == "live-wasm" and bands[1][1] == "matrix"
        for i in range(1, len(bands)):
            assert bands[i][0] != bands[i - 1][0], f"Adjacent identical band classes: {bands[i - 1]} and {bands[i]}"

        from janus_aot.tests._frontend_js import read_all_frontend_js
        app_txt = read_all_frontend_js(DOCS_DIR)
        assert "let dxCompare4Way = true;" in app_txt
        assert "let dxActiveApi = 12;" in app_txt
        assert "let dxUltimateAgility = true;" in app_txt
        assert 'defaultInput: "4-Way Compare"' in app_txt
        assert 'executeActiveWasm("dx_compare_4way")' in app_txt
        for key in ("ppc_mac_6100_g3_g4_g5", "apple_pippin_ppc603_qd3d"):
            m = re.search(rf"^    {key}:\s*\{{.*?^    \}},", app_txt, re.M | re.S)
            assert m, f"Missing {key} in docs/app.js"
            assert "turbo" not in m.group(0).lower(), f"Forbidden 'turbo' label in docs/app.js entry {key}"


@pytest.mark.fast
def test_pass69_all_16_staged_wasms_runtime_perf_and_domain_proofs():
    """Verify all 16 Pass 69 WASMs in docs/assets/wasm/ pass zero-import, <= 25 ms/f perf,
    3-mode divergence, --harden 5/5, MIL-STD-1750A reversed flight-stick pitch & clockwise left-bank
    horizon, OpenQASM 3.0 100% unitary Bell pair, Turing Bombe multi-stop crack, Pendulum DIR=-1
    uncompute, CM-2 12-dim non-zero bars, console live GPU packets, and 100% SHA-256 sync."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm not present in standalone package checkout")
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    chk = subprocess.run([node_bin, "--check", str(DOCS_DIR / "app.js")], capture_output=True, text=True)
    assert chk.returncode == 0, f"node --check docs/app.js failed:\n{chk.stderr}"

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
    assert all_disk_wasms <= set(sums_map.keys()), (
        f"WASM files missing from SHA256SUMS.txt: {sorted(all_disk_wasms - set(sums_map.keys()))}"
    )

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

    js = r"""
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const { performance } = require("perf_hooks");
const wasmDir = process.argv[1];
const files = JSON.parse(process.argv[2]);

const CONSOLE_PKT_FILES = new Set([
  "mips_ps2_cubes_3d.wasm",
  "x86_64_ps5_prospero_rdna2_3d.wasm",
  "x86_64_ps4_orbis_gnm_3d.wasm",
  "mips_ps1_r3000a_gte_3d.wasm",
  "ppc64_xbox360_xenon_xenos_3d.wasm",
  "x64_xbox_one_series_xs_3d.wasm",
]);

function fbBytes(ex) {
  const ptr = ex.janus_wasm_get_fb_ptr() >>> 0;
  const w = ex.janus_wasm_get_fb_w() >>> 0;
  const h = ex.janus_wasm_get_fb_h() >>> 0;
  return new Uint8Array(ex.memory.buffer, ptr, w * h * 4);
}

(async () => {
  for (const fname of files) {
    const buf = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(buf);
    assert.strictEqual(WebAssembly.Module.imports(mod).length, 0, `${fname} must have 0 imports`);
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    assert.strictEqual(ex.janus_wasm_init() | 0, 1, `${fname} init failed`);

    // Warmup for V8 Liftoff -> TurboFan tier-up, then steady-state median <= 25 ms/f (CPU-jitter safe)
    for (let f = 0; f < 20; f++) ex.janus_wasm_step_frame(0);
    const wallTimes = [];
    const cpuTimes = [];
    for (let f = 0; f < 20; f++) {
      const c0 = process.cpuUsage();
      const t0 = performance.now();
      ex.janus_wasm_step_frame(0);
      wallTimes.push(performance.now() - t0);
      const dc = process.cpuUsage(c0);
      cpuTimes.push((dc.user + dc.system) / 1000.0);
    }
    wallTimes.sort((a, b) => a - b);
    cpuTimes.sort((a, b) => a - b);
    const medWallMs = wallTimes[Math.floor(wallTimes.length / 2)];
    const medCpuMs = cpuTimes[Math.floor(cpuTimes.length / 2)];
    const effMs = Math.min(medWallMs, medCpuMs);
    assert(effMs <= 25.0, `${fname} median steady frame time too slow: wall=${medWallMs.toFixed(2)} ms/f cpu=${medCpuMs.toFixed(2)} ms/f`);

    // Live GPU packet advancement check for all 6 flagship consoles
    if (CONSOLE_PKT_FILES.has(fname)) {
      const p1 = ex.janus_wasm_get_gpu_packets() >>> 0;
      ex.janus_wasm_step_frame(0);
      const p2 = ex.janus_wasm_get_gpu_packets() >>> 0;
      assert(p1 > 0 && p2 > p1, `${fname} must advance live GPU packets (${p1} -> ${p2})`);
    }

    // 3-mode visual divergence
    const hashes = new Set();
    for (let m = 0; m < 3; m++) {
      for (let f = 0; f < 4; f++) ex.janus_wasm_step_frame(m << 5);
      hashes.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
    }
    assert.strictEqual(hashes.size, 3, `${fname} 3 modes did not all diverge (${hashes.size}/3)`);
    assert.strictEqual(ex.janus_wasm_get_fault_count() >>> 0, 0, `${fname} had guest faults`);
    assert.strictEqual(ex.janus_wasm_get_trap_count() >>> 0, 0, `${fname} had guest traps`);
    assert.strictEqual(ex.janus_wasm_get_fb_flags() >>> 0, 1, `${fname} must report flags=1 (zero scanlines)`);
    assert.strictEqual(ex.janus_wasm_get_audio_frames() >>> 0, 735, `${fname} expected 735 stereo audio frames`);
    assert.strictEqual(ex.janus_wasm_get_audio_rate() >>> 0, 44100, `${fname} expected 44100 Hz audio rate`);
    assert.deepStrictEqual(
      [1, 2, 3, 4, 5].map((k) => ex.janus_wasm_inject_fault(k) | 0),
      [-2147483647, -2147483646, -2147483645, -2147483644, -2147483643],
      `${fname} --harden fault injection failed`
    );
  }

  // 1. MIL-STD-1750A reversed flight-stick pitch + clockwise left-bank horizon + supersonic AB check
  const milMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "mil1750a_avionics_hud.wasm")));
  const runMil = async (mask, frames) => {
    const { exports: ex } = await WebAssembly.instantiate(milMod, {});
    assert.strictEqual(ex.janus_wasm_init() | 0, 1);
    for (let i = 0; i < frames; i++) ex.janus_wasm_step_frame(mask);
    return {
      pitch: ex.janus_wasm_get_pitch() | 0,
      roll: ex.janus_wasm_get_roll() | 0,
      alt: ex.janus_wasm_get_alt() | 0,
      mach: ex.janus_wasm_get_mach() | 0,
      fb: Buffer.from(fbBytes(ex)),
    };
  };
  const findHorizonY = (fb, x) => {
    for (let y = 40; y <= 130; y++) {
      const o = (y * 320 + x) * 4;
      if (fb[o] > fb[o + 2] + 20 && fb[o] > 60 && fb[o + 1] < 150) return y;
    }
    return -1;
  };
  const mBase = await runMil(0, 20);
  const mPush = await runMil(4, 20);       // bit2 (W/Up) -> push stick forward -> pitch DOWN, alt descends, horizon rises
  const mPull = await runMil(8, 20);       // bit3 (S/Down) -> pull stick back -> pitch UP, alt climbs
  const mPull7 = await runMil(8, 7);       // 7f -> horizon clearly drops inside PFD
  const mBankL = await runMil(1, 10);      // bit0 (A/Left) -> bank left -> horizon clockwise (left UP < right DOWN)
  const mBankR = await runMil(2, 10);      // bit1 (D/Right) -> bank right -> horizon CCW (left DOWN > right UP)
  const mAB = await runMil(16, 35);        // bit4 (Space) -> supersonic Mach >= 1.00
  const hyBase = findHorizonY(mBase.fb, 110);
  const hyPush = findHorizonY(mPush.fb, 110);
  const hyPull = findHorizonY(mPull7.fb, 110);
  const hyBL_L = findHorizonY(mBankL.fb, 60);
  const hyBL_R = findHorizonY(mBankL.fb, 160);
  const hyBR_L = findHorizonY(mBankR.fb, 60);
  const hyBR_R = findHorizonY(mBankR.fb, 160);
  assert(mPush.pitch < mBase.pitch && mPush.alt < mBase.alt && hyPush > 0 && hyPush < hyBase, "MIL-1750A bit2 (W/Up) must pitch nose DOWN");
  assert(mPull.pitch > mBase.pitch && mPull.alt > mBase.alt && hyPull > hyBase, "MIL-1750A bit3 (S/Down) must pitch nose UP");
  assert(mBankL.roll < 0 && hyBL_L > 0 && hyBL_R > 0 && hyBL_L < hyBL_R, "MIL-1750A left bank must tilt horizon clockwise");
  assert(mBankR.roll > 0 && hyBR_L > 0 && hyBR_R > 0 && hyBR_L > hyBR_R, "MIL-1750A right bank must tilt horizon CCW");
  assert(mAB.mach >= 100, `MIL-1750A afterburner must reach Mach >= 1.00 (got ${mAB.mach})`);

  // 2. OpenQASM 3.0 unitary Bell pair + Toffoli + invalid rejection check
  const oqMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "quantum_openqasm3_statevector.wasm")));
  const { exports: oq } = await WebAssembly.instantiate(oqMod, {});
  assert.strictEqual(oq.janus_wasm_init() | 0, 1);
  const runOq = (src) => {
    const ptr = oq.janus_wasm_get_input_ptr() >>> 0;
    const raw = Buffer.from(src, "utf8");
    const mem = new Uint8Array(oq.memory.buffer, ptr, 1024);
    mem.fill(0);
    mem.set(raw);
    const rc = oq.janus_wasm_set_input_len(raw.length) | 0;
    oq.janus_wasm_step_frame(0);
    const out = Buffer.from(oq.memory.buffer, oq.janus_wasm_get_output_ptr() >>> 0, oq.janus_wasm_get_output_len() >>> 0).toString("utf8");
    return { rc, out };
  };
  const bell = runOq("OPENQASM 3.0;\nqubit[4] q;\nh q[0];\ncx q[0], q[1];");
  assert(bell.rc >= 0 && bell.out.includes("|0000>=50.0%") && bell.out.includes("|0011>=50.0%"), `OpenQASM Bell pair failed: ${bell.out}`);
  const toff = runOq("OPENQASM 3.0;\nqubit[4] q;\nx q[0]; x q[1];\nccx q[0], q[1], q[2];\nh q[3];");
  assert(toff.rc >= 0 && toff.out.includes("|0111>=50.0%") && toff.out.includes("|1111>=50.0%"), `OpenQASM Toffoli failed: ${toff.out}`);
  const badOq = runOq("OPENQASM 3.0;\nqubit[4] q;\nbogusgate q[0];");
  assert.strictEqual(badOq.rc, -1, "OpenQASM invalid gate must fail closed (rc=-1)");

  // 3. Turing Bombe multi-stop HELLOENIGMAWORLD + WETTERVORHERSAGEBERLIN crack check
  const tbMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "turing_1940_bletchley_bombe.wasm")));
  const { exports: tb } = await WebAssembly.instantiate(tbMod, {});
  assert.strictEqual(tb.janus_wasm_init() | 0, 1);
  for (const crib of ["WETTERVORHERSAGEBERLIN", "HELLOENIGMAWORLD", "AUFKLXABTEILUNGXVONXKURTI"]) {
    const ptr = tb.janus_wasm_get_input_ptr() >>> 0;
    const raw = Buffer.from(crib, "utf8");
    const mem = new Uint8Array(tb.memory.buffer, ptr, 1024);
    mem.fill(0);
    mem.set(raw);
    assert((tb.janus_wasm_set_input_len(raw.length) | 0) >= 0, `Bombe rejected crib ${crib}`);
    tb.janus_wasm_step_frame(0);
    const out = Buffer.from(tb.memory.buffer, tb.janus_wasm_get_output_ptr() >>> 0, tb.janus_wasm_get_output_len() >>> 0).toString("utf8");
    assert(out.includes(`DEC=${crib}`), `Bombe crack mismatch for ${crib}: ${out}`);
  }

  // 4. Pendulum DIR=-1 uncompute check across Mode 2 (must not freeze after Space flip)
  const penMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "pendulum_reversible_cpu.wasm")));
  const { exports: pen } = await WebAssembly.instantiate(penMod, {});
  assert.strictEqual(pen.janus_wasm_init() | 0, 1);
  for (let i = 0; i < 12; i++) pen.janus_wasm_step_frame(2 << 5);
  pen.janus_wasm_step_frame((2 << 5) | 16); // Space flips DIR=-1
  const penP1 = pen.janus_wasm_get_gpu_packets() >>> 0;
  for (let i = 0; i < 30; i++) pen.janus_wasm_step_frame(2 << 5);
  const penP2 = pen.janus_wasm_get_gpu_packets() >>> 0;
  assert(penP2 > penP1, `Pendulum Mode 2 froze after Space DIR=-1 flip (${penP1} -> ${penP2})`);

  // 5. CM-2 Mode 2 12D hypercube router non-zero bar check (ALL 12 bars D0..D11 must exceed flat floor bh=3)
  const cmMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "cm2_1987_hypercube_simd.wasm")));
  const { exports: cm } = await WebAssembly.instantiate(cmMod, {});
  assert.strictEqual(cm.janus_wasm_init() | 0, 1);
  for (let i = 0; i < 20; i++) cm.janus_wasm_step_frame(2 << 5);
  const cmFb = fbBytes(cm);
  const barHeights = [];
  for (let d = 0; d < 12; d++) {
    const cx = 13 + d * 16 + 6;
    let h = 0;
    for (let y = 159; y >= 132; y--) {
      const o = (y * 320 + cx) * 4;
      if (cmFb[o] > 140) h++;
      else break;
    }
    barHeights.push(h);
  }
  assert(barHeights.every((h) => h >= 6), `CM-2 Mode 2 12D bars must all be non-zero (>3px floor), got ${JSON.stringify(barHeights)}`);

  console.log("PASS69_ALL_16_WASMS_VERIFIED_OK");
})();
"""
    proc = subprocess.run(
        [node_bin, "-e", js, str(WASM_DIR), json.dumps(PASS69_WASM_FILES)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"Node Pass 69 verification failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "PASS69_ALL_16_WASMS_VERIFIED_OK" in proc.stdout
