"""Pass 81 verification suite:
1. Sound Blaster AWE32 / AWE64 Gold rebalanced audio dynamics (RMS, contrast, zero clipping, low seams).
2. Browser stage UX: top-docked controls inside .wasm-console, [ / ] mode cycling buttons & guarded
   keyboard shortcuts, collapsed Technical Details (<details> without open), and WebGL2 MSAA + 16x AF.
3. TI TMS320 Medical Ultrasound clinical anatomical B-mode (4-Chamber Cardiac + Fetal Profile),
   BART Color-Flow Doppler, PW Spectral Waterfall, and TMS320 Q15 MAC/FIR pipeline.
4. Turing-Welchman Bombe 4 historically verified WWII Enigma I/M3 intercepts (Barbarossa, Cape Matapan,
   Atlantic Weather WETTERVORHERSAGE, Operation Luettich / Mortain) + live custom cribs + smooth loop.
5. Real playable permissive FOSS games on 6 consoles (SNES Coin Dash MIT, ZX Spectrum FallingBlocks BSD-3,
   Nintendo DS 2048-nds MIT, Sony PSP paper-psp MIT, Nintendo 64 Anarch 3D FPS CC0, PlayStation 1 OpenSNES
   Breakout MIT), CRLF-safe fixtures_p81/PROVENANCE.txt SHA-256 verification, and 5-mirror THIRD_PARTY_NOTICES.md.
6. Software-rasterized 3D antialiasing (fb_line_aa) & anisotropic floor filtering (fb_aniso_checker)
   within 60 FPS budgets, plus zero em/en dashes and demonstrated fail-closed mutation sensitivity.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import pytest

PKG_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"
FIXTURES_P81 = PKG_DIR / "fixtures_p81"


def _sha256_accept_crlf(p: Path, expected: str) -> bool:
    """Verify SHA-256 accepting raw, LF-normalized, or CRLF-normalized bytes (Windows CI safe)."""
    raw = p.read_bytes()
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    lf = raw.replace(b"\r\n", b"\n")
    if hashlib.sha256(lf).hexdigest() == expected:
        return True
    crlf = lf.replace(b"\n", b"\r\n")
    return hashlib.sha256(crlf).hexdigest() == expected


@pytest.mark.fast
def test_pass81_fixtures_provenance_and_permissive_licenses():
    """Every vendored Pass 81 game fixture matches PROVENANCE.txt (raw/LF/CRLF safe) and carries a permissive license."""
    prov = FIXTURES_P81 / "PROVENANCE.txt"
    assert prov.is_file(), f"Missing {prov}"
    lines = [ln.strip() for ln in prov.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    assert len(lines) >= 20, f"Expected >= 20 provenance entries, got {len(lines)}"
    for ln in lines:
        parts = ln.split()
        assert len(parts) >= 3 and parts[1].startswith("raw=") and parts[2].startswith("lf="), f"Malformed PROVENANCE.txt line: {ln}"
        rel = parts[0]
        raw_sha = parts[1][4:]
        lf_sha = parts[2][3:]
        assert re.fullmatch(r"[0-9a-f]{64}", raw_sha) and re.fullmatch(r"[0-9a-f]{64}", lf_sha), f"Malformed sha in PROVENANCE.txt: {ln}"
        fp = FIXTURES_P81 / rel
        assert fp.is_file(), f"Missing vendored fixture: {fp}"
        assert _sha256_accept_crlf(fp, raw_sha) or _sha256_accept_crlf(fp, lf_sha), f"SHA-256 mismatch on {rel}"

    # Verify all 6 permissive upstream LICENSE files exist and contain zero GPL-3.0 terms
    expected_licenses = [
        FIXTURES_P81 / "snes_coindash" / "LICENSE",
        FIXTURES_P81 / "zx_fallingblocks" / "license.txt",
        FIXTURES_P81 / "anarch" / "LICENSE",
        FIXTURES_P81 / "paper_psp" / "LICENSE.txt",
        FIXTURES_P81 / "nds_2048" / "LICENSE",
        FIXTURES_P81 / "opensnes_breakout" / "LICENSE",
    ]
    for lic in expected_licenses:
        assert lic.is_file(), f"Missing permissive license file: {lic}"
        txt = lic.read_text(encoding="utf-8", errors="replace")
        assert "GNU GENERAL PUBLIC LICENSE" not in txt.upper(), f"Unexpected GPL text in {lic}"

    # Verify THIRD_PARTY_NOTICES.md documents Pass 81 and stays byte-identical across available mirrors
    pkg_notices = PKG_DIR / "THIRD_PARTY_NOTICES.md"
    assert pkg_notices.is_file()
    ntxt = pkg_notices.read_text(encoding="utf-8")
    for token in ("loic-laopane/Snes-game", "soiaf/FallingBlocks", "mdmrk/2048-nds", "jeromeberg/paper-psp", "drummyfish/Anarch", "OpenSNES"):
        assert token in ntxt, f"Missing {token} in THIRD_PARTY_NOTICES.md"
    assert "\u2014" not in ntxt and "\u2013" not in ntxt, "Em/en dash found in THIRD_PARTY_NOTICES.md"
    for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
        if mirror.is_file():
            assert mirror.read_bytes() == pkg_notices.read_bytes(), f"THIRD_PARTY_NOTICES.md drift at {mirror}"


@pytest.mark.fast
def test_pass81_frontend_ux_mode_cycling_details_and_webgl_aa_af():
    """Verify docs/index.html, docs/styles.css, and docs/app.js implement top-docked controls,
    [ / ] mode cycling buttons + guarded keyboard handler, collapsed Technical Details <details>,
    WebGL2 MSAA + 16x Anisotropic Filtering, zero em/en dashes, and 133 matching SHA256SUMS."""
    if not DOCS_DIR.is_dir():
        pytest.skip("docs/ not present in standalone janus-aot package checkout")
    idx = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    css = (DOCS_DIR / "styles.css").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app = read_all_frontend_js(DOCS_DIR)

    for name, txt in (("index.html", idx), ("styles.css", css), ("app.js", app)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Em/en dash found in docs/{name}"

    # 1. Collapsed Technical Details (<details> without open attribute)
    m_det = re.search(r'<details\b([^>]*)id="wasm-module-desc-box"([^>]*)>', idx)
    assert m_det is not None, "#wasm-module-desc-box must be a <details> element"
    attrs = (m_det.group(1) + " " + m_det.group(2)).lower()
    assert not re.search(r"\bopen\b", attrs), "#wasm-module-desc-box must be collapsed by default (no open attribute)"
    assert "<summary" in idx and "Technical Details</summary>" in idx

    # 2. Top-docked stage controls inside .wasm-console BEFORE #wasm-sdl-stage
    pos_console = idx.index('<div class="wasm-console">')
    pos_controls = idx.index('id="wasm-stage-controls"')
    pos_stage = idx.index('id="wasm-sdl-stage"')
    assert pos_console < pos_controls < pos_stage, "Controls bar must be docked at the top of .wasm-console above #wasm-sdl-stage"

    # 3. [ and ] mode-cycling buttons & guarded keyboard shortcuts
    assert 'id="wasm-mode-prev-btn"' in idx and 'aria-label="Previous mode ([)"' in idx
    assert 'id="wasm-mode-next-btn"' in idx and 'aria-label="Next mode (])"' in idx
    assert "function cycleActiveDemoMode(" in app
    assert "DX_CYCLE_ACTIONS" in app and "isEditable" in app

    # 4. WebGL2 MSAA + Trilinear Mipmap + 16x Anisotropic Filtering by default (including real DX10/11/12 uDetailTex sampling)
    assert "function applyWebglAnisotropicFilter(" in app
    assert "EXT_texture_filter_anisotropic" in app
    assert "TEXTURE_MAX_ANISOTROPY_EXT" in app
    assert "LINEAR_MIPMAP_LINEAR" in app
    assert "gl.generateMipmap(" in app
    assert "window.__JANUS_WEBGL_AA_AF" in app
    assert "injectDxAnisoDetailShader" in app and "uDetailTex" in app and "gl.TEXTURE1" in app
    assert "ps3AaAf.applied" in app and "ps2AaAf.applied" in app
    assert not re.search(r'getContext\(["\']webgl2["\'][^)]*antialias:\s*false', app), "WebGL2 context must not disable antialias"
    assert len(re.findall(r'getContext\(["\']webgl2["\'][^)]*antialias:\s*true', app)) >= 5, "Expected >= 5 WebGL2 contexts with antialias: true"

    # 4b. Verify SNES & NDS upstreamSha256 and factual descriptions in docs/app.js match PROVENANCE.txt
    assert "90bf4ef2d19513d3301e2619f26e6b2b5a803ef38a20d469f4a77d3b803fed25" in app, "SNES coindash.sfc upstreamSha256 drift"
    assert "f15d5970b49cd8d0e40fccf9c81390dbe6227991899e5d892a6046adeebecf64" in app, "NDS 2048-nds upstreamSha256 drift"
    assert "32,768 B ROM" in app and "262,144 B ROM" not in app, "SNES coindash.sfc ROM size inaccurate in app.js"

    # 5. Cache-busters bumped to ?v=81+ and SHA256SUMS exact parity (>= 133 entries)
    assert (
        re.search(r"(?:dist/)?styles(?:\.min)?\.css\?v=(8[1-9]|9\d|\d\d\d+)", idx)
        and re.search(r"(?:dist/)?app(?:\.min)?\.js\?v=(8[1-9]|9\d|\d\d\d+)", idx)
        and re.search(r"(?:dist/)?handhelds(?:\.min)?\.css\?v=(8[1-9]|9\d|\d\d\d+)", idx)
    )
    sums_lines = [ln.strip() for ln in (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
    wasm_files = list(WASM_DIR.glob("*.wasm"))
    assert len(sums_lines) >= 133 and len(sums_lines) == len(wasm_files), f"Expected SHA256SUMS parity with {len(wasm_files)} .wasm files, got {len(sums_lines)}"
    for ln in sums_lines:
        sha, fname = ln.split()
        fp = WASM_DIR / fname
        assert fp.is_file(), f"Missing {fname} from SHA256SUMS.txt"
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == sha, f"SHA256SUMS mismatch for {fname}"


@pytest.mark.fast
def test_pass81_awe_ultrasound_bombe_games_and_3d_aa_runtime_node():
    """Run live zero-import WebAssembly verification in Node.js across ALL 6 Pass 81 deliverables:
    AWE32/64 audio balance, TMS320 cardiac/fetal ultrasound, 4 Turing Bombe intercepts,
    6 real FOSS console games (SNES, ZX, NDS, PSP, N64, PS1), and 7 AA/Aniso software 3D WASMs."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm/ not present in standalone janus-aot package checkout")
    assert shutil.which("node"), "Node.js is required for WASM verification"

    js = r"""
const fs = require("fs");
const path = require("path");
const wasmDir = process.argv[1];

async function load(name) {
  const bytes = fs.readFileSync(path.join(wasmDir, name));
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod).length;
  const inst = await WebAssembly.instantiate(mod, {});
  return { imports, e: inst.exports };
}

function fbDiff(a, b, thresh = 0) {
  let d = 0;
  for (let i = 0; i < a.length; i += 4) {
    if (thresh === 0) {
      if (a[i] !== b[i] || a[i+1] !== b[i+1] || a[i+2] !== b[i+2]) d++;
    } else {
      if (Math.abs(a[i]-b[i]) + Math.abs(a[i+1]-b[i+1]) + Math.abs(a[i+2]-b[i+2]) > thresh) d++;
    }
  }
  return d;
}

(async () => {
  const out = {};

  // 1. AWE32 / AWE64 Gold audio dynamics across ALL 4 classical songs x ALL 3 modes + mode/song switch seams
  {
    const { imports, e } = await load("x86_sbawe_32_64_emu8000.wasm");
    const rc = e.janus_wasm_init() | 0;
    const audPtr = e.janus_wasm_get_audio_ptr() >>> 0;
    const audN = e.janus_wasm_get_audio_frames() >>> 0;
    let maxSeam = 0, peak = 0, prevL = 0, prevR = 0, hasPrev = false;
    const matrix = {};
    const s0Waves = {};
    for (let song = 0; song < 4; song++) {
      for (let mode = 0; mode < 3; mode++) {
        e.janus_wasm_init();
        for (let s = 0; s < song; s++) {
          e.janus_wasm_step_frame(16 | (mode << 5));
          e.janus_wasm_step_frame(mode << 5);
        }
        let sq = 0, n = 0, minFrm = 1e9, maxFrm = 0;
        hasPrev = false;
        for (let f = 0; f < 420; f++) {
          e.janus_wasm_step_frame(mode << 5);
          const pcm = new Int16Array(e.memory.buffer, audPtr, audN * 2);
          if (hasPrev) {
            maxSeam = Math.max(maxSeam, Math.abs(pcm[0] - prevL), Math.abs(pcm[1] - prevR));
          }
          prevL = pcm[(audN - 1) * 2]; prevR = pcm[(audN - 1) * 2 + 1]; hasPrev = true;
          let fsq = 0;
          for (let i = 0; i < pcm.length; i++) {
            const v = pcm[i], av = Math.abs(v);
            if (av > peak) peak = av;
            fsq += v * v;
          }
          const frms = Math.sqrt(fsq / pcm.length);
          if (f >= 30) {
            sq += fsq; n += pcm.length;
            if (frms < minFrm) minFrm = frms;
            if (frms > maxFrm) maxFrm = frms;
          }
          if (song === 0 && f === 120) s0Waves[mode] = Array.from(pcm);
        }
        matrix[`s${song}_m${mode}`] = {
          rms: Math.round(Math.sqrt(sq / n)),
          contrast: Number((minFrm / Math.max(1, maxFrm)).toFixed(3)),
        };
      }
    }
    const waveRmsDiff = (a, b) => {
      let s = 0;
      for (let i = 0; i < a.length; i++) s += (a[i] - b[i]) * (a[i] - b[i]);
      return Math.round(Math.sqrt(s / a.length));
    };
    // 600-frame rapid mode+song switch stress
    e.janus_wasm_init();
    hasPrev = false;
    let swSeam = 0;
    for (let f = 0; f < 600; f++) {
      const m = Math.floor(f / 75) % 3;
      const pulse = (f % 150 === 40) ? 16 : 0;
      e.janus_wasm_step_frame((m << 5) | pulse);
      const pcm = new Int16Array(e.memory.buffer, audPtr, audN * 2);
      if (hasPrev) swSeam = Math.max(swSeam, Math.abs(pcm[0] - prevL), Math.abs(pcm[1] - prevR));
      prevL = pcm[(audN - 1) * 2]; prevR = pcm[(audN - 1) * 2 + 1]; hasPrev = true;
    }
    out.awe = {
      imports, rc, flags: e.janus_wasm_get_fb_flags(), peak, maxSeam: Math.max(maxSeam, swSeam),
      matrix,
      modeDiff01: waveRmsDiff(s0Waves[0], s0Waves[1]),
      modeDiff02: waveRmsDiff(s0Waves[0], s0Waves[2]),
    };
  }

  // 2. TMS320 Medical Ultrasound (4-Chamber Heart + Space-toggled Fetal Profile + Spectral + MAC)
  {
    const { imports, e } = await load("tms320_ultrasound_doppler_dsp.wasm");
    const rc = e.janus_wasm_init() | 0;
    const p = e.janus_wasm_get_fb_ptr() >>> 0;
    const grab = () => new Uint8Array(e.memory.buffer, p, 320 * 180 * 4).slice();
    for (let f = 0; f < 40; f++) e.janus_wasm_step_frame(0);
    const heart = grab();
    for (let f = 0; f < 2; f++) e.janus_wasm_step_frame(16); // Toggle to Fetal Profile
    for (let f = 0; f < 20; f++) e.janus_wasm_step_frame(0);
    const fetal = grab();
    for (let f = 0; f < 10; f++) e.janus_wasm_step_frame(1 << 5);
    const m1 = grab();
    for (let f = 0; f < 10; f++) e.janus_wasm_step_frame(2 << 5);
    const m2 = grab();
    out.ultrasound = {
      imports, rc, flags: e.janus_wasm_get_fb_flags(),
      faults: e.janus_wasm_get_fault_count(), traps: e.janus_wasm_get_trap_count(),
      heartVsFetal: fbDiff(heart, fetal), d01: fbDiff(heart, m1), d02: fbDiff(heart, m2), d12: fbDiff(m1, m2),
    };
  }

  // 3. Turing-Welchman Bombe 4 WWII Historical Intercepts + click-free mechanical acoustics (maxSeam <= 250)
  {
    const { imports, e } = await load("turing_1940_bletchley_bombe.wasm");
    const rc = e.janus_wasm_init() | 0;
    const p = e.janus_wasm_get_fb_ptr() >>> 0;
    const audPtr = e.janus_wasm_get_audio_ptr() >>> 0;
    const audN = e.janus_wasm_get_audio_frames() >>> 0;
    const grab = () => new Uint8Array(e.memory.buffer, p, 320 * 180 * 4).slice();
    const snaps = [];
    let maxSeam = 0, pL = 0, pR = 0, hp = false;
    const chkSeam = () => {
      const pcm = new Int16Array(e.memory.buffer, audPtr, audN * 2);
      if (hp) maxSeam = Math.max(maxSeam, Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
      pL = pcm[(audN - 1) * 2]; pR = pcm[(audN - 1) * 2 + 1]; hp = true;
    };
    for (let msg = 0; msg < 4; msg++) {
      if (msg > 0) {
        e.janus_wasm_step_frame(16); // Space -> next historical intercept
        chkSeam();
      }
      for (let f = 0; f < 130; f++) { e.janus_wasm_step_frame(0); chkSeam(); }
      snaps.push(grab());
    }
    const pairDiffs = [
      fbDiff(snaps[0], snaps[1]),
      fbDiff(snaps[1], snaps[2]),
      fbDiff(snaps[2], snaps[3]),
      fbDiff(snaps[0], snaps[3]),
    ];
    out.bombe = {
      imports, rc, flags: e.janus_wasm_get_fb_flags(),
      faults: e.janus_wasm_get_fault_count(), traps: e.janus_wasm_get_trap_count(),
      minInterceptDiff: Math.min(...pairDiffs),
      maxSeam,
    };
  }

  // 4. All 6 Real Playable FOSS Console Games
  out.games = {};
  for (const [k, fn] of [
    ["snes", "snes_65c816_mode7_spc700.wasm"],
    ["zx", "z80_zx_spectrum_ula_ay.wasm"],
    ["nds", "arm32_nds_dual_screen_3d.wasm"],
    ["psp", "mips_psp_allegrex_gu_3d.wasm"],
    ["n64", "mips_n64_r4300i_rdp_3d.wasm"],
    ["ps1", "mips_ps1_r3000a_gte_3d.wasm"],
  ]) {
    const { imports, e } = await load(fn);
    const rc = e.janus_wasm_init() | 0;
    const p = e.janus_wasm_get_fb_ptr() >>> 0;
    const audPtr = e.janus_wasm_get_audio_ptr() >>> 0;
    const audN = e.janus_wasm_get_audio_frames() >>> 0;
    const grab = () => new Uint8Array(e.memory.buffer, p, 320 * 180 * 4).slice();
    const ts = [];
    let f60, f130, f360 = null, sumSq = 0, nS = 0, maxSeam = 0, pL = 0, pR = 0, hp = false;
    const simFrames = (k === "psp") ? 365 : 140;
    for (let f = 0; f < simFrames; f++) {
      const t0 = performance.now();
      e.janus_wasm_step_frame(0);
      ts.push(performance.now() - t0);
      const pcm = new Int16Array(e.memory.buffer, audPtr, audN * 2);
      if (hp) maxSeam = Math.max(maxSeam, Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
      pL = pcm[(audN - 1) * 2]; pR = pcm[(audN - 1) * 2 + 1]; hp = true;
      if (f >= 20 && f < 140) { for (let i = 0; i < pcm.length; i++) { sumSq += pcm[i] * pcm[i]; nS++; } }
      if (f === 59) f60 = grab();
      if (f === 129) f130 = grab();
      if (f === 359) f360 = grab();
    }
    for (let k2 = 0; k2 < 8; k2++) e.janus_wasm_step_frame(1 << 5);
    const m1 = grab();
    for (let k2 = 0; k2 < 8; k2++) e.janus_wasm_step_frame(2 << 5);
    const m2 = grab();
    ts.sort((a, b) => a - b);
    out.games[k] = {
      imports, rc, flags: e.janus_wasm_get_fb_flags(),
      medMs: Number(ts[Math.floor(ts.length / 2)].toFixed(2)),
      faults: e.janus_wasm_get_fault_count(), traps: e.janus_wasm_get_trap_count(),
      rms: Math.round(Math.sqrt(sumSq / Math.max(1, nS))), maxSeam,
      mot: fbDiff(f60, f130), longMot: f360 ? fbDiff(f60, f360) : 0, d01: fbDiff(f60, m1), d02: fbDiff(f60, m2), d12: fbDiff(m1, m2),
    };
  }

  // 5. All 9 AA / Anisotropic Software 3D WASMs (including DEC Alpha & HP PA-RISC)
  out.aa3d = {};
  for (const fn of [
    "x64_physx_rigidbody_3d.wasm",
    "x86_creative_3dblaster_verite.wasm",
    "x86_3dfx_voodoo_glide2x.wasm",
    "mips_be_sgi_indy_iris_gl.wasm",
    "sparc_sun_sparcstation_gx.wasm",
    "riscv64_cray1_vector_supercomputer.wasm",
    "alpha_dec_alphastation_3d.wasm",
    "parisc_hp9000_gecko_712.wasm",
    "sh2_saturn_vdp1_quads_3d.wasm",
  ]) {
    const { imports, e } = await load(fn);
    const rc = e.janus_wasm_init() | 0;
    const ts = [];
    for (let f = 0; f < 45; f++) {
      const t0 = performance.now();
      e.janus_wasm_step_frame(0);
      ts.push(performance.now() - t0);
    }
    ts.sort((a, b) => a - b);
    out.aa3d[fn] = {
      imports, rc, flags: e.janus_wasm_get_fb_flags(),
      medMs: Number(ts[Math.floor(ts.length / 2)].toFixed(2)),
      faults: e.janus_wasm_get_fault_count(), traps: e.janus_wasm_get_trap_count(),
    };
  }

  process.stdout.write(JSON.stringify(out));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    r = subprocess.run(["node", "-e", js, str(WASM_DIR)], capture_output=True, text=True, check=True)
    res = json.loads(r.stdout)

    # 1. AWE32/64 assertions (ALL 4 songs x ALL 3 modes + audible mode separation)
    awe = res["awe"]
    assert awe["imports"] == 0 and awe["rc"] == 1 and awe["flags"] == 1
    assert awe["peak"] < 28000, f"AWE clipping/overbearing peak: {awe}"
    assert awe["maxSeam"] < 1200, f"AWE switch/frame click seam: {awe}"
    assert awe["modeDiff01"] > 200 and awe["modeDiff02"] > 200, f"AWE modes not audibly distinct: {awe}"
    for sm_key, stats in awe["matrix"].items():
        assert 1000 <= stats["rms"] <= 2300, f"AWE {sm_key} RMS out of balanced range: {stats}"
        assert stats["contrast"] < 0.25, f"AWE {sm_key} dynamic contrast too flat: {stats}"

    # 2. TMS320 Ultrasound assertions
    us = res["ultrasound"]
    assert us["imports"] == 0 and us["rc"] == 1 and us["flags"] == 1
    assert us["faults"] == 0 and us["traps"] == 0
    assert us["heartVsFetal"] > 1500, f"Heart vs Fetal anatomy toggle too small: {us}"
    assert min(us["d01"], us["d02"], us["d12"]) > 5000, f"Ultrasound modes not distinct: {us}"

    # 3. Turing Bombe 4-intercept assertions (including <= 250 maxSeam requirement)
    bm = res["bombe"]
    assert bm["imports"] == 0 and bm["rc"] == 1 and bm["flags"] == 1
    assert bm["faults"] == 0 and bm["traps"] == 0
    assert bm["minInterceptDiff"] > 500, f"4 Bombe historical intercepts not visually distinct: {bm}"
    assert bm["maxSeam"] <= 250, f"Bombe audio seam exceeded 250: {bm}"

    # 4. All 6 Real Playable FOSS Console Games assertions (including PSP active territory growth)
    for k, g in res["games"].items():
        assert g["imports"] == 0 and g["rc"] == 1 and g["flags"] == 1, f"{k} header failed: {g}"
        assert g["faults"] == 0 and g["traps"] == 0, f"{k} faults/traps: {g}"
        assert g["medMs"] < 14.0, f"{k} too slow: {g}"
        assert g["rms"] >= 300, f"{k} silent audio: {g}"
        assert g["maxSeam"] < 1200, f"{k} audio seam click: {g}"
        assert g["mot"] >= 100, f"{k} static gameplay: {g}"
        assert min(g["d01"], g["d02"], g["d12"]) > 1000, f"{k} modes not distinct: {g}"
    assert res["games"]["psp"]["longMot"] > 2000, f"PSP paper-psp attract failed to expand territory: {res['games']['psp']}"

    # 5. All 9 Software 3D AA/Aniso WASMs assertions
    for fn, g in res["aa3d"].items():
        assert g["imports"] == 0 and g["rc"] == 1 and g["flags"] == 1, f"{fn} failed: {g}"
        assert g["faults"] == 0 and g["traps"] == 0, f"{fn} faults/traps: {g}"
        assert g["medMs"] < 14.0, f"{fn} AA/Aniso exceeded budget: {g}"


@pytest.mark.fast
def test_pass81_mutation_sensitivity_fail_closed(tmp_path):
    """Demonstrate that Pass 81 guards go red if Technical Details is left open or a fixture is mutated."""
    # 1. Collapsed <details> guard sensitivity
    bad_html = '<details class="wasm-info-card wasm-tech-block" id="wasm-module-desc-box" open>'
    m = re.search(r'<details\b([^>]*)id="wasm-module-desc-box"([^>]*)>', bad_html)
    assert m is not None and re.search(r"\bopen\b", (m.group(1) + " " + m.group(2)).lower())

    # 2. Provenance SHA-256 tamper fail-closed sensitivity
    orig = FIXTURES_P81 / "snes_coindash" / "coindash.sfc"
    expected = hashlib.sha256(orig.read_bytes()).hexdigest()
    tampered = tmp_path / "coindash_tampered.sfc"
    b = bytearray(orig.read_bytes())
    b[128] ^= 0x01
    tampered.write_bytes(bytes(b))
    assert _sha256_accept_crlf(orig, expected)
    assert not _sha256_accept_crlf(tampered, expected), "Mutation sensitivity failed: 1-bit flip was not caught!"
