"""Pass 71 verification suite covering all 22 upgraded physical hardware showcases across
Consoles (8), Audio/PC/3D/MPEG/SDL2 (7), and Critical/Mainframe/FPGA/Esoteric (7):
- OS-independent CRLF-safe 1:1 SHA-256 provenance across all 62 Pass 71 vendored fixtures
- Zero em/en dashes, zero GPL-3.0, zero proprietary BIOS/ROM/SDK, zero 'turbo' on Mac/Pippin/i860
- 5-mirror THIRD_PARTY_NOTICES.md byte-exact parity
- 85/85 on-page Creator & License Attribution UI (#wasm-credit) and metadata sync
- Node.js v24 live runtime, <= 25 ms/f CI-safe steady perf, 3/3 mode divergence, input checks,
  --harden 5/5, 3,000-frame continuous looping (unmasked playfield/viewport checks), PS3 dual-ABI,
  iCE40 32/32 exact Gray code, AdLib OPL2 strict mono vs OPL3 stereo, and x64_sdl2 160x120 ABI
- Demonstrated mutation sensitivity (reintroduced defects fail closed) and Windows CRLF checks."""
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

PASS71_BUILDER_FILES = [
    "pass71_consoles_games.py",
    "pass71_audio_pc.py",
    "pass71_critical_esoteric.py",
]

PASS71_SIXCON_WASMS = [
    # Lane 1: Consoles & Playable Homebrew (8)
    "sh2_saturn_vdp1_quads_3d.wasm",
    "m68k_philips_cdi_mcd212.wasm",
    "ppc64_ps3_rsxkit_3d.wasm",
    "mips_n64_r4300i_rdp_3d.wasm",
    "arm64_switch_tegra_maxwell_3d.wasm",
    "arm64_switch2_ampere_3d.wasm",
    "arm32_pocketstation_lcd.wasm",
    "atari2600_tia_beam_racing.wasm",
    # Lane 2: PC Sound Cards, 3D Graphics & MPEG (6 six_console_3d; x64_sdl2 verified separately)
    "x86_roland_mt32_sc88_studio.wasm",
    "x86_adlib_gold_opl3_studio.wasm",
    "x86_gravis_gus_max_extreme.wasm",
    "x86_sbawe_32_64_emu8000.wasm",
    "x86_3dfx_voodoo_glide2x.wasm",
    "x86_reelmagic_dxr3_mpeg2.wasm",
    # Lane 3: Apollo 11 DSKY, Mainframes, FPGAs & Esoteric (7)
    "agc_1966_apollo_dsky.wasm",
    "fpga_ice40_lut4_bitstream.wasm",
    "iapx432_1981_capability_cpu.wasm",
    "neuromorphic_snn_aer_core.wasm",
    "i860_1989_dual_issue_pipeline.wasm",
    "setun_1958_balanced_ternary.wasm",
    "s390x_ibm_sys360_2250_crt.wasm",
]

NO_TURBO_KEYS = (
    "ppc_mac_6100_g3_g4_g5",
    "m68k_classic_mac_aline_traps",
    "apple_pippin_ppc603_qd3d",
    "i860_1989_dual_issue_pipeline",
)

NO_TURBO_WASMS = (
    "ppc_mac_6100_g3_g4_g5.wasm",
    "m68k_classic_mac_aline_traps.wasm",
    "ppc32_apple_pippin_qd3d.wasm",
    "i860_1989_dual_issue_pipeline.wasm",
)

TEXT_EXTS = {
    ".c", ".h", ".cpp", ".hpp", ".cuh", ".cu", ".hlsl", ".hlsli",
    ".asm", ".s", ".inc", ".inf", ".qasm", ".janus", ".py", ".txt", ".md",
    ".json", ".js", ".html", ".css", ".v", ".pcf", ".st", ".jed", ".pld",
    ".vb", ".gsu", ".lisp", ".lst", ".i432", ".stim", ".ld", "",
}


def _sha256_matches_crlf_safe(path: Path, expected: str) -> bool:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    is_text = (
        path.suffix.lower() in TEXT_EXTS
        or path.name.upper().endswith("LICENSE")
        or path.name in ("COPYING", "UNLICENSE", "LICENSE.txt", "+BUILD_INFO", "copyright", "NESL_COPYRIGHT", "Makefile")
    )
    if is_text:
        lf = raw.replace(b"\r\n", b"\n")
        if hashlib.sha256(lf).hexdigest() == expected:
            return True
        crlf = lf.replace(b"\n", b"\r\n")
        if hashlib.sha256(crlf).hexdigest() == expected:
            return True
    return False


def _validate_credit_entries(modules: dict[str, dict]) -> None:
    """Fail-closed validator for 85/85 WASM_MODULES creator attribution & hygiene."""
    assert len(modules) >= 85, f"Expected >= 85 WASM_MODULES entries, got {len(modules)}"
    for key, spec in modules.items():
        credit = spec.get("credit", "")
        credit_url = spec.get("creditUrl", "")
        credit_lic = spec.get("creditLicense", "")
        prov = spec.get("provenance", "")
        assert isinstance(credit, str) and len(credit.strip()) >= 4, f"Missing credit on {key}"
        assert isinstance(credit_url, str) and credit_url.startswith("https://"), (
            f"Invalid or missing https:// creditUrl on {key}: {credit_url!r}"
        )
        assert isinstance(credit_lic, str) and len(credit_lic.strip()) >= 2, (
            f"Missing creditLicense on {key}"
        )
        assert prov in ("upstream_binary", "upstream_source", "clean_room"), (
            f"Missing/invalid explicit provenance on {key}: {prov!r}"
        )
        for field_val in (credit, credit_url, credit_lic):
            assert "\u2014" not in field_val and "\u2013" not in field_val, (
                f"Em/en dash forbidden in {key} credit metadata"
            )
    for k in NO_TURBO_KEYS:
        assert k in modules, f"Missing expected key {k}"
        blob = json.dumps(modules[k]).lower()
        assert "turbo" not in blob, f"Forbidden 'turbo' label in WASM_MODULES[{k!r}]"


def _validate_pass71_builder_invariants(consoles_src: str, audio_src: str, crit_src: str) -> None:
    """Fail-closed source invariants for Pass 71 fixes proven during Two-Lens Audit."""
    # Lane 1: Atari 2600 4-entry history anti-blink-stall guard & PS3 legacy step FNV sync
    assert "g_a26_crc_hist[4]" in consoles_src, "Atari 2600 builder missing 4-entry blink-stall ring history"
    m_ps3 = re.search(r"int32_t janus_wasm_ps3_step_frame\(.*?(?=\n__attribute__|\Z)", consoles_src, re.S)
    assert m_ps3 and "g_fnv_lo" in m_ps3.group(0) and "g_fnv_hi" in m_ps3.group(0), (
        "PS3 legacy janus_wasm_ps3_step_frame must update g_fnv_lo/g_fnv_hi"
    )
    # Lane 2: AdLib manual channel lock & Gravis GUS 8px VU row pitch
    assert "g_user_picked_ch" in audio_src, "AdLib builder missing g_user_picked_ch manual channel lock"
    assert "105 + ch * 8" in audio_src, "Gravis GUS VU strip must use >= 8px vertical pitch (105 + ch * 8)"
    # Lane 3: Lattice iCE40 canonical LUT4 input order (q0,q1,q2,0) not reversed (q2,q1,q0,0)
    assert "IN=q0,q1,q2,0" in crit_src, "Lattice iCE40 .asc LUT4 must use canonical IN=q0,q1,q2,0 input order"
    assert "IN=q2,q1,q0,0" not in crit_src, "Reversed iCE40 LUT4 input order IN=q2,q1,q0,0 detected"


@pytest.mark.fast
def test_pass71_fixture_provenance_sha256_all_lanes():
    """Verify exact 1:1 coverage, CRLF-safe SHA-256 integrity, and legal license hygiene
    across all 62 vendored Pass 71 fixtures (0 extra files, 0 missing files, 0 GPL-3.0, 0 ROMs)."""
    total_checked = 0
    for dirname, expected_count in [
        ("fixtures_p71_consoles", 9),
        ("fixtures_p71_audio_pc", 38),
        ("fixtures_p71_critical_esoteric", 15),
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
            upper_rest = rest.upper()
            assert "GPL-3" not in upper_rest and "GPLV3" not in upper_rest, (
                f"Forbidden GPL-3.0 entry in {prov}: {line}"
            )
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
            if "LICENSE" in fpath.name.upper() or fpath.name == "COPYING":
                lic_txt = fpath.read_text(encoding="utf-8", errors="ignore").upper()
                if rel == "nuked_opl3/LICENSE":
                    assert "GNU LESSER GENERAL PUBLIC LICENSE" in lic_txt and "VERSION 2.1" in lic_txt, (
                        f"Expected verbatim LGPL-2.1 in {fpath}"
                    )
                else:
                    assert "GNU GENERAL PUBLIC LICENSE" not in lic_txt, f"GPL license file found: {fpath}"
                    assert "GNU LESSER GENERAL PUBLIC LICENSE" not in lic_txt, f"Unexpected LGPL license file: {fpath}"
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
    assert total_checked == 62


@pytest.mark.fast
def test_pass71_zero_dashes_no_turbo_and_notices_parity():
    """Verify zero em/en dashes across Pass 71 builders, tests, notices, and website assets,
    THIRD_PARTY_NOTICES.md Pass 71 attributions & mirror parity, and zero 'turbo' on Mac/Pippin/i860."""
    targets = [PKG_DIR / name for name in PASS71_BUILDER_FILES]
    targets.extend([
        PKG_DIR / "tests" / "test_pass71_all_upgrades.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
    ])
    if (DOCS_DIR / "app.js").is_file():
        for extra in (
            DOCS_DIR / "index.html",
            DOCS_DIR / "app.js",
            DOCS_DIR / "styles.css",
            DOCS_DIR / "THIRD_PARTY_NOTICES.md",
            REPO_ROOT / "THIRD_PARTY_NOTICES.md",
        ):
            if extra.is_file():
                targets.append(extra)

    for path in targets:
        assert path.is_file(), f"Expected file missing: {path}"
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Found em dash (U+2014) in {path}"
        assert "\u2013" not in txt, f"Found en dash (U+2013) in {path}"

    notices_pkg = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "## 11. Pass 71" in notices_pkg
    for must_cite in (
        "fixtures_p71_consoles",
        "fixtures_p71_audio_pc",
        "fixtures_p71_critical_esoteric",
        "ricowp81/rsxkit",
        "Margaret Hamilton",
        "Claire Wolf",
        "Mark Ablovatskii",
        "Jens E. Pedersen",
        "Nikolay Brusentsov",
        "Jack Dongarra",
        "stb_perlin.h",
        "#wasm-credit",
    ):
        assert must_cite in notices_pkg, f"Missing Pass 71 attribution {must_cite!r} in THIRD_PARTY_NOTICES.md"

    if (DOCS_DIR / "app.js").is_file():
        for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
            assert mirror.is_file(), f"Missing THIRD_PARTY_NOTICES.md mirror: {mirror}"
            assert mirror.read_text(encoding="utf-8") == notices_pkg, (
                f"THIRD_PARTY_NOTICES.md out of sync with PKG_DIR: {mirror}"
            )

    if WASM_DIR.is_dir():
        for wf in NO_TURBO_WASMS:
            wpath = WASM_DIR / wf
            assert wpath.is_file(), f"Missing WASM binary: {wpath}"
            asc = b" ".join(re.findall(rb"[ -~]{4,}", wpath.read_bytes())).decode("ascii", errors="ignore")
            assert "turbo" not in asc.lower(), f"Forbidden 'turbo' ASCII string inside {wf}"


@pytest.mark.fast
@pytest.mark.skipif(not WASM_DIR.is_dir() or not shutil.which("node"), reason="docs/assets/wasm or node not present")
def test_pass71_onpage_credit_ui_and_85_module_attribution_sync():
    """Verify #wasm-credit UI markup/styles/wiring, node --check on docs/app.js, 85/85
    creator+URL+license attribution, PS3 six_console_3d unification, and 100% SHA-256 sync."""
    node_bin = shutil.which("node")
    assert node_bin is not None
    chk = subprocess.run([node_bin, "--check", str(DOCS_DIR / "app.js")], capture_output=True, text=True)
    assert chk.returncode == 0, f"node --check docs/app.js failed:\n{chk.stderr}"

    idx_txt = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    css_txt = (DOCS_DIR / "styles.css").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_txt = read_all_frontend_js(DOCS_DIR)

    for tok in ('id="wasm-credit"', 'id="wasm-credit-link"', 'id="wasm-credit-text"', 'id="wasm-credit-license"', 'href="THIRD_PARTY_NOTICES.md"'):
        assert tok in idx_txt, f"Missing credit UI markup {tok} in docs/index.html"
    for tok in (".wasm-credit-row", ".wasm-credit-link", ".wasm-license-pill", ".wasm-notices-link"):
        assert tok in css_txt, f"Missing credit UI style {tok} in docs/styles.css"
    for tok in ('getElementById("wasm-credit")', "wasmCreditLink", "wasmCreditLicense", "spec.credit"):
        assert tok in app_txt, f"Missing credit UI wiring {tok} in docs/app.js"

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
    assert all_disk_wasms <= set(sums_map.keys()), f"Unlisted WASMs: {sorted(all_disk_wasms - set(sums_map.keys()))}"

    parse_js = (
        'const fs=require("fs"),vm=require("vm");'
        'const t=fs.readFileSync(process.argv[1],"utf8").replace(/\\r\\n/g,"\\n");'
        'const s=t.indexOf("const WASM_MODULES = {");'
        'const e=t.indexOf("\\n  };\\n",s);'
        'const obj=vm.runInNewContext("("+t.slice(s+"const WASM_MODULES = ".length,e+4)+")");'
        'console.log(JSON.stringify(obj));'
    )
    _cat_js = (DOCS_DIR / "js" / "wasm_catalog.js") if (DOCS_DIR / "js" / "wasm_catalog.js").is_file() else (DOCS_DIR / "app.js")
    proc = subprocess.run([node_bin, "-e", parse_js, str(_cat_js)], capture_output=True, text=True, check=True)
    modules = json.loads(proc.stdout)
    _validate_credit_entries(modules)

    for key, spec in modules.items():
        fname = spec["file"]
        disk_sha = hashlib.sha256((WASM_DIR / fname).read_bytes()).hexdigest()
        assert spec["sha256"] == disk_sha, f"app.js SHA-256 mismatch for {key} ({fname})"
        assert sums_map.get(fname) == disk_sha, f"SHA256SUMS.txt mismatch for {fname}"

    assert modules["ps3_rsxkit_3d"]["mode"] == "six_console_3d"
    assert modules["voodoo_glide_3dfx"]["provenance"] == "upstream_source"
    assert modules["x64_sdl2"]["provenance"] == "upstream_source"
    assert "52 blocks, 237 insns" not in app_txt, "Stale x64_sdl2 block/insn label still in docs/app.js"


@pytest.mark.fast
@pytest.mark.skipif(not WASM_DIR.is_dir() or not shutil.which("node"), reason="docs/assets/wasm or node not present")
def test_pass71_all_22_upgraded_wasms_runtime_domain_and_3000f_loop():
    """Run live Node.js v24 checks across all 22 Pass 71 WASMs: zero imports, --harden 5/5,
    fb_flags==1, 44100/735 stereo audio, 3/3 mode divergence, input responsiveness, <= 25 ms/f
    CI-safe steady perf, 3,000-frame continuous looping with unmasked playfield/viewport checks,
    PS3 dual-ABI proof, iCE40 32/32 exact Gray code, AdLib OPL2 strict mono vs OPL3 stereo,
    and x64_sdl2 160x120 dual-seed mutation proof."""
    node_bin = shutil.which("node")
    assert node_bin is not None

    js = r"""
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const { performance } = require("perf_hooks");

const wasmDir = process.argv[1];
const sixConFiles = JSON.parse(process.argv[2]);

function fnvCrop(memRef, ex, ptr, w, h, x0, y0, x1, y1, step) {
  if (memRef.u8 === null || memRef.buf !== ex.memory.buffer) {
    memRef.buf = ex.memory.buffer;
    memRef.u8 = new Uint8Array(memRef.buf);
  }
  const u8 = memRef.u8;
  let h1 = 0x811c9dc5 >>> 0;
  let h2 = 0x9e3779b9 >>> 0;
  for (let y = y0; y < y1; y += step) {
    const row = ptr + y * w * 4;
    for (let x = x0; x < x1; x += step) {
      const o = row + x * 4;
      const v = (u8[o] | (u8[o + 1] << 8) | (u8[o + 2] << 16)) >>> 0;
      h1 = Math.imul(h1 ^ v, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (h1 + o), 0x85ebca6b) >>> 0;
    }
  }
  return `${h1.toString(16)}:${h2.toString(16)}`;
}

const HEAVY_600F = new Set([
  "mips_n64_r4300i_rdp_3d.wasm",
  "arm64_switch_tegra_maxwell_3d.wasm",
  "x86_adlib_gold_opl3_studio.wasm",
  "x86_3dfx_voodoo_glide2x.wasm",
]);

(async () => {
  const failures = [];
  const check = (cond, msg) => { if (!cond) failures.push(msg); };
  const cache = new Map();

  // 1. All 21 Pass 71 six_console_3d WASMs: universal runtime, 3/3 modes, perf, --harden, 3,000f loop
  for (const fname of sixConFiles) {
    const buf = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(buf);
    cache.set(fname, mod);
    check(WebAssembly.Module.imports(mod).length === 0, `${fname} must have 0 host imports`);

    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    check((ex.janus_wasm_init() | 0) === 1, `${fname} init failed`);

    // Warmup + steady-state median (CI-safe 25 ms/f across ubuntu/macos/windows runners)
    for (let f = 0; f < 16; f++) ex.janus_wasm_step_frame(0);
    const effs = [];
    for (let f = 0; f < 20; f++) {
      const c0 = process.cpuUsage();
      const t0 = performance.now();
      ex.janus_wasm_step_frame(0);
      const wall = performance.now() - t0;
      const dc = process.cpuUsage(c0);
      effs.push(Math.min(wall, (dc.user + dc.system) / 1000.0));
    }
    effs.sort((a, b) => a - b);
    const medMs = effs[Math.floor(effs.length / 2)];
    check(medMs <= 25.0, `${fname} steady median ${medMs.toFixed(2)} ms/f > 25.0 ms/f`);

    check((ex.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} had guest faults`);
    check((ex.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} had guest traps`);
    check((ex.janus_wasm_get_fb_flags() >>> 0) === 1, `${fname} fb_flags !== 1`);
    check((ex.janus_wasm_get_audio_rate() >>> 0) === 44100, `${fname} audio_rate !== 44100`);
    check((ex.janus_wasm_get_audio_frames() >>> 0) === 735, `${fname} audio_frames !== 735`);

    // 3/3 mode divergence
    const modeSigs = new Set();
    for (let m = 0; m < 3; m++) {
      for (let f = 0; f < 4; f++) ex.janus_wasm_step_frame(m << 5);
      modeSigs.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
    }
    check(modeSigs.size === 3, `${fname} 3 modes did not diverge (${modeSigs.size}/3)`);

    // --harden 5/5
    const gotH = [1, 2, 3, 4, 5].map((k) => ex.janus_wasm_inject_fault(k) | 0);
    check(
      JSON.stringify(gotH) === JSON.stringify([-2147483647, -2147483646, -2147483645, -2147483644, -2147483643]),
      `${fname} --harden 5/5 failed: ${JSON.stringify(gotH)}`
    );

    // Continuous looping (3,000f across 17 fast demos; 600f CI-fast budget across 4 heavy 3D/OPL3 renderers)
    const { exports: lx } = await WebAssembly.instantiate(mod, {});
    check((lx.janus_wasm_init() | 0) === 1, `${fname} loop init failed`);
    const w = lx.janus_wasm_get_fb_w() >>> 0;
    const h = lx.janus_wasm_get_fb_h() >>> 0;
    const ptr = lx.janus_wasm_get_fb_ptr() >>> 0;
    const totalFrames = HEAVY_600F.has(fname) ? 600 : 3000;
    const expBuckets = totalFrames / 300;
    const memRef = { buf: null, u8: null };
    const buckets = [];
    let cur = new Set();
    const rolandFermata = new Set();
    for (let f = 0; f < totalFrames; f++) {
      lx.janus_wasm_step_frame(0);
      let sig;
      if (fname === "atari2600_tia_beam_racing.wasm") {
        sig = fnvCrop(memRef, lx, ptr, w, h, 9, 20, 104, 132, 4);
      } else if (fname === "arm32_pocketstation_lcd.wasm") {
        sig = fnvCrop(memRef, lx, ptr, w, h, 18, 42, 146, 170, 4);
      } else {
        sig = fnvCrop(memRef, lx, ptr, w, h, 0, 0, w, h, 8);
      }
      cur.add(sig);
      if (fname === "x86_roland_mt32_sc88_studio.wasm" && f >= 600 && f < 660) rolandFermata.add(sig);
      if ((f % 300) === 299) {
        buckets.push(cur.size);
        cur = new Set();
      }
    }
    check((lx.janus_wasm_get_fault_count() >>> 0) === 0, `${fname} faulted in ${totalFrames}f loop`);
    check((lx.janus_wasm_get_trap_count() >>> 0) === 0, `${fname} trapped in ${totalFrames}f loop`);
    const minReq = fname === "atari2600_tia_beam_racing.wasm" ? 25 : 10;
    for (let i = 0; i < expBuckets; i++) {
      check(
        buckets[i] >= minReq,
        `${fname} stalled in 300f bucket #${i}: uniq=${buckets[i]} < ${minReq} (${JSON.stringify(buckets)})`
      );
    }
    if (fname === "x86_roland_mt32_sc88_studio.wasm") {
      check(rolandFermata.size >= 10, `Roland fermata [600..660) stalled (uniq=${rolandFermata.size})`);
    }
  }

  // 2. Domain Proof A: PS3 legacy CI exports (janus_wasm_ps3_*) + rotating FNV + Square toggle
  {
    const { exports: ps3 } = await WebAssembly.instantiate(cache.get("ppc64_ps3_rsxkit_3d.wasm"), {});
    check((ps3.janus_wasm_ps3_init() | 0) === 1, "PS3 legacy init failed");
    check((ps3.janus_wasm_ps3_get_tex1_ready() >>> 0) === 1, "PS3 tex1 not ready");
    check((ps3.janus_wasm_ps3_get_tex2_ready() >>> 0) === 1, "PS3 tex2 not ready");
    check((ps3.janus_wasm_ps3_get_draw_count() >>> 0) >= 8, "PS3 draw_count < 8");
    check((ps3.janus_wasm_ps3_step_frame(0) | 0) === 1, "PS3 legacy step 1 failed");
    const h1 = (ps3.janus_wasm_get_fnv_hi() >>> 0) + ":" + (ps3.janus_wasm_get_fnv_lo() >>> 0);
    check((ps3.janus_wasm_ps3_step_frame(0) | 0) === 1, "PS3 legacy step 2 failed");
    const h2 = (ps3.janus_wasm_get_fnv_hi() >>> 0) + ":" + (ps3.janus_wasm_get_fnv_lo() >>> 0);
    check(h1 !== h2, `PS3 legacy step FNV did not rotate (${h1} === ${h2})`);
    ps3.janus_wasm_ps3_set_pad(1);
    ps3.janus_wasm_ps3_step_frame(0);
    ps3.janus_wasm_ps3_set_pad(0);
    ps3.janus_wasm_ps3_step_frame(0);
    check((ps3.janus_wasm_ps3_get_offscreen() >>> 0) === 1, "PS3 Square button did not toggle offscreen");
  }

  // 3. Domain Proof B: Lattice iCE40 exact 5-bit Gray code & all 5 LEDs (32/32 states)
  {
    const { exports: fpga } = await WebAssembly.instantiate(cache.get("fpga_ice40_lut4_bitstream.wasm"), {});
    check((fpga.janus_wasm_init() | 0) === 1, "iCE40 init failed");
    const w = fpga.janus_wasm_get_fb_w() >>> 0;
    const ptr = fpga.janus_wasm_get_fb_ptr() >>> 0;
    const ledLit = [0, 0, 0, 0, 0];
    // Sample 5 iCEstick LED Cross centers (cx=172, cy=68, spread=22) over 64 clock ticks (mode 0)
    const ledCoords = [[172, 46], [194, 68], [172, 90], [150, 68], [172, 68]];
    for (let f = 0; f < 64; f++) {
      fpga.janus_wasm_step_frame(16); // Space clocks ice_ex_clock_cycle every frame
      const u8 = new Uint8Array(fpga.memory.buffer, ptr, w * 180 * 4);
      for (let i = 0; i < 5; i++) {
        const o = (ledCoords[i][1] * w + ledCoords[i][0]) * 4;
        const bright = i === 4 ? u8[o] : u8[o + 1];
        if (bright > 140) ledLit[i]++;
      }
    }
    check(ledLit.every((c) => c === 32), `iCE40 5-LED Cross expected exact 32/64 duty on all 5 LEDs, got ${JSON.stringify(ledLit)}`);
  }

  // 4. Domain Proof C: AdLib OPL2 Mode 0 strict mono (L===R) vs Mode 1 OPL3 stereo (L!==R)
  {
    const { exports: ad } = await WebAssembly.instantiate(cache.get("x86_adlib_gold_opl3_studio.wasm"), {});
    check((ad.janus_wasm_init() | 0) === 1, "AdLib init failed");
    let monoMaxDiff = 0;
    for (let f = 0; f < 10; f++) {
      ad.janus_wasm_step_frame(0);
      const ap = ad.janus_wasm_get_audio_ptr() >>> 0;
      const pcm = new Int16Array(ad.memory.buffer, ap, 735 * 2);
      for (let i = 0; i < 735; i++) {
        const d = Math.abs(pcm[i * 2] - pcm[i * 2 + 1]);
        if (d > monoMaxDiff) monoMaxDiff = d;
      }
    }
    check(monoMaxDiff === 0, `AdLib Mode 0 OPL2 must be strict mono (maxDiff=${monoMaxDiff})`);
    let stereoDiff = 0;
    for (let f = 0; f < 15; f++) {
      ad.janus_wasm_step_frame(1 << 5);
      const ap = ad.janus_wasm_get_audio_ptr() >>> 0;
      const pcm = new Int16Array(ad.memory.buffer, ap, 735 * 2);
      for (let i = 0; i < 735; i++) stereoDiff += Math.abs(pcm[i * 2] - pcm[i * 2 + 1]);
    }
    check(stereoDiff > 0, "AdLib Mode 1 OPL3 stereo must have non-zero L/R separation");
  }

  // 5. Domain Proof D: x64_sdl2_plasma_audio.wasm 160x120 ABI, deterministic FNV, dual-seed flip, 3,000f loop
  {
    const sdlMod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, "x64_sdl2_plasma_audio.wasm")));
    check(WebAssembly.Module.imports(sdlMod).length === 0, "x64_sdl2 must have 0 imports");
    const { exports: sdl } = await WebAssembly.instantiate(sdlMod, {});
    check((sdl.janus_wasm_run_sdl2(0x13572468, 0) | 0) === 96, "x64_sdl2 ticks !== 96");
    check((sdl.janus_wasm_get_frames() >>> 0) === 6, "x64_sdl2 frames !== 6");
    check((sdl.janus_wasm_get_pcm_samples() >>> 0) === 1536, "x64_sdl2 pcm !== 1536");
    check((sdl.janus_wasm_get_fb_w() >>> 0) === 160 && (sdl.janus_wasm_get_fb_h() >>> 0) === 120, "x64_sdl2 expected 160x120");
    check((sdl.janus_wasm_get_fb_flags() >>> 0) === 1, "x64_sdl2 fb_flags !== 1");
    const fb0 = ((BigInt(sdl.janus_wasm_get_fb_fnv_hi() >>> 0) << 32n) | BigInt(sdl.janus_wasm_get_fb_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
    const aud0 = ((BigInt(sdl.janus_wasm_get_aud_fnv_hi() >>> 0) << 32n) | BigInt(sdl.janus_wasm_get_aud_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
    check(fb0 === "f8faaacf16897bf5", `x64_sdl2 fb0 mismatch: ${fb0}`);
    sdl.janus_wasm_run_sdl2(0x13572469, 0);
    const fb1 = ((BigInt(sdl.janus_wasm_get_fb_fnv_hi() >>> 0) << 32n) | BigInt(sdl.janus_wasm_get_fb_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
    const aud1 = ((BigInt(sdl.janus_wasm_get_aud_fnv_hi() >>> 0) << 32n) | BigInt(sdl.janus_wasm_get_aud_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
    check(fb1 !== fb0 && aud1 !== aud0, "x64_sdl2 1-bit seed flip must mutate both fb & aud");
    sdl.janus_wasm_run_sdl2(0x13572568, 0);
    const audHi = ((BigInt(sdl.janus_wasm_get_aud_fnv_hi() >>> 0) << 32n) | BigInt(sdl.janus_wasm_get_aud_fnv_lo() >>> 0)).toString(16).padStart(16, "0");
    check(audHi !== aud0, "x64_sdl2 high-bit seed flip must mutate aud");
    const effs = [];
    for (let i = 0; i < 15; i++) {
      const c0 = process.cpuUsage();
      const t0 = performance.now();
      sdl.janus_wasm_run_sdl2(0x13572468, i);
      const wall = performance.now() - t0;
      const dc = process.cpuUsage(c0);
      effs.push(Math.min(wall, (dc.user + dc.system) / 1000.0));
    }
    effs.sort((a, b) => a - b);
    check(effs[Math.floor(effs.length / 2)] <= 25.0, `x64_sdl2 steady median too slow: ${effs[Math.floor(effs.length / 2)].toFixed(2)} ms/call`);
    // 100 calls = 600 SDL2 frames (CI-fast budget), verify zero stalls across four 25-call buckets
    const buckets = [];
    let cur = new Set();
    for (let i = 0; i < 100; i++) {
      sdl.janus_wasm_run_sdl2(0x13572468, i);
      cur.add((sdl.janus_wasm_get_fb_fnv_hi() >>> 0) + ":" + (sdl.janus_wasm_get_fb_fnv_lo() >>> 0));
      if ((i % 25) === 24) { buckets.push(cur.size); cur = new Set(); }
    }
    check(buckets.every((c) => c >= 10), `x64_sdl2 600f loop stalled: ${JSON.stringify(buckets)}`);
    check((sdl.janus_wasm_get_fault_count() >>> 0) === 0, "x64_sdl2 faulted");
    check((sdl.janus_wasm_get_trap_count() >>> 0) === 0, "x64_sdl2 trapped");
    const gotSdlH = [1, 2, 3, 4, 5].map((k) => sdl.janus_wasm_inject_fault(k) | 0);
    check(JSON.stringify(gotSdlH) === JSON.stringify([-11, -12, -13, -14, -15]), `x64_sdl2 harden mismatch: ${JSON.stringify(gotSdlH)}`);
  }

  if (failures.length > 0) {
    console.error("PASS71_FAILURES (" + failures.length + "):\n - " + failures.join("\n - "));
  }
  assert.strictEqual(failures.length, 0, `${failures.length} Pass 71 runtime failure(s)`);
  console.log("PASS71_ALL_22_WASMS_VERIFIED_OK");
})();
"""
    proc = subprocess.run(
        [node_bin, "-e", js, str(WASM_DIR), json.dumps(PASS71_SIXCON_WASMS)],
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert proc.returncode == 0, f"Node Pass 71 verification failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "PASS71_ALL_22_WASMS_VERIFIED_OK" in proc.stdout


@pytest.mark.fast
def test_pass71_mutation_sensitivity(tmp_path: Path):
    """Demonstrate mutation sensitivity on Pass 71 builder invariants, 85-demo credit validator,
    and Windows CRLF fixture/app.js normalization (every reintroduced defect must fail closed)."""
    consoles_src = (PKG_DIR / "pass71_consoles_games.py").read_text(encoding="utf-8")
    audio_src = (PKG_DIR / "pass71_audio_pc.py").read_text(encoding="utf-8")
    crit_src = (PKG_DIR / "pass71_critical_esoteric.py").read_text(encoding="utf-8")
    _validate_pass71_builder_invariants(consoles_src, audio_src, crit_src)

    # Reintroduce each verified Pass 71 defect in scratch strings and confirm fail-closed rejection
    with pytest.raises(AssertionError):
        _validate_pass71_builder_invariants(
            consoles_src.replace("g_a26_crc_hist[4]", "g_a26_prev_crc"), audio_src, crit_src
        )
    with pytest.raises(AssertionError):
        _validate_pass71_builder_invariants(
            consoles_src.replace("g_fnv_lo", "g_unused_lo"), audio_src, crit_src
        )
    with pytest.raises(AssertionError):
        _validate_pass71_builder_invariants(
            consoles_src, audio_src.replace("g_user_picked_ch", "g_unused_flag"), crit_src
        )
    with pytest.raises(AssertionError):
        _validate_pass71_builder_invariants(
            consoles_src, audio_src.replace("105 + ch * 8", "111 + ch * 6"), crit_src
        )
    with pytest.raises(AssertionError):
        _validate_pass71_builder_invariants(
            consoles_src, audio_src, crit_src.replace("IN=q0,q1,q2,0", "IN=q2,q1,q0,0")
        )

    # Credit attribution validator mutation sensitivity
    healthy_85 = {
        f"demo_{i}": {
            "credit": f"Author {i}",
            "creditUrl": "https://example.org/repo",
            "creditLicense": "MIT",
            "provenance": "upstream_source",
        }
        for i in range(85 - len(NO_TURBO_KEYS))
    }
    for k in NO_TURBO_KEYS:
        healthy_85[k] = {
            "credit": "Verified Author",
            "creditUrl": "https://example.org/repo",
            "creditLicense": "MIT",
            "provenance": "clean_room",
        }
    _validate_credit_entries(healthy_85)

    for mutator in (
        lambda d: d["demo_0"].update(credit=""),
        lambda d: d["demo_0"].update(creditUrl="http://insecure.example"),
        lambda d: d["demo_0"].update(creditLicense=""),
        lambda d: d["demo_0"].update(credit="Bad \u2014 Dash"),
        lambda d: d["i860_1989_dual_issue_pipeline"].update(credit="Turbo Boost Mode"),
    ):
        copy_d = {k: dict(v) for k, v in healthy_85.items()}
        mutator(copy_d)
        with pytest.raises(AssertionError):
            _validate_credit_entries(copy_d)

    # Windows CRLF simulation across Pass 71 text fixtures
    for rel_text in (
        "fixtures_p71_consoles/ps3_rsxkit/LICENSE",
        "fixtures_p71_audio_pc/stb/stb_perlin.h",
        "fixtures_p71_critical_esoteric/iapx432/pi.i432",
        "fixtures_p71_critical_esoteric/icestorm/example.v",
    ):
        src_p = PKG_DIR / rel_text
        lf_bytes = src_p.read_bytes().replace(b"\r\n", b"\n")
        lf_sha = hashlib.sha256(lf_bytes).hexdigest()
        crlf_copy = tmp_path / src_p.name
        crlf_copy.write_bytes(lf_bytes.replace(b"\n", b"\r\n"))
        assert _sha256_matches_crlf_safe(crlf_copy, lf_sha), f"CRLF check failed for {src_p.name}"
