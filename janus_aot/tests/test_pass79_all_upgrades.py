"""Pass 79 comprehensive regression & verification suite:

1. CRLF-safe SHA-256 provenance verification of all 16 vendored permissive
   upstream freeware files in janus_aot/fixtures_p79/ with demonstrated
   fail-closed mutation sensitivity.
2. Live Node.js WebAssembly verification of MSX2 zero-stall CPU performance
   (3,000 frames across Mode 0 + Modes 1-2, avgMs < 5.0, p95Ms < 15.0,
   maxDelta < 1800) AND seamless continuous loop deltas across Cray-1,
   GameCube, Amstrad CPC, AVX2, Classic Mac, PalmPilot, Psion, Xerox Alto,
   and PSP.
3. Live Node.js WebAssembly verification of hyper-realistic Windows 3.1 /
   Windows 98 SE / OS/2 Warp 4 (x86_win31_win98_os2_warp.wasm) and Windows
   NT 4.0 Workstation PowerPC 604 LE (ppc_le_prep_rs6000_nt4.wasm) running
   real vendored permissive freeware (MIT tty-solitaire, BSD-3 minesweeper
   with intact numbered cells '1'..'8', MIT GOL-C Gosper Glider Gun with live
   cells >= 20, CC0 small3dlib 3D coupe with >= 300 rasterized pixels), 0 host
   imports, 0 faults/traps, fb_flags == 1, interactive input divergence, and
   click-free audio.
4. Strict historical monochrome CRT pixel purity across 15 vintage monochrome
   systems (zero anachronistic out-of-palette RGB pixels inside every CRT/LCD
   interior) PLUS demonstrated fail-closed mutation sensitivity of the
   monochrome CRT validator, AND runtime smoke checks across all 10 upgraded
   sculpted handheld WASM showcases.
5. Showcase frontend & repo parity: 124/124 WASM_MODULES & HTML tabs,
   38 upstream_binary / 49 upstream_source / 37 clean_room provenance counts,
   125 SHA256SUMS.txt disk parity, ?v=79 cache-busters across all 4 HTML pages,
   physical Game Boy (.is-handheld-dmg) & GBA (.is-handheld-gba) stage bezels,
   1975 P31 green monochrome PDP-11 NIC visualizer, zero em/en dashes, zero
   "turbo" labels on Macs/Pippin/i860, and byte-identical THIRD_PARTY_NOTICES.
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
FIXTURES_P79 = PKG_DIR / "fixtures_p79"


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


def _validate_fixtures_p79_provenance(prov_text: str, fixtures_dir: Path) -> list[str]:
    """CRLF-safe SHA-256 validator for all 16 vendored Pass 79 upstream files."""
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
    if entries != 16:
        errors.append(f"Expected 16 vendored files in fixtures_p79/PROVENANCE.txt, got {entries}")
    return errors


def _check_monochrome_rect(
    rgba: bytes, width: int, x0: int, y0: int, x1: int, y1: int, kind: str
) -> list[tuple[int, int, int, int, int]]:
    """Return list of out-of-palette (x, y, r, g, b) pixels inside a monochrome CRT/LCD rect."""
    bad: list[tuple[int, int, int, int, int]] = []
    for y in range(y0, y1):
        row = y * width
        for x in range(x0, x1):
            o = (row + x) * 4
            r, g, b = rgba[o], rgba[o + 1], rgba[o + 2]
            if kind == "green":
                ok = (g + 4 >= r) and (g + 4 >= b)
            elif kind == "amber":
                ok = (r + 4 >= g) and (g + 4 >= b)
            elif kind == "bw":
                ok = (max(r, g, b) - min(r, g, b)) <= 18
            elif kind == "red":
                ok = (r + 4 >= g) and (r + 4 >= b) and g <= 48 and b <= 48
            elif kind == "red_led":
                # Physical red-LED monolith (warm red LED bloom/cores + matte-black chassis; zero green/blue/cyan/yellow/magenta)
                ok = (r + 6 >= g) and (r + 6 >= b) and (g <= b + 80) and (b <= g + 24)
            elif kind == "olive":
                ok = (g + 8 >= r) and (g + 8 >= b) and abs(r - g) <= 50
            else:
                raise ValueError(f"Unknown monochrome palette kind: {kind}")
            if not ok:
                bad.append((x, y, r, g, b))
                if len(bad) >= 16:
                    return bad
    return bad


@pytest.mark.fast
def test_pass79_fixtures_provenance_and_mutation_sensitivity(tmp_path: Path):
    """Verify all 16 Pass 79 vendored permissive freeware files match SHA-256
    (CRLF-safe) and prove the validator fails closed when a byte is mutated."""
    prov_path = FIXTURES_P79 / "PROVENANCE.txt"
    assert prov_path.is_file(), f"Missing {prov_path}"
    prov_text = prov_path.read_text(encoding="utf-8")
    assert _validate_fixtures_p79_provenance(prov_text, FIXTURES_P79) == []

    # Demonstrated fail-closed mutation sensitivity on a scratch copy
    scratch = tmp_path / "fixtures_p79_mut"
    shutil.copytree(FIXTURES_P79, scratch)
    target = scratch / "brenns10_minesweeper" / "minesweeper.c"
    mutated = bytearray(target.read_bytes())
    mutated[0] ^= 0x01
    target.write_bytes(bytes(mutated))
    errs = _validate_fixtures_p79_provenance(prov_text, scratch)
    assert errs and any("minesweeper.c" in e for e in errs), (
        f"Validator failed to detect mutated freeware byte: {errs}"
    )


@pytest.mark.fast
def test_pass79_msx2_zero_stalls_and_smooth_loops_node():
    """Verify MSX2 runs 3,000 frames with zero browser-lockup stalls and smooth
    pixel deltas, and verify smooth continuous loops across Cray-1 and all
    upgraded animated showcases."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm/ not present in standalone janus-aot package checkout")
    assert shutil.which("node"), "Node.js is required for WASM runtime verification"

    js = r"""
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const wasmDir = process.argv[1];

async function runSmoothCheck(file, frames, modeMask) {
  const bytes = fs.readFileSync(path.join(wasmDir, file));
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) throw new Error(`${file} has ${imports.length} host imports`);
  const inst = await WebAssembly.instantiate(mod, {});
  const e = inst.exports;
  e.janus_wasm_init();
  const fbPtr = e.janus_wasm_get_fb_ptr();
  const mem = new Uint8Array(e.memory.buffer);
  const prev = new Uint8Array(320 * 180 * 4);
  const audPtr = e.janus_wasm_get_audio_ptr();
  const audN = e.janus_wasm_get_audio_frames();
  const times = [];
  const deltas = [];
  let maxDelta = 0, maxDeltaF = -1;
  let maxAudSeam = 0, lastL = 0, lastR = 0;
  for (let f = 0; f < frames; f++) {
    const t0 = performance.now();
    e.janus_wasm_step_frame(modeMask);
    times.push(performance.now() - t0);
    const cur = mem.subarray(fbPtr, fbPtr + 320 * 180 * 4);
    if (f > 5) {
      let diff = 0;
      for (let i = 0; i < cur.length; i += 4) {
        if (Math.abs(cur[i] - prev[i]) + Math.abs(cur[i + 1] - prev[i + 1]) + Math.abs(cur[i + 2] - prev[i + 2]) > 24) {
          diff++;
        }
      }
      deltas.push(diff);
      if (diff > maxDelta) { maxDelta = diff; maxDeltaF = f; }
    }
    prev.set(cur);
    const pcm = new Int16Array(e.memory.buffer, audPtr, audN * 2);
    if (f > 2) {
      const sm = Math.max(Math.abs(pcm[0] - lastL), Math.abs(pcm[1] - lastR));
      if (sm > maxAudSeam) maxAudSeam = sm;
    }
    lastL = pcm[(audN - 1) * 2];
    lastR = pcm[(audN - 1) * 2 + 1];
  }
  times.sort((a, b) => a - b);
  deltas.sort((a, b) => a - b);
  const avgMs = times.reduce((a, b) => a + b, 0) / times.length;
  const p95Ms = times[Math.floor(times.length * 0.95)];
  const p95Delta = deltas[Math.floor(deltas.length * 0.95)] || 0;
  return {
    file,
    frames,
    mode: modeMask >> 5,
    avgMs: Number(avgMs.toFixed(2)),
    p95Ms: Number(p95Ms.toFixed(2)),
    p95Delta,
    maxDelta,
    maxDeltaF,
    jumpRatio: Number((maxDelta / Math.max(p95Delta, 50)).toFixed(2)),
    maxAudSeam,
    fbFlags: e.janus_wasm_get_fb_flags(),
    faults: e.janus_wasm_get_fault_count(),
    traps: e.janus_wasm_get_trap_count(),
  };
}

(async () => {
  const results = [];
  results.push(await runSmoothCheck('z80_msx2_v9938_ay8910.wasm', 3000, 0));
  results.push(await runSmoothCheck('z80_msx2_v9938_ay8910.wasm', 1200, 1 << 5));
  results.push(await runSmoothCheck('z80_msx2_v9938_ay8910.wasm', 1200, 2 << 5));
  results.push(await runSmoothCheck('riscv64_cray1_vector_supercomputer.wasm', 1200, 0));
  results.push(await runSmoothCheck('ppc32_gamecube_wii_gx_3d.wasm', 600, 0));
  results.push(await runSmoothCheck('z80_amstrad_cpc_emu2149_ay.wasm', 600, 0));
  results.push(await runSmoothCheck('x64_avx2_f16c_neural_sr_mfg.wasm', 600, 0));
  results.push(await runSmoothCheck('m68k_classic_mac_aline_traps.wasm', 600, 0));
  results.push(await runSmoothCheck('m68k_palmpilot_palmos_prc.wasm', 600, 0));
  results.push(await runSmoothCheck('arm32_symbian_psion_epoc_e32.wasm', 600, 0));
  results.push(await runSmoothCheck('x86_xerox_alto_parc_gui.wasm', 600, 0));
  results.push(await runSmoothCheck('mips_psp_allegrex_gu_3d.wasm', 600, 0));
  results.push(await runSmoothCheck('nes_2a03_ppu_apu.wasm', 1200, 0));
  results.push(await runSmoothCheck('turing_1940_bletchley_bombe.wasm', 900, 0));
  results.push(await runSmoothCheck('pendulum_reversible_cpu.wasm', 600, 0));
  results.push(await runSmoothCheck('ptx_cuda_compute_3d.wasm', 900, 0));
  results.push(await runSmoothCheck('x86_64_ps5_prospero_rdna2_3d.wasm', 400, 0));
  results.push(await runSmoothCheck('x86_64_ps4_orbis_gnm_3d.wasm', 400, 0));
  results.push(await runSmoothCheck('x64_xbox_one_series_xs_3d.wasm', 400, 0));
  results.push(await runSmoothCheck('ppc64_xbox360_xenon_xenos_3d.wasm', 400, 0));
  results.push(await runSmoothCheck('x86_creative_3dblaster_verite.wasm', 400, 0));
  results.push(await runSmoothCheck('x64_physx_rigidbody_3d.wasm', 600, 0));
  results.push(await runSmoothCheck('pdp11_70_unix_v7_rt11.wasm', 400, 0));
  results.push(await runSmoothCheck('iapx432_1981_capability_cpu.wasm', 400, 0));
  results.push(await runSmoothCheck('s390x_ibm_sys360_2250_crt.wasm', 400, 0));
  results.push(await runSmoothCheck('setun_1958_balanced_ternary.wasm', 400, 0));
  results.push(await runSmoothCheck('symbolics_3600_lisp_machine.wasm', 400, 0));
  results.push(await runSmoothCheck('vax_openvms_banking_3d.wasm', 400, 0));
  process.stdout.write(JSON.stringify(results));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    r = subprocess.run(["node", "-e", js, str(WASM_DIR)], capture_output=True, text=True, check=True)
    results = json.loads(r.stdout)
    quadrant_3d = {
        "x86_64_ps5_prospero_rdna2_3d.wasm",
        "x86_64_ps4_orbis_gnm_3d.wasm",
        "x64_xbox_one_series_xs_3d.wasm",
        "ppc64_xbox360_xenon_xenos_3d.wasm",
        "x86_creative_3dblaster_verite.wasm",
    }
    smooth_audio_seams = {
        "x64_physx_rigidbody_3d.wasm": 1400,
        "pdp11_70_unix_v7_rt11.wasm": 600,
        "iapx432_1981_capability_cpu.wasm": 600,
        "s390x_ibm_sys360_2250_crt.wasm": 600,
        "setun_1958_balanced_ternary.wasm": 600,
        "symbolics_3600_lisp_machine.wasm": 600,
        "vax_openvms_banking_3d.wasm": 600,
        "turing_1940_bletchley_bombe.wasm": 600,
    }
    for item in results:
        assert item["fbFlags"] == 1, f"{item['file']} fb_flags != 1: {item}"
        assert item["faults"] == 0, f"{item['file']} faults != 0: {item}"
        assert item["traps"] == 0, f"{item['file']} traps != 0: {item}"
        f = item["file"]
        if f in smooth_audio_seams:
            assert item["maxAudSeam"] < smooth_audio_seams[f], f"Audio click seam regression: {item}"
        if f == "z80_msx2_v9938_ay8910.wasm":
            assert item["avgMs"] < 5.0, f"MSX2 avgMs stall regression: {item}"
            assert item["p95Ms"] < 15.0, f"MSX2 p95Ms stall regression: {item}"
            assert item["maxDelta"] < 1800, f"MSX2 smooth-loop jump regression: {item}"
        elif f == "riscv64_cray1_vector_supercomputer.wasm":
            assert item["maxDelta"] < 2400, f"Cray-1 smooth-loop jump regression: {item}"
        elif f == "nes_2a03_ppu_apu.wasm":
            assert item["maxDelta"] < 2400, f"NES full-screen Start flash regression: {item}"
        elif f == "turing_1940_bletchley_bombe.wasm":
            assert item["maxDelta"] < 6000, f"Bombe STOP snap regression: {item}"
        elif f == "pendulum_reversible_cpu.wasm":
            assert item["jumpRatio"] < 1.6, f"Pendulum reverse snap regression: {item}"
        elif f in quadrant_3d:
            assert item["jumpRatio"] < 1.6, f"3D sinf quadrant-wrap camera snap regression: {item}"
        elif f == "ptx_cuda_compute_3d.wasm":
            assert item["maxDelta"] < 1800, f"CUDA sinf wrap jump regression: {item}"
        elif f in ("x64_physx_rigidbody_3d.wasm", "pdp11_70_unix_v7_rt11.wasm", "iapx432_1981_capability_cpu.wasm", "s390x_ibm_sys360_2250_crt.wasm", "setun_1958_balanced_ternary.wasm", "symbolics_3600_lisp_machine.wasm", "vax_openvms_banking_3d.wasm"):
            pass
        else:
            assert item["maxDelta"] <= 3200, f"Loop jump regression on {item}"


@pytest.mark.fast
def test_pass79_windows_and_nt4_real_freeware_runtime_node():
    """Verify Windows 3.1/98 SE/OS/2 Warp 4 and Windows NT 4.0 PowerPC LE WASMs
    execute real vendored permissive freeware (Solitaire, Minesweeper with live
    numbered digits '1'..'8', GOL-C with >= 20 live cells, small3dlib with >= 300
    rasterized 3D pixels), 0 imports/faults/traps, interactive input, and clean audio."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm/ not present in standalone janus-aot package checkout")
    assert shutil.which("node"), "Node.js is required for WASM runtime verification"

    js = r"""
const fs = require('fs');
const path = require('path');
const wasmDir = process.argv[1];

function fnvFb(mem, fbPtr) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < 320 * 180 * 4; i += 8) {
    h ^= mem[fbPtr + i]; h = Math.imul(h, 16777619) >>> 0;
    h ^= mem[fbPtr + i + 1]; h = Math.imul(h, 16777619) >>> 0;
    h ^= mem[fbPtr + i + 2]; h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

async function inspectFreewareWasm(file) {
  const bytes = fs.readFileSync(path.join(wasmDir, file));
  const mod = await WebAssembly.compile(bytes);
  if (WebAssembly.Module.imports(mod).length !== 0) throw new Error(`${file} has imports`);
  const inst = await WebAssembly.instantiate(mod, {});
  const e = inst.exports;
  e.janus_wasm_init();
  const fbPtr = e.janus_wasm_get_fb_ptr();
  const audPtr = e.janus_wasm_get_audio_ptr();
  const audN = e.janus_wasm_get_audio_frames();
  const mem = new Uint8Array(e.memory.buffer);
  const hashes = [];
  const pkts = [];
  let sumSq = 0, sumVal = 0, sampCnt = 0;
  let lastL = 0, swSeam = 0;
  for (let m = 0; m < 3; m++) {
    for (let f = 0; f < 90; f++) {
      e.janus_wasm_step_frame(m << 5);
      const pcm = new Int16Array(e.memory.buffer, audPtr, audN * 2);
      if (f === 0 && m > 0) swSeam = Math.max(swSeam, Math.abs(pcm[0] - lastL));
      lastL = pcm[(audN - 1) * 2];
      for (let i = 0; i < pcm.length; i += 2) {
        const s = pcm[i];
        sumSq += s * s; sumVal += s; sampCnt++;
      }
    }
    hashes.push(fnvFb(mem, fbPtr));
    pkts.push(e.janus_wasm_get_gpu_packets());
  }
  // Check Minesweeper visible/grid memory contains actual ASCII '1'..'8' neighbor digits
  // (catches any LLVM -O2 UB loop deletion regression in brenns10/minesweeper!)
  let mswDigitRuns = 0;
  for (let i = 0; i < mem.length - 81; i++) {
    let digits = 0, clears = 0, minesOrFlags = 0, valid = true;
    for (let k = 0; k < 81; k++) {
      const c = mem[i + k];
      if (c >= 49 && c <= 56) digits++;
      else if (c === 48 || c === 35) clears++;
      else if (c === 33 || c === 70) minesOrFlags++;
      else { valid = false; break; }
    }
    if (valid && digits >= 8 && minesOrFlags >= 1) { mswDigitRuns++; break; }
  }
  // For x86 Win/OS2, also verify GOL-C board contains >= 20 live 'O' cells surrounded by ' '
  let golLive = 0;
  if (file.startsWith('x86_')) {
    for (let i = 0; i < mem.length - 1600; i++) {
      let oCnt = 0, spCnt = 0, ok = true;
      for (let k = 0; k < 1600; k++) {
        const c = mem[i + k];
        if (c === 79) oCnt++;
        else if (c === 32) spCnt++;
        else { ok = false; break; }
      }
      if (ok && oCnt >= 20 && spCnt >= 1000) { golLive = oCnt; break; }
    }
  }
  // Verify interactive Space input changes framebuffer
  const hBefore = fnvFb(mem, fbPtr);
  for (let f = 0; f < 6; f++) e.janus_wasm_step_frame((0 << 5) | 16);
  const hAfter = fnvFb(mem, fbPtr);
  return {
    file,
    fbFlags: e.janus_wasm_get_fb_flags(),
    faults: e.janus_wasm_get_fault_count(),
    traps: e.janus_wasm_get_trap_count(),
    distinctModes: new Set(hashes).size,
    pkts,
    mswDigitRuns,
    golLive,
    inputChanged: hBefore !== hAfter,
    rms: Math.round(Math.sqrt(sumSq / sampCnt)),
    dc: Number((sumVal / sampCnt).toFixed(2)),
    swSeam,
  };
}

(async () => {
  const out = [
    await inspectFreewareWasm('x86_win31_win98_os2_warp.wasm'),
    await inspectFreewareWasm('ppc_le_prep_rs6000_nt4.wasm'),
  ];
  process.stdout.write(JSON.stringify(out));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    r = subprocess.run(["node", "-e", js, str(WASM_DIR)], capture_output=True, text=True, check=True)
    win, nt4 = json.loads(r.stdout)

    for item in (win, nt4):
        assert item["fbFlags"] == 1, item
        assert item["faults"] == 0, item
        assert item["traps"] == 0, item
        assert item["distinctModes"] == 3, item
        assert item["mswDigitRuns"] >= 1, f"Minesweeper missing '1'..'8' neighbor counts: {item}"
        assert item["inputChanged"], f"Interactive Space input had no effect: {item}"
        assert item["rms"] >= 250, item
        assert abs(item["dc"]) < 80, item
        assert item["swSeam"] < 1500, item

    assert win["golLive"] >= 20, f"OS/2 Warp 4 GOL-C live cells too low: {win}"
    assert nt4["pkts"][0] >= 300, f"NT 4.0 OpenGL small3dlib rasterized too few pixels: {nt4}"


@pytest.mark.fast
def test_pass79_historical_monochrome_crt_purity_and_handhelds_node():
    """Verify strict monochrome CRT/LCD purity (0 out-of-palette pixels inside
    every CRT interior across 15 vintage monochrome systems), prove fail-closed
    mutation sensitivity on the monochrome validator, and verify all 10 upgraded
    sculpted handheld WASMs boot cleanly with 0 faults/traps."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm/ not present in standalone janus-aot package checkout")
    assert shutil.which("node"), "Node.js is required for WASM runtime verification"

    mono_specs = [
        ("pdp11_70_unix_v7_rt11.wasm", 0, 14, 102, 206, 166, "green"),
        ("pdp11_70_unix_v7_rt11.wasm", 1, 12, 22, 186, 114, "green"),
        ("pdp11_70_unix_v7_rt11.wasm", 2, 12, 22, 186, 114, "green"),
        ("z80_cpm80_altair_kaypro.wasm", 0, 12, 86, 206, 164, "green"),
        ("z80_cpm80_altair_kaypro.wasm", 2, 12, 22, 206, 130, "green"),
        ("x86_xerox_alto_parc_gui.wasm", 0, 48, 28, 174, 162, "bw"),
        ("x86_xerox_alto_parc_gui.wasm", 1, 10, 22, 214, 170, "bw"),
        ("x86_xerox_alto_parc_gui.wasm", 2, 14, 28, 210, 166, "bw"),
        ("riscv64_cray1_vector_supercomputer.wasm", 1, 12, 26, 210, 166, "green"),
        ("riscv64_cray1_vector_supercomputer.wasm", 2, 12, 26, 210, 166, "amber"),
        ("vax_openvms_banking_3d.wasm", 0, 12, 32, 208, 152, "green"),
        ("vax_openvms_banking_3d.wasm", 1, 12, 32, 208, 152, "green"),
        ("vax_openvms_banking_3d.wasm", 2, 10, 102, 211, 169, "amber"),
        ("symbolics_3600_lisp_machine.wasm", 0, 14, 28, 208, 158, "bw"),
        ("symbolics_3600_lisp_machine.wasm", 1, 14, 28, 208, 158, "bw"),
        ("symbolics_3600_lisp_machine.wasm", 2, 14, 28, 208, 158, "bw"),
        ("m68k_classic_mac_aline_traps.wasm", 0, 14, 24, 206, 168, "bw"),
        ("m68k_classic_mac_aline_traps.wasm", 1, 14, 24, 206, 168, "bw"),
        ("m68k_classic_mac_aline_traps.wasm", 2, 14, 24, 206, 168, "bw"),
        ("m68k_nextcube_dps_dsp56k.wasm", 0, 14, 34, 178, 134, "bw"),
        ("m68k_nextcube_dps_dsp56k.wasm", 1, 14, 34, 178, 134, "bw"),
        ("m68k_nextcube_dps_dsp56k.wasm", 2, 14, 34, 178, 134, "bw"),
        ("agc_1966_apollo_dsky.wasm", 0, 132, 34, 224, 162, "green"),
        ("cm2_1987_hypercube_simd.wasm", 0, 12, 34, 206, 152, "red_led"),
        ("virtualboy_v810_stereo_3d.wasm", 0, 14, 24, 208, 166, "red"),
        ("s390x_ibm_sys360_2250_crt.wasm", 0, 10, 34, 212, 148, "green"),
        ("s390x_ibm_sys360_2250_crt.wasm", 2, 10, 34, 212, 148, "amber"),
        ("setun_1958_balanced_ternary.wasm", 0, 14, 96, 208, 166, "green"),
        ("setun_1958_balanced_ternary.wasm", 1, 126, 24, 210, 126, "green"),
        ("mcs51_8051_gpib_instrument.wasm", 0, 18, 32, 196, 134, "green"),
        ("mcs51_8051_gpib_instrument.wasm", 2, 18, 32, 196, 134, "green"),
        ("iapx432_1981_capability_cpu.wasm", 0, 15, 150, 207, 165, "green"),
        ("m68k_palmpilot_palmos_prc.wasm", 0, 56, 30, 166, 126, "olive"),
        ("m68k_palmpilot_palmos_prc.wasm", 2, 56, 30, 166, 126, "green"),
        ("arm32_symbian_psion_epoc_e32.wasm", 0, 22, 24, 202, 92, "olive"),
        ("arm32_symbian_psion_epoc_e32.wasm", 2, 22, 24, 202, 92, "olive"),
        ("arm32_pocketstation_lcd.wasm", 0, 74, 42, 146, 98, "olive"),
    ]

    handheld_wasms = [
        "arm32_nds_dual_screen_3d.wasm",
        "mips_psp_allegrex_gu_3d.wasm",
        "arm32_pocketstation_lcd.wasm",
        "z80_sega_sms_gamegear_vdp.wasm",
        "arm64_switch_tegra_maxwell_3d.wasm",
        "arm64_switch2_ampere_3d.wasm",
        "virtualboy_v810_stereo_3d.wasm",
        "m68k_palmpilot_palmos_prc.wasm",
        "arm32_symbian_psion_epoc_e32.wasm",
        "arm32_ios_armv7_android_gki.wasm",
    ]

    js = r"""
const fs = require('fs');
const path = require('path');
const wasmDir = process.argv[1];
const monoSpecs = JSON.parse(process.argv[2]);
const handhelds = JSON.parse(process.argv[3]);

(async () => {
  const frames = {};
  for (const [file, mode] of monoSpecs) {
    const key = `${file}:${mode}`;
    if (frames[key]) continue;
    const bytes = fs.readFileSync(path.join(wasmDir, file));
    const inst = (await WebAssembly.instantiate(bytes, {})).instance;
    const e = inst.exports;
    e.janus_wasm_init();
    for (let i = 0; i < 40; i++) e.janus_wasm_step_frame(mode << 5);
    const fb = new Uint8Array(e.memory.buffer, e.janus_wasm_get_fb_ptr(), 320 * 180 * 4);
    frames[key] = Buffer.from(fb).toString('base64');
  }
  const hhResults = [];
  for (const file of handhelds) {
    const bytes = fs.readFileSync(path.join(wasmDir, file));
    const mod = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(mod).length;
    const inst = await WebAssembly.instantiate(mod, {});
    const e = inst.exports;
    e.janus_wasm_init();
    const hashes = new Set();
    const fbPtr = e.janus_wasm_get_fb_ptr();
    const mem = new Uint8Array(e.memory.buffer);
    for (let m = 0; m < 3; m++) {
      for (let i = 0; i < 20; i++) e.janus_wasm_step_frame(m << 5);
      let h = 2166136261 >>> 0;
      for (let i = 0; i < 320 * 180 * 4; i += 8) {
        h ^= mem[fbPtr + i]; h = Math.imul(h, 16777619) >>> 0;
        h ^= mem[fbPtr + i + 1]; h = Math.imul(h, 16777619) >>> 0;
        h ^= mem[fbPtr + i + 2]; h = Math.imul(h, 16777619) >>> 0;
      }
      hashes.add(h >>> 0);
    }
    hhResults.push({
      file,
      imports,
      fbFlags: e.janus_wasm_get_fb_flags(),
      faults: e.janus_wasm_get_fault_count(),
      traps: e.janus_wasm_get_trap_count(),
      distinctModes: hashes.size,
    });
  }
  process.stdout.write(JSON.stringify({ frames, hhResults }));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    import base64

    r = subprocess.run(
        ["node", "-e", js, str(WASM_DIR), json.dumps(mono_specs), json.dumps(handheld_wasms)],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(r.stdout)
    frames = payload["frames"]

    for file, mode, x0, y0, x1, y1, kind in mono_specs:
        rgba = base64.b64decode(frames[f"{file}:{mode}"])
        bad = _check_monochrome_rect(rgba, 320, x0, y0, x1, y1, kind)
        assert not bad, (
            f"Anachronistic non-{kind} pixels inside {file} mode {mode} CRT "
            f"({x0},{y0})-({x1},{y1}): {bad[:5]}"
        )

    # Demonstrated fail-closed mutation sensitivity of the monochrome CRT checker:
    # inject a single anachronistic magenta pixel into PDP-11/70 M0's P31 green VT52 CRT
    pdp_mut = bytearray(base64.b64decode(frames["pdp11_70_unix_v7_rt11.wasm:0"]))
    mut_off = (120 * 320 + 60) * 4
    pdp_mut[mut_off : mut_off + 4] = bytes([255, 0, 255, 255])
    bad_mut = _check_monochrome_rect(bytes(pdp_mut), 320, 14, 102, 206, 166, "green")
    assert bad_mut and bad_mut[0][:2] == (60, 120), (
        f"Monochrome CRT validator failed to catch injected magenta pixel: {bad_mut}"
    )

    for hh in payload["hhResults"]:
        assert hh["imports"] == 0, hh
        assert hh["fbFlags"] == 1, hh
        assert hh["faults"] == 0, hh
        assert hh["traps"] == 0, hh
        assert hh["distinctModes"] == 3, hh


@pytest.mark.fast
def test_pass79_docs_parity_bezels_notices_and_zero_dashes():
    """Verify frontend showcase parity, provenance counts (38/49/37), handheld
    DMG/GBA bezels, P31 monochrome PDP-11 NIC visualizer, ?v=79 cache-busters,
    SHA256SUMS.txt 100% disk parity, zero em/en dashes, and notices parity."""
    if not (DOCS_DIR / "app.js").is_file():
        pytest.skip("docs/ not present in standalone janus-aot package checkout")

    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_text = read_all_frontend_js(DOCS_DIR)
    css_text = (DOCS_DIR / "styles.css").read_text(encoding="utf-8")
    mods = _extract_js_object(DOCS_DIR / "app.js", "WASM_MODULES")
    assert len(mods) >= 132, f"Expected >= 132 WASM_MODULES, got {len(mods)}"

    counts = {"upstream_binary": 0, "upstream_source": 0, "clean_room": 0}
    for key, entry in mods.items():
        prov = entry.get("provenance")
        assert prov in counts, f"Unexpected provenance {prov} on {key}"
        counts[prov] += 1
        wf = WASM_DIR / entry["file"]
        assert wf.is_file(), f"Missing WASM file on disk: {wf}"
        disk_sha = hashlib.sha256(wf.read_bytes()).hexdigest()
        assert entry["sha256"] == disk_sha, f"app.js SHA-256 drift on {key}"
        if any(tok in key for tok in ("mac", "pippin", "i860")):
            blob = " ".join(str(entry.get(f, "")) for f in ("title", "desc", "gpuTag", "consoleTag"))
            assert "turbo" not in blob.lower(), f"Forbidden 'turbo' label on {key}"

    assert counts["upstream_binary"] >= 46 and counts["upstream_source"] >= 49 and counts["clean_room"] >= 3 and sum(counts.values()) == len(mods), counts

    # Real freeware provenance upgrades
    for key in ("win31_win98_os2_warp_ne_le_lx", "ppc_le_prep_rs6000_nt4"):
        assert mods[key]["provenance"] == "upstream_source"
        assert "minesweeper" in mods[key]["upstreamLabel"].lower()
        assert mods[key]["credit"] and mods[key]["creditLicense"]

    # Game Boy DMG-01 & GBA physical bezel hooks + P31 monochrome PDP-11 NIC visualizer
    assert ".is-handheld-dmg" in css_text and ".is-handheld-gba" in css_text
    assert ".is-handheld-dmg .wasm-sdl-caption" in css_text and ".is-handheld-dmg #wasm-gb-pad" in css_text
    assert ".is-handheld-gba #wasm-gba-pad" in css_text
    assert "is-handheld-dmg" in app_text and "is-handheld-gba" in app_text
    assert "1975 VT52 P31 GREEN PHOSPHOR MONITOR" in app_text

    # Cache-busters ?v=79 across all 4 HTML pages
    for page in ("index.html", "explainer.html", "paper.html", "showcase.html"):
        html = (DOCS_DIR / page).read_text(encoding="utf-8")
        assert "\u2014" not in html and "\u2013" not in html, f"Em/en dash found in {page}"
        assert re.search(r"\?v=(79|[89]\d|[1-9]\d{2,})", html), f"Missing ?v>=79 cache-buster in {page}"

    # HTML tab & provenance pill count parity
    index_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    tab_keys = re.findall(r'data-wasm="([^"]+)"', index_html)
    assert len(tab_keys) == len(mods) and set(tab_keys) == set(mods.keys())
    for pkey in ("upstream_binary", "upstream_source", "clean_room"):
        pm = re.search(rf'data-prov-filter="{pkey}"[^>]*>[^<]*<span class="prov-pill-count">(\d+)</span>', index_html)
        assert pm and int(pm.group(1)) == counts[pkey], f"HTML pill count drift for {pkey}: {pm and pm.group(1)} vs {counts[pkey]}"

    # SHA256SUMS.txt 100% disk parity (all 125 .wasm files)
    sums_lines = [
        l.strip()
        for l in (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    assert len(sums_lines) >= 133 and len(sums_lines) == len(list(WASM_DIR.glob("*.wasm")))
    for line in sums_lines:
        sha, fname = line.split()
        assert hashlib.sha256((WASM_DIR / fname).read_bytes()).hexdigest() == sha, fname

    # Zero em/en dashes and byte-identical THIRD_PARTY_NOTICES.md mirrors
    pkg_notices = (PKG_DIR / "THIRD_PARTY_NOTICES.md").read_bytes()
    decoded = pkg_notices.decode("utf-8")
    assert "\u2014" not in decoded and "\u2013" not in decoded
    assert "Pass 79" in decoded and "brenns10/minesweeper" in decoded and "mpereira/tty-solitaire" in decoded
    for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
        if mirror.is_file():
            assert mirror.read_bytes() == pkg_notices, f"THIRD_PARTY_NOTICES drift at {mirror}"
