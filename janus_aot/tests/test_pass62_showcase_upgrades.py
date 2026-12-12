"""Pass 62 Showcase Quality Upgrades End-to-End Verification Suite.

Verifies all 16 upgraded showcase WASM builders across:
  - Wave A (Real Video & GPU Compute): ReelMagic/DXR3 MPEG-1/2 8x8 2D IDCT full-motion video,
    NVIDIA CUDA PTX 8.0 sm_89 16x16 tiled SGEMM (C = A * B) + N-Body + Mandelbrot,
    3dfx Voodoo Glide perspective-correct textured corridor + RGB565 dither + SLI.
  - Wave B (Lush Studio Sound Cards & Flagship PBR): Roland MT-32/SC-88, AdLib Gold OPL3,
    Gravis UltraSound MAX/Extreme, Sound Blaster AWE32/64 Gold, and Xbox One & Series X|S
    (9,600-vertex / 3,200-triangle smooth-normal metallic PBR Torus-Knot).
  - Wave C (Quantum & Exotic Museum Framebuffers): OpenQASM 3.0 4x Bloch spheres, Surface-Code
    QEC Distance-5 lattice, 1940 Turing-Welchman Bombe drums + Diagonal Board, 1966 Apollo AGC
    DSKY + 1202 alarm, Atari 2600 160x192 NTSC beam-racing CRT, GCE Vectrex glowing phosphor,
    Classic 68k Mac QuickDraw desktop, and MIT Pendulum time-reversal CPU.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
import pytest

from janus_aot.pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from janus_aot.pass62_video_gpu_upgrades import (
    build_reelmagic_dxr3_video_wasm,
    build_cuda_ptx_sgemm_wasm,
    build_3dfx_voodoo_glide_textured_wasm,
)
from janus_aot.pass62_soundcards_and_xbox_upgrades import (
    build_roland_mt32_sc88_lush_wasm,
    build_adlib_gold_opl3_lush_wasm,
    build_gravis_gus_lush_wasm,
    build_sbawe_32_64_lush_wasm,
    build_xbox_series_x_pbr_wasm,
)
from janus_aot.pass62_exotic_quantum_upgrades import (
    build_openqasm3_bloch_wasm,
    build_surface_code_qec_lattice_wasm,
    build_turing_bombe_cabinet_wasm,
    build_apollo_agc_dsky_authentic_wasm,
    build_atari2600_ntsc_crt_wasm,
    build_vectrex_phosphor_crt_wasm,
    build_classic_mac_desktop_wasm,
    build_pendulum_time_reversal_wasm,
)


NODE_HARNESS = r'''
const fs = require("fs");
const specs = JSON.parse(process.argv[1]);
(async () => {
  for (const s of specs) {
    const buf = fs.readFileSync(s.path);
    const mod = await WebAssembly.compile(buf);
    if (WebAssembly.Module.imports(mod).length !== 0) {
      throw new Error(s.name + ": non-zero imports");
    }
    const inst = await WebAssembly.instantiate(mod, {});
    const e = inst.exports;
    e.janus_wasm_init();
    const hashes = new Set();
    let maxPeak = 0, maxVerts = 0, distinctRgb = 0;
    for (let m = 0; m < s.models; m++) {
      let vc = 0;
      for (let f = 0; f < 10; f++) vc = e.janus_wasm_step_frame(m << 5);
      if (vc > maxVerts) maxVerts = vc;
      hashes.add((e.janus_wasm_get_fnv_lo() >>> 0).toString(16) + ":" + (e.janus_wasm_get_fnv_hi() >>> 0).toString(16));
      const af = e.janus_wasm_get_audio_frames();
      const ap = e.janus_wasm_get_audio_ptr();
      const pcm = new Int16Array(e.memory.buffer, ap, af * 2);
      for (let i = 0; i < pcm.length; i++) {
        const v = Math.abs(pcm[i]);
        if (v > maxPeak) maxPeak = v;
      }
      if (s.is_fb) {
        const fw = e.janus_wasm_get_fb_w();
        const fh = e.janus_wasm_get_fb_h();
        if (fw !== s.fb_w || fh !== s.fb_h) {
          throw new Error(`${s.name}: expected ${s.fb_w}x${s.fb_h}, got ${fw}x${fh}`);
        }
        const fb = new Uint8Array(e.memory.buffer, e.janus_wasm_get_fb_ptr(), fw * fh * 4);
        const colors = new Set();
        for (let i = 0; i < fb.length; i += 16) {
          colors.add((fb[i] << 16) | (fb[i + 1] << 8) | fb[i + 2]);
        }
        if (colors.size > distinctRgb) distinctRgb = colors.size;
      }
    }
    if (e.janus_wasm_get_fault_count() !== 0) throw new Error(s.name + ": non-zero faults");
    if (hashes.size < s.models) throw new Error(s.name + ": non-distinct model hashes");
    if (maxPeak < 200) throw new Error(s.name + ": silent audio peak=" + maxPeak);
    if (s.is_fb && distinctRgb < s.min_colors) throw new Error(s.name + ": too few colors " + distinctRgb);
    if (!s.is_fb && maxVerts < 9000) throw new Error(s.name + ": too few verts " + maxVerts);
    for (let t = 1; t <= 5; t++) {
      if (e.janus_wasm_inject_fault(t) === 0) throw new Error(s.name + ": harden trap " + t + " failed");
    }
    if (e.janus_wasm_get_trap_count() < 5) throw new Error(s.name + ": trap count < 5");
  }
  console.log("OK:" + specs.length);
})().catch(err => { console.error(err); process.exit(1); });
'''


def test_pass62_emitters_cross_platform() -> None:
    """Runs on every OS (Linux/macOS/Windows) without external wasm-ld or ffmpeg binaries."""
    fb = fb_canvas_c(320, 180, 1)
    assert "static uint8_t g_fb[FB_W * FB_H * 4u];" in fb
    assert "fb_text(" in fb and "fb_circle(" in fb
    exp = fb_exports_c(42)
    assert 'janus_wasm_get_fb_ptr' in exp and "return 42u;" in exp
    dsp = studio_reverb_dsp_c()
    assert "dsp_write_sample(" in dsp and "dsp_softclip(" in dsp


def test_pass62_all_16_showcase_upgrades_runtime(tmp_path: Path) -> None:
    has_clang = Path("/opt/homebrew/opt/llvm/bin/clang").exists() or bool(shutil.which("clang"))
    has_wasm_ld = Path("/opt/homebrew/opt/llvm/bin/wasm-ld").exists() or bool(shutil.which("wasm-ld"))
    has_lld = Path("/opt/homebrew/bin/ld.lld").exists() or bool(shutil.which("ld.lld"))
    has_ffmpeg = Path("/opt/homebrew/bin/ffmpeg").exists() or bool(shutil.which("ffmpeg"))
    has_node = bool(shutil.which("node"))
    if not (has_clang and has_wasm_ld and has_lld and has_ffmpeg and has_node):
        pytest.skip("Requires clang, wasm-ld, ld.lld, ffmpeg, and node for full 16-WASM runtime build")
    builders = [
        ("reelmagic_mpeg", build_reelmagic_dxr3_video_wasm, 3, True, 320, 180, 100),
        ("cuda_sgemm", build_cuda_ptx_sgemm_wasm, 3, True, 320, 180, 80),
        ("voodoo_glide", build_3dfx_voodoo_glide_textured_wasm, 3, True, 320, 180, 200),
        ("roland_studio", build_roland_mt32_sc88_lush_wasm, 6, True, 320, 180, 15),
        ("adlib_gold", build_adlib_gold_opl3_lush_wasm, 1, True, 320, 180, 15),
        ("gravis_gus", build_gravis_gus_lush_wasm, 3, True, 320, 180, 15),
        ("sbawe_emu8000", build_sbawe_32_64_lush_wasm, 2, True, 320, 180, 15),
        ("xbox_series_x", build_xbox_series_x_pbr_wasm, 3, False, 0, 0, 0),
        ("openqasm3", build_openqasm3_bloch_wasm, 3, True, 320, 180, 15),
        ("surface_qec", build_surface_code_qec_lattice_wasm, 3, True, 320, 180, 15),
        ("turing_bombe", build_turing_bombe_cabinet_wasm, 3, True, 320, 180, 12),
        ("apollo_agc", build_apollo_agc_dsky_authentic_wasm, 3, True, 320, 180, 15),
        ("atari2600_ntsc", build_atari2600_ntsc_crt_wasm, 3, True, 160, 192, 40),
        ("vectrex_crt", build_vectrex_phosphor_crt_wasm, 4, True, 320, 180, 100),
        ("classic_mac", build_classic_mac_desktop_wasm, 3, True, 320, 180, 100),
        ("pendulum_rev", build_pendulum_time_reversal_wasm, 3, True, 320, 180, 15),
    ]
    specs = []
    for name, fn, models, is_fb, fb_w, fb_h, min_colors in builders:
        out = tmp_path / f"{name}.wasm"
        info = fn(out, work_dir=tmp_path / f"work_{name}")
        assert out.exists() and info["wasm_size"] > 2000
        specs.append({
            "name": name,
            "path": str(out),
            "models": models,
            "is_fb": is_fb,
            "fb_w": fb_w,
            "fb_h": fb_h,
            "min_colors": min_colors,
        })
    proc = subprocess.run(["node", "-e", NODE_HARNESS, json.dumps(specs)], capture_output=True, text=True)
    assert proc.returncode == 0, f"Node harness failed:\n{proc.stdout}\n{proc.stderr}"
    assert "OK:16" in proc.stdout
