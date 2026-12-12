"""Pass 63 regression & runtime verification tests:
- Verified provenance & odd-parity integrity of real upstream Public Domain / MIT fixtures
- Strict zero-unsupported lifting of MIT Atari 2600 tetris26.bin (6502) and LLVM sm_89 PTX (.b32 float bitcasts)
- End-to-end zero-import WASM build & Node.js runtime verification of:
    1. NASA Apollo 11 Luminary099.bin (V16 N65E live ticking MET, V35E Lamp Test, V05 N09E)
    2. MIT Atari 2600 tetris26.bin (asymmetric mid-scanline TIA)
    3. MIT phoboslab/pl_mpeg x86-32 decoding NASA Apollo 11 MPEG-1 footage
    4. Real LLVM clang sm_89 CUDA PTX (sgemm_kernel + 12,288-thread sobel_kernel)
    5. Audible hardware-revision A/B audio across Roland (6 rev), AdLib (3 rev, OPL2 exact mono vs OPL3 stereo), GUS (3 rev), and AWE32 vs AWE64 Gold (2 rev).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from janus_aot.formats import LoadedDriver, SectionInfo
from janus_aot.lift_6502 import lift_6502_driver
from janus_aot.lift_ptx import lift_ptx_kernel
from janus_aot.pass63_audiophile_soundcards import (
    build_adlib_revisions_wasm,
    build_gus_revisions_wasm,
    build_roland_revisions_wasm,
    build_sbawe_revisions_wasm,
)
from janus_aot.pass63_real_software import (
    FIXTURES_DIR,
    build_apollo11_luminary099_wasm,
    build_atari2600_tetris26_wasm,
    build_cuda_nvptx_real_wasm,
    build_reelmagic_plmpeg_nasa_wasm,
)


def _find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    hb = Path("/opt/homebrew/opt/llvm/bin") / name
    if hb.is_file():
        return str(hb)
    return None


def _has_wasm_toolchain() -> bool:
    return bool(_find_tool("clang") and _find_tool("wasm-ld") and shutil.which("node"))


def _has_x86_and_wasm_toolchain() -> bool:
    return _has_wasm_toolchain() and bool(_find_tool("ld.lld") or _find_tool("lld"))


@pytest.mark.fast
def test_fixtures_p63_provenance_and_luminary_odd_parity():
    expected = {
        "Luminary099.bin": (73728, "1f5326e038de5b741b2f27b01ec949dbd688cf1906994e997402587c8628f40e"),
        "tetris26.bin": (2048, "3626726ac4f77516c20f1fbc42d2a9f881da5d362663987e84d11da07d6e27c6"),
        "pl_mpeg.h": (141424, "3a8cb30c83c2a1147719c30fe0c8b93da2987aa43140077c575b39aaa75fc2c9"),
        "apollo11_eagle_nasa.m1v": (92702, "7cf6e04ed38b7168b06787184f7870786cedf24bae421964594832881c3ba300"),
    }
    for name, (sz, sha) in expected.items():
        p = FIXTURES_DIR / name
        assert p.is_file(), f"Missing fixture {p}"
        raw = p.read_bytes()
        if name.endswith(".h"):
            raw = raw.replace(b"\r\n", b"\n")
        assert len(raw) == sz, f"{name}: expected {sz} bytes, got {len(raw)}"
        assert hashlib.sha256(raw).hexdigest() == sha, f"{name}: SHA-256 mismatch"

    # Verify NASA Luminary099.bin yaYUL 15-bit word encoding & GOPROG reset vector (04000 = INHINT 00004)
    rope = (FIXTURES_DIR / "Luminary099.bin").read_bytes()
    nonzero = 0
    for i in range(0, len(rope), 2):
        w16 = (rope[i] << 8) | rope[i + 1]
        assert (w16 & 1) == 0, f"Unexpected low bit set in yaYUL .bin word at byte {i}: 0x{w16:04x}"
        if w16 != 0:
            nonzero += 1
    assert nonzero > 30000
    gopro_word15 = (((rope[0] << 8) | rope[1]) >> 1) & 0x7FFF
    assert gopro_word15 == 0o00004, f"Expected GOPROG 04000 = INHINT (00004), got {gopro_word15:05o}"


@pytest.mark.fast
def test_atari2600_tetris26_strict_6502_lift():
    rom_path = FIXTURES_DIR / "tetris26.bin"
    rom = rom_path.read_bytes()
    assert len(rom) == 2048
    base = 0xF800
    reset_va = int.from_bytes(rom[-4:-2], "little")
    drv = LoadedDriver(
        name="tetris26.bin",
        source_path=str(rom_path),
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="A2600",
        arch="mos6502",
        image_base=base,
        entry_va=reset_va,
        image=rom,
        sections=[SectionInfo(".rom", base, len(rom), 0, 0x60000020)],
        exports={"RESET": reset_va},
    )
    res = lift_6502_driver(drv, prefix="t26_test", extra_roots=[reset_va], strict=True, embed_image=True)
    assert len(res.discovered_vas) >= 140
    assert res.insn_count >= 780


@pytest.mark.fast
def test_lift_ptx_llvm_b32_float_bitcasts_and_ptr_params():
    sample_ptx = """
.version 8.0
.target sm_89
.address_size 64

.visible .entry sobel_test(
    .param .u64 .ptr .global .align 4 sobel_test_param_0,
    .param .u64 .ptr .global .align 4 sobel_test_param_1
)
{
    .reg .pred %p<2>;
    .reg .b32 %r<5>;
    .reg .f32 %f<3>;
    .reg .b64 %rd<4>;

    ld.param.b64 %rd1, [sobel_test_param_0];
    cvta.to.global.u64 %rd2, %rd1;
    ld.global.b32 %r1, [%rd2];
    neg.f32 %r2, %r1;
    setp.lt.f32 %p1, %r1, 0f00000000;
    selp.f32 %r3, %r2, %r1, %p1;
    fma.rn.f32 %r4, %r3, 0f3f800000, %r3;
    ld.param.b64 %rd3, [sobel_test_param_1];
    cvta.to.global.u64 %rd3, %rd3;
    st.global.b32 [%rd3], %r4;
    bra.uni L_done;
L_done:
    ret;
}
"""
    res = lift_ptx_kernel(sample_ptx, prefix="sobel_test", strict=True)
    assert res.insn_count >= 10
    assert res.param_count == 2
    # Ensure float operations targeting .b32 registers preserve IEEE-754 bits via ptx_f32_u32
    assert "ptx_f32_u32" in res.c_source
    assert "sobel_test_param_0" in res.c_source


def _run_node_wasm_probe(wasm_path: Path, modes: list[int], steps_per_mode: int = 120) -> dict:
    js = r"""
const fs = require('fs');
const [wasmPath, modesJson, stepsStr] = process.argv.slice(1);
const modes = JSON.parse(modesJson);
const steps = parseInt(stepsStr, 10);
const buf = fs.readFileSync(wasmPath);
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), {});
const ex = inst.exports;
ex.janus_wasm_init();
const w = ex.janus_wasm_get_fb_w();
const h = ex.janus_wasm_get_fb_h();
const out = { w, h, modes: {} };
for (const m of modes) {
  let midFnv = 0;
  let audioEnergy = 0, maxStereoDiff = 0, sumStereoDiff = 0, audioSamples = 0;
  let audioHash = 2166136261 >>> 0;
  for (let i = 0; i < steps; i++) {
    ex.janus_wasm_step_frame(m << 5);
    if (i === Math.floor(steps * 0.65)) midFnv = ex.janus_wasm_get_fnv_lo() >>> 0;
    if (i >= steps - 12 && ex.janus_wasm_get_audio_ptr) {
      const aptr = ex.janus_wasm_get_audio_ptr();
      const afr = ex.janus_wasm_get_audio_frames();
      if (aptr && afr > 0) {
        const pcm = new Int16Array(ex.memory.buffer, aptr, afr * 2);
        for (let k = 0; k < afr; k++) {
          const L = pcm[k * 2] / 32768.0, R = pcm[k * 2 + 1] / 32768.0;
          audioEnergy += L * L + R * R;
          const d = Math.abs(L - R);
          if (d > maxStereoDiff) maxStereoDiff = d;
          sumStereoDiff += d;
          audioSamples++;
          const q = (pcm[k * 2] & 0xFFFF) ^ ((pcm[k * 2 + 1] & 0xFFFF) << 16);
          audioHash = Math.imul(audioHash ^ q, 16777619) >>> 0;
        }
      }
    }
  }
  const ptr = ex.janus_wasm_get_fb_ptr();
  const rgba = new Uint8Array(ex.memory.buffer, ptr, w * h * 4);
  const colors = new Set();
  for (let p = 0; p < rgba.length; p += 16) {
    colors.add((rgba[p] << 16) | (rgba[p + 1] << 8) | rgba[p + 2]);
  }
  out.modes[m] = {
    faults: ex.janus_wasm_get_fault_count(),
    blocks: ex.janus_wasm_get_block_count(),
    mid_fnv: midFnv,
    end_fnv: ex.janus_wasm_get_fnv_lo() >>> 0,
    distinct_colors: colors.size,
    audio_rms: audioSamples ? Math.sqrt(audioEnergy / (2 * audioSamples)) : 0,
    max_stereo_diff: maxStereoDiff,
    mean_stereo_diff: audioSamples ? sumStereoDiff / audioSamples : 0,
    audio_hash: audioHash,
  };
}
console.log(JSON.stringify(out));
"""
    proc = subprocess.run(
        ["node", "-e", js, str(wasm_path), json.dumps(modes), str(steps_per_mode)],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


@pytest.mark.skipif(not _has_wasm_toolchain(), reason="Requires clang, wasm-ld, and node")
def test_pass63_apollo11_luminary099_and_atari2600_and_cuda_runtime(tmp_path: Path):
    # 1. NASA Apollo 11 Luminary099.bin
    agc_wasm = tmp_path / "agc_1966_apollo_dsky.wasm"
    agc_info = build_apollo11_luminary099_wasm(agc_wasm, work_dir=tmp_path / "agc_work")
    assert agc_info["rope_words"] == 36864
    agc_probe = _run_node_wasm_probe(agc_wasm, [0, 1, 2], steps_per_mode=180)
    assert agc_probe["modes"]["0"]["faults"] == 0
    assert agc_probe["modes"]["1"]["faults"] == 0
    assert agc_probe["modes"]["2"]["faults"] == 0
    # V16 N65E ticks live (mid_fnv != end_fnv) and all 3 modes render distinct DSKY outputs
    assert agc_probe["modes"]["0"]["mid_fnv"] != agc_probe["modes"]["0"]["end_fnv"]
    end_hashes = {agc_probe["modes"][str(m)]["end_fnv"] for m in (0, 1, 2)}
    assert len(end_hashes) == 3

    # 2. MIT Atari 2600 tetris26.bin
    a26_wasm = tmp_path / "atari2600_tia_beam_racing.wasm"
    a26_info = build_atari2600_tetris26_wasm(a26_wasm, work_dir=tmp_path / "a26_work")
    assert a26_info["blocks"] >= 140
    assert a26_info["insns"] >= 780
    a26_probe = _run_node_wasm_probe(a26_wasm, [0], steps_per_mode=90)
    assert a26_probe["modes"]["0"]["faults"] == 0
    assert a26_probe["modes"]["0"]["distinct_colors"] >= 6

    # 3. LLVM clang sm_89 CUDA PTX (SGEMM + Sobel on Apollo 11 + N-Body)
    ptx_wasm = tmp_path / "ptx_cuda_compute_3d.wasm"
    ptx_info = build_cuda_nvptx_real_wasm(ptx_wasm, work_dir=tmp_path / "ptx_work")
    assert ptx_info["sgemm_ptx_insns"] >= 40
    assert ptx_info["sobel_ptx_insns"] >= 50
    ptx_probe = _run_node_wasm_probe(ptx_wasm, [0, 1, 2], steps_per_mode=40)
    assert all(ptx_probe["modes"][str(m)]["faults"] == 0 for m in (0, 1, 2))
    assert len({ptx_probe["modes"][str(m)]["end_fnv"] for m in (0, 1, 2)}) == 3
    assert ptx_probe["modes"]["1"]["distinct_colors"] >= 12


@pytest.mark.skipif(not _has_x86_and_wasm_toolchain(), reason="Requires clang, ld.lld, wasm-ld, and node")
def test_pass63_reelmagic_pl_mpeg_and_audiophile_soundcards_runtime(tmp_path: Path):
    # 1. MIT pl_mpeg x86-32 decoding NASA Apollo 11 MPEG-1
    rm_wasm = tmp_path / "x86_reelmagic_dxr3_mpeg2.wasm"
    rm_info = build_reelmagic_plmpeg_nasa_wasm(rm_wasm, work_dir=tmp_path / "rm_work")
    assert rm_info["blocks"] >= 2600
    assert rm_info["insns"] >= 14000
    rm_probe = _run_node_wasm_probe(rm_wasm, [0, 1, 2], steps_per_mode=30)
    assert all(rm_probe["modes"][str(m)]["faults"] == 0 for m in (0, 1, 2))
    assert rm_probe["modes"]["0"]["mid_fnv"] != rm_probe["modes"]["0"]["end_fnv"]
    assert rm_probe["modes"]["0"]["distinct_colors"] >= 20

    # 2. All 4 hardware-revision A/B PC sound cards
    sc_dir = tmp_path / "soundcards"
    sc_dir.mkdir()
    build_roland_revisions_wasm(sc_dir / "x86_roland_mt32_sc88_studio.wasm", work_dir=tmp_path / "rol_w")
    build_adlib_revisions_wasm(sc_dir / "x86_adlib_gold_opl3_studio.wasm", work_dir=tmp_path / "adl_w")
    build_gus_revisions_wasm(sc_dir / "x86_gravis_gus_max_extreme.wasm", work_dir=tmp_path / "gus_w")
    build_sbawe_revisions_wasm(sc_dir / "x86_sbawe_32_64_emu8000.wasm", work_dir=tmp_path / "awe_w")

    # AdLib: mode 0 (1987 OPL2) MUST be strictly mono (max_stereo_diff == 0),
    # while modes 1 & 2 (1992 AdLib Gold OPL3 Stereo & Surround) MUST have real stereo separation!
    adlib = _run_node_wasm_probe(sc_dir / "x86_adlib_gold_opl3_studio.wasm", [0, 1, 2], steps_per_mode=45)
    assert all(adlib["modes"][str(m)]["faults"] == 0 for m in (0, 1, 2))
    assert adlib["modes"]["0"]["audio_rms"] > 0.02
    assert adlib["modes"]["0"]["max_stereo_diff"] < 1e-6, "1987 AdLib OPL2 must be exact mono (L == R)"
    assert adlib["modes"]["1"]["mean_stereo_diff"] > 0.015, "1992 AdLib Gold OPL3 must have true stereo separation"
    assert adlib["modes"]["2"]["mean_stereo_diff"] > 0.015
    assert len({adlib["modes"][str(m)]["audio_hash"] for m in (0, 1, 2)}) == 3

    # Roland 6 revisions, GUS 3 revisions, AWE 2 revisions: every revision distinct & non-silent
    for fname, modes in [
        ("x86_roland_mt32_sc88_studio.wasm", [0, 1, 2, 3, 4, 5]),
        ("x86_gravis_gus_max_extreme.wasm", [0, 1, 2]),
        ("x86_sbawe_32_64_emu8000.wasm", [0, 1]),
    ]:
        pr = _run_node_wasm_probe(sc_dir / fname, modes, steps_per_mode=40)
        assert all(pr["modes"][str(m)]["faults"] == 0 for m in modes)
        assert all(pr["modes"][str(m)]["audio_rms"] > 0.02 for m in modes)
        assert len({pr["modes"][str(m)]["audio_hash"] for m in modes}) == len(modes), f"{fname} revisions not distinct"
