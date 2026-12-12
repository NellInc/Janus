"""Pass 64 fixture, strict lift and staged WebAssembly checks."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from janus_aot.formats import LoadedDriver, SectionInfo
from janus_aot.lift_6502 import lift_6502_driver
from janus_aot.lift_arm64 import lift_arm64_driver
from janus_aot.lift_x86 import lift_x86_driver


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures_p64"
PROVENANCE = FIXTURES / "PROVENANCE.txt"
WASM_DIR = Path("/tmp/janus-p64-site/docs/assets/wasm")
if not WASM_DIR.is_dir():
    WASM_DIR = ROOT.parent / "docs" / "assets" / "wasm"


def _read(path: Path) -> bytes:
    raw = path.read_bytes()
    return raw if path.suffix in {".prg", ".ttf"} else raw.replace(b"\r\n", b"\n")


@pytest.mark.fast
def test_fixture_manifest_and_license_allowlist():
    raw = _read(PROVENANCE)
    header, rows = raw.decode("utf-8").split("SHA-256 Manifest:")
    grants = [line.split(": ", 1)[1].split(",", 1)[0]
              for line in header.splitlines() if line.startswith("- ")]
    assert grants == ["MIT License"] * 3 + ["Public Domain / MIT dual-licensed", "MIT License"]

    expected = {}
    for row in rows.strip().splitlines():
        sha, size, name = row.split()
        assert name not in expected, name
        expected[name] = (int(size), sha)
    files = {p.relative_to(FIXTURES).as_posix(): p for p in FIXTURES.rglob("*")
             if p.is_file() and p != PROVENANCE}
    assert files.keys() == expected.keys()
    for name, path in files.items():
        data = _read(path)
        assert (len(data), hashlib.sha256(data).hexdigest()) == expected[name], name

    for name in ("box2d_lite/LICENSE", "tinygl/LICENSE", "ProggyClean_LICENSE.txt", "stb_LICENSE.txt"):
        text = b" ".join(_read(files[name]).split())
        assert b"Permission is hereby granted, free of charge" in text, name
        assert b'THE SOFTWARE IS PROVIDED "AS IS"' in text, name
    assert b"public domain" in _read(files["stb_LICENSE.txt"]).lower()
    # Pin the reviewed set, including the upstream MIT declaration for the binary-only PRG.
    assert hashlib.sha256(raw).hexdigest() == "0e8ec6e3bafd1015658a5fb51ebfaf418f210eb765c43277c5c50f9d67a45160"


@pytest.mark.fast
@pytest.mark.parametrize("path", [ROOT / "pass64_real_software_wave2.py", PROVENANCE])
def test_no_long_dashes(path):
    assert not {"\u2013", "\u2014"}.intersection(_read(path).decode("utf-8")), path


def _driver(arch, raw, base=0x1000, entry=0x1000):
    prg = arch == "mos6502"
    image = raw[2:] if prg else raw
    name = "c64_invaders.prg" if prg else "sample"
    return LoadedDriver(
        name=name, source_path=name, sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw), fmt="C64_PRG" if prg else "raw", arch=arch,
        image_base=base, entry_va=entry, image=bytearray(image),
        sections=[SectionInfo(".prg" if prg else ".text", base, len(image), 0, 0x60000020)],
        exports={"MAIN": entry},
    )


@pytest.mark.fast
def test_c64_invaders_strict_lift():
    raw = _read(FIXTURES / "c64_invaders.prg")
    base = int.from_bytes(raw[:2], "little")
    assert base == 0x0801
    drv = _driver("mos6502", raw, base, 0x080D)
    result = lift_6502_driver(
        drv, prefix="c64i", strict=True,
        extra_roots=[drv.entry_va, 0x2852, 0x2856, 0x2857, 0x285C, 0x27AA],
    )
    assert not result.unsupported
    assert result.insn_count >= 3700


@pytest.mark.fast
@pytest.mark.parametrize("opcode,op", [
    ("f30fc2c101", "<"),   # cmpltss xmm0, xmm1
    ("f30fc2c100", "=="),  # cmpeqss
    ("f20fc2c101", "<"),   # cmpltsd
    ("f20fc2c102", "<="),  # cmplesd
    ("f20fc2c108", "=="),  # generic cmpsd xmm0, xmm1, 8 (must NOT hit string cmpsd!)
])
def test_scalar_sse_compare(opcode, op):
    drv = _driver("x86_32", bytes.fromhex(opcode + "c3"))
    result = lift_x86_driver(drv, strict=True)
    assert not result.unsupported and result.insn_count == 2
    body = result.c_source.split("B_00001000(", 1)[1]
    assert "X86_ESI" not in body and "X86_EDI" not in body
    # Ordered comparisons produce an all-bits mask, preserving every upper XMM bit.
    if opcode.startswith("f3"):
        expected = (
            "{ float _a = x86_u32_f32((uint32_t)janus_x86_xmm_lo[0]), "
            "_b = x86_u32_f32((uint32_t)janus_x86_xmm_lo[1]); "
            f"uint32_t _m = (_a {op} _b) ? 0xFFFFFFFFu : 0u; "
            "janus_x86_xmm_lo[0] = (janus_x86_xmm_lo[0] & 0xFFFFFFFF00000000ull) | (uint64_t)_m; }"
        )
    else:
        expected = (
            "{ double _a = x86_u64_f64(janus_x86_xmm_lo[0]), _b = x86_u64_f64(janus_x86_xmm_lo[1]); "
            f"janus_x86_xmm_lo[0] = (_a {op} _b) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
        )
    assert expected in result.c_source
    assert "janus_x86_xmm_hi[0] =" not in result.c_source


@pytest.mark.fast
def test_arm64_scalar_and_aliased_zip1():
    # FRINTN S0,S1; FRINTZ S2,S3; FRINTM S4,S5; FRINTP D6,D7; FRINTA S8,S9;
    # FCVTZS S10,S11; SCVTF S12,S13; ZIP1 V0.2S,V0.2S,V1.2S; RET.
    code = bytes.fromhex("2040241e 62c0251e a440251e e6c0641e 2841261e 6ab9a15e acd9215e 0038810e c0035fd6")
    result = lift_arm64_driver(_driver("arm64", code), strict=True)
    assert not result.unsupported and result.insn_count == 9
    body = result.c_source.split("/* 0000000000001000:", 1)[1]
    assert "((_t & 1) ? (float)(_t + 1) : _tf)" in body  # FRINTN ties-to-even
    assert "if (_r.f == 0.0f) _r.u = _a.u & 0x80000000u;" in body  # preserves -0.0f
    assert "if (_r.d == 0.0) _r.u = _a.u & 0x8000000000000000ull;" in body  # preserves -0.0
    assert "_a.f >= 8388608.0f || _a.f <= -8388608.0f" in body  # FRINTA exact integer cutoff
    assert "(_a.f >= 2147483648.0f) ? 0x7FFFFFFFu : ((_a.f <= -2147483648.0f) ? 0x80000000u" in body  # saturating FCVTZS
    assert "(float)((int32_t)(uint32_t)c->v_lo[13])" in body  # SCVTF S12, S13

    # Snapshot both sources before writing V0. The high word of each source is discarded.
    zip1, = [s for s in body.splitlines() if "uint8_t _a[16]" in s]
    assert "_a[_k]=(uint8_t)(c->v_lo[0]>>(_k*8))" in zip1
    assert "_b[_k]=(uint8_t)(c->v_lo[1]>>(_k*8))" in zip1
    assert re.findall(r"_o\[(\d+)\] = _([ab])\[(\d+)\];", zip1) == [
        (str(i), "a" if i < 4 else "b", str(i % 4)) for i in range(8)
    ]
    assert "_lo |= ((uint64_t)_o[_k])<<(_k*8);" in zip1
    assert zip1.endswith("c->v_lo[0] = _lo; c->v_hi[0] = 0ull; }")


REELMAGIC = "x86_reelmagic_dxr3_mpeg2"
MODES = {
    "atari2600_tia_beam_racing": 3,
    REELMAGIC: 3,
    "m6502_c64_vic2_sid_6581_8580": 2,
    "x64_physx_rigidbody_3d": 3,
    "x86_3dfx_voodoo_glide2x": 3,
    "arm64_switch_tegra_maxwell_3d": 3,
    "mips_n64_r4300i_rdp_3d": 3,
    "x64_avx2_f16c_neural_sr_mfg": 3,
    "ppc_mac_6100_g3_g4_g5": 4,
    "s390x_ibm_sys360_2250_crt": 3,
}


@pytest.mark.skipif(not WASM_DIR.is_dir() or not shutil.which("node"),
                    reason="Requires staged Pass 64 WASMs and Node.js")
def test_pass64_wasm_modes_and_reelmagic_loop():
    # Once the site exists, an incomplete ten-module set is a failure.
    js = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const [dir, modes, reel] = process.argv.slice(1);
const hashes = new Set();
function crop(e, x, y, w, h) {
  const fb = new Uint8Array(e.memory.buffer, e.janus_wasm_get_fb_ptr(), 320 * 180 * 4);
  let hash = 2166136261;
  for (let row = y; row < y + h; ++row) {
    const start = (row * 320 + x) * 4;
    for (let i = start; i < start + w * 4; ++i) hash = Math.imul(hash ^ fb[i], 16777619);
  }
  return hash;
}
for (const [name, count] of Object.entries(JSON.parse(modes))) {
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(dir, name + ".wasm")));
  assert.deepEqual(WebAssembly.Module.imports(mod), [], name);
  for (let mode = 0; mode < count; ++mode) {
    // Same tick, fresh state: animation or audio phase alone cannot distinguish modes.
    const e = new WebAssembly.Instance(mod, {}).exports;
    const label = name + " mode " + mode;
    const loop = name === reel && mode === 0;
    const video = [], counters = new Set();
    assert.equal(e.janus_wasm_init(), 1, label);
    assert.equal(e.janus_wasm_get_fb_w(), 320, label);
    assert.equal(e.janus_wasm_get_fb_h(), 180, label);
    for (let tick = 0; tick <= (loop ? 840 : 30); ++tick) {
      if (tick) e.janus_wasm_step_frame(mode << 5);
      const at = label + " tick " + tick;
      assert.equal(e.janus_wasm_get_frame_num(), tick, at);
      assert.equal(e.janus_wasm_get_fault_count(), 0, at);
      assert.equal(e.janus_wasm_get_trap_count(), 0, at);
      if (tick === 30) {
        const fnv = [e.janus_wasm_get_fnv_hi(), e.janus_wasm_get_fnv_lo()].join(":");
        assert(!hashes.has(fnv), at + " duplicate FNV " + fnv);
        hashes.add(fnv);
      }
      // Isolate clean footage from the HUD, block count, overlay and audio.
      if (loop && tick % 4 === 1) {
        video.push(crop(e, 8, 19, 210, 147));
        counters.add(crop(e, 227, 123, 85, 7));
      }
    }
    if (loop) {
      assert.equal(counters.size, 210, "decoded-frame counter stalled");
      const period = video.indexOf(video[0], 1);
      assert(period >= 72 && period <= 74, "unexpected clip length " + period);
      assert.equal(new Set(video.slice(0, period)).size, period, "duplicate picture");
      for (let i = period; i < video.length; ++i)
        assert.equal(video[i], video[i % period], "bad loop at decode " + (i + 1));
    }
  }
}
"""
    subprocess.run(["node", "-e", js, str(WASM_DIR), json.dumps(MODES), REELMAGIC],
                   check=True, timeout=180)
