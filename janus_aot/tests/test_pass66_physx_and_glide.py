"""Pass 66 regression tests: unmodified upstream NVIDIA PhysX 5.x (BSD-3-Clause /
Apache-2.0) lifted from freestanding x86-64 ELF64 with live randomization +
shiny 3dfx Voodoo Glide 2.x FX showcase lifted from x86-32 Pentium ELF32."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, LoadedDriver, SectionInfo
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.lift_x86 import lift_x86_driver
from janus_aot.pass66_physx_and_glide_upgrades import (
    FIXTURES_P66,
    _PHYSX_UPSTREAM_CPPS,
    build_3dfx_shiny_glide_wasm,
    build_nvidia_physx5_3d_wasm,
)

ROOT = Path(__file__).resolve().parents[1]
STAGED_WASM_DIR = Path("/tmp/janus-p66-site/docs/assets/wasm")
if not STAGED_WASM_DIR.is_dir():
    STAGED_WASM_DIR = ROOT.parent / "docs" / "assets" / "wasm"


def _has_llvm_wasm_toolchain() -> bool:
    for tool in ("clang", "clang++", "ld.lld", "wasm-ld"):
        cands = (f"/opt/homebrew/opt/llvm/bin/{tool}", f"/usr/local/opt/llvm/bin/{tool}", shutil.which(tool))
        if not any(c and Path(c).is_file() for c in cands):
            return False
    return bool(shutil.which("node"))


def _read_norm(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


@pytest.mark.fast
def test_pass66_physx_provenance_and_license_manifest():
    px = FIXTURES_P66 / "physx"
    prov = px / "PROVENANCE.txt"
    lic = px / "LICENSE.md"
    assert prov.is_file(), f"Missing {prov}"
    assert lic.is_file(), f"Missing {lic}"
    lic_text = _read_norm(lic).decode("utf-8")
    assert "NVIDIA" in lic_text and "Apache License" in lic_text

    raw_prov = _read_norm(prov).decode("utf-8")
    assert "NVIDIA-Omniverse/PhysX" in raw_prov
    assert "f87feb8a733d81fe168e427656bdcc11be104187" in raw_prov
    _, manifest_body = raw_prov.split("SHA-256 Manifest:", 1)

    expected = {}
    for ln in manifest_body.strip().splitlines():
        sha, size_s, rel = ln.split(None, 2)
        assert len(sha) == 64 and rel not in expected, ln
        expected[rel] = (int(size_s), sha)

    actual_files = {
        p.relative_to(px).as_posix(): p
        for p in px.rglob("*")
        if p.is_file() and p != prov
    }
    assert actual_files.keys() == expected.keys()
    for rel, fp in actual_files.items():
        data = _read_norm(fp)
        assert (len(data), hashlib.sha256(data).hexdigest()) == expected[rel], rel
    assert len(expected) >= 170, f"Expected >= 170 pinned PhysX fixture files, got {len(expected)}"
    for rel in _PHYSX_UPSTREAM_CPPS:
        assert (px / rel).is_file(), f"Missing upstream PhysX source: {rel}"


@pytest.mark.fast
def test_pass66_source_has_no_em_or_en_dashes():
    mod_path = FIXTURES_P66.parent / "pass66_physx_and_glide_upgrades.py"
    text = mod_path.read_text(encoding="utf-8")
    assert "\u2014" not in text and "\u2013" not in text


@pytest.mark.fast
def test_pass66_strict_lifter_mutation_sensitivity():
    """Mutation sensitivity proof: injecting an unsupported opcode into either an
    x86-64 or x86-32 guest image causes strict lifting to fail closed."""
    buf64 = bytes([0x0F, 0x01, 0xC1, 0xC3])  # vmcall; ret (unsupported hypervisor opcode)
    bad_x64 = LoadedDriver(
        name="bad_x64",
        source_path="bad_x64",
        sha256=hashlib.sha256(buf64).hexdigest(),
        raw_size=len(buf64),
        fmt="ELF64",
        arch="x86_64",
        image_base=0x401000,
        entry_va=0x401000,
        image=bytearray(buf64),
        sections=[SectionInfo(name=".text", vaddr=0x401000, vsize=len(buf64), raw_size=len(buf64), characteristics=IMAGE_SCN_MEM_EXECUTE)],
    )
    with pytest.raises(Exception):
        lift_x64_driver(bad_x64, prefix="mut64", strict=True, embed_image=False)

    buf32 = bytes([0x0F, 0x01, 0xC1, 0xC3])  # vmcall; ret
    bad_x86 = LoadedDriver(
        name="bad_x86",
        source_path="bad_x86",
        sha256=hashlib.sha256(buf32).hexdigest(),
        raw_size=len(buf32),
        fmt="ELF32",
        arch="x86_32",
        image_base=0x401000,
        entry_va=0x401000,
        image=bytearray(buf32),
        sections=[SectionInfo(name=".text", vaddr=0x401000, vsize=len(buf32), raw_size=len(buf32), characteristics=IMAGE_SCN_MEM_EXECUTE)],
    )
    with pytest.raises(Exception):
        lift_x86_driver(bad_x86, prefix="mut32", strict=True, embed_image=False)


_NODE_RUNTIME_CHECK = r'''
const fs = require("fs");
const [pxPath, glPath] = process.argv.slice(1);

async function run() {
  const pxMod = await WebAssembly.compile(fs.readFileSync(pxPath));
  if (WebAssembly.Module.imports(pxMod).length !== 0) throw new Error("PhysX has host imports");

  const mkPx = async (seed) => {
    const inst = await WebAssembly.instantiate(pxMod, {});
    const ex = inst.exports;
    if (ex.janus_wasm_init() !== 1) throw new Error("PhysX init != 1");
    if (seed !== undefined) ex.janus_wasm_set_seed(seed >>> 0);
    return ex;
  };

  // Determinism check when janus_wasm_set_seed is not called
  const d1 = await mkPx(), d2 = await mkPx();
  for (let i = 0; i < 10; i++) { d1.janus_wasm_step_frame(0); d2.janus_wasm_step_frame(0); }
  if (d1.janus_wasm_get_fnv_lo() !== d2.janus_wasm_get_fnv_lo() ||
      d1.janus_wasm_get_fnv_hi() !== d2.janus_wasm_get_fnv_hi()) {
    throw new Error("Default PhysX seed is not deterministic");
  }
  if (d1.janus_wasm_get_fault_count() !== 0 || d1.janus_wasm_get_trap_count() !== 0) {
    throw new Error("PhysX faults/traps non-zero");
  }

  // Randomization check: two distinct seeds must produce distinct frame hashes
  const sA = await mkPx(0x11223344), sB = await mkPx(0x99887766);
  for (let i = 0; i < 20; i++) { sA.janus_wasm_step_frame(0); sB.janus_wasm_step_frame(0); }
  const hA = `${sA.janus_wasm_get_fnv_lo()}:${sA.janus_wasm_get_fnv_hi()}`;
  const hB = `${sB.janus_wasm_get_fnv_lo()}:${sB.janus_wasm_get_fnv_hi()}`;
  if (hA === hB) throw new Error("PhysX seed randomization produced identical frames");

  // Spacebar (bit 4 = 16) re-drop check + rapid consecutive janus_wasm_set_seed check
  sA.janus_wasm_step_frame(16);
  const hSpc = `${sA.janus_wasm_get_fnv_lo()}:${sA.janus_wasm_get_fnv_hi()}`;
  if (hSpc === hA) throw new Error("PhysX Spacebar re-drop did not alter scene");
  sA.janus_wasm_set_seed(0xABCDEF01);
  sA.janus_wasm_step_frame(16);
  const hRapid = `${sA.janus_wasm_get_fnv_lo()}:${sA.janus_wasm_get_fnv_hi()}`;
  if (hRapid === hSpc) throw new Error("Rapid consecutive re-seed did not alter scene");

  // 3 distinct modes + fault injection check for both PhysX and 3dfx
  const glMod = await WebAssembly.compile(fs.readFileSync(glPath));
  if (WebAssembly.Module.imports(glMod).length !== 0) throw new Error("3dfx has host imports");
  const checkModes = async (mod, label) => {
    const hs = new Set();
    for (let m = 0; m < 3; m++) {
      const ex = (await WebAssembly.instantiate(mod, {})).exports;
      if (ex.janus_wasm_init() !== 1) throw new Error(label + " init != 1");
      if (ex.janus_wasm_get_fb_w() !== 320 || ex.janus_wasm_get_fb_h() !== 180) {
        throw new Error(label + " bad fb dims");
      }
      for (let i = 0; i < 12; i++) ex.janus_wasm_step_frame(m << 5);
      if (ex.janus_wasm_get_fault_count() !== 0 || ex.janus_wasm_get_trap_count() !== 0) {
        throw new Error(label + " mode " + m + " faults/traps non-zero");
      }
      hs.add(`${ex.janus_wasm_get_fnv_lo()}:${ex.janus_wasm_get_fnv_hi()}`);
      for (let fm = 1; fm <= 5; fm++) {
        if ((ex.janus_wasm_inject_fault(fm) >>> 0) < 0x80000000) {
          throw new Error(label + " fault inject failed");
        }
      }
    }
    if (hs.size !== 3) throw new Error(label + " modes not distinct");
  };
  await checkModes(pxMod, "physx");
  await checkModes(glMod, "glide");
  console.log(JSON.stringify({ ok: true, hA, hB, hSpc }));
}
run().catch(e => { console.error(e); process.exit(1); });
'''


@pytest.mark.fast
@pytest.mark.skipif(
    not (STAGED_WASM_DIR / "x64_physx_rigidbody_3d.wasm").is_file()
    or not (STAGED_WASM_DIR / "x86_3dfx_voodoo_glide2x.wasm").is_file()
    or not shutil.which("node"),
    reason="Requires staged Pass 66 WASMs and Node.js",
)
def test_pass66_staged_wasms_physx_randomization_and_3dfx_modes():
    proc = subprocess.run(
        [
            "node", "-e", _NODE_RUNTIME_CHECK,
            str(STAGED_WASM_DIR / "x64_physx_rigidbody_3d.wasm"),
            str(STAGED_WASM_DIR / "x86_3dfx_voodoo_glide2x.wasm"),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = json.loads(proc.stdout.strip())
    assert out["ok"] is True


@pytest.mark.skipif(not _has_llvm_wasm_toolchain(), reason="Requires LLVM clang/clang++/ld.lld/wasm-ld and Node.js")
def test_pass66_build_and_runtime_physx5_randomization_and_3dfx_glide(tmp_path: Path):
    physx_wasm = tmp_path / "x64_physx_rigidbody_3d.wasm"
    glide_wasm = tmp_path / "x86_3dfx_voodoo_glide2x.wasm"

    r_px = build_nvidia_physx5_3d_wasm(physx_wasm, work_dir=tmp_path / "px_work")
    r_gl = build_3dfx_shiny_glide_wasm(glide_wasm, work_dir=tmp_path / "gl_work")

    assert int(r_px["insns"]) >= 10000
    assert int(r_px["blocks"]) >= 800
    assert int(r_gl["insns"]) >= 1000
    assert int(r_gl["blocks"]) >= 20

    proc = subprocess.run(
        ["node", "-e", _NODE_RUNTIME_CHECK, str(physx_wasm), str(glide_wasm)],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = json.loads(proc.stdout.strip())
    assert out["ok"] is True
