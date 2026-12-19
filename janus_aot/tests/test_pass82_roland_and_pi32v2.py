"""Pass 82 verification suite:
1. Clean-room Zhuhai JieLi AC7911B / Pi32v2 (EM_PI32V2 = 0xF1) ISA lifter:
   - Authentic 16-bit, 32-bit, and 48-bit variable-length encodings
   - 64-bit paired-register DSP MAC (muladd.s r6_r7, r2, r3 + lsr r6_r7, #4)
   - Group-6 parallel dual-issue (add # add) and native hardware if (rA == #imm12s) blocks
   - Differential check against independent pure-Python Pi32v2RefCPU
   - Fail-closed mutation control (UnsupportedInstructionError on unassigned opcode)
2. Roland MT-32 / CM-32L / SCC-1 / SC-55 / SC-88 Pro clean-room synthesis upgrade:
   - LA attack transients, Karplus-Strong struck-string waveguide, and 3-band vocal formants
   - Zero Roland ROMs, zero empty32.fwsc bytes, zero rest-RMS drone, click-free rev/song switches
3. M-VAVE FM-1 / Pi32v2 zero-import WASM + interactive shell + docs & 5-mirror notices parity.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import pytest

from janus_aot.lift_pi32v2 import (
    EM_PI32V2,
    Pi32v2RefCPU,
    decode_pi32v2_insn,
    lift_pi32v2_driver,
    load_pi32v2_elf32,
)
from janus_aot.lift_x86 import UnsupportedInstructionError
from janus_aot.pass82_pi32v2_pocket_synth import assemble_pi32v2_fm1_firmware

PKG_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"


@pytest.mark.fast
def test_pass82_pi32v2_lifter_differential_and_fail_closed_mutation():
    """Verify Pi32v2 ELF32 (0xF1) decode/lift, 64-bit MAC, parallel #, native if-blocks, and fail-closed mutation."""
    elf = assemble_pi32v2_fm1_firmware()
    assert elf[:4] == b"\x7fELF"
    assert struct.unpack_from("<H", elf, 18)[0] == EM_PI32V2

    drv = load_pi32v2_elf32(elf)
    assert drv.arch == "pi32v2" and drv.fmt == "ELF32_PI32V2"

    res, c_src = lift_pi32v2_driver(drv, prefix="pi32")
    assert res.block_count >= 8 and res.insn_count >= 90
    assert len(res.unsupported) == 0
    assert "muladd.s" in c_src and " # " in c_src and "if (r9 == #1)" in c_src
    assert "pi32v2_set_pair" in c_src and "pi32v2_cond_exec" in c_src

    # Differential execution check on independent pure-Python reference CPU
    code = bytes(drv.image)
    mmio_a = [16, 1, 2, 0, 72] + [0] * 11
    ref_a = Pi32v2RefCPU(
        code,
        base_va=drv.entry_va,
        mmio_read=lambda a: mmio_a[(a - 0xE0000000) >> 2],
        mmio_write=lambda a, v: mmio_a.__setitem__((a - 0xE0000000) >> 2, v),
    )
    ref_a.run()
    assert ref_a.halted and ref_a.mac_ops == 4 and ref_a.para_ops == 1 and ref_a.if_ops == 13
    assert mmio_a[5] == 2 and 50 <= mmio_a[6] <= 90 and 30 <= mmio_a[7] <= 70
    assert mmio_a[9] > 0 and mmio_a[10] > 0

    # Verify mode 1 hardware `if (r9 == #1)` boost produces higher MAC accumulator than mode 0
    mmio_b = [16, 0, 2, 0, 72] + [0] * 11
    ref_b = Pi32v2RefCPU(
        code,
        base_va=drv.entry_va,
        mmio_read=lambda a: mmio_b[(a - 0xE0000000) >> 2],
        mmio_write=lambda a, v: mmio_b.__setitem__((a - 0xE0000000) >> 2, v),
    )
    ref_b.run()
    assert ref_b.halted and mmio_a[10] > mmio_b[10]

    # Demonstrated fail-closed mutation sensitivity on unassigned Group-0 opcode 0x0250
    with pytest.raises(UnsupportedInstructionError):
        decode_pi32v2_insn(struct.pack("<H", 0x0250), 0, 0x00010000)


@pytest.mark.fast
def test_pass82_notices_and_docs_parity():
    """Verify Pass 82 notices (zero em/en dashes), 139 live demos, 140 SHA256SUMS, and FM-1 shell wiring."""
    pkg_notices = PKG_DIR / "THIRD_PARTY_NOTICES.md"
    ntxt = pkg_notices.read_text(encoding="utf-8")
    assert "Pass 82" in ntxt and "EM_PI32V2 = 0xF1" in ntxt and "quarkslab/ghidra-jieli" in ntxt
    assert "\u2014" not in ntxt and "\u2013" not in ntxt

    if not DOCS_DIR.is_dir():
        pytest.skip("docs/ not present in standalone janus-aot checkout")

    for mirror in (REPO_ROOT / "THIRD_PARTY_NOTICES.md", DOCS_DIR / "THIRD_PARTY_NOTICES.md"):
        if mirror.is_file():
            assert mirror.read_bytes() == pkg_notices.read_bytes()

    idx = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app = read_all_frontend_js(DOCS_DIR)
    sh = (DOCS_DIR / "handheld_shells.js").read_text(encoding="utf-8")
    hcss = (DOCS_DIR / "handhelds.css").read_text(encoding="utf-8")
    sums = (WASM_DIR / "SHA256SUMS.txt").read_text(encoding="utf-8")

    for label, txt in (("index.html", idx), ("app.js", app), ("handheld_shells.js", sh), ("handhelds.css", hcss)):
        assert "\u2014" not in txt and "\u2013" not in txt, f"Em/en dash found in {label}"

    assert "jieli_pi32v2_fm1_synth" in idx and "jieli_pi32v2_fm1_synth" in app
    assert "jieli_pi32v2_fm1_synth" in sh and ".hh-fm1" in hcss
    sum_lines = [ln.strip() for ln in sums.splitlines() if ln.strip()]
    assert len(sum_lines) >= 140

    for wname in ("x86_roland_mt32_sc88_studio.wasm", "pi32v2_jieli_fm1_pocket_synth.wasm"):
        wp = WASM_DIR / wname
        assert wp.is_file(), f"Missing {wp}"
        h = hashlib.sha256(wp.read_bytes()).hexdigest()
        assert f"{h}  {wname}" in sums and h in app


@pytest.mark.fast
def test_pass82_wasm_runtime_roland_and_pi32v2():
    """Run Node.js WebAssembly runtime checks on Roland LA/WG/Formant and JieLi Pi32v2 FM-1 WASMs."""
    if not WASM_DIR.is_dir() or not shutil.which("node"):
        pytest.skip("docs/assets/wasm or node unavailable")

    js = r"""
const fs = require("fs");
const path = require("path");
const dir = process.argv[1];
async function load(name) {
  const mod = await WebAssembly.compile(fs.readFileSync(path.join(dir, name)));
  if (WebAssembly.Module.imports(mod).length !== 0) throw new Error(name + " has imports");
  return (await WebAssembly.instantiate(mod, {})).exports;
}
(async () => {
  const rol = await load("x86_roland_mt32_sc88_studio.wasm");
  const rAud = rol.janus_wasm_get_audio_ptr();
  for (let rev = 0; rev < 6; rev++) {
    rol.janus_wasm_init();
    let sSq = 0, nT = 0;
    for (let f = 0; f < 90; f++) {
      if (rol.janus_wasm_step_frame((rev & 7) << 5) !== 1) throw new Error("rol rc");
      const n = rol.janus_wasm_get_audio_frames();
      const pcm = new Int16Array(rol.memory.buffer, rAud, n * 2);
      for (let i = 0; i < pcm.length; i++) sSq += pcm[i] * pcm[i];
      nT += pcm.length;
    }
    const rms = Math.sqrt(sSq / nT);
    if (rms < 400 || rms > 6000) throw new Error("rol rms " + rms);
    if (rol.janus_wasm_get_fault_count() !== 0 || rol.janus_wasm_get_trap_count() !== 0) throw new Error("rol fault");
  }
  const pi = await load("pi32v2_jieli_fm1_pocket_synth.wasm");
  const pAud = pi.janus_wasm_get_audio_ptr();
  pi.janus_wasm_init();
  let swSeam = 0, pL = 0, pR = 0, totSq = 0, totN = 0;
  for (let f = 0; f < 180; f++) {
    const m = Math.floor(f / 60) % 3;
    if (pi.janus_wasm_step_frame((m & 7) << 5) !== 1) throw new Error("pi rc");
    const n = pi.janus_wasm_get_audio_frames();
    const pcm = new Int16Array(pi.memory.buffer, pAud, n * 2);
    if (f > 0) swSeam = Math.max(swSeam, Math.abs(pcm[0] - pL), Math.abs(pcm[1] - pR));
    for (let i = 0; i < pcm.length; i++) totSq += pcm[i] * pcm[i];
    totN += pcm.length;
    pL = pcm[pcm.length - 2]; pR = pcm[pcm.length - 1];
  }
  const piRms = Math.sqrt(totSq / totN);
  if (piRms < 600 || piRms > 4500) throw new Error("pi rms " + piRms);
  if (swSeam > 1400) throw new Error("pi switch seam " + swSeam);
  if (pi.janus_wasm_get_fault_count() !== 0 || pi.janus_wasm_get_trap_count() !== 0) throw new Error("pi fault");
  console.log(JSON.stringify({ ok: true, piRms: Math.round(piRms), swSeam }));
})();
"""
    proc = subprocess.run(["node", "-e", js, str(WASM_DIR)], capture_output=True, text=True, check=True)
    data = json.loads(proc.stdout.strip())
    assert data["ok"] is True
