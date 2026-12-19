"""Pass 67 verification suite covering Wave 1 UI, Wave 2 retro homebrew, Wave 3 audio & 8088 DOS,
Wave 4 historical/quantum/FPGA/mainframe & Esoteric-7 software upgrades, lifter extensions,
mutation sensitivity, and live Node.js runtime verification across all 29 upgraded WASMs."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from janus_aot.lift_m68k import lift_m68k_driver
from janus_aot.lift_ppc_be import lift_ppc_be_driver
from janus_aot.lift_x86 import UnsupportedInstructionError, lift_x86_driver
from janus_aot.formats import LoadedDriver, SectionInfo

PKG_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PKG_DIR.parent
DOCS_DIR = REPO_ROOT / "docs"
WASM_DIR = DOCS_DIR / "assets" / "wasm"

PASS67_WASM_FILES = [
    # Wave 2 (13)
    "m6502_bbc_micro_sn76489.wasm",
    "z80_msx2_v9938_ay8910.wasm",
    "arm64_switch2_ampere_3d.wasm",
    "mips_ps1_r3000a_gte_3d.wasm",
    "ppc64_xbox360_xenon_xenos_3d.wasm",
    "x64_xbox_one_series_xs_3d.wasm",
    "m68k_classic_mac_aline_traps.wasm",
    "m68k_amiga_1000_4000_ocs_aga.wasm",
    "m68k_genesis_ym2612_vdp_stress.wasm",
    "x86_xbox_nv2a_3d.wasm",
    "ppc32_gamecube_wii_gx_3d.wasm",
    "m6809_vectrex_vector_crt.wasm",
    "virtualboy_v810_stereo_3d.wasm",
    # Wave 3 (5)
    "x86_adlib_gold_opl3_studio.wasm",
    "x86_gravis_gus_max_extreme.wasm",
    "x86_sbawe_32_64_emu8000.wasm",
    "x86_roland_mt32_sc88_studio.wasm",
    "x86_16_8088_cga_composite_pwm.wasm",
    # Wave 4 + Esoteric-7 (11)
    "babbage_1837_analytical_engine.wasm",
    "turing_1940_bletchley_bombe.wasm",
    "quantum_openqasm3_statevector.wasm",
    "fpga_ice40_lut4_bitstream.wasm",
    "symbolics_3600_lisp_machine.wasm",
    "pendulum_reversible_cpu.wasm",
    "iapx432_1981_capability_cpu.wasm",
    "neuromorphic_snn_aer_core.wasm",
    "cm2_1987_hypercube_simd.wasm",
    "vax_openvms_banking_3d.wasm",
    "ia64_epic_nonstop_3d.wasm",
]

TEXT_EXTS = {
    ".c", ".h", ".cpp", ".hpp", ".hlsl", ".hlsli", ".asm", ".v", ".pcf",
    ".lisp", ".janus", ".i432", ".txt", ".md", ".json", ".inf", "",
}


def _sha256_matches_crlf_safe(path: Path, expected: str) -> bool:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() == expected:
        return True
    is_text = (
        path.suffix.lower() in TEXT_EXTS
        or path.name.upper().endswith("LICENSE")
        or path.name in ("COPYING", "UNLICENSE", "NESL_COPYRIGHT", "+BUILD_INFO", "copyright")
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
def test_pass67_fixture_provenance_sha256_all_waves():
    """Verify every vendored Pass 67 fixture across Waves 2, 3, and 4 matches its PROVENANCE.txt SHA-256."""
    checked = 0
    for dirname, min_count in [
        ("fixtures_p67_w2", 65),
        ("fixtures_p67_w3", 30),
        ("fixtures_p67_w4", 27),
    ]:
        fdir = PKG_DIR / dirname
        prov = fdir / "PROVENANCE.txt"
        assert prov.is_file(), f"Missing provenance manifest: {prov}"
        entries = 0
        for line in prov.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^([0-9a-f]{64})\s+(\d+)\s+(.+)$", line.strip())
            if not m:
                continue
            expected_sha, _, rest = m.groups()
            # W2/W3 have path as first token; W4 has license column before path containing '/'
            rel = None
            for tok in rest.split():
                cand = fdir / tok
                if "/" in tok and cand.is_file():
                    rel = tok
                    break
            assert rel is not None, f"Could not resolve fixture path in {prov}: {line}"
            fpath = fdir / rel
            assert _sha256_matches_crlf_safe(fpath, expected_sha), f"SHA-256 mismatch for {fpath}"
            entries += 1
            checked += 1
        assert entries >= min_count, f"Expected >= {min_count} entries in {prov}, got {entries}"
    assert checked >= 122


@pytest.mark.fast
def test_pass67_zero_em_en_dashes():
    """Enforce zero em/en dashes across all Pass 67 builders, notices, and website copy."""
    targets = [
        PKG_DIR / "pass67_wave2_retro_homebrew.py",
        PKG_DIR / "pass67_wave2_batch2.py",
        PKG_DIR / "pass67_wave3_audio_and_dos.py",
        PKG_DIR / "pass67_wave4_historical_esoteric.py",
        PKG_DIR / "THIRD_PARTY_NOTICES.md",
    ]
    if (DOCS_DIR / "index.html").is_file():
        targets.extend([DOCS_DIR / "index.html", DOCS_DIR / "app.js"])
    for path in targets:
        assert path.is_file(), f"Expected file missing: {path}"
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Found em dash in {path}"
        assert "\u2013" not in txt, f"Found en dash in {path}"


@pytest.mark.fast
def test_pass67_lifter_extensions_and_mutation_sensitivity():
    """Verify Pass 67 lifter extensions succeed cleanly AND fail closed on mutated invalid opcodes."""
    # 1. x86-32 fence opcodes (sfence / lfence / mfence + ret)
    x86_code = bytes([0x0F, 0xAE, 0xF8, 0x0F, 0xAE, 0xE8, 0x0F, 0xAE, 0xF0, 0xC3])
    drv_x86 = LoadedDriver(
        name="fence_test.bin", source_path="mem", sha256="0" * 64, raw_size=len(x86_code),
        fmt="RAW", arch="x86_32", image_base=0x1000, entry_va=0x1000,
        image=bytearray(x86_code), sections=[SectionInfo(".text", 0x1000, len(x86_code), len(x86_code), 0x60000020)],
    )
    res_x86 = lift_x86_driver(drv_x86, prefix="tfnc", strict=True)
    assert res_x86.insn_count == 4 and len(res_x86.unsupported) == 0

    # 2. M68k move An, usp / move usp, An + rts + mutation sensitivity on illegal opcode 0x000C
    m68k_code = bytes([0x4E, 0x60, 0x4E, 0x68, 0x4E, 0x75])
    drv_m68k = LoadedDriver(
        name="usp_test.bin", source_path="mem", sha256="0" * 64, raw_size=len(m68k_code),
        fmt="RAW", arch="m68k", image_base=0x1000, entry_va=0x1000,
        image=bytearray(m68k_code), sections=[SectionInfo(".text", 0x1000, len(m68k_code), len(m68k_code), 0x60000020)],
    )
    res_m68k = lift_m68k_driver(drv_m68k, prefix="tusp", strict=True)
    assert res_m68k.insn_count == 3 and len(res_m68k.unsupported) == 0

    bad_m68k = bytearray(m68k_code)
    bad_m68k[0:2] = bytes([0x00, 0x0C])  # Mutated invalid immediate ALU EA word
    drv_m68k_bad = LoadedDriver(
        name="usp_mut.bin", source_path="mem", sha256="0" * 64, raw_size=len(bad_m68k),
        fmt="RAW", arch="m68k", image_base=0x1000, entry_va=0x1000,
        image=bad_m68k, sections=[SectionInfo(".text", 0x1000, len(bad_m68k), len(bad_m68k), 0x60000020)],
    )
    with pytest.raises(UnsupportedInstructionError):
        lift_m68k_driver(drv_m68k_bad, prefix="tusp_bad", strict=True)

    # 3. PowerPC BE Gekko paired-singles (psq_l, ps_mr, dcbi, blr) + mutation sensitivity on invalid op=0x00000000
    ppc_words = [
        0xE0230000,  # psq_l f1, 0(r3), 0, 0
        0x10200890,  # ps_mr f1, f1 (op=4, xo=72)
        0x7C0323AC,  # dcbi r3, r4
        0x4E800020,  # blr
    ]
    ppc_code = b"".join(w.to_bytes(4, "big") for w in ppc_words)
    drv_ppc = LoadedDriver(
        name="gekko_test.bin", source_path="mem", sha256="0" * 64, raw_size=len(ppc_code),
        fmt="RAW", arch="ppc_be", image_base=0x80004000, entry_va=0x80004000,
        image=bytearray(ppc_code), sections=[SectionInfo(".text", 0x80004000, len(ppc_code), len(ppc_code), 0x60000020)],
    )
    res_ppc = lift_ppc_be_driver(drv_ppc, prefix="tgkk", strict=True)
    assert res_ppc.insn_count == 4 and len(res_ppc.unsupported) == 0

    bad_ppc = bytearray(ppc_code)
    bad_ppc[0:4] = b"\x00\x00\x00\x00"
    drv_ppc_bad = LoadedDriver(
        name="gekko_mut.bin", source_path="mem", sha256="0" * 64, raw_size=len(bad_ppc),
        fmt="RAW", arch="ppc_be", image_base=0x80004000, entry_va=0x80004000,
        image=bad_ppc, sections=[SectionInfo(".text", 0x80004000, len(bad_ppc), len(bad_ppc), 0x60000020)],
    )
    with pytest.raises(UnsupportedInstructionError):
        lift_ppc_be_driver(drv_ppc_bad, prefix="tgkk_bad", strict=True)


@pytest.mark.fast
def test_pass67_all_29_staged_wasms_runtime_and_interactive():
    """Verify all 29 Pass 67 WASMs in docs/assets/wasm/ execute with 0 imports, 0 faults,
    0 scanlines, distinct modes, interactive I/O, and exact app.js SHA-256 sync."""
    if not WASM_DIR.is_dir():
        pytest.skip("docs/assets/wasm not present in standalone package checkout")
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    # Verify all 84 app.js WASM_MODULES SHA-256 entries match disk byte-for-byte
    from janus_aot.tests._frontend_js import read_all_frontend_js
    app_js = read_all_frontend_js(DOCS_DIR)
    entries = re.findall(
        r'(\w+):\s*\{\s*url:\s*"assets/wasm/([^"]+)"(.*?)(?=\n    \w+:\s*\{\s*url:|\n  \};)',
        app_js,
        re.S,
    )
    assert len(entries) >= 84
    for key, fname, blk in entries:
        sm = re.search(r'sha256:\s*"([0-9a-f]{64})"', blk)
        assert sm, f"Missing sha256 for {key} in docs/app.js"
        disk_sha = hashlib.sha256((WASM_DIR / fname).read_bytes()).hexdigest()
        assert sm.group(1) == disk_sha, f"app.js SHA-256 mismatch for {key} ({fname})"

    js = r"""
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const wasmDir = process.argv[1];
const files = JSON.parse(process.argv[2]);

(async () => {
  for (const fname of files) {
    const buf = fs.readFileSync(path.join(wasmDir, fname));
    const mod = await WebAssembly.compile(buf);
    assert.strictEqual(WebAssembly.Module.imports(mod).length, 0, `${fname} must have 0 imports`);
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    assert.strictEqual(ex.janus_wasm_init() | 0, 1, `${fname} init failed`);
    const hashes = new Set();
    const nModes = fname === "x64_xbox_one_series_xs_3d.wasm" ? 2 : 3;
    for (let m = 0; m < nModes; m++) {
      for (let f = 0; f < 4; f++) ex.janus_wasm_step_frame(m << 5);
      hashes.add((ex.janus_wasm_get_fnv_lo() >>> 0) + ":" + (ex.janus_wasm_get_fnv_hi() >>> 0));
    }
    assert(hashes.size >= 2, `${fname} modes did not diverge (${hashes.size})`);
    assert.strictEqual(ex.janus_wasm_get_fault_count() >>> 0, 0, `${fname} had guest faults`);
    assert.strictEqual(ex.janus_wasm_get_trap_count() >>> 0, 0, `${fname} had guest traps`);
    assert.strictEqual(ex.janus_wasm_get_fb_flags() >>> 0, 1, `${fname} must report flags=1 (no scanlines)`);
    assert.deepStrictEqual(
      [1, 2, 3, 4, 5].map((k) => ex.janus_wasm_inject_fault(k) | 0),
      [-2147483647, -2147483646, -2147483645, -2147483644, -2147483643],
      `${fname} --harden fault injection failed`
    );
  }

  // Interactive Wave 4 I/O verification
  async function testInteractive(fname, payload, expectSubstr) {
    const mod = await WebAssembly.compile(fs.readFileSync(path.join(wasmDir, fname)));
    const { exports: ex } = await WebAssembly.instantiate(mod, {});
    assert.strictEqual(ex.janus_wasm_init() | 0, 1);
    const ptr = ex.janus_wasm_get_input_ptr() >>> 0;
    const raw = Buffer.from(payload, "utf8");
    const mem = new Uint8Array(ex.memory.buffer, ptr, 1024);
    mem.fill(0);
    mem.set(raw);
    const rc = ex.janus_wasm_set_input_len(raw.length) | 0;
    assert(rc >= 0, `${fname} interactive rejected valid input (rc=${rc})`);
    ex.janus_wasm_step_frame(0);
    const olen = ex.janus_wasm_get_output_len() >>> 0;
    const optr = ex.janus_wasm_get_output_ptr() >>> 0;
    const out = Buffer.from(ex.memory.buffer, optr, olen).toString("utf8");
    assert(out.includes(expectSubstr), `${fname} interactive output missing '${expectSubstr}': ${out}`);
  }

  await testInteractive("quantum_openqasm3_statevector.wasm", "OPENQASM 3.0;\nqubit[4] q;\nh q[0];\ncx q[0], q[1];", "OPENQASM 3.0 OK");
  await testInteractive("turing_1940_bletchley_bombe.wasm", "WETTERVORHERSAGEBERLIN", "DEC=WETTERVORHERSAGEBERLIN");
  await testInteractive("symbolics_3600_lisp_machine.wasm", "I FEEL CURIOUS ABOUT LISP", "ELIZA>");
  console.log("PASS67_ALL_29_WASMS_AND_3_INTERACTIVE_OK");
})();
"""
    proc = subprocess.run(
        [node_bin, "-e", js, str(WASM_DIR), json.dumps(PASS67_WASM_FILES)],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert proc.returncode == 0, f"Node verification failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "PASS67_ALL_29_WASMS_AND_3_INTERACTIVE_OK" in proc.stdout
