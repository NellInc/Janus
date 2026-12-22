"""JANUS-AOT v2.1.0 Pillar 9 Verification Suite: 10-Surface C Fuzzer, Extended SIMD128 (x86-32 SSE2 + PPC AltiVec), Direct-WASM Fault Injection & SourceMap v3."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import pytest

from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo
from janus_aot.lift_arm64 import lift_arm64_driver
from janus_aot.llvm_ir_emit import find_llvm_tool
from janus_aot.simd_lower import (
    emit_wasm_simd128_ppc_altivec_helpers_c,
    emit_wasm_simd128_x86_sse2_helpers_c,
)
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c
from janus_aot.wasm_direct_emit import compile_lift_direct_to_wasm


@pytest.mark.fast
def test_v21_direct_wasm_5_of_5_fault_injection_and_sourcemap(tmp_path: Path) -> None:
    # Real ARM64 code: mov x0, #40; add x0, x0, #2; ret
    code = struct.pack("<III", 0xD2800500, 0x91000800, 0xD65F03C0)
    drv = LoadedDriver(
        name="direct_sm_a64",
        source_path="direct_sm_a64.bin",
        sha256="0" * 64,
        raw_size=len(code),
        fmt="RAW",
        arch="arm64",
        image_base=0x1000,
        entry_va=0x1000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x1000, len(code), len(code), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
    )
    lifted = lift_arm64_driver(drv, prefix="dsma64", strict=True)
    out_wasm = tmp_path / "direct_a64.wasm"
    raw, rec = compile_lift_direct_to_wasm(lifted, out_wasm, mode="sandbox", harden=True, emit_sourcemap=True)
    assert rec["import_count"] == 0
    assert rec["fault_injection_supported"] is True
    assert rec["mapped_va_count"] >= 3
    sm = json.loads(rec["sourcemap_json"])
    assert sm["version"] == 3 and len(sm["mappings"]) > 0
    assert Path(str(out_wasm) + ".map").is_file()

    if shutil.which("node"):
        js = f"""
const fs = require('fs');
const m = new WebAssembly.Module(fs.readFileSync({json.dumps(str(out_wasm))}));
if (WebAssembly.Module.imports(m).length !== 0) throw new Error('imports');
const e = new WebAssembly.Instance(m, {{}}).exports;
const rc = e.janus_wasm_run_test();
const x0 = Number(e.janus_wasm_get_reg(0));
if (rc !== 0 || x0 !== 42) throw new Error('run mismatch: rc=' + rc + ' x0=' + x0);
const faults = [1, 2, 3, 4, 5].map(k => e.janus_wasm_inject_fault(k));
if (JSON.stringify(faults) !== '[-11,-12,-13,-14,-15]') throw new Error('faults=' + JSON.stringify(faults));
if (e.janus_wasm_inject_fault(99) !== 0) throw new Error('invalid kind must return 0');
console.log('DIRECT_WASM_V21_OK');
"""
        r = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
        assert "DIRECT_WASM_V21_OK" in r.stdout


@pytest.mark.fast
def test_v21_simd128_ppc_altivec_and_x86_sse2_wasm_lowering(tmp_path: Path) -> None:
    clang = find_llvm_tool("clang")
    wasm_ld = find_llvm_tool("wasm-ld")
    node = shutil.which("node")
    if not (clang and wasm_ld and node):
        pytest.skip("clang, wasm-ld, and node required")

    src = f"""
#include <stdint.h>
{emit_wasm_simd128_ppc_altivec_helpers_c()}
{emit_wasm_simd128_x86_sse2_helpers_c()}

__attribute__((export_name("run_altivec_x86_simd128")))
uint32_t run_altivec_x86_simd128(uint32_t seed) {{
    uint32_t a[4] = {{ seed + 1u, seed + 2u, seed + 3u, seed + 4u }};
    uint32_t b[4] = {{ 10u, 20u, 30u, 40u }};
    uint32_t d[4] = {{0}}, d2[4] = {{0}};
    janus_altivec_vadduwm(d, a, b);
    janus_altivec_vxor(d, d, b);
    janus_x86_sse2_paddd(d2, d, a);
    float s = (float)seed;
    float fa[4] = {{ s + 1.5f, s + 2.5f, s + 3.5f, s + 4.5f }};
    float fb[4] = {{ 3.25f, 2.75f, 1.75f, 3.5f }};
    float fc[4] = {{ 0.5f, 0.5f, 0.5f, 0.5f }};
    float fd[4] = {{0}}, fd2[4] = {{0}};
    janus_altivec_vmaddfp(fd, fa, fb, fc);
    janus_x86_sse2_mulps(fd2, fd, fb);
    return d2[0] ^ d2[1] ^ d2[2] ^ d2[3] ^ (uint32_t)(fd2[0] + fd2[3]);
}}
"""
    c_p = tmp_path / "simd_ext.c"
    o_p = tmp_path / "simd_ext.o"
    w_p = tmp_path / "simd_ext.wasm"
    c_p.write_text(src, encoding="utf-8")
    subprocess.run([clang, "--target=wasm32", "-O3", "-msimd128", "-nostdlib", "-c", str(c_p), "-o", str(o_p)], check=True)
    subprocess.run([wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", str(o_p), "-o", str(w_p)], check=True)

    # Verify native WASM v128 instructions were actually emitted
    if shutil.which("wasm-tools"):
        wat = subprocess.run(["wasm-tools", "print", str(w_p)], capture_output=True, text=True, check=True).stdout
        assert "i32x4.add" in wat and "f32x4.mul" in wat and "v128.xor" in wat

    # Compute exact reference in Python for seed=7
    a = [8, 9, 10, 11]
    b = [10, 20, 30, 40]
    d = [((x + y) & 0xFFFFFFFF) ^ y for x, y in zip(a, b)]
    d2 = [(x + y) & 0xFFFFFFFF for x, y in zip(d, a)]
    exp = (d2[0] ^ d2[1] ^ d2[2] ^ d2[3] ^ int((8.5 * 3.25 + 0.5) * 3.25 + (11.5 * 3.5 + 0.5) * 3.5)) & 0xFFFFFFFF

    js = f"""
const fs = require('fs');
const m = new WebAssembly.Module(fs.readFileSync({json.dumps(str(w_p))}));
if (WebAssembly.Module.imports(m).length !== 0) throw new Error('imports');
const e = new WebAssembly.Instance(m, {{}}).exports;
console.log(e.run_altivec_x86_simd128(7) >>> 0);
"""
    got = int(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout.strip())
    assert got == exp, f"SIMD128 result {got} != {exp}"


@pytest.mark.fast
def test_v21_c_runtime_fuzzer_10_surfaces_smoke() -> None:
    if sys.platform == "win32":
        pytest.skip("ASan/UBSan C runtime fuzzer runs on macOS/Linux")
    from janus_aot.fuzz.run_c_runtime_fuzz import run_c_runtime_fuzz
    rep = run_c_runtime_fuzz(seconds=2)
    assert rep["passed"] is True
    assert rep["asan_ubsan_findings"] == 0
    assert len(rep["surfaces"]) == 10
