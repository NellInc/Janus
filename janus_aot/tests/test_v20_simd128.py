"""JANUS-AOT v2.0.0 Track A.1: Auto-Vectorizing WebAssembly SIMD128 Verification Suite.

Verifies:
  1. x86-64 SSE2 128-bit loops auto-lower via Pass (h) (`pass_wasm_simd128_vectorize_c`)
     into native WASM `v128.*` (`f32x4.*`, `f64x2.*`, `i32x4.*`, `i64x2.*`, `i16x8.*`,
     `i8x16.*`, `v128.xor`/`or`/`andnot`) verified directly via `wasm-tools print`.
  2. ARM64 NEON 128-bit loops auto-lower into native WASM `v128.*` (`v128.xor`/`and`/`or`/
     `andnot`, `i32x4.add`/`sub`/`mul`, `f32x4.add`/`mul`, `f64x2.add`/`mul`).
  3. Bit-exact differential parity: Unicorn QEMU-TCG == Scalar WASM == SIMD128 WASM.
  4. Hardening survival: SIMD128 loops still trap with `-15` (step budget exhausted).
  5. Mutation sensitivity: flipping 1 bit in a vectorized lane breaks parity immediately.
"""
from __future__ import annotations

import json
import re
import shutil
import statistics
import struct
import subprocess
from pathlib import Path
from typing import Dict

import pytest

from janus_aot.formats import load_driver
from janus_aot.lift_arm64 import lift_arm64_driver
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.opt_passes import devirtualize_indirect_dispatch_c, pass_wasm_simd128_vectorize_c
from janus_aot.recomp_wasm import compile_lifted_c_to_wasm, find_wasm_clang
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c


def _find_lld() -> str | None:
    for cand in ("/opt/homebrew/opt/lld/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld", "ld.lld"):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    return None


def _count_wasm_simd_ops(wasm_path: Path) -> Dict[str, int]:
    wat = subprocess.run(["wasm-tools", "print", str(wasm_path)], capture_output=True, text=True, check=True).stdout
    ops: Dict[str, int] = {}
    for m in re.finditer(r"\b((?:v128|f32x4|f64x2|i32x4|i64x2|i16x8|i8x16)\.[a-z0-9_]+)\b", wat):
        ops[m.group(1)] = ops.get(m.group(1), 0) + 1
    return ops


SSE2_KERNEL_C = r"""
#include <stdint.h>
#include <immintrin.h>

__attribute__((noinline))
uint64_t sse2_stress(const float *fa, const float *fb, float *fout,
                     const double *da, const double *db, double *dout,
                     const int32_t *ia, const int32_t *ib, const int32_t *ic, int32_t *iout,
                     uint32_t iters) {
    __m128 vf0 = _mm_loadu_ps(fa);
    __m128 vf1 = _mm_loadu_ps(fb);
    __m128d vd0 = _mm_loadu_pd(da);
    __m128d vd1 = _mm_loadu_pd(db);
    __m128i vi0 = _mm_loadu_si128((const __m128i *)ia);
    __m128i vi1 = _mm_loadu_si128((const __m128i *)ib);
    __m128i vi2 = _mm_loadu_si128((const __m128i *)ic);
    for (uint32_t k = 0; k < iters; ++k) {
        vf0 = _mm_add_ps(_mm_mul_ps(vf0, vf1), _mm_sqrt_ps(_mm_max_ps(vf1, _mm_min_ps(vf0, vf1))));
        vd0 = _mm_add_pd(_mm_mul_pd(vd0, vd1), vd1);
        vi0 = _mm_add_epi32(vi0, vi1);
        vi0 = _mm_sub_epi32(vi0, vi2);
        vi0 = _mm_andnot_si128(vi2, vi0);
        vi0 = _mm_or_si128(vi0, vi1);
        vi0 = _mm_xor_si128(vi0, vi2);
        vi0 = _mm_add_epi16(vi0, vi2);
        vi0 = _mm_add_epi8(vi0, vi1);
        vi0 = _mm_add_epi64(vi0, vi2);
    }
    _mm_storeu_ps(fout, vf0);
    _mm_storeu_pd(dout, vd0);
    _mm_storeu_si128((__m128i *)iout, vi0);
    return (uint64_t)(uint32_t)iout[0] ^ ((uint64_t)(uint32_t)iout[3] << 32);
}
"""

NEON_KERNEL_C = r"""
#include <stdint.h>
#include <arm_neon.h>

__attribute__((noinline))
uint64_t neon_stress(const float *fa, const float *fb, float *fout,
                     const double *da, const double *db, double *dout,
                     const uint32_t *ia, const uint32_t *ib,
                     const uint32_t *ic, uint32_t *iout, uint32_t iters) {
    float32x4_t vf0 = vld1q_f32(fa);
    float32x4_t vf1 = vld1q_f32(fb);
    float64x2_t vd0 = vld1q_f64(da);
    float64x2_t vd1 = vld1q_f64(db);
    uint32x4_t vi0 = vld1q_u32(ia);
    uint32x4_t vi1 = vld1q_u32(ib);
    uint32x4_t vi2 = vld1q_u32(ic);
    for (uint32_t k = 0; k < iters; ++k) {
        vf0 = vaddq_f32(vmulq_f32(vf0, vf1), vf1);
        vd0 = vaddq_f64(vmulq_f64(vd0, vd1), vd1);
        vi0 = vaddq_u32(vi0, vi1);
        vi0 = vsubq_u32(vi0, vi2);
        vi0 = vmulq_u32(vi0, vi1);
        vi0 = vbicq_u32(vi0, vi2);
        vi0 = vorrq_u32(vi0, vi1);
        vi0 = veorq_u32(vi0, vi2);
    }
    vst1q_f32(fout, vf0);
    vst1q_f64(dout, vd0);
    vst1q_u32(iout, vi0);
    return (uint64_t)iout[0] ^ ((uint64_t)iout[3] << 32);
}
"""


@pytest.mark.fast
def test_v20_x64_sse2_wasm_simd128_parity_trap_and_mutation(tmp_path: Path) -> None:
    lld = _find_lld()
    if not (lld and shutil.which("node") and shutil.which("wasm-tools")):
        pytest.skip("ld.lld / node / wasm-tools required")
    try:
        clang = find_wasm_clang()
    except FileNotFoundError:
        pytest.skip("LLVM clang with wasm32 target required")

    src = tmp_path / "sse2.c"
    obj = tmp_path / "sse2.o"
    elf = tmp_path / "sse2.elf"
    src.write_text(SSE2_KERNEL_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-msse2", "-msse4.1",
            "-ffreestanding", "-fno-stack-protector", "-fno-pic", "-fno-pie", "-mno-red-zone",
            "-c", str(src), "-o", str(obj),
        ],
        check=True,
    )
    subprocess.run(
        [lld, "-m", "elf_x86_64", "-static", "-nostdlib", "-e", "sse2_stress", str(obj), "-o", str(elf)],
        check=True,
    )
    drv = load_driver(elf)
    lifted = lift_x64_driver(drv, prefix="simd20", strict=True)
    h = harden_lifted_c(lifted).lift
    opt_c, stats = devirtualize_indirect_dispatch_c(h.c_source, opt_simd128=True)
    assert stats["simd128_ops_vectorized"] >= 14

    def _wrap(body_c: str) -> str:
        return body_c + f"""
static uint8_t g_ram[65536];
static janus_x64_bus_t g_bus;
static janus_x64_cpu_t g_cpu;
__attribute__((export_name("run_kernel")))
uint64_t run_kernel(uint32_t iters, uint32_t max_blocks) {{
    g_bus.region_count = 0;
    janus_x64_bus_map(&g_bus, 0x20000000ull, sizeof(g_ram), g_ram, JANUS_MEM_RAM);
    __builtin_memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.bus = &g_bus;
    janus_harden_reset();
    g_janus_harden.max_blocks = max_blocks;
    float fa[4] = {{1.25f, 2.5f, 3.75f, 4.125f}};
    float fb[4] = {{0.5f, 0.75f, 1.125f, 0.875f}};
    double da[2] = {{1.5, 2.25}};
    double db[2] = {{0.75, 0.5}};
    int32_t ia[4] = {{11, -22, 333, 4444}};
    int32_t ib[4] = {{5, 7, 13, 17}};
    int32_t ic[4] = {{3, 19, 29, 31}};
    __builtin_memcpy(g_ram + 0x1000, fa, 16);
    __builtin_memcpy(g_ram + 0x1020, fb, 16);
    __builtin_memcpy(g_ram + 0x1060, da, 16);
    __builtin_memcpy(g_ram + 0x1080, db, 16);
    __builtin_memcpy(g_ram + 0x10C0, ia, 16);
    __builtin_memcpy(g_ram + 0x10E0, ib, 16);
    __builtin_memcpy(g_ram + 0x1100, ic, 16);
    g_cpu.r[7] = 0x20001000ull; g_cpu.r[6] = 0x20001020ull; g_cpu.r[2] = 0x20001040ull;
    g_cpu.r[1] = 0x20001060ull; g_cpu.r[8] = 0x20001080ull; g_cpu.r[9] = 0x200010A0ull;
    /* simd20_call pushes JANUS_X64_RET_SENTINEL onto [rsp-8], so stack args sit at rsp+0..rsp+32 */
    uint64_t rsp = 0x20008008ull; g_cpu.r[4] = rsp;
    janus_x64_mem_w64(&g_bus, rsp + 0, 0x200010C0ull);
    janus_x64_mem_w64(&g_bus, rsp + 8, 0x200010E0ull);
    janus_x64_mem_w64(&g_bus, rsp + 16, 0x20001100ull);
    janus_x64_mem_w64(&g_bus, rsp + 24, 0x20001120ull);
    janus_x64_mem_w64(&g_bus, rsp + 32, (uint64_t)iters);
    simd20_call(&g_cpu, 0x{drv.entry_va:x}ull);
    return g_cpu.r[0];
}}
__attribute__((export_name("get_last_err"))) int32_t get_last_err(void) {{ return g_janus_harden.last_error; }}
__attribute__((export_name("get_out_u32"))) uint32_t get_out_u32(uint32_t off) {{
    uint32_t v = 0; __builtin_memcpy(&v, g_ram + off, 4); return v;
}}
"""

    w_sc = tmp_path / "scalar.wasm"
    w_si = tmp_path / "simd128.wasm"
    compile_lifted_c_to_wasm(_wrap(opt_c), w_sc, size_opt=False, enable_simd128=False, run_wasm_opt=False, use_lto=False)
    compile_lifted_c_to_wasm(_wrap(opt_c), w_si, size_opt=False, enable_simd128=True, run_wasm_opt=False, use_lto=False)

    ops = _count_wasm_simd_ops(w_si)
    for req in (
        "f32x4.add", "f32x4.mul", "f32x4.sqrt", "f32x4.pmin", "f32x4.pmax",
        "f64x2.add", "f64x2.mul", "i32x4.add", "i32x4.sub", "i16x8.add",
        "i8x16.add", "i64x2.add", "v128.xor", "v128.andnot", "v128.or",
    ):
        assert ops.get(req, 0) > 0, f"Missing native WASM SIMD128 op {req}: {ops}"

    # Mutation sensitivity: corrupt 1 lane in janus_xmm_v128_add_i32x4 (bit 2, unmasked by ic[0]=3) -> parity MUST fail
    mut_c = opt_c.replace(
        "wasm_i32x4_add(janus_v128_from_u64x2(*dlo, *dhi), janus_v128_from_u64x2(slo, shi))",
        "wasm_i32x4_add(janus_v128_from_u64x2(*dlo ^ 4ull, *dhi), janus_v128_from_u64x2(slo, shi))",
        1,
    )
    assert mut_c != opt_c
    w_mut = tmp_path / "simd128_mut.wasm"
    compile_lifted_c_to_wasm(_wrap(mut_c), w_mut, size_opt=False, enable_simd128=True, run_wasm_opt=False, use_lto=False)

    js = tmp_path / "check.cjs"
    js.write_text(
        """
const fs = require('fs');
const [sc, si, mu] = process.argv.slice(2);
function run(p, it, mb) {
  const m = new WebAssembly.Module(fs.readFileSync(p));
  if (WebAssembly.Module.imports(m).length !== 0) throw new Error('non-zero imports');
  const { exports: e } = new WebAssembly.Instance(m, {});
  const ret = BigInt.asUintN(64, e.run_kernel(it, mb)).toString();
  const r4 = (b) => [0,4,8,12].map(d => e.get_out_u32(b + d) >>> 0);
  return { ret, err: e.get_last_err(), fout: r4(0x1040), dout: r4(0x10A0), iout: r4(0x1120) };
}
console.log(JSON.stringify({
  sc: run(sc, 100, 100000),
  si: run(si, 100, 100000),
  mut: run(mu, 100, 100000),
  trap: run(si, 10000, 50),
}));
""",
        encoding="utf-8",
    )
    got = json.loads(subprocess.run(["node", str(js), str(w_sc), str(w_si), str(w_mut)], capture_output=True, text=True, check=True).stdout)
    assert got["sc"] == got["si"]
    assert got["sc"]["err"] == 0
    assert got["trap"]["err"] == -15
    assert got["mut"]["iout"] != got["si"]["iout"], "1-bit lane mutation was not caught!"

    # Also cross-check against Unicorn if available
    try:
        import unicorn as uc
        from unicorn import x86_const
    except ImportError:
        return
    mu_u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    img_base = drv.image_base & ~0xFFF
    img_sz = max(0x10000, ((drv.image_base + len(drv.image) - img_base + 0xFFF) & ~0xFFF))
    mu_u.mem_map(img_base, img_sz)
    mu_u.mem_write(drv.image_base, bytes(drv.image))
    mu_u.mem_map(0x20000000, 0x10000)
    mu_u.mem_write(0x20001000, struct.pack("<4f", 1.25, 2.5, 3.75, 4.125))
    mu_u.mem_write(0x20001020, struct.pack("<4f", 0.5, 0.75, 1.125, 0.875))
    mu_u.mem_write(0x20001060, struct.pack("<2d", 1.5, 2.25))
    mu_u.mem_write(0x20001080, struct.pack("<2d", 0.75, 0.5))
    mu_u.mem_write(0x200010C0, struct.pack("<4i", 11, -22, 333, 4444))
    mu_u.mem_write(0x200010E0, struct.pack("<4i", 5, 7, 13, 17))
    mu_u.mem_write(0x20001100, struct.pack("<4i", 3, 19, 29, 31))
    mu_u.mem_map(0xDEAD0000, 0x1000)
    for r, v in (
        (x86_const.UC_X86_REG_RDI, 0x20001000), (x86_const.UC_X86_REG_RSI, 0x20001020),
        (x86_const.UC_X86_REG_RDX, 0x20001040), (x86_const.UC_X86_REG_RCX, 0x20001060),
        (x86_const.UC_X86_REG_R8, 0x20001080), (x86_const.UC_X86_REG_R9, 0x200010A0),
        (x86_const.UC_X86_REG_RSP, 0x20008000),
    ):
        mu_u.reg_write(r, v)
    mu_u.mem_write(0x20008000, struct.pack("<6Q", 0xDEAD0000, 0x200010C0, 0x200010E0, 0x20001100, 0x20001120, 100))
    mu_u.emu_start(drv.entry_va, 0xDEAD0000)
    assert int(got["si"]["ret"]) == mu_u.reg_read(x86_const.UC_X86_REG_RAX)
    assert got["si"]["fout"] == list(struct.unpack("<4I", bytes(mu_u.mem_read(0x20001040, 16))))
    assert got["si"]["dout"] == list(struct.unpack("<4I", bytes(mu_u.mem_read(0x200010A0, 16))))
    assert got["si"]["iout"] == list(struct.unpack("<4I", bytes(mu_u.mem_read(0x20001120, 16))))


@pytest.mark.fast
def test_v20_arm64_neon_wasm_simd128_parity_and_trap(tmp_path: Path) -> None:
    lld = _find_lld()
    if not (lld and shutil.which("node") and shutil.which("wasm-tools")):
        pytest.skip("ld.lld / node / wasm-tools required")
    try:
        clang = find_wasm_clang()
    except FileNotFoundError:
        pytest.skip("LLVM clang with wasm32 target required")

    src = tmp_path / "neon.c"
    obj = tmp_path / "neon.o"
    elf = tmp_path / "neon.elf"
    src.write_text(NEON_KERNEL_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=aarch64-unknown-linux-gnu", "-O2",
            "-ffreestanding", "-fno-stack-protector", "-fno-pic", "-fno-pie",
            "-c", str(src), "-o", str(obj),
        ],
        check=True,
    )
    subprocess.run(
        [lld, "-m", "aarch64linux", "-static", "-nostdlib", "-e", "neon_stress", str(obj), "-o", str(elf)],
        check=True,
    )
    drv = load_driver(elf)
    lifted = lift_arm64_driver(drv, prefix="neon20", strict=True)
    h = harden_lifted_c(lifted).lift
    opt_c, stats = devirtualize_indirect_dispatch_c(h.c_source, opt_simd128=True)
    assert stats["simd128_ops_vectorized"] >= 6, f"Expected NEON SIMD128 ops, got {stats}"

    wrapper = opt_c + f"""
static uint8_t g_ram[65536];
static janus_arm64_bus_t g_bus;
static janus_arm64_cpu_t g_cpu;
__attribute__((export_name("run_neon")))
uint64_t run_neon(uint32_t iters, uint32_t max_blocks) {{
    g_bus.region_count = 0;
    janus_arm64_bus_map(&g_bus, 0x20000000ull, sizeof(g_ram), g_ram, JANUS_MEM_RAM);
    __builtin_memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.bus = &g_bus;
    janus_harden_reset();
    g_janus_harden.max_blocks = max_blocks;
    float fa[4] = {{1.5f, 2.25f, 3.5f, 4.75f}};
    float fb[4] = {{0.5f, 0.75f, 1.25f, 0.25f}};
    double da[2] = {{1.25, 2.5}};
    double db[2] = {{0.5, 0.75}};
    uint32_t ia[4] = {{11u, 22u, 333u, 4444u}};
    uint32_t ib[4] = {{5u, 7u, 13u, 17u}};
    uint32_t ic[4] = {{3u, 19u, 29u, 31u}};
    __builtin_memcpy(g_ram + 0x1000, fa, 16);
    __builtin_memcpy(g_ram + 0x1020, fb, 16);
    __builtin_memcpy(g_ram + 0x1060, da, 16);
    __builtin_memcpy(g_ram + 0x1080, db, 16);
    __builtin_memcpy(g_ram + 0x10C0, ia, 16);
    __builtin_memcpy(g_ram + 0x10E0, ib, 16);
    __builtin_memcpy(g_ram + 0x1100, ic, 16);
    /* AArch64 AAPCS64: x0..x7, stack[0..2] */
    g_cpu.x[0] = 0x20001000ull; g_cpu.x[1] = 0x20001020ull; g_cpu.x[2] = 0x20001040ull;
    g_cpu.x[3] = 0x20001060ull; g_cpu.x[4] = 0x20001080ull; g_cpu.x[5] = 0x200010A0ull;
    g_cpu.x[6] = 0x200010C0ull; g_cpu.x[7] = 0x200010E0ull;
    g_cpu.sp = 0x20008000ull;
    janus_arm64_mem_w64(&g_bus, 0x20008000ull, 0x20001100ull);
    janus_arm64_mem_w64(&g_bus, 0x20008008ull, 0x20001120ull);
    janus_arm64_mem_w64(&g_bus, 0x20008010ull, (uint64_t)iters);
    g_cpu.x[30] = JANUS_ARM64_RET_SENTINEL;
    neon20_call(&g_cpu, 0x{drv.entry_va:x}ull);
    return g_cpu.x[0];
}}
__attribute__((export_name("get_last_err"))) int32_t get_last_err(void) {{ return g_janus_harden.last_error; }}
__attribute__((export_name("get_out_u32"))) uint32_t get_out_u32(uint32_t off) {{
    uint32_t v = 0; __builtin_memcpy(&v, g_ram + off, 4); return v;
}}
"""
    w_sc = tmp_path / "neon_sc.wasm"
    w_si = tmp_path / "neon_si.wasm"
    compile_lifted_c_to_wasm(wrapper, w_sc, size_opt=False, enable_simd128=False, run_wasm_opt=False, use_lto=False)
    compile_lifted_c_to_wasm(wrapper, w_si, size_opt=False, enable_simd128=True, run_wasm_opt=False, use_lto=False)

    ops = _count_wasm_simd_ops(w_si)
    for req in ("f32x4.add", "f32x4.mul", "f64x2.add", "f64x2.mul", "i32x4.add", "i32x4.mul", "v128.xor", "v128.or"):
        assert ops.get(req, 0) > 0, f"Missing NEON->WASM SIMD128 op {req}: {ops}"

    js = tmp_path / "check_n.cjs"
    js.write_text(
        """
const fs = require('fs');
const [sc, si] = process.argv.slice(2);
function run(p, it, mb) {
  const m = new WebAssembly.Module(fs.readFileSync(p));
  const { exports: e } = new WebAssembly.Instance(m, {});
  const ret = BigInt.asUintN(64, e.run_neon(it, mb)).toString();
  const r4 = (b) => [0,4,8,12].map(d => e.get_out_u32(b + d) >>> 0);
  return { ret, err: e.get_last_err(), fout: r4(0x1040), dout: r4(0x10A0), iout: r4(0x1120) };
}
console.log(JSON.stringify({ sc: run(sc, 100, 100000), si: run(si, 100, 100000), trap: run(si, 10000, 50) }));
""",
        encoding="utf-8",
    )
    got = json.loads(subprocess.run(["node", str(js), str(w_sc), str(w_si)], capture_output=True, text=True, check=True).stdout)
    assert got["sc"] == got["si"]
    assert got["sc"]["err"] == 0
    assert got["trap"]["err"] == -15

    # Cross-check against Unicorn ARM64 if available
    try:
        import unicorn as uc
        from unicorn import arm64_const
    except ImportError:
        return
    mu_u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    img_base = drv.image_base & ~0xFFF
    img_sz = max(0x10000, ((drv.image_base + len(drv.image) - img_base + 0xFFF) & ~0xFFF))
    mu_u.mem_map(img_base, img_sz)
    mu_u.mem_write(drv.image_base, bytes(drv.image))
    mu_u.mem_map(0x20000000, 0x10000)
    mu_u.mem_write(0x20001000, struct.pack("<4f", 1.5, 2.25, 3.5, 4.75))
    mu_u.mem_write(0x20001020, struct.pack("<4f", 0.5, 0.75, 1.25, 0.25))
    mu_u.mem_write(0x20001060, struct.pack("<2d", 1.25, 2.5))
    mu_u.mem_write(0x20001080, struct.pack("<2d", 0.5, 0.75))
    mu_u.mem_write(0x200010C0, struct.pack("<4I", 11, 22, 333, 4444))
    mu_u.mem_write(0x200010E0, struct.pack("<4I", 5, 7, 13, 17))
    mu_u.mem_write(0x20001100, struct.pack("<4I", 3, 19, 29, 31))
    mu_u.mem_map(0xDEAD0000, 0x1000)
    for r, v in (
        (arm64_const.UC_ARM64_REG_X0, 0x20001000), (arm64_const.UC_ARM64_REG_X1, 0x20001020),
        (arm64_const.UC_ARM64_REG_X2, 0x20001040), (arm64_const.UC_ARM64_REG_X3, 0x20001060),
        (arm64_const.UC_ARM64_REG_X4, 0x20001080), (arm64_const.UC_ARM64_REG_X5, 0x200010A0),
        (arm64_const.UC_ARM64_REG_X6, 0x200010C0), (arm64_const.UC_ARM64_REG_X7, 0x200010E0),
        (arm64_const.UC_ARM64_REG_SP, 0x20008000), (arm64_const.UC_ARM64_REG_X30, 0xDEAD0000),
    ):
        mu_u.reg_write(r, v)
    mu_u.mem_write(0x20008000, struct.pack("<3Q", 0x20001100, 0x20001120, 100))
    mu_u.emu_start(drv.entry_va, 0xDEAD0000)
    assert int(got["si"]["ret"]) == mu_u.reg_read(arm64_const.UC_ARM64_REG_X0)
    assert got["si"]["fout"] == list(struct.unpack("<4I", bytes(mu_u.mem_read(0x20001040, 16))))
    assert got["si"]["dout"] == list(struct.unpack("<4I", bytes(mu_u.mem_read(0x200010A0, 16))))
    assert got["si"]["iout"] == list(struct.unpack("<4I", bytes(mu_u.mem_read(0x20001120, 16))))
