"""JANUS-AOT v1.6.0 Compiler & Runtime Frontier Verification Suite.

Tests Tracks 3.1 through 3.6:
  - External independent Unicorn (QEMU-TCG) differential oracle across 9 ISAs + IEEE-754 FP
  - Zero-toolchain direct-WASM compilation across all 14 Tier-1 ISAs + native f64 FP
  - Pass (g+) multi-block natural loop SSA hoisting with bit-exact parity and -15 trap survival
  - Shared-memory multi-threaded WASM atomics (`--wasm-threads`, 4 concurrent Node worker_threads)
  - Multi-DSO dynamic linker closure + cross-DSO C++ exception unwind with CFI verification
  - Live `wasmtime run` WASI Preview 2 (`wasi:cli/command@0.2.0`) component execution
"""
from __future__ import annotations

import json
import random
import shutil
import struct
import subprocess
from pathlib import Path
import pytest

from janus_aot import diff_oracle as do
from janus_aot.eh_lift import (
    EhActionRecord,
    EhCallSiteRecord,
    EhCfiOp,
    EhFdeRecord,
    EhRttiType,
    JANUS_CFI_CFA_REG_OFFSET,
    JANUS_CFI_RESTORE_REG_CFA,
    UnifiedEhTables,
    serialize_eh_tables_c,
)
from janus_aot.lift_pi32v2 import Pi32v2Asm, build_pi32v2_elf32, lift_pi32v2_driver, load_pi32v2_elf32
from janus_aot.linker_closure import (
    ExportedSymbol,
    ImportedSymbol,
    ModuleDescriptor,
    RelocationRecord,
    build_dynamic_closure,
    build_multi_dso_eh_harness_c,
)
from janus_aot.opt_passes import devirtualize_indirect_dispatch_c
from janus_aot.recomp_wasm import compile_lifted_c_to_wasm, recomp_binary_to_wasm
from janus_aot.universal_converter import lift_any_driver
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c
from janus_aot.wasm_direct_emit import compile_lift_direct_to_wasm

PKG_DIR = Path(__file__).resolve().parent.parent


@pytest.mark.fast
def test_v16_unicorn_external_9isa_and_ieee754_fp_oracle() -> None:
    if not do.unicorn_available():
        pytest.skip("unicorn package not installed")
    rep = do.run_unicorn_diff_oracles(trials_per_isa=2, ops_per_trial=24)
    assert rep["passed"] is True, rep
    assert rep["isa_count"] == 9
    assert rep["includes_ieee754_fp"] is True
    assert rep["fp_mutation_caught"] is True
    assert rep["total_instructions_checked"] >= 400


@pytest.mark.fast
def test_v16_direct_wasm_all_14_tier1_isas_and_fp(tmp_path: Path) -> None:
    if not shutil.which("node"):
        pytest.skip("node not available")
    rng = random.Random(1601)
    cases = [
        ("x86_64", "x86_64", do._encode_x86_family_trial(rng, 8)[0], 0x00401000, 0),
        ("x86_32", "x86_32", do._encode_x86_family_trial(rng, 8)[0], 0x00401000, 0),
        ("arm64", "arm64", do._encode_arm64_trial(rng, 8)[0], 0x00401000, 0),
        ("arm32", "arm32", do._encode_arm32_trial(rng, 8)[0], 0x00401000, 0),
        ("riscv64", "riscv64", do._encode_rv64_trial(rng, 8)[0], 0x00401000, 10),
        ("mips_be", "mips_be", do._encode_mips_be_trial(rng, 8)[0], 0x00401000, 2),
        ("ppc_be", "ppc_be", do._encode_ppc_be_trial(rng, 8)[0], 0x00401000, 3),
        ("m68k", "m68k", do._encode_m68k_trial(rng, 8)[0], 0x00401000, 0),
        ("sh4", "sh4", do._encode_sh4_trial(rng, 8)[0], 0x00401000, 0),
        ("s390x", "s390x", do._encode_s390x_trial(rng, 8)[0], 0x00401000, 1),
        ("pdp11", "pdp11", bytes([0xC0, 0x15, 0x05, 0x00, 0x87, 0x00]), 0x0200, 0),
        ("mos6502", "mos6502", bytes([0xA9, 0x15, 0x69, 0x2A, 0x60]), 0x0200, 0),
        ("z80", "z80", bytes([0x3E, 0x10, 0x06, 0x22, 0x80, 0xC9]), 0x0200, 0),
        (
            "x86_64_fp",
            "x86_64",
            b"\x48\xB8" + struct.pack("<d", 3.5)
            + b"\x48\xB9" + struct.pack("<d", 1.25)
            + bytes([0x66, 0x48, 0x0F, 0x6E, 0xC0, 0x66, 0x48, 0x0F, 0x6E, 0xC9, 0xF2, 0x0F, 0x58, 0xC1, 0x66, 0x48, 0x0F, 0x7E, 0xC0, 0xC3]),
            0x00401000,
            0,
        ),
    ]
    for label, arch, raw, va, reg_idx in cases:
        drv = do._make_raw_driver(f"dw16_{label}", arch, raw, va)
        lifted = lift_any_driver(drv, prefix=f"dw16_{label}", strict=True)
        out_p = tmp_path / f"{label}.wasm"
        _, rec = compile_lift_direct_to_wasm(lifted, out_p, harden=True)
        assert rec["import_count"] == 0
        js = (
            f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({json.dumps(str(out_p))}));"
            "if(WebAssembly.Module.imports(m).length)throw 'imp';"
            f"const i=new WebAssembly.Instance(m,{{}});console.log(i.exports.janus_wasm_run_test(),i.exports.janus_wasm_get_reg({reg_idx}).toString());"
        )
        rc_s, reg_s = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout.strip().split()
        assert int(rc_s) == 0
        if label == "x86_64_fp":
            got_f = struct.unpack("<d", struct.pack("<Q", int(reg_s) & 0xFFFFFFFFFFFFFFFF))[0]
            assert got_f == 4.75
        elif label == "pdp11":
            assert int(reg_s) == 5
        elif label == "mos6502":
            assert int(reg_s) == 0x3F
        elif label == "z80":
            assert int(reg_s) == 0x32

    # 14th ISA: Pi32v2
    pasm = Pi32v2Asm(0x00010000)
    pasm.mov_imm32(0, 123); pasm.mov_imm32(1, 456); pasm.add_rr(0, 1); pasm.rts()
    pi_lifted, _ = lift_pi32v2_driver(load_pi32v2_elf32(build_pi32v2_elf32(pasm.assemble()[0])), prefix="dw16_pi")
    pi_p = tmp_path / "pi32.wasm"
    compile_lift_direct_to_wasm(pi_lifted, pi_p, harden=True)
    out_pi = subprocess.run(
        ["node", "-e", f"const fs=require('fs');const i=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({json.dumps(str(pi_p))})),{{}});console.log(i.exports.janus_wasm_run_test(),i.exports.janus_wasm_get_reg(0).toString());"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out_pi == "0 579"


@pytest.mark.fast
def test_v16_pass_g_plus_multiblock_natural_loop_and_trap(tmp_path: Path) -> None:
    mb_code = bytearray()
    mb_code += b"\xB9" + struct.pack("<I", 40_000)
    mb_code += b"\xB8" + struct.pack("<I", 1)
    mb_code += b"\xBA" + struct.pack("<I", 7)
    mb_code += b"\xF7\xC1\x01\x00\x00\x00\x74\x06"
    mb_code += b"\x01\xD0\x31\xC8\xEB\x05"
    mb_code += b"\x29\xD0\x83\xC2\x03"
    mb_code += b"\xFF\xC9\x75\xE9\xC3"
    drv = do._make_raw_driver("mb_diamond_x64", "x86_64", bytes(mb_code), 0x00401000)
    h_mb = harden_lifted_c(lift_any_driver(drv, prefix="mbl16", strict=True)).lift
    opt_c, stats = devirtualize_indirect_dispatch_c(h_mb.c_source)
    assert stats["multiblock_loops_hoisted"] >= 1
    assert stats["multiblock_loop_regs_hoisted"] >= 3

    def mk_harness(src: str, extra: str = "") -> str:
        return (
            f"#include <stdio.h>\n{src}\nint main(void){{"
            "static uint8_t stk[4096]; janus_x64_bus_t b={0};"
            "janus_x64_bus_map(&b,0x40000000ull,sizeof(stk),stk,JANUS_MEM_RAM);"
            "janus_x64_cpu_t c={0}; c.bus=&b; c.r[4]=0x40000FF0ull;"
            "janus_x64_mem_w64(&b,0x40000FF0ull,JANUS_RET_SENTINEL);"
            f"{extra} mbl16_call(&c,0x401000ull);"
            'printf("%llu %llu %llu %d\\n",(unsigned long long)c.r[0],(unsigned long long)c.r[2],(unsigned long long)c.block_count,g_janus_harden.last_error);'
            "return 0;}\n"
        )

    r_unopt = do._run_native_c(mk_harness(h_mb.c_source), tmp_path, "mb16_u")
    r_opt = do._run_native_c(mk_harness(opt_c), tmp_path, "mb16_o")
    r_trap = do._run_native_c(mk_harness(opt_c, "g_janus_harden.max_blocks = 300;"), tmp_path, "mb16_t")
    assert r_unopt == r_opt
    assert r_trap.endswith(" -15")


@pytest.mark.fast
def test_v16_wasm_shared_memory_threads_4_workers(tmp_path: Path) -> None:
    if not shutil.which("node"):
        pytest.skip("node not available")
    thr_c = f"""
#include <stdint.h>
#include "{(PKG_DIR / 'runtime_threads.h').as_posix()}"
static volatile uint32_t g_cnt = 0u;
static volatile uint32_t g_done = 0u;
static volatile int32_t  g_ftx = 0;
__attribute__((export_name("worker_run")))
uint32_t worker_run(uint32_t wid, uint32_t n) {{
    for (uint32_t i = 0u; i < n; ++i) (void)janus_wasm_atomic_fetch_add32(&g_cnt, 1u);
    if (janus_wasm_atomic_fetch_add32(&g_done, 1u) + 1u == 4u) {{
        janus_wasm_atomic_store32((volatile uint32_t *)&g_ftx, 1u);
        (void)janus_wasm_futex_wake32(&g_ftx, 1u);
    }}
    return wid;
}}
__attribute__((export_name("get_cnt"))) uint32_t get_cnt(void) {{ return janus_wasm_atomic_load32(&g_cnt); }}
"""
    wasm_p = tmp_path / "thr4.wasm"
    try:
        compile_lifted_c_to_wasm(
            thr_c,
            wasm_p,
            size_opt=True,
            enable_threads=True,
            import_shared_memory=True,
            initial_memory=262144,
            max_memory=16777216,
            use_lto=False,
        )
    except FileNotFoundError:
        pytest.skip("wasm clang/wasm-ld not installed")

    js_p = tmp_path / "workers.js"
    js_p.write_text(
        f"""
const fs = require('fs');
const {{ Worker, isMainThread, workerData, parentPort }} = require('worker_threads');
if (isMainThread) {{
  const mod = new WebAssembly.Module(fs.readFileSync({json.dumps(str(wasm_p))}));
  const mem = new WebAssembly.Memory({{ initial: 4, maximum: 256, shared: true }});
  const inst = new WebAssembly.Instance(mod, {{ env: {{ memory: mem }} }});
  let rem = 4;
  for (let w = 0; w < 4; w++) {{
    const wk = new Worker(__filename, {{ workerData: {{ mod, mem, w, n: 2500 }} }});
    wk.on('message', () => {{ if (--rem === 0) console.log(inst.exports.get_cnt()); }});
    wk.on('error', e => {{ console.error(e); process.exit(1); }});
  }}
}} else {{
  const {{ mod, mem, w, n }} = workerData;
  const inst = new WebAssembly.Instance(mod, {{ env: {{ memory: mem }} }});
  parentPort.postMessage(inst.exports.worker_run(w, n));
}}
""",
        encoding="utf-8",
    )
    out = subprocess.run(["node", str(js_p)], capture_output=True, text=True, check=True, timeout=15).stdout.strip()
    assert int(out) == 10000


@pytest.mark.fast
def test_v16_multi_dso_linker_closure_and_cross_dso_cpp_eh(tmp_path: Path) -> None:
    lib_throw = ModuleDescriptor(
        name="libthrow_dso.so", fmt="ELF64", image_size=0x10000, raw_image=bytearray(0x4000),
        needed=["libc.so.6"],
        exports=[ExportedSymbol("dso_raise_err", 0x1200, version="JANUS_1.0")],
    )
    lib_math = ModuleDescriptor(
        name="libmath_dso.so", fmt="ELF64", image_size=0x10000, raw_image=bytearray(0x4000),
        needed=["libthrow_dso.so", "libc.so.6"],
        exports=[ExportedSymbol("dso_compute", 0x1100, version="JANUS_1.0")],
        imports=[ImportedSymbol("dso_raise_err", 0x2000, required_version="JANUS_1.0")],
        relocations=[RelocationRecord("JUMP_SLOT", 0x2008, symbol="dso_raise_err")],
    )
    app = ModuleDescriptor(
        name="app_main.elf", fmt="ELF64", image_size=0x10000, raw_image=bytearray(0x4000),
        needed=["libmath_dso.so", "libc.so.6"],
        exports=[ExportedSymbol("app_entry", 0x1000)],
        imports=[ImportedSymbol("dso_compute", 0x2000, required_version="JANUS_1.0")],
        relocations=[RelocationRecord("JUMP_SLOT", 0x2008, symbol="dso_compute")],
    )
    mods = {"libmath_dso.so": lib_math, "libthrow_dso.so": lib_throw}
    plan = build_dynamic_closure(app, lambda k, _rp: mods.get(k))
    app_va = plan.global_symbol_vas["app_entry"]
    math_va = plan.global_symbol_vas["dso_compute"]
    throw_va = plan.global_symbol_vas["dso_raise_err"]
    catch_lp = app_va + 0x80

    tables = UnifiedEhTables(
        fdes=[
            EhFdeRecord(app_va, app_va + 0x200, 0, 1, 0, 1),
            EhFdeRecord(math_va, math_va + 0x200, 1, 0, 1, 2),
            EhFdeRecord(throw_va, throw_va + 0x200, 1, 0, 3, 1),
        ],
        callsites=[EhCallSiteRecord(app_va + 0x10, 0x30, catch_lp, 0)],
        actions=[EhActionRecord(type_filter=1, next_action=-1)],
        cfi_ops=[
            EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, 7, 16),
            EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, 7, 16),
            EhCfiOp(JANUS_CFI_RESTORE_REG_CFA, 3, -8),
            EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, 7, 16),
        ],
        rtti_types=[EhRttiType(type_id=1, type_va=0x55550001, name="JanusDsoError")],
    )
    eh_c = serialize_eh_tables_c(tables, "dso_eh")
    src = build_multi_dso_eh_harness_c(plan, eh_c, PKG_DIR, eh_prefix="dso_eh") + f"""
#include <stdio.h>
int main(void) {{
    uint64_t h_m = janus_dlopen_handle("libmath_dso.so");
    uint64_t h_t = janus_dlopen_handle("libthrow_dso.so");
    int cfi_ok = janus_dso_cfi_is_allowed(janus_dlsym_lookup(h_m, "dso_compute"))
              && janus_dso_cfi_is_allowed(janus_dlsym_lookup(h_t, "dso_raise_err"))
              && !janus_dso_cfi_is_allowed(0xDEADC0DEULL);
    static uint8_t mem[16384];
    janus_eh_cpu_state_t st = {{0}};
    st.mem = mem; st.mem_len = sizeof(mem); st.regs[7] = 0x2000;
    uint64_t saved_rbx = 0xCAFEBABE12345678ULL;
    __builtin_memcpy(mem + 0x2000 + 16 - 8, &saved_rbx, 8);
    st.regs[3] = 0xBAD00000ULL;
    janus_eh_push_frame(&st, 0u, 0x2000, 0x{app_va + 0x20:X}ULL);
    janus_eh_push_frame(&st, 1u, 0x2000, 0x{math_va + 0x20:X}ULL);
    janus_eh_push_frame(&st, 2u, 0x2000, 0x{throw_va + 0x20:X}ULL);
    int rc = janus_eh_raise_exception(&st, &dso_eh_catalog, 0x7777ULL, 1, 0u);
    printf("cfi=%d rc=%d lp=0x%llx rbx=0x%llx\\n",
        cfi_ok, rc, (unsigned long long)st.pc, (unsigned long long)st.regs[3]);
    return 0;
}}
"""
    out = do._run_native_c(src, tmp_path, "dso_eh_test")
    assert out == f"cfi=1 rc=-77 lp=0x{catch_lp:x} rbx=0xcafebabe12345678"


@pytest.mark.fast
def test_v16_wasip2_command_component_live_wasmtime(tmp_path: Path) -> None:
    if not (shutil.which("wasm-tools") and shutil.which("wasmtime") and shutil.which("node")):
        pytest.skip("wasm-tools / wasmtime / node required")
    out_wasm = tmp_path / "pdp11_p2.wasm"
    rep = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout",
        out_wasm,
        target="wasip2",
        harden=True,
        size_opt=True,
        verify_node=True,
    )
    assert rep["passed"] is True
    assert rep["wasip2"]["component_kind"] == "wasi:cli/command@0.2.0"
    assert rep["wasip2"]["component_validated"] is True
    assert rep["wasip2"]["wasmtime_component_invoke_rc"] == 0
    assert "JANUS-UNIX-V7-PDP11-1975!" in rep["wasip2"]["wasmtime_component_invoke_out"]
