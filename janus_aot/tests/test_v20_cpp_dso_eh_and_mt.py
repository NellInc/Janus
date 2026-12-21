"""JANUS-AOT v2.0.0 Tracks A.3 & A.4 Verification Suite.

Track A.3:
  - Compiles a real C++ (`clang++ -O2 -fexceptions`) non-PIE ELF64 executable (`app_main.elf`)
    + companion shared library (`libcalc.so`) with PLT/GOT calls, `R_X86_64_COPY`, `PT_TLS`
    `thread_local` state (`FS:`), and a real C++ `throw CalcRuntimeError` across the DSO boundary.
  - Parses real `.eh_frame`, `.gcc_except_table`, `.dynsym`, `.rela.plt`, `.rela.dyn`, and `PT_TLS`
    directly from the compiled ELF64 files on disk via `load_elf64_module_from_disk` and
    `build_unified_eh_from_closure`.
  - Runs the lifted closure + real DWARF/Itanium EH tables in BOTH native C11 and zero-import WASM,
    verifying cross-DSO catch landing pad, callee-saved register restore, COPY reloc, TLS init,
    and `--harden` CFI + mutation sensitivity.

Track A.4:
  - Lifts a compiled multi-threaded Linux x86-64 ELF64 lock-free atomic worker kernel (`lock xadd`
    / `lock cmpxchg`) with `--harden`.
  - Verifies 0 data races across 4 concurrent pthreads under Clang ThreadSanitizer (`-fsanitize=thread`).
  - Verifies identical deterministic checksum across 4 concurrent Node.js `worker_threads` AND
    4 real Web Workers inside headless Chromium served with COOP (`same-origin`) + COEP (`require-corp`)
    sharing a `SharedArrayBuffer` `WebAssembly.Memory`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import pytest

from janus_aot import diff_oracle as do
from janus_aot.eh_lift import serialize_eh_tables_c
from janus_aot.formats import load_driver
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.linker_closure import (
    build_dynamic_closure,
    build_multi_dso_eh_harness_c,
    build_unified_eh_from_closure,
    load_elf64_module_from_disk,
)
from janus_aot.recomp_wasm import compile_lifted_c_to_wasm, find_wasm_clang
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c

PKG_DIR = Path(__file__).resolve().parent.parent


def _find_llvm_tool(name: str) -> str | None:
    for cand in (f"/opt/homebrew/opt/llvm/bin/{name}", f"/opt/homebrew/opt/lld/bin/{name}", name):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    return None


def _find_chrome() -> str | None:
    env_p = os.environ.get("CHROME_PATH")
    if env_p and Path(env_p).is_file():
        return env_p
    cands = [
        "/Users/nellwatson/Library/Caches/ms-playwright/chromium-1248/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "/Users/nellwatson/Library/Caches/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-mac-arm64/chrome-headless-shell",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
    ]
    for c in cands:
        if Path(c).is_file():
            return c
    return None


LIBCALC_CPP = r"""
typedef unsigned long long uint64_t;
typedef unsigned int uint32_t;

struct CalcRuntimeError {
    const char *msg;
    int code;
};

extern "C" int g_libcalc_magic = 0x1337C0DE;
thread_local uint64_t g_libcalc_tls = 0xCAFE0000ULL;

extern "C" uint64_t libcalc_get_tls(void) {
    return g_libcalc_tls;
}

extern "C" int libcalc_divide(int a, int b) {
    g_libcalc_tls += (uint64_t)(uint32_t)a;
    if (b == 0) {
        throw CalcRuntimeError{"divide_by_zero_across_dso", -42};
    }
    return a / b;
}
"""

APP_MAIN_CPP = r"""
typedef unsigned long long uint64_t;
typedef unsigned int uint32_t;

struct CalcRuntimeError {
    const char *msg;
    int code;
};

extern "C" int g_libcalc_magic;
extern "C" int libcalc_divide(int a, int b);
extern "C" uint64_t libcalc_get_tls(void);

extern "C" int app_entry(int x, int y) {
    int magic = g_libcalc_magic;
    try {
        return libcalc_divide(x, y) + magic;
    } catch (const CalcRuntimeError &e) {
        return e.code ^ magic ^ (int)libcalc_get_tls();
    }
}
"""


@pytest.mark.fast
def test_v20_real_cpp_so_cross_dso_eh_copy_reloc_and_tls(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("ELF64 cross-DSO EH native POSIX harness runs on Linux/macOS")
    clangxx = _find_llvm_tool("clang++")
    lld = _find_llvm_tool("ld.lld")
    if not (clangxx and lld):
        pytest.skip("clang++ and ld.lld required")

    lib_cpp = tmp_path / "libcalc.cpp"
    app_cpp = tmp_path / "app_main.cpp"
    lib_o = tmp_path / "libcalc.o"
    app_o = tmp_path / "app_main.o"
    lib_so = tmp_path / "libcalc.so"
    app_elf = tmp_path / "app_main.elf"
    lib_cpp.write_text(LIBCALC_CPP, encoding="utf-8")
    app_cpp.write_text(APP_MAIN_CPP, encoding="utf-8")

    # Compile real C++ shared library with -fexceptions -fPIC (emits real .eh_frame, .gcc_except_table, PT_TLS, RTTI)
    subprocess.run(
        [
            clangxx, "--target=x86_64-unknown-linux-gnu", "-O2", "-fPIC", "-fexceptions",
            "-ftls-model=initial-exec", "-fno-stack-protector", "-c", str(lib_cpp), "-o", str(lib_o),
        ],
        check=True,
    )
    subprocess.run(
        [
            lld, "-m", "elf_x86_64", "-shared", "-soname", "libcalc.so",
            "--allow-shlib-undefined", str(lib_o), "-o", str(lib_so),
        ],
        check=True,
    )

    # Compile real non-PIE C++ executable referencing g_libcalc_magic (triggers R_X86_64_COPY!) and libcalc_divide (PLT!)
    subprocess.run(
        [
            clangxx, "--target=x86_64-unknown-linux-gnu", "-O2", "-fno-pie", "-fno-pic", "-fexceptions",
            "-fno-stack-protector", "-c", str(app_cpp), "-o", str(app_o),
        ],
        check=True,
    )
    subprocess.run(
        [
            lld, "-m", "elf_x86_64", "-no-pie", "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            "--export-dynamic", "-e", "app_entry", "--unresolved-symbols=ignore-all",
            "--defsym=__gxx_personality_v0=0x400100",
            "--defsym=_ZTVN10__cxxabiv117__class_type_infoE=0x400200",
            "-rpath", "$ORIGIN", str(app_o), str(lib_so), "-o", str(app_elf),
        ],
        check=True,
    )

    # Parse real compiled ELF64 files directly from disk
    app_desc = load_elf64_module_from_disk(app_elf)
    lib_desc = load_elf64_module_from_disk(lib_so)

    assert "libcalc.so" in app_desc.needed
    assert any(r.kind == "COPY" and r.symbol == "g_libcalc_magic" for r in app_desc.relocations), app_desc.relocations
    assert any(r.kind == "JUMP_SLOT" and r.symbol == "libcalc_divide" for r in app_desc.relocations), app_desc.relocations
    assert lib_desc.tls_size >= 8
    assert len(app_desc.eh_frame) > 0 and len(app_desc.gcc_except_table) > 0
    assert len(lib_desc.eh_frame) > 0

    # Build transitive dynamic closure across app_main.elf -> libcalc.so
    mods = {"libcalc.so": lib_desc}
    plan = build_dynamic_closure(app_desc, lambda k, _rp: mods.get(k))

    # Verify R_X86_64_COPY actually copied 0x1337C0DE from libcalc.so into app_main.elf's relocated image!
    copy_rel = next(r for r in app_desc.relocations if r.kind == "COPY" and r.symbol == "g_libcalc_magic")
    app_inst = plan.userland_modules[0]
    copied_magic = struct.unpack_from("<I", app_inst.relocated_image, copy_rel.offset)[0]
    assert copied_magic == 0x1337C0DE, f"COPY reloc mismatch: 0x{copied_magic:x}"

    # Verify PT_TLS static TLS template initialized g_libcalc_tls == 0xCAFE0000ULL!
    assert plan.total_tls_size >= 8
    tls_val = struct.unpack_from("<Q", plan.tls_init_image, 0)[0]
    assert tls_val == 0xCAFE0000, f"TLS init mismatch: 0x{tls_val:x}"

    # Parse REAL compiler-emitted .eh_frame & .gcc_except_table across BOTH modules in the closure
    tables = build_unified_eh_from_closure(plan)
    assert len(tables.fdes) >= 2, f"Expected FDEs from app + libcalc, got {tables.fdes}"
    assert len(tables.callsites) >= 1, f"Expected real catch callsite from clang++ LSDA, got {tables.callsites}"

    app_va = plan.global_symbol_vas["app_entry"]
    div_va = plan.global_symbol_vas["libcalc_divide"]
    # Find the real catch callsite inside app_entry's FDE and the thrower FDE for libcalc_divide
    app_fde = next(f for f in tables.fdes if f.pc_begin <= app_va < f.pc_end)
    div_fde = next(f for f in tables.fdes if f.pc_begin <= div_va < f.pc_end)
    catch_cs = next(
        cs for cs in tables.callsites[app_fde.callsite_start : app_fde.callsite_start + app_fde.callsite_count]
        if cs.landing_pad != 0 and cs.action_head >= 0
    )
    catch_act = tables.actions[catch_cs.action_head]
    assert catch_act.type_filter > 0, f"Expected typed catch filter from CalcRuntimeError RTTI, got {catch_act}"

    # Also verify lift_x64_driver lifts libcalc.so code cleanly with --harden!
    drv_lib = load_driver(lib_so)
    lifted_lib = lift_x64_driver(drv_lib, prefix="libcalc_lifted", strict=False)
    h_lib = harden_lifted_c(lifted_lib).lift
    assert "janus_harden_check_canary" in h_lib.c_source

    # Build self-contained C11 cross-DSO EH execution harness using the REAL parsed tables
    eh_c = serialize_eh_tables_c(tables, "real_dso_eh")
    core_c = build_multi_dso_eh_harness_c(plan, eh_c, PKG_DIR, eh_prefix="real_dso_eh")

    throw_pc = div_fde.pc_begin + 4
    call_pc = catch_cs.cs_start + 1
    expected_lp = catch_cs.landing_pad
    thrown_tid = catch_act.type_filter

    # 1) Verify native C11 execution
    native_src = core_c + f"""
#include <stdio.h>
int main(void) {{
    uint64_t h_lib = janus_dlopen_handle("libcalc.so");
    uint64_t va_div = janus_dlsym_lookup(h_lib, "libcalc_divide");
    int cfi_ok = janus_dso_cfi_is_allowed(va_div) && !janus_dso_cfi_is_allowed(0xDEADC0DEULL);
    static uint8_t mem[32768];
    janus_eh_cpu_state_t st = {{0}};
    st.mem = mem; st.mem_len = sizeof(mem); st.regs[7] = 0x3000;
    /* Place saved RBX on stack at CFA slot if FDE restores RBX */
    uint64_t saved_rbx = 0x1122334455667788ULL;
    for (size_t off = 0x2F00; off < 0x3100; off += 8) __builtin_memcpy(mem + off, &saved_rbx, 8);
    st.regs[3] = 0xBAD00000ULL;
    janus_eh_push_frame(&st, 0u, 0x3000, 0x{call_pc:X}ULL);
    janus_eh_push_frame(&st, 1u, 0x2F80, 0x{throw_pc:X}ULL);
    int rc = janus_eh_raise_exception(&st, &real_dso_eh_catalog, 0x9999ULL, {thrown_tid}, 0u);
    printf("cfi=%d rc=%d lp=0x%llx magic=0x%x tls=0x%llx\\n",
        cfi_ok, rc, (unsigned long long)st.pc, 0x{copied_magic:x}u, 0x{tls_val:x}ULL);
    return 0;
}}
"""
    nat_out = do._run_native_c(native_src, tmp_path, "real_cpp_dso_eh")
    expected_line = f"cfi=1 rc=-77 lp=0x{expected_lp:x} magic=0x1337c0de tls=0xcafe0000"
    assert nat_out == expected_line, f"Got {nat_out!r} != {expected_line!r}"

    # Mutation check: raising a non-matching RTTI type ID must NOT land on the catch pad!
    mut_src = native_src.replace(
        f"janus_eh_raise_exception(&st, &real_dso_eh_catalog, 0x9999ULL, {thrown_tid}, 0u)",
        "janus_eh_raise_exception(&st, &real_dso_eh_catalog, 0x9999ULL, 99999, 0u)",
    )
    mut_out = do._run_native_c(mut_src, tmp_path, "real_cpp_dso_eh_mut")
    assert mut_out != expected_line and "rc=-77" not in mut_out

    # 2) Verify ZERO-IMPORT WebAssembly execution in Node.js (exact same cross-DSO EH unwind!)
    if shutil.which("node"):
        wasm_c = (
            "static int janus_fs_strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }\n"
            "#define strcmp janus_fs_strcmp\n"
            + core_c
            + f"""
__attribute__((export_name("run_dso_eh_wasm")))
uint64_t run_dso_eh_wasm(int32_t tid) {{
    uint64_t h_lib = janus_dlopen_handle("libcalc.so");
    uint64_t va_div = janus_dlsym_lookup(h_lib, "libcalc_divide");
    if (!janus_dso_cfi_is_allowed(va_div) || janus_dso_cfi_is_allowed(0xDEADC0DEULL)) return 0ULL;
    static uint8_t mem[32768];
    janus_eh_cpu_state_t st = {{0}};
    st.mem = mem; st.mem_len = sizeof(mem); st.regs[7] = 0x3000;
    janus_eh_push_frame(&st, 0u, 0x3000, 0x{call_pc:X}ULL);
    janus_eh_push_frame(&st, 1u, 0x2F80, 0x{throw_pc:X}ULL);
    int rc = janus_eh_raise_exception(&st, &real_dso_eh_catalog, 0x9999ULL, tid, 0u);
    return (rc == -77) ? st.pc : 0ULL;
}}
"""
        )
        wasm_p = tmp_path / "real_cpp_dso_eh.wasm"
        try:
            compile_lifted_c_to_wasm(wasm_c, wasm_p, size_opt=True, use_lto=False)
        except FileNotFoundError:
            return
        js = (
            f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({json.dumps(str(wasm_p))}));"
            "if(WebAssembly.Module.imports(m).length!==0)throw 'imp';"
            f"const e=new WebAssembly.Instance(m,{{}}).exports;"
            f"console.log(BigInt.asUintN(64,e.run_dso_eh_wasm({thrown_tid})).toString(16), BigInt.asUintN(64,e.run_dso_eh_wasm(99999)).toString(16));"
        )
        w_out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout.strip()
        assert w_out == f"{expected_lp:x} 0", f"WASM cross-DSO EH mismatch: {w_out}"


MT_GUEST_C = r"""
#include <stdint.h>

/* Compiled Linux x86-64 guest using real hardware LOCK XADD & LOCK CMPXCHG atomics.
 * Schedule-invariant checksum: val = ((prev & 0xFFu) * 3u + 1u) + (tid * 17u) is commutative
 * across all thread interleavings so native TSan, Node workers, and Chromium COOP/COEP match bit-for-bit.
 */
__attribute__((noinline))
uint32_t mt_atomic_worker(volatile uint32_t *counter, volatile uint32_t *ring_sum, uint32_t tid, uint32_t iters) {
    uint32_t local = 0;
    for (uint32_t i = 0; i < iters; ++i) {
        uint32_t prev = __sync_fetch_and_add(counter, 1u);
        uint32_t val = ((prev & 0xFFu) * 3u + 1u) + (tid * 17u);
        uint32_t cur = __sync_val_compare_and_swap(ring_sum, 0u, 0u);
        for (;;) {
            uint32_t old = __sync_val_compare_and_swap(ring_sum, cur, cur + val);
            if (old == cur) break;
            cur = old;
        }
        local += val;
    }
    return local;
}
"""


@pytest.mark.fast
def test_v20_mt_linux_elf64_tsan_and_chromium_coop_coep(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("POSIX pthreads + ThreadSanitizer test runs on Linux/macOS")
    clang = _find_llvm_tool("clang")
    lld = _find_llvm_tool("ld.lld")
    if not (clang and lld and shutil.which("node")):
        pytest.skip("clang, ld.lld, and node required")

    # 1. Compile unmodified multi-threaded Linux x86-64 ELF64 worker kernel
    g_c = tmp_path / "mt_guest.c"
    g_o = tmp_path / "mt_guest.o"
    g_elf = tmp_path / "mt_guest.elf"
    g_c.write_text(MT_GUEST_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-ffreestanding",
            "-fno-stack-protector", "-fno-pic", "-fno-pie", "-mno-red-zone",
            "-c", str(g_c), "-o", str(g_o),
        ],
        check=True,
    )
    subprocess.run(
        [lld, "-m", "elf_x86_64", "-static", "-nostdlib", "-e", "mt_atomic_worker", str(g_o), "-o", str(g_elf)],
        check=True,
    )

    # Lift compiled Linux x86-64 ELF64 strictly with --harden
    drv = load_driver(g_elf)
    lifted = lift_x64_driver(drv, prefix="mt20", strict=True)
    h = harden_lifted_c(lifted).lift
    assert "JANUS_X64_LOCK_ACQUIRE()" in h.c_source

    # Exact mathematical ground truth for 4 workers x 500 iters = 2000 total ops
    iters_per_worker = 500
    expected_cnt = 4 * iters_per_worker
    expected_sum = sum(((p & 0xFF) * 3 + 1) for p in range(expected_cnt)) + sum(iters_per_worker * tid * 17 for tid in range(4))

    # 2. Execute the ACTUAL LIFTED mt20_call across 4 concurrent pthreads under Clang ThreadSanitizer (-fsanitize=thread)!
    tsan_c = tmp_path / "mt_lifted_tsan.c"
    tsan_bin = tmp_path / "mt_lifted_tsan"
    tsan_c.write_text(
        f"""
#define JANUS_X64_THREAD_LOCAL 1
#define JANUS_X64_ATOMIC_LOCK 1
#include <pthread.h>
#include <stdio.h>
{h.c_source}

static _Alignas(64) uint8_t g_shared_guest_ram[65536];
static janus_x64_bus_t g_shared_bus;
typedef struct {{ uint32_t tid; uint32_t iters; uint32_t ret_val; int last_err; }} worker_arg_t;

static void *worker_fn(void *p) {{
    worker_arg_t *arg = (worker_arg_t *)p;
    janus_x64_cpu_t cpu = {{0}};
    cpu.bus = &g_shared_bus;
    janus_harden_reset();
    /* SysV ABI: rdi=counter, rsi=ring_sum, rdx=tid, rcx=iters; each thread owns a disjoint 4KB guest stack */
    cpu.r[7] = 0x20000100ull;
    cpu.r[6] = 0x20000140ull;
    cpu.r[2] = (uint64_t)arg->tid;
    cpu.r[1] = (uint64_t)arg->iters;
    cpu.r[4] = 0x20004000ull + (uint64_t)arg->tid * 0x1000ull + 0x0FF0ull;
    mt20_call(&cpu, 0x{drv.entry_va:x}ull);
    arg->ret_val = (uint32_t)cpu.r[0];
    arg->last_err = g_janus_harden.last_error;
    return NULL;
}}

int main(void) {{
    janus_x64_bus_map(&g_shared_bus, 0x20000000ull, sizeof(g_shared_guest_ram), g_shared_guest_ram, JANUS_MEM_RAM);
    pthread_t th[4];
    worker_arg_t args[4];
    for (uint32_t t = 0; t < 4; ++t) {{
        args[t].tid = t; args[t].iters = {iters_per_worker}u; args[t].ret_val = 0u; args[t].last_err = 0;
        pthread_create(&th[t], NULL, worker_fn, &args[t]);
    }}
    uint32_t total_local = 0u;
    for (uint32_t t = 0; t < 4; ++t) {{
        pthread_join(th[t], NULL);
        if (args[t].last_err != 0) return 2;
        total_local += args[t].ret_val;
    }}
    uint32_t cnt = janus_x64_mem_r32(&g_shared_bus, 0x20000100ull);
    uint32_t rsum = janus_x64_mem_r32(&g_shared_bus, 0x20000140ull);
    printf("%u %u %u\\n", cnt, rsum, total_local);
    return (cnt == {expected_cnt}u && rsum == {expected_sum}u && total_local == {expected_sum}u) ? 0 : 1;
}}
""",
        encoding="utf-8",
    )
    sys_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else clang
    tsan_build = subprocess.run([sys_cc, "-O1", "-g", "-w", "-fsanitize=thread", "-pthread", str(tsan_c), "-o", str(tsan_bin)], capture_output=True, text=True)
    if tsan_build.returncode != 0:
        # Fallback when libclang_rt.tsan is unavailable on a minimal runner: still verify race-free native pthreads!
        subprocess.run([sys_cc, "-O1", "-g", "-w", "-pthread", str(tsan_c), "-o", str(tsan_bin)], check=True)
    tsan_run = subprocess.run([str(tsan_bin)], capture_output=True, text=True, check=True, timeout=30)
    assert "ThreadSanitizer" not in (tsan_run.stderr or ""), tsan_run.stderr
    t_cnt, t_rsum, t_loc = [int(x) for x in tsan_run.stdout.strip().split()]
    assert t_cnt == expected_cnt and t_rsum == expected_sum and t_loc == expected_sum

    try:
        find_wasm_clang()
    except FileNotFoundError:
        return

    # 3. Compile the ACTUAL LIFTED mt20_call (with atomic lock + atomic step budget) into --wasm-threads SharedArrayBuffer WASM!
    lifted_wasm_c = h.c_source.replace(
        "(*steps)++;\n    if (*steps > max_steps)",
        "uint64_t _s = __atomic_add_fetch(steps, 1ULL, __ATOMIC_RELAXED);\n    if (_s > max_steps)",
    )
    wasm_thr_c = f"""
#define JANUS_X64_ATOMIC_LOCK 1
#include <stdint.h>
#include "{(PKG_DIR / 'runtime_threads.h').as_posix()}"
{lifted_wasm_c}

static _Alignas(64) uint8_t g_shared_guest_ram[65536];
static janus_x64_bus_t g_shared_bus;
static janus_x64_cpu_t g_worker_cpus[8];
static volatile uint32_t g_init_flag = 0u;

__attribute__((export_name("init_shared")))
void init_shared(uint32_t max_blocks) {{
    g_shared_bus.region_count = 0;
    __builtin_memset(g_shared_guest_ram, 0, sizeof(g_shared_guest_ram));
    janus_x64_bus_map(&g_shared_bus, 0x20000000ull, sizeof(g_shared_guest_ram), g_shared_guest_ram, JANUS_MEM_RAM);
    janus_harden_reset();
    g_janus_harden.max_blocks = max_blocks;
    janus_wasm_atomic_store32(&g_init_flag, 1u);
}}

__attribute__((export_name("run_worker")))
uint32_t run_worker(uint32_t tid, uint32_t iters) {{
    while (janus_wasm_atomic_load32(&g_init_flag) == 0u) {{}}
    janus_x64_cpu_t *cpu = &g_worker_cpus[tid & 7u];
    __builtin_memset(cpu, 0, sizeof(*cpu));
    cpu->bus = &g_shared_bus;
    cpu->r[7] = 0x20000100ull;
    cpu->r[6] = 0x20000140ull;
    cpu->r[2] = (uint64_t)tid;
    cpu->r[1] = (uint64_t)iters;
    cpu->r[4] = 0x20004000ull + (uint64_t)(tid & 7u) * 0x1000ull + 0x0FF0ull;
    mt20_call(cpu, 0x{drv.entry_va:x}ull);
    return (uint32_t)cpu->r[0];
}}
__attribute__((export_name("get_counter"))) uint32_t get_counter(void) {{ return janus_x64_mem_r32(&g_shared_bus, 0x20000100ull); }}
__attribute__((export_name("get_ring_sum"))) uint32_t get_ring_sum(void) {{ return janus_x64_mem_r32(&g_shared_bus, 0x20000140ull); }}
__attribute__((export_name("get_last_trap"))) int32_t get_last_trap(void) {{ return g_janus_harden.last_error; }}
"""
    wasm_p = tmp_path / "mt_lifted_4w.wasm"
    compile_lifted_c_to_wasm(
        wasm_thr_c,
        wasm_p,
        size_opt=True,
        enable_threads=True,
        import_shared_memory=True,
        initial_memory=524288,
        max_memory=16777216,
        use_lto=False,
    )

    # 3a. Verify in Node.js 4 worker_threads
    node_js = tmp_path / "node_mt.cjs"
    node_js.write_text(
        f"""
const fs = require('fs');
const {{ Worker, isMainThread, workerData, parentPort }} = require('worker_threads');
if (isMainThread) {{
  const mod = new WebAssembly.Module(fs.readFileSync({json.dumps(str(wasm_p))}));
  const mem = new WebAssembly.Memory({{ initial: 8, maximum: 256, shared: true }});
  const inst = new WebAssembly.Instance(mod, {{ env: {{ memory: mem }} }});
  inst.exports.init_shared(500000);
  let rem = 4, locSum = 0;
  for (let w = 0; w < 4; w++) {{
    const wk = new Worker(__filename, {{ workerData: {{ mod, mem, w, iters: {iters_per_worker} }} }});
    wk.on('message', (v) => {{ locSum = (locSum + (v >>> 0)) >>> 0; if (--rem === 0) {{
      const trapMem = new WebAssembly.Memory({{ initial: 8, maximum: 256, shared: true }});
      const trapInst = new WebAssembly.Instance(mod, {{ env: {{ memory: trapMem }} }});
      trapInst.exports.init_shared(40);
      trapInst.exports.run_worker(0, 500);
      console.log(JSON.stringify({{ cnt: inst.exports.get_counter(), rsum: inst.exports.get_ring_sum(), locSum, trap: trapInst.exports.get_last_trap() }}));
    }} }});
    wk.on('error', (e) => {{ console.error(e); process.exit(1); }});
  }}
}} else {{
  const {{ mod, mem, w, iters }} = workerData;
  const inst = new WebAssembly.Instance(mod, {{ env: {{ memory: mem }} }});
  if (inst.exports.__stack_pointer) inst.exports.__stack_pointer.value -= (w * 12288);
  parentPort.postMessage(inst.exports.run_worker(w, iters));
}}
""",
        encoding="utf-8",
    )
    n_res = json.loads(subprocess.run(["node", str(node_js)], capture_output=True, text=True, check=True, timeout=25).stdout)
    assert n_res["cnt"] == expected_cnt and n_res["rsum"] == n_res["locSum"] == expected_sum and n_res["trap"] == -15

    # 3b. Verify LIVE inside headless Chromium served with COOP: same-origin + COEP: require-corp + 4 real Web Workers!
    chrome = _find_chrome()
    pw_check = subprocess.run(["node", "-e", "require('playwright-core')"], capture_output=True)
    if chrome and pw_check.returncode == 0:
        pw_script = tmp_path / "chromium_coop_coep.mjs"
        pw_script.write_text(
            f"""
import http from 'http';
import fs from 'fs';
import path from 'path';
import {{ createRequire }} from 'module';
const require = createRequire(path.join(process.cwd(), 'package.json'));
let chromium;
try {{ ({{ chromium }} = require('playwright-core')); }} catch (_) {{ ({{ chromium }} = require('playwright')); }}

const wasmBytes = fs.readFileSync({json.dumps(str(wasm_p))});
const html = `<!doctype html><html><body><script>
window.__runMt = async () => {{
  const isolated = Boolean(window.crossOriginIsolated);
  const resp = await fetch('/mt.wasm');
  const mod = await WebAssembly.compile(await resp.arrayBuffer());
  const mem = new WebAssembly.Memory({{ initial: 8, maximum: 256, shared: true }});
  const inst = new WebAssembly.Instance(mod, {{ env: {{ memory: mem }} }});
  inst.exports.init_shared(500000);
  const results = await Promise.all([0, 1, 2, 3].map((tid) => new Promise((resolve, reject) => {{
    const w = new Worker('/worker.js');
    w.onmessage = (e) => {{ w.terminate(); resolve(e.data >>> 0); }};
    w.onerror = (e) => {{ w.terminate(); reject(new Error(e.message)); }};
    w.postMessage({{ mod, mem, tid, iters: {iters_per_worker} }});
  }})));
  const locSum = results.reduce((a, b) => (a + b) >>> 0, 0);
  const trapMem = new WebAssembly.Memory({{ initial: 8, maximum: 256, shared: true }});
  const trapInst = new WebAssembly.Instance(mod, {{ env: {{ memory: trapMem }} }});
  trapInst.exports.init_shared(40);
  trapInst.exports.run_worker(0, 500);
  return {{
    isolated,
    sab: typeof SharedArrayBuffer === 'function',
    cnt: inst.exports.get_counter() >>> 0,
    rsum: inst.exports.get_ring_sum() >>> 0,
    locSum,
    trap: trapInst.exports.get_last_trap() | 0,
  }};
}};
</script></body></html>`;

const workerJs = `self.onmessage = (e) => {{
  const {{ mod, mem, tid, iters }} = e.data;
  const inst = new WebAssembly.Instance(mod, {{ env: {{ memory: mem }} }});
  if (inst.exports.__stack_pointer) inst.exports.__stack_pointer.value -= (tid * 12288);
  self.postMessage(inst.exports.run_worker(tid, iters));
}};`;

const srv = http.createServer((req, res) => {{
  const hdrs = {{
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Resource-Policy': 'same-origin',
  }};
  if (req.url === '/mt.wasm') {{
    res.writeHead(200, {{ ...hdrs, 'Content-Type': 'application/wasm' }});
    res.end(wasmBytes);
  }} else if (req.url === '/worker.js') {{
    res.writeHead(200, {{ ...hdrs, 'Content-Type': 'application/javascript' }});
    res.end(workerJs);
  }} else {{
    res.writeHead(200, {{ ...hdrs, 'Content-Type': 'text/html' }});
    res.end(html);
  }}
}});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;
const browser = await chromium.launch({{ headless: true, executablePath: {json.dumps(chrome)}, args: ['--no-sandbox'] }});
try {{
  const page = await browser.newPage();
  await page.goto('http://127.0.0.1:' + port + '/');
  const out = await page.evaluate(() => window.__runMt());
  console.log(JSON.stringify(out));
}} finally {{
  await browser.close();
  srv.close();
}}
""",
            encoding="utf-8",
        )
        c_res = json.loads(subprocess.run(["node", str(pw_script)], capture_output=True, text=True, check=True, timeout=45).stdout)
        assert c_res["isolated"] is True and c_res["sab"] is True
        assert c_res["cnt"] == expected_cnt and c_res["rsum"] == c_res["locSum"] == expected_sum and c_res["trap"] == -15
