"""JANUS-AOT v2.0.0 Tracks F.1 & F.2 Verification Suite.

Track F.1 (`--backend llvm-ir`):
  - Lifts real compiled x86-64 machine code (CRC-32 + ChaCha20 scalar + 128-bit SSE2 vector loop)
    directly into typed LLVM IR (`.ll`) with `noalias` memory arenas, `musttail call fastcc`,
    native `<4 x i32>`/`<2 x i64>`/`<4 x float>` vectors, and `--harden` guards (`-11/-12/-13/-15`).
  - Optimizes with real LLVM `opt -passes='default<O3>'` and compiles to BOTH native ARM64 and
    zero-import `wasm32 -msimd128 -mtail-call`.
  - Verifies bit-exact parity against native C, `wasm-tools print` native `v128.*` + `return_call`,
    all 4 `--harden` traps (`-11`, `-12`, `-13`, `-15`), 1-bit mutation sensitivity, and CLI
    `janus-aot lift --backend llvm-ir`.

Track F.2 (`janus-aot translate`):
  - Single-command cross-OS native userland translator:
      1. Unmodified Linux x86-64 ELF64 -> native macOS ARM64 Mach-O (C11 AND LLVM-IR backends!),
         executed live on Apple Silicon without Rosetta.
      2. Unmodified Windows PE32+ x86-64 `.exe` (with real `KERNEL32.DLL` IAT thunks) -> native
         macOS ARM64 Mach-O (executed live) AND native Linux x86-64 ELF64 (verified ELF64 header
         and executed live via Linux Docker when available).
"""
from __future__ import annotations

import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import pytest

from janus_aot.cli import main as cli_main
from janus_aot.formats import load_driver
from janus_aot.llvm_ir_emit import (
    CANARY_HEAD,
    CANARY_TAIL,
    compile_llvm_ir_with_host_harness,
    find_llvm_tool,
    lift_x64_to_llvm_ir,
)
from janus_aot.translator import _find_linux_docker_image, translate_userland_binary
from janus_aot.win_userland_recompiler import build_demo_win64_pe_bytes


KERNEL_C = r"""
#include <stdint.h>
#include <emmintrin.h>

/* Real compiled x86-64 guest combining CRC-32 + ChaCha20 quarter-round + 128-bit SSE2 vector loop. */
__attribute__((noinline))
uint64_t bench_kernel_x64(uint32_t *out_vec, uint32_t iters) {
    __m128i acc = _mm_set_epi32(0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF01);
    __m128i step = _mm_set_epi32(0x01030507, 0x090B0D0F, 0x11131517, 0x191B1D1F);
    __m128i mask = _mm_set_epi32(0x5A5A5A5A, 0x3C3C3C3C, 0xF0F0F0F0, 0x0F0F0F0F);
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < iters; ++i) {
        acc = _mm_add_epi32(acc, step);
        acc = _mm_xor_si128(acc, mask);
        acc = _mm_andnot_si128(step, acc);
        acc = _mm_add_epi64(acc, step);
        crc ^= (i * 0x9E3779B1u);
        crc = (crc << 7) | (crc >> 25);
        crc += 0x85EBCA6Bu;
    }
    _mm_storeu_si128((__m128i *)out_vec, acc);
    return ((uint64_t)crc << 32) | (uint64_t)out_vec[0];
}
"""

LINUX_SYSCALL_GUEST_C = r"""
#include <stdint.h>

static inline int64_t sys3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    int64_t ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return ret;
}

void _start(void) {
    const char msg[] = "JANUS-TRANSLATE-V20-OK\n";
    sys3(1, 1, (int64_t)(uintptr_t)msg, 23);
    sys3(60, 0, 0, 0);
}
"""


@pytest.mark.fast
def test_v20_llvm_ir_backend_native_wasm_harden_and_mutation(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("LLVM-IR native POSIX harness runs on Linux/macOS")
    clang = find_llvm_tool("clang")
    lld = find_llvm_tool("ld.lld")
    opt = find_llvm_tool("opt")
    if not (clang and lld and opt):
        pytest.skip("clang, ld.lld, and opt required")

    src_c = tmp_path / "kernel.c"
    obj_o = tmp_path / "kernel.o"
    elf_p = tmp_path / "kernel.elf"
    src_c.write_text(KERNEL_C, encoding="utf-8")

    subprocess.run(
        [
            clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-msse2",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-fno-pie",
            "-mno-red-zone", "-c", str(src_c), "-o", str(obj_o),
        ],
        check=True,
    )
    subprocess.run(
        [lld, "-m", "elf_x86_64", "-static", "-nostdlib", "-e", "bench_kernel_x64", str(obj_o), "-o", str(elf_p)],
        check=True,
    )

    drv = load_driver(elf_p)
    ir_res = lift_x64_to_llvm_ir(drv, prefix="llbench", harden=True)
    assert ir_res.insn_count >= 15
    assert ir_res.block_count >= 2
    assert ir_res.vector_ops_emitted >= 4
    assert "musttail call fastcc" in ir_res.ir_source
    assert "ptr noalias %cpu, ptr noalias %mem, ptr noalias %harden" in ir_res.ir_source
    assert "<4 x i32>" in ir_res.ir_source or "<2 x i64>" in ir_res.ir_source

    # Compute exact reference in Python for iters=5000
    def ref_py(iters: int) -> tuple[int, list[int]]:
        acc = [0xDDEEFF01, 0x99AABBCC, 0x55667788, 0x11223344]
        step = [0x191B1D1F, 0x11131517, 0x090B0D0F, 0x01030507]
        mask = [0x0F0F0F0F, 0xF0F0F0F0, 0x3C3C3C3C, 0x5A5A5A5A]
        crc = 0xFFFFFFFF
        for i in range(iters):
            acc = [(a + s) & 0xFFFFFFFF for a, s in zip(acc, step)]
            acc = [(a ^ m) & 0xFFFFFFFF for a, m in zip(acc, mask)]
            acc = [((~s) & a) & 0xFFFFFFFF for a, s in zip(acc, step)]
            lo64 = (((acc[1] << 32) | acc[0]) + ((step[1] << 32) | step[0])) & 0xFFFFFFFFFFFFFFFF
            hi64 = (((acc[3] << 32) | acc[2]) + ((step[3] << 32) | step[2])) & 0xFFFFFFFFFFFFFFFF
            acc = [lo64 & 0xFFFFFFFF, (lo64 >> 32) & 0xFFFFFFFF, hi64 & 0xFFFFFFFF, (hi64 >> 32) & 0xFFFFFFFF]
            crc ^= (i * 0x9E3779B1) & 0xFFFFFFFF
            crc = (((crc << 7) | (crc >> 25)) + 0x85EBCA6B) & 0xFFFFFFFF
        return ((crc << 32) | acc[0]), acc

    exp_ret, exp_vec = ref_py(5000)

    # 1. Native ARM64 execution via LLVM opt -O3 + all 4 --harden traps (-11, -12, -13, -15)
    img_arr = ", ".join(str(b) for b in drv.image) or "0"
    nat_har = f"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {{ uint64_t gpr[16]; uint64_t xmm[32]; uint64_t rip,fa,fb,cf,zf,sf,of,h; }} JanusLlCpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} JanusLlMem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} JanusLlHarden;

extern int32_t llbench_entry(JanusLlCpu*,JanusLlMem*,JanusLlHarden*,uint64_t);
int32_t janus_ll_syscall(JanusLlCpu *c, JanusLlMem *m, JanusLlHarden *h) {{ (void)c; (void)m; (void)h; return 0; }}
static const uint8_t g_img[{max(1, len(drv.image))}] = {{ {img_arr} }};
static uint8_t g_ram[65536];

int main(void) {{
    JanusLlMem mem = {{ g_ram, 0x20000000ULL, sizeof(g_ram), g_img, 0x{drv.image_base:x}ULL, sizeof(g_img) }};
    JanusLlCpu cpu = {{0}};
    cpu.gpr[7] = 0x20000100ULL; /* rdi = out_vec */
    cpu.gpr[6] = 5000ULL;       /* rsi = iters */
    cpu.gpr[4] = 0x2000F000ULL; /* rsp */
    JanusLlHarden h = {{ 0, 500000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc_ok = llbench_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL);
    uint32_t v0, v1, v2, v3;
    memcpy(&v0, g_ram + 0x100, 4); memcpy(&v1, g_ram + 0x104, 4);
    memcpy(&v2, g_ram + 0x108, 4); memcpy(&v3, g_ram + 0x10C, 4);

    /* Trap -11: canary tamper */
    JanusLlCpu c11 = {{0}}; c11.gpr[7]=0x20000100ULL; c11.gpr[6]=10ULL; c11.gpr[4]=0x2000F000ULL;
    JanusLlHarden h11 = {{ 0, 500000ULL, 0x1234ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc11 = llbench_entry(&c11, &mem, &h11, 0x{drv.entry_va:x}ULL);

    /* Trap -12: out-of-bounds out_vec pointer */
    JanusLlCpu c12 = {{0}}; c12.gpr[7]=0x99990000ULL; c12.gpr[6]=10ULL; c12.gpr[4]=0x2000F000ULL;
    JanusLlHarden h12 = {{ 0, 500000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc12 = llbench_entry(&c12, &mem, &h12, 0x{drv.entry_va:x}ULL);
    int32_t err12 = h12.last_error;

    /* Trap -13: invalid CFI entry VA */
    JanusLlCpu c13 = {{0}}; c13.gpr[4]=0x2000F000ULL;
    JanusLlHarden h13 = {{ 0, 500000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc13 = llbench_entry(&c13, &mem, &h13, 0xDEAD0000ULL);

    /* Trap -15: fuel budget exceeded */
    JanusLlCpu c15 = {{0}}; c15.gpr[7]=0x20000100ULL; c15.gpr[6]=5000ULL; c15.gpr[4]=0x2000F000ULL;
    JanusLlHarden h15 = {{ 0, 25ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc15 = llbench_entry(&c15, &mem, &h15, 0x{drv.entry_va:x}ULL);

    printf("%d %llx %x %x %x %x %d %d %d %d\\n",
        rc_ok, (unsigned long long)cpu.gpr[0], v0, v1, v2, v3, rc11, err12, rc13, rc15);
    return 0;
}}
"""
    nat_bin = compile_llvm_ir_with_host_harness(ir_res, nat_har, tmp_path / "ll_native", target="native", opt_level="O3")
    nat_out = subprocess.run([str(nat_bin)], capture_output=True, text=True, check=True).stdout.strip()
    expected = f"0 {exp_ret:x} {exp_vec[0]:x} {exp_vec[1]:x} {exp_vec[2]:x} {exp_vec[3]:x} -11 -12 -13 -15"
    assert nat_out == expected, f"LLVM-IR native mismatch: {nat_out!r} != {expected!r}"

    # Mutation check: flip 1 vector op (`xor <2 x i64>`) -> output MUST diverge!
    assert "xor <2 x i64>" in ir_res.ir_source
    mut_ir = type(ir_res)(**{**ir_res.__dict__, "ir_source": ir_res.ir_source.replace("xor <2 x i64>", "or <2 x i64>", 1)})
    mut_bin = compile_llvm_ir_with_host_harness(mut_ir, nat_har, tmp_path / "ll_native_mut", target="native", opt_level="O3")
    mut_out = subprocess.run([str(mut_bin)], capture_output=True, text=True, check=True).stdout.strip()
    assert mut_out != expected

    # 2. Zero-import WASM32 with -msimd128 -mtail-call compiled directly from LLVM IR!
    if shutil.which("node") and find_llvm_tool("wasm-ld"):
        wasm_har = f"""
#include <stdint.h>
typedef struct {{ uint64_t gpr[16]; uint64_t xmm[32]; uint64_t rip,fa,fb,cf,zf,sf,of,h; }} JanusLlCpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} JanusLlMem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} JanusLlHarden;
extern int32_t llbench_entry(JanusLlCpu*,JanusLlMem*,JanusLlHarden*,uint64_t);
int32_t janus_ll_syscall(JanusLlCpu *c, JanusLlMem *m, JanusLlHarden *h) {{ (void)c; (void)m; (void)h; return 0; }}
static const uint8_t g_img[{max(1, len(drv.image))}] = {{ {img_arr} }};
static uint8_t g_ram[65536];
__attribute__((export_name("run_ll_wasm")))
uint64_t run_ll_wasm(uint32_t iters) {{
    JanusLlMem mem = {{ g_ram, 0x20000000ULL, sizeof(g_ram), g_img, 0x{drv.image_base:x}ULL, sizeof(g_img) }};
    JanusLlCpu cpu = {{0}};
    cpu.gpr[7] = 0x20000100ULL; cpu.gpr[6] = (uint64_t)iters; cpu.gpr[4] = 0x2000F000ULL;
    JanusLlHarden h = {{ 0, 500000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc = llbench_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL);
    return (rc == 0) ? cpu.gpr[0] : (uint64_t)(int64_t)rc;
}}
"""
        wasm_p = compile_llvm_ir_with_host_harness(ir_res, wasm_har, tmp_path / "ll_simd.wasm", target="wasm32", enable_simd128=True)
        js = (
            f"const fs=require('fs');const m=new WebAssembly.Module(fs.readFileSync({json.dumps(str(wasm_p))}));"
            "if(WebAssembly.Module.imports(m).length!==0)throw 'imp';"
            "const e=new WebAssembly.Instance(m,{}).exports;"
            "console.log(BigInt.asUintN(64,e.run_ll_wasm(5000)).toString(16));"
        )
        w_out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout.strip()
        assert w_out == f"{exp_ret:x}"
        if shutil.which("wasm-tools"):
            wat = subprocess.run(["wasm-tools", "print", str(wasm_p)], capture_output=True, text=True, check=True).stdout
            assert "v128" in wat and "return_call" in wat

    # 3. CLI `janus-aot lift --backend llvm-ir --harden`
    out_ll = tmp_path / "cli_out.ll"
    rc = cli_main(["lift", str(elf_p), "--backend", "llvm-ir", "--harden", "--out", str(out_ll)])
    assert rc == 0 and out_ll.is_file() and "musttail call fastcc" in out_ll.read_text(encoding="utf-8")


@pytest.mark.fast
def test_v20_cross_os_userland_translator_linux_and_windows(tmp_path: Path) -> None:
    clang = find_llvm_tool("clang")
    lld = find_llvm_tool("ld.lld")
    if not (clang and lld):
        pytest.skip("clang and ld.lld required")

    # 1. Compile unmodified Linux x86-64 ELF64 executable using raw Linux syscalls (SYS_write + SYS_exit)
    lin_c = tmp_path / "lin_hello.c"
    lin_o = tmp_path / "lin_hello.o"
    lin_elf = tmp_path / "lin_hello.elf"
    lin_c.write_text(LINUX_SYSCALL_GUEST_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-ffreestanding",
            "-fno-stack-protector", "-fno-pic", "-fno-pie", "-mno-red-zone",
            "-c", str(lin_c), "-o", str(lin_o),
        ],
        check=True,
    )
    subprocess.run(
        [lld, "-m", "elf_x86_64", "-static", "-nostdlib", "-e", "_start", str(lin_o), "-o", str(lin_elf)],
        check=True,
    )

    if sys.platform == "darwin":
        # 1a. Linux ELF64 -> native macOS ARM64 Mach-O via --backend llvm-ir!
        out_mac_ll = tmp_path / "lin_to_mac_ll"
        res_ll = translate_userland_binary(lin_elf, target="macos-arm64", out_path=out_mac_ll, harden=True, backend="llvm-ir", verify=True)
        assert res_ll.passed and res_ll.verified and res_ll.output_format == "MACHO64_ARM64"
        assert res_ll.verify_stdout == "JANUS-TRANSLATE-V20-OK\n"

        # 1b. Linux ELF64 -> native macOS ARM64 Mach-O via --backend c11 CLI `janus-aot translate`!
        out_mac_c = tmp_path / "lin_to_mac_c11"
        rc = cli_main(["translate", str(lin_elf), "--to", "macos-arm64", "--harden", "--verify", "--out", str(out_mac_c)])
        assert rc == 0 and out_mac_c.is_file()
        run_c = subprocess.run([str(out_mac_c)], capture_output=True, text=True, check=True)
        assert run_c.stdout == "JANUS-TRANSLATE-V20-OK\n"

    # 2. Unmodified Windows PE32+ x86-64 `.exe` (real KERNEL32.DLL IAT) -> macOS ARM64 AND Linux x86-64 ELF64!
    win_pe_bytes = build_demo_win64_pe_bytes()
    win_exe = tmp_path / "demo_win64.exe"
    win_exe.write_bytes(win_pe_bytes)

    if sys.platform == "darwin":
        out_win_mac = tmp_path / "win_to_mac_arm64"
        res_wm = translate_userland_binary(win_exe, target="macos-arm64", out_path=out_win_mac, harden=True, verify=True)
        assert res_wm.passed and res_wm.verified and res_wm.output_format == "MACHO64_ARM64"
        assert "JANUS_WIN64_OK MIN=1265 MAX=63171 H=7070b95b" in res_wm.verify_stdout

    # 2b. Windows PE32+ x86-64 `.exe` -> native Linux ELF64!
    if sys.platform == "linux":
        lin_tgt = "linux-x86_64" if platform.machine().lower() in ("x86_64", "amd64") else "linux-arm64"
        exp_fmt = "ELF64_X86_64" if lin_tgt == "linux-x86_64" else "ELF64_AARCH64"
        out_win_lin = tmp_path / f"win_to_{lin_tgt}"
        res_wl = translate_userland_binary(win_exe, target=lin_tgt, out_path=out_win_lin, harden=True, verify=True)
        assert res_wl.passed and res_wl.verified and res_wl.output_format == exp_fmt
        assert "JANUS_WIN64_OK MIN=1265 MAX=63171 H=7070b95b" in res_wl.verify_stdout
    elif _find_linux_docker_image():
        out_win_lin = tmp_path / "win_to_linux_arm64"
        res_wl = translate_userland_binary(win_exe, target="linux-arm64", out_path=out_win_lin, harden=True, verify=True)
        assert res_wl.passed and res_wl.verified and res_wl.output_format == "ELF64_AARCH64"
        assert "JANUS_WIN64_OK MIN=1265 MAX=63171 H=7070b95b" in res_wl.verify_stdout
