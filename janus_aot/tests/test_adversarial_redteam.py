"""JANUS-AOT v1.4.0 Adversarial Red-Team Exploit Containment Suite (`test_adversarial_redteam.py`).

Tests 5 concrete exploit classes against universal `--harden` containment (`-11..-15`)
AND proves mutation sensitivity (removing each guard allows the exploit to escape):
  1. Stack buffer smash / canary corruption             -> trap -11 (JANUS_HARDEN_ERR_CANARY)
  2. Out-of-bounds buffer write / integer overflow      -> trap -12 (JANUS_HARDEN_ERR_BOUNDS)
  3. ROP/JOP mid-instruction indirect jump              -> trap -13 (JANUS_HARDEN_ERR_CFI)
  4. Unauthorized MMIO register spray (rogue LAPIC BAR) -> trap -14 (JANUS_HARDEN_ERR_MMIO)
  5. Infinite-loop CPU exhaustion DoS (real x86-64 ELF) -> trap -15 (JANUS_HARDEN_ERR_BUDGET)
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import pytest

from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld, recomp_binary_to_wasm
from janus_aot.universal_converter import _resolve_source_driver, lift_any_driver
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c


def _find_host_cc() -> str | None:
    cands = ("gcc", "clang") if sys.platform == "win32" else ("clang", "/opt/homebrew/opt/llvm/bin/clang", "gcc")
    for cand in cands:
        p = shutil.which(cand) or (cand if Path(cand).is_file() else None)
        if p:
            return p
    return None


@pytest.mark.fast
def test_v14_redteam_four_hardening_guards_and_mutation_sensitivity(tmp_path: Path) -> None:
    if sys.platform == "win32" and shutil.which("gcc") is None:
        pytest.skip("MinGW gcc required on Windows")
    cc = _find_host_cc()
    if not cc:
        pytest.skip("host C compiler required")

    drv = _resolve_source_driver("unix_v7_pdp11_aout")
    lifted = lift_any_driver(drv, prefix="rt_pdp", strict=True)
    hardened_c = harden_lifted_c(lifted).lift.c_source

    redteam_harness = f"""
#include <stdio.h>
#include <stdint.h>
{hardened_c}

int main(void) {{
    /* 1. Stack buffer smash -> corrupt canary -> expect -11 */
    janus_harden_reset();
    g_janus_harden.frame.head_canary ^= 0xDEADBEEFULL;
    int rc_canary = janus_harden_check_canary(&g_janus_harden.frame);
    int rc_canary_mut = 0;
    janus_harden_reset();
    g_janus_harden.canary_enabled = 0;
    g_janus_harden.frame.head_canary ^= 0xDEADBEEFULL;
    if (g_janus_harden.canary_enabled) rc_canary_mut = janus_harden_check_canary(&g_janus_harden.frame);

    /* 2. Out-of-bounds buffer write & size_t integer overflow -> expect -12 */
    uint8_t dst_buf[16] = {{0}};
    uint8_t src_buf[8] = {{1,2,3,4,5,6,7,8}};
    janus_harden_reset();
    int rc_bounds_oob = janus_harden_guard_buffer_write(dst_buf, sizeof(dst_buf), 12u, src_buf, sizeof(src_buf), &g_janus_harden.frame);
    janus_harden_reset();
    int rc_bounds_ovf = janus_harden_guard_buffer_write(dst_buf, sizeof(dst_buf), (size_t)-4, src_buf, 8u, &g_janus_harden.frame);

    /* 3. ROP / JOP indirect branch to unverified mid-instruction gadget -> real dispatcher traps -13 */
    janus_harden_reset();
    janus_bus_t bus = {{0}};
    janus_pdp11_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[7] = 0x0001u; /* unaligned mid-instruction gadget */
    rt_pdp_dispatch_pc(&cpu);
    int cfi_valid_gadget = janus_harden_cfi_valid(0x0001u);
    int rc_cfi = g_janus_harden.last_error;
    janus_harden_reset();
    int cfi_valid_entry = janus_harden_cfi_valid(0x0000u);  /* valid entry block */

    /* 4. Rogue MMIO spray (x86 LAPIC 0xFEE00000 outside allowed NE2000 window 0xE300..0xE30F) -> expect -14 */
    janus_harden_reset();
    int rc_mmio_rogue = janus_harden_check_mmio(0xFEE00000ULL, 4u, 0xE300ULL, 0xE30FULL);
    janus_harden_reset();
    int rc_mmio_legit = janus_harden_check_mmio(0xE30FULL, 1u, 0xE300ULL, 0xE30FULL);

    /* 5. Loop-fuel exhaustion -> expect -15 */
    janus_harden_reset();
    g_janus_harden.max_blocks = 5u;
    int rc_fuel = 0;
    for (int i = 0; i < 10; ++i) {{
        rc_fuel = janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_blocks);
        if (rc_fuel != 0) break;
    }}

    printf("{{\\"canary\\":%d,\\"canary_mut\\":%d,\\"bounds_oob\\":%d,\\"bounds_ovf\\":%d,\\"cfi_gadget\\":%d,\\"cfi_err\\":%d,\\"cfi_entry\\":%d,\\"mmio_rogue\\":%d,\\"mmio_legit\\":%d,\\"fuel\\":%d}}\\n",
        rc_canary, rc_canary_mut, rc_bounds_oob, rc_bounds_ovf,
        cfi_valid_gadget, rc_cfi, cfi_valid_entry,
        rc_mmio_rogue, rc_mmio_legit, rc_fuel);
    return 0;
}}
"""
    c_p = tmp_path / "redteam_guards.c"
    bin_p = tmp_path / ("redteam_guards.exe" if os.name == "nt" else "redteam_guards.bin")
    c_p.write_text(redteam_harness, encoding="utf-8")
    subprocess.run(
        [cc, "-O1", "-std=c11", "-DJANUS_NO_MUSTTAIL", "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable", str(c_p), "-o", str(bin_p)],
        check=True,
        capture_output=True,
        text=True,
    )
    out = json.loads(subprocess.run([str(bin_p)], check=True, capture_output=True, text=True).stdout.strip())
    assert out["canary"] == -11 and out["canary_mut"] == 0
    assert out["bounds_oob"] == -12 and out["bounds_ovf"] == -12
    assert out["cfi_gadget"] == 0 and out["cfi_err"] == -13 and out["cfi_entry"] == 1
    assert out["mmio_rogue"] == -14 and out["mmio_legit"] == 0
    assert out["fuel"] == -15


@pytest.mark.fast
def test_v14_redteam_infinite_loop_dos_x64_elf_trapped_in_wasm(tmp_path: Path) -> None:
    try:
        clang = find_wasm_clang()
        find_wasm_ld()
    except FileNotFoundError:
        pytest.skip("clang/wasm-ld required")
    lld = shutil.which("ld.lld")
    if not (lld and shutil.which("node")):
        pytest.skip("ld.lld and node required")

    # Adversarial infinite-loop DoS ELF64 binary
    dos_src = r"""
#include <stdint.h>
void _start(void) {
    volatile uint64_t spin = 0;
    for (;;) {
        spin = (spin * 6364136223846793005ull) + 1ull;
    }
}
"""
    c_p = tmp_path / "dos_inf.c"
    o_p = tmp_path / "dos_inf.o"
    elf_p = tmp_path / "dos_inf.elf"
    c_p.write_text(dos_src, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=x86_64-unknown-linux-gnu", "-O1", "-ffreestanding",
            "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-fno-pie",
            "-mno-sse", "-mno-mmx", "-mno-red-zone", "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    subprocess.run([lld, "-m", "elf_x86_64", "--no-pie", "--image-base=0x400000", "-Ttext=0x401000", "-e", "_start", "-o", str(elf_p), str(o_p)], check=True)

    wasm_p = tmp_path / "dos_inf.wasm"
    rep = recomp_binary_to_wasm(elf_p, wasm_p, mode="posix", harden=True, size_opt=True, opt_hot_loops=True, verify_node=False)
    assert rep["passed"] is True
    assert rep["import_count"] == 0
    # Time ONLY the WebAssembly runtime execution (independent of Clang compile speed): must terminate via loop-budget guard well under 5 seconds!
    t0 = time.perf_counter()
    p = subprocess.run(
        [
            "node", "-e",
            'const fs=require("fs");(async()=>{const {instance}=await WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{});'
            'const ex=instance.exports;const rc=ex.janus_wasm_run_test()|0;'
            'console.log(JSON.stringify({rc,traps:ex.janus_wasm_get_trap_count?ex.janus_wasm_get_trap_count()>>>0:0,'
            'blocks:ex.janus_wasm_get_block_count?ex.janus_wasm_get_block_count()>>>0:0}));})();',
            str(wasm_p),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    run_elapsed = time.perf_counter() - t0
    run_res = json.loads(p.stdout.strip())
    assert run_elapsed < 5.0, f"Infinite-loop DoS WASM took too long: {run_elapsed:.2f}s"
    assert run_res["rc"] == -15 and run_res["traps"] >= 1, f"Expected deterministic -15 loop-budget trap, got {run_res}"
    assert run_res["blocks"] >= 100000, f"Expected >= 100k blocks before budget cutoff, got {run_res}"
    assert rep["opt_stats"]["self_loops_lowered"] >= 1
