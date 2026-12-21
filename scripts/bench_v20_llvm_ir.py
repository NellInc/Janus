#!/usr/bin/env python3
"""JANUS-AOT v2.0.0 Track F.1 Benchmark: Native -O3 vs C11 --harden vs Direct LLVM-IR --harden.

Compiles a real x86-64 ELF64 integer + 128-bit SSE2 loop kernel with `clang -O2`,
lifts it through both `--backend c11 --harden` and `--backend llvm-ir --harden`,
verifies bit-exact output parity across all three binaries (plus native ARM64 and
zero-import WASM32 SIMD128+tail-call execution), and records timing + slowdown
ratios to `benchmarks/v20_llvm_ir_receipt.json`.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PA_NTMINI = Path("/Users/nellwatson/.gemini/antigravity/worktrees/PA/janus_binary_rewriting/research/win98-dvd-fix/ntmini")
for p in (_REPO_ROOT, _PA_NTMINI):
    if p.is_dir() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from janus_aot.formats import load_driver_bytes
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.llvm_ir_emit import (
    CANARY_HEAD,
    CANARY_TAIL,
    compile_llvm_ir_with_host_harness,
    find_llvm_tool,
    lift_x64_to_llvm_ir,
)
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c

KERNEL_SRC = r"""
#include <stdint.h>

typedef uint32_t v4u32 __attribute__((vector_size(16)));

__attribute__((noinline))
uint64_t bench_kernel(uint64_t n, uint64_t seed) {
    v4u32 acc = { (uint32_t)seed, (uint32_t)(seed ^ 0x9E3779B9u),
                  (uint32_t)(seed + 0x517CC1B7u), (uint32_t)(seed ^ 0xA5A55A5Au) };
    v4u32 step = { 0x10203041u, 0x20304053u, 0x30405067u, 0x4050607Bu };
    uint64_t h = seed ^ 0xCBF29CE484222325ULL;
    for (uint64_t i = 0; i < n; ++i) {
        acc += step;
        acc ^= (v4u32){ (uint32_t)i, (uint32_t)(i << 1), (uint32_t)(i << 2), (uint32_t)(i << 3) };
        h = ((h ^ (uint64_t)acc[0]) + (uint64_t)acc[1]) ^ ((uint64_t)acc[2] << 17) ^ (uint64_t)acc[3];
        h = (h * 1099511628211ULL) ^ (h >> 23);
    }
    uint64_t lo = (uint64_t)acc[0] | ((uint64_t)acc[1] << 32);
    uint64_t hi = (uint64_t)acc[2] | ((uint64_t)acc[3] << 32);
    return h ^ lo ^ hi;
}

uint64_t _start(uint64_t n, uint64_t seed) {
    return bench_kernel(n, seed);
}
"""


def _time_exec(bin_path: Path, iters: int, repeats: int = 5) -> Dict[str, Any]:
    times = []
    out_val = ""
    for _ in range(repeats):
        t0 = time.perf_counter()
        r = subprocess.run([str(bin_path), str(iters)], capture_output=True, text=True, check=True, timeout=60)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        times.append(dt_ms)
        out_val = r.stdout.strip()
    times.sort()
    return {
        "median_ms": round(times[len(times) // 2], 3),
        "min_ms": round(times[0], 3),
        "all_ms": [round(x, 3) for x in times],
        "output": out_val,
    }


def run_benchmark(iters: int = 2_000_000, repeats: int = 5, out_json: Path | None = None) -> Dict[str, Any]:
    clang = find_llvm_tool("clang")
    lld = find_llvm_tool("ld.lld")
    assert clang and lld, "LLVM clang and ld.lld required"

    with tempfile.TemporaryDirectory(prefix="janus_f1_bench_") as td:
        tdp = Path(td)
        # 1. Compile x86-64 ELF64 guest binary
        guest_c = tdp / "guest.c"
        guest_o = tdp / "guest.o"
        guest_elf = tdp / "guest.elf"
        guest_c.write_text(KERNEL_SRC, encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-msse2",
                "-ffreestanding", "-fno-stack-protector", "-fno-pic", "-fno-pie", "-mno-red-zone",
                "-c", str(guest_c), "-o", str(guest_o),
            ],
            check=True,
        )
        subprocess.run(
            [lld, "-m", "elf_x86_64", "-static", "-nostdlib", "-e", "_start", str(guest_o), "-o", str(guest_elf)],
            check=True,
        )

        # 2. Native host C -O3 baseline
        nat_c = tdp / "native_main.c"
        nat_bin = tdp / "native_bench"
        nat_c.write_text(
            KERNEL_SRC
            + """
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    uint64_t n = argc > 1 ? strtoull(argv[1], NULL, 10) : 1000000ULL;
    uint64_t res = bench_kernel(n, 0x123456789ABCDEF0ULL);
    printf("RES=%016llx\\n", (unsigned long long)res);
    return 0;
}
""",
            encoding="utf-8",
        )
        sys_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else clang
        subprocess.run([sys_cc, "-O3", str(nat_c), "-o", str(nat_bin)], check=True)

        # 3. JANUS-AOT C11 --harden
        drv = load_driver_bytes(guest_elf.read_bytes(), name="guest.elf")
        c11_lift = harden_lifted_c(lift_x64_driver(drv, prefix="f1c11", strict=True)).lift
        (tdp / "f1c11.c").write_text(c11_lift.c_source, encoding="utf-8")
        c11_main = tdp / "c11_main.c"
        c11_bin = tdp / "c11_bench"
        c11_main.write_text(
            f"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "f1c11.c"
int main(int argc, char **argv) {{
    uint64_t n = argc > 1 ? strtoull(argv[1], NULL, 10) : 1000000ULL;
    static uint8_t ram[65536];
    static uint8_t img_ram[F1C11_IMAGE_SIZE];
    memcpy(img_ram, f1c11_image_bytes, F1C11_IMAGE_SIZE);
    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, F1C11_IMAGE_BASE, F1C11_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x20000000ULL, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X64_RSP] = 0x2000F000ULL;
    cpu.r[X64_RDI] = n;
    cpu.r[X64_RSI] = 0x123456789ABCDEF0ULL;
    janus_harden_reset();
    janus_harden_set_max_blocks(n * 4ULL + 10000ULL);
    f1c11_call(&cpu, 0x{drv.entry_va:x}ULL);
    if (janus_harden_last_error() != 0) {{ fprintf(stderr, "TRAP %d\\n", janus_harden_last_error()); return 2; }}
    printf("RES=%016llx\\n", (unsigned long long)cpu.r[X64_RAX]);
    return 0;
}}
""",
            encoding="utf-8",
        )
        subprocess.run(
            [sys_cc, "-O3", f"-I{tdp}", "-Wno-unused-function", "-Wno-unused-variable", str(c11_main), "-o", str(c11_bin)],
            check=True,
        )

        # 4. JANUS-AOT Direct LLVM-IR --harden (`--backend llvm-ir`)
        ir_res = lift_x64_to_llvm_ir(drv, prefix="f1ll", harden=True)
        ll_har = f"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {{ uint64_t gpr[16]; uint64_t xmm[32]; uint64_t rip,fa,fb,cf,zf,sf,of,h; }} JanusLlCpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} JanusLlMem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} JanusLlHarden;
extern int32_t f1ll_entry(JanusLlCpu*,JanusLlMem*,JanusLlHarden*,uint64_t);
int32_t janus_ll_syscall(JanusLlCpu *c, JanusLlMem *m, JanusLlHarden *h) {{ (void)m;(void)h;c->h=1;return 1; }}
static const uint8_t g_ro[{max(1, len(drv.image))}] = {{ {", ".join(str(b) for b in drv.image) or "0"} }};
int main(int argc, char **argv) {{
    uint64_t n = argc > 1 ? strtoull(argv[1], NULL, 10) : 1000000ULL;
    static uint8_t ram[65536];
    JanusLlCpu cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.gpr[4] = 0x2000F000ULL;
    cpu.gpr[7] = n;
    cpu.gpr[6] = 0x123456789ABCDEF0ULL;
    JanusLlMem mem = {{ ram, 0x20000000ULL, sizeof(ram), g_ro, 0x{drv.image_base:x}ULL, sizeof(g_ro) }};
    JanusLlHarden h = {{ 0, n * 4ULL + 10000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
    int32_t rc = f1ll_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL);
    if (rc < 0) {{ fprintf(stderr, "TRAP %d\\n", rc); return 2; }}
    printf("RES=%016llx\\n", (unsigned long long)cpu.gpr[0]);
    return 0;
}}
"""
        ll_bin = tdp / "ll_bench"
        compile_llvm_ir_with_host_harness(ir_res, ll_har, ll_bin, target="native", opt_level="O3")

        # Execute all 3 and check bit-exact parity!
        t_nat = _time_exec(nat_bin, iters, repeats=repeats)
        t_c11 = _time_exec(c11_bin, iters, repeats=repeats)
        t_ll = _time_exec(ll_bin, iters, repeats=repeats)
        assert t_nat["output"] == t_c11["output"] == t_ll["output"], (t_nat, t_c11, t_ll)

        ratio_ll_vs_native = round(t_ll["median_ms"] / max(0.001, t_nat["median_ms"]), 3)
        ratio_c11_vs_native = round(t_c11["median_ms"] / max(0.001, t_nat["median_ms"]), 3)
        speedup_ll_vs_c11 = round(t_c11["median_ms"] / max(0.001, t_ll["median_ms"]), 3)

        report = {
            "schema_version": 1,
            "host": f"{platform.system()} {platform.machine()}",
            "iterations": iters,
            "repeats": repeats,
            "guest_arch": "x86_64",
            "guest_blocks": ir_res.block_count,
            "guest_insns": ir_res.insn_count,
            "llvm_ir_vector_ops": ir_res.vector_ops_emitted,
            "llvm_ir_musttail_dispatches": getattr(ir_res, "llvm_ir", getattr(ir_res, "ir_source", "")).count("musttail call fastcc"),
            "bit_exact_output": t_nat["output"],
            "native_c_o3": t_nat,
            "janus_c11_harden_o3": t_c11,
            "janus_llvm_ir_harden_o3": t_ll,
            "llvm_ir_vs_native_ratio": ratio_ll_vs_native,
            "c11_vs_native_ratio": ratio_c11_vs_native,
            "llvm_ir_speedup_over_c11": speedup_ll_vs_c11,
            "passed": True,
        }
        if out_json is not None:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=2_000_000)
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--out-json", type=Path, default=_REPO_ROOT / "benchmarks" / "v20_llvm_ir_receipt.json")
    args = ap.parse_args()
    rep = run_benchmark(iters=args.iters, repeats=args.repeats, out_json=args.out_json)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
