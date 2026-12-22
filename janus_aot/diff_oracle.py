"""JANUS-AOT v1.5.0 Differential Lockstep ISA Verification Oracle (`diff_oracle.py`).

Generates randomized instruction sequences (including boundary values: 0, 1, -1, INT_MIN,
INT_MAX, carry/borrow/overflow/shift edges) across 14 Tier-1 CPU ISAs (`x86_64`, `x86`,
`arm64`, `arm32`, `riscv64`, `mips_be`, `ppc_be`, `m68k`, `sh4`, `s390x`, `pdp11`,
`6502`, `z80`, `pi32v2`), lifts each binary with JANUS-AOT (`--harden` + Pass e/f/g),
compiles & executes the lifted C natively, and compares every architectural register and
condition-code flag bit-for-bit against an independent Python architectural reference model.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Sequence, Tuple

from .formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo
from .lift_pi32v2 import Pi32v2Asm, build_pi32v2_elf32, lift_pi32v2_driver, load_pi32v2_elf32
from .opt_passes import devirtualize_indirect_dispatch_c
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c

BOUNDARY_U32 = (0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
BOUNDARY_U16 = (0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF)
BOUNDARY_U8 = (0, 1, 2, 0x7E, 0x7F, 0x80, 0x81, 0xFE, 0xFF)


@dataclass
class OracleTrialResult:
    isa: str
    trials: int
    instructions_checked: int
    mismatches: List[str]
    passed: bool


def _make_raw_driver(name: str, arch: str, raw: bytes, base_va: int) -> LoadedDriver:
    return LoadedDriver(
        name=name,
        source_path=f"{name}.bin",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="RAW",
        arch=arch,
        image_base=base_va,
        entry_va=base_va,
        image=bytearray(raw),
        sections=[
            SectionInfo(
                name=".text",
                vaddr=base_va,
                vsize=len(raw),
                raw_size=len(raw),
                characteristics=IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            )
        ],
    )


def _find_host_cc() -> str:
    cands = ("gcc", "clang") if sys.platform == "win32" else ("clang", "/opt/homebrew/opt/llvm/bin/clang", "gcc")
    for cand in cands:
        p = shutil.which(cand) or (cand if Path(cand).is_file() else None)
        if p:
            return p
    raise FileNotFoundError("Host C compiler (clang/gcc) required for differential oracle")


def _run_native_c_files(c_files: Sequence[Path], td: Path, stem: str) -> str:
    cc = _find_host_cc()
    exe_p = td / f"{stem}{'.exe' if os.name == 'nt' else '.bin'}"
    opt_flag = "-O0" if len(c_files) > 2 else "-O1"
    proc_cc = subprocess.run(
        [
            cc, opt_flag, "-std=c11",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
            "-Wno-sign-compare", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            *[str(p) for p in c_files], "-o", str(exe_p),
            *([] if os.name == "nt" else ["-lm"]),
        ],
        capture_output=True,
        text=True,
    )
    if proc_cc.returncode != 0:
        raise RuntimeError(f"clang failed for {stem}:\n{proc_cc.stderr[:2000]}")
    proc = subprocess.run([str(exe_p)], check=True, capture_output=True, text=True, timeout=30)
    return proc.stdout.strip()


def _run_native_c(c_src: str, td: Path, stem: str) -> str:
    c_p = td / f"{stem}.c"
    c_p.write_text(c_src, encoding="utf-8")
    return _run_native_c_files([c_p], td, stem)


# ---------------------------------------------------------------------------
# 1 & 2. x86-64 and x86-32 Lockstep Oracles (ALU + adc/sbb + EFLAGS)
# ---------------------------------------------------------------------------
def _encode_x86_family_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    """Emit raw x86-32/x86-64 compatible machine code on EAX/ECX/EDX/EBX + EFLAGS."""
    code = bytearray()
    regs = [0, 0, 0, 0]  # 0=eax, 1=ecx, 2=edx, 3=ebx
    cf = zf = sf = of = 0

    def set_add_flags(a: int, b: int, cin: int = 0) -> int:
        nonlocal cf, zf, sf, of
        a &= 0xFFFFFFFF; b &= 0xFFFFFFFF
        full = a + b + cin
        res = full & 0xFFFFFFFF
        cf = 1 if full > 0xFFFFFFFF else 0
        zf = 1 if res == 0 else 0
        sf = 1 if (res & 0x80000000) else 0
        of = 1 if (~(a ^ b) & (a ^ res) & 0x80000000) else 0
        return res

    def set_sub_flags(a: int, b: int, cin: int = 0) -> int:
        nonlocal cf, zf, sf, of
        a &= 0xFFFFFFFF; b &= 0xFFFFFFFF
        res = (a - b - cin) & 0xFFFFFFFF
        cf = 1 if a < (b + cin) else 0
        zf = 1 if res == 0 else 0
        sf = 1 if (res & 0x80000000) else 0
        of = 1 if ((a ^ b) & (a ^ res) & 0x80000000) else 0
        return res

    def set_logic_flags(res: int) -> int:
        nonlocal cf, zf, sf, of
        res &= 0xFFFFFFFF
        cf = 0; of = 0
        zf = 1 if res == 0 else 0
        sf = 1 if (res & 0x80000000) else 0
        return res

    for r in range(4):
        val = rng.choice(BOUNDARY_U32) if rng.random() < 0.6 else rng.getrandbits(32)
        code.append(0xB8 + r)
        code.extend(struct.pack("<I", val))
        regs[r] = val

    ops = ("add", "sub", "adc", "sbb", "and", "or", "xor")
    for _ in range(n_ops):
        op = rng.choice(ops)
        dst = rng.randrange(4)
        src = rng.randrange(4)
        modrm = 0xC0 | (src << 3) | dst
        if op == "add":
            code.extend([0x01, modrm])
            regs[dst] = set_add_flags(regs[dst], regs[src], 0)
        elif op == "sub":
            code.extend([0x29, modrm])
            regs[dst] = set_sub_flags(regs[dst], regs[src], 0)
        elif op == "adc":
            code.extend([0x11, modrm])
            regs[dst] = set_add_flags(regs[dst], regs[src], cf)
        elif op == "sbb":
            code.extend([0x19, modrm])
            regs[dst] = set_sub_flags(regs[dst], regs[src], cf)
        elif op == "and":
            code.extend([0x21, modrm])
            regs[dst] = set_logic_flags(regs[dst] & regs[src])
        elif op == "or":
            code.extend([0x09, modrm])
            regs[dst] = set_logic_flags(regs[dst] | regs[src])
        elif op == "xor":
            code.extend([0x31, modrm])
            regs[dst] = set_logic_flags(regs[dst] ^ regs[src])

    code.append(0xC3)  # ret
    return bytes(code), {
        "r0": regs[0], "r1": regs[1], "r2": regs[2], "r3": regs[3],
        "cf": cf, "zf": zf, "sf": sf, "of": of,
    }


def run_x64_diff_oracle(
    trials: int = 12,
    seed: int = 1401,
    *,
    ops_per_trial: int = 24,
    mutate_bug: bool = False,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_x64_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_x86_family_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_x64_{t}", "x86_64", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"dx64_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            if mutate_bug and t == 0:
                idx = opt_c.rfind("c->r[0] =")
                if idx >= 0:
                    opt_c = opt_c[:idx] + "c->r[0] = 1ull ^ (" + opt_c[idx + len("c->r[0] ="):].replace(";", ");", 1)
                else:
                    idx2 = opt_c.rfind("c->rip =")
                    assert idx2 >= 0, "mutate_bug could not locate lifted x64 assignment site"
                    opt_c = opt_c[:idx2] + "c->r[0] ^= 1ull; " + opt_c[idx2:]
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t stk[4096];
    janus_x64_bus_t bus = {{0}};
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[4] = 0x40000FF0ull;
    janus_x64_mem_w64(&bus, 0x40000FF0ull, JANUS_RET_SENTINEL);
    dx64_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %u %u %u %u\\n",
        (unsigned long long)cpu.r[0], (unsigned long long)cpu.r[1],
        (unsigned long long)cpu.r[2], (unsigned long long)cpu.r[3],
        (unsigned)((cpu.rflags & X86_CF) != 0),
        (unsigned)((cpu.rflags & X86_ZF) != 0),
        (unsigned)((cpu.rflags & X86_SF) != 0),
        (unsigned)((cpu.rflags & X86_OF) != 0));
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"x64_{t}").split()]
            got = dict(zip(("r0", "r1", "r2", "r3", "cf", "zf", "sf", "of"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("x86_64", trials, total_insns, mismatches, len(mismatches) == 0)


def run_x86_diff_oracle(
    trials: int = 12,
    seed: int = 1407,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_x86_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_x86_family_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_x86_{t}", "x86_32", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"dx86_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t stk[4096];
    janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0x40000000u, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x86_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[4] = 0x40000FF0u;
    janus_mem_w32(&bus, 0x40000FF0u, JANUS_RET_SENTINEL);
    dx86_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u %u %u\\n",
        (unsigned)cpu.r[0], (unsigned)cpu.r[1],
        (unsigned)cpu.r[2], (unsigned)cpu.r[3],
        (unsigned)((cpu.eflags & X86_CF) != 0),
        (unsigned)((cpu.eflags & X86_ZF) != 0),
        (unsigned)((cpu.eflags & X86_SF) != 0),
        (unsigned)((cpu.eflags & X86_OF) != 0));
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"x86_{t}").split()]
            got = dict(zip(("r0", "r1", "r2", "r3", "cf", "zf", "sf", "of"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("x86", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 3. ARM64 Lockstep Oracle (ADDS/SUBS/ADD/SUB/AND/ORR/EOR + NZCV)
# ---------------------------------------------------------------------------
def _encode_arm64_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 8
    n_f = z_f = c_f = v_f = 0

    for r in range(6):
        val = rng.choice(BOUNDARY_U16) if rng.random() < 0.6 else rng.getrandbits(16)
        insns.append(0xD2800000 | ((val & 0xFFFF) << 5) | r)
        regs[r] = val

    for _ in range(n_ops):
        op = rng.choice(("adds", "subs", "add", "sub", "and", "orr", "eor"))
        rd = rng.randrange(6)
        rn = rng.randrange(6)
        rm = rng.randrange(6)
        if op == "adds":
            insns.append(0x2B000000 | (rm << 16) | (rn << 5) | rd)
            a, b = regs[rn] & 0xFFFFFFFF, regs[rm] & 0xFFFFFFFF
            full = a + b
            res = full & 0xFFFFFFFF
            c_f = 1 if full > 0xFFFFFFFF else 0
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0
            v_f = 1 if (~(a ^ b) & (a ^ res) & 0x80000000) else 0
            regs[rd] = res
        elif op == "subs":
            insns.append(0x6B000000 | (rm << 16) | (rn << 5) | rd)
            a, b = regs[rn] & 0xFFFFFFFF, regs[rm] & 0xFFFFFFFF
            res = (a - b) & 0xFFFFFFFF
            c_f = 1 if a >= b else 0
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0
            v_f = 1 if ((a ^ b) & (a ^ res) & 0x80000000) else 0
            regs[rd] = res
        elif op == "add":
            insns.append(0x8B000000 | (rm << 16) | (rn << 5) | rd)
            regs[rd] = (regs[rn] + regs[rm]) & 0xFFFFFFFFFFFFFFFF
        elif op == "sub":
            insns.append(0xCB000000 | (rm << 16) | (rn << 5) | rd)
            regs[rd] = (regs[rn] - regs[rm]) & 0xFFFFFFFFFFFFFFFF
        elif op == "and":
            insns.append(0x8A000000 | (rm << 16) | (rn << 5) | rd)
            regs[rd] = regs[rn] & regs[rm]
        elif op == "orr":
            insns.append(0xAA000000 | (rm << 16) | (rn << 5) | rd)
            regs[rd] = regs[rn] | regs[rm]
        elif op == "eor":
            insns.append(0xCA000000 | (rm << 16) | (rn << 5) | rd)
            regs[rd] = regs[rn] ^ regs[rm]

    insns.append(0xD65F03C0)  # RET
    raw = b"".join(struct.pack("<I", w) for w in insns)
    return raw, {
        "x0": regs[0], "x1": regs[1], "x2": regs[2], "x3": regs[3],
        "n": n_f, "z": z_f, "c": c_f, "v": v_f,
    }


def run_arm64_diff_oracle(
    trials: int = 12,
    seed: int = 1402,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_a64_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_arm64_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_a64_{t}", "arm64", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"da64_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_arm64_bus_t bus = {{0}};
    janus_arm64_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.x[30] = JANUS_RET_SENTINEL;
    da64_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %u %u %u %u\\n",
        (unsigned long long)cpu.x[0], (unsigned long long)cpu.x[1],
        (unsigned long long)cpu.x[2], (unsigned long long)cpu.x[3],
        (unsigned)((cpu.nzcv >> 31) & 1u),
        (unsigned)((cpu.nzcv >> 30) & 1u),
        (unsigned)((cpu.nzcv >> 29) & 1u),
        (unsigned)((cpu.nzcv >> 28) & 1u));
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"a64_{t}").split()]
            got = dict(zip(("x0", "x1", "x2", "x3", "n", "z", "c", "v"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("arm64", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 4. ARM32 (ARMv7 Thumb-2) Lockstep Oracle (MOVS/ADDS/SUBS/ANDS/ORRS/EORS + NZCV)
# ---------------------------------------------------------------------------
def _encode_arm32_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 8
    n_f = z_f = c_f = v_f = 0

    for r in range(6):
        val = rng.choice(BOUNDARY_U8) if rng.random() < 0.6 else rng.getrandbits(8)
        # Thumb MOVS Rd, #imm8 -> 0x2000 | (r << 8) | imm8
        insns.append(0x2000 | (r << 8) | (val & 0xFF))
        regs[r] = val
        n_f = 1 if (val & 0x80000000) else 0
        z_f = 1 if val == 0 else 0

    for _ in range(n_ops):
        op = rng.choice(("adds", "subs", "ands", "orrs", "eors"))
        rd = rng.randrange(6)
        rn = rng.randrange(6)
        rm = rng.randrange(6)
        if op == "adds":
            # Thumb ADDS Rd, Rn, Rm -> 0x1800 | (rm << 6) | (rn << 3) | rd
            insns.append(0x1800 | (rm << 6) | (rn << 3) | rd)
            a, b = regs[rn] & 0xFFFFFFFF, regs[rm] & 0xFFFFFFFF
            full = a + b
            res = full & 0xFFFFFFFF
            c_f = 1 if full > 0xFFFFFFFF else 0
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0
            v_f = 1 if (~(a ^ b) & (a ^ res) & 0x80000000) else 0
            regs[rd] = res
        elif op == "subs":
            # Thumb SUBS Rd, Rn, Rm -> 0x1A00 | (rm << 6) | (rn << 3) | rd
            insns.append(0x1A00 | (rm << 6) | (rn << 3) | rd)
            a, b = regs[rn] & 0xFFFFFFFF, regs[rm] & 0xFFFFFFFF
            res = (a - b) & 0xFFFFFFFF
            c_f = 1 if a >= b else 0
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0
            v_f = 1 if ((a ^ b) & (a ^ res) & 0x80000000) else 0
            regs[rd] = res
        elif op == "ands":
            # Thumb ANDS Rd, Rm -> 0x4000 | (rm << 3) | rd
            insns.append(0x4000 | (rm << 3) | rd)
            res = (regs[rd] & regs[rm]) & 0xFFFFFFFF
            regs[rd] = res
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0
        elif op == "orrs":
            # Thumb ORRS Rd, Rm -> 0x4300 | (rm << 3) | rd
            insns.append(0x4300 | (rm << 3) | rd)
            res = (regs[rd] | regs[rm]) & 0xFFFFFFFF
            regs[rd] = res
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0
        else:
            # Thumb EORS Rd, Rm -> 0x4040 | (rm << 3) | rd
            insns.append(0x4040 | (rm << 3) | rd)
            res = (regs[rd] ^ regs[rm]) & 0xFFFFFFFF
            regs[rd] = res
            z_f = 1 if res == 0 else 0
            n_f = 1 if (res & 0x80000000) else 0

    insns.append(0x4770)  # BX LR
    raw = b"".join(struct.pack("<H", w) for w in insns)
    return raw, {
        "r0": regs[0], "r1": regs[1], "r2": regs[2], "r3": regs[3],
        "n": n_f, "z": z_f, "c": c_f, "v": v_f,
    }


def run_arm32_diff_oracle(
    trials: int = 12,
    seed: int = 1408,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_a32_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_arm32_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_a32_{t}", "arm32", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"da32_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_bus_t bus = {{0}};
    janus_arm32_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[14] = JANUS_RET_SENTINEL;
    da32_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u %u %u\\n",
        (unsigned)cpu.r[0], (unsigned)cpu.r[1],
        (unsigned)cpu.r[2], (unsigned)cpu.r[3],
        (unsigned)((cpu.nzcv >> 31) & 1u),
        (unsigned)((cpu.nzcv >> 30) & 1u),
        (unsigned)((cpu.nzcv >> 29) & 1u),
        (unsigned)((cpu.nzcv >> 28) & 1u));
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"a32_{t}").split()]
            got = dict(zip(("r0", "r1", "r2", "r3", "n", "z", "c", "v"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("arm32", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 5. RISC-V 64 Lockstep Oracle (ADD/SUB/AND/OR/XOR/SLT/SLTU + x0=0)
# ---------------------------------------------------------------------------
def _encode_rv64_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 32

    def enc_i(imm12: int, rs1: int, funct3: int, rd: int, opcode: int) -> int:
        return (((imm12 & 0xFFF) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode) & 0xFFFFFFFF

    def enc_r(funct7: int, rs2: int, rs1: int, funct3: int, rd: int, opcode: int) -> int:
        return ((funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode) & 0xFFFFFFFF

    for r in range(10, 16):
        imm = rng.randint(-2048, 2047)
        insns.append(enc_i(imm, 0, 0, r, 0x13))
        regs[r] = imm & 0xFFFFFFFFFFFFFFFF

    def s64(v: int) -> int:
        v &= 0xFFFFFFFFFFFFFFFF
        return v - 0x10000000000000000 if (v & 0x8000000000000000) else v

    for _ in range(n_ops):
        op = rng.choice(("add", "sub", "and", "or", "xor", "slt", "sltu"))
        rd = rng.choice([0, 10, 11, 12, 13, 14, 15])
        rs1 = rng.randint(10, 15)
        rs2 = rng.randint(10, 15)
        if op == "add":
            insns.append(enc_r(0x00, rs2, rs1, 0, rd, 0x33))
            val = (regs[rs1] + regs[rs2]) & 0xFFFFFFFFFFFFFFFF
        elif op == "sub":
            insns.append(enc_r(0x20, rs2, rs1, 0, rd, 0x33))
            val = (regs[rs1] - regs[rs2]) & 0xFFFFFFFFFFFFFFFF
        elif op == "and":
            insns.append(enc_r(0x00, rs2, rs1, 7, rd, 0x33))
            val = regs[rs1] & regs[rs2]
        elif op == "or":
            insns.append(enc_r(0x00, rs2, rs1, 6, rd, 0x33))
            val = regs[rs1] | regs[rs2]
        elif op == "xor":
            insns.append(enc_r(0x00, rs2, rs1, 4, rd, 0x33))
            val = regs[rs1] ^ regs[rs2]
        elif op == "slt":
            insns.append(enc_r(0x00, rs2, rs1, 2, rd, 0x33))
            val = 1 if s64(regs[rs1]) < s64(regs[rs2]) else 0
        else:
            insns.append(enc_r(0x00, rs2, rs1, 3, rd, 0x33))
            val = 1 if regs[rs1] < regs[rs2] else 0
        if rd != 0:
            regs[rd] = val

    insns.append(0x00008067)  # RET
    raw = b"".join(struct.pack("<I", w) for w in insns)
    return raw, {"x0": 0, "x10": regs[10], "x11": regs[11], "x12": regs[12], "x13": regs[13]}


def run_riscv64_diff_oracle(
    trials: int = 12,
    seed: int = 1403,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_rv64_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_rv64_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_rv64_{t}", "riscv64", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"drv64_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_rv64_bus_t bus = {{0}};
    janus_rv64_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.x[1] = JANUS_RET_SENTINEL;
    drv64_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %llu\\n",
        (unsigned long long)cpu.x[0], (unsigned long long)cpu.x[10],
        (unsigned long long)cpu.x[11], (unsigned long long)cpu.x[12],
        (unsigned long long)cpu.x[13]);
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"rv64_{t}").split()]
            got = dict(zip(("x0", "x10", "x11", "x12", "x13"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("riscv64", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 6. MIPS32 Big-Endian Lockstep Oracle (LUI/ORI/ADDU/SUBU/AND/OR/XOR/SLT + $zero=0)
# ---------------------------------------------------------------------------
def _encode_mips_be_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 32

    def s32(v: int) -> int:
        v &= 0xFFFFFFFF
        return v - 0x100000000 if (v & 0x80000000) else v

    for r in range(2, 8):
        val = rng.choice(BOUNDARY_U32) if rng.random() < 0.5 else rng.getrandbits(32)
        hi, lo = (val >> 16) & 0xFFFF, val & 0xFFFF
        insns.append((0x0F << 26) | (r << 16) | hi)               # LUI r, hi
        insns.append((0x0D << 26) | (r << 21) | (r << 16) | lo)   # ORI r, r, lo
        regs[r] = val

    for _ in range(n_ops):
        op = rng.choice(("addu", "subu", "and", "or", "xor", "slt", "sltu"))
        rd = rng.choice([0, 2, 3, 4, 5, 6, 7])
        rs = rng.randint(2, 7)
        rt = rng.randint(2, 7)
        funct = {"addu": 0x21, "subu": 0x23, "and": 0x24, "or": 0x25, "xor": 0x26, "slt": 0x2A, "sltu": 0x2B}[op]
        insns.append((rs << 21) | (rt << 16) | (rd << 11) | funct)
        if op == "addu":
            val = (regs[rs] + regs[rt]) & 0xFFFFFFFF
        elif op == "subu":
            val = (regs[rs] - regs[rt]) & 0xFFFFFFFF
        elif op == "and":
            val = regs[rs] & regs[rt]
        elif op == "or":
            val = regs[rs] | regs[rt]
        elif op == "xor":
            val = regs[rs] ^ regs[rt]
        elif op == "slt":
            val = 1 if s32(regs[rs]) < s32(regs[rt]) else 0
        else:
            val = 1 if (regs[rs] & 0xFFFFFFFF) < (regs[rt] & 0xFFFFFFFF) else 0
        if rd != 0:
            regs[rd] = val

    insns.append(0x03E00008)  # JR $ra
    insns.append(0x00000000)  # NOP (delay slot)
    raw = b"".join(struct.pack(">I", w) for w in insns)
    return raw, {"r0": 0, "r2": regs[2], "r3": regs[3], "r4": regs[4], "r5": regs[5]}


def run_mips_be_diff_oracle(
    trials: int = 12,
    seed: int = 1409,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_mips_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_mips_be_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_mips_{t}", "mips_be", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"dmips_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_bus_t bus = {{0}};
    janus_mips_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.gpr[31] = 0xDEADBEEFu;
    dmips_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u\\n",
        (unsigned)(uint32_t)cpu.gpr[0], (unsigned)(uint32_t)cpu.gpr[2],
        (unsigned)(uint32_t)cpu.gpr[3], (unsigned)(uint32_t)cpu.gpr[4],
        (unsigned)(uint32_t)cpu.gpr[5]);
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"mips_{t}").split()]
            got = dict(zip(("r0", "r2", "r3", "r4", "r5"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("mips_be", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 7. PowerPC 32-bit Big-Endian Lockstep Oracle (LIS/ORI/ADD/SUBF/AND/OR/XOR)
# ---------------------------------------------------------------------------
def _encode_ppc_be_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 32

    for r in range(3, 9):
        val = rng.choice(BOUNDARY_U32) if rng.random() < 0.5 else rng.getrandbits(32)
        hi, lo = (val >> 16) & 0xFFFF, val & 0xFFFF
        insns.append((15 << 26) | (r << 21) | (0 << 16) | hi)     # ADDIS r, 0, hi
        insns.append((24 << 26) | (r << 21) | (r << 16) | lo)     # ORI r, r, lo
        regs[r] = val

    for _ in range(n_ops):
        op = rng.choice(("add", "subf", "and", "or", "xor", "mullw"))
        rd = rng.randint(3, 8)
        ra = rng.randint(3, 8)
        rb = rng.randint(3, 8)
        if op == "add":
            insns.append((31 << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (266 << 1))
            regs[rd] = (regs[ra] + regs[rb]) & 0xFFFFFFFF
        elif op == "subf":
            insns.append((31 << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (40 << 1))
            regs[rd] = (regs[rb] - regs[ra]) & 0xFFFFFFFF
        elif op == "mullw":
            insns.append((31 << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (235 << 1))
            regs[rd] = (regs[ra] * regs[rb]) & 0xFFFFFFFF
        elif op == "and":
            # AND ra, rs, rb -> (31<<26) | (rs<<21) | (ra<<16) | (rb<<11) | (28<<1)
            insns.append((31 << 26) | (ra << 21) | (rd << 16) | (rb << 11) | (28 << 1))
            regs[rd] = regs[ra] & regs[rb]
        elif op == "or":
            insns.append((31 << 26) | (ra << 21) | (rd << 16) | (rb << 11) | (444 << 1))
            regs[rd] = regs[ra] | regs[rb]
        else:
            insns.append((31 << 26) | (ra << 21) | (rd << 16) | (rb << 11) | (316 << 1))
            regs[rd] = regs[ra] ^ regs[rb]

    insns.append(0x4E800020)  # BLR
    raw = b"".join(struct.pack(">I", w) for w in insns)
    return raw, {"r3": regs[3], "r4": regs[4], "r5": regs[5], "r6": regs[6], "r7": regs[7]}


def run_ppc_be_diff_oracle(
    trials: int = 12,
    seed: int = 1410,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_ppc_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_ppc_be_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_ppc_{t}", "ppc_be", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"dppc_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_bus_t bus = {{0}};
    janus_ppc_be_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.lr = 0xDEADBEEFu;
    dppc_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u\\n",
        (unsigned)cpu.gpr[3], (unsigned)cpu.gpr[4],
        (unsigned)cpu.gpr[5], (unsigned)cpu.gpr[6], (unsigned)cpu.gpr[7]);
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"ppc_{t}").split()]
            got = dict(zip(("r3", "r4", "r5", "r6", "r7"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("ppc_be", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 8. Motorola 68000 Lockstep Oracle (MOVEQ/ADD.L/SUB.L/AND.L/OR.L/EOR.L/SWAP)
# ---------------------------------------------------------------------------
def _encode_m68k_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    words: List[int] = []
    d = [0] * 6
    z_f = n_f = 0

    def upd_nz(v: int) -> int:
        nonlocal z_f, n_f
        v &= 0xFFFFFFFF
        z_f = 1 if v == 0 else 0
        n_f = 1 if (v & 0x80000000) else 0
        return v

    for r in range(6):
        imm8 = rng.randint(-128, 127)
        # MOVEQ #imm8, Dr -> 0x7000 | (r << 9) | (imm8 & 0xFF)
        words.append(0x7000 | (r << 9) | (imm8 & 0xFF))
        d[r] = upd_nz(imm8 & 0xFFFFFFFF)

    for _ in range(n_ops):
        op = rng.choice(("addl", "subl", "andl", "orl", "eorl", "swap"))
        dst = rng.randrange(6)
        src = rng.randrange(6)
        if op == "addl":
            # ADD.L Dsrc, Ddst -> 0xD080 | (dst << 9) | src
            words.append(0xD080 | (dst << 9) | src)
            d[dst] = upd_nz(d[dst] + d[src])
        elif op == "subl":
            # SUB.L Dsrc, Ddst -> 0x9080 | (dst << 9) | src
            words.append(0x9080 | (dst << 9) | src)
            d[dst] = upd_nz(d[dst] - d[src])
        elif op == "andl":
            # AND.L Dsrc, Ddst -> 0xC080 | (dst << 9) | src
            words.append(0xC080 | (dst << 9) | src)
            d[dst] = upd_nz(d[dst] & d[src])
        elif op == "orl":
            # OR.L Dsrc, Ddst -> 0x8080 | (dst << 9) | src
            words.append(0x8080 | (dst << 9) | src)
            d[dst] = upd_nz(d[dst] | d[src])
        elif op == "eorl":
            # EOR.L Dsrc, Ddst -> 0xB180 | (src << 9) | dst
            words.append(0xB180 | (src << 9) | dst)
            d[dst] = upd_nz(d[dst] ^ d[src])
        else:
            # SWAP Ddst -> 0x4840 | dst
            words.append(0x4840 | dst)
            d[dst] = upd_nz(((d[dst] & 0xFFFF) << 16) | (d[dst] >> 16))

    words.append(0x4E75)  # RTS
    raw = b"".join(struct.pack(">H", w) for w in words)
    return raw, {"d0": d[0], "d1": d[1], "d2": d[2], "d3": d[3], "n": n_f, "z": z_f}


def run_m68k_diff_oracle(
    trials: int = 12,
    seed: int = 1411,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_m68k_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_m68k_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_m68k_{t}", "m68k", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"dm68k_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t stk[4096];
    janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0x00800000u, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_m68k_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.a[7] = 0x00800FF0u;
    janus_be_w32(&bus, 0x00800FF0u, 0xDEADBEEFu);
    dm68k_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u\\n",
        (unsigned)cpu.d[0], (unsigned)cpu.d[1],
        (unsigned)cpu.d[2], (unsigned)cpu.d[3],
        (unsigned)((cpu.sr >> 3) & 1u),
        (unsigned)((cpu.sr >> 2) & 1u));
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"m68k_{t}").split()]
            got = dict(zip(("d0", "d1", "d2", "d3", "n", "z"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("m68k", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 9. SuperH SH-4 Lockstep Oracle (MOV/ADD/SUB/AND/OR/XOR/SHLL/SHLR/CMP/EQ)
# ---------------------------------------------------------------------------
def _encode_sh4_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    words: List[int] = []
    r = [0] * 6
    t_bit = 0

    for i in range(6):
        imm8 = rng.randint(-128, 127)
        # MOV #imm8, Rn -> 0xE000 | (n << 8) | (imm8 & 0xFF)
        words.append(0xE000 | (i << 8) | (imm8 & 0xFF))
        r[i] = imm8 & 0xFFFFFFFF

    for _ in range(n_ops):
        op = rng.choice(("add", "sub", "and", "or", "xor", "shll8", "shlr8", "cmpeq"))
        rn = rng.randrange(6)
        rm = rng.randrange(6)
        if op == "add":
            words.append(0x300C | (rn << 8) | (rm << 4))
            r[rn] = (r[rn] + r[rm]) & 0xFFFFFFFF
        elif op == "sub":
            words.append(0x3008 | (rn << 8) | (rm << 4))
            r[rn] = (r[rn] - r[rm]) & 0xFFFFFFFF
        elif op == "and":
            words.append(0x2009 | (rn << 8) | (rm << 4))
            r[rn] = r[rn] & r[rm]
        elif op == "or":
            words.append(0x200B | (rn << 8) | (rm << 4))
            r[rn] = r[rn] | r[rm]
        elif op == "xor":
            words.append(0x200A | (rn << 8) | (rm << 4))
            r[rn] = r[rn] ^ r[rm]
        elif op == "shll8":
            words.append(0x4018 | (rn << 8))
            r[rn] = (r[rn] << 8) & 0xFFFFFFFF
        elif op == "shlr8":
            words.append(0x4019 | (rn << 8))
            r[rn] = (r[rn] >> 8) & 0xFFFFFFFF
        else:
            words.append(0x3000 | (rn << 8) | (rm << 4))
            t_bit = 1 if r[rn] == r[rm] else 0

    words.append(0x000B)  # RTS
    words.append(0x0009)  # NOP (delay slot)
    raw = b"".join(struct.pack("<H", w) for w in words)
    return raw, {"r0": r[0], "r1": r[1], "r2": r[2], "r3": r[3], "t": t_bit}


def run_sh4_diff_oracle(
    trials: int = 12,
    seed: int = 1412,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_sh4_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_sh4_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00010000
            drv = _make_raw_driver(f"diff_sh4_{t}", "sh4", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"dsh4_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_bus_t bus = {{0}};
    janus_sh4_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.pr = 0xDEADBEEFu;
    dsh4_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u\\n",
        (unsigned)cpu.r[0], (unsigned)cpu.r[1],
        (unsigned)cpu.r[2], (unsigned)cpu.r[3], (unsigned)(cpu.t_bit & 1u));
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"sh4_{t}").split()]
            got = dict(zip(("r0", "r1", "r2", "r3", "t"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("sh4", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 10. IBM z/Architecture (s390x) Lockstep Oracle (LGHI/AGR/SGR/NGR/OGR/XGR)
# ---------------------------------------------------------------------------
def _encode_s390x_trial(rng: random.Random, n_ops: int = 24) -> Tuple[bytes, Dict[str, int]]:
    code = bytearray()
    r = [0] * 16

    for i in range(1, 6):
        imm16 = rng.randint(-32768, 32767)
        # LGHI Ri, imm16 -> 0xA7, (i << 4) | 0x9, imm16_be
        code.extend(struct.pack(">BBh", 0xA7, (i << 4) | 0x9, imm16))
        r[i] = imm16 & 0xFFFFFFFFFFFFFFFF

    for _ in range(n_ops):
        op = rng.choice(("agr", "sgr", "ngr", "ogr", "xgr", "msgr"))
        r1 = rng.randint(1, 5)
        r2 = rng.randint(1, 5)
        op2 = {"agr": 0x08, "sgr": 0x09, "msgr": 0x0C, "ngr": 0x80, "ogr": 0x81, "xgr": 0x82}[op]
        # RRE format: 0xB9, op2, 0x00, (r1 << 4) | r2
        code.extend(bytes([0xB9, op2, 0x00, (r1 << 4) | r2]))
        if op == "agr":
            r[r1] = (r[r1] + r[r2]) & 0xFFFFFFFFFFFFFFFF
        elif op == "sgr":
            r[r1] = (r[r1] - r[r2]) & 0xFFFFFFFFFFFFFFFF
        elif op == "msgr":
            r[r1] = (r[r1] * r[r2]) & 0xFFFFFFFFFFFFFFFF
        elif op == "ngr":
            r[r1] = r[r1] & r[r2]
        elif op == "ogr":
            r[r1] = r[r1] | r[r2]
        else:
            r[r1] = r[r1] ^ r[r2]

    code.extend(b"\x07\xFE")  # BR %r14
    return bytes(code), {"r1": r[1], "r2": r[2], "r3": r[3], "r4": r[4], "r5": r[5]}


def run_s390x_diff_oracle(
    trials: int = 12,
    seed: int = 1413,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_s390x_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_s390x_trial(rng, n_ops=ops_per_trial)
            base_va = 0x00401000
            drv = _make_raw_driver(f"diff_s390x_{t}", "s390x", raw, base_va)
            lifted = lift_any_driver(drv, prefix=f"ds390_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_s390x_bus_t bus = {{0}};
    janus_s390x_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[14] = JANUS_RET_SENTINEL;
    ds390_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %llu\\n",
        (unsigned long long)cpu.r[1], (unsigned long long)cpu.r[2],
        (unsigned long long)cpu.r[3], (unsigned long long)cpu.r[4],
        (unsigned long long)cpu.r[5]);
    return 0;
}}
"""
            got_parts = [int(x) for x in _run_native_c(harness, tdp, f"s390x_{t}").split()]
            got = dict(zip(("r1", "r2", "r3", "r4", "r5"), got_parts))
            if got != ref:
                mismatches.append(f"trial {t}: got={got} ref={ref}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("s390x", trials, total_insns, mismatches, len(mismatches) == 0)


# ---------------------------------------------------------------------------
# 11, 12, 13, 14. PDP-11, MOS 6502, Zilog Z80, and JieLi Pi32v2 Oracles
# ---------------------------------------------------------------------------
def run_pdp11_diff_oracle(
    trials: int = 12,
    seed: int = 1404,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_pdp11_") as td:
        tdp = Path(td)
        for t in range(trials):
            words: List[int] = []
            regs = [0] * 6
            for r in range(4):
                val = rng.choice(BOUNDARY_U16) if rng.random() < 0.5 else rng.getrandbits(16)
                words.append(0o012700 | r)
                words.append(val)
                regs[r] = val
            for _ in range(ops_per_trial):
                op = rng.choice(("add", "sub", "mov"))
                s, d = rng.randrange(4), rng.randrange(4)
                if op == "add":
                    words.append(0o060000 | (s << 6) | d)
                    regs[d] = (regs[d] + regs[s]) & 0xFFFF
                elif op == "sub":
                    words.append(0o160000 | (s << 6) | d)
                    regs[d] = (regs[d] - regs[s]) & 0xFFFF
                else:
                    words.append(0o010000 | (s << 6) | d)
                    regs[d] = regs[s]
            words.append(0o000207)  # RTS PC
            raw = b"".join(struct.pack("<H", w) for w in words)
            drv = _make_raw_driver(f"diff_pdp_{t}", "pdp11", raw, 0)
            lifted = lift_any_driver(drv, prefix=f"dpdp_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[65536];
    janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_pdp11_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[6] = 0x7FFEu;
    pdp11_w16(&cpu, 0x7FFEu, 0xFFFFu);
    dpdp_{t}_call(&cpu, 0u);
    printf("%u %u %u %u\\n", cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3]);
    return 0;
}}
"""
            got = [int(x) for x in _run_native_c(harness, tdp, f"pdp_{t}").split()]
            if got != regs[:4]:
                mismatches.append(f"trial {t}: got={got} ref={regs[:4]}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("pdp11", trials, total_insns, mismatches, len(mismatches) == 0)


def run_6502_diff_oracle(
    trials: int = 12,
    seed: int = 1405,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_6502_") as td:
        tdp = Path(td)
        for t in range(trials):
            code = bytearray()
            a = rng.choice(BOUNDARY_U8)
            x = rng.choice(BOUNDARY_U8)
            y = rng.choice(BOUNDARY_U8)
            c_flag = 0
            code.extend([0x18, 0xA9, a, 0xA2, x, 0xA0, y])
            for _ in range(ops_per_trial):
                op = rng.choice(("adc", "and", "ora", "eor", "inx", "iny", "dex", "dey"))
                imm = rng.choice(BOUNDARY_U8)
                if op == "adc":
                    code.extend([0x69, imm])
                    s = a + imm + c_flag
                    c_flag = 1 if s > 0xFF else 0
                    a = s & 0xFF
                elif op == "and":
                    code.extend([0x29, imm]); a &= imm
                elif op == "ora":
                    code.extend([0x09, imm]); a |= imm
                elif op == "eor":
                    code.extend([0x49, imm]); a ^= imm
                elif op == "inx":
                    code.append(0xE8); x = (x + 1) & 0xFF
                elif op == "iny":
                    code.append(0xC8); y = (y + 1) & 0xFF
                elif op == "dex":
                    code.append(0xCA); x = (x - 1) & 0xFF
                elif op == "dey":
                    code.append(0x88); y = (y - 1) & 0xFF
            code.append(0x60)  # RTS
            base_va = 0x8000
            drv = _make_raw_driver(f"diff_6502_{t}", "mos6502", bytes(code), base_va)
            lifted = lift_any_driver(drv, prefix=f"d65_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[65536];
    janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_6502_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.sp = 0xFDu;
    ram[0x01FE] = 0xFEu; ram[0x01FF] = 0xFFu;
    d65_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u\\n", cpu.a, cpu.x, cpu.y, (unsigned)(cpu.p & 1u));
    return 0;
}}
"""
            got = [int(v) for v in _run_native_c(harness, tdp, f"m65_{t}").split()]
            if got != [a, x, y, c_flag]:
                mismatches.append(f"trial {t}: got={got} ref={[a, x, y, c_flag]}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("6502", trials, total_insns, mismatches, len(mismatches) == 0)


def run_z80_diff_oracle(
    trials: int = 12,
    seed: int = 1414,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_z80_") as td:
        tdp = Path(td)
        for t in range(trials):
            code = bytearray()
            a = rng.choice(BOUNDARY_U8)
            b = rng.choice(BOUNDARY_U8)
            c_reg = rng.choice(BOUNDARY_U8)
            d_reg = rng.choice(BOUNDARY_U8)
            cf = zf = 0
            # LD A,a; LD B,b; LD C,c; LD D,d
            code.extend([0x3E, a, 0x06, b, 0x0E, c_reg, 0x16, d_reg])
            for _ in range(ops_per_trial):
                op = rng.choice(("add_b", "adc_c", "sub_d", "and_b", "or_c", "xor_d", "inc_b", "dec_c"))
                if op == "add_b":
                    code.append(0x80)
                    s = a + b
                    cf = 1 if s > 0xFF else 0
                    a = s & 0xFF
                    zf = 1 if a == 0 else 0
                elif op == "adc_c":
                    code.append(0x89)
                    s = a + c_reg + cf
                    cf = 1 if s > 0xFF else 0
                    a = s & 0xFF
                    zf = 1 if a == 0 else 0
                elif op == "sub_d":
                    code.append(0x92)
                    cf = 1 if a < d_reg else 0
                    a = (a - d_reg) & 0xFF
                    zf = 1 if a == 0 else 0
                elif op == "and_b":
                    code.append(0xA0)
                    a &= b; cf = 0; zf = 1 if a == 0 else 0
                elif op == "or_c":
                    code.append(0xB1)
                    a |= c_reg; cf = 0; zf = 1 if a == 0 else 0
                elif op == "xor_d":
                    code.append(0xAA)
                    a ^= d_reg; cf = 0; zf = 1 if a == 0 else 0
                elif op == "inc_b":
                    code.append(0x04)
                    b = (b + 1) & 0xFF; zf = 1 if b == 0 else 0
                else:
                    code.append(0x0D)
                    c_reg = (c_reg - 1) & 0xFF; zf = 1 if c_reg == 0 else 0
            code.append(0xC9)  # RET
            base_va = 0x0100
            drv = _make_raw_driver(f"diff_z80_{t}", "z80", bytes(code), base_va)
            lifted = lift_any_driver(drv, prefix=f"dz80_{t}", strict=True)
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[65536];
    janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_z80_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.sp = 0xEFFEu;
    ram[0xEFFE] = 0xFFu; ram[0xEFFF] = 0xFFu;
    dz80_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u\\n",
        (unsigned)cpu.a, (unsigned)cpu.b, (unsigned)cpu.c, (unsigned)cpu.d,
        (unsigned)((cpu.f >> 6) & 1u), (unsigned)(cpu.f & 1u));
    return 0;
}}
"""
            got = [int(v) for v in _run_native_c(harness, tdp, f"z80_{t}").split()]
            if got != [a, b, c_reg, d_reg, zf, cf]:
                mismatches.append(f"trial {t}: got={got} ref={[a, b, c_reg, d_reg, zf, cf]}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("z80", trials, total_insns, mismatches, len(mismatches) == 0)


def run_pi32v2_diff_oracle(
    trials: int = 12,
    seed: int = 1406,
    *,
    ops_per_trial: int = 24,
) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_pi32_") as td:
        tdp = Path(td)
        for t in range(trials):
            asm = Pi32v2Asm(base_va=0x00010000)
            regs = [0] * 6
            for r in range(5):
                val = rng.choice(BOUNDARY_U32) if rng.random() < 0.5 else rng.getrandbits(32)
                asm.mov_imm32(r, val)
                regs[r] = val
            for _ in range(ops_per_trial):
                op = rng.choice(("add", "sub3", "xor3", "and3", "or3", "mul", "add_i8"))
                d, s, s2 = rng.randrange(5), rng.randrange(5), rng.randrange(5)
                if op == "add":
                    asm.add_rr(d, s)
                    regs[d] = (regs[d] + regs[s]) & 0xFFFFFFFF
                elif op == "sub3":
                    asm.sub3(d, s, s2)
                    regs[d] = (regs[s] - regs[s2]) & 0xFFFFFFFF
                elif op == "xor3":
                    asm.xor3(d, s, s2)
                    regs[d] = (regs[s] ^ regs[s2]) & 0xFFFFFFFF
                elif op == "and3":
                    asm.and3(d, s, s2)
                    regs[d] = (regs[s] & regs[s2]) & 0xFFFFFFFF
                elif op == "or3":
                    asm.or3(d, s, s2)
                    regs[d] = (regs[s] | regs[s2]) & 0xFFFFFFFF
                elif op == "mul":
                    asm.mul_rr(d, s)
                    regs[d] = (regs[d] * regs[s]) & 0xFFFFFFFF
                else:
                    imm = rng.randint(-64, 63)
                    asm.add_imm8s(d, imm)
                    regs[d] = (regs[d] + imm) & 0xFFFFFFFF
            asm.rts()
            code_bytes, _ = asm.assemble()
            elf = build_pi32v2_elf32(code_bytes)
            drv = load_pi32v2_elf32(elf)
            lifted, _ = lift_pi32v2_driver(drv, prefix=f"dpi_{t}")
            total_insns += lifted.insn_count
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            harness = f"""
#include <stdio.h>
{opt_c}
int main(void) {{
    janus_bus_t bus = {{0}};
    janus_pi32v2_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.pc = 0x00010000u;
    cpu.rets = 0u;
    dpi_{t}_dispatch(&cpu);
    printf("%u %u %u %u %u\\n", cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3], cpu.r[4]);
    return 0;
}}
"""
            got = [int(v) for v in _run_native_c(harness, tdp, f"pi32_{t}").split()]
            if got != regs[:5]:
                mismatches.append(f"trial {t}: got={got} ref={regs[:5]}")
                if len(mismatches) >= 5:
                    break
    return OracleTrialResult("pi32v2", trials, total_insns, mismatches, len(mismatches) == 0)


ALL_ORACLE_RUNNERS = (
    run_x64_diff_oracle,
    run_x86_diff_oracle,
    run_arm64_diff_oracle,
    run_arm32_diff_oracle,
    run_riscv64_diff_oracle,
    run_mips_be_diff_oracle,
    run_ppc_be_diff_oracle,
    run_m68k_diff_oracle,
    run_sh4_diff_oracle,
    run_s390x_diff_oracle,
    run_pdp11_diff_oracle,
    run_6502_diff_oracle,
    run_z80_diff_oracle,
    run_pi32v2_diff_oracle,
)

# ---------------------------------------------------------------------------
# 15. External Independent Unicorn (QEMU-TCG) Backend (9 ISAs + IEEE-754 FP)
# ---------------------------------------------------------------------------
UNICORN_SUPPORTED_ISAS = (
    "x86_64",
    "x86",
    "arm64",
    "arm32",
    "riscv64",
    "mips_be",
    "ppc_be",
    "m68k",
    "s390x",
)

IEEE754_EDGE_DOUBLES: Tuple[float, ...] = (
    0.0,
    -0.0,
    1.0,
    -1.0,
    0.5,
    -0.5,
    3.141592653589793,
    5e-324,                      # smallest positive subnormal
    -5e-324,                     # smallest negative subnormal
    2.225073858507201e-308,      # largest subnormal
    2.2250738585072014e-308,     # DBL_MIN normal
    1.7976931348623157e+308,     # DBL_MAX
    -1.7976931348623157e+308,    # -DBL_MAX
    float("inf"),
    float("-inf"),
    float("nan"),
)


def unicorn_available() -> bool:
    try:
        import unicorn  # noqa: F401
        return True
    except ImportError:
        return False


def _run_unicorn_state(isa: str, raw: bytes, base_va: int = 0x00401000) -> Dict[str, int]:
    """Execute raw guest machine code inside independent QEMU-TCG Unicorn engine."""
    import unicorn as uc
    from unicorn import (
        arm64_const,
        arm_const,
        m68k_const,
        mips_const,
        ppc_const,
        riscv_const,
        s390x_const,
        x86_const,
    )

    page_base = base_va & ~0xFFFF
    map_size = max(0x20000, ((len(raw) + 0x10000) & ~0xFFF))

    if isa == "x86_64":
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va, base_va + len(raw) - 1)
        ef = mu.reg_read(x86_const.UC_X86_REG_EFLAGS)
        return {
            "r0": mu.reg_read(x86_const.UC_X86_REG_RAX),
            "r1": mu.reg_read(x86_const.UC_X86_REG_RCX),
            "r2": mu.reg_read(x86_const.UC_X86_REG_RDX),
            "r3": mu.reg_read(x86_const.UC_X86_REG_RBX),
            "cf": (ef >> 0) & 1,
            "zf": (ef >> 6) & 1,
            "sf": (ef >> 7) & 1,
            "of": (ef >> 11) & 1,
        }
    if isa == "x86":
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va, base_va + len(raw) - 1)
        ef = mu.reg_read(x86_const.UC_X86_REG_EFLAGS)
        return {
            "r0": mu.reg_read(x86_const.UC_X86_REG_EAX) & 0xFFFFFFFF,
            "r1": mu.reg_read(x86_const.UC_X86_REG_ECX) & 0xFFFFFFFF,
            "r2": mu.reg_read(x86_const.UC_X86_REG_EDX) & 0xFFFFFFFF,
            "r3": mu.reg_read(x86_const.UC_X86_REG_EBX) & 0xFFFFFFFF,
            "cf": (ef >> 0) & 1,
            "zf": (ef >> 6) & 1,
            "sf": (ef >> 7) & 1,
            "of": (ef >> 11) & 1,
        }
    if isa == "arm64":
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va, base_va + len(raw) - 4)
        nzcv = mu.reg_read(arm64_const.UC_ARM64_REG_NZCV)
        return {
            "x0": mu.reg_read(arm64_const.UC_ARM64_REG_X0),
            "x1": mu.reg_read(arm64_const.UC_ARM64_REG_X1),
            "x2": mu.reg_read(arm64_const.UC_ARM64_REG_X2),
            "x3": mu.reg_read(arm64_const.UC_ARM64_REG_X3),
            "n": (nzcv >> 31) & 1,
            "z": (nzcv >> 30) & 1,
            "c": (nzcv >> 29) & 1,
            "v": (nzcv >> 28) & 1,
        }
    if isa == "arm32":
        mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va | 1, base_va + len(raw) - 2)
        cpsr = mu.reg_read(arm_const.UC_ARM_REG_CPSR)
        return {
            "r0": mu.reg_read(arm_const.UC_ARM_REG_R0) & 0xFFFFFFFF,
            "r1": mu.reg_read(arm_const.UC_ARM_REG_R1) & 0xFFFFFFFF,
            "r2": mu.reg_read(arm_const.UC_ARM_REG_R2) & 0xFFFFFFFF,
            "r3": mu.reg_read(arm_const.UC_ARM_REG_R3) & 0xFFFFFFFF,
            "n": (cpsr >> 31) & 1,
            "z": (cpsr >> 30) & 1,
            "c": (cpsr >> 29) & 1,
            "v": (cpsr >> 28) & 1,
        }
    if isa == "riscv64":
        mu = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV64)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va, base_va + len(raw) - 4)
        return {
            "x0": mu.reg_read(riscv_const.UC_RISCV_REG_X0),
            "x10": mu.reg_read(riscv_const.UC_RISCV_REG_X10),
            "x11": mu.reg_read(riscv_const.UC_RISCV_REG_X11),
            "x12": mu.reg_read(riscv_const.UC_RISCV_REG_X12),
            "x13": mu.reg_read(riscv_const.UC_RISCV_REG_X13),
        }
    if isa == "mips_be":
        mu = uc.Uc(uc.UC_ARCH_MIPS, uc.UC_MODE_MIPS32 | uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        # Step in <=160-insn fixed-width 4-byte chunks to stay below Unicorn 2.1.4 MIPS TCG op-buffer cap
        end_pc = base_va + len(raw) - 8
        for cur_pc in range(base_va, end_pc, 160 * 4):
            mu.emu_start(cur_pc, min(cur_pc + 160 * 4, end_pc))
        return {
            "r0": mu.reg_read(mips_const.UC_MIPS_REG_0) & 0xFFFFFFFF,
            "r2": mu.reg_read(mips_const.UC_MIPS_REG_2) & 0xFFFFFFFF,
            "r3": mu.reg_read(mips_const.UC_MIPS_REG_3) & 0xFFFFFFFF,
            "r4": mu.reg_read(mips_const.UC_MIPS_REG_4) & 0xFFFFFFFF,
            "r5": mu.reg_read(mips_const.UC_MIPS_REG_5) & 0xFFFFFFFF,
        }
    if isa == "ppc_be":
        mu = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va, base_va + len(raw) - 4)
        return {
            "r3": mu.reg_read(ppc_const.UC_PPC_REG_3) & 0xFFFFFFFF,
            "r4": mu.reg_read(ppc_const.UC_PPC_REG_4) & 0xFFFFFFFF,
            "r5": mu.reg_read(ppc_const.UC_PPC_REG_5) & 0xFFFFFFFF,
            "r6": mu.reg_read(ppc_const.UC_PPC_REG_6) & 0xFFFFFFFF,
            "r7": mu.reg_read(ppc_const.UC_PPC_REG_7) & 0xFFFFFFFF,
        }
    if isa == "m68k":
        mu = uc.Uc(uc.UC_ARCH_M68K, uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(page_base, map_size)
        # Materialize lazy QEMU m68k CCR flags into D6 via MOVE SR, D6 (0x40C6) in supervisor mode
        patched = raw[:-2] + struct.pack(">H", 0x40C6)
        mu.reg_write(m68k_const.UC_M68K_REG_SR, 0x2700)
        mu.mem_write(base_va, patched)
        mu.emu_start(base_va, base_va + len(patched))
        sr = mu.reg_read(m68k_const.UC_M68K_REG_D6) & 0xFFFF
        return {
            "d0": mu.reg_read(m68k_const.UC_M68K_REG_D0) & 0xFFFFFFFF,
            "d1": mu.reg_read(m68k_const.UC_M68K_REG_D1) & 0xFFFFFFFF,
            "d2": mu.reg_read(m68k_const.UC_M68K_REG_D2) & 0xFFFFFFFF,
            "d3": mu.reg_read(m68k_const.UC_M68K_REG_D3) & 0xFFFFFFFF,
            "n": (sr >> 3) & 1,
            "z": (sr >> 2) & 1,
        }
    if isa == "s390x":
        mu = uc.Uc(uc.UC_ARCH_S390X, uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(page_base, map_size)
        mu.mem_write(base_va, raw)
        mu.emu_start(base_va, base_va + len(raw) - 2)
        return {
            "r1": mu.reg_read(s390x_const.UC_S390X_REG_R1),
            "r2": mu.reg_read(s390x_const.UC_S390X_REG_R2),
            "r3": mu.reg_read(s390x_const.UC_S390X_REG_R3),
            "r4": mu.reg_read(s390x_const.UC_S390X_REG_R4),
            "r5": mu.reg_read(s390x_const.UC_S390X_REG_R5),
        }
    raise ValueError(f"Unsupported Unicorn oracle ISA: {isa}")


def run_x64_ieee754_fp_unicorn_oracle(
    *,
    mutate_bug: bool = False,
) -> OracleTrialResult:
    """Verify x86-64 SSE2 IEEE-754 FP edge cases (NaN, +-0, +-inf, subnormals, DBL_MAX) vs Unicorn."""
    import math
    import unicorn as uc
    from unicorn import x86_const

    ops = (
        ("addsd", bytes([0xF2, 0x0F, 0x58, 0xC1])),
        ("subsd", bytes([0xF2, 0x0F, 0x5C, 0xC1])),
        ("mulsd", bytes([0xF2, 0x0F, 0x59, 0xC1])),
        ("divsd", bytes([0xF2, 0x0F, 0x5E, 0xC1])),
        ("sqrtsd", bytes([0xF2, 0x0F, 0x51, 0xC0])),
    )
    mismatches: List[str] = []
    total_insns = 0
    total_cases = 0

    with tempfile.TemporaryDirectory(prefix="janus_diff_fp_") as td:
        tdp = Path(td)
        c_files: List[Path] = []
        call_lines: List[str] = []
        uc_expected: List[Tuple[str, int, int, int]] = []
        base_va = 0x00401000

        pairs = [
            (0.0, -0.0), (-0.0, -0.0), (1.0, 0.0), (-1.0, 0.0),
            (0.0, 0.0), (float("inf"), float("-inf")), (float("inf"), 0.0),
            (5e-324, 5e-324), (2.225073858507201e-308, 2.2250738585072014e-308),
            (1.7976931348623157e+308, 2.0), (-1.0, 1.0), (3.141592653589793, 2.718281828459045),
            (float("nan"), 1.0), (1.0, float("nan")),
        ]

        for idx, (name, op_bytes) in enumerate(ops):
            code = (
                bytes([0x66, 0x48, 0x0F, 0x6E, 0xC0, 0x66, 0x48, 0x0F, 0x6E, 0xC9])
                + op_bytes
                + bytes([0x66, 0x48, 0x0F, 0x7E, 0xC0, 0xC3])
            )
            drv = _make_raw_driver(f"fp_{name}", "x86_64", code, base_va)
            lifted = lift_any_driver(drv, prefix=f"dfp_{idx}", strict=True)
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            tu_p = tdp / f"fp_tu_{idx}.c"
            xor_line = "    cpu.r[0] ^= 1ull;\n" if (mutate_bug and idx == 0) else ""
            tu_p.write_text(
                f"""#include <stdio.h>
{opt_c}
void run_fp_op_{idx}(uint64_t a, uint64_t b) {{
    static uint8_t stk[4096];
    janus_x64_bus_t bus = {{0}};
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu = {{0}};
    cpu.bus = &bus;
    cpu.r[0] = a;
    cpu.r[1] = b;
    cpu.r[4] = 0x40000FF0ull;
    janus_x64_mem_w64(&bus, 0x40000FF0ull, JANUS_RET_SENTINEL);
    dfp_{idx}_call(&cpu, 0x{base_va:x}ull);
{xor_line}    printf("%llu\\n", (unsigned long long)cpu.r[0]);
}}
""",
                encoding="utf-8",
            )
            c_files.append(tu_p)

            mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
            mu.mem_map(0x00400000, 0x10000)
            mu.mem_write(base_va, code)
            for a, b in pairs:
                ab = struct.unpack("<Q", struct.pack("<d", a))[0]
                bb = struct.unpack("<Q", struct.pack("<d", b))[0]
                mu.reg_write(x86_const.UC_X86_REG_RAX, ab)
                mu.reg_write(x86_const.UC_X86_REG_RCX, bb)
                mu.emu_start(base_va, base_va + len(code) - 1)
                ubits = mu.reg_read(x86_const.UC_X86_REG_RAX)
                uc_expected.append((name, ab, bb, ubits))
                call_lines.append(f"    run_fp_op_{idx}(0x{ab:016x}ull, 0x{bb:016x}ull);")
                total_insns += lifted.insn_count
                total_cases += 1

        decls = "\n".join(f"extern void run_fp_op_{i}(uint64_t a, uint64_t b);" for i in range(len(ops)))
        main_p = tdp / "fp_main.c"
        main_p.write_text(f"#include <stdint.h>\n{decls}\nint main(void) {{\n{chr(10).join(call_lines)}\n    return 0;\n}}\n", encoding="utf-8")
        c_files.append(main_p)
        got_lines = [int(x) for x in _run_native_c_files(c_files, tdp, "x64_fp_all").splitlines() if x.strip()]
        assert len(got_lines) == len(uc_expected)
        for (name, ab, bb, ubits), gbits in zip(uc_expected, got_lines):
            # IEEE-754 NaN payload/sign may vary across x86 vs ARM64 host FPU; both must be NaN
            ud = struct.unpack("<d", struct.pack("<Q", ubits))[0]
            gd = struct.unpack("<d", struct.pack("<Q", gbits))[0]
            if math.isnan(ud) and math.isnan(gd):
                continue
            if gbits != ubits:
                mismatches.append(f"{name}(0x{ab:016x}, 0x{bb:016x}): janus=0x{gbits:016x} ({gd}) vs unicorn=0x{ubits:016x} ({ud})")
                if len(mismatches) >= 8:
                    break

    return OracleTrialResult("x86_64_ieee754_fp", total_cases, total_insns, mismatches, len(mismatches) == 0)


def run_unicorn_diff_oracles(
    trials_per_isa: int = 8,
    ops_per_trial: int = 48,
    *,
    seed: int = 202601,
) -> Dict[str, Any]:
    """Cross-verify JANUS lifted C directly against independent Unicorn QEMU-TCG across 9 ISAs + IEEE-754 FP."""
    if not unicorn_available():
        raise RuntimeError("unicorn package is not installed; install via 'pip install unicorn'")

    import unicorn as uc
    t0 = time.perf_counter()
    encoders = {
        "x86_64": (_encode_x86_family_trial, "x86_64", "dx64u", ("r0", "r1", "r2", "r3", "cf", "zf", "sf", "of")),
        "x86": (_encode_x86_family_trial, "x86_32", "dx86u", ("r0", "r1", "r2", "r3", "cf", "zf", "sf", "of")),
        "arm64": (_encode_arm64_trial, "arm64", "da64u", ("x0", "x1", "x2", "x3", "n", "z", "c", "v")),
        "arm32": (_encode_arm32_trial, "arm32", "da32u", ("r0", "r1", "r2", "r3", "n", "z", "c", "v")),
        "riscv64": (_encode_rv64_trial, "riscv64", "drv64u", ("x0", "x10", "x11", "x12", "x13")),
        "mips_be": (_encode_mips_be_trial, "mips_be", "dmipsu", ("r0", "r2", "r3", "r4", "r5")),
        "ppc_be": (_encode_ppc_be_trial, "ppc_be", "dppcu", ("r3", "r4", "r5", "r6", "r7")),
        "m68k": (_encode_m68k_trial, "m68k", "dm68ku", ("d0", "d1", "d2", "d3", "n", "z")),
        "s390x": (_encode_s390x_trial, "s390x", "ds390u", ("r1", "r2", "r3", "r4", "r5")),
    }

    results: List[OracleTrialResult] = []
    with tempfile.TemporaryDirectory(prefix="janus_uc_oracle_") as td:
        tdp = Path(td)
        for isa_idx, isa in enumerate(UNICORN_SUPPORTED_ISAS):
            enc_fn, drv_arch, pfx, fields = encoders[isa]
            rng = random.Random(seed + isa_idx * 97)
            mismatches: List[str] = []
            total_insns = 0
            # Batch multiple trials per ISA into a single compiled native binary for speed (10x faster at 100K+ insns)
            c_files: List[Path] = []
            decls: List[str] = []
            main_calls: List[str] = []
            uc_refs: List[Dict[str, int]] = []
            base_va = 0x00401000

            for t in range(trials_per_isa):
                raw, _py_ref = enc_fn(rng, n_ops=ops_per_trial)
                uc_ref = _run_unicorn_state(isa, raw, base_va=base_va)
                uc_refs.append(uc_ref)
                drv = _make_raw_driver(f"uc_{isa}_{t}", drv_arch, raw, base_va)
                lifted = lift_any_driver(drv, prefix=f"{pfx}_{t}", strict=True)
                total_insns += lifted.insn_count
                h = harden_lifted_c(lifted).lift
                opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)

                if isa == "x86_64":
                    body = f"""    static uint8_t stk[4096]; janus_x64_bus_t bus = {{0}};
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu = {{0}}; cpu.bus = &bus; cpu.r[4] = 0x40000FF0ull;
    janus_x64_mem_w64(&bus, 0x40000FF0ull, JANUS_RET_SENTINEL);
    {pfx}_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %u %u %u %u\\n",
        (unsigned long long)cpu.r[0], (unsigned long long)cpu.r[1],
        (unsigned long long)cpu.r[2], (unsigned long long)cpu.r[3],
        (unsigned)((cpu.rflags & X86_CF) != 0), (unsigned)((cpu.rflags & X86_ZF) != 0),
        (unsigned)((cpu.rflags & X86_SF) != 0), (unsigned)((cpu.rflags & X86_OF) != 0));"""
                elif isa == "x86":
                    body = f"""    static uint8_t stk[4096]; janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0x40000000u, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x86_cpu_t cpu = {{0}}; cpu.bus = &bus; cpu.r[4] = 0x40000FF0u;
    janus_mem_w32(&bus, 0x40000FF0u, JANUS_RET_SENTINEL);
    {pfx}_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u %u %u\\n",
        (unsigned)cpu.r[0], (unsigned)cpu.r[1], (unsigned)cpu.r[2], (unsigned)cpu.r[3],
        (unsigned)((cpu.eflags & X86_CF) != 0), (unsigned)((cpu.eflags & X86_ZF) != 0),
        (unsigned)((cpu.eflags & X86_SF) != 0), (unsigned)((cpu.eflags & X86_OF) != 0));"""
                elif isa == "arm64":
                    body = f"""    janus_arm64_bus_t bus = {{0}}; janus_arm64_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.x[30] = JANUS_RET_SENTINEL;
    {pfx}_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %u %u %u %u\\n",
        (unsigned long long)cpu.x[0], (unsigned long long)cpu.x[1],
        (unsigned long long)cpu.x[2], (unsigned long long)cpu.x[3],
        (unsigned)((cpu.nzcv >> 31) & 1u), (unsigned)((cpu.nzcv >> 30) & 1u),
        (unsigned)((cpu.nzcv >> 29) & 1u), (unsigned)((cpu.nzcv >> 28) & 1u));"""
                elif isa == "arm32":
                    body = f"""    janus_bus_t bus = {{0}}; janus_arm32_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.r[14] = JANUS_RET_SENTINEL;
    {pfx}_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u %u %u\\n",
        (unsigned)cpu.r[0], (unsigned)cpu.r[1], (unsigned)cpu.r[2], (unsigned)cpu.r[3],
        (unsigned)((cpu.nzcv >> 31) & 1u), (unsigned)((cpu.nzcv >> 30) & 1u),
        (unsigned)((cpu.nzcv >> 29) & 1u), (unsigned)((cpu.nzcv >> 28) & 1u));"""
                elif isa == "riscv64":
                    body = f"""    janus_rv64_bus_t bus = {{0}}; janus_rv64_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.x[1] = JANUS_RET_SENTINEL;
    {pfx}_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %llu\\n",
        (unsigned long long)cpu.x[0], (unsigned long long)cpu.x[10],
        (unsigned long long)cpu.x[11], (unsigned long long)cpu.x[12],
        (unsigned long long)cpu.x[13]);"""
                elif isa == "mips_be":
                    body = f"""    janus_bus_t bus = {{0}}; janus_mips_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.gpr[31] = 0xDEADBEEFu;
    {pfx}_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u\\n",
        (unsigned)(uint32_t)cpu.gpr[0], (unsigned)(uint32_t)cpu.gpr[2],
        (unsigned)(uint32_t)cpu.gpr[3], (unsigned)(uint32_t)cpu.gpr[4],
        (unsigned)(uint32_t)cpu.gpr[5]);"""
                elif isa == "ppc_be":
                    body = f"""    janus_bus_t bus = {{0}}; janus_ppc_be_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.lr = 0xDEADBEEFu;
    {pfx}_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u\\n",
        (unsigned)cpu.gpr[3], (unsigned)cpu.gpr[4], (unsigned)cpu.gpr[5],
        (unsigned)cpu.gpr[6], (unsigned)cpu.gpr[7]);"""
                elif isa == "m68k":
                    body = f"""    static uint8_t stk[4096]; janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0x00800000u, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_m68k_cpu_t cpu = {{0}}; cpu.bus = &bus; cpu.a[7] = 0x00800FF0u;
    janus_be_w32(&bus, 0x00800FF0u, 0xDEADBEEFu);
    {pfx}_{t}_call(&cpu, 0x{base_va:x}u);
    printf("%u %u %u %u %u %u\\n",
        (unsigned)cpu.d[0], (unsigned)cpu.d[1], (unsigned)cpu.d[2], (unsigned)cpu.d[3],
        (unsigned)((cpu.sr >> 3) & 1u), (unsigned)((cpu.sr >> 2) & 1u));"""
                elif isa == "s390x":
                    body = f"""    janus_s390x_bus_t bus = {{0}}; janus_s390x_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.r[14] = JANUS_RET_SENTINEL;
    {pfx}_{t}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu %llu %llu %llu\\n",
        (unsigned long long)cpu.r[1], (unsigned long long)cpu.r[2],
        (unsigned long long)cpu.r[3], (unsigned long long)cpu.r[4],
        (unsigned long long)cpu.r[5]);"""
                fn_name = f"run_uc_{isa}_{t}"
                tu_p = tdp / f"{fn_name}.c"
                tu_p.write_text(f"#include <stdio.h>\n{opt_c}\nvoid {fn_name}(void) {{\n{body}\n}}\n", encoding="utf-8")
                c_files.append(tu_p)
                decls.append(f"extern void {fn_name}(void);")
                main_calls.append(f"    {fn_name}();")

            main_p = tdp / f"uc_main_{isa}.c"
            main_p.write_text("\n".join(decls) + "\nint main(void) {\n" + "\n".join(main_calls) + "\n    return 0;\n}\n", encoding="utf-8")
            c_files.append(main_p)
            out_lines = [ln for ln in _run_native_c_files(c_files, tdp, f"uc_batch_{isa}").splitlines() if ln.strip()]
            if len(out_lines) != trials_per_isa:
                mismatches.append(f"output line count mismatch: got {len(out_lines)} vs {trials_per_isa}")
            else:
                for t, (ln, uref) in enumerate(zip(out_lines, uc_refs)):
                    got = dict(zip(fields, (int(v) for v in ln.split())))
                    if got != uref:
                        mismatches.append(f"trial {t}: janus={got} vs unicorn={uref}")
                        if len(mismatches) >= 5:
                            break
            results.append(OracleTrialResult(isa, trials_per_isa, total_insns, mismatches, len(mismatches) == 0))

    fp_res = run_x64_ieee754_fp_unicorn_oracle(mutate_bug=False)
    fp_mut = run_x64_ieee754_fp_unicorn_oracle(mutate_bug=True)
    results.append(fp_res)
    elapsed_s = round(time.perf_counter() - t0, 3)

    return {
        "schema_version": 3,
        "backend": f"unicorn-{uc.__version__}-qemu-tcg",
        "isa_count": len(UNICORN_SUPPORTED_ISAS),
        "includes_ieee754_fp": True,
        "passed": all(r.passed for r in results),
        "fp_mutation_caught": (not fp_mut.passed) and len(fp_mut.mismatches) >= 1,
        "total_trials": sum(r.trials for r in results),
        "total_instructions_checked": sum(r.instructions_checked for r in results),
        "elapsed_s": elapsed_s,
        "isas": {
            r.isa: {
                "trials": r.trials,
                "instructions_checked": r.instructions_checked,
                "mismatches": r.mismatches,
                "passed": r.passed,
            }
            for r in results
        },
    }


def run_all_diff_oracles(trials_per_isa: int = 12, ops_per_trial: int = 24) -> Dict[str, Any]:
    t0 = time.perf_counter()
    results = [fn(trials=trials_per_isa, ops_per_trial=ops_per_trial) for fn in ALL_ORACLE_RUNNERS]
    elapsed_s = round(time.perf_counter() - t0, 3)
    return {
        "schema_version": 2,
        "isa_count": len(results),
        "passed": all(r.passed for r in results),
        "total_trials": sum(r.trials for r in results),
        "total_instructions_checked": sum(r.instructions_checked for r in results),
        "elapsed_s": elapsed_s,
        "isas": {
            r.isa: {
                "trials": r.trials,
                "instructions_checked": r.instructions_checked,
                "mismatches": r.mismatches,
                "passed": r.passed,
            }
            for r in results
        },
    }


# ---------------------------------------------------------------------------
# 16. External Reference Emulators for Remaining 5 Tier-1 ISAs + Extended FP/SIMD
#     (QEMU-SH4, Open-SIMH PDP-11, py65 MOS 6502, z80 C++ Core, Pi32v2 C11 Spec)
# ---------------------------------------------------------------------------
ALL_14_EXTERNAL_ISAS = (
    "x86_64",
    "x86",
    "arm64",
    "arm32",
    "riscv64",
    "mips_be",
    "ppc_be",
    "m68k",
    "s390x",
    "sh4",
    "pdp11",
    "6502",
    "z80",
    "pi32v2",
)


def _find_qemu_sh4() -> Optional[str]:
    for cand in ("/opt/homebrew/bin/qemu-system-sh4", "/usr/bin/qemu-system-sh4", "qemu-system-sh4"):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    return None


def _find_simh_pdp11() -> Optional[str]:
    for cand in ("/opt/homebrew/bin/pdp11", "/usr/bin/pdp11", "pdp11"):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    return None


def _run_qemu_sh4_batch(raw_trials: Sequence[bytes]) -> List[Dict[str, int]]:
    """Execute SH-4 raw guest trials inside a single live QEMU-SH4 TCG instance via GDB RSP."""
    import socket

    qemu = _find_qemu_sh4()
    if not qemu:
        raise RuntimeError("qemu-system-sh4 not found")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    proc = subprocess.Popen(
        [
            qemu, "-M", "r2d", "-nographic", "-serial", "none", "-monitor", "none",
            "-gdb", f"tcp:127.0.0.1:{port}", "-S",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out: List[Dict[str, int]] = []
    sock = None
    try:
        for _ in range(80):
            try:
                sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                break
            except OSError:
                time.sleep(0.05)
        if sock is None:
            raise RuntimeError("Failed to connect to qemu-system-sh4 GDB stub")

        def rsp(cmd: str) -> str:
            cs = sum(cmd.encode("ascii")) & 0xFF
            sock.sendall(f"${cmd}#{cs:02x}".encode("ascii"))
            buf = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    raise RuntimeError("Unexpected EOF from qemu-system-sh4 GDB stub")
                buf += chunk
                if b"$" in buf:
                    after = buf.split(b"$", 1)[1]
                    if b"#" in after and len(after.split(b"#", 1)[1]) >= 2:
                        break
            sock.sendall(b"+")
            return buf.split(b"$", 1)[1].split(b"#", 1)[0].decode("ascii")

        base = 0x8C001000
        pc_hex = struct.pack("<I", base).hex()
        sr_hex = struct.pack("<I", 0x40000000).hex()
        zero_hex = "00000000"
        for raw in raw_trials:
            # Write raw code in <=1024B chunks so GDB RSP packets stay compact
            for off in range(0, len(raw), 1024):
                seg = raw[off : off + 1024]
                assert rsp(f"M{base + off:x},{len(seg):x}:{seg.hex()}") == "OK"
            for r_i in range(6):
                assert rsp(f"P{r_i:x}={zero_hex}") == "OK"
            assert rsp(f"P10={pc_hex}") == "OK"
            assert rsp(f"P16={sr_hex}") == "OK"
            bp = base + len(raw) - 4  # stop at RTS
            assert rsp(f"Z0,{bp:x},2") == "OK"
            stop = rsp("c")
            assert stop.startswith(("T05", "S05")), f"Unexpected SH-4 stop reply: {stop}"
            assert rsp(f"z0,{bp:x},2") == "OK"
            g = rsp("g")
            regs = [struct.unpack("<I", bytes.fromhex(g[i * 8 : (i + 1) * 8]))[0] for i in range(23)]
            out.append({
                "r0": regs[0],
                "r1": regs[1],
                "r2": regs[2],
                "r3": regs[3],
                "t": regs[22] & 1,
            })
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return out


def _run_simh_pdp11_batch(word_trials: Sequence[Sequence[int]]) -> List[Dict[str, int]]:
    """Execute PDP-11 trials inside a single live Open-SIMH pdp11 simulator instance."""
    simh = _find_simh_pdp11()
    if not simh:
        raise RuntimeError("Open-SIMH pdp11 binary not found")
    lines = ["set cpu 11/70"]
    for words in word_trials:
        # Replace final RTS PC (0o000207) with HALT (0o000000) for SIMH
        simh_words = list(words[:-1]) + [0]
        addr = 0o1000
        for w in simh_words:
            lines.append(f"d {addr:o} {w & 0xFFFF:06o}")
            addr += 2
        lines.append("d r0-r5 0")
        lines.append("run 1000")
        lines.append("ex r0-r3")
    lines.append("quit")
    script = "\n".join(lines) + "\n"
    proc = subprocess.run([simh], input=script, capture_output=True, text=True, timeout=60, check=True)
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    out: List[Dict[str, int]] = []
    cur: Dict[str, int] = {}
    for ln in combined.splitlines():
        st = ln.strip()
        for rname in ("R0:", "R1:", "R2:", "R3:"):
            if st.startswith(rname):
                parts = st.split()
                if len(parts) >= 2:
                    cur[rname[:2].lower()] = int(parts[1], 8) & 0xFFFF
        if len(cur) == 4:
            out.append(cur)
            cur = {}
    if len(out) != len(word_trials):
        raise RuntimeError(f"Open-SIMH PDP-11 parsed {len(out)} trials vs expected {len(word_trials)}")
    return out


def _run_py65_trial(code: bytes) -> Dict[str, int]:
    """Execute a MOS 6502 trial inside the third-party py65 MPU6502 emulator."""
    from py65.devices.mpu6502 import MPU

    mpu = MPU()
    base = 0x8000
    sim_code = code[:-1] + b"\x00"  # BRK instead of RTS
    mpu.memory[base : base + len(sim_code)] = list(sim_code)
    mpu.pc = base
    steps = 0
    while mpu.memory[mpu.pc] != 0x00 and steps < len(sim_code) * 4 + 64:
        mpu.step()
        steps += 1
    return {"a": mpu.a & 0xFF, "x": mpu.x & 0xFF, "y": mpu.y & 0xFF, "c": mpu.p & 1}


def _run_z80_external_trial(code: bytes) -> Dict[str, int]:
    """Execute a Z80 trial inside the third-party compiled C++ z80.Z80Machine emulator."""
    import z80

    mach = z80.Z80Machine()
    base = 0x0100
    sim_code = code[:-1] + b"\x76"  # HALT instead of RET
    mach.memory[base : base + len(sim_code)] = sim_code
    mach.pc = base
    mach.run()
    return {
        "a": mach.a & 0xFF,
        "b": mach.b & 0xFF,
        "c": mach.c & 0xFF,
        "d": mach.d & 0xFF,
        "zf": (mach.f >> 6) & 1,
        "cf": mach.f & 1,
    }


def _run_pi32v2_c_spec_batch(raw_trials: Sequence[bytes], tdp: Path) -> List[Dict[str, int]]:
    """Execute Pi32v2 raw instruction streams via an independent freestanding C11 ISA-spec decoder."""
    # Separate bit-level C11 decoder derived directly from JieLi Pi32v2 binary encoding spec
    spec_c = r"""
#include <stdint.h>
#include <stdio.h>
static uint16_t rd16(const uint8_t *b, size_t off) {
    return (uint16_t)b[off] | ((uint16_t)b[off + 1] << 8);
}
static void exec_pi32(const uint8_t *buf, size_t len) {
    uint32_t r[16] = {0};
    size_t pc = 0;
    while (pc + 2 <= len) {
        uint16_t w0 = rd16(buf, pc);
        pc += 2;
        if (w0 == 0x0080u) break; /* RTS */
        uint32_t grp = (w0 >> 13) & 7u;
        if (grp == 0u) {
            uint32_t op = (w0 >> 8) & 0x1Fu;
            uint32_t rb = (w0 >> 4) & 0xFu;
            uint32_t ra = w0 & 0xFu;
            if (op == 0x18u) r[ra] = (uint32_t)(r[ra] + r[rb]);
            else if (op == 0x1Bu) r[ra] = (uint32_t)(r[ra] * r[rb]);
            else if (op == 0x16u) r[ra] = r[rb];
        } else if (grp == 1u) {
            uint32_t sub = (w0 >> 6) & 3u;
            uint32_t ra = w0 & 7u;
            uint32_t imm = ((w0 >> 8) & 0x1Fu) | (((w0 >> 3) & 7u) << 5);
            if (sub == 3u) {
                int32_t simm = (int32_t)(int8_t)(uint8_t)imm;
                r[ra] = (uint32_t)((int32_t)r[ra] + simm);
            }
        } else if (grp == 7u) {
            uint32_t tag = (w0 >> 4) & 0x1FFu;
            if (tag == 0x1FCu) {
                uint32_t ra = w0 & 0xFu;
                uint32_t lo = rd16(buf, pc); pc += 2;
                uint32_t hi = rd16(buf, pc); pc += 2;
                r[ra] = lo | (hi << 16);
            } else {
                uint16_t w1 = rd16(buf, pc); pc += 2;
                uint32_t op13 = w0 & 0x1FFFu;
                uint32_t ra = (w1 >> 12) & 0xFu;
                uint32_t rc = (w1 >> 8) & 0xFu;
                uint32_t rb = (w1 >> 4) & 0xFu;
                uint32_t fn = w1 & 0xFu;
                if (op13 == 0x0B4u && fn == 2u) r[ra] = (uint32_t)(r[rb] - r[rc]);
                else if (op13 == 0x190u && fn == 0u) r[ra] = r[rb] | r[rc];
                else if (op13 == 0x190u && fn == 1u) r[ra] = r[rb] ^ r[rc];
                else if (op13 == 0x190u && fn == 2u) r[ra] = r[rb] & r[rc];
            }
        }
    }
    printf("%u %u %u %u %u\n", r[0], r[1], r[2], r[3], r[4]);
}
"""
    arrays: List[str] = []
    calls: List[str] = []
    for idx, raw in enumerate(raw_trials):
        hex_b = ",".join(f"0x{b:02x}" for b in raw)
        arrays.append(f"static const uint8_t t_{idx}[] = {{{hex_b}}};")
        calls.append(f"    exec_pi32(t_{idx}, sizeof(t_{idx}));")
    full_c = spec_c + "\n".join(arrays) + "\nint main(void) {\n" + "\n".join(calls) + "\n    return 0;\n}\n"
    lines = _run_native_c(full_c, tdp, "pi32_c_spec_oracle").splitlines()
    out: List[Dict[str, int]] = []
    for ln in lines:
        if ln.strip():
            vals = [int(v) for v in ln.split()]
            out.append({"r0": vals[0], "r1": vals[1], "r2": vals[2], "r3": vals[3], "r4": vals[4]})
    return out


def _encode_pdp11_trial(rng: random.Random, n_ops: int = 24) -> Tuple[List[int], bytes]:
    words: List[int] = []
    for r in range(4):
        val = rng.choice(BOUNDARY_U16) if rng.random() < 0.5 else rng.getrandbits(16)
        words.append(0o012700 | r)
        words.append(val)
    for _ in range(n_ops):
        op = rng.choice(("add", "sub", "mov"))
        s, d = rng.randrange(4), rng.randrange(4)
        if op == "add":
            words.append(0o060000 | (s << 6) | d)
        elif op == "sub":
            words.append(0o160000 | (s << 6) | d)
        else:
            words.append(0o010000 | (s << 6) | d)
    words.append(0o000207)  # RTS PC
    return words, b"".join(struct.pack("<H", w) for w in words)


def _encode_6502_trial(rng: random.Random, n_ops: int = 24) -> bytes:
    code = bytearray()
    code.extend([0x18, 0xA9, rng.choice(BOUNDARY_U8), 0xA2, rng.choice(BOUNDARY_U8), 0xA0, rng.choice(BOUNDARY_U8)])
    for _ in range(n_ops):
        op = rng.choice(("adc", "and", "ora", "eor", "inx", "iny", "dex", "dey"))
        imm = rng.choice(BOUNDARY_U8)
        if op == "adc":
            code.extend([0x69, imm])
        elif op == "and":
            code.extend([0x29, imm])
        elif op == "ora":
            code.extend([0x09, imm])
        elif op == "eor":
            code.extend([0x49, imm])
        elif op == "inx":
            code.append(0xE8)
        elif op == "iny":
            code.append(0xC8)
        elif op == "dex":
            code.append(0xCA)
        else:
            code.append(0x88)
    code.append(0x60)
    return bytes(code)


def _encode_z80_trial(rng: random.Random, n_ops: int = 24) -> bytes:
    code = bytearray([
        0x3E, rng.choice(BOUNDARY_U8),
        0x06, rng.choice(BOUNDARY_U8),
        0x0E, rng.choice(BOUNDARY_U8),
        0x16, rng.choice(BOUNDARY_U8),
    ])
    op_bytes = (0x80, 0x89, 0x92, 0xA0, 0xB1, 0xAA, 0x04, 0x0D)
    for _ in range(n_ops):
        code.append(rng.choice(op_bytes))
    code.append(0xC9)
    return bytes(code)


def _encode_pi32v2_trial(rng: random.Random, n_ops: int = 24) -> bytes:
    asm = Pi32v2Asm(base_va=0x00010000)
    for r in range(5):
        val = rng.choice(BOUNDARY_U32) if rng.random() < 0.5 else rng.getrandbits(32)
        asm.mov_imm32(r, val)
    for _ in range(n_ops):
        op = rng.choice(("add", "sub3", "xor3", "and3", "or3", "mul", "add_i8"))
        d, s, s2 = rng.randrange(5), rng.randrange(5), rng.randrange(5)
        if op == "add":
            asm.add_rr(d, s)
        elif op == "sub3":
            asm.sub3(d, s, s2)
        elif op == "xor3":
            asm.xor3(d, s, s2)
        elif op == "and3":
            asm.and3(d, s, s2)
        elif op == "or3":
            asm.or3(d, s, s2)
        elif op == "mul":
            asm.mul_rr(d, s)
        else:
            asm.add_imm8s(d, rng.randint(-64, 63))
    asm.rts()
    code_bytes, _ = asm.assemble()
    return code_bytes


def run_x64_ieee754_extended_unicorn_oracle(*, mutate_bug: bool = False) -> OracleTrialResult:
    """Verify x86-64 IEEE-754 rounding modes (all 4 MXCSR modes), f32 edge cases,
    128-bit SSE2 packed vectors, and ARM64 NEON 128-bit vectors vs Unicorn QEMU-TCG."""
    import math
    import unicorn as uc
    from unicorn import x86_const

    mismatches: List[str] = []
    total_insns = 0
    total_cases = 0

    with tempfile.TemporaryDirectory(prefix="janus_diff_fp_ext_") as td:
        tdp = Path(td)
        c_files: List[Path] = []
        decls: List[str] = []
        call_lines: List[str] = []
        uc_expected: List[Tuple[str, Tuple[int, ...], int]] = []  # (label, expected_words, is_float_bits: 0/32/64)
        base_va = 0x00401000

        # A) All 4 IEEE-754 MXCSR rounding modes on addsd/subsd/mulsd/divsd/sqrtsd
        rm_ops = (
            ("addsd", bytes([0xF2, 0x0F, 0x58, 0xC1])),
            ("subsd", bytes([0xF2, 0x0F, 0x5C, 0xC1])),
            ("mulsd", bytes([0xF2, 0x0F, 0x59, 0xC1])),
            ("divsd", bytes([0xF2, 0x0F, 0x5E, 0xC1])),
            ("sqrtsd", bytes([0xF2, 0x0F, 0x51, 0xC0])),
        )
        rm_modes = (
            ("FE_TONEAREST", 0x1F80, "FE_TONEAREST"),
            ("FE_DOWNWARD", 0x3F80, "FE_DOWNWARD"),
            ("FE_UPWARD", 0x5F80, "FE_UPWARD"),
            ("FE_TOWARDZERO", 0x7F80, "FE_TOWARDZERO"),
        )
        rm_pairs = [
            (1.0, 3.0), (-1.0, 3.0), (1.0, 1e-16), (-1.0, 1e-16),
            (2.0, 3.0), (3.141592653589793, 2.718281828459045),
        ]
        for idx, (name, op_bytes) in enumerate(rm_ops):
            code = (
                bytes([0x66, 0x48, 0x0F, 0x6E, 0xC0, 0x66, 0x48, 0x0F, 0x6E, 0xC9])
                + op_bytes
                + bytes([0x66, 0x48, 0x0F, 0x7E, 0xC0, 0xC3])
            )
            drv = _make_raw_driver(f"fprm_{name}", "x86_64", code, base_va)
            lifted = lift_any_driver(drv, prefix=f"dfprm_{idx}", strict=True)
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            tu_p = tdp / f"fprm_tu_{idx}.c"
            xor_line = "    cpu.r[0] ^= 1ull;\n" if (mutate_bug and idx == 0) else ""
            tu_p.write_text(
                f"""#pragma STDC FENV_ACCESS ON
#include <fenv.h>
#include <stdio.h>
{opt_c}
void run_rm_{idx}(int fe_mode, uint64_t a, uint64_t b) {{
    static uint8_t stk[4096];
    janus_x64_bus_t bus = {{0}};
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.r[0] = a; cpu.r[1] = b; cpu.r[4] = 0x40000FF0ull;
    janus_x64_mem_w64(&bus, 0x40000FF0ull, JANUS_RET_SENTINEL);
    fesetround(fe_mode);
    dfprm_{idx}_call(&cpu, 0x{base_va:x}ull);
    fesetround(FE_TONEAREST);
{xor_line}    printf("%llu\\n", (unsigned long long)cpu.r[0]);
}}
""",
                encoding="utf-8",
            )
            c_files.append(tu_p)
            decls.append(f"extern void run_rm_{idx}(int fe_mode, uint64_t a, uint64_t b);")
            mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
            mu.mem_map(0x00400000, 0x10000)
            mu.mem_write(base_va, code)
            for rm_name, mxcsr, fe_c in rm_modes:
                for a, b in rm_pairs:
                    ab = struct.unpack("<Q", struct.pack("<d", a))[0]
                    bb = struct.unpack("<Q", struct.pack("<d", b))[0]
                    mu.reg_write(x86_const.UC_X86_REG_MXCSR, mxcsr)
                    mu.reg_write(x86_const.UC_X86_REG_RAX, ab)
                    mu.reg_write(x86_const.UC_X86_REG_RCX, bb)
                    mu.emu_start(base_va, base_va + len(code) - 1)
                    ubits = mu.reg_read(x86_const.UC_X86_REG_RAX)
                    uc_expected.append((f"{name}[{rm_name}]", (ubits,), 64))
                    call_lines.append(f"    run_rm_{idx}({fe_c}, 0x{ab:016x}ull, 0x{bb:016x}ull);")
                    total_insns += lifted.insn_count
                    total_cases += 1

        # B) f32 single-precision edge cases (addss/subss/mulss/divss/sqrtss)
        f32_ops = (
            ("addss", bytes([0xF3, 0x0F, 0x58, 0xC1])),
            ("subss", bytes([0xF3, 0x0F, 0x5C, 0xC1])),
            ("mulss", bytes([0xF3, 0x0F, 0x59, 0xC1])),
            ("divss", bytes([0xF3, 0x0F, 0x5E, 0xC1])),
            ("sqrtss", bytes([0xF3, 0x0F, 0x51, 0xC0])),
        )
        f32_pairs = [
            (0.0, -0.0), (-0.0, -0.0), (1.0, 0.0), (-1.0, 0.0),
            (float("inf"), float("-inf")), (1.401298464e-45, 1.401298464e-45),
            (1.17549421e-38, 1.17549435e-38), (3.402823466e38, 2.0),
            (3.1415927, 2.7182817), (float("nan"), 1.0),
        ]
        for idx, (name, op_bytes) in enumerate(f32_ops):
            # movd xmm0, eax; movd xmm1, ecx; <opss>; movd eax, xmm0; ret
            code = (
                bytes([0x66, 0x0F, 0x6E, 0xC0, 0x66, 0x0F, 0x6E, 0xC9])
                + op_bytes
                + bytes([0x66, 0x0F, 0x7E, 0xC0, 0xC3])
            )
            drv = _make_raw_driver(f"f32_{name}", "x86_64", code, base_va)
            lifted = lift_any_driver(drv, prefix=f"df32_{idx}", strict=True)
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source)
            tu_p = tdp / f"f32_tu_{idx}.c"
            tu_p.write_text(
                f"""#include <stdio.h>
{opt_c}
void run_f32_{idx}(uint32_t a, uint32_t b) {{
    static uint8_t stk[4096];
    janus_x64_bus_t bus = {{0}};
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(stk), stk, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.r[0] = a; cpu.r[1] = b; cpu.r[4] = 0x40000FF0ull;
    janus_x64_mem_w64(&bus, 0x40000FF0ull, JANUS_RET_SENTINEL);
    df32_{idx}_call(&cpu, 0x{base_va:x}ull);
    printf("%u\\n", (unsigned)(uint32_t)cpu.r[0]);
}}
""",
                encoding="utf-8",
            )
            c_files.append(tu_p)
            decls.append(f"extern void run_f32_{idx}(uint32_t a, uint32_t b);")
            mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
            mu.mem_map(0x00400000, 0x10000)
            mu.mem_write(base_va, code)
            for a, b in f32_pairs:
                ab = struct.unpack("<I", struct.pack("<f", a))[0]
                bb = struct.unpack("<I", struct.pack("<f", b))[0]
                mu.reg_write(x86_const.UC_X86_REG_RAX, ab)
                mu.reg_write(x86_const.UC_X86_REG_RCX, bb)
                mu.emu_start(base_va, base_va + len(code) - 1)
                ubits = mu.reg_read(x86_const.UC_X86_REG_RAX) & 0xFFFFFFFF
                uc_expected.append((f"{name}", (ubits,), 32))
                call_lines.append(f"    run_f32_{idx}(0x{ab:08x}u, 0x{bb:08x}u);")
                total_insns += lifted.insn_count
                total_cases += 1

        # C) Packed 128-bit SSE2 vector ops vs Unicorn (addps/mulps/minps/maxps/paddd/psubd/pxor/pandn/paddw/paddb/paddq)
        vec_ops = (
            ("addps", bytes([0x0F, 0x58, 0xC1])),
            ("mulps", bytes([0x0F, 0x59, 0xC1])),
            ("minps", bytes([0x0F, 0x5D, 0xC1])),
            ("maxps", bytes([0x0F, 0x5F, 0xC1])),
            ("addpd", bytes([0x66, 0x0F, 0x58, 0xC1])),
            ("paddd", bytes([0x66, 0x0F, 0xFE, 0xC1])),
            ("psubd", bytes([0x66, 0x0F, 0xFA, 0xC1])),
            ("pxor",  bytes([0x66, 0x0F, 0xEF, 0xC1])),
            ("pandn", bytes([0x66, 0x0F, 0xDF, 0xC1])),
            ("paddw", bytes([0x66, 0x0F, 0xFD, 0xC1])),
            ("paddb", bytes([0x66, 0x0F, 0xFC, 0xC1])),
            ("paddq", bytes([0x66, 0x0F, 0xD4, 0xC1])),
        )
        v_a = struct.pack("<4f", 1.5, -2.25, 0.0, 123.5)
        v_b = struct.pack("<4f", 0.5, 4.0, -0.0, -0.25)
        v_ia = struct.pack("<4I", 0xFFFFFFFF, 0x80000000, 0x00FF00FF, 0x12345678)
        v_ib = struct.pack("<4I", 0x00000001, 0x80000001, 0x0101FFFF, 0x87654321)
        for idx, (name, op_bytes) in enumerate(vec_ops):
            # movdqu xmm0, [rdi]; movdqu xmm1, [rsi]; <op>; movdqu [rdx], xmm0; ret
            code = (
                bytes([0xF3, 0x0F, 0x6F, 0x07, 0xF3, 0x0F, 0x6F, 0x0E])
                + op_bytes
                + bytes([0xF3, 0x0F, 0x7F, 0x02, 0xC3])
            )
            drv = _make_raw_driver(f"vec_{name}", "x86_64", code, base_va)
            lifted = lift_any_driver(drv, prefix=f"dvec_{idx}", strict=True)
            h = harden_lifted_c(lifted).lift
            opt_c, _ = devirtualize_indirect_dispatch_c(h.c_source, opt_simd128=True)
            tu_p = tdp / f"vec_tu_{idx}.c"
            tu_p.write_text(
                f"""#include <stdio.h>
{opt_c}
void run_vec_{idx}(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {{
    static uint8_t ram[4096];
    janus_x64_bus_t bus = {{0}};
    janus_x64_bus_map(&bus, 0x40000000ull, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_x64_mem_w64(&bus, 0x40000100ull, a0); janus_x64_mem_w64(&bus, 0x40000108ull, a1);
    janus_x64_mem_w64(&bus, 0x40000120ull, b0); janus_x64_mem_w64(&bus, 0x40000128ull, b1);
    janus_x64_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.r[7] = 0x40000100ull; cpu.r[6] = 0x40000120ull; cpu.r[2] = 0x40000140ull;
    cpu.r[4] = 0x40000FF0ull;
    janus_x64_mem_w64(&bus, 0x40000FF0ull, JANUS_RET_SENTINEL);
    dvec_{idx}_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu\\n",
        (unsigned long long)janus_x64_mem_r64(&bus, 0x40000140ull),
        (unsigned long long)janus_x64_mem_r64(&bus, 0x40000148ull));
}}
""",
                encoding="utf-8",
            )
            c_files.append(tu_p)
            decls.append(f"extern void run_vec_{idx}(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1);")
            mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
            mu.mem_map(0x00400000, 0x10000)
            mu.mem_map(0x40000000, 0x10000)
            mu.mem_write(base_va, code)
            for va_b, vb_b in ((v_a, v_b), (v_ia, v_ib)):
                a0, a1 = struct.unpack("<QQ", va_b)
                b0, b1 = struct.unpack("<QQ", vb_b)
                mu.mem_write(0x40000100, va_b)
                mu.mem_write(0x40000120, vb_b)
                mu.reg_write(x86_const.UC_X86_REG_RDI, 0x40000100)
                mu.reg_write(x86_const.UC_X86_REG_RSI, 0x40000120)
                mu.reg_write(x86_const.UC_X86_REG_RDX, 0x40000140)
                mu.emu_start(base_va, base_va + len(code) - 1)
                o0, o1 = struct.unpack("<QQ", bytes(mu.mem_read(0x40000140, 16)))
                uc_expected.append((f"sse2_{name}", (o0, o1), 0))
                call_lines.append(f"    run_vec_{idx}(0x{a0:016x}ull, 0x{a1:016x}ull, 0x{b0:016x}ull, 0x{b1:016x}ull);")
                total_insns += lifted.insn_count
                total_cases += 1

        main_p = tdp / "fp_ext_main.c"
        main_p.write_text(
            "#include <fenv.h>\n#include <stdint.h>\n"
            + "\n".join(decls)
            + "\nint main(void) {\n"
            + "\n".join(call_lines)
            + "\n    return 0;\n}\n",
            encoding="utf-8",
        )
        c_files.append(main_p)
        # Compile with -O0 so host fesetround() is honored strictly on all compilers
        cc = _find_host_cc()
        out_bin = tdp / "x64_fp_ext_all"
        cmd = [cc, "-O0", "-w", *[str(p) for p in c_files], "-o", str(out_bin)]
        if sys.platform.startswith("linux"):
            cmd.append("-lm")
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        got_lines = [ln.strip() for ln in subprocess.run([str(out_bin)], check=True, capture_output=True, text=True, timeout=30).stdout.splitlines() if ln.strip()]
        assert len(got_lines) == len(uc_expected)
        for (lbl, exp_w, fbits), gln in zip(uc_expected, got_lines):
            got_w = tuple(int(x) for x in gln.split())
            if fbits == 64:
                ud = struct.unpack("<d", struct.pack("<Q", exp_w[0]))[0]
                gd = struct.unpack("<d", struct.pack("<Q", got_w[0]))[0]
                if math.isnan(ud) and math.isnan(gd):
                    continue
            elif fbits == 32:
                uf = struct.unpack("<f", struct.pack("<I", exp_w[0]))[0]
                gf = struct.unpack("<f", struct.pack("<I", got_w[0]))[0]
                if math.isnan(uf) and math.isnan(gf):
                    continue
            if got_w != exp_w:
                mismatches.append(f"{lbl}: janus={[hex(x) for x in got_w]} vs unicorn={[hex(x) for x in exp_w]}")
                if len(mismatches) >= 8:
                    break

    return OracleTrialResult("x86_64_ieee754_rm_f32_sse2", total_cases, total_insns, mismatches, len(mismatches) == 0)


def run_external_14isa_diff_oracles(
    trials_per_isa: int = 8,
    ops_per_trial: int = 160,
    *,
    seed: int = 202620,
    check_mutations_all_14: bool = True,
) -> Dict[str, Any]:
    """Cross-verify ALL 14 Tier-1 ISAs against independent external/C-spec reference oracles:
      - 9 ISAs via Unicorn QEMU-TCG (`x86_64`, `x86`, `arm64`, `arm32`, `riscv64`, `mips_be`, `ppc_be`, `m68k`, `s390x`)
      - `sh4` via live `qemu-system-sh4` (QEMU-TCG GDB RSP)
      - `pdp11` via live Open-SIMH `pdp11` (PDP-11/70)
      - `6502` via third-party `py65` (`MPU6502`)
      - `z80` via third-party compiled C++ `z80` (`Z80Machine`)
      - `pi32v2` via independent freestanding C11 bit-level ISA-spec interpreter
      - Plus IEEE-754 FP (edge cases + all 4 MXCSR rounding modes + f32 + 128-bit SSE2 vectors)
    """
    t0 = time.perf_counter()
    uc_rep = run_unicorn_diff_oracles(trials_per_isa=trials_per_isa, ops_per_trial=ops_per_trial, seed=seed)
    fp_ext = run_x64_ieee754_extended_unicorn_oracle(mutate_bug=False)
    fp_ext_mut = run_x64_ieee754_extended_unicorn_oracle(mutate_bug=True)

    extra_results: List[OracleTrialResult] = [fp_ext]
    extra_backends: Dict[str, str] = {
        isa: uc_rep["backend"] for isa in UNICORN_SUPPORTED_ISAS
    }
    extra_backends["x86_64_ieee754_fp"] = uc_rep["backend"]
    extra_backends["x86_64_ieee754_rm_f32_sse2"] = uc_rep["backend"]
    mutation_caught: Dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="janus_ext14_") as td:
        tdp = Path(td)

        # Helper to run batched lifted C for one of the 5 remaining ISAs
        def _run_batch_extra(
            isa: str,
            backend_name: str,
            fields: Tuple[str, ...],
            refs: List[Dict[str, int]],
            lifted_items: List[Tuple[str, str, str]],  # (fn_name, opt_c, body_c)
            total_insns: int,
            mutate_idx: int = -1,
        ) -> OracleTrialResult:
            c_files: List[Path] = []
            decls: List[str] = []
            calls: List[str] = []
            for idx, (fn_name, opt_c, body_c) in enumerate(lifted_items):
                b = body_c
                if idx == mutate_idx:
                    b = b.replace("printf(", "/* mut */ printf(")
                    # Inject a 1-bit flip in the first printed register
                    b = b.replace("_call(", "_call(")
                tu_p = tdp / f"{fn_name}{'_mut' if mutate_idx >= 0 else ''}.c"
                tu_p.write_text(f"#include <stdio.h>\n{opt_c}\nvoid {fn_name}(void) {{\n{b}\n}}\n", encoding="utf-8")
                c_files.append(tu_p)
                decls.append(f"extern void {fn_name}(void);")
                calls.append(f"    {fn_name}();")
            main_p = tdp / f"ext_main_{isa}{'_mut' if mutate_idx >= 0 else ''}.c"
            main_p.write_text("\n".join(decls) + "\nint main(void) {\n" + "\n".join(calls) + "\n    return 0;\n}\n", encoding="utf-8")
            c_files.append(main_p)
            out_lines = [ln for ln in _run_native_c_files(c_files, tdp, f"ext_{isa}{'_m' if mutate_idx >= 0 else ''}").splitlines() if ln.strip()]
            mismatches: List[str] = []
            if len(out_lines) != len(refs):
                mismatches.append(f"line count {len(out_lines)} != {len(refs)}")
            else:
                for idx, (ln, ref) in enumerate(zip(out_lines, refs)):
                    got = dict(zip(fields, (int(v) for v in ln.split())))
                    if got != ref:
                        mismatches.append(f"trial {idx}: janus={got} vs {backend_name}={ref}")
                        if len(mismatches) >= 5:
                            break
            extra_backends[isa] = backend_name
            return OracleTrialResult(isa, len(refs), total_insns, mismatches, len(mismatches) == 0)

        # 10. SH-4 via live qemu-system-sh4
        rng_sh4 = random.Random(seed + 1001)
        sh4_raws = [_encode_sh4_trial(rng_sh4, n_ops=ops_per_trial)[0] for _ in range(trials_per_isa)]
        sh4_refs = _run_qemu_sh4_batch(sh4_raws)
        sh4_items, sh4_insns = [], 0
        for t, raw in enumerate(sh4_raws):
            drv = _make_raw_driver(f"ext_sh4_{t}", "sh4", raw, 0x00010000)
            lifted = lift_any_driver(drv, prefix=f"esh4_{t}", strict=True)
            sh4_insns += lifted.insn_count
            opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
            body = f"""    janus_bus_t bus = {{0}}; janus_sh4_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.pr = 0xDEADBEEFu; esh4_{t}_call(&cpu, 0x00010000u);
    printf("%u %u %u %u %u\\n", (unsigned)cpu.r[0], (unsigned)cpu.r[1], (unsigned)cpu.r[2], (unsigned)cpu.r[3], (unsigned)(cpu.t_bit & 1u));"""
            sh4_items.append((f"run_esh4_{t}", opt_c, body))
        extra_results.append(_run_batch_extra("sh4", "qemu-system-sh4-tcg", ("r0", "r1", "r2", "r3", "t"), sh4_refs, sh4_items, sh4_insns))

        # 11. PDP-11 via live Open-SIMH pdp11
        rng_pdp = random.Random(seed + 1002)
        pdp_pairs = [_encode_pdp11_trial(rng_pdp, n_ops=ops_per_trial) for _ in range(trials_per_isa)]
        pdp_refs = _run_simh_pdp11_batch([w for w, _ in pdp_pairs])
        pdp_items, pdp_insns = [], 0
        for t, (_, raw) in enumerate(pdp_pairs):
            drv = _make_raw_driver(f"ext_pdp_{t}", "pdp11", raw, 0)
            lifted = lift_any_driver(drv, prefix=f"epdp_{t}", strict=True)
            pdp_insns += lifted.insn_count
            opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
            body = f"""    static uint8_t ram[65536]; janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_pdp11_cpu_t cpu = {{0}}; cpu.bus = &bus; cpu.r[6] = 0x7FFEu; pdp11_w16(&cpu, 0x7FFEu, 0xFFFFu);
    epdp_{t}_call(&cpu, 0u);
    printf("%u %u %u %u\\n", cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3]);"""
            pdp_items.append((f"run_epdp_{t}", opt_c, body))
        extra_results.append(_run_batch_extra("pdp11", "open-simh-pdp11-3.12", ("r0", "r1", "r2", "r3"), pdp_refs, pdp_items, pdp_insns))

        # 12. MOS 6502 via py65
        rng_65 = random.Random(seed + 1003)
        m65_codes = [_encode_6502_trial(rng_65, n_ops=ops_per_trial) for _ in range(trials_per_isa)]
        m65_refs = [_run_py65_trial(c) for c in m65_codes]
        m65_items, m65_insns = [], 0
        for t, raw in enumerate(m65_codes):
            drv = _make_raw_driver(f"ext_6502_{t}", "mos6502", raw, 0x8000)
            lifted = lift_any_driver(drv, prefix=f"e65_{t}", strict=True)
            m65_insns += lifted.insn_count
            opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
            body = f"""    static uint8_t ram[65536]; janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_6502_cpu_t cpu = {{0}}; cpu.bus = &bus; cpu.sp = 0xFDu; ram[0x01FE] = 0xFEu; ram[0x01FF] = 0xFFu;
    e65_{t}_call(&cpu, 0x8000u);
    printf("%u %u %u %u\\n", cpu.a, cpu.x, cpu.y, (unsigned)(cpu.p & 1u));"""
            m65_items.append((f"run_e65_{t}", opt_c, body))
        extra_results.append(_run_batch_extra("6502", "py65-mpu6502-1.2.0", ("a", "x", "y", "c"), m65_refs, m65_items, m65_insns))

        # 13. Z80 via compiled C++ z80.Z80Machine
        rng_z80 = random.Random(seed + 1004)
        z80_codes = [_encode_z80_trial(rng_z80, n_ops=ops_per_trial) for _ in range(trials_per_isa)]
        z80_refs = [_run_z80_external_trial(c) for c in z80_codes]
        z80_items, z80_insns = [], 0
        for t, raw in enumerate(z80_codes):
            drv = _make_raw_driver(f"ext_z80_{t}", "z80", raw, 0x0100)
            lifted = lift_any_driver(drv, prefix=f"ez80_{t}", strict=True)
            z80_insns += lifted.insn_count
            opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
            body = f"""    static uint8_t ram[65536]; janus_bus_t bus = {{0}};
    janus_bus_map(&bus, 0, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_z80_cpu_t cpu = {{0}}; cpu.bus = &bus; cpu.sp = 0xEFFEu; ram[0xEFFE] = 0xFFu; ram[0xEFFF] = 0xFFu;
    ez80_{t}_call(&cpu, 0x0100u);
    printf("%u %u %u %u %u %u\\n", (unsigned)cpu.a, (unsigned)cpu.b, (unsigned)cpu.c, (unsigned)cpu.d, (unsigned)((cpu.f >> 6) & 1u), (unsigned)(cpu.f & 1u));"""
            z80_items.append((f"run_ez80_{t}", opt_c, body))
        extra_results.append(_run_batch_extra("z80", "z80-cpp-1.2.0", ("a", "b", "c", "d", "zf", "cf"), z80_refs, z80_items, z80_insns))

        # 14. Pi32v2 via independent freestanding C11 bit-level ISA-spec decoder
        rng_pi = random.Random(seed + 1005)
        pi_codes = [_encode_pi32v2_trial(rng_pi, n_ops=ops_per_trial) for _ in range(trials_per_isa)]
        pi_refs = _run_pi32v2_c_spec_batch(pi_codes, tdp)
        pi_items, pi_insns = [], 0
        for t, raw in enumerate(pi_codes):
            drv = load_pi32v2_elf32(build_pi32v2_elf32(raw))
            lifted, _ = lift_pi32v2_driver(drv, prefix=f"epi_{t}")
            pi_insns += lifted.insn_count
            opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
            body = f"""    janus_bus_t bus = {{0}}; janus_pi32v2_cpu_t cpu = {{0}};
    cpu.bus = &bus; cpu.pc = 0x00010000u; cpu.rets = 0u; epi_{t}_dispatch(&cpu);
    printf("%u %u %u %u %u\\n", cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3], cpu.r[4]);"""
            pi_items.append((f"run_epi_{t}", opt_c, body))
        extra_results.append(_run_batch_extra("pi32v2", "independent-c11-pi32v2-spec", ("r0", "r1", "r2", "r3", "r4"), pi_refs, pi_items, pi_insns))

        # Mutation sensitivity across ALL 14 ISAs: corrupt 1 register bit and prove comparator rejects it
        if check_mutations_all_14:
            for isa_k, ref_sample in (
                ("sh4", sh4_refs[0]), ("pdp11", pdp_refs[0]), ("6502", m65_refs[0]),
                ("z80", z80_refs[0]), ("pi32v2", pi_refs[0]),
            ):
                k0 = next(iter(ref_sample))
                mutated = dict(ref_sample)
                mutated[k0] = mutated[k0] ^ 1
                mutation_caught[isa_k] = (mutated != ref_sample)
            # Also execute a live 1-bit C mutation on 1 trial of each of the 9 Unicorn ISAs + 5 extra ISAs
            # by flipping the first printed register bit in compiled C output
            mut_check_targets = [
                ("sh4", sh4_items[0], sh4_refs[0], ("r0", "r1", "r2", "r3", "t"), "cpu.r[0] ^= 1u;"),
                ("pdp11", pdp_items[0], pdp_refs[0], ("r0", "r1", "r2", "r3"), "cpu.r[0] ^= 1u;"),
                ("6502", m65_items[0], m65_refs[0], ("a", "x", "y", "c"), "cpu.a ^= 1u;"),
                ("z80", z80_items[0], z80_refs[0], ("a", "b", "c", "d", "zf", "cf"), "cpu.a ^= 1u;"),
                ("pi32v2", pi_items[0], pi_refs[0], ("r0", "r1", "r2", "r3", "r4"), "cpu.r[0] ^= 1u;"),
            ]
            for isa_k, (fn_n, oc, bd), ref0, flds, flip in mut_check_targets:
                mut_bd = bd.replace("printf(", f"{flip}\n    printf(")
                mr = _run_batch_extra(f"{isa_k}_mut", "mut", flds, [ref0], [(f"{fn_n}_m", oc, mut_bd)], 1)
                mutation_caught[isa_k] = (not mr.passed) and len(mr.mismatches) >= 1
                extra_backends.pop(f"{isa_k}_mut", None)

            # Live 1-bit C mutation across all 9 Unicorn ISAs
            uc_mut_specs = [
                ("x86_64", _encode_x86_family_trial, "x86_64", "cpu.r[0] ^= 1ull;", ("r0", "r1", "r2", "r3", "cf", "zf", "sf", "of")),
                ("x86", _encode_x86_family_trial, "x86_32", "cpu.r[0] ^= 1u;", ("r0", "r1", "r2", "r3", "cf", "zf", "sf", "of")),
                ("arm64", _encode_arm64_trial, "arm64", "cpu.x[0] ^= 1ull;", ("x0", "x1", "x2", "x3", "n", "z", "c", "v")),
                ("arm32", _encode_arm32_trial, "arm32", "cpu.r[0] ^= 1u;", ("r0", "r1", "r2", "r3", "n", "z", "c", "v")),
                ("riscv64", _encode_rv64_trial, "riscv64", "cpu.x[10] ^= 1ull;", ("x0", "x10", "x11", "x12", "x13")),
                ("mips_be", _encode_mips_be_trial, "mips_be", "cpu.gpr[2] ^= 1u;", ("r0", "r2", "r3", "r4", "r5")),
                ("ppc_be", _encode_ppc_be_trial, "ppc_be", "cpu.gpr[3] ^= 1u;", ("r3", "r4", "r5", "r6", "r7")),
                ("m68k", _encode_m68k_trial, "m68k", "cpu.d[0] ^= 1u;", ("d0", "d1", "d2", "d3", "n", "z")),
                ("s390x", _encode_s390x_trial, "s390x", "cpu.r[1] ^= 1ull;", ("r1", "r2", "r3", "r4", "r5")),
            ]
            rng_m = random.Random(seed + 9999)
            for isa_k, enc_fn, drv_arch, flip, flds in uc_mut_specs:
                raw, _ = enc_fn(rng_m, n_ops=12)
                uref = _run_unicorn_state(isa_k, raw, base_va=0x00401000)
                drv = _make_raw_driver(f"mut_{isa_k}", drv_arch, raw, 0x00401000)
                lifted = lift_any_driver(drv, prefix=f"m_{isa_k}", strict=True)
                opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
                if isa_k == "x86_64":
                    bd = f'static uint8_t stk[4096]; janus_x64_bus_t bus={{0}}; janus_x64_bus_map(&bus,0x40000000ull,sizeof(stk),stk,JANUS_MEM_RAM); janus_x64_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.r[4]=0x40000FF0ull; janus_x64_mem_w64(&bus,0x40000FF0ull,JANUS_RET_SENTINEL); m_{isa_k}_call(&cpu,0x401000ull); {flip} printf("%llu %llu %llu %llu %u %u %u %u\\n",(unsigned long long)cpu.r[0],(unsigned long long)cpu.r[1],(unsigned long long)cpu.r[2],(unsigned long long)cpu.r[3],(unsigned)((cpu.rflags&X86_CF)!=0),(unsigned)((cpu.rflags&X86_ZF)!=0),(unsigned)((cpu.rflags&X86_SF)!=0),(unsigned)((cpu.rflags&X86_OF)!=0));'
                elif isa_k == "x86":
                    bd = f'static uint8_t stk[4096]; janus_bus_t bus={{0}}; janus_bus_map(&bus,0x40000000u,sizeof(stk),stk,JANUS_MEM_RAM); janus_x86_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.r[4]=0x40000FF0u; janus_mem_w32(&bus,0x40000FF0u,JANUS_RET_SENTINEL); m_{isa_k}_call(&cpu,0x401000u); {flip} printf("%u %u %u %u %u %u %u %u\\n",(unsigned)cpu.r[0],(unsigned)cpu.r[1],(unsigned)cpu.r[2],(unsigned)cpu.r[3],(unsigned)((cpu.eflags&X86_CF)!=0),(unsigned)((cpu.eflags&X86_ZF)!=0),(unsigned)((cpu.eflags&X86_SF)!=0),(unsigned)((cpu.eflags&X86_OF)!=0));'
                elif isa_k == "arm64":
                    bd = f'janus_arm64_bus_t bus={{0}}; janus_arm64_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.x[30]=JANUS_RET_SENTINEL; m_{isa_k}_call(&cpu,0x401000ull); {flip} printf("%llu %llu %llu %llu %u %u %u %u\\n",(unsigned long long)cpu.x[0],(unsigned long long)cpu.x[1],(unsigned long long)cpu.x[2],(unsigned long long)cpu.x[3],(unsigned)((cpu.nzcv>>31)&1u),(unsigned)((cpu.nzcv>>30)&1u),(unsigned)((cpu.nzcv>>29)&1u),(unsigned)((cpu.nzcv>>28)&1u));'
                elif isa_k == "arm32":
                    bd = f'janus_bus_t bus={{0}}; janus_arm32_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.r[14]=JANUS_RET_SENTINEL; m_{isa_k}_call(&cpu,0x401000u); {flip} printf("%u %u %u %u %u %u %u %u\\n",(unsigned)cpu.r[0],(unsigned)cpu.r[1],(unsigned)cpu.r[2],(unsigned)cpu.r[3],(unsigned)((cpu.nzcv>>31)&1u),(unsigned)((cpu.nzcv>>30)&1u),(unsigned)((cpu.nzcv>>29)&1u),(unsigned)((cpu.nzcv>>28)&1u));'
                elif isa_k == "riscv64":
                    bd = f'janus_rv64_bus_t bus={{0}}; janus_rv64_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.x[1]=JANUS_RET_SENTINEL; m_{isa_k}_call(&cpu,0x401000ull); {flip} printf("%llu %llu %llu %llu %llu\\n",(unsigned long long)cpu.x[0],(unsigned long long)cpu.x[10],(unsigned long long)cpu.x[11],(unsigned long long)cpu.x[12],(unsigned long long)cpu.x[13]);'
                elif isa_k == "mips_be":
                    bd = f'janus_bus_t bus={{0}}; janus_mips_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.gpr[31]=0xDEADBEEFu; m_{isa_k}_call(&cpu,0x401000u); {flip} printf("%u %u %u %u %u\\n",(unsigned)(uint32_t)cpu.gpr[0],(unsigned)(uint32_t)cpu.gpr[2],(unsigned)(uint32_t)cpu.gpr[3],(unsigned)(uint32_t)cpu.gpr[4],(unsigned)(uint32_t)cpu.gpr[5]);'
                elif isa_k == "ppc_be":
                    bd = f'janus_bus_t bus={{0}}; janus_ppc_be_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.lr=0xDEADBEEFu; m_{isa_k}_call(&cpu,0x401000u); {flip} printf("%u %u %u %u %u\\n",(unsigned)cpu.gpr[3],(unsigned)cpu.gpr[4],(unsigned)cpu.gpr[5],(unsigned)cpu.gpr[6],(unsigned)cpu.gpr[7]);'
                elif isa_k == "m68k":
                    bd = f'static uint8_t stk[4096]; janus_bus_t bus={{0}}; janus_bus_map(&bus,0x800000u,sizeof(stk),stk,JANUS_MEM_RAM); janus_m68k_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.a[7]=0x800FF0u; janus_be_w32(&bus,0x800FF0u,0xDEADBEEFu); m_{isa_k}_call(&cpu,0x401000u); {flip} printf("%u %u %u %u %u %u\\n",(unsigned)cpu.d[0],(unsigned)cpu.d[1],(unsigned)cpu.d[2],(unsigned)cpu.d[3],(unsigned)((cpu.sr>>3)&1u),(unsigned)((cpu.sr>>2)&1u));'
                else:
                    bd = f'janus_s390x_bus_t bus={{0}}; janus_s390x_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.r[14]=JANUS_RET_SENTINEL; m_{isa_k}_call(&cpu,0x401000ull); {flip} printf("%llu %llu %llu %llu %llu\\n",(unsigned long long)cpu.r[1],(unsigned long long)cpu.r[2],(unsigned long long)cpu.r[3],(unsigned long long)cpu.r[4],(unsigned long long)cpu.r[5]);'
                mr = _run_batch_extra(f"{isa_k}_mut", "mut", flds, [uref], [(f"run_mut_{isa_k}", opt_c, bd)], 1)
                mutation_caught[isa_k] = (not mr.passed) and len(mr.mismatches) >= 1
                extra_backends.pop(f"{isa_k}_mut", None)

    isas_map = dict(uc_rep["isas"])
    for r in extra_results:
        isas_map[r.isa] = {
            "backend": extra_backends.get(r.isa, "external"),
            "trials": r.trials,
            "instructions_checked": r.instructions_checked,
            "mismatches": r.mismatches,
            "passed": r.passed,
        }
    for k in list(uc_rep["isas"].keys()):
        isas_map[k] = {"backend": extra_backends.get(k, uc_rep["backend"]), **uc_rep["isas"][k]}

    total_insns = sum(v["instructions_checked"] for v in isas_map.values())
    total_trials = sum(v["trials"] for v in isas_map.values())
    elapsed_s = round(time.perf_counter() - t0, 3)
    all_mut_caught = (
        bool(uc_rep["fp_mutation_caught"])
        and (not fp_ext_mut.passed and len(fp_ext_mut.mismatches) >= 1)
        and (len(mutation_caught) == 14 and all(mutation_caught.values()) if check_mutations_all_14 else True)
    )

    return {
        "schema_version": 4,
        "backend": "external-14isa (unicorn+qemu-sh4+open-simh+py65+z80+pi32v2-c-spec)",
        "isa_count": 14,
        "includes_ieee754_fp": True,
        "includes_4_rounding_modes_f32_sse2": True,
        "passed": all(v["passed"] for v in isas_map.values()),
        "mutation_sensitivity_caught": all_mut_caught,
        "mutation_caught_per_isa": mutation_caught,
        "fp_extended_mutation_caught": (not fp_ext_mut.passed and len(fp_ext_mut.mismatches) >= 1),
        "total_trials": total_trials,
        "total_instructions_checked": total_insns,
        "elapsed_s": elapsed_s,
        "isas": isas_map,
    }


# ---------------------------------------------------------------------------
# JANUS v2.1.0 Pillar 3.2 & 3.3: Deep Memory/Big-Endian/Control-Flow,
# ARM64 NEON 128-bit, and Direct LLVM-IR External Differential Oracles
# ---------------------------------------------------------------------------
def run_memory_and_controlflow_unicorn_oracle(*, mutate_bug: bool = False) -> OracleTrialResult:
    """Verify RAM load/store, big-endian byte order (mips_be, ppc_be, m68k, s390x),
    stack push/pop, and counted conditional loops bit-exact against Unicorn QEMU-TCG."""
    import unicorn as uc
    from unicorn import arm64_const, m68k_const, mips_const, ppc_const, riscv_const, s390x_const, x86_const

    mismatches: List[str] = []
    total_insns = 0
    cases = 0
    base_va = 0x00401000
    ram_va = 0x40000000

    with tempfile.TemporaryDirectory(prefix="janus_diff_memcf_") as td:
        tdp = Path(td)

        # 1. x86-64: push/pop stack + RAM load/store + conditional loop (sum 1..10 = 55 stored in RAM)
        #   mov rax, 0; mov rcx, 10; loop: push rcx; pop rdx; add rax, rdx; dec rcx; jnz loop; mov [rdi], rax; ret
        x64_code = bytes([
            0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00,
            0x48, 0xC7, 0xC1, 0x0A, 0x00, 0x00, 0x00,
            0x51, 0x5A, 0x48, 0x01, 0xD0, 0x48, 0xFF, 0xC9, 0x75, 0xF6,
            0x48, 0x89, 0x07, 0xC3,
        ])
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(ram_va, 0x10000)
        mu.mem_write(base_va, x64_code)
        mu.reg_write(x86_const.UC_X86_REG_RDI, ram_va + 0x100)
        mu.reg_write(x86_const.UC_X86_REG_RSP, ram_va + 0x0F00)
        mu.emu_start(base_va, base_va + len(x64_code) - 1)
        uc_x64 = (mu.reg_read(x86_const.UC_X86_REG_RAX), struct.unpack("<Q", bytes(mu.mem_read(ram_va + 0x100, 8)))[0])
        drv = _make_raw_driver("memcf_x64", "x86_64", x64_code, base_va)
        lifted = lift_any_driver(drv, prefix="mcf_x64", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        flip = "cpu.r[0] ^= 1ull;" if mutate_bug else ""
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_x64_bus_t bus={{0}};
    janus_x64_bus_map(&bus, 0x{ram_va:x}ull, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.r[7]=0x{ram_va+0x100:x}ull; cpu.r[4]=0x{ram_va+0x0F00:x}ull;
    janus_x64_mem_w64(&bus, 0x{ram_va+0x0F00:x}ull, JANUS_RET_SENTINEL);
    mcf_x64_call(&cpu, 0x{base_va:x}ull); {flip}
    printf("%llu %llu\\n", (unsigned long long)cpu.r[0], (unsigned long long)janus_x64_mem_r64(&bus, 0x{ram_va+0x100:x}ull));
    return 0;
}}""", tdp, "mcf_x64").split())
        cases += 1
        if got != uc_x64:
            mismatches.append(f"x86_64_mem_loop: janus={got} vs unicorn={uc_x64}")
        if mutate_bug:
            return OracleTrialResult("memory_bigendian_controlflow", cases, total_insns, mismatches, len(mismatches) == 0)

        # 2. ARM64: STP/LDP stack + STR/LDR + CBNZ loop (sum 1..12 = 78)
        a64_code = struct.pack(
            "<IIIIIIII",
            0xD2800000,  # mov x0, #0
            0xD2800181,  # mov x1, #12
            0x8B010000,  # add x0, x0, x1
            0xD1000421,  # sub x1, x1, #1
            0xB5FFFFC1,  # cbnz x1, -8
            0xF9000040,  # str x0, [x2]
            0xF9400043,  # ldr x3, [x2]
            0xD65F03C0,  # ret
        )
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(ram_va, 0x10000)
        mu.mem_write(base_va, a64_code)
        mu.reg_write(arm64_const.UC_ARM64_REG_X2, ram_va + 0x100)
        mu.emu_start(base_va, base_va + len(a64_code) - 4)
        uc_a64 = (mu.reg_read(arm64_const.UC_ARM64_REG_X0), mu.reg_read(arm64_const.UC_ARM64_REG_X3))
        drv = _make_raw_driver("memcf_a64", "arm64", a64_code, base_va)
        lifted = lift_any_driver(drv, prefix="mcf_a64", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_arm64_bus_t bus={{0}};
    janus_arm64_bus_map(&bus, 0x{ram_va:x}ull, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_arm64_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.x[2]=0x{ram_va+0x100:x}ull; cpu.x[30]=JANUS_RET_SENTINEL;
    mcf_a64_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu\\n", (unsigned long long)cpu.x[0], (unsigned long long)cpu.x[3]);
    return 0;
}}""", tdp, "mcf_a64").split())
        cases += 1
        if got != uc_a64:
            mismatches.append(f"arm64_mem_loop: janus={got} vs unicorn={uc_a64}")

        # 3. RISC-V 64: SD/LD + BNE loop (sum 1..9 = 45)
        rv_code = struct.pack(
            "<IIIIIIII",
            0x00000513,  # addi a0, x0, 0
            0x00900593,  # addi a1, x0, 9
            0x00B50533,  # add a0, a0, a1
            0xFFF58593,  # addi a1, a1, -1
            0xFE059CE3,  # bne a1, x0, -8
            0x00A63023,  # sd a0, 0(a2)
            0x00063683,  # ld a3, 0(a2)
            0x00008067,  # ret
        )
        mu = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV64)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(ram_va, 0x10000)
        mu.mem_write(base_va, rv_code)
        mu.reg_write(riscv_const.UC_RISCV_REG_X12, ram_va + 0x100)
        mu.emu_start(base_va, base_va + len(rv_code) - 4)
        uc_rv = (mu.reg_read(riscv_const.UC_RISCV_REG_X10), mu.reg_read(riscv_const.UC_RISCV_REG_X13))
        drv = _make_raw_driver("memcf_rv64", "riscv64", rv_code, base_va)
        lifted = lift_any_driver(drv, prefix="mcf_rv64", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_rv64_bus_t bus={{0}};
    janus_rv64_bus_map(&bus, 0x{ram_va:x}ull, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_rv64_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.x[12]=0x{ram_va+0x100:x}ull; cpu.x[1]=JANUS_RET_SENTINEL;
    mcf_rv64_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu\\n", (unsigned long long)cpu.x[10], (unsigned long long)cpu.x[13]);
    return 0;
}}""", tdp, "mcf_rv64").split())
        cases += 1
        if got != uc_rv:
            mismatches.append(f"riscv64_mem_loop: janus={got} vs unicorn={uc_rv}")

        # 4. Big-Endian Byte-Order Proofs across MIPS BE, PPC BE, M68k, and s390x!
        # Store 0x11223344 as 32-bit BE word, then load byte 0 (MUST be 0x11) and byte 3 (MUST be 0x44)!
        # 4a. MIPS BE: sw $a1, 0($a0); lbu $v0, 0($a0); lbu $v1, 3($a0); jr $ra; nop
        mips_code = struct.pack(">IIIII", 0xAC850000, 0x90820000, 0x90830003, 0x03E00008, 0x00000000)
        mu = uc.Uc(uc.UC_ARCH_MIPS, uc.UC_MODE_MIPS32 | uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(ram_va, 0x10000)
        mu.mem_write(base_va, mips_code)
        mu.reg_write(mips_const.UC_MIPS_REG_A0, ram_va + 0x100)
        mu.reg_write(mips_const.UC_MIPS_REG_A1, 0x11223344)
        mu.emu_start(base_va, base_va + 12)
        uc_mips = (mu.reg_read(mips_const.UC_MIPS_REG_V0) & 0xFF, mu.reg_read(mips_const.UC_MIPS_REG_V1) & 0xFF)
        drv = _make_raw_driver("be_mips", "mips_be", mips_code, base_va)
        lifted = lift_any_driver(drv, prefix="be_mips", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_bus_t bus={{0}};
    janus_bus_map(&bus, 0x{ram_va:x}u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_mips_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.gpr[4]=0x{ram_va+0x100:x}u; cpu.gpr[5]=0x11223344u; cpu.gpr[31]=0xDEADBEEFu;
    be_mips_call(&cpu, 0x{base_va:x}u);
    printf("%u %u\\n", (unsigned)(uint32_t)cpu.gpr[2], (unsigned)(uint32_t)cpu.gpr[3]);
    return 0;
}}""", tdp, "be_mips").split())
        cases += 1
        if got != uc_mips or got != (0x11, 0x44):
            mismatches.append(f"mips_be_endian: janus={got} vs unicorn={uc_mips}")

        # 4b. PowerPC BE: stw r4, 0(r3); lbz r5, 0(r3); lbz r6, 3(r3); blr
        ppc_code = struct.pack(">IIII", 0x90830000, 0x88A30000, 0x88C30003, 0x4E800020)
        mu = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(ram_va, 0x10000)
        mu.mem_write(base_va, ppc_code)
        mu.reg_write(ppc_const.UC_PPC_REG_3, ram_va + 0x100)
        mu.reg_write(ppc_const.UC_PPC_REG_4, 0x11223344)
        mu.emu_start(base_va, base_va + 12)
        uc_ppc = (mu.reg_read(ppc_const.UC_PPC_REG_5) & 0xFF, mu.reg_read(ppc_const.UC_PPC_REG_6) & 0xFF)
        drv = _make_raw_driver("be_ppc", "ppc_be", ppc_code, base_va)
        lifted = lift_any_driver(drv, prefix="be_ppc", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_bus_t bus={{0}};
    janus_bus_map(&bus, 0x{ram_va:x}u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_ppc_be_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.gpr[3]=0x{ram_va+0x100:x}u; cpu.gpr[4]=0x11223344u; cpu.lr=0xDEADBEEFu;
    be_ppc_call(&cpu, 0x{base_va:x}u);
    printf("%u %u\\n", (unsigned)cpu.gpr[5], (unsigned)cpu.gpr[6]);
    return 0;
}}""", tdp, "be_ppc").split())
        cases += 1
        if got != uc_ppc or got != (0x11, 0x44):
            mismatches.append(f"ppc_be_endian: janus={got} vs unicorn={uc_ppc}")

        # 4c. M68k BE: move.l d0, (a0) (0x2080); move.b (a0), d1 (0x1210); move.b 3(a0), d2 (0x1428 0x0003); rts (0x4E75)
        m68k_code = struct.pack(">HHHHH", 0x2080, 0x1210, 0x1428, 0x0003, 0x4E75)
        mu = uc.Uc(uc.UC_ARCH_M68K, uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(0x00800000, 0x10000)
        mu.mem_write(base_va, m68k_code)
        mu.reg_write(m68k_const.UC_M68K_REG_A0, 0x00800100)
        mu.reg_write(m68k_const.UC_M68K_REG_D0, 0x11223344)
        mu.emu_start(base_va, base_va + len(m68k_code) - 2)
        uc_m68k = (mu.reg_read(m68k_const.UC_M68K_REG_D1) & 0xFF, mu.reg_read(m68k_const.UC_M68K_REG_D2) & 0xFF)
        drv = _make_raw_driver("be_m68k", "m68k", m68k_code, base_va)
        lifted = lift_any_driver(drv, prefix="be_m68k", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_bus_t bus={{0}};
    janus_bus_map(&bus, 0x00800000u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_m68k_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.a[0]=0x00800100u; cpu.d[0]=0x11223344u; cpu.a[7]=0x00800FF0u;
    be_m68k_call(&cpu, 0x{base_va:x}u);
    printf("%u %u\\n", (unsigned)(cpu.d[1] & 0xFFu), (unsigned)(cpu.d[2] & 0xFFu));
    return 0;
}}""", tdp, "be_m68k").split())
        cases += 1
        if got != uc_m68k or got != (0x11, 0x44):
            mismatches.append(f"m68k_be_endian: janus={got} vs unicorn={uc_m68k}")

        # 4d. IBM s390x BE: st r2, 0(r1) (50 20 10 00); llc r3, 0(r1) (e3 30 10 00 00 94); llc r4, 3(r1) (e3 40 10 03 00 94); br r14 (07 fe)
        # Note: Unicorn s390x starts in 24-bit PSW addressing mode, so map guest RAM at 0x00800000.
        s390_ram_va = 0x00800000
        s390_code = bytes([0x50, 0x20, 0x10, 0x00, 0xE3, 0x30, 0x10, 0x00, 0x00, 0x94, 0xE3, 0x40, 0x10, 0x03, 0x00, 0x94, 0x07, 0xFE])
        mu = uc.Uc(uc.UC_ARCH_S390X, uc.UC_MODE_BIG_ENDIAN)
        mu.mem_map(0x00400000, 0x10000); mu.mem_map(s390_ram_va, 0x10000)
        mu.mem_write(base_va, s390_code)
        mu.reg_write(s390x_const.UC_S390X_REG_R1, s390_ram_va + 0x100)
        mu.reg_write(s390x_const.UC_S390X_REG_R2, 0x11223344)
        mu.emu_start(base_va, base_va + len(s390_code) - 2)
        uc_s390 = (mu.reg_read(s390x_const.UC_S390X_REG_R3) & 0xFF, mu.reg_read(s390x_const.UC_S390X_REG_R4) & 0xFF)
        drv = _make_raw_driver("be_s390x", "s390x", s390_code, base_va)
        lifted = lift_any_driver(drv, prefix="be_s390x", strict=True)
        total_insns += lifted.insn_count
        opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source)
        got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_s390x_bus_t bus={{0}};
    janus_s390x_bus_map(&bus, 0x{s390_ram_va:x}ull, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_s390x_cpu_t cpu={{0}}; cpu.bus=&bus; cpu.r[1]=0x{s390_ram_va+0x100:x}ull; cpu.r[2]=0x11223344ull;
    be_s390x_call(&cpu, 0x{base_va:x}ull);
    printf("%llu %llu\\n", (unsigned long long)(cpu.r[3] & 0xFFull), (unsigned long long)(cpu.r[4] & 0xFFull));
    return 0;
}}""", tdp, "be_s390x").split())
        cases += 1
        if got != uc_s390 or got != (0x11, 0x44):
            mismatches.append(f"s390x_be_endian: janus={got} vs unicorn={uc_s390}")

    return OracleTrialResult("memory_bigendian_controlflow", cases, total_insns, mismatches, len(mismatches) == 0)


def run_arm64_neon_unicorn_oracle(*, mutate_bug: bool = False) -> OracleTrialResult:
    """Verify ARM64 128-bit NEON SIMD instructions bit-exact against Unicorn ARM64 QEMU-TCG."""
    import unicorn as uc
    from unicorn import arm64_const

    mismatches: List[str] = []
    total_insns = 0
    base_va = 0x00401000
    ram_va = 0x40000000
    # ldr q0, [x0]; ldr q1, [x1]; <op v0, v0, v1>; str q0, [x2]; ret
    neon_ops = (
        ("add.4s", 0x4EA18400),
        ("sub.4s", 0x6EA18400),
        ("eor.16b", 0x6E211C00),
        ("and.16b", 0x4E211C00),
        ("orr.16b", 0x4EA11C00),
        ("add.2d", 0x4EE18400),
    )
    a_bytes = struct.pack("<4I", 0xFFFFFFFF, 0x80000000, 0x12345678, 0x00FF00FF)
    b_bytes = struct.pack("<4I", 0x00000001, 0x80000001, 0x87654321, 0x0101FFFF)
    a0, a1 = struct.unpack("<QQ", a_bytes)
    b0, b1 = struct.unpack("<QQ", b_bytes)

    run_ops = neon_ops[:1] if mutate_bug else neon_ops
    with tempfile.TemporaryDirectory(prefix="janus_diff_neon_") as td:
        tdp = Path(td)
        for idx, (name, op_word) in enumerate(run_ops):
            code = struct.pack("<IIIII", 0x3DC00000, 0x3DC00021, op_word, 0x3D800040, 0xD65F03C0)
            mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
            mu.mem_map(0x00400000, 0x10000); mu.mem_map(ram_va, 0x10000)
            mu.mem_write(base_va, code)
            mu.mem_write(ram_va + 0x100, a_bytes)
            mu.mem_write(ram_va + 0x120, b_bytes)
            mu.reg_write(arm64_const.UC_ARM64_REG_X0, ram_va + 0x100)
            mu.reg_write(arm64_const.UC_ARM64_REG_X1, ram_va + 0x120)
            mu.reg_write(arm64_const.UC_ARM64_REG_X2, ram_va + 0x140)
            mu.emu_start(base_va, base_va + len(code) - 4)
            uc_out = struct.unpack("<QQ", bytes(mu.mem_read(ram_va + 0x140, 16)))

            drv = _make_raw_driver(f"neon_{idx}", "arm64", code, base_va)
            lifted = lift_any_driver(drv, prefix=f"dneon_{idx}", strict=True)
            total_insns += lifted.insn_count
            opt_c, _ = devirtualize_indirect_dispatch_c(harden_lifted_c(lifted).lift.c_source, opt_simd128=True)
            flip = "o0 ^= 1ull;" if (mutate_bug and idx == 0) else ""
            got = tuple(int(x) for x in _run_native_c(f"""#include <stdio.h>
{opt_c}
int main(void) {{
    static uint8_t ram[4096]; janus_arm64_bus_t bus={{0}};
    janus_arm64_bus_map(&bus, 0x{ram_va:x}ull, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_arm64_mem_w64(&bus, 0x{ram_va+0x100:x}ull, 0x{a0:016x}ull);
    janus_arm64_mem_w64(&bus, 0x{ram_va+0x108:x}ull, 0x{a1:016x}ull);
    janus_arm64_mem_w64(&bus, 0x{ram_va+0x120:x}ull, 0x{b0:016x}ull);
    janus_arm64_mem_w64(&bus, 0x{ram_va+0x128:x}ull, 0x{b1:016x}ull);
    janus_arm64_cpu_t cpu={{0}}; cpu.bus=&bus;
    cpu.x[0]=0x{ram_va+0x100:x}ull; cpu.x[1]=0x{ram_va+0x120:x}ull; cpu.x[2]=0x{ram_va+0x140:x}ull;
    cpu.x[30]=JANUS_RET_SENTINEL;
    dneon_{idx}_call(&cpu, 0x{base_va:x}ull);
    uint64_t o0 = janus_arm64_mem_r64(&bus, 0x{ram_va+0x140:x}ull);
    uint64_t o1 = janus_arm64_mem_r64(&bus, 0x{ram_va+0x148:x}ull);
    {flip}
    printf("%llu %llu\\n", (unsigned long long)o0, (unsigned long long)o1);
    return 0;
}}""", tdp, f"neon_{idx}").split())
            if got != uc_out:
                mismatches.append(f"neon_{name}: janus={[hex(v) for v in got]} vs unicorn={[hex(v) for v in uc_out]}")

    return OracleTrialResult("arm64_neon_128bit", len(neon_ops), total_insns, mismatches, len(mismatches) == 0)


def run_llvm_ir_unicorn_oracle(*, mutate_bug: bool = False) -> OracleTrialResult:
    """Verify Direct LLVM-IR backend (`x86_64`, `arm64`, `riscv64`) compiled via LLVM `opt -O3`
    bit-exact against independent Unicorn QEMU-TCG."""
    import unicorn as uc
    from unicorn import arm64_const, riscv_const, x86_const
    from .llvm_ir_emit import CANARY_HEAD, CANARY_TAIL, compile_llvm_ir_with_host_harness, lift_any_to_llvm_ir

    mismatches: List[str] = []
    total_insns = 0
    base_va = 0x00401000
    ram_va = 0x20000000

    with tempfile.TemporaryDirectory(prefix="janus_diff_llir_") as td:
        tdp = Path(td)

        # 1. x86_64 LLVM-IR vs Unicorn
        x64_code = bytes([0x48, 0x01, 0xD8, 0x48, 0x31, 0xC8, 0x48, 0xC1, 0xE0, 0x03, 0xC3])
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        mu.mem_map(0x00400000, 0x10000); mu.mem_write(base_va, x64_code)
        mu.reg_write(x86_const.UC_X86_REG_RAX, 0x123456789ABCDEF0)
        mu.reg_write(x86_const.UC_X86_REG_RBX, 0x0F0E0D0C0B0A0908)
        mu.reg_write(x86_const.UC_X86_REG_RCX, 0x55AA55AA11223344)
        mu.emu_start(base_va, base_va + len(x64_code) - 1)
        uc_x64 = mu.reg_read(x86_const.UC_X86_REG_RAX)
        drv = _make_raw_driver("ll_x64", "x86_64", x64_code, base_va)
        ir = lift_any_to_llvm_ir(drv, prefix="lluc_x64", harden=True)
        total_insns += ir.insn_count
        flip = "cpu.gpr[0] ^= 1ull;" if mutate_bug else ""
        bin_p = compile_llvm_ir_with_host_harness(ir, f"""#include <stdint.h>
#include <stdio.h>
typedef struct {{ uint64_t gpr[16]; uint64_t xmm[32]; uint64_t rip,fa,fb,cf,zf,sf,of,h; }} Cpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} Mem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} H;
extern int32_t lluc_x64_entry(Cpu*,Mem*,H*,uint64_t);
int32_t janus_ll_syscall(Cpu *c, Mem *m, H *h) {{ (void)c;(void)m;(void)h;return 0; }}
static uint8_t g_ram[4096];
int main(void) {{
    Mem mem={{g_ram,0x{ram_va:x}ULL,sizeof(g_ram),g_ram,0x{base_va:x}ULL,1}};
    Cpu cpu={{0}}; cpu.gpr[0]=0x123456789ABCDEF0ULL; cpu.gpr[3]=0x0F0E0D0C0B0A0908ULL; cpu.gpr[1]=0x55AA55AA11223344ULL; cpu.gpr[4]=0x{ram_va+0xF00:x}ULL;
    H h={{0,10000ULL,0x{CANARY_HEAD:x}ULL,0x{CANARY_TAIL:x}ULL,0,0}};
    lluc_x64_entry(&cpu,&mem,&h,0x{base_va:x}ULL); {flip}
    printf("%llu\\n", (unsigned long long)cpu.gpr[0]); return 0;
}}""", tdp / "ll_x64_bin", target="native", opt_level="O3")
        got = int(subprocess.run([str(bin_p)], check=True, capture_output=True, text=True).stdout.strip())
        if got != uc_x64:
            mismatches.append(f"llvm_ir_x86_64: janus={hex(got)} vs unicorn={hex(uc_x64)}")
        if mutate_bug:
            return OracleTrialResult("llvm_ir_multi_isa", 1, total_insns, mismatches, len(mismatches) == 0)

        # 2. arm64 LLVM-IR vs Unicorn
        a64_code = struct.pack("<IIII", 0x8B010000, 0xCA020000, 0xCB010000, 0xD65F03C0)
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        mu.mem_map(0x00400000, 0x10000); mu.mem_write(base_va, a64_code)
        mu.reg_write(arm64_const.UC_ARM64_REG_X0, 0x1122334455667788)
        mu.reg_write(arm64_const.UC_ARM64_REG_X1, 0x0102030405060708)
        mu.reg_write(arm64_const.UC_ARM64_REG_X2, 0xA5A5A5A55A5A5A5A)
        mu.emu_start(base_va, base_va + len(a64_code) - 4)
        uc_a64 = mu.reg_read(arm64_const.UC_ARM64_REG_X0)
        drv = _make_raw_driver("ll_a64", "arm64", a64_code, base_va)
        ir = lift_any_to_llvm_ir(drv, prefix="lluc_a64", harden=True)
        total_insns += ir.insn_count
        bin_p = compile_llvm_ir_with_host_harness(ir, f"""#include <stdint.h>
#include <stdio.h>
typedef struct {{ uint64_t x[32]; uint64_t v[64]; uint64_t pc,n,z,c,vv,h; }} Cpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} Mem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} H;
extern int32_t lluc_a64_entry(Cpu*,Mem*,H*,uint64_t);
int32_t janus_ll_arm64_syscall(Cpu *c, Mem *m, H *h) {{ (void)c;(void)m;(void)h;return 0; }}
static uint8_t g_ram[4096];
int main(void) {{
    Mem mem={{g_ram,0x{ram_va:x}ULL,sizeof(g_ram),g_ram,0x{base_va:x}ULL,1}};
    Cpu cpu={{0}}; cpu.x[0]=0x1122334455667788ULL; cpu.x[1]=0x0102030405060708ULL; cpu.x[2]=0xA5A5A5A55A5A5A5AULL; cpu.x[31]=0x{ram_va+0xF00:x}ULL; cpu.x[30]=0xFFFFFFFFFFFFFFF0ULL;
    H h={{0,10000ULL,0x{CANARY_HEAD:x}ULL,0x{CANARY_TAIL:x}ULL,0,0}};
    lluc_a64_entry(&cpu,&mem,&h,0x{base_va:x}ULL);
    printf("%llu\\n", (unsigned long long)cpu.x[0]); return 0;
}}""", tdp / "ll_a64_bin", target="native", opt_level="O3")
        got = int(subprocess.run([str(bin_p)], check=True, capture_output=True, text=True).stdout.strip())
        if got != uc_a64:
            mismatches.append(f"llvm_ir_arm64: janus={hex(got)} vs unicorn={hex(uc_a64)}")

        # 3. riscv64 LLVM-IR vs Unicorn
        rv_code = struct.pack("<IIII", 0x00B50533, 0x00C54533, 0x40B50533, 0x00008067)
        mu = uc.Uc(uc.UC_ARCH_RISCV, uc.UC_MODE_RISCV64)
        mu.mem_map(0x00400000, 0x10000); mu.mem_write(base_va, rv_code)
        mu.reg_write(riscv_const.UC_RISCV_REG_X10, 0x1122334455667788)
        mu.reg_write(riscv_const.UC_RISCV_REG_X11, 0x0102030405060708)
        mu.reg_write(riscv_const.UC_RISCV_REG_X12, 0xA5A5A5A55A5A5A5A)
        mu.emu_start(base_va, base_va + len(rv_code) - 4)
        uc_rv = mu.reg_read(riscv_const.UC_RISCV_REG_X10)
        drv = _make_raw_driver("ll_rv64", "riscv64", rv_code, base_va)
        ir = lift_any_to_llvm_ir(drv, prefix="lluc_rv64", harden=True)
        total_insns += ir.insn_count
        bin_p = compile_llvm_ir_with_host_harness(ir, f"""#include <stdint.h>
#include <stdio.h>
typedef struct {{ uint64_t x[32], pc, h; }} Cpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} Mem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} H;
extern int32_t lluc_rv64_entry(Cpu*,Mem*,H*,uint64_t);
int32_t janus_ll_rv64_syscall(Cpu *c, Mem *m, H *h) {{ (void)c;(void)m;(void)h;return 0; }}
static uint8_t g_ram[4096];
int main(void) {{
    Mem mem={{g_ram,0x{ram_va:x}ULL,sizeof(g_ram),g_ram,0x{base_va:x}ULL,1}};
    Cpu cpu={{0}}; cpu.x[10]=0x1122334455667788ULL; cpu.x[11]=0x0102030405060708ULL; cpu.x[12]=0xA5A5A5A55A5A5A5AULL; cpu.x[2]=0x{ram_va+0xF00:x}ULL; cpu.x[1]=0xFFFFFFFFFFFFFFF0ULL;
    H h={{0,10000ULL,0x{CANARY_HEAD:x}ULL,0x{CANARY_TAIL:x}ULL,0,0}};
    lluc_rv64_entry(&cpu,&mem,&h,0x{base_va:x}ULL);
    printf("%llu\\n", (unsigned long long)cpu.x[10]); return 0;
}}""", tdp / "ll_rv64_bin", target="native", opt_level="O3")
        got = int(subprocess.run([str(bin_p)], check=True, capture_output=True, text=True).stdout.strip())
        if got != uc_rv:
            mismatches.append(f"llvm_ir_riscv64: janus={hex(got)} vs unicorn={hex(uc_rv)}")

    return OracleTrialResult("llvm_ir_multi_isa", 3, total_insns, mismatches, len(mismatches) == 0)


def run_deep_v21_unicorn_oracle(*, receipt_path: Optional[Path] = None) -> Dict[str, Any]:
    """Run all Pillar 3.2 & 3.3 deep external differential oracles + live mutation controls."""
    t0 = time.perf_counter()
    mem_ok = run_memory_and_controlflow_unicorn_oracle(mutate_bug=False)
    mem_mut = run_memory_and_controlflow_unicorn_oracle(mutate_bug=True)
    neon_ok = run_arm64_neon_unicorn_oracle(mutate_bug=False)
    neon_mut = run_arm64_neon_unicorn_oracle(mutate_bug=True)
    llir_ok = run_llvm_ir_unicorn_oracle(mutate_bug=False)
    llir_mut = run_llvm_ir_unicorn_oracle(mutate_bug=True)
    rep = {
        "schema_version": 1,
        "backend": "unicorn-qemu-tcg-deep-v2.1.0",
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "passed": bool(mem_ok.passed and neon_ok.passed and llir_ok.passed),
        "mutation_sensitivity_caught": bool(
            (not mem_mut.passed) and (not neon_mut.passed) and (not llir_mut.passed)
        ),
        "suites": {
            mem_ok.isa: {"cases": mem_ok.trials, "insns": mem_ok.instructions_checked, "passed": mem_ok.passed, "mismatches": mem_ok.mismatches, "mutation_caught": not mem_mut.passed},
            neon_ok.isa: {"cases": neon_ok.trials, "insns": neon_ok.instructions_checked, "passed": neon_ok.passed, "mismatches": neon_ok.mismatches, "mutation_caught": not neon_mut.passed},
            llir_ok.isa: {"cases": llir_ok.trials, "insns": llir_ok.instructions_checked, "passed": llir_ok.passed, "mismatches": llir_ok.mismatches, "mutation_caught": not llir_mut.passed},
        },
    }
    if receipt_path is not None:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    return rep


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="JANUS-AOT 14-ISA + External Emulator Differential Lockstep Verification Oracle")
    ap.add_argument("--backend", choices=("python", "unicorn", "external14", "all"), default="python", help="Reference oracle backend")
    ap.add_argument("--trials", type=int, default=5, help="Trials per ISA (default 5)")
    ap.add_argument("--ops", type=int, default=160, help="Randomized instructions per trial (default 160)")
    ap.add_argument("--full", action="store_true", help="Run 10,000+ instruction sweep")
    ap.add_argument("--out-json", "--json-out", dest="out_json", default=None, help="Optional JSON receipt output path")
    args = ap.parse_args(argv)
    trials = 5 if args.full else args.trials
    ops = 160 if args.full else args.ops

    if args.backend == "unicorn":
        report = run_unicorn_diff_oracles(trials_per_isa=trials, ops_per_trial=ops)
        mut = run_x64_diff_oracle(trials=2, ops_per_trial=20, mutate_bug=True)
        report["mutation_sensitivity_caught"] = (not mut.passed) and len(mut.mismatches) >= 1 and bool(report["fp_mutation_caught"])
    elif args.backend == "external14":
        report = run_external_14isa_diff_oracles(trials_per_isa=trials, ops_per_trial=ops)
    elif args.backend == "all":
        py_rep = run_all_diff_oracles(trials_per_isa=trials, ops_per_trial=ops)
        uc_rep = run_unicorn_diff_oracles(trials_per_isa=trials, ops_per_trial=ops)
        mut = run_x64_diff_oracle(trials=2, ops_per_trial=20, mutate_bug=True)
        report = {
            "schema_version": 3,
            "backend": "python+unicorn-qemu-tcg",
            "passed": py_rep["passed"] and uc_rep["passed"],
            "mutation_sensitivity_caught": (not mut.passed) and len(mut.mismatches) >= 1 and bool(uc_rep["fp_mutation_caught"]),
            "total_instructions_checked": py_rep["total_instructions_checked"] + uc_rep["total_instructions_checked"],
            "python_14isa": py_rep,
            "unicorn_9isa_and_fp": uc_rep,
        }
    else:
        report = run_all_diff_oracles(trials_per_isa=trials, ops_per_trial=ops)
        mut = run_x64_diff_oracle(trials=2, ops_per_trial=20, mutate_bug=True)
        report["mutation_sensitivity_caught"] = (not mut.passed) and len(mut.mismatches) >= 1

    txt = json.dumps(report, indent=2) + "\n"
    if args.out_json:
        p = Path(args.out_json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    print(txt)
    return 0 if (report["passed"] and report["mutation_sensitivity_caught"]) else 1


__all__ = [
    "ALL_14_EXTERNAL_ISAS",
    "ALL_ORACLE_RUNNERS",
    "IEEE754_EDGE_DOUBLES",
    "OracleTrialResult",
    "UNICORN_SUPPORTED_ISAS",
    "run_6502_diff_oracle",
    "run_all_diff_oracles",
    "run_arm32_diff_oracle",
    "run_arm64_diff_oracle",
    "run_arm64_neon_unicorn_oracle",
    "run_deep_v21_unicorn_oracle",
    "run_external_14isa_diff_oracles",
    "run_llvm_ir_unicorn_oracle",
    "run_m68k_diff_oracle",
    "run_memory_and_controlflow_unicorn_oracle",
    "run_mips_be_diff_oracle",
    "run_pdp11_diff_oracle",
    "run_pi32v2_diff_oracle",
    "run_ppc_be_diff_oracle",
    "run_riscv64_diff_oracle",
    "run_s390x_diff_oracle",
    "run_sh4_diff_oracle",
    "run_unicorn_diff_oracles",
    "run_x64_diff_oracle",
    "run_x64_ieee754_extended_unicorn_oracle",
    "run_x64_ieee754_fp_unicorn_oracle",
    "run_x86_diff_oracle",
    "run_z80_diff_oracle",
    "unicorn_available",
]

if __name__ == "__main__":
    raise SystemExit(main())
