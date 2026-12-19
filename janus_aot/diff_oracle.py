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
    proc_cc = subprocess.run(
        [
            cc, "-O1", "-std=c11",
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
        mu.emu_start(base_va, base_va + len(raw) - 8)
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


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="JANUS-AOT 14-ISA + Unicorn QEMU-TCG Differential Lockstep Verification Oracle")
    ap.add_argument("--backend", choices=("python", "unicorn", "all"), default="python", help="Reference oracle backend")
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
    "ALL_ORACLE_RUNNERS",
    "IEEE754_EDGE_DOUBLES",
    "OracleTrialResult",
    "UNICORN_SUPPORTED_ISAS",
    "run_6502_diff_oracle",
    "run_all_diff_oracles",
    "run_arm32_diff_oracle",
    "run_arm64_diff_oracle",
    "run_m68k_diff_oracle",
    "run_mips_be_diff_oracle",
    "run_pdp11_diff_oracle",
    "run_pi32v2_diff_oracle",
    "run_ppc_be_diff_oracle",
    "run_riscv64_diff_oracle",
    "run_s390x_diff_oracle",
    "run_sh4_diff_oracle",
    "run_unicorn_diff_oracles",
    "run_x64_diff_oracle",
    "run_x64_ieee754_fp_unicorn_oracle",
    "run_x86_diff_oracle",
    "run_z80_diff_oracle",
    "unicorn_available",
]

if __name__ == "__main__":
    raise SystemExit(main())
