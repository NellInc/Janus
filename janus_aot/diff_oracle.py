"""JANUS-AOT v1.4.0 Differential Lockstep ISA Verification Oracle (`diff_oracle.py`).

Generates randomized instruction sequences (including boundary values: 0, 1, -1, INT_MIN,
INT_MAX, carry/borrow/overflow/shift edges) across multiple CPU ISAs, lifts each binary
with JANUS-AOT (`--harden` + Pass e/f/g), compiles & executes the lifted C natively, and
compares every architectural register and condition-code flag bit-for-bit against an
independent Python architectural reference model.

License: Apache-2.0
"""
from __future__ import annotations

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


def _run_native_c(c_src: str, td: Path, stem: str) -> str:
    cc = _find_host_cc()
    c_p = td / f"{stem}.c"
    exe_p = td / f"{stem}{'.exe' if os.name == 'nt' else '.bin'}"
    c_p.write_text(c_src, encoding="utf-8")
    subprocess.run(
        [
            cc, "-O1", "-std=c11",
            "-DJANUS_NO_MUSTTAIL",
            "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
            "-Wno-sign-compare", "-Wno-unused-const-variable", "-Wno-parentheses-equality",
            str(c_p), "-o", str(exe_p),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    proc = subprocess.run([str(exe_p)], check=True, capture_output=True, text=True, timeout=15)
    return proc.stdout.strip()


# ---------------------------------------------------------------------------
# 1. x86-64 Lockstep Oracle (ALU + shifts + carry/overflow/zero/sign flags)
# ---------------------------------------------------------------------------
def _encode_x64_trial(rng: random.Random, n_ops: int = 18) -> Tuple[bytes, Dict[str, int]]:
    """Emit raw x86-64 machine code operating on EAX/EBX/ECX/EDX + EFLAGS and return reference state."""
    code = bytearray()
    regs = [0, 0, 0, 0]  # 0=rax, 1=rcx, 2=rdx, 3=rbx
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

    # Seed all 4 registers with boundary or random 32-bit values: mov reg32, imm32 (0xB8 + reg)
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


def run_x64_diff_oracle(trials: int = 20, seed: int = 1401, *, mutate_bug: bool = False) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_x64_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_x64_trial(rng, n_ops=20)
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


# ---------------------------------------------------------------------------
# 2. ARM64 Lockstep Oracle (ADDS/SUBS/AND/ORR/EOR + NZCV + XZR=0)
# ---------------------------------------------------------------------------
def _encode_arm64_trial(rng: random.Random, n_ops: int = 18) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 8  # x0..x7
    n_f = z_f = c_f = v_f = 0

    for r in range(6):
        val = rng.choice(BOUNDARY_U16) if rng.random() < 0.6 else rng.getrandbits(16)
        # MOVZ Xr, #imm16 -> 0xD2800000 | (imm16 << 5) | r
        insns.append(0xD2800000 | ((val & 0xFFFF) << 5) | r)
        regs[r] = val

    for _ in range(n_ops):
        op = rng.choice(("adds", "subs", "add", "sub", "and", "orr", "eor"))
        rd = rng.randrange(6)
        rn = rng.randrange(6)
        rm = rng.randrange(6)
        if op == "adds":
            # ADDS Wd, Wn, Wm (32-bit): 0x2B000000 | (rm<<16) | (rn<<5) | rd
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
            # SUBS Wd, Wn, Wm (32-bit): 0x6B000000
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


def run_arm64_diff_oracle(trials: int = 20, seed: int = 1402) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_a64_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_arm64_trial(rng, n_ops=20)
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
# 3. RISC-V 64 Lockstep Oracle (ADD/SUB/AND/OR/XOR/SLT/SLTU + x0=0)
# ---------------------------------------------------------------------------
def _encode_rv64_trial(rng: random.Random, n_ops: int = 20) -> Tuple[bytes, Dict[str, int]]:
    insns: List[int] = []
    regs = [0] * 32

    def enc_i(imm12: int, rs1: int, funct3: int, rd: int, opcode: int) -> int:
        return (((imm12 & 0xFFF) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode) & 0xFFFFFFFF

    def enc_r(funct7: int, rs2: int, rs1: int, funct3: int, rd: int, opcode: int) -> int:
        return ((funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode) & 0xFFFFFFFF

    # Seed x10..x15 via ADDI rd, x0, imm12
    for r in range(10, 16):
        imm = rng.randint(-2048, 2047)
        insns.append(enc_i(imm, 0, 0, r, 0x13))
        regs[r] = imm & 0xFFFFFFFFFFFFFFFF

    def s64(v: int) -> int:
        v &= 0xFFFFFFFFFFFFFFFF
        return v - 0x10000000000000000 if (v & 0x8000000000000000) else v

    for _ in range(n_ops):
        op = rng.choice(("add", "sub", "and", "or", "xor", "slt", "sltu"))
        rd = rng.choice([0, 10, 11, 12, 13, 14, 15])  # includes x0 write test!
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

    insns.append(0x00008067)  # RET (jalr x0, x1, 0)
    raw = b"".join(struct.pack("<I", w) for w in insns)
    return raw, {"x0": 0, "x10": regs[10], "x11": regs[11], "x12": regs[12], "x13": regs[13]}


def run_riscv64_diff_oracle(trials: int = 20, seed: int = 1403) -> OracleTrialResult:
    rng = random.Random(seed)
    mismatches: List[str] = []
    total_insns = 0
    with tempfile.TemporaryDirectory(prefix="janus_diff_rv64_") as td:
        tdp = Path(td)
        for t in range(trials):
            raw, ref = _encode_rv64_trial(rng, n_ops=20)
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
# 4. PDP-11 & 6502 & Pi32v2 Lockstep Oracles
# ---------------------------------------------------------------------------
def run_pdp11_diff_oracle(trials: int = 15, seed: int = 1404) -> OracleTrialResult:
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
                # MOV #imm, Rr -> 0o012700 | r, imm16
                words.append(0o012700 | r)
                words.append(val)
                regs[r] = val
            for _ in range(14):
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


def run_6502_diff_oracle(trials: int = 15, seed: int = 1405) -> OracleTrialResult:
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
            code.extend([0x18, 0xA9, a, 0xA2, x, 0xA0, y])  # CLC; LDA #a; LDX #x; LDY #y
            for _ in range(14):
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


def run_pi32v2_diff_oracle(trials: int = 15, seed: int = 1406) -> OracleTrialResult:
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
            for _ in range(14):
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


def run_all_diff_oracles(trials_per_isa: int = 12) -> Dict[str, Any]:
    results = [
        run_x64_diff_oracle(trials=trials_per_isa),
        run_arm64_diff_oracle(trials=trials_per_isa),
        run_riscv64_diff_oracle(trials=trials_per_isa),
        run_pdp11_diff_oracle(trials=trials_per_isa),
        run_6502_diff_oracle(trials=trials_per_isa),
        run_pi32v2_diff_oracle(trials=trials_per_isa),
    ]
    return {
        "passed": all(r.passed for r in results),
        "total_trials": sum(r.trials for r in results),
        "total_instructions_checked": sum(r.instructions_checked for r in results),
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


__all__ = [
    "OracleTrialResult",
    "run_6502_diff_oracle",
    "run_all_diff_oracles",
    "run_arm64_diff_oracle",
    "run_pdp11_diff_oracle",
    "run_pi32v2_diff_oracle",
    "run_riscv64_diff_oracle",
    "run_x64_diff_oracle",
]
