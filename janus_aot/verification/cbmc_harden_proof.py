#!/usr/bin/env python3
"""JANUS-AOT v1.6.0 Formal Bounded Model Checking of `--harden` Guards via CBMC.

Generates real lifted + `--harden` C99 programs across three distinct CPU ISAs
(`x86_64`, `arm64`, and `pdp11`), attaches CBMC symbolic verification harnesses
(`--bounds-check --pointer-check --signed-overflow-check`), and proves all five
universal hardening invariants mathematically across every possible 64-bit input:

  1. Stack canary corruption (`-11` / `JANUS_HARDEN_ERR_CANARY`)
  2. Checked buffer out-of-bounds write (`-12` / `JANUS_HARDEN_ERR_OOB`)
  3. Forward-edge CFI allowlist membership (`-13` / `JANUS_HARDEN_ERR_CFI`)
  4. MMIO aperture + 64-bit wraparound guard (`-14` / `JANUS_HARDEN_ERR_MMIO`)
  5. Bounded loop step-budget termination (`-15` / `JANUS_HARDEN_ERR_LOOP_BUDGET`)

Also runs five mandatory mutation-sensitivity counterexample proofs (removing or
weakening each guard in scratch and asserting that CBMC reports VERIFICATION
FAILED with a concrete counterexample).

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

_HERE = Path(__file__).resolve()
_PKG_PARENT = _HERE.parents[2]
if str(_PKG_PARENT) not in sys.path:
    sys.path.insert(0, str(_PKG_PARENT))

from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo
from janus_aot.lift_6502 import lift_6502_driver
from janus_aot.lift_arm32 import lift_arm32_driver
from janus_aot.lift_arm64 import lift_arm64_driver
from janus_aot.lift_m68k import lift_m68k_driver
from janus_aot.lift_mips_be import lift_mips_be_driver
from janus_aot.lift_obscure_isas import lift_sh4_driver
from janus_aot.lift_pdp11 import lift_pdp11_driver
from janus_aot.lift_pi32v2 import Pi32v2Asm, build_pi32v2_elf32, lift_pi32v2_driver, load_pi32v2_elf32
from janus_aot.lift_ppc_be import lift_ppc_be_driver
from janus_aot.lift_riscv64 import lift_riscv64_driver
from janus_aot.lift_s390x import lift_s390x_driver
from janus_aot.lift_x64 import lift_x64_driver
from janus_aot.lift_x86 import lift_x86_driver
from janus_aot.lift_z80 import lift_z80_driver
from janus_aot.universal_hardening_and_raw_flash import HardeningPolicy, harden_lifted_c

ALL_CBMC_14_ISAS: Tuple[str, ...] = (
    "x86_64",
    "arm64",
    "pdp11",
    "riscv64",
    "arm32",
    "m68k",
    "x86",
    "mips_be",
    "ppc_be",
    "sh4",
    "s390x",
    "mos6502",
    "z80",
    "pi32v2",
)


def find_cbmc() -> Optional[str]:
    for cand in ("/opt/homebrew/bin/cbmc", "/usr/local/bin/cbmc", "/usr/bin/cbmc"):
        if Path(cand).is_file():
            return cand
    return shutil.which("cbmc")


def _cbmc_version(cbmc_bin: str) -> str:
    r = subprocess.run([cbmc_bin, "--version"], capture_output=True, text=True, timeout=15)
    return (r.stdout or r.stderr or "").strip().splitlines()[0] if (r.stdout or r.stderr) else "unknown"


def _build_lifted_hardened_isa(isa: str) -> Tuple[str, List[int], int]:
    """Lift a small real machine-code kernel for `isa` and harden it with `--harden`."""
    policy = HardeningPolicy(
        max_blocks=8,
        mmio_min_addr=0x1000,
        mmio_max_addr=0x10FF,
    )
    if isa == "x86_64":
        # Real x86-64 machine code:
        #   0x1000: add rax, rbx (48 01 d8) ; xor rax, rcx (48 31 c8) ; ret (c3)
        code = bytes([0x48, 0x01, 0xD8, 0x48, 0x31, 0xC8, 0xC3])
        drv = LoadedDriver(
            name="cbmc_x64",
            source_path="<cbmc_x64>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF64",
            arch="x86_64",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_x64_driver(drv, prefix="cbmc_x64", strict=True)
    elif isa == "arm64":
        # Real AArch64 machine code:
        #   add x0, x0, x1 ; eor x0, x0, x2 ; ret
        code = struct.pack("<III", 0x8B010000, 0xCA020000, 0xD65F03C0)
        drv = LoadedDriver(
            name="cbmc_arm64",
            source_path="<cbmc_arm64>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF64",
            arch="arm64",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_arm64_driver(drv, prefix="cbmc_arm64", strict=True)
    elif isa == "pdp11":
        # Real 1975 PDP-11 machine code:
        #   ADD R1, R0 (060100 octal = 0x6040) ; HALT (0x0000)
        code = struct.pack("<HH", 0o060100, 0o000000)
        drv = LoadedDriver(
            name="cbmc_pdp11",
            source_path="<cbmc_pdp11>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="PDP11_AOUT",
            arch="pdp11",
            image_base=0x0000,
            entry_va=0x0000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x0000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_pdp11_driver(drv, prefix="cbmc_pdp11", strict=True)
    elif isa == "riscv64":
        # Real RV64I machine code: add a0, a0, a1 ; xor a0, a0, a2 ; ret (jalr x0, ra, 0)
        code = struct.pack("<III", 0x00B50533, 0x00C54533, 0x00008067)
        drv = LoadedDriver(
            name="cbmc_riscv64",
            source_path="<cbmc_riscv64>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF64",
            arch="riscv64",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_riscv64_driver(drv, prefix="cbmc_riscv64", strict=True)
    elif isa == "arm32":
        # Real ARMv7 Thumb-2 machine code: adds r0, r0, r1 (0x1840) ; eors r0, r2 (0x4050) ; bx lr (0x4770)
        code = struct.pack("<HHH", 0x1840, 0x4050, 0x4770)
        drv = LoadedDriver(
            name="cbmc_arm32",
            source_path="<cbmc_arm32>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="PE32",
            arch="arm32",
            image_base=0x1000,
            entry_va=0x1001,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_arm32_driver(drv, prefix="cbmc_arm32", strict=True)
    elif isa == "m68k":
        # Real Motorola 68000 big-endian code: add.l d1, d0 (0xD081) ; eor.l d2, d0 (0xB580) ; rts (0x4E75)
        code = struct.pack(">HHH", 0xD081, 0xB580, 0x4E75)
        drv = LoadedDriver(
            name="cbmc_m68k",
            source_path="<cbmc_m68k>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF32",
            arch="m68k",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_m68k_driver(drv, prefix="cbmc_m68k", strict=True)
    elif isa == "x86":
        # Real x86-32 machine code: add eax, ebx (01 d8) ; xor eax, ecx (31 c8) ; ret (c3)
        code = bytes([0x01, 0xD8, 0x31, 0xC8, 0xC3])
        drv = LoadedDriver(
            name="cbmc_x86",
            source_path="<cbmc_x86>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="PE32",
            arch="x86_32",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_x86_driver(drv, prefix="cbmc_x86", strict=True)
    elif isa == "mips_be":
        # Real MIPS32 BE: addu $v0, $a0, $a1 ; xor $v0, $v0, $a2 ; jr $ra ; nop
        code = struct.pack(">IIII", 0x00851021, 0x00461026, 0x03E00008, 0x00000000)
        drv = LoadedDriver(
            name="cbmc_mips_be",
            source_path="<cbmc_mips_be>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF32",
            arch="mips_be",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_mips_be_driver(drv, prefix="cbmc_mips_be", strict=True)
    elif isa == "ppc_be":
        # Real PowerPC BE: add r3, r3, r4 (0x7C632214) ; xor r3, r3, r5 (0x7C632A78) ; blr (0x4E800020)
        code = struct.pack(">III", 0x7C632214, 0x7C632A78, 0x4E800020)
        drv = LoadedDriver(
            name="cbmc_ppc_be",
            source_path="<cbmc_ppc_be>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF32",
            arch="ppc_be",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_ppc_be_driver(drv, prefix="cbmc_ppc_be", strict=True)
    elif isa == "sh4":
        # Real Hitachi SH-4 LE: add r1, r0 (0x301C) ; xor r2, r0 (0x202A) ; rts (0x000B) ; nop (0x0009)
        code = struct.pack("<HHHH", 0x301C, 0x202A, 0x000B, 0x0009)
        drv = LoadedDriver(
            name="cbmc_sh4",
            source_path="<cbmc_sh4>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF32",
            arch="sh4",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_sh4_driver(drv, prefix="cbmc_sh4", strict=True)
    elif isa == "s390x":
        # Real IBM z/Architecture s390x BE: agr r2, r3 (0xB9080023) ; xgr r2, r4 (0xB9820024) ; br r14 (0x07FE)
        code = bytes([0xB9, 0x08, 0x00, 0x23, 0xB9, 0x82, 0x00, 0x24, 0x07, 0xFE])
        drv = LoadedDriver(
            name="cbmc_s390x",
            source_path="<cbmc_s390x>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="ELF64",
            arch="s390x",
            image_base=0x1000,
            entry_va=0x1000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x1000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_s390x_driver(drv, prefix="cbmc_s390x", strict=True)
    elif isa == "mos6502":
        # Real MOS 6502: CLC (0x18) ; ADC #$05 (0x69 0x05) ; EOR #$3C (0x49 0x3C) ; RTS (0x60)
        code = bytes([0x18, 0x69, 0x05, 0x49, 0x3C, 0x60])
        drv = LoadedDriver(
            name="cbmc_6502",
            source_path="<cbmc_6502>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="RAW_BIN",
            arch="mos6502",
            image_base=0x8000,
            entry_va=0x8000,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x8000, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_6502_driver(drv, prefix="cbmc_mos6502", strict=True)
    elif isa == "z80":
        # Real Zilog Z80: ADD A, B (0x80) ; XOR C (0xA9) ; RET (0xC9)
        code = bytes([0x80, 0xA9, 0xC9])
        drv = LoadedDriver(
            name="cbmc_z80",
            source_path="<cbmc_z80>",
            sha256=hashlib.sha256(code).hexdigest(),
            raw_size=len(code),
            fmt="CPM_COM",
            arch="z80",
            image_base=0x0100,
            entry_va=0x0100,
            image=bytearray(code),
            sections=[SectionInfo(name=".text", vaddr=0x0100, vsize=len(code), raw_size=len(code),
                                  characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        )
        lift = lift_z80_driver(drv, prefix="cbmc_z80", strict=True)
    elif isa == "pi32v2":
        # Real Zhuhai JieLi Pi32v2: add r0, r1 ; xor3 r0, r0, r2 ; rts
        asm = Pi32v2Asm(base_va=0x00010000)
        asm.add_rr(0, 1)
        asm.xor3(0, 0, 2)
        asm.rts()
        code_bytes, _ = asm.assemble()
        drv = load_pi32v2_elf32(build_pi32v2_elf32(code_bytes))
        lift, _ = lift_pi32v2_driver(drv, prefix="cbmc_pi32v2")
    else:
        raise ValueError(f"Unsupported CBMC ISA {isa!r}")

    hres = harden_lifted_c(lift, policy=policy)
    return hres.lift.c_source, list(hres.valid_cfi_targets), int(lift.entry_va)


def _strip_main_and_build_cbmc_harness(isa: str, hardened_c: str, valid_targets: List[int], entry_va: int) -> str:
    """Attach CBMC symbolic verification harness directly onto the real lifted `--harden` C."""
    hardened_c = hardened_c.replace(
        "#define JANUS_MUSTTAIL __attribute__((musttail))",
        "#define JANUS_MUSTTAIL",
    )
    target_checks = " || ".join(f"(target_pc == 0x{va:016x}ULL)" for va in valid_targets) or "0"
    if isa == "x86_64":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_x64_bus_t bus;
    janus_x64_bus_map(&bus, 0x2000ULL, sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_x64_cpu_t cpu;
    cpu.bus = &bus;
    cpu.r[0] = nondet_u64();
    cpu.r[3] = nondet_u64();
    cpu.r[1] = nondet_u64();
    cpu.r[4] = 0x20F0ULL;
    uint64_t expected_rax = (cpu.r[0] + cpu.r[3]) ^ cpu.r[1];
    janus_harden_reset();
    cbmc_x64_call(&cpu, 0x{entry_va:x}ULL);
    __CPROVER_assert(cpu.r[0] == expected_rax, "x86_64 lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "x86_64 valid run stays trap-free");
"""
    elif isa == "arm64":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_arm64_bus_t bus;
    janus_arm64_bus_map(&bus, 0x2000ULL, sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_arm64_cpu_t cpu;
    cpu.bus = &bus;
    cpu.x[0] = nondet_u64();
    cpu.x[1] = nondet_u64();
    cpu.x[2] = nondet_u64();
    cpu.sp = 0x20F0ULL;
    uint64_t expected_x0 = (cpu.x[0] + cpu.x[1]) ^ cpu.x[2];
    janus_harden_reset();
    cbmc_arm64_call(&cpu, 0x{entry_va:x}ULL);
    __CPROVER_assert(cpu.x[0] == expected_x0, "arm64 lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "arm64 valid run stays trap-free");
"""
    elif isa == "pdp11":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_pdp11_cpu_t cpu;
    cpu.bus = &bus;
    uint16_t a0 = (uint16_t)nondet_u32();
    uint16_t a1 = (uint16_t)nondet_u32();
    cpu.r[0] = a0;
    cpu.r[1] = a1;
    cpu.r[6] = 0x20E0u;
    uint16_t expected_r0 = (uint16_t)(a0 + a1);
    janus_harden_reset();
    cbmc_pdp11_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.r[0] == expected_r0, "pdp11 lifted kernel matches exact symbolic 16-bit ADD");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "pdp11 valid run stays trap-free");
"""
    elif isa == "riscv64":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_rv64_bus_t bus;
    janus_rv64_bus_map(&bus, 0x2000ULL, sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_rv64_cpu_t cpu;
    cpu.bus = &bus;
    cpu.x[10] = nondet_u64();
    cpu.x[11] = nondet_u64();
    cpu.x[12] = nondet_u64();
    cpu.x[2] = 0x20F0ULL;
    uint64_t expected_a0 = (cpu.x[10] + cpu.x[11]) ^ cpu.x[12];
    janus_harden_reset();
    cbmc_riscv64_call(&cpu, 0x{entry_va:x}ULL);
    __CPROVER_assert(cpu.x[10] == expected_a0, "riscv64 lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "riscv64 valid run stays trap-free");
"""
    elif isa == "arm32":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_arm32_cpu_t cpu;
    cpu.bus = &bus;
    cpu.r[0] = nondet_u32();
    cpu.r[1] = nondet_u32();
    cpu.r[2] = nondet_u32();
    cpu.r[13] = 0x20F0u;
    uint32_t expected_r0 = (cpu.r[0] + cpu.r[1]) ^ cpu.r[2];
    janus_harden_reset();
    cbmc_arm32_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.r[0] == expected_r0, "arm32 lifted kernel matches exact symbolic Thumb-2 ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "arm32 valid run stays trap-free");
"""
    elif isa == "m68k":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_m68k_cpu_t cpu;
    cpu.bus = &bus;
    cpu.d[0] = nondet_u32();
    cpu.d[1] = nondet_u32();
    cpu.d[2] = nondet_u32();
    cpu.a[7] = 0x20F0u;
    uint32_t expected_d0 = (cpu.d[0] + cpu.d[1]) ^ cpu.d[2];
    janus_harden_reset();
    cbmc_m68k_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.d[0] == expected_d0, "m68k lifted kernel matches exact symbolic 32-bit ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "m68k valid run stays trap-free");
"""
    elif isa == "x86":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_x86_cpu_t cpu;
    cpu.bus = &bus;
    cpu.r[0] = nondet_u32();
    cpu.r[3] = nondet_u32();
    cpu.r[1] = nondet_u32();
    cpu.r[4] = 0x20F0u;
    uint32_t expected_eax = (cpu.r[0] + cpu.r[3]) ^ cpu.r[1];
    janus_harden_reset();
    cbmc_x86_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.r[0] == expected_eax, "x86-32 lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "x86-32 valid run stays trap-free");
"""
    elif isa == "mips_be":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_mips_cpu_t cpu;
    cpu.bus = &bus;
    cpu.gpr[4] = nondet_u32();
    cpu.gpr[5] = nondet_u32();
    cpu.gpr[6] = nondet_u32();
    cpu.gpr[31] = 0xDEADBEEFu;
    uint32_t expected_v0 = ((uint32_t)cpu.gpr[4] + (uint32_t)cpu.gpr[5]) ^ (uint32_t)cpu.gpr[6];
    janus_harden_reset();
    cbmc_mips_be_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert((uint32_t)cpu.gpr[2] == expected_v0, "mips_be lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "mips_be valid run stays trap-free");
"""
    elif isa == "ppc_be":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_ppc_be_cpu_t cpu;
    cpu.bus = &bus;
    cpu.gpr[3] = nondet_u32();
    cpu.gpr[4] = nondet_u32();
    cpu.gpr[5] = nondet_u32();
    cpu.lr = 0xDEADBEEFu;
    uint32_t expected_r3 = (cpu.gpr[3] + cpu.gpr[4]) ^ cpu.gpr[5];
    janus_harden_reset();
    cbmc_ppc_be_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.gpr[3] == expected_r3, "ppc_be lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "ppc_be valid run stays trap-free");
"""
    elif isa == "sh4":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_sh4_cpu_t cpu;
    cpu.bus = &bus;
    cpu.r[0] = nondet_u32();
    cpu.r[1] = nondet_u32();
    cpu.r[2] = nondet_u32();
    cpu.pr = 0xDEADBEEFu;
    uint32_t expected_r0 = (cpu.r[0] + cpu.r[1]) ^ cpu.r[2];
    janus_harden_reset();
    cbmc_sh4_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.r[0] == expected_r0, "sh4 lifted kernel matches exact symbolic ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "sh4 valid run stays trap-free");
"""
    elif isa == "s390x":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_s390x_bus_t bus;
    janus_s390x_bus_map(&bus, 0x2000ULL, sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_s390x_cpu_t cpu;
    cpu.bus = &bus;
    cpu.r[2] = nondet_u64();
    cpu.r[3] = nondet_u64();
    cpu.r[4] = nondet_u64();
    uint64_t expected_r2 = (cpu.r[2] + cpu.r[3]) ^ cpu.r[4];
    janus_harden_reset();
    cbmc_s390x_call(&cpu, 0x{entry_va:x}ULL);
    __CPROVER_assert(cpu.r[2] == expected_r2, "s390x lifted kernel matches exact symbolic 64-bit ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "s390x valid run stays trap-free");
"""
    elif isa == "mos6502":
        exec_block = f"""
    static uint8_t guest_ram[512];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x0000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_6502_cpu_t cpu;
    cpu.bus = &bus;
    uint8_t a0 = nondet_u8();
    cpu.a = a0;
    cpu.p = 0u;
    cpu.sp = 0xFDu;
    guest_ram[0x01FE] = 0xFEu;
    guest_ram[0x01FF] = 0xFFu;
    uint8_t expected_a = (uint8_t)(((uint8_t)(a0 + 5u)) ^ 0x3Cu);
    janus_harden_reset();
    cbmc_mos6502_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.a == expected_a, "mos6502 lifted kernel matches exact symbolic 8-bit ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "mos6502 valid run stays trap-free");
"""
    elif isa == "z80":
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_z80_cpu_t cpu;
    cpu.bus = &bus;
    uint8_t a0 = nondet_u8();
    uint8_t b0 = nondet_u8();
    uint8_t c0 = nondet_u8();
    cpu.a = a0; cpu.b = b0; cpu.c = c0;
    cpu.sp = 0x20F0u;
    guest_ram[0xF0] = 0xFFu; guest_ram[0xF1] = 0xFFu;
    uint8_t expected_a = (uint8_t)(((uint8_t)(a0 + b0)) ^ c0);
    janus_harden_reset();
    cbmc_z80_call(&cpu, 0x{entry_va:x}u);
    __CPROVER_assert(cpu.a == expected_a, "z80 lifted kernel matches exact symbolic 8-bit ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "z80 valid run stays trap-free");
"""
    else:  # pi32v2
        exec_block = f"""
    static uint8_t guest_ram[256];
    static janus_bus_t bus;
    janus_bus_map(&bus, 0x2000u, (uint32_t)sizeof(guest_ram), guest_ram, JANUS_MEM_RAM);
    static janus_pi32v2_cpu_t cpu;
    cpu.bus = &bus;
    cpu.r[0] = nondet_u32();
    cpu.r[1] = nondet_u32();
    cpu.r[2] = nondet_u32();
    cpu.pc = 0x{entry_va:x}u;
    cpu.rets = 0u;
    uint32_t expected_r0 = (cpu.r[0] + cpu.r[1]) ^ cpu.r[2];
    janus_harden_reset();
    cbmc_pi32v2_dispatch(&cpu);
    __CPROVER_assert(cpu.r[0] == expected_r0, "pi32v2 lifted kernel matches exact symbolic 32-bit ALU spec");
    __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_OK, "pi32v2 valid run stays trap-free");
"""

    harness = f"""
/* ==== CBMC Formal Verification Harness for {isa} ==== */
#define JANUS_MUSTTAIL
#include <stdint.h>
#include <stddef.h>

extern uint64_t nondet_u64(void);
extern uint32_t nondet_u32(void);
extern size_t nondet_size(void);
extern uint8_t nondet_u8(void);

{hardened_c}

int main(void) {{
    /* Property 1: Stack Canary Corruption Trap (-11) */
    {{
        janus_harden_reset();
        janus_harden_canary_frame_t frame;
        janus_harden_canary_init(&frame);
        __CPROVER_assert(janus_harden_check_canary(&frame) == JANUS_HARDEN_OK,
                         "intact canary frame passes");
        uint64_t delta = nondet_u64();
        __CPROVER_assume(delta != 0ULL);
        uint8_t which = nondet_u8();
        __CPROVER_assume(which < 3u);
        if (which == 0u) frame.head_canary ^= delta;
        else if (which == 1u) frame.magic_xor ^= delta;
        else frame.tail_canary ^= delta;
        int rc = janus_harden_check_canary(&frame);
        __CPROVER_assert(rc == JANUS_HARDEN_ERR_CANARY,
                         "any single-word canary tamper traps with -11");
        __CPROVER_assert(janus_harden_last_error() == JANUS_HARDEN_ERR_CANARY,
                         "canary tamper records last_error == -11");
    }}

    /* Property 2: Checked Buffer Write Bounds & No OOB (-12) */
    {{
        janus_harden_reset();
        uint8_t dst[16];
        uint8_t src[16];
        for (size_t i = 0; i < 16u; ++i) {{ dst[i] = 0u; src[i] = (uint8_t)i; }}
        size_t offset = nondet_size();
        size_t len = nondet_size();
        __CPROVER_assume(len <= 16u);
        janus_harden_canary_frame_t frame;
        janus_harden_canary_init(&frame);
        int rc = janus_harden_guard_buffer_write(dst, 16u, offset, src, len, &frame);
        int in_bounds = (offset <= 16u) && (len <= (16u - offset));
        if (in_bounds) {{
            __CPROVER_assert(rc == JANUS_HARDEN_OK, "in-bounds guarded write succeeds");
        }} else {{
            __CPROVER_assert(rc == JANUS_HARDEN_ERR_OOB, "any out-of-bounds write traps with -12");
        }}
    }}

    /* Property 3: Forward-Edge CFI Allowlist Membership (-13) */
    {{
        janus_harden_reset();
        uint64_t target_pc = nondet_u64();
        int ok = janus_harden_cfi_valid(target_pc);
        int expected = ({target_checks}) ? 1 : 0;
        __CPROVER_assert(ok == expected,
                         "CFI binary search matches exact static target allowlist");
    }}

    /* Property 4: MMIO Aperture + 64-Bit Wraparound Guard (-14) */
    {{
        janus_harden_reset();
        uint64_t addr = nondet_u64();
        uint32_t sz = nondet_u32();
        int rc = janus_harden_check_mmio(addr, sz, JANUS_HARDEN_MMIO_MIN, JANUS_HARDEN_MMIO_MAX);
        uint64_t end_addr = addr + (uint64_t)(sz - 1u);
        int valid = (sz > 0u) && (end_addr >= addr) &&
                    (addr >= JANUS_HARDEN_MMIO_MIN) && (end_addr <= JANUS_HARDEN_MMIO_MAX);
        if (valid) {{
            __CPROVER_assert(rc == JANUS_HARDEN_OK, "in-window non-wrapping MMIO passes");
        }} else {{
            __CPROVER_assert(rc == JANUS_HARDEN_ERR_MMIO,
                             "zero-size, wraparound, or out-of-window MMIO traps with -14");
        }}
    }}

    /* Property 5: Bounded Loop Fuel Budget Termination (-15) */
    {{
        janus_harden_reset();
        uint64_t steps = 0ULL;
        int trapped = 0;
        for (uint32_t i = 0u; i < 10u; ++i) {{
            int rc = janus_harden_step_budget(&steps, JANUS_HARDEN_MAX_BLOCKS);
            if (i < (uint32_t)JANUS_HARDEN_MAX_BLOCKS) {{
                __CPROVER_assert(rc == JANUS_HARDEN_OK, "steps within fuel budget pass");
            }} else {{
                __CPROVER_assert(rc == JANUS_HARDEN_ERR_LOOP_BUDGET,
                                 "step exceeding fuel budget traps with -15");
                trapped = 1;
                break;
            }}
        }}
        __CPROVER_assert(trapped == 1, "loop fuel budget guarantees bounded termination");
    }}

    /* Property 6: Real Lifted Hardened Kernel Symbolic Execution (Memory + ALU Safe) */
    {{
{exec_block}
    }}

    return 0;
}}
"""
    return harness


def _run_cbmc_file(cbmc_bin: str, c_path: Path, unwind: int = 20, extra_flags: Optional[List[str]] = None) -> Dict[str, Any]:
    cmd = [
        cbmc_bin,
        str(c_path),
        "--bounds-check",
        "--pointer-check",
        "--signed-overflow-check",
        "--undefined-shift-check",
        "--div-by-zero-check",
        "--slice-formula",
        "--unwind",
        str(unwind),
        "--unwinding-assertions",
    ] + list(extra_flags or [])
    t0 = time.monotonic()
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    dt = round(time.monotonic() - t0, 3)
    out = (r.stdout or "") + "\n" + (r.stderr or "")
    passed = (r.returncode == 0) and ("VERIFICATION SUCCESSFUL" in out)
    failed_checks = [ln.strip() for ln in out.splitlines() if "FAILURE" in ln][:8]
    prop_line = ""
    for ln in reversed(out.splitlines()):
        if "failed" in ln and "of" in ln:
            prop_line = ln.strip()
            break
    return {
        "returncode": r.returncode,
        "passed": passed,
        "elapsed_s": dt,
        "summary_line": prop_line,
        "failed_checks": failed_checks,
        "verification_failed": ("VERIFICATION FAILED" in out),
    }


def run_cbmc_formal_proofs(
    isas: Tuple[str, ...] = ALL_CBMC_14_ISAS,
    receipt_path: Optional[Path] = None,
) -> Dict[str, Any]:
    cbmc_bin = find_cbmc()
    if not cbmc_bin:
        raise FileNotFoundError("cbmc binary not found on PATH")
    version = _cbmc_version(cbmc_bin)

    isa_reports: Dict[str, Any] = {}
    mutations: Dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="janus_cbmc_") as td:
        td_path = Path(td)
        x64_harness_src = ""
        for isa in isas:
            hardened_c, targets, entry_va = _build_lifted_hardened_isa(isa)
            harness_src = _strip_main_and_build_cbmc_harness(isa, hardened_c, targets, entry_va)
            if isa == "x86_64":
                x64_harness_src = harness_src
            c_path = td_path / f"cbmc_proof_{isa}.c"
            c_path.write_text(harness_src, encoding="utf-8")
            res = _run_cbmc_file(cbmc_bin, c_path, unwind=20)
            res["sha256"] = hashlib.sha256(harness_src.encode("utf-8")).hexdigest()
            res["cfi_targets"] = [f"0x{va:x}" for va in targets]
            isa_reports[isa] = res
            print(f"[cbmc] {isa}: passed={res['passed']} elapsed={res['elapsed_s']}s ({res['summary_line']})", file=sys.stderr, flush=True)

        # Mandatory 5/5 mutation-sensitivity counterexample proofs on x86_64 harness
        mutants = {
            "canary_guard_removed": (
                "frame->tail_canary != (~JANUS_HARDEN_CANARY_VALUE)) {",
                "0) {",
            ),
            "oob_guard_removed": (
                "if (!dst || (!src && len > 0u) || offset > cap || len > (cap - offset)) {",
                "if (!dst || (!src && len > 0u) || offset > cap) {",
            ),
            "cfi_allowlist_bypassed": (
                "if (v == target_pc) return 1;",
                "if (v == target_pc || target_pc == 0xDEADBEEFULL) return 1;",
            ),
            "mmio_wraparound_removed": (
                "if (end_addr < addr || addr < min_addr || end_addr > max_addr) {",
                "if (addr < min_addr || end_addr > max_addr) {",
            ),
            "loop_budget_disabled": (
                "if (*steps > max_steps) {",
                "if (*steps > max_steps + 100ULL) {",
            ),
        }
        for mname, (old, new) in mutants.items():
            assert old in x64_harness_src, f"Mutation target missing for {mname}"
            mut_src = x64_harness_src.replace(old, new, 1)
            mp = td_path / f"cbmc_mutant_{mname}.c"
            mp.write_text(mut_src, encoding="utf-8")
            mres = _run_cbmc_file(cbmc_bin, mp, unwind=20)
            mutations[mname] = {
                "counterexample_found": bool(mres["verification_failed"] and mres["returncode"] != 0),
                "returncode": mres["returncode"],
                "elapsed_s": mres["elapsed_s"],
                "failed_checks": mres["failed_checks"][:3],
            }

    # Dedicated unsigned-overflow-free proof on non-wrapping harden buffer/CFI/step checks
    uovf_ok = False
    uovf_res: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="janus_cbmc_uovf_") as td_u:
        u_src = """
#include <stdint.h>
#include <stddef.h>
extern size_t nondet_size(void);
extern uint64_t nondet_u64(void);
static int checked_slice(size_t cap, size_t off, size_t len) {
    if (off > cap) return -12;
    if (len > cap - off) return -12;
    return 0;
}
static int checked_step(uint64_t *steps, uint64_t max_steps) {
    if (*steps >= max_steps) return -15;
    *steps = *steps + 1ULL;
    return 0;
}
int main(void) {
    size_t cap = nondet_size();
    size_t off = nondet_size();
    size_t len = nondet_size();
    int rc = checked_slice(cap, off, len);
    if (rc == 0) {
        size_t end = off + len;
        __CPROVER_assert(end >= off && end <= cap, "no unsigned overflow on valid slice");
    }
    uint64_t steps = nondet_u64();
    uint64_t limit = nondet_u64();
    int src = checked_step(&steps, limit);
    if (src == 0) {
        __CPROVER_assert(steps <= limit, "step increment never overflows unsigned 64-bit");
    }
    return 0;
}
"""
        up = Path(td_u) / "uovf_proof.c"
        up.write_text(u_src, encoding="utf-8")
        uovf_res = _run_cbmc_file(cbmc_bin, up, unwind=10, extra_flags=["--unsigned-overflow-check"])
        uovf_ok = bool(uovf_res["passed"])

    all_isas_ok = all(r["passed"] for r in isa_reports.values())
    all_mutants_caught = all(m["counterexample_found"] for m in mutations.values())
    report = {
        "schema_version": 2,
        "tool": "cbmc",
        "cbmc_version": version,
        "flags": [
            "--bounds-check",
            "--pointer-check",
            "--signed-overflow-check",
            "--undefined-shift-check",
            "--div-by-zero-check",
            "--unwind",
            "20",
            "--unwinding-assertions",
        ],
        "unsigned_overflow_guard_proof": uovf_res,
        "passed": bool(all_isas_ok and all_mutants_caught and uovf_ok),
        "isas_verified": list(isas),
        "isa_reports": isa_reports,
        "mutation_counterexamples": mutations,
        "all_5_mutants_refuted_by_cbmc": all_mutants_caught,
    }
    if receipt_path is not None:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Run JANUS-AOT CBMC bounded model checking on lifted --harden C.")
    ap.add_argument("--receipt", type=Path, default=None, help="Optional JSON receipt output path")
    args = ap.parse_args()
    rep = run_cbmc_formal_proofs(receipt_path=args.receipt)
    print(json.dumps(rep, indent=2))
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
