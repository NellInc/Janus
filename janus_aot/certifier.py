"""19-ISA hardware-faithful differential & semantic certifier for JANUS-AOT.

Runs 19 JANUS-AOT CPU architecture suites across Windows, Apple, Linux, Unix, and Big Iron:
  1. x86-32 (`lift_x86`): 313 NASM-assembled forms x 16 states (Rosetta 2) or 55 forms (Rosetta-free QEMU TCG)
     vs `clang -arch arm64 -O2` lifted C + 1-bit CF mutation control.
  2. x86-64 (`lift_x64`): 347 NASM-assembled [BITS 64] forms x 16 states (Rosetta 2) or 55 forms (QEMU TCG)
     vs `clang -arch arm64 -O2` lifted C across 8 full 64-bit GPRs, defined RFLAGS, and 256 B memory + mutation.
  3. ARM64 (`lift_arm64`): 90 clang-assembled AArch64 forms x 16 states (1,440 executions) on Apple Silicon
     hardware vs `lift_arm64_driver` lifted C across x0..x7, NZCV flags, and 256 B memory + mutation.
  4. 16 additional ISA semantic & differential suites executed natively on ARM64 `-O2`, each with an
     assertion-guarded mutation control: `mips_le` (10), `alpha_le` (8), `ppc_le` (5), `ia64` (8),
     `arm32` (8), `x86_16` (8), `m68k` (6), `ppc_be` (8), `riscv64` (8), `mos6502` (8),
     `sparc` V8 (8), `sparc64` V9 (8), `pdp11` 1975 Unix V7 (8), `z80` 1974 CP/M-80 (8),
     `mips_be` SGI IRIX (8), and `s390x` IBM z/Architecture (8).

The semantic runners check each case, including the exact machine values
affected by each mutation. A case-name match alone earns no mutation credit.

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import random
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    PdataFunc,
    SectionInfo,
)
from .lift_6502 import (
    assemble_6502,
    build_apple2_6502_ne2000_rom,
    expected_apple2_arp_frame,
    lift_6502_driver,
    package_apple2_dos33_bin,
    run_6502_cpu,
)
from .lift_alpha import lift_alpha_driver
from .lift_arm32 import lift_arm32_driver
from .lift_arm64 import lift_arm64_driver
from .lift_ia64 import lift_ia64_driver
from .lift_m68k import build_system7_68k_ne2000_drvr, lift_m68k_driver
from .lift_mips import lift_mips_driver
from .lift_ppc import lift_ppc_driver
from .lift_ppc_be import lift_ppc_be_driver
from .lift_riscv64 import lift_riscv64_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver
from .lift_x86_16 import lift_x86_16_driver


CF = 0x0001
PF = 0x0004
AF = 0x0010
ZF = 0x0040
SF = 0x0080
DF = 0x0400
OF = 0x0800

ARITH_ALL = CF | PF | AF | ZF | SF | OF
ARITH_NO_AF = CF | PF | ZF | SF | OF
INC_DEC_FLAGS = PF | AF | ZF | SF | OF
SHIFT_1_FLAGS = CF | PF | ZF | SF | OF
SHIFT_N_FLAGS = CF | PF | ZF | SF
MUL_FLAGS = CF | OF
ROT_1_FLAGS = CF | OF
ROT_N_FLAGS = CF
NO_FLAGS = 0


@dataclass
class FormSpec:
    name: str
    asm_32: str          # NASM [BITS 32] snippet for lifter (ends before ret)
    asm_64: str          # Equivalent NASM [BITS 64] snippet for Rosetta oracle
    flag_mask: int       # Defined EFLAGS bits per Intel SDM
    mem_op: bool = False # If True, uses memory buffer at [edi] (32) / [r12] (64)
    is_branch: bool = False
    safe_div: int = 0    # 0=none, 8/16/32=clamp divisor & dividend to avoid #DE


def build_form_catalog() -> List[FormSpec]:
    """Build a broad, Intel-SDM-calibrated catalog of x86-32 instruction forms."""
    forms: List[FormSpec] = []

    def add(name: str, insn: str, mask: int, asm64: Optional[str] = None,
            is_branch: bool = False, safe_div: int = 0) -> None:
        forms.append(FormSpec(
            name=name,
            asm_32=insn,
            asm_64=asm64 if asm64 is not None else insn,
            flag_mask=mask,
            is_branch=is_branch,
            safe_div=safe_div,
        ))

    # --- 32-bit, 16-bit, 8-bit binary ALU ---
    for op, mask in [
        ("add", ARITH_ALL), ("adc", ARITH_ALL), ("sub", ARITH_ALL), ("sbb", ARITH_ALL),
        ("cmp", ARITH_ALL), ("and", ARITH_NO_AF), ("or", ARITH_NO_AF),
        ("xor", ARITH_NO_AF), ("test", ARITH_NO_AF),
    ]:
        add(f"{op}_r32_r32", f"{op} eax, ebx", mask)
        add(f"{op}_r32_imm8", f"{op} eax, 0x37", mask)
        add(f"{op}_r32_imm32", f"{op} edx, 0x80000015", mask)
        add(f"{op}_r16_r16", f"{op} ax, bx", mask)
        add(f"{op}_r16_imm16", f"{op} cx, 0x7fff", mask)
        add(f"{op}_r8l_r8l", f"{op} al, bl", mask)
        add(f"{op}_r8h_r8l", f"{op} ah, cl", mask)
        add(f"{op}_r8l_imm8", f"{op} dl, 0x85", mask)

    # --- Unary ALU: inc, dec, neg, not ---
    for op, mask in [("inc", INC_DEC_FLAGS), ("dec", INC_DEC_FLAGS), ("neg", ARITH_ALL), ("not", NO_FLAGS)]:
        add(f"{op}_r32", f"{op} eax", mask)
        add(f"{op}_r16", f"{op} bx", mask)
        add(f"{op}_r8l", f"{op} cl", mask)
        add(f"{op}_r8h", f"{op} dh", mask)

    # --- Shifts & rotates (count 1, fixed imm, CL) ---
    for op in ("shl", "shr", "sar"):
        add(f"{op}_r32_1", f"{op} eax, 1", SHIFT_1_FLAGS)
        add(f"{op}_r32_5", f"{op} ebx, 5", SHIFT_N_FLAGS)
        add(f"{op}_r32_cl", f"{op} eax, cl", NO_FLAGS)  # flags depend on cl==0 vs >0
        add(f"{op}_r16_1", f"{op} ax, 1", SHIFT_1_FLAGS)
        add(f"{op}_r16_3", f"{op} dx, 3", SHIFT_N_FLAGS)
        add(f"{op}_r8l_1", f"{op} al, 1", SHIFT_1_FLAGS)
        add(f"{op}_r8h_1", f"{op} ah, 1", SHIFT_1_FLAGS)
        add(f"{op}_r8l_3", f"{op} bl, 3", SHIFT_N_FLAGS)

    for op in ("rol", "ror", "rcl", "rcr"):
        add(f"{op}_r32_1", f"{op} eax, 1", ROT_1_FLAGS)
        add(f"{op}_r32_7", f"{op} ebx, 7", ROT_N_FLAGS)
        add(f"{op}_r16_1", f"{op} ax, 1", ROT_1_FLAGS)
        add(f"{op}_r8l_1", f"{op} al, 1", ROT_1_FLAGS)

    # --- Double-precision shifts ---
    add("shld_r32_r32_1", "shld eax, ebx, 1", SHIFT_1_FLAGS)
    add("shld_r32_r32_7", "shld eax, ebx, 7", SHIFT_N_FLAGS)
    add("shrd_r32_r32_1", "shrd eax, ebx, 1", SHIFT_1_FLAGS)
    add("shrd_r32_r32_7", "shrd eax, ebx, 7", SHIFT_N_FLAGS)
    add("shld_r16_r16_1", "shld ax, bx, 1", SHIFT_1_FLAGS)
    add("shrd_r16_r16_1", "shrd ax, bx, 1", SHIFT_1_FLAGS)

    # --- Multiply & Divide ---
    add("mul_r32", "mul ebx", MUL_FLAGS)
    add("mul_r16", "mul bx", MUL_FLAGS)
    add("mul_r8l", "mul bl", MUL_FLAGS)
    add("imul_1op_r32", "imul ebx", MUL_FLAGS)
    add("imul_1op_r16", "imul bx", MUL_FLAGS)
    add("imul_1op_r8l", "imul bl", MUL_FLAGS)
    add("imul_2op_r32", "imul eax, ebx", MUL_FLAGS)
    add("imul_2op_r16", "imul ax, bx", MUL_FLAGS)
    add("imul_3op_r32_imm", "imul eax, ebx, -17", MUL_FLAGS)
    add("imul_3op_r16_imm", "imul ax, bx, 1234", MUL_FLAGS)
    add("div_r32", "div ebx", NO_FLAGS, safe_div=32)
    add("idiv_r32", "idiv ebx", NO_FLAGS, safe_div=32)
    add("div_r16", "div bx", NO_FLAGS, safe_div=16)
    add("idiv_r16", "idiv bx", NO_FLAGS, safe_div=16)
    add("div_r8l", "div bl", NO_FLAGS, safe_div=8)
    add("idiv_r8l", "idiv bl", NO_FLAGS, safe_div=8)

    # --- Bit test & bit scan ---
    for op in ("bt", "bts", "btr", "btc"):
        add(f"{op}_r32_imm", f"{op} eax, 13", CF)
        add(f"{op}_r32_r32", f"{op} eax, ecx", CF)
        add(f"{op}_r16_imm", f"{op} ax, 9", CF)
    add("bsf_r32_r32", "bsf eax, ebx", ZF)
    add("bsr_r32_r32", "bsr eax, ebx", ZF)

    # --- Data movement, sign/zero extend, byte swap, xchg, xadd, cmpxchg ---
    add("movzx_r32_r8l", "movzx eax, bl", NO_FLAGS)
    add("movzx_r32_r8h", "movzx eax, bh", NO_FLAGS)
    add("movzx_r32_r16", "movzx eax, bx", NO_FLAGS)
    add("movsx_r32_r8l", "movsx eax, bl", NO_FLAGS)
    add("movsx_r32_r8h", "movsx eax, bh", NO_FLAGS)
    add("movsx_r32_r16", "movsx eax, bx", NO_FLAGS)
    add("cdq", "cdq", NO_FLAGS)
    add("cwde", "cwde", NO_FLAGS)
    add("cbw", "cbw", NO_FLAGS)
    add("cwd", "cwd", NO_FLAGS)
    add("bswap_r32", "bswap eax", NO_FLAGS)
    add("lea_sib", "lea eax, [ebx + ecx*4 + 0x1234]", NO_FLAGS)
    add("xchg_r32_r32", "xchg eax, ebx", NO_FLAGS)
    add("xchg_r16_r16", "xchg ax, dx", NO_FLAGS)
    add("xchg_r8_r8", "xchg al, bh", NO_FLAGS)
    add("xadd_r32_r32", "xadd eax, ebx", ARITH_ALL)
    add("xadd_r16_r16", "xadd ax, bx", ARITH_ALL)
    add("xadd_r8_r8", "xadd al, bl", ARITH_ALL)
    # Note: on Rosetta, cmpxchg updates ZF cleanly (Rosetta differs from Intel SDM on
    # some non-ZF flags for cmpxchg as noted in ARM64 benchmarks), so certify ZF + register swap.
    add("cmpxchg_r32_r32", "cmpxchg ebx, ecx", ZF)
    add("cmpxchg_r8_r8", "cmpxchg bl, cl", ZF)

    # --- Flag ops ---
    add("clc", "clc", CF)
    add("stc", "stc", CF)
    add("cmc", "cmc", CF)
    add("cld", "cld", DF)
    add("std", "std", DF)

    # --- All 16 condition codes for SETcc, CMOVcc, and Jcc ---
    ccs = [
        "o", "no", "b", "ae", "e", "ne", "be", "a",
        "s", "ns", "p", "np", "l", "ge", "le", "g",
    ]
    for cc in ccs:
        add(f"set{cc}_al", f"set{cc} al", NO_FLAGS)
        add(f"cmov{cc}_eax_ebx", f"cmov{cc} eax, ebx", NO_FLAGS)
        add(
            f"j{cc}_branch",
            f"j{cc} .taken\nmov eax, 0x11111111\njmp .done\n.taken:\nmov eax, 0x22222222\n.done:",
            NO_FLAGS,
            is_branch=True,
        )

    # --- Memory ALU & String operations (address in EDI/ESI mapped to 256-byte scratch) ---
    for name, asm32, asm64, mask in [
        ("mem_add_r32", "add dword [edi + 16], eax", "add dword [r12 + 16], eax", ARITH_ALL),
        ("mem_sub_r16", "sub word [edi + 24], bx", "sub word [r12 + 24], bx", ARITH_ALL),
        ("mem_xor_r8", "xor byte [edi + 31], cl", "xor byte [r12 + 31], cl", ARITH_NO_AF),
        ("mem_inc_32", "inc dword [edi + 40]", "inc dword [r12 + 40]", INC_DEC_FLAGS),
        ("mem_xchg_32", "xchg dword [edi + 48], eax", "xchg dword [r12 + 48], eax", NO_FLAGS),
        ("mem_bts_imm", "bts dword [edi + 64], 19", "bts dword [r12 + 64], 19", CF),
        ("mem_btr_imm", "btr dword [edi + 68], 7", "btr dword [r12 + 68], 7", CF),
        ("mem_shl_imm", "shl dword [edi + 72], 1", "shl dword [r12 + 72], 1", SHIFT_1_FLAGS),
        ("mem_adc_r32", "adc dword [edi + 80], ebx", "adc dword [r12 + 80], ebx", ARITH_ALL),
        ("mem_sbb_r32", "sbb dword [edi + 84], ecx", "sbb dword [r12 + 84], ecx", ARITH_ALL),
        ("mem_neg_32",  "neg dword [edi + 88]", "neg dword [r12 + 88]", ARITH_ALL),
        ("mem_not_32",  "not dword [edi + 92]", "not dword [r12 + 92]", NO_FLAGS),
        ("mem_dec_16",  "dec word [edi + 96]", "dec word [r12 + 96]", INC_DEC_FLAGS),
        ("mem_btc_imm", "btc dword [edi + 100], 11", "btc dword [r12 + 100], 11", CF),
        ("mem_ror_1",   "ror dword [edi + 104], 1", "ror dword [r12 + 104], 1", ROT_1_FLAGS),
        ("mem_sar_1",   "sar dword [edi + 108], 1", "sar dword [r12 + 108], 1", SHIFT_1_FLAGS),
        ("mem_xadd_32", "xadd dword [edi + 112], eax", "xadd dword [r12 + 112], eax", ARITH_ALL),
        ("mem_cmpxchg_32", "cmpxchg dword [edi + 116], ecx", "cmpxchg dword [r12 + 116], ecx", ZF),
        # String instructions (DF=0 and DF=1, operating cleanly inside the 256-byte scratch at [edi]/[r12])
        ("str_stosb_df0", "cld\nadd edi, 16\nstosb\nsub edi, 17", "cld\nlea rdi, [r12 + 16]\nstosb\nsub rdi, r12", NO_FLAGS),
        ("str_stosw_df0", "cld\nadd edi, 16\nstosw\nsub edi, 18", "cld\nlea rdi, [r12 + 16]\nstosw\nsub rdi, r12", NO_FLAGS),
        ("str_stosd_df0", "cld\nadd edi, 16\nstosd\nsub edi, 20", "cld\nlea rdi, [r12 + 16]\nstosd\nsub rdi, r12", NO_FLAGS),
        ("str_stosb_df1", "std\nadd edi, 32\nstosb\ncld", "std\nlea rdi, [r12 + 32]\nstosb\ncld", NO_FLAGS),
        ("str_stosd_df1", "std\nadd edi, 32\nstosd\ncld", "std\nlea rdi, [r12 + 32]\nstosd\ncld", NO_FLAGS),
        ("str_rep_stosb", "cld\nadd edi, 8\nand ecx, 15\nrep stosb", "cld\nlea rdi, [r12 + 8]\nand ecx, 15\nrep stosb", NO_FLAGS),
        ("str_rep_stosw", "cld\nadd edi, 8\nand ecx, 15\nrep stosw", "cld\nlea rdi, [r12 + 8]\nand ecx, 15\nrep stosw", NO_FLAGS),
        ("str_rep_stosd", "cld\nadd edi, 8\nand ecx, 15\nrep stosd", "cld\nlea rdi, [r12 + 8]\nand ecx, 15\nrep stosd", NO_FLAGS),
        ("str_rep_stosd_df1", "std\nadd edi, 96\nand ecx, 7\nrep stosd\ncld", "std\nlea rdi, [r12 + 96]\nand ecx, 7\nrep stosd\ncld", NO_FLAGS),
        ("str_movsb_df0", "cld\nlea esi, [edi + 4]\nadd edi, 64\nmovsb\nmov esi, 0", "cld\nlea rsi, [r12 + 4]\nlea rdi, [r12 + 64]\nmovsb\nmov esi, 0", NO_FLAGS),
        ("str_movsw_df0", "cld\nlea esi, [edi + 4]\nadd edi, 64\nmovsw\nmov esi, 0", "cld\nlea rsi, [r12 + 4]\nlea rdi, [r12 + 64]\nmovsw\nmov esi, 0", NO_FLAGS),
        ("str_movsd_df0", "cld\nlea esi, [edi + 4]\nadd edi, 64\nmovsd\nmov esi, 0", "cld\nlea rsi, [r12 + 4]\nlea rdi, [r12 + 64]\nmovsd\nmov esi, 0", NO_FLAGS),
        ("str_rep_movsb", "cld\nlea esi, [edi + 4]\nadd edi, 80\nand ecx, 15\nrep movsb\nmov esi, 0", "cld\nlea rsi, [r12 + 4]\nlea rdi, [r12 + 80]\nand ecx, 15\nrep movsb\nmov esi, 0", NO_FLAGS),
        ("str_rep_movsw", "cld\nlea esi, [edi + 4]\nadd edi, 80\nand ecx, 15\nrep movsw\nmov esi, 0", "cld\nlea rsi, [r12 + 4]\nlea rdi, [r12 + 80]\nand ecx, 15\nrep movsw\nmov esi, 0", NO_FLAGS),
        ("str_rep_movsd", "cld\nlea esi, [edi + 4]\nadd edi, 80\nand ecx, 15\nrep movsd\nmov esi, 0", "cld\nlea rsi, [r12 + 4]\nlea rdi, [r12 + 80]\nand ecx, 15\nrep movsd\nmov esi, 0", NO_FLAGS),
        ("str_rep_movsb_df1", "std\nlea esi, [edi + 40]\nadd edi, 120\nand ecx, 15\nrep movsb\ncld\nmov esi, 0", "std\nlea rsi, [r12 + 40]\nlea rdi, [r12 + 120]\nand ecx, 15\nrep movsb\ncld\nmov esi, 0", NO_FLAGS),
        ("str_lodsb_df0", "cld\nlea esi, [edi + 12]\nlodsb\nmov esi, 0", "cld\nlea rsi, [r12 + 12]\nlodsb\nmov esi, 0", NO_FLAGS),
        ("str_lodsw_df0", "cld\nlea esi, [edi + 12]\nlodsw\nmov esi, 0", "cld\nlea rsi, [r12 + 12]\nlodsw\nmov esi, 0", NO_FLAGS),
        ("str_lodsd_df0", "cld\nlea esi, [edi + 12]\nlodsd\nmov esi, 0", "cld\nlea rsi, [r12 + 12]\nlodsd\nmov esi, 0", NO_FLAGS),
        ("str_cmpsb_df0", "cld\nlea esi, [edi + 8]\nadd edi, 16\ncmpsb\nmov esi, 0", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 16]\ncmpsb\nmov esi, 0", ARITH_ALL),
        ("str_cmpsd_df0", "cld\nlea esi, [edi + 8]\nadd edi, 16\ncmpsd\nmov esi, 0", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 16]\ncmpsd\nmov esi, 0", ARITH_ALL),
        ("str_scasb_df0", "cld\nadd edi, 16\nscasb", "cld\nlea rdi, [r12 + 16]\nscasb", ARITH_ALL),
        ("str_scasd_df0", "cld\nadd edi, 16\nscasd", "cld\nlea rdi, [r12 + 16]\nscasd", ARITH_ALL),
        ("str_repe_cmpsb", "cld\nlea esi, [edi + 8]\nadd edi, 8\nand ecx, 7\nor ecx, 1\nrepe cmpsb\nmov esi, 0", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 8]\nand ecx, 7\nor ecx, 1\nrepe cmpsb\nmov esi, 0", ZF),
        ("str_repne_scasb", "cld\nadd edi, 4\nand ecx, 15\nor ecx, 1\nrepne scasb", "cld\nlea rdi, [r12 + 4]\nand ecx, 15\nor ecx, 1\nrepne scasb", ZF),
        ("xlatb_mem", "mov ebx, edi\nand eax, 0xff\nxlatb\nmov ebx, 0", "mov rbx, r12\nand eax, 0xff\nxlatb\nmov ebx, 0", NO_FLAGS),
    ]:
        forms.append(FormSpec(name=name, asm_32=asm32, asm_64=asm64, flag_mask=mask, mem_op=True))

    # --- Stack frames, loops, flag transfer, and extra register forms ---
    add("sahf_lahf", "sahf\nlahf", CF | PF | AF | ZF | SF)
    add("push_pop_r32", "push eax\npush ebx\npop ecx\npop edx", NO_FLAGS,
        asm64="push rax\npush rbx\npop rcx\npop rdx")
    add("push_pop_imm", "push 0x12345678\npop eax", NO_FLAGS,
        asm64="push 0x12345678\npop rax")
    add("enter_leave_0", "enter 16, 0\nmov eax, 0x55aa1234\nleave", NO_FLAGS)
    add("loop_cnt", "and ecx, 7\nor ecx, 1\nxor eax, eax\n.lp:\nadd eax, 3\nloop .lp", ARITH_ALL)
    add("loope_cnt", "and ecx, 7\nor ecx, 1\nxor eax, eax\n.lp:\ninc eax\ntest eax, 0\nloope .lp", ZF)
    add("loopne_cnt", "and ecx, 7\nor ecx, 1\nxor eax, eax\n.lp:\ninc eax\ncmp eax, 3\nloopne .lp", ZF)
    add("jecxz_zero", "and ecx, 1\njecxz .z\nmov eax, 0xaaaaaaaa\njmp .d\n.z:\nmov eax, 0x55555555\n.d:", NO_FLAGS,
        asm64="and ecx, 1\njrcxz .z\nmov eax, 0xaaaaaaaa\njmp .d\n.z:\nmov eax, 0x55555555\n.d:", is_branch=True)
    for op in ("rol", "ror", "shl", "shr", "sar"):
        add(f"{op}_r16_5", f"{op} bx, 5", ROT_N_FLAGS if op in ("rol", "ror") else SHIFT_N_FLAGS)
        add(f"{op}_r8l_5", f"{op} dl, 5", ROT_N_FLAGS if op in ("rol", "ror") else SHIFT_N_FLAGS)
    for op in ("adc", "sbb"):
        add(f"{op}_r8h_r8h", f"{op} ah, bh", ARITH_ALL)
        add(f"{op}_r16_imm8", f"{op} dx, 0x17", ARITH_ALL)
    add("shld_r32_cl", "and ecx, 15\nor ecx, 1\nshld eax, ebx, cl", SHIFT_N_FLAGS)
    add("shrd_r32_cl", "and ecx, 15\nor ecx, 1\nshrd eax, ebx, cl", SHIFT_N_FLAGS)
    add("bt_r16_r16", "bt ax, cx", CF)
    add("bts_r16_r16", "bts ax, cx", CF)
    add("btr_r16_r16", "btr ax, cx", CF)
    add("btc_r16_r16", "btc ax, cx", CF)
    add("bsf_r16_r16", "bsf ax, bx", ZF)
    add("bsr_r16_r16", "bsr ax, bx", ZF)
    add("lea_scale2", "lea eax, [ebx + ecx*2 - 0x77]", NO_FLAGS)
    add("lea_scale8", "lea edx, [esi + ebx*8 + 0x100]", NO_FLAGS)

    return forms


def _assemble_nasm(bits: int, body: str) -> bytes:
    src = f"[BITS {bits}]\n{body}\nret\n"
    with tempfile.NamedTemporaryFile("w", suffix=".asm", delete=False) as tf:
        tf.write(src)
        asm_path = tf.name
    bin_path = asm_path + ".bin"
    try:
        p = subprocess.run(["nasm", "-f", "bin", asm_path, "-o", bin_path], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"NASM failed ({bits}-bit) for:\n{src}\n{p.stderr}")
        return Path(bin_path).read_bytes()
    finally:
        for fp in (asm_path, bin_path):
            if os.path.exists(fp):
                os.unlink(fp)


def _generate_states(n: int = 16, seed: int = 0x20261206) -> List[Dict[str, object]]:
    rng = random.Random(seed)
    edge_vals = [
        0x00000000, 0x00000001, 0x0000007F, 0x00000080,
        0x000000FF, 0x00007FFF, 0x00008000, 0x0000FFFF,
        0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x12345678,
        0x87654321, 0x00000100, 0xFFFFFF80, 0x0F0F0F0F,
    ]
    states = []
    for i in range(n):
        if i < 6:
            regs = [edge_vals[(i * 3 + j) % len(edge_vals)] for j in range(6)]
        else:
            regs = [rng.getrandbits(32) for _ in range(6)]
        # Build diverse EFLAGS combinations (CF, PF, AF, ZF, SF, OF, DF)
        fl = 0x202  # IF=1, bit1=1
        for bit_idx, bit_val in enumerate([CF, PF, AF, ZF, SF, OF]):
            if ((i >> bit_idx) ^ rng.getrandbits(1)) & 1:
                fl |= bit_val
        mem = bytes(rng.getrandbits(8) for _ in range(256))
        states.append({"regs": regs, "eflags": fl, "mem": mem})
    return states


def _sanitize_state_for_form(form: FormSpec, st: Dict[str, object]) -> Tuple[List[int], int]:
    regs = list(st["regs"])  # [eax, ecx, edx, ebx, esi, edi]
    fl = int(st["eflags"])
    if form.safe_div == 32:
        # Avoid #DE (divide by zero or quotient overflow)
        regs[3] = (regs[3] & 0x0000FFFF) | 0x00010003  # ebx in [0x10003..0x1FFFF]
        regs[2] = 0 if "idiv" not in form.name else (0 if (regs[0] & 0x80000000) == 0 else 0xFFFFFFFF)
        if "idiv" in form.name:
            regs[0] = (regs[0] & 0x00FFFFFF)
            regs[2] = 0
    elif form.safe_div == 16:
        regs[3] = (regs[3] & 0xFF00) | 0x0103
        regs[2] = 0
        regs[0] = (regs[0] & 0x00007FFF)
    elif form.safe_div == 8:
        regs[3] = (regs[3] & 0xFFFFFF00) | 0x37
        regs[0] = (regs[0] & 0xFFFF0000) | (regs[0] & 0x000007FF)
    return regs, fl


@dataclass
class CertReport:
    forms_tested: int
    states_per_form: int
    total_runs: int
    forms_identical: int
    forms_differ: int
    diffs: List[str]
    mutation_caught: bool


def _control_forms(forms, states, mutant, target):
    names = {f.name for f in forms}
    if states < 1 or len(names) != len(forms) or target not in names:
        raise ValueError("Missing or ambiguous certification coverage")
    return [f for f in forms if f.name == target] if mutant else forms


def _forms_passed(report, count, states):
    return (states > 0 and report.forms_tested == report.forms_identical == count > 0
            and report.states_per_form == states and report.total_runs == states * count
            and not report.forms_differ and not report.diffs)


def _carry_control_passed(clean, mutant, count, states, target):
    # A mutant run covers exactly one ADD and checks *each* state in its runner.
    import re
    if len(mutant.diffs) != 1:
        return False
    if target == "adds_x_reg":
        hit = re.fullmatch(r"adds_x_reg:state=0:nz_nat=0x([0-9a-f]+):nz_lif=0x([0-9a-f]+):x0_nat=0x([0-9a-f]+):x0_lif=0x([0-9a-f]+)", mutant.diffs[0])
        if not hit or int(hit[1], 16) ^ int(hit[2], 16) != 1 << 29 or hit[3] != hit[4]:
            return False
    else:
        hit = re.fullmatch(re.escape(target) + r"\[s=0\]: regs_arm=(\[.*?\]) regs_x(?:86|64)=(\[.*?\]) fl_arm=0x([0-9a-f]+) fl_x(?:86|64)=0x([0-9a-f]+) mem_eq=True", mutant.diffs[0])
        if not hit or hit[1] != hit[2] or int(hit[3], 16) ^ int(hit[4], 16) != 1:
            return False
    return (_forms_passed(clean, count, states)
            and mutant.forms_tested == mutant.forms_differ == len(mutant.diffs) == 1
            and mutant.forms_identical == 0 and mutant.mutation_caught
            and mutant.states_per_form == mutant.total_runs == min(states, 4))


def run_rosetta_certification(
    states_per_form: int = 16,
    inject_bug_for_mutation_test: bool = False,
) -> CertReport:
    """Certify all cataloged x86-32 forms against native Rosetta x86-64 execution."""
    forms = _control_forms(build_form_catalog(), states_per_form, inject_bug_for_mutation_test, "add_r32_r32")
    states = _generate_states(states_per_form)

    # Assemble both 32-bit (for lifter) and 64-bit (for Rosetta) machine code
    code32_list: List[bytes] = []
    code64_list: List[bytes] = []
    for f in forms:
        code32_list.append(_assemble_nasm(32, f.asm_32))
        code64_list.append(_assemble_nasm(64, f.asm_64))

    # Build a synthetic flat PE-like LoadedDriver containing all 32-bit test stubs
    base_va = 0x00100000
    stride = 0x40
    img = bytearray(stride * len(forms))
    seeds: List[int] = []
    for i, c32 in enumerate(code32_list):
        if not (len(c32) <= stride):
            raise RuntimeError('Invalid certification input: len(c32) <= stride')
        off = i * stride
        img[off : off + len(c32)] = c32
        seeds.append(base_va + off)

    drv = LoadedDriver(
        name="janus_cert_suite",
        source_path="<certifier>",
        sha256="0" * 64,
        raw_size=len(img),
        fmt="PE32",
        arch="x86_32",
        image_base=base_va,
        entry_va=seeds[0],
        image=img,
        sections=[SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
    )
    lifted = lift_x86_driver(drv, prefix="cert", extra_seeds=seeds, embed_image=False, strict=True)
    lifted_c = lifted.c_source
    if inject_bug_for_mutation_test:
        # Deliberate 1-bit defect: invert CF on add_flags to prove the certifier bites!
        mutated_c = lifted_c.replace("if (full > mask) fl |= X86_CF;", "if (full <= mask) fl |= X86_CF;", 1)
        if not (mutated_c != lifted_c):
            raise RuntimeError("Certifier mutation control replacement did not match!")
        lifted_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_cert_") as td:
        td_p = Path(td)

        # ---- Build ARM64 lifted runner ----
        arm_lines = [
            lifted_c,
            "#include <stdio.h>",
            "#include <string.h>",
            f"#define N_FORMS {len(forms)}",
            f"#define N_STATES {states_per_form}",
            "static const uint32_t FORM_VAS[N_FORMS] = { "
            + ", ".join(f"0x{va:08x}u" for va in seeds) + " };",
            "static const int FORM_MEM[N_FORMS] = { "
            + ", ".join("1" if f.mem_op else "0" for f in forms) + " };",
            "typedef struct { uint32_t regs[6]; uint32_t eflags; uint8_t mem[256]; } state_t;",
            "int main(int argc, char **argv) {",
            "    FILE *fin = fopen(argv[1], \"rb\");",
            "    FILE *fout = fopen(argv[2], \"wb\");",
            "    if (!fin || !fout) return 2;",
            "    state_t st;",
            "    uint8_t stack_buf[4096];",
            "    for (int f = 0; f < N_FORMS; ++f) {",
            "        for (int s = 0; s < N_STATES; ++s) {",
            "            if (fread(&st, sizeof(st), 1, fin) != 1) return 3;",
            "            janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
            "            janus_bus_map(&bus, 0x00200000u, 256u, st.mem, JANUS_MEM_RAM);",
            "            janus_bus_map(&bus, 0x00300000u, sizeof(stack_buf), stack_buf, JANUS_MEM_RAM);",
            "            janus_x86_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
            "            cpu.bus = &bus;",
            "            cpu.r[X86_EAX] = st.regs[0]; cpu.r[X86_ECX] = st.regs[1];",
            "            cpu.r[X86_EDX] = st.regs[2]; cpu.r[X86_EBX] = st.regs[3];",
            "            cpu.r[X86_ESI] = st.regs[4]; cpu.r[X86_EDI] = FORM_MEM[f] ? 0x00200000u : st.regs[5];",
            "            cpu.r[X86_ESP] = 0x00300800u; cpu.r[X86_EBP] = 0x00300800u;",
            "            cpu.eflags = st.eflags;",
            "            cert_call(&cpu, FORM_VAS[f]);",
            "            st.regs[0] = cpu.r[X86_EAX]; st.regs[1] = cpu.r[X86_ECX];",
            "            st.regs[2] = cpu.r[X86_EDX]; st.regs[3] = cpu.r[X86_EBX];",
            "            st.regs[4] = cpu.r[X86_ESI]; st.regs[5] = FORM_MEM[f] ? 0u : cpu.r[X86_EDI];",
            "            st.eflags = cpu.eflags;",
            "            fwrite(&st, sizeof(st), 1, fout);",
            "        }",
            "    }",
            "    fclose(fin); fclose(fout); return 0;",
            "}",
        ]
        arm_c = td_p / "cert_arm64.c"
        arm_bin = td_p / "cert_arm64"
        arm_c.write_text("\n".join(arm_lines))

        # ---- Build x86-64 Rosetta oracle ----
        # Emit all x86-64 code snippets as executable assembly functions!
        x86_asm_lines = [".text"]
        for i, c64 in enumerate(code64_list):
            x86_asm_lines.append(f".globl _stub_{i}")
            x86_asm_lines.append(".p2align 4")
            x86_asm_lines.append(f"_stub_{i}:")
            x86_asm_lines.append("    .byte " + ", ".join(f"0x{b:02x}" for b in c64))
        # Trampoline: void run_x86_stub(void *fn, uint32_t *regs6, uint32_t *eflags_io, uint8_t *mem, int mem_op)
        # SysV x64 args: rdi=fn, rsi=regs6, rdx=eflags_io, rcx=mem, r8d=mem_op
        x86_asm_lines.append(r'''
.globl _run_x86_stub
.p2align 4
_run_x86_stub:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rdi, %r10
    movq %rsi, %r11
    movq %rdx, %r13
    movq %rcx, %r12
    movl %r8d, %r14d

    /* Load input EFLAGS */
    movl (%r13), %eax
    pushq %rax
    popfq

    /* Load 32-bit GPRs */
    movl 0(%r11), %eax
    movl 4(%r11), %ecx
    movl 8(%r11), %edx
    movl 12(%r11), %ebx
    movl 16(%r11), %esi
    movl 20(%r11), %edi

    callq *%r10

    /* Capture output EFLAGS immediately */
    pushfq
    popq %r15
    cld

    /* Store output 32-bit GPRs */
    movl %eax, 0(%r11)
    movl %ecx, 4(%r11)
    movl %edx, 8(%r11)
    movl %ebx, 12(%r11)
    movl %esi, 16(%r11)
    testl %r14d, %r14d
    jz 1f
    movl $0, 20(%r11)
    jmp 2f
1:
    movl %edi, 20(%r11)
2:
    movl %r15d, (%r13)

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    retq
''')
        x86_s = td_p / "stubs_x86.s"
        x86_s.write_text("\n".join(x86_asm_lines))

        x86_c_lines = [
            "#include <stdint.h>",
            "#include <stdio.h>",
            f"#define N_FORMS {len(forms)}",
            f"#define N_STATES {states_per_form}",
            "extern void run_x86_stub(void *fn, uint32_t *regs6, uint32_t *eflags_io, uint8_t *mem, int mem_op);",
        ]
        for i in range(len(forms)):
            x86_c_lines.append(f"extern void stub_{i}(void);")
        x86_c_lines.append("static void *STUBS[N_FORMS] = { " + ", ".join(f"(void*)stub_{i}" for i in range(len(forms))) + " };")
        x86_c_lines.append("static const int FORM_MEM[N_FORMS] = { " + ", ".join("1" if f.mem_op else "0" for f in forms) + " };")
        x86_c_lines.append(r'''
typedef struct { uint32_t regs[6]; uint32_t eflags; uint8_t mem[256]; } state_t;
int main(int argc, char **argv) {
    FILE *fin = fopen(argv[1], "rb");
    FILE *fout = fopen(argv[2], "wb");
    if (!fin || !fout) return 2;
    state_t st;
    for (int f = 0; f < N_FORMS; ++f) {
        for (int s = 0; s < N_STATES; ++s) {
            if (fread(&st, sizeof(st), 1, fin) != 1) return 3;
            run_x86_stub(STUBS[f], st.regs, &st.eflags, st.mem, FORM_MEM[f]);
            fwrite(&st, sizeof(st), 1, fout);
        }
    }
    fclose(fin); fclose(fout);
    return 0;
}
''')
        x86_c = td_p / "cert_x86.c"
        x86_bin = td_p / "cert_x86"
        x86_c.write_text("\n".join(x86_c_lines))

        # Write binary input vectors
        in_path = td_p / "inputs.bin"
        with open(in_path, "wb") as fp:
            for f in forms:
                for st in states:
                    regs, fl = _sanitize_state_for_form(f, st)
                    fp.write(struct.pack("<6II", *regs, fl))
                    fp.write(st["mem"])  # type: ignore[arg-type]

        # Compile both binaries
        p1 = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(arm_c), "-o", str(arm_bin)],
            capture_output=True, text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"ARM64 cert compile failed:\n{p1.stderr}")

        p2 = subprocess.run(
            ["clang", "-arch", "x86_64", "-O1", str(x86_c), str(x86_s), "-o", str(x86_bin)],
            capture_output=True, text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"x86_64 oracle compile failed:\n{p2.stderr}")

        out_arm = td_p / "out_arm.bin"
        out_x86 = td_p / "out_x86.bin"

        r1 = subprocess.run([str(arm_bin), str(in_path), str(out_arm)], capture_output=True, text=True)
        if r1.returncode != 0:
            raise RuntimeError(f"ARM64 cert run failed ({r1.returncode}): {r1.stderr}")

        r2 = subprocess.run(["arch", "-x86_64", str(x86_bin), str(in_path), str(out_x86)], capture_output=True, text=True)
        if r2.returncode != 0:
            raise RuntimeError(f"Rosetta x86_64 oracle run failed ({r2.returncode}): {r2.stderr}")

        arm_bytes = out_arm.read_bytes()
        x86_bytes = out_x86.read_bytes()
        rec_size = 6 * 4 + 4 + 256
        if not (len(arm_bytes) == len(x86_bytes) == len(forms) * states_per_form * rec_size):
            raise RuntimeError("Incomplete Rosetta certification output")
        exact_cf = inject_bug_for_mutation_test

        diffs: List[str] = []
        identical = 0
        differ = 0
        for fi, f in enumerate(forms):
            form_ok = True
            for si in range(states_per_form):
                off = (fi * states_per_form + si) * rec_size
                ar = struct.unpack_from("<6II", arm_bytes, off)
                xr = struct.unpack_from("<6II", x86_bytes, off)
                am = arm_bytes[off + 28 : off + rec_size]
                xm = x86_bytes[off + 28 : off + rec_size]
                reg_eq = (ar[:6] == xr[:6])
                fl_eq = ((ar[6] & f.flag_mask) == (xr[6] & f.flag_mask))
                mem_eq = (am == xm)
                if inject_bug_for_mutation_test:
                    exact_cf &= reg_eq and mem_eq and ((ar[6] ^ xr[6]) & f.flag_mask) == 1
                if form_ok and not (reg_eq and fl_eq and mem_eq):
                    form_ok = False
                    diffs.append(
                        f"{f.name}[s={si}]: regs_arm={[hex(x) for x in ar[:6]]} regs_x86={[hex(x) for x in xr[:6]]} "
                        f"fl_arm=0x{ar[6] & f.flag_mask:04x} fl_x86=0x{xr[6] & f.flag_mask:04x} mem_eq={mem_eq}"
                    )
                    if not inject_bug_for_mutation_test:
                        break
            if form_ok:
                identical += 1
            else:
                differ += 1

    return CertReport(
        forms_tested=len(forms),
        states_per_form=states_per_form,
        total_runs=len(forms) * states_per_form,
        forms_identical=identical,
        forms_differ=differ,
        diffs=diffs,
        mutation_caught=exact_cf,
    )


def certify_with_mutation_control(states_per_form: int = 16) -> CertReport:
    """Run full certification AND prove mutation sensitivity by injecting a 1-bit defect."""
    rep = run_rosetta_certification(states_per_form=states_per_form, inject_bug_for_mutation_test=False)
    mut = run_rosetta_certification(states_per_form=min(states_per_form, 4), inject_bug_for_mutation_test=True)
    rep.mutation_caught = _carry_control_passed(rep, mut, len(build_form_catalog()), states_per_form, "add_r32_r32")
    return rep


# ============================================================================
# Hardware-Faithful x86-64 (PE32+) Rosetta 2 Differential Certifier
# ============================================================================

@dataclass
class X64FormSpec:
    name: str
    asm: str             # NASM [BITS 64] snippet (exact same bytes run on Rosetta & lift_x64!)
    flag_mask: int       # Defined RFLAGS bits per Intel SDM
    mem_op: bool = False # If True, R12 holds the 256-byte scratch buffer address
    is_branch: bool = False
    safe_div: int = 0    # 0=none, 8/16/32/64=clamp divisor & dividend to avoid #DE


def build_x64_form_catalog() -> List[X64FormSpec]:
    """Build a broad, Intel-SDM-calibrated catalog of x86-64 instruction forms."""
    forms: List[X64FormSpec] = []

    def add(name: str, insn: str, mask: int, mem_op: bool = False,
            is_branch: bool = False, safe_div: int = 0) -> None:
        forms.append(X64FormSpec(
            name=name, asm=insn, flag_mask=mask,
            mem_op=mem_op, is_branch=is_branch, safe_div=safe_div,
        ))

    # --- 64-bit, 32-bit (zero-extending!), 16-bit, 8-bit (incl. REX r8b/sil/dil) binary ALU ---
    for op, mask in [
        ("add", ARITH_ALL), ("adc", ARITH_ALL), ("sub", ARITH_ALL), ("sbb", ARITH_ALL),
        ("cmp", ARITH_ALL), ("and", ARITH_NO_AF), ("or", ARITH_NO_AF),
        ("xor", ARITH_NO_AF), ("test", ARITH_NO_AF),
    ]:
        add(f"{op}_r64_r64", f"{op} rax, rbx", mask)
        add(f"{op}_r64_r8", f"{op} r8, r9", mask)
        add(f"{op}_r64_imm8", f"{op} rax, 0x37", mask)
        add(f"{op}_r64_imm32", f"{op} rdx, -0x1234567", mask)
        add(f"{op}_r32_r32_zext", f"{op} eax, ebx", mask)
        add(f"{op}_r32_r9d_zext", f"{op} r8d, r9d", mask)
        add(f"{op}_r16_r16", f"{op} ax, bx", mask)
        add(f"{op}_r8l_r8l", f"{op} al, bl", mask)
        add(f"{op}_r8h_r8l", f"{op} ah, cl", mask)
        add(f"{op}_r8rex_r8rex", f"{op} r8b, sil", mask)

    # --- Unary ALU: inc, dec, neg, not ---
    for op, mask in [("inc", INC_DEC_FLAGS), ("dec", INC_DEC_FLAGS), ("neg", ARITH_ALL), ("not", NO_FLAGS)]:
        add(f"{op}_r64", f"{op} rax", mask)
        add(f"{op}_r64_r9", f"{op} r9", mask)
        add(f"{op}_r32_zext", f"{op} eax", mask)
        add(f"{op}_r16", f"{op} bx", mask)
        add(f"{op}_r8l", f"{op} cl", mask)
        add(f"{op}_r8h", f"{op} dh", mask)
        add(f"{op}_r8rex", f"{op} dil", mask)

    # --- Shifts & rotates (64-bit count&63, 32-bit zero-ext, 16-bit, 8-bit) ---
    for op in ("shl", "shr", "sar"):
        add(f"{op}_r64_1", f"{op} rax, 1", SHIFT_1_FLAGS)
        add(f"{op}_r64_7", f"{op} rbx, 7", SHIFT_N_FLAGS)
        add(f"{op}_r64_37", f"{op} r8, 37", SHIFT_N_FLAGS)
        add(f"{op}_r64_cl", f"{op} rax, cl", NO_FLAGS)
        add(f"{op}_r32_1_zext", f"{op} eax, 1", SHIFT_1_FLAGS)
        add(f"{op}_r32_5_zext", f"{op} ebx, 5", SHIFT_N_FLAGS)
        add(f"{op}_r16_1", f"{op} ax, 1", SHIFT_1_FLAGS)
        add(f"{op}_r8l_1", f"{op} al, 1", SHIFT_1_FLAGS)
        add(f"{op}_r8h_1", f"{op} ah, 1", SHIFT_1_FLAGS)
        add(f"{op}_r8rex_3", f"{op} r8b, 3", SHIFT_N_FLAGS)

    for op in ("rol", "ror"):
        add(f"{op}_r64_1", f"{op} rax, 1", ROT_1_FLAGS)
        add(f"{op}_r64_13", f"{op} rbx, 13", ROT_N_FLAGS)
        add(f"{op}_r64_41", f"{op} r8, 41", ROT_N_FLAGS)
        add(f"{op}_r32_1_zext", f"{op} eax, 1", ROT_1_FLAGS)
        add(f"{op}_r32_7_zext", f"{op} ebx, 7", ROT_N_FLAGS)
        add(f"{op}_r16_1", f"{op} ax, 1", ROT_1_FLAGS)
        add(f"{op}_r8l_1", f"{op} al, 1", ROT_1_FLAGS)

    # --- Multiply & Divide (128-bit 64x64, 32-bit zero-ext, 16-bit, 8-bit) ---
    add("mul_r64", "mul rbx", MUL_FLAGS)
    add("mul_r32_zext", "mul ebx", MUL_FLAGS)
    add("mul_r16", "mul bx", MUL_FLAGS)
    add("mul_r8l", "mul bl", MUL_FLAGS)
    add("imul_1op_r64", "imul rbx", MUL_FLAGS)
    add("imul_1op_r32_zext", "imul ebx", MUL_FLAGS)
    add("imul_1op_r16", "imul bx", MUL_FLAGS)
    add("imul_1op_r8l", "imul bl", MUL_FLAGS)
    add("imul_2op_r64", "imul rax, rbx", MUL_FLAGS)
    add("imul_2op_r32_zext", "imul eax, ebx", MUL_FLAGS)
    add("imul_2op_r16", "imul ax, bx", MUL_FLAGS)
    add("imul_3op_r64_imm", "imul rax, rbx, -17", MUL_FLAGS)
    add("imul_3op_r32_imm_zext", "imul eax, ebx, -17", MUL_FLAGS)
    add("imul_3op_r16_imm", "imul ax, bx, 1234", MUL_FLAGS)
    add("div_r64", "div rbx", NO_FLAGS, safe_div=64)
    add("idiv_r64", "idiv rbx", NO_FLAGS, safe_div=64)
    add("div_r32_zext", "div ebx", NO_FLAGS, safe_div=32)
    add("idiv_r32_zext", "idiv ebx", NO_FLAGS, safe_div=32)
    add("div_r16", "div bx", NO_FLAGS, safe_div=16)
    add("idiv_r16", "idiv bx", NO_FLAGS, safe_div=16)
    add("div_r8l", "div bl", NO_FLAGS, safe_div=8)
    add("idiv_r8l", "idiv bl", NO_FLAGS, safe_div=8)

    # --- Bit test & bit scan (64-bit, 32-bit, 16-bit) ---
    for op in ("bt", "bts", "btr", "btc"):
        add(f"{op}_r64_imm", f"{op} rax, 53", CF)
        add(f"{op}_r64_r64", f"{op} rax, rcx", CF)
        add(f"{op}_r32_imm_zext", f"{op} eax, 13", CF)
        add(f"{op}_r32_r32_zext", f"{op} eax, ecx", CF)
        add(f"{op}_r16_imm", f"{op} ax, 9", CF)
    add("bsf_r64_r64", "bsf rax, rbx", ZF)
    add("bsr_r64_r64", "bsr rax, rbx", ZF)
    add("bsf_r32_r32_zext", "bsf eax, ebx", ZF)
    add("bsr_r32_r32_zext", "bsr eax, ebx", ZF)

    # --- Data movement, sign/zero extend, movsxd, movabs, bswap, lea, xchg, xadd, cmpxchg ---
    add("movabs_r64_imm64", "mov rax, 0x0123456789abcdef", NO_FLAGS)
    add("mov_r32_r32_zext", "mov eax, ebx", NO_FLAGS)
    add("movzx_r64_r8l", "movzx rax, bl", NO_FLAGS)
    add("movzx_r64_r8rex", "movzx r8, sil", NO_FLAGS)
    add("movzx_r64_r16", "movzx rax, bx", NO_FLAGS)
    add("movzx_r32_r8h_zext", "movzx eax, bh", NO_FLAGS)
    add("movsx_r64_r8l", "movsx rax, bl", NO_FLAGS)
    add("movsx_r64_r16", "movsx rax, bx", NO_FLAGS)
    add("movsx_r32_r8l_zext", "movsx eax, bl", NO_FLAGS)
    add("movsxd_r64_r32", "movsxd rax, ebx", NO_FLAGS)
    add("movsxd_r8_r9d", "movsxd r8, r9d", NO_FLAGS)
    add("cbw", "cbw", NO_FLAGS)
    add("cwde_zext", "cwde", NO_FLAGS)
    add("cdqe", "cdqe", NO_FLAGS)
    add("cwd", "cwd", NO_FLAGS)
    add("cdq_zext", "cdq", NO_FLAGS)
    add("cqo", "cqo", NO_FLAGS)
    add("bswap_r64", "bswap rax", NO_FLAGS)
    add("bswap_r32_zext", "bswap eax", NO_FLAGS)
    add("lea_r64_sib", "lea rax, [rbx + rcx*4 + 0x1234]", NO_FLAGS)
    add("lea_r32_sib_zext", "lea eax, [rbx + rcx*8 - 0x77]", NO_FLAGS)
    add("xchg_r64_r64", "xchg rax, r8", NO_FLAGS)
    add("xchg_r32_r32_zext", "xchg eax, ebx", NO_FLAGS)
    add("xchg_r16_r16", "xchg ax, dx", NO_FLAGS)
    add("xchg_r8_r8", "xchg al, bh", NO_FLAGS)
    add("xadd_r64_r64", "xadd rax, rbx", ARITH_ALL)
    add("xadd_r32_r32_zext", "xadd eax, ebx", ARITH_ALL)
    add("xadd_r16_r16", "xadd ax, bx", ARITH_ALL)
    add("xadd_r8_r8", "xadd al, bl", ARITH_ALL)
    add("cmpxchg_r64_r64", "cmpxchg rbx, rcx", ZF)
    add("cmpxchg_r32_r32_zext", "cmpxchg ebx, ecx", ZF)
    add("cmpxchg_r8_r8", "cmpxchg bl, cl", ZF)

    # --- Flag ops & 64-bit stack ---
    add("clc", "clc", CF)
    add("stc", "stc", CF)
    add("cmc", "cmc", CF)
    add("cld", "cld", DF)
    add("std", "std", DF)
    add("sahf_lahf", "sahf\nlahf", CF | PF | AF | ZF | SF)
    add("push_pop_r64", "push rax\npush r8\npop r9\npop rdx", NO_FLAGS)
    add("push_pop_imm32_sext", "push -0x123456\npop rax", NO_FLAGS)

    # --- All 16 condition codes for SETcc, CMOVcc (64-bit & 32-bit zero-ext!), and Jcc ---
    ccs = [
        "o", "no", "b", "ae", "e", "ne", "be", "a",
        "s", "ns", "p", "np", "l", "ge", "le", "g",
    ]
    for cc in ccs:
        add(f"set{cc}_r8b", f"set{cc} r8b", NO_FLAGS)
        add(f"cmov{cc}_r64_r64", f"cmov{cc} rax, rbx", NO_FLAGS)
        add(f"cmov{cc}_r32_r32_zext", f"cmov{cc} eax, ebx", NO_FLAGS)
        add(
            f"j{cc}_branch",
            f"j{cc} .taken\nmov rax, 0x1111111122222222\njmp .done\n.taken:\nmov rax, 0x3333333344444444\n.done:",
            NO_FLAGS,
            is_branch=True,
        )

    # --- Memory ALU, atomics, bit ops, movnti, RIP-relative, and 64-bit string ops ([r12] scratch) ---
    for name, asm, mask in [
        ("mem_add_r64", "add qword [r12 + 16], rax", ARITH_ALL),
        ("mem_sub_r64", "sub qword [r12 + 24], rbx", ARITH_ALL),
        ("mem_add_r32", "add dword [r12 + 16], eax", ARITH_ALL),
        ("mem_xor_r8", "xor byte [r12 + 31], r8b", ARITH_NO_AF),
        ("mem_inc_64", "inc qword [r12 + 40]", INC_DEC_FLAGS),
        ("mem_dec_64", "dec qword [r12 + 48]", INC_DEC_FLAGS),
        ("mem_neg_64", "neg qword [r12 + 56]", ARITH_ALL),
        ("mem_not_64", "not qword [r12 + 64]", NO_FLAGS),
        ("mem_shl_64_1", "shl qword [r12 + 72], 1", SHIFT_1_FLAGS),
        ("mem_sar_64_1", "sar qword [r12 + 80], 1", SHIFT_1_FLAGS),
        ("mem_ror_64_1", "ror qword [r12 + 88], 1", ROT_1_FLAGS),
        ("mem_xchg_64", "xchg qword [r12 + 96], rax", NO_FLAGS),
        ("mem_xadd_64", "xadd qword [r12 + 104], rax", ARITH_ALL),
        ("mem_cmpxchg_64", "cmpxchg qword [r12 + 112], rcx", ZF),
        ("mem_bts_64_imm", "bts qword [r12 + 120], 45", CF),
        ("mem_btr_64_imm", "btr qword [r12 + 128], 39", CF),
        ("mem_btc_64_imm", "btc qword [r12 + 136], 51", CF),
        ("mem_bts_64_reg", "and ecx, 63\nbts qword [r12 + 144], rcx", CF),
        ("mem_movnti_64", "movnti qword [r12 + 152], rax", NO_FLAGS),
        ("mem_movsxd_r64", "movsxd rax, dword [r12 + 160]", NO_FLAGS),
        # RIP-relative addressing checks (delta + RIP-relative qword load from .text!)
        ("rip_rel_lea_delta", "lea rax, [rel .p2]\nlea rbx, [rel .p1]\nsub rax, rbx\nxor rbx, rbx\njmp .end\n.p1:\ndq 0\n.p2:\ndq 0\n.end:", ARITH_ALL),
        ("rip_rel_load_qword", "mov rax, [rel .val]\njmp .end\n.val:\ndq 0x1122334455667788\n.end:", NO_FLAGS),
        # 64-bit and 32-bit string instructions (DF=0 and DF=1, inside 256-byte [r12] scratch)
        ("str_stosq_df0", "cld\nlea rdi, [r12 + 16]\nstosq\nsub rdi, r12", NO_FLAGS),
        ("str_stosq_df1", "std\nlea rdi, [r12 + 32]\nstosq\ncld\nsub rdi, r12", NO_FLAGS),
        ("str_rep_stosq", "cld\nlea rdi, [r12 + 8]\nand rcx, 7\nrep stosq\nsub rdi, r12", NO_FLAGS),
        ("str_rep_stosb", "cld\nlea rdi, [r12 + 8]\nand rcx, 15\nrep stosb\nsub rdi, r12", NO_FLAGS),
        ("str_movsq_df0", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 64]\nmovsq\nsub rsi, r12\nsub rdi, r12", NO_FLAGS),
        ("str_rep_movsq", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 80]\nand rcx, 7\nrep movsq\nsub rsi, r12\nsub rdi, r12", NO_FLAGS),
        ("str_rep_movsq_df1", "std\nlea rsi, [r12 + 64]\nlea rdi, [r12 + 160]\nand rcx, 7\nrep movsq\ncld\nsub rsi, r12\nsub rdi, r12", NO_FLAGS),
        ("str_lodsq_df0", "cld\nlea rsi, [r12 + 16]\nlodsq\nsub rsi, r12", NO_FLAGS),
        ("str_lodsd_zext", "cld\nlea rsi, [r12 + 16]\nlodsd\nsub rsi, r12", NO_FLAGS),
        ("str_cmpsq_df0", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 16]\ncmpsq\nmov rsi, 0\nmov rdi, 0", ARITH_ALL),
        ("str_scasq_df0", "cld\nlea rdi, [r12 + 16]\nscasq\nmov rdi, 0", ARITH_ALL),
        ("str_repe_cmpsb", "cld\nlea rsi, [r12 + 8]\nlea rdi, [r12 + 8]\nand rcx, 7\nor rcx, 1\nrepe cmpsb\nmov rsi, 0\nmov rdi, 0", ZF),
        ("str_repne_scasb", "cld\nlea rdi, [r12 + 4]\nand rcx, 15\nor rcx, 1\nrepne scasb\nmov rdi, 0", ZF),
    ]:
        add(name, asm, mask, mem_op=True)

    return forms


def _generate_x64_states(n: int = 16, seed: int = 0x20261207) -> List[Dict[str, object]]:
    rng = random.Random(seed)
    edge_vals = [
        0x0000000000000000, 0x0000000000000001, 0x000000007FFFFFFF, 0x0000000080000000,
        0x00000000FFFFFFFF, 0x0000000100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
        0xFFFFFFFFFFFFFFFF, 0xDEADBEEF12345678, 0xCAFEBABE87654321, 0xFFFFFFFF80000000,
        0x1122334455667788, 0x0F0F0F0F0F0F0F0F, 0x0000000000000080, 0xFFFF0000FFFF0000,
    ]
    states = []
    for i in range(n):
        if i < 6:
            # Always seed upper 32 bits non-zero on several regs to ruthlessly verify 32-bit zero-extension!
            regs = [edge_vals[(i * 3 + j) % len(edge_vals)] for j in range(8)]
            if i == 0:
                regs[0] = 0xDEADBEEF00000000
                regs[1] = 0xCAFEBABE00000005
                regs[3] = 0x1234567880000001
        else:
            regs = [rng.getrandbits(64) for _ in range(8)]
        fl = 0x202
        for bit_idx, bit_val in enumerate([CF, PF, AF, ZF, SF, OF]):
            if ((i >> bit_idx) ^ rng.getrandbits(1)) & 1:
                fl |= bit_val
        mem = bytes(rng.getrandbits(8) for _ in range(256))
        states.append({"regs": regs, "rflags": fl, "mem": mem})
    return states


def _sanitize_x64_state_for_form(form: X64FormSpec, st: Dict[str, object]) -> Tuple[List[int], int]:
    regs = list(st["regs"])  # [rax, rcx, rdx, rbx, rsi, rdi, r8, r9]
    fl = int(st["rflags"])
    if form.safe_div == 64:
        regs[3] = (regs[3] & 0x00000000FFFFFFFF) | 0x0000000100000003
        if "idiv" in form.name:
            regs[0] = (regs[0] & 0x0000FFFFFFFFFFFF)
            regs[2] = 0
        else:
            regs[2] = 0
    elif form.safe_div == 32:
        regs[3] = (regs[3] & 0xFFFFFFFF0000FFFF) | 0x00010003
        regs[2] = 0
        regs[0] = (regs[0] & 0xFFFFFFFF00FFFFFF)
    elif form.safe_div == 16:
        regs[3] = (regs[3] & 0xFFFFFFFFFFFF0000) | 0x0103
        regs[2] = regs[2] & 0xFFFFFFFFFFFF0000
        regs[0] = (regs[0] & 0xFFFFFFFFFFFF0000) | (regs[0] & 0x7FFF)
    elif form.safe_div == 8:
        regs[3] = (regs[3] & 0xFFFFFFFFFFFFFF00) | 0x37
        regs[0] = (regs[0] & 0xFFFFFFFFFFFF0000) | (regs[0] & 0x07FF)
    return regs, fl


def run_rosetta_x64_certification(
    states_per_form: int = 16,
    inject_bug_for_mutation_test: bool = False,
) -> CertReport:
    """Certify all cataloged x86-64 forms (exact same machine code bytes) against Rosetta 2."""
    forms = _control_forms(build_x64_form_catalog(), states_per_form, inject_bug_for_mutation_test, "add_r64_r64")
    states = _generate_x64_states(states_per_form)

    code64_list: List[bytes] = [_assemble_nasm(64, f.asm) for f in forms]

    base_va = 0x0000000140000000
    stride = 0x60
    img = bytearray(stride * len(forms))
    seeds: List[int] = []
    for i, c64 in enumerate(code64_list):
        if not (len(c64) <= stride):
            raise RuntimeError(f"x64 form {forms[i].name} too large ({len(c64)} > {stride})")
        off = i * stride
        img[off : off + len(c64)] = c64
        seeds.append(base_va + off)

    drv = LoadedDriver(
        name="janus_cert_x64",
        source_path="<certifier_x64>",
        sha256="0" * 64,
        raw_size=len(img),
        fmt="PE32+",
        arch="x86_64",
        image_base=base_va,
        entry_va=seeds[0],
        image=img,
        sections=[SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
    )
    lifted = lift_x64_driver(drv, prefix="cert64", extra_seeds=seeds, embed_image=True, strict=True)
    lifted_c = lifted.c_source
    if inject_bug_for_mutation_test:
        # Deliberate 1-bit defect: invert CF on 64-bit x64_add_flags!
        mutated_c = lifted_c.replace("if (cf) fl |= X86_CF;", "if (!cf) fl |= X86_CF;", 1)
        if not (mutated_c != lifted_c):
            raise RuntimeError("x64 certifier mutation control replacement did not match!")
        lifted_c = mutated_c

    with tempfile.TemporaryDirectory(prefix="janus_cert64_") as td:
        td_p = Path(td)

        # ---- Build ARM64 lifted x86-64 runner ----
        arm_lines = [
            lifted_c,
            "#include <stdio.h>",
            "#include <string.h>",
            f"#define N_FORMS {len(forms)}",
            f"#define N_STATES {states_per_form}",
            "static const uint64_t FORM_VAS[N_FORMS] = { "
            + ", ".join(f"0x{va:016x}ull" for va in seeds) + " };",
            "typedef struct { uint64_t regs[8]; uint64_t rflags; uint8_t mem[256]; } state64_t;",
            "int main(int argc, char **argv) {",
            "    FILE *fin = fopen(argv[1], \"rb\");",
            "    FILE *fout = fopen(argv[2], \"wb\");",
            "    if (!fin || !fout) return 2;",
            "    state64_t st;",
            "    uint8_t stack_buf[4096];",
            "    for (int f = 0; f < N_FORMS; ++f) {",
            "        for (int s = 0; s < N_STATES; ++s) {",
            "            if (fread(&st, sizeof(st), 1, fin) != 1) return 3;",
            "            janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));",
            "            janus_x64_bus_map(&bus, CERT64_IMAGE_BASE, CERT64_IMAGE_SIZE, (uint8_t *)cert64_image_bytes, JANUS_MEM_RO);",
            "            janus_x64_bus_map(&bus, 0x0000000000200000ull, 256u, st.mem, JANUS_MEM_RAM);",
            "            janus_x64_bus_map(&bus, 0x0000000000300000ull, sizeof(stack_buf), stack_buf, JANUS_MEM_RAM);",
            "            janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
            "            cpu.bus = &bus;",
            "            cpu.r[X64_RAX] = st.regs[0]; cpu.r[X64_RCX] = st.regs[1];",
            "            cpu.r[X64_RDX] = st.regs[2]; cpu.r[X64_RBX] = st.regs[3];",
            "            cpu.r[X64_RSI] = st.regs[4]; cpu.r[X64_RDI] = st.regs[5];",
            "            cpu.r[X64_R8]  = st.regs[6]; cpu.r[X64_R9]  = st.regs[7];",
            "            cpu.r[X64_R12] = 0x0000000000200000ull;",
            "            cpu.r[X64_RSP] = 0x0000000000300800ull; cpu.r[X64_RBP] = 0x0000000000300800ull;",
            "            cpu.rflags = st.rflags;",
            "            cert64_call(&cpu, FORM_VAS[f]);",
            "            if (bus.trap_count != 0 || bus.fault_count != 0) return 4;",
            "            st.regs[0] = cpu.r[X64_RAX]; st.regs[1] = cpu.r[X64_RCX];",
            "            st.regs[2] = cpu.r[X64_RDX]; st.regs[3] = cpu.r[X64_RBX];",
            "            st.regs[4] = cpu.r[X64_RSI]; st.regs[5] = cpu.r[X64_RDI];",
            "            st.regs[6] = cpu.r[X64_R8];  st.regs[7] = cpu.r[X64_R9];",
            "            st.rflags = cpu.rflags;",
            "            fwrite(&st, sizeof(st), 1, fout);",
            "        }",
            "    }",
            "    fclose(fin); fclose(fout); return 0;",
            "}",
        ]
        arm_c = td_p / "cert64_arm64.c"
        arm_bin = td_p / "cert64_arm64"
        arm_c.write_text("\n".join(arm_lines))

        # ---- Build x86-64 Rosetta oracle ----
        x64_asm_lines = [".text"]
        for i, c64 in enumerate(code64_list):
            x64_asm_lines.append(f".globl _stub64_{i}")
            x64_asm_lines.append(".p2align 4")
            x64_asm_lines.append(f"_stub64_{i}:")
            x64_asm_lines.append("    .byte " + ", ".join(f"0x{b:02x}" for b in c64))
        # void run_x64_stub(void *fn, uint64_t *regs8, uint64_t *rflags_io, uint8_t *mem)
        # SysV x64 args: rdi=fn, rsi=regs8, rdx=rflags_io, rcx=mem
        x64_asm_lines.append(r'''
.globl _run_x64_stub
.p2align 4
_run_x64_stub:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rdi, %r10
    movq %rsi, %r11
    movq %rdx, %r13
    movq %rcx, %r12

    /* Load input RFLAGS */
    movq (%r13), %rax
    pushq %rax
    popfq

    /* Load 8 full 64-bit GPRs */
    movq 0(%r11),  %rax
    movq 8(%r11),  %rcx
    movq 16(%r11), %rdx
    movq 24(%r11), %rbx
    movq 32(%r11), %rsi
    movq 40(%r11), %rdi
    movq 48(%r11), %r8
    movq 56(%r11), %r9

    callq *%r10

    /* Capture output RFLAGS immediately */
    pushfq
    popq %r15
    cld

    /* Store output 8 full 64-bit GPRs */
    movq %rax, 0(%r11)
    movq %rcx, 8(%r11)
    movq %rdx, 16(%r11)
    movq %rbx, 24(%r11)
    movq %rsi, 32(%r11)
    movq %rdi, 40(%r11)
    movq %r8,  48(%r11)
    movq %r9,  56(%r11)
    movq %r15, (%r13)

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    retq
''')
        x64_s = td_p / "stubs_x64.s"
        x64_s.write_text("\n".join(x64_asm_lines))

        x64_c_lines = [
            "#include <stdint.h>",
            "#include <stdio.h>",
            f"#define N_FORMS {len(forms)}",
            f"#define N_STATES {states_per_form}",
            "extern void run_x64_stub(void *fn, uint64_t *regs8, uint64_t *rflags_io, uint8_t *mem);",
        ]
        for i in range(len(forms)):
            x64_c_lines.append(f"extern void stub64_{i}(void);")
        x64_c_lines.append("static void *STUBS[N_FORMS] = { " + ", ".join(f"(void*)stub64_{i}" for i in range(len(forms))) + " };")
        x64_c_lines.append(r'''
typedef struct { uint64_t regs[8]; uint64_t rflags; uint8_t mem[256]; } state64_t;
int main(int argc, char **argv) {
    FILE *fin = fopen(argv[1], "rb");
    FILE *fout = fopen(argv[2], "wb");
    if (!fin || !fout) return 2;
    state64_t st;
    for (int f = 0; f < N_FORMS; ++f) {
        for (int s = 0; s < N_STATES; ++s) {
            if (fread(&st, sizeof(st), 1, fin) != 1) return 3;
            run_x64_stub(STUBS[f], st.regs, &st.rflags, st.mem);
            fwrite(&st, sizeof(st), 1, fout);
        }
    }
    fclose(fin); fclose(fout);
    return 0;
}
''')
        x64_c = td_p / "cert64_x86.c"
        x64_bin = td_p / "cert64_x86"
        x64_c.write_text("\n".join(x64_c_lines))

        in_path = td_p / "inputs64.bin"
        with open(in_path, "wb") as fp:
            for f in forms:
                for st in states:
                    regs, fl = _sanitize_x64_state_for_form(f, st)
                    fp.write(struct.pack("<8QQ", *regs, fl))
                    fp.write(st["mem"])  # type: ignore[arg-type]

        p1 = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(arm_c), "-o", str(arm_bin)],
            capture_output=True, text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"ARM64 x64 cert compile failed:\n{p1.stderr}")

        p2 = subprocess.run(
            ["clang", "-arch", "x86_64", "-O1", str(x64_c), str(x64_s), "-o", str(x64_bin)],
            capture_output=True, text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"x86_64 Rosetta oracle compile failed:\n{p2.stderr}")

        out_arm = td_p / "out_arm64.bin"
        out_x64 = td_p / "out_x64.bin"

        r1 = subprocess.run([str(arm_bin), str(in_path), str(out_arm)], capture_output=True, text=True)
        if r1.returncode != 0:
            raise RuntimeError(f"ARM64 x64 cert run failed ({r1.returncode}): {r1.stderr}")

        r2 = subprocess.run(["arch", "-x86_64", str(x64_bin), str(in_path), str(out_x64)], capture_output=True, text=True)
        if r2.returncode != 0:
            raise RuntimeError(f"Rosetta x86_64 oracle run failed ({r2.returncode}): {r2.stderr}")

        arm_bytes = out_arm.read_bytes()
        x64_bytes = out_x64.read_bytes()
        rec_size = 8 * 8 + 8 + 256
        if not (len(arm_bytes) == len(x64_bytes) == len(forms) * states_per_form * rec_size):
            raise RuntimeError("Incomplete Rosetta certification output")
        exact_cf = inject_bug_for_mutation_test

        diffs: List[str] = []
        identical = 0
        differ = 0
        for fi, f in enumerate(forms):
            form_ok = True
            for si in range(states_per_form):
                off = (fi * states_per_form + si) * rec_size
                ar = struct.unpack_from("<8QQ", arm_bytes, off)
                xr = struct.unpack_from("<8QQ", x64_bytes, off)
                am = arm_bytes[off + 72 : off + rec_size]
                xm = x64_bytes[off + 72 : off + rec_size]
                reg_eq = (ar[:8] == xr[:8])
                fl_eq = ((ar[8] & f.flag_mask) == (xr[8] & f.flag_mask))
                mem_eq = (am == xm)
                if inject_bug_for_mutation_test:
                    exact_cf &= reg_eq and mem_eq and ((ar[8] ^ xr[8]) & f.flag_mask) == 1
                if form_ok and not (reg_eq and fl_eq and mem_eq):
                    form_ok = False
                    diffs.append(
                        f"{f.name}[s={si}]: regs_arm={[hex(x) for x in ar[:8]]} regs_x64={[hex(x) for x in xr[:8]]} "
                        f"fl_arm=0x{ar[8] & f.flag_mask:04x} fl_x64=0x{xr[8] & f.flag_mask:04x} mem_eq={mem_eq}"
                    )
                    if not inject_bug_for_mutation_test:
                        break
            if form_ok:
                identical += 1
            else:
                differ += 1

    return CertReport(
        forms_tested=len(forms),
        states_per_form=states_per_form,
        total_runs=len(forms) * states_per_form,
        forms_identical=identical,
        forms_differ=differ,
        diffs=diffs,
        mutation_caught=exact_cf,
    )


def certify_x64_with_mutation_control(states_per_form: int = 16) -> CertReport:
    """Run full x86-64 Rosetta certification AND prove 1-bit CF mutation sensitivity."""
    rep = run_rosetta_x64_certification(states_per_form=states_per_form, inject_bug_for_mutation_test=False)
    mut = run_rosetta_x64_certification(states_per_form=min(states_per_form, 4), inject_bug_for_mutation_test=True)
    rep.mutation_caught = _carry_control_passed(rep, mut, len(build_x64_form_catalog()), states_per_form, "add_r64_r64")
    return rep


# ============================================================================
# 3-ISA RISC Instruction Semantic Certifier (MIPS R4000, DEC Alpha AXP, PowerPC)
# ============================================================================

@dataclass
class RiscCertReport:
    arch: str
    cases_tested: int
    cases_passed: int
    cases_failed: int
    failures: List[str]
    mutation_caught: bool
    observed_values: tuple = ()
    mutation_values: tuple = ()
    case_control_caught: bool = False


def _checked_cases(run, expected):
    """Accept only one result per scheduled case, in order, and a normal exit."""
    names = list(expected)
    rows = run.stdout.splitlines()
    if (not names or len(set(names)) != len(names) or len(rows) != len(names) + 1
            or rows[-1] != "DONE" or run.stderr):
        raise RuntimeError(f"Incomplete certification transcript (exit {run.returncode})")
    failures = []
    for name, row in zip(names, rows):
        if row == "FAIL:" + name:
            failures.append(name)
        elif row != "PASS:" + name:
            raise RuntimeError(f"Invalid certification result for {name}")
    if run.returncode != int(bool(failures)):
        raise RuntimeError(f"Certification exit {run.returncode} disagrees with results")
    return failures


def case_control_detected(reference, mutant):
    """A transport failure or an unrelated semantic change is not a control."""
    expected = _MUTATION_FAILURES.get(reference.arch)
    return bool(expected and reference.arch == mutant.arch
                and reference.cases_tested == mutant.cases_tested == _CASE_COUNTS[reference.arch]
                and reference.cases_passed == reference.cases_tested
                and not reference.failures and not reference.cases_failed
                and mutant.cases_failed == len(expected)
                and mutant.cases_passed == mutant.cases_tested - len(expected)
                and mutant.failures == expected)


_MUTATION_FAILURES = {'alpha_le': ['inta_cmps_and_cmpbge'],
 'arm32': ['bitops_clz_rev'],
 'ia64': ['alu_addl_adds_shladd_r0_sink'],
 'm68k': ['drvr_prime_tx60', 'absent_nic_guard'],
 'mips_be': ['shifts_sra', 'nested_calls'],
 'mips_le': ['addu_subu_sext32_zero_sink'],
 'mos6502': ['binary_adc_sbc_v_c', 'jsr_rts_php_plp'],
 'pdp11': ['alu_flags_add_sub_cmp', 'sob_and_branches', 'jsr_rts_stack_cc'],
 'ppc_be': ['alu_basic', 'nested_call'],
 'ppc_le': ['alu_li_lis_add_subf'],
 'riscv64': ['shifts_sra'],
 's390x': ['shifts_sra'],
 'sparc': ['shifts_sra', 'sext_loads'],
 'sparc64': ['shifts_sra'],
 'x86_16': ['alu16_add_sub_adc_sbb'],
 'z80': ['alu_flags_binary',
         'daa_bcd',
         'ix_iy_indexed_memory',
         'djnz_branches_calls',
         'cpm80_z80_dp8390_bdos']}


_RISC_COUNTS = {"mips_le": 10, "alpha_le": 8, "ppc_le": 5, "ia64": 8}
_CASE_COUNTS = dict.fromkeys(_MUTATION_FAILURES, 8)
_CASE_COUNTS.update(_RISC_COUNTS, m68k=6)


def _ppc_alu(a, b, factor):
    return ((a + b) ^ (a - b) ^ (a * factor)) & 0xffffffff


def _shift_vector(x, width, logical, shift=13):
    # The fixture XORs LSL, LSR and ASR. Substituting LSR for ASR
    # cancels both right shifts. Otherwise their XOR is the sign fill.
    mask = (1 << width) - 1
    left = (x << shift) & mask
    if logical or not x & (1 << (width - 1)):
        return left
    return left ^ (mask ^ (mask >> shift))


def _mips_nested(logical):
    a, b, mask = 0x1234, 0x5678, 0xffffffff
    x = (((a + b) ^ (a - b)) + (a & ~b) + ~(a | b) + 0x2222) & mask
    # Signed x is negative and unsigned x exceeds b.
    y = (((0x100 + (x ^ 0x1234)) ^ 0x55aa55aa) + 19) & mask
    bits = ((x << 7) | (x >> 25)) ^ ((y >> 8) & 255) ^ (x * 11)
    return (bits + _shift_vector(y, 32, logical, a & 31)) & mask


def _mixed_shift(logical_width):
    x = 0x80001234fedcba98
    return _shift_vector(x, 64, logical_width == 64) ^ _shift_vector(x, 32, logical_width == 32)


_CLEAN_VALUES = {
    "mips_be": (_shift_vector(0x8000fedc, 32, False), _mips_nested(False)),
    "s390x": (_mixed_shift(None),),
    "sparc64": (_mixed_shift(None),),
    "sparc": (_shift_vector(0x8000fedc, 32, False),
              (-123 + 0xf1 + (0x8012 - 0x10000) + 0xfedcba98) & 0xffffffff),
    "m68k": (60, 0),
    "mos6502": (0x80, 0x42),
    "pdp11": (0x8000, 55, 30),
    "z80": (0x80, 0x42, 0, 55, 0xff),
    "mips_le": (0xffffffff80000000,),
    "alpha_le": (0x6a,),
    "ppc_le": (70,),
    "ia64": (33,),
    "arm32": (0x78563412 ^ (0x56 * 17) ^ 3,),
    "x86_16": (0x102,),
    "ppc_be": (_ppc_alu(0x12345678, 0xabcdef, 37),
               _ppc_alu(80, 32, 37) + ((32 + 0x200) ^ 0x55aa)),
    "riscv64": (((0x8000123456789abc << 13) & 0xffffffffffffffff) ^ (0x1fff << 51),),
}


# Independent fixture results, in the order of _MUTATION_FAILURES.
_EXPECTED_VALUES = {
    "mips_be": (_shift_vector(0x8000fedc, 32, True), _mips_nested(True)),
    "s390x": (_mixed_shift(64),),
    "sparc64": (_mixed_shift(32),),
    "sparc": (_shift_vector(0x8000fedc, 32, True),
              (-123 + 0xf1 + 0x8012 + 0xfedcba98) & 0xffffffff),
    "m68k": (0, 60),  # inverted BEQ swaps success and missing-card paths
    "mos6502": (0x81, 0x43),
    "pdp11": (0x8001, 55 + 10, (10 + 5 + 1) * 2 + 1),
    "z80": (0x81, 0x43, 4, 55 + 10, 0),
    "mips_le": (0x7fffffff - 1,),
    "alpha_le": (0x6a ^ 1,),
    "ppc_le": ((30 - 100) & 0xffffffff,),
    "ia64": ((7 << 1) + 5,),
    "arm32": (0x78563412 ^ (0x56 * 19) ^ 3,),
    "x86_16": (0x100 + 1,),  # inverted carry into ADC
    "ppc_be": (_ppc_alu(0x12345678, 0xabcdef, 39),
               _ppc_alu(80, 32, 39) + ((32 + 0x200) ^ 0x55aa)),
    # Replacing SRA by SRL cancels both right-shift terms.
    "riscv64": ((0x8000123456789abc << 13) & 0xffffffffffffffff,),
}


def _machine_guard(arch, case, registers, memory, base, injected):
    """Require the full reference register/RAM snapshot plus only intended deltas.

    Independently predict the ADD(+1) fixture results, including carry-on
    effects in loops, saved flags, BCD adjustment and memory stores.
    """
    if case not in _MUTATION_FAILURES[arch]:
        return ""
    ram = bytearray(memory)
    if len(ram) != 32:
        raise ValueError("Short reference memory window")
    regs = dict(registers)
    if arch == "mos6502":
        offset = 0 if case == "binary_adc_sbc_v_c" else 0x15
        witness = f"ram[{base + offset}]"
        if injected:
            ram[offset] += 1
            if offset:
                regs["a"] += 1
    elif arch == "pdp11":
        witness = "cpu.r[0]"
        if injected:
            # SOB runs ten ADDs. In the JSR case, 16 is doubled with
            # another +1, leaving 33 rather than 30.
            if case == "jsr_rts_stack_cc":
                ram[0], ram[2] = 16, 33
                regs["r[0]"] = 33
            else:
                delta = 10 if case == "sob_and_branches" else 1
                ram[0] += delta
                regs["r[0]"] += delta
    elif arch == "z80":
        witness = f"ram[{base}]"
        if case == "alu_flags_binary":
            witness = f"ram[{base + 1}]"
            if injected:
                ram[1], ram[4] = 0x81, 0x11  # ADD, ADC
        elif case == "daa_bcd":
            if injected:
                # BCD 43, 01 (carry), 07. Saved AF values are little-endian.
                ram[:7] = bytes([0x43, 0x10, 0x43, 1, 0x11, 1, 7])
                regs.update(d=1, e=0x11)
        elif case == "ix_iy_indexed_memory":
            witness = "cpu.f"
            if injected:
                regs["f"] = 4  # SRL 0x8e yields 0x47 with even parity.
        elif case == "djnz_branches_calls" and injected:
            # 55 + ten extra ones. Only CALL NZ executes; its ADD adds 11.
            ram[:3] = bytes([65, 76, 76])
    else:
        raise ValueError(f"Unknown fixture family {arch}")
    checks = " || ".join(f"cpu.{key} != {value}u" for key, value in regs.items())
    data = ", ".join(map(str, ram))
    return (f"static const uint8_t expected[32] = {{{data}}};\n"
            f"    if ({checks} || memcmp(ram + {base}, expected, 32)) return 2;\n"
            f'    printf("VALUE:{case}:%x\\n", (unsigned){witness});')


def _semantic_report(arch, run, names):
    """Bind each reported output to the case that produced it."""
    names = list(names)
    rows = iter(run.stdout.splitlines())
    statuses, values = [], []
    for name in names:
        if name in _MUTATION_FAILURES[arch]:
            row = next(rows, "")
            prefix = "VALUE:" + name + ":"
            value = row[len(prefix):]
            if (not row.startswith(prefix) or not 1 <= len(value) <= 16
                    or any(ch not in "0123456789abcdef" for ch in value)):
                raise RuntimeError(f"Missing or malformed {arch} witness for {name}")
            values.append(int(value, 16))
        statuses.append(next(rows, ""))
    transcript = subprocess.CompletedProcess(run.args, run.returncode,
                                             "\n".join([*statuses, *rows]), run.stderr)
    fails = _checked_cases(transcript, names)
    return RiscCertReport(arch, len(names), len(names) - len(fails), len(fails),
                          fails, False, tuple(values))


def _delegated_report(arch, run, names, injected):
    # Older bilateral callers also inspect the mutant directly.
    report = _semantic_report(arch, run, names)
    expected = _EXPECTED_VALUES[arch] if injected else _CLEAN_VALUES[arch]
    if report.cases_tested != _CASE_COUNTS[arch] or report.observed_values != expected:
        raise RuntimeError(f"Unexpected {arch} outputs: {report.observed_values!r}, expected {expected!r}")
    report.mutation_caught = injected and report.failures == _MUTATION_FAILURES[arch]
    return report


def mutation_detected(reference, mutant):
    """A case-only mismatch is diagnostic; certification requires exact values."""
    reference.case_control_caught = case_control_detected(reference, mutant)
    reference.mutation_values = mutant.observed_values
    return (reference.case_control_caught and reference.arch in _EXPECTED_VALUES
            and reference.observed_values == _CLEAN_VALUES[reference.arch]
            and mutant.observed_values == _EXPECTED_VALUES[reference.arch])


def _suite_passed(reports, required):
    return set(reports) == set(required) and all(
        arch == rep.arch and rep.cases_tested == rep.cases_passed == _CASE_COUNTS[arch]
        and not rep.cases_failed and not rep.failures and rep.mutation_caught
        and arch in _EXPECTED_VALUES and rep.case_control_caught
        and rep.observed_values == _CLEAN_VALUES[arch]
        and rep.mutation_values == _EXPECTED_VALUES[arch]
        for arch, rep in reports.items()
    )


def risc_suite_passed(reports):
    return _suite_passed(reports, _RISC_COUNTS)


def _pack_words_le(words: List[int]) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def certify_mips_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify MIPS R4000 lifted instruction semantics on native ARM64 (-O2)."""
    def R(rs: int, rt: int, rd: int, sh: int, fn: int) -> int:
        return ((rs & 31) << 21) | ((rt & 31) << 16) | ((rd & 31) << 11) | ((sh & 31) << 6) | (fn & 63)

    def I(op: int, rs: int, rt: int, imm: int) -> int:
        return ((op & 63) << 26) | ((rs & 31) << 21) | ((rt & 31) << 16) | (imm & 0xFFFF)

    def J(op: int, tgt_va: int) -> int:
        return ((op & 63) << 26) | ((tgt_va >> 2) & 0x03FFFFFF)

    JR_RA = R(31, 0, 0, 0, 0x08)
    NOP = 0x00000000
    base_va = 0x00100000
    stride = 0x80

    # Each stub: (name, words, init_c, check_c)
    stubs: List[Tuple[str, List[int], str, str]] = [
        # 1. 32-bit sign-extension on addu/subu + hardwired $zero sink
        ("addu_subu_sext32_zero_sink", [
            I(0x09, 0, 0, 42),        # addiu $zero, $zero, 42  (must stay 0!)
            R(4, 5, 2, 0, 0x21),      # addu $v0, $a0, $a1  (0x7fffffff + 1 -> 0xffffffff80000000)
            R(4, 5, 3, 0, 0x23),      # subu $v1, $a0, $a1  (0x7fffffff - 1 -> 0x7ffffffe)
            JR_RA, NOP,
        ], "cpu.gpr[4]=0x7fffffffULL; cpu.gpr[5]=1ULL;",
           "cpu.gpr[0]==0ULL && cpu.gpr[2]==0xffffffff80000000ULL && cpu.gpr[3]==0x7ffffffeULL"),

        # 2. Logic ops + lui/ori/xori/andi/nor
        ("logic_lui_ori_nor", [
            I(0x0F, 0, 8, 0x8001),    # lui $t0, 0x8001 -> 0xffffffff80010000
            I(0x0D, 8, 9, 0x00F5),    # ori $t1, $t0, 0x00f5
            I(0x0C, 9, 10, 0x00FF),   # andi $t2, $t1, 0x00ff -> 0xf5
            I(0x0E, 10, 11, 0x00AA),  # xori $t3, $t2, 0x00aa -> 0x5f
            R(10, 11, 2, 0, 0x27),    # nor $v0, $t2, $t3 -> ~(0xf5 | 0x5f) = ~0xff
            JR_RA, NOP,
        ], "",
           "cpu.gpr[8]==0xffffffff80010000ULL && cpu.gpr[10]==0xf5ULL && cpu.gpr[11]==0x5fULL && cpu.gpr[2]==~0xffULL"),

        # 3. Shifts (sll, srl, sra negative sign-ext, sllv, srlv, srav)
        ("shifts_fixed_and_var", [
            R(0, 4, 8, 4, 0x00),      # sll $t0, $a0, 4
            R(0, 4, 9, 4, 0x02),      # srl $t1, $a0, 4
            R(0, 4, 10, 4, 0x03),     # sra $t2, $a0, 4  (sign-extending 0x80000010 -> 0xf8000001)
            R(5, 4, 11, 0, 0x07),     # srav $t3, $a0, $a1 (sh=8 -> 0xff800000)
            JR_RA, NOP,
        ], "cpu.gpr[4]=0xffffffff80000010ULL; cpu.gpr[5]=8ULL;",
           "cpu.gpr[8]==0x100ULL && cpu.gpr[9]==0x08000001ULL && cpu.gpr[10]==0xfffffffff8000001ULL && cpu.gpr[11]==0xffffffffff800000ULL"),

        # 4. Signed vs unsigned slt/sltu/slti/sltiu
        ("slt_sltu_signed_unsigned", [
            R(4, 5, 8, 0, 0x2A),      # slt $t0, $a0 (-1), $a1 (1) -> 1
            R(4, 5, 9, 0, 0x2B),      # sltu $t1, $a0 (0xffff...), $a1 (1) -> 0
            I(0x0A, 4, 10, 0),        # slti $t2, $a0 (-1), 0 -> 1
            I(0x0B, 5, 11, 0xFFFF),   # sltiu $t3, $a1 (1), -1 (0xffffffffffffffff) -> 1
            JR_RA, NOP,
        ], "cpu.gpr[4]=0xffffffffffffffffULL; cpu.gpr[5]=1ULL;",
           "cpu.gpr[8]==1ULL && cpu.gpr[9]==0ULL && cpu.gpr[10]==1ULL && cpu.gpr[11]==1ULL"),

        # 5. Multiply & Divide (HI/LO via mfhi/mflo)
        ("mult_div_hi_lo", [
            R(4, 5, 0, 0, 0x18),      # mult $a0 (-7), $a1 (0x10000000)
            R(0, 0, 8, 0, 0x12),      # mflo $t0
            R(0, 0, 9, 0, 0x10),      # mfhi $t1
            R(6, 7, 0, 0, 0x1A),      # div $a2 (-100), $a3 (7) -> lo=-14, hi=-2
            R(0, 0, 2, 0, 0x12),      # mflo $v0
            R(0, 0, 3, 0, 0x10),      # mfhi $v1
            JR_RA, NOP,
        ], "cpu.gpr[4]=(uint64_t)(int64_t)-7; cpu.gpr[5]=0x10000000ULL; cpu.gpr[6]=(uint64_t)(int64_t)-100; cpu.gpr[7]=7ULL;",
           "cpu.gpr[8]==0xffffffff90000000ULL && cpu.gpr[9]==0xffffffffffffffffULL && cpu.gpr[2]==(uint64_t)(int64_t)-14 && cpu.gpr[3]==(uint64_t)(int64_t)-2"),

        # 6. Branch delay slot ordering: condition evaluated BEFORE delay slot mutates $a0!
        ("branch_delay_slot_pre_eval", [
            I(0x04, 4, 5, 2),         # beq $a0, $a1, +2 (to index 3: addiu $v1, $zero, 0x77)
            I(0x09, 4, 4, 99),        # DELAY SLOT: addiu $a0, $a0, 99 (mutates $a0 AFTER beq test!)
            I(0x09, 0, 3, 0x11),      # skipped fallthrough: addiu $v1, $zero, 0x11
            I(0x09, 0, 3, 0x77),      # target: addiu $v1, $zero, 0x77
            JR_RA, NOP,
        ], "cpu.gpr[4]=5ULL; cpu.gpr[5]=5ULL;",
           "cpu.gpr[4]==104ULL && cpu.gpr[3]==0x77ULL"),

        # 7. Likely branch (beql) taken -> delay slot executes
        ("beql_taken_executes_delay", [
            I(0x14, 4, 5, 2),         # beql $a0, $a1, target
            I(0x09, 0, 2, 0x55),      # DELAY SLOT: executes because branch IS taken!
            I(0x09, 0, 3, 0x11),      # skipped
            I(0x09, 0, 3, 0x22),      # target
            JR_RA, NOP,
        ], "cpu.gpr[4]=9ULL; cpu.gpr[5]=9ULL;",
           "cpu.gpr[2]==0x55ULL && cpu.gpr[3]==0x22ULL"),

        # 8. Likely branch (beql) NOT taken -> delay slot is NULLIFIED!
        ("beql_nottaken_nullifies_delay", [
            I(0x14, 4, 5, 2),         # beql $a0, $a1, target (NOT taken: 9 != 10)
            I(0x09, 0, 2, 0x55),      # DELAY SLOT: MUST BE NULLIFIED ($v0 stays 0x99!)
            I(0x09, 0, 3, 0x11),      # fallthrough executes
            JR_RA, NOP,
        ], "cpu.gpr[4]=9ULL; cpu.gpr[5]=10ULL; cpu.gpr[2]=0x99ULL;",
           "cpu.gpr[2]==0x99ULL && cpu.gpr[3]==0x11ULL"),

        # 9. Loads & stores across byte/half/word/dword (signed vs unsigned)
        ("loads_stores_all_widths", [
            I(0x28, 4, 5, 0),         # sb $a1 (0x85), 0($a0)
            I(0x29, 4, 6, 2),         # sh $a2 (0x8001), 2($a0)
            I(0x2B, 4, 7, 4),         # sw $a3 (0x80001234), 4($a0)
            I(0x20, 4, 8, 0),         # lb $t0, 0($a0) -> -123
            I(0x24, 4, 9, 0),         # lbu $t1, 0($a0) -> 0x85
            I(0x21, 4, 10, 2),        # lh $t2, 2($a0) -> -32767
            I(0x25, 4, 11, 2),        # lhu $t3, 2($a0) -> 0x8001
            I(0x23, 4, 2, 4),         # lw $v0, 4($a0) -> 0xffffffff80001234
            I(0x27, 4, 3, 4),         # lwu $v1, 4($a0) -> 0x0000000080001234
            JR_RA, NOP,
        ], "cpu.gpr[4]=0x00200000ULL; cpu.gpr[5]=0x85ULL; cpu.gpr[6]=0x8001ULL; cpu.gpr[7]=0x80001234ULL;",
           "cpu.gpr[8]==0xffffffffffffff85ULL && cpu.gpr[9]==0x85ULL && cpu.gpr[10]==0xffffffffffff8001ULL && cpu.gpr[11]==0x8001ULL && cpu.gpr[2]==0xffffffff80001234ULL && cpu.gpr[3]==0x80001234ULL"),

        # 10. JAL + delay slot + callee JR $ra + delay slot
        ("jal_callee_jr_ra", [
            I(0x09, 31, 16, 0),       # addiu $s0, $ra, 0 (save sentinel $ra)
            J(0x03, base_va + 9 * stride + 5 * 4),  # jal callee (+20 bytes)
            I(0x09, 0, 4, 0x30),      # DELAY SLOT: $a0 = 0x30 before callee
            R(16, 0, 0, 0, 0x08),     # jr $s0 (return to harness)
            I(0x09, 2, 2, 1),         # DELAY SLOT: $v0 += 1 -> 0x38
            # callee at +20:
            I(0x09, 4, 2, 7),         # addiu $v0, $a0, 7 -> 0x37
            JR_RA, NOP,
        ], "",
           "cpu.gpr[2]==0x38ULL"),
    ]

    img = bytearray(stride * len(stubs))
    pdatas: List[PdataFunc] = []
    vas: List[int] = []
    for i, (_name, words, _ic, _cc) in enumerate(stubs):
        raw = _pack_words_le(words)
        if not (len(raw) <= stride):
            raise RuntimeError('Invalid certification input: len(raw) <= stride')
        off = i * stride
        img[off : off + len(raw)] = raw
        va = base_va + off
        vas.append(va)
        pdatas.append(PdataFunc(begin_va=va, end_va=va + len(raw), prolog_end_va=va))

    drv = LoadedDriver(
        name="janus_cert_mips", source_path="<cert_mips>", sha256="0" * 64,
        raw_size=len(img), fmt="PE32", arch="mips_le", image_base=base_va,
        entry_va=vas[0], image=img,
        sections=[SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        pdata_funcs=pdatas,
    )
    lifted = lift_mips_driver(drv, prefix="cmips", embed_image=False, strict=True)
    c_src = lifted.c_source
    if inject_mutation:
        mut = c_src.replace("c->gpr[2] = ((uint64_t)(int64_t)(int32_t)((uint32_t)c->gpr[4] + (uint32_t)c->gpr[5]));",
                            "c->gpr[2] = ((uint64_t)(int64_t)(int32_t)((uint32_t)c->gpr[4] - (uint32_t)c->gpr[5]));", 1)
        if not (mut != c_src):
            raise RuntimeError("MIPS mutation control replacement did not match!")
        c_src = mut

    lines = [c_src, "#include <stdio.h>", "#include <string.h>", "int main(void) {",
             "    int failed = 0; uint8_t mem[256];"]
    for i, (name, _w, init_c, check_c) in enumerate(stubs):
        lines.append("    { memset(mem, 0, sizeof(mem)); janus_bus_t bus; memset(&bus, 0, sizeof(bus));")
        lines.append("      janus_bus_map(&bus, 0x00200000u, sizeof(mem), mem, JANUS_MEM_RAM);")
        lines.append("      janus_mips_cpu_t cpu; memset(&cpu, 0, sizeof(cpu)); cpu.bus = &bus;")
        lines.append(f"      {init_c}")
        lines.append(f"      cmips_call(&cpu, 0x{vas[i]:08x}u);")
        if name in _MUTATION_FAILURES["mips_le"]:
            lines.append("      if (cpu.gpr[0] != 0 || cpu.gpr[3] != 0x7ffffffeULL) return 2;")
            lines.append(f'      printf("VALUE:{name}:%llx\\n", (unsigned long long)cpu.gpr[2]);')
        lines.append(f"      if (bus.trap_count || bus.fault_count) return 2; if (!({check_c})) {{ printf(\"FAIL:{name}\\n\"); failed++; }} else puts(\"PASS:{name}\"); }}")
    lines.append("    puts(\"DONE\"); return failed ? 1 : 0; }")

    with tempfile.TemporaryDirectory(prefix="janus_cmips_") as td:
        cf, bf = Path(td) / "cmips.c", Path(td) / "cmips"
        cf.write_text("\n".join(lines))
        p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"MIPS cert compile failed:\n{p.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("mips_le", r, (x[0] for x in stubs))


def certify_alpha_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify DEC Alpha AXP 64-bit lifted instruction semantics on native ARM64 (-O2)."""
    def MEM(op: int, ra: int, rb: int, disp16: int) -> int:
        return ((op & 63) << 26) | ((ra & 31) << 21) | ((rb & 31) << 16) | (disp16 & 0xFFFF)

    def OPR(op: int, ra: int, rb: int, fn: int, rc: int) -> int:
        return ((op & 63) << 26) | ((ra & 31) << 21) | ((rb & 31) << 16) | ((fn & 127) << 5) | (rc & 31)

    def OPL(op: int, ra: int, lit: int, fn: int, rc: int) -> int:
        return ((op & 63) << 26) | ((ra & 31) << 21) | ((lit & 0xFF) << 13) | (1 << 12) | ((fn & 127) << 5) | (rc & 31)

    def BR(op: int, ra: int, disp21: int) -> int:
        return ((op & 63) << 26) | ((ra & 31) << 21) | (disp21 & 0x1FFFFF)

    RET_RA = (0x1A << 26) | (31 << 21) | (26 << 16) | (2 << 14) | 1
    base_va = 0x00100000
    stride = 0x80

    stubs: List[Tuple[str, List[int], str, str]] = [
        # 1. INTA addq/addl (32-bit sext), subq, s4addq, s8addq, $31 zero sink
        ("inta_addq_addl_scaled_zero_sink", [
            OPR(0x10, 16, 17, 0x20, 31),   # addq a0, a1, zero  (must stay 0!)
            OPR(0x10, 16, 17, 0x00, 0),    # addl a0 (0x7fffffff), a1 (1), v0 -> 0xffffffff80000000
            OPR(0x10, 16, 17, 0x20, 1),    # addq a0, a1, t0 -> 0x0000000080000000
            OPR(0x10, 16, 17, 0x22, 2),    # s4addq a0, a1, t1 -> (0x7fffffff<<2)+1 = 0x1fffffffd
            OPR(0x10, 17, 16, 0x32, 3),    # s8addq a1 (1), a0, t2 -> 8 + 0x7fffffff = 0x80000007
            RET_RA,
        ], "cpu.r[16]=0x7fffffffULL; cpu.r[17]=1ULL;",
           "cpu.r[31]==0ULL && cpu.r[0]==0xffffffff80000000ULL && cpu.r[1]==0x80000000ULL && cpu.r[2]==0x1fffffffdULL && cpu.r[3]==0x80000007ULL"),

        # 2. INTA compares + 8-lane byte cmpbge
        ("inta_cmps_and_cmpbge", [
            OPR(0x10, 16, 17, 0x4D, 0),    # cmplt a0 (-1), a1 (1), v0 -> 1
            OPR(0x10, 16, 17, 0x1D, 1),    # cmpult a0 (0xffff...), a1 (1), t0 -> 0
            OPR(0x10, 18, 19, 0x0F, 2),    # cmpbge a2, a3, t1 (byte-wise unsigned >=)
            RET_RA,
        ], "cpu.r[16]=~0ULL; cpu.r[17]=1ULL; cpu.r[18]=0x1020304050607080ULL; cpu.r[19]=0x2020205050706090ULL;",
           "cpu.r[0]==1ULL && cpu.r[1]==0ULL && cpu.r[2]==0x6AULL"),

        # 3. INTL logic + cmoveq/cmovne/cmovlt/cmovlbs
        ("intl_logic_and_cmov", [
            OPR(0x11, 16, 17, 0x08, 0),    # bic a0 (0xff), a1 (0x0f), v0 -> 0xf0
            OPR(0x11, 16, 17, 0x48, 1),    # eqv a0, a1, t0 -> ~(0xff ^ 0x0f) = ~0xf0
            OPR(0x11, 18, 16, 0x24, 2),    # cmoveq a2 (0), a0 (0xff), t1 -> 0xff (taken)
            OPR(0x11, 17, 16, 0x24, 3),    # cmoveq a1 (0x0f), a0 (0xff), t2 -> unchanged (0x77)
            OPR(0x11, 19, 16, 0x44, 4),    # cmovlt a3 (-5), a0 (0xff), t3 -> 0xff (taken)
            OPR(0x11, 17, 16, 0x14, 5),    # cmovlbs a1 (0x0f, odd), a0 (0xff), t4 -> 0xff
            RET_RA,
        ], "cpu.r[16]=0xffULL; cpu.r[17]=0x0fULL; cpu.r[18]=0ULL; cpu.r[19]=(uint64_t)(int64_t)-5; cpu.r[3]=0x77ULL;",
           "cpu.r[0]==0xf0ULL && cpu.r[1]==~0xf0ULL && cpu.r[2]==0xffULL && cpu.r[3]==0x77ULL && cpu.r[4]==0xffULL && cpu.r[5]==0xffULL"),

        # 4. INTS 64-bit shifts (sll, srl, sra)
        ("ints_shifts_64", [
            OPL(0x12, 16, 4, 0x39, 0),     # sll a0, 4, v0
            OPL(0x12, 16, 4, 0x34, 1),     # srl a0, 4, t0
            OPL(0x12, 16, 4, 0x3C, 2),     # sra a0, 4, t1
            RET_RA,
        ], "cpu.r[16]=0x8000000000000010ULL;",
           "cpu.r[0]==0x100ULL && cpu.r[1]==0x0800000000000001ULL && cpu.r[2]==0xf800000000000001ULL"),

        # 5. INTS byte manipulation: extbl, extwl, insbl, mskbl, zap, zapnot
        ("ints_byte_ext_ins_msk_zap", [
            OPL(0x12, 16, 3, 0x06, 0),     # extbl a0, 3, v0 -> 0x55 (byte 3 of LE 0x1122334455667788)
            OPL(0x12, 16, 2, 0x16, 1),     # extwl a0, 2, t0 -> 0x5566 (bytes 2..3)
            OPL(0x12, 17, 5, 0x0B, 2),     # insbl a1 (0xAB), 5, t1 -> 0x0000AB0000000000
            OPL(0x12, 16, 3, 0x02, 3),     # mskbl a0, 3, t2 -> byte 3 zeroed
            OPL(0x12, 16, 0x0F, 0x30, 4),  # zap a0, 0x0f, t3 -> low 4 bytes zeroed
            OPL(0x12, 16, 0x0F, 0x31, 5),  # zapnot a0, 0x0f, t4 -> high 4 bytes zeroed
            RET_RA,
        ], "cpu.r[16]=0x1122334455667788ULL; cpu.r[17]=0xABULL;",
           "cpu.r[0]==0x55ULL && cpu.r[1]==0x5566ULL && cpu.r[2]==0x0000ab0000000000ULL && cpu.r[3]==0x1122334400667788ULL && cpu.r[4]==0x1122334400000000ULL && cpu.r[5]==0x0000000055667788ULL"),

        # 6. INTM mull, mulq, umulh (128-bit high 64 bits!)
        ("intm_mull_mulq_umulh", [
            OPR(0x13, 16, 17, 0x00, 0),    # mull 0x40000000, 2 -> 0xffffffff80000000
            OPR(0x13, 18, 19, 0x20, 1),    # mulq 0x8000000000000000, 4 -> low 64 = 0
            OPR(0x13, 18, 19, 0x30, 2),    # umulh 0x8000000000000000, 4 -> high 64 = 2
            RET_RA,
        ], "cpu.r[16]=0x40000000ULL; cpu.r[17]=2ULL; cpu.r[18]=0x8000000000000000ULL; cpu.r[19]=4ULL;",
           "cpu.r[0]==0xffffffff80000000ULL && cpu.r[1]==0ULL && cpu.r[2]==2ULL"),

        # 7. Memory ldah/lda/stq/stb/ldl/ldbu/ldq_u
        ("mem_lda_bwx_ldq_u", [
            MEM(0x09, 1, 31, 0x20),        # ldah t0, 0x20(zero) -> 0x00200000
            MEM(0x08, 1, 1, 8),            # lda t0, 8(t0) -> 0x00200008
            MEM(0x2D, 16, 1, 0),           # stq a0, 0(t0)
            MEM(0x0E, 17, 1, 16),          # stb a1 (0xEE), 16(t0)
            MEM(0x28, 0, 1, 0),            # ldl v0, 0(t0) -> sext32(0x87654321)
            MEM(0x0A, 2, 1, 16),           # ldbu t1, 16(t0) -> 0xEE
            MEM(0x0B, 3, 1, 3),            # ldq_u t2, 3(t0) -> aligned &~7 reads full a0!
            RET_RA,
        ], "cpu.r[16]=0x1122334487654321ULL; cpu.r[17]=0xEEULL;",
           "cpu.r[0]==0xffffffff87654321ULL && cpu.r[2]==0xEEULL && cpu.r[3]==0x1122334487654321ULL"),

        # 8. Branch + bsr subroutine call/return
        ("branch_bsr_ret", [
            OPR(0x11, 26, 26, 0x20, 9),    # bis ra, ra, s0 (save sentinel ra)
            BR(0x34, 26, 2),               # bsr ra, +2 (to index 4: callee)
            OPR(0x11, 9, 9, 0x20, 26),     # restore ra = s0
            RET_RA,
            # callee:
            OPL(0x10, 16, 42, 0x20, 0),    # addq a0, 42, v0
            RET_RA,
        ], "cpu.r[16]=100ULL;",
           "cpu.r[0]==142ULL"),
    ]

    img = bytearray(stride * len(stubs))
    pdatas: List[PdataFunc] = []
    vas: List[int] = []
    for i, (_name, words, _ic, _cc) in enumerate(stubs):
        raw = _pack_words_le(words)
        if not (len(raw) <= stride):
            raise RuntimeError('Invalid certification input: len(raw) <= stride')
        off = i * stride
        img[off : off + len(raw)] = raw
        va = base_va + off
        vas.append(va)
        pdatas.append(PdataFunc(begin_va=va, end_va=va + len(raw), prolog_end_va=va))

    drv = LoadedDriver(
        name="janus_cert_alpha", source_path="<cert_alpha>", sha256="0" * 64,
        raw_size=len(img), fmt="PE32", arch="alpha_le", image_base=base_va,
        entry_va=vas[0], image=img,
        sections=[SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        pdata_funcs=pdatas,
    )
    lifted = lift_alpha_driver(drv, prefix="calpha", embed_image=False, strict=True)
    c_src = lifted.c_source
    if inject_mutation:
        mut = c_src.replace("alpha_cmpbge(c->r[18], c->r[19])", "(alpha_cmpbge(c->r[18], c->r[19]) ^ 1ull)", 1)
        if not (mut != c_src):
            raise RuntimeError("Alpha mutation control replacement did not match!")
        c_src = mut

    lines = [c_src, "#include <stdio.h>", "#include <string.h>", "int main(void) {",
             "    int failed = 0; uint8_t mem[256];"]
    for i, (name, _w, init_c, check_c) in enumerate(stubs):
        lines.append("    { memset(mem, 0, sizeof(mem)); janus_bus_t bus; memset(&bus, 0, sizeof(bus));")
        lines.append("      janus_bus_map(&bus, 0x00200000u, sizeof(mem), mem, JANUS_MEM_RAM);")
        lines.append("      janus_alpha_cpu_t cpu; memset(&cpu, 0, sizeof(cpu)); cpu.bus = &bus;")
        lines.append(f"      {init_c}")
        lines.append(f"      calpha_call(&cpu, 0x{vas[i]:08x}u);")
        if name in _MUTATION_FAILURES["alpha_le"]:
            lines.append("      if (cpu.r[0] != 1 || cpu.r[1] != 0) return 2;")
            lines.append(f'      printf("VALUE:{name}:%llx\\n", (unsigned long long)cpu.r[2]);')
        lines.append(f"      if (bus.trap_count || bus.fault_count) return 2; if (!({check_c})) {{ printf(\"FAIL:{name}\\n\"); failed++; }} else puts(\"PASS:{name}\"); }}")
    lines.append("    puts(\"DONE\"); return failed ? 1 : 0; }")

    with tempfile.TemporaryDirectory(prefix="janus_calpha_") as td:
        cf, bf = Path(td) / "calpha.c", Path(td) / "calpha"
        cf.write_text("\n".join(lines))
        p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"Alpha cert compile failed:\n{p.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("alpha_le", r, (x[0] for x in stubs))


def certify_ppc_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify PowerPC 32-bit LE lifted instruction semantics on native ARM64 (-O2)."""
    def D(op: int, rd: int, ra: int, imm16: int) -> int:
        return ((op & 63) << 26) | ((rd & 31) << 21) | ((ra & 31) << 16) | (imm16 & 0xFFFF)

    def X(op: int, rd: int, ra: int, rb: int, xo: int) -> int:
        return ((op & 63) << 26) | ((rd & 31) << 21) | ((ra & 31) << 16) | ((rb & 31) << 11) | ((xo & 1023) << 1)

    def B(li_bytes: int, lk: int = 0) -> int:
        return (18 << 26) | (li_bytes & 0x03FFFFFC) | (lk & 1)

    BLR = (19 << 26) | (20 << 21) | (16 << 1)
    BCTRL = (19 << 26) | (20 << 21) | (528 << 1) | 1
    base_va = 0x00100000
    stride = 0x80

    stubs: List[Tuple[str, List[int], str, str]] = [
        # 1. li, lis, addi, add, subf (rD = rB - rA!)
        ("alu_li_lis_add_subf", [
            D(15, 3, 0, 0x1234),      # lis r3, 0x1234 -> 0x12340000
            D(14, 3, 3, 0x0056),      # addi r3, r3, 0x56 -> 0x12340056
            D(14, 4, 0, 100),         # li r4, 100
            D(14, 5, 0, 30),          # li r5, 30
            X(31, 6, 4, 5, 266),      # add r6, r4, r5 -> 130
            X(31, 7, 5, 4, 40),       # subf r7, r5, r4 -> r4 - r5 = 70!
            BLR,
        ], "",
           "cpu.gpr[3]==0x12340056u && cpu.gpr[6]==130u && cpu.gpr[7]==70u"),

        # 2. ori, oris, xori, or, andi. (verifying CR0 GT and EQ!)
        ("logic_and_andi_cr0", [
            D(25, 3, 4, 0xABCD),      # oris r4, r3, 0xabcd -> 0xabcd0000
            D(24, 4, 4, 0x00F0),      # ori r4, r4, 0x00f0 -> 0xabcd00f0
            D(26, 4, 5, 0x00AA),      # xori r5, r4, 0x00aa -> 0xabcd005a
            X(31, 4, 6, 5, 444),      # or r6, r4, r5 -> 0xabcd00fa
            D(28, 6, 7, 0x000F),      # andi. r7, r6, 0x000f -> 0x0a (>0 -> CR0=GT=0x4)
            BLR,
        ], "cpu.gpr[3]=0u;",
           "cpu.gpr[4]==0xabcd00f0u && cpu.gpr[5]==0xabcd005au && cpu.gpr[6]==0xabcd00fau && cpu.gpr[7]==0x0au && ((cpu.cr >> 28) == 4u)"),

        # 3. andi. setting CR0 EQ when result == 0
        ("andi_cr0_zero_eq", [
            D(28, 3, 4, 0x000F),      # andi. r4, r3 (0x123400F0), 0x000f -> 0 (CR0=EQ=0x2)
            BLR,
        ], "cpu.gpr[3]=0x123400f0u;",
           "cpu.gpr[4]==0u && ((cpu.cr >> 28) == 2u)"),

        # 4. Memory stw, lwz, stwu (base-register update!)
        ("mem_stw_lwz_stwu", [
            D(36, 4, 3, 16),          # stw r4, 16(r3)
            D(37, 5, 3, -4),          # stwu r5, -4(r3) -> stores at r3-4 AND updates r3 -= 4!
            D(32, 6, 3, 20),          # lwz r6, 20(r3) -> reads original r3+16!
            D(32, 7, 3, 0),           # lwz r7, 0(r3) -> reads r5!
            BLR,
        ], "cpu.gpr[3]=0x00200040u; cpu.gpr[4]=0xdeadbeefu; cpu.gpr[5]=0xcafebabeu;",
           "cpu.gpr[3]==0x0020003cu && cpu.gpr[6]==0xdeadbeefu && cpu.gpr[7]==0xcafebabeu"),

        # 5. SPRs (mflr/mtlr/mtctr/mfctr) + bl/blr + bctrl
        ("spr_bl_blr_bctrl", [
            X(31, 14, 8, 0, 339),                                                   # 0: mflr r14
            B(7 * 4, lk=1),                                                         # 1: bl callee1 (index 8)
            D(15, 8, 0, ((base_va + 4 * stride + 10 * 4) >> 16) & 0xFFFF),          # 2: lis r8, hi(callee2)
            D(24, 8, 8, (base_va + 4 * stride + 10 * 4) & 0xFFFF),                  # 3: ori r8, r8, lo(callee2)
            X(31, 8, 9, 0, 467),                                                    # 4: mtctr r8
            BCTRL,                                                                  # 5: bctrl -> callee2 (index 10)
            X(31, 14, 8, 0, 467),                                                   # 6: mtlr r14
            BLR,                                                                    # 7: blr (return to harness)
            D(14, 3, 3, 10),                                                        # 8: callee1: addi r3, r3, 10
            BLR,                                                                    # 9: blr
            D(14, 3, 3, 5),                                                         # 10: callee2: addi r3, r3, 5
            BLR,                                                                    # 11: blr
        ], "cpu.gpr[3]=100u;",
           "cpu.gpr[3]==115u"),
    ]
    callee2_va = base_va + 4 * stride + 10 * 4

    img = bytearray(stride * len(stubs))
    pdatas: List[PdataFunc] = []
    vas: List[int] = []
    for i, (_name, words, _ic, _cc) in enumerate(stubs):
        raw = _pack_words_le(words)
        if not (len(raw) <= stride):
            raise RuntimeError('Invalid certification input: len(raw) <= stride')
        off = i * stride
        img[off : off + len(raw)] = raw
        va = base_va + off
        vas.append(va)
        pdatas.append(PdataFunc(begin_va=va, end_va=va + len(raw), prolog_end_va=va))
    # Also mark callee2_va as a function entry in pdata so bctrl indirect dispatch has a leader!
    pdatas.append(PdataFunc(begin_va=callee2_va, end_va=callee2_va + 8, prolog_end_va=callee2_va))

    drv = LoadedDriver(
        name="janus_cert_ppc", source_path="<cert_ppc>", sha256="0" * 64,
        raw_size=len(img), fmt="PE32", arch="ppc_le", image_base=base_va,
        entry_va=vas[0], image=img,
        sections=[SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        pdata_funcs=pdatas,
    )
    lifted = lift_ppc_driver(drv, prefix="cppc", embed_image=False, strict=True)
    c_src = lifted.c_source
    if inject_mutation:
        mut = c_src.replace("c->gpr[7] = c->gpr[4] - c->gpr[5];", "c->gpr[7] = c->gpr[5] - c->gpr[4];", 1)
        if not (mut != c_src):
            raise RuntimeError("PowerPC mutation control replacement did not match!")
        c_src = mut

    lines = [c_src, "#include <stdio.h>", "#include <string.h>", "int main(void) {",
             "    int failed = 0; uint8_t mem[256];"]
    for i, (name, _w, init_c, check_c) in enumerate(stubs):
        lines.append("    { memset(mem, 0, sizeof(mem)); janus_bus_t bus; memset(&bus, 0, sizeof(bus));")
        lines.append("      janus_bus_map(&bus, 0x00200000u, sizeof(mem), mem, JANUS_MEM_RAM);")
        lines.append("      janus_ppc_cpu_t cpu; memset(&cpu, 0, sizeof(cpu)); cpu.bus = &bus;")
        lines.append(f"      {init_c}")
        lines.append(f"      cppc_call(&cpu, 0x{vas[i]:08x}u);")
        if name in _MUTATION_FAILURES["ppc_le"]:
            lines.append("      if (cpu.gpr[3] != 0x12340056u || cpu.gpr[6] != 130u) return 2;")
            lines.append(f'      printf("VALUE:{name}:%llx\\n", (unsigned long long)cpu.gpr[7]);')
        lines.append(f"      if (bus.trap_count || bus.fault_count) return 2; if (!({check_c})) {{ printf(\"FAIL:{name}\\n\"); failed++; }} else puts(\"PASS:{name}\"); }}")
    lines.append("    puts(\"DONE\"); return failed ? 1 : 0; }")

    with tempfile.TemporaryDirectory(prefix="janus_cppc_") as td:
        cf, bf = Path(td) / "cppc.c", Path(td) / "cppc"
        cf.write_text("\n".join(lines))
        p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"PowerPC cert compile failed:\n{p.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("ppc_le", r, (x[0] for x in stubs))


def certify_ia64_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Intel Itanium IA-64 EPIC 128-bit bundle semantics on native ARM64 (-O2)."""
    def bundle(tmpl: int, s0: int, s1: int, s2: int) -> bytes:
        v = (tmpl & 0x1F) | ((s0 & ((1 << 41) - 1)) << 5) | ((s1 & ((1 << 41) - 1)) << 46) | ((s2 & ((1 << 41) - 1)) << 87)
        return struct.pack("<QQ", v & 0xFFFFFFFFFFFFFFFF, (v >> 64) & 0xFFFFFFFFFFFFFFFF)

    NOP_M = (0 << 37) | (1 << 27)
    NOP_I = (0 << 37) | (1 << 27)
    BR_RET_B0 = (0 << 37) | (0x21 << 27) | (0 << 13) | (4 << 6)

    def ADDS(r1: int, imm14: int, r3: int, qp: int = 0) -> int:
        im = imm14 & 0x3FFF
        return (8 << 37) | (((im >> 13) & 1) << 36) | (2 << 34) | (((im >> 7) & 0x3F) << 27) | (r3 << 20) | ((im & 0x7F) << 13) | (r1 << 6) | qp

    def ADDL(r1: int, imm22: int, r3_2: int, qp: int = 0) -> int:
        im = imm22 & 0x3FFFFF
        return (9 << 37) | (((im >> 21) & 1) << 36) | (((im >> 7) & 0x1FF) << 27) | (((im >> 16) & 0x1F) << 22) | ((r3_2 & 3) << 20) | ((im & 0x7F) << 13) | (r1 << 6) | qp

    def SHLADD(r1: int, r2: int, cnt: int, r3: int, qp: int = 0) -> int:
        return (8 << 37) | (4 << 29) | (((cnt - 1) & 3) << 27) | (r3 << 20) | (r2 << 13) | (r1 << 6) | qp

    def ADD(r1: int, r2: int, r3: int, qp: int = 0) -> int:
        return (8 << 37) | (r3 << 20) | (r2 << 13) | (r1 << 6) | qp

    def CMP_EQ(p1: int, p2: int, r2: int, r3: int, unc: int = 0, qp: int = 0) -> int:
        return (14 << 37) | (p2 << 27) | (r3 << 20) | (r2 << 13) | (unc << 12) | (p1 << 6) | qp

    def ALLOC(r1: int, i: int, l: int, o: int, r: int = 0) -> int:
        sof = i + l + o
        sol = i + l
        return (1 << 37) | (6 << 33) | ((r & 0xF) << 27) | ((sol & 0x7F) << 20) | ((sof & 0x7F) << 13) | (r1 << 6)

    def MOV_FROM_B(r1: int, b2: int) -> int:
        return (0 << 37) | (0x31 << 27) | ((b2 & 7) << 13) | (r1 << 6)

    def MOV_TO_B(b1: int, r2: int) -> int:
        return (0 << 37) | (7 << 33) | (r2 << 13) | ((b1 & 7) << 6)

    def MOV_TO_AR_I(ar3: int, r2: int) -> int:
        return (0 << 37) | (0x2A << 27) | (ar3 << 20) | (r2 << 13)

    def BR_CALL_REL(b1: int, rel_bundles: int, qp: int = 0) -> int:
        im = rel_bundles & 0x1FFFFF
        return (5 << 37) | (((im >> 20) & 1) << 36) | ((im & 0xFFFFF) << 13) | ((b1 & 7) << 6) | qp

    def MOVL_SLOTS(r1: int, imm64: int, qp: int = 0) -> Tuple[int, int]:
        u = imm64 & 0xFFFFFFFFFFFFFFFF
        s1 = (u >> 22) & ((1 << 41) - 1)
        i = (u >> 63) & 1
        ic = (u >> 21) & 1
        imm5c = (u >> 16) & 0x1F
        imm9d = (u >> 7) & 0x1FF
        imm7b = u & 0x7F
        s2 = (6 << 37) | (i << 36) | (imm9d << 27) | (imm5c << 22) | (ic << 21) | (imm7b << 13) | (r1 << 6) | qp
        return s1, s2

    def EXTR_U(r1: int, r3: int, pos: int, length: int) -> int:
        return (5 << 37) | (1 << 34) | (((length - 1) & 0x3F) << 27) | (r3 << 20) | ((pos & 0x3F) << 14) | (r1 << 6)

    def EXTR_S(r1: int, r3: int, pos: int, length: int) -> int:
        return (5 << 37) | (1 << 34) | (((length - 1) & 0x3F) << 27) | (r3 << 20) | ((pos & 0x3F) << 14) | (1 << 13) | (r1 << 6)

    def DEP(r1: int, r2: int, r3: int, pos: int, length: int) -> int:
        return (4 << 37) | (((63 - pos) & 0x3F) << 31) | (((length - 1) & 0xF) << 27) | (r3 << 20) | (r2 << 13) | (r1 << 6)

    def SHRP(r1: int, r2: int, r3: int, cnt: int) -> int:
        return (5 << 37) | (3 << 34) | ((cnt & 0x3F) << 27) | (r3 << 20) | (r2 << 13) | (r1 << 6)

    def TBIT_Z(p1: int, p2: int, r3: int, pos: int) -> int:
        return (5 << 37) | (p2 << 27) | (r3 << 20) | ((pos & 0x3F) << 14) | (p1 << 6)

    def PMPYSHR2_U(r1: int, r2: int, r3: int) -> int:
        return (7 << 37) | (1 << 33) | (1 << 28) | (r3 << 20) | (r2 << 13) | (r1 << 6)

    def SETF_SIG(f1: int, r2: int) -> int:
        return (6 << 37) | (0x1C << 30) | (1 << 27) | (r2 << 13) | (f1 << 6)

    def GETF_SIG(r1: int, f2: int) -> int:
        return (4 << 37) | (0x1C << 30) | (1 << 27) | (f2 << 13) | (r1 << 6)

    def FCVT_XF(f1: int, f2: int) -> int:
        return (0 << 37) | (0x1C << 27) | (f2 << 13) | (f1 << 6)

    def FCVT_FX_TRUNC(f1: int, f2: int) -> int:
        return (0 << 37) | (1 << 34) | (0x1A << 27) | (f2 << 13) | (f1 << 6)

    def FRCPA(f1: int, p2: int, f2: int, f3: int) -> int:
        return (0 << 37) | (1 << 34) | (1 << 33) | (p2 << 27) | (f3 << 20) | (f2 << 13) | (f1 << 6)

    def FMA(f1: int, f3: int, f4: int, f2: int) -> int:
        return (8 << 37) | (f4 << 27) | (f3 << 20) | (f2 << 13) | (f1 << 6)

    def FNMA(f1: int, f3: int, f4: int, f2: int) -> int:
        return (12 << 37) | (f4 << 27) | (f3 << 20) | (f2 << 13) | (f1 << 6)

    def ST_POST(w_code: int, r3: int, r2: int, imm9: int) -> int:
        im = imm9 & 0x1FF
        return (5 << 37) | (((im >> 8) & 1) << 36) | ((0x30 + w_code) << 30) | (((im >> 7) & 1) << 27) | (r3 << 20) | (r2 << 13) | ((im & 0x7F) << 6)

    def LD_POST(w_code: int, r1: int, r3: int, imm9: int) -> int:
        im = imm9 & 0x1FF
        return (5 << 37) | (((im >> 8) & 1) << 36) | (w_code << 30) | (((im >> 7) & 1) << 27) | (r3 << 20) | ((im & 0x7F) << 13) | (r1 << 6)

    def SXT(w_code: int, r1: int, r3: int) -> int:
        return (0 << 37) | ((0x14 + w_code) << 27) | (r3 << 20) | (r1 << 6)

    base_va = 0x0000000000100000
    stride = 0x100
    ml_s1, ml_s2 = MOVL_SLOTS(8, 0x123456789ABCDEF0)

    stubs: List[Tuple[str, List[bytes], str, str]] = [
        # 1. addl, adds, shladd, hardwired r0 == 0 sink
        ("alu_addl_adds_shladd_r0_sink", [
            bundle(0x01, ADDS(0, 42, 0), ADDL(8, -16, 1), SHLADD(9, 10, 2, 11)),  # MII;;
            bundle(0x11, NOP_M, NOP_I, BR_RET_B0),                               # MIB;;
        ], "cpu.r[1]=0x200010ULL; cpu.r[10]=7ULL; cpu.r[11]=5ULL;",
           "ia64_r(&cpu,0)==0ULL && cpu.r[8]==0x200000ULL && cpu.r[9]==33ULL"),

        # 2. EPIC stop-bit parallel WAR-hazard swap (no stop bit between slot0 & slot1!)
        ("epic_stop_bit_war_swap", [
            bundle(0x01, ADDS(8, 0, 9), ADDS(9, 0, 8), NOP_I),                   # MII;; (parallel swap r8 <-> r9!)
            bundle(0x11, NOP_M, NOP_I, BR_RET_B0),
        ], "cpu.r[8]=0x1111222233334444ULL; cpu.r[9]=0x5555666677778888ULL;",
           "cpu.r[8]==0x5555666677778888ULL && cpu.r[9]==0x1111222233334444ULL"),

        # 3. MLX 64-bit immediate load (movl r8 = 0x123456789ABCDEF0)
        ("mlx_movl_imm64", [
            bundle(0x05, NOP_M, ml_s1, ml_s2),                                   # MLX;;
            bundle(0x11, NOP_M, NOP_I, BR_RET_B0),
        ], "",
           "cpu.r[8]==0x123456789ABCDEF0ULL"),

        # 4. Predication + cmp.eq + cmp.eq.unc zeroing when qp==0
        ("predication_and_cmp_unc", [
            bundle(0x01, CMP_EQ(6, 7, 10, 11, unc=0), NOP_I, NOP_I),             # p6=(10==10)=1, p7=0;;
            bundle(0x01, ADDS(8, 111, 0, qp=6), ADDS(8, 222, 0, qp=7), CMP_EQ(8, 9, 0, 0, unc=1, qp=7)),
            bundle(0x11, NOP_M, NOP_I, BR_RET_B0),
        ], "cpu.r[10]=10ULL; cpu.r[11]=10ULL; cpu.pr |= (1ULL<<8)|(1ULL<<9);",
           "cpu.r[8]==111ULL && ia64_p(&cpu,6)==1 && ia64_p(&cpu,7)==0 && ia64_p(&cpu,8)==0 && ia64_p(&cpu,9)==0"),

        # 5. Register Stack Engine: alloc + br.call + callee alloc + br.ret + caller locals intact!
        ("rse_alloc_call_ret_rotation", [
            bundle(0x01, ALLOC(35, 2, 2, 2, 0), MOV_FROM_B(34, 0), NOP_I),       # 0: sof=6, sol=4, out0=r36, out1=r37;;
            bundle(0x11, ADDS(36, 40, 0), ADDS(37, 2, 0), BR_CALL_REL(0, 3)),    # 1: out0=40, out1=2, call +3 (bundle 4);;
            bundle(0x01, NOP_M, MOV_TO_B(0, 34), MOV_TO_AR_I(64, 35)),           # 2: restore b0, ar.pfs;;
            bundle(0x11, ADD(9, 32, 33), NOP_I, BR_RET_B0),                      # 3: r9 = caller r32+r33, ret;;
            # callee at bundle 4:
            bundle(0x01, ALLOC(34, 2, 1, 0, 0), ADD(8, 32, 33), NOP_I),          # 4: r8 = in0+in1 = 42;;
            bundle(0x11, NOP_M, MOV_TO_AR_I(64, 34), BR_RET_B0),                 # 5: restore pfs, ret;;
        ], "cpu.sof=8; cpu.sol=0; ia64_w(&cpu,32,100ULL); ia64_w(&cpu,33,200ULL);",
           "cpu.r[8]==42ULL && cpu.r[9]==300ULL"),

        # 6. Bitfields & multimedia: extr.u, signed extr, dep, shrp, tbit.z, pmpyshr2.u
        ("bitfield_extr_dep_shrp_tbit_pmpy", [
            bundle(0x01, NOP_M, EXTR_U(8, 10, 8, 8), EXTR_S(9, 10, 8, 8)),       # r8=0x85, r9=-123;;
            bundle(0x01, NOP_M, DEP(11, 12, 10, 16, 8), SHRP(13, 14, 15, 32)),   # r11 replaces byte2; r13=(r14<<32)|(r15>>32);;
            bundle(0x01, NOP_M, TBIT_Z(6, 7, 10, 15), PMPYSHR2_U(16, 17, 18)),   # bit 15 of 0x8500 is 1 -> p6=0, p7=1;;
            bundle(0x11, NOP_M, NOP_I, BR_RET_B0),
        ], "cpu.r[10]=0x11228500ULL; cpu.r[12]=0xABULL; cpu.r[14]=0xAABBCCDDULL; cpu.r[15]=0x1122334455667788ULL; cpu.r[17]=0x00030005ULL; cpu.r[18]=0x00070009ULL;",
           "cpu.r[8]==0x85ULL && cpu.r[9]==0xffffffffffffff85ULL && cpu.r[11]==0x11AB8500ULL && cpu.r[13]==0xAABBCCDD11223344ULL && ia64_p(&cpu,6)==0 && ia64_p(&cpu,7)==1 && cpu.r[16]==0x0015002DULL"),

        # 7. FP-unit Newton-Raphson integer division (1000 / 7 == 142) via setf/fcvt/frcpa/fnma/fma/getf
        ("fp_newton_raphson_div", [
            bundle(0x09, SETF_SIG(6, 10), SETF_SIG(7, 11), NOP_I),               # f6=1000, f7=7;;
            bundle(0x0D, NOP_M, FCVT_XF(6, 6), NOP_I),                           # f6=1000.0;;
            bundle(0x0D, NOP_M, FCVT_XF(7, 7), NOP_I),                           # f7=7.0;;
            bundle(0x0D, NOP_M, FRCPA(8, 6, 6, 7), NOP_I),                       # f8=1/7, p6=1;;
            bundle(0x0D, NOP_M, FNMA(9, 7, 8, 1), NOP_I),                        # f9=1 - 7*f8;;
            bundle(0x0D, NOP_M, FMA(8, 8, 9, 8), NOP_I),                         # f8=f8 + f8*f9;;
            bundle(0x0D, NOP_M, FMA(10, 6, 8, 0), NOP_I),                        # f10=1000 * f8;;
            bundle(0x0D, NOP_M, FCVT_FX_TRUNC(10, 10), NOP_I),                   # fi[10]=142;;
            bundle(0x11, GETF_SIG(8, 10), NOP_I, BR_RET_B0),                     # r8=142;;
        ], "cpu.r[10]=1000ULL; cpu.r[11]=7ULL;",
           "cpu.r[8]==142ULL && ia64_p(&cpu,6)==1"),

        # 8. Post-increment loads/stores + sign extension (sxt1/sxt2/sxt4)
        ("mem_postinc_loads_stores_sxt", [
            bundle(0x0B, ST_POST(0, 10, 11, 2), ST_POST(1, 10, 12, 6), NOP_I),   # st1 [r10]=0x85,+2;; st2 [r10]=0x8001,+6;;
            bundle(0x0B, ST_POST(3, 10, 13, 8), ADDS(10, -16, 10), NOP_I),       # st8 [r10]=r13,+8;; rewind r10;;
            bundle(0x0B, LD_POST(0, 8, 10, 2), LD_POST(1, 9, 10, 6), NOP_I),     # ld1 r8,+2;; ld2 r9,+6;;
            bundle(0x0B, LD_POST(3, 14, 10, 8), NOP_M, SXT(0, 15, 8)),           # ld8 r14,+8;; sxt1 r15=r8;;
            bundle(0x11, NOP_M, SXT(1, 16, 9), BR_RET_B0),                       # sxt2 r16=r9; ret;;
        ], "cpu.r[10]=0x00200000ULL; cpu.r[11]=0x85ULL; cpu.r[12]=0x8001ULL; cpu.r[13]=0x0123456789ABCDEFULL;",
           "cpu.r[8]==0x85ULL && cpu.r[9]==0x8001ULL && cpu.r[14]==0x0123456789ABCDEFULL && cpu.r[15]==0xffffffffffffff85ULL && cpu.r[16]==0xffffffffffff8001ULL && cpu.r[10]==0x00200010ULL"),
    ]

    img = bytearray(stride * len(stubs))
    pdatas: List[PdataFunc] = []
    vas: List[int] = []
    for i, (_name, blks, _ic, _cc) in enumerate(stubs):
        raw = b"".join(blks)
        if not (len(raw) <= stride):
            raise RuntimeError('Invalid certification input: len(raw) <= stride')
        off = i * stride
        img[off : off + len(raw)] = raw
        va = base_va + off
        vas.append(va)
        pdatas.append(PdataFunc(begin_va=va, end_va=va + len(raw), prolog_end_va=va))

    drv = LoadedDriver(
        name="janus_cert_ia64", source_path="<cert_ia64>", sha256="0" * 64,
        raw_size=len(img), fmt="PE32+", arch="ia64", image_base=base_va,
        entry_va=vas[0], image=img,
        sections=[SectionInfo(".text", base_va, len(img), len(img), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
        pdata_funcs=pdatas,
    )
    lifted = lift_ia64_driver(drv, prefix="cia64", embed_image=False, strict=True)
    c_src = lifted.c_source
    if inject_mutation:
        mut = c_src.replace("<< 2u) + ia64_r(c, 11)", "<< 1u) + ia64_r(c, 11)", 1)
        if not (mut != c_src):
            raise RuntimeError("IA-64 mutation control replacement did not match!")
        c_src = mut

    lines = [c_src, "#include <stdio.h>", "#include <string.h>", "int main(void) {",
             "    int failed = 0; uint8_t mem[256];"]
    for i, (name, _b, init_c, check_c) in enumerate(stubs):
        lines.append("    { memset(mem, 0, sizeof(mem)); janus_ia64_bus_t bus; memset(&bus, 0, sizeof(bus));")
        lines.append("      janus_ia64_bus_map(&bus, 0x00200000ull, sizeof(mem), mem, JANUS_MEM_RAM);")
        lines.append("      janus_ia64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu)); cpu.bus = &bus;")
        lines.append(f"      {init_c}")
        lines.append(f"      cia64_call(&cpu, 0x{vas[i]:016x}ull);")
        if name in _MUTATION_FAILURES["ia64"]:
            lines.append("      if (ia64_r(&cpu,0) != 0 || cpu.r[8] != 0x200000ULL) return 2;")
            lines.append(f'      printf("VALUE:{name}:%llx\\n", (unsigned long long)cpu.r[9]);')
        lines.append(f"      if (bus.trap_count || bus.fault_count) return 2; if (!({check_c})) {{ printf(\"FAIL:{name}\\n\"); failed++; }} else puts(\"PASS:{name}\"); }}")
    lines.append("    puts(\"DONE\"); return failed ? 1 : 0; }")

    with tempfile.TemporaryDirectory(prefix="janus_cia64_") as td:
        cf, bf = Path(td) / "cia64.c", Path(td) / "cia64"
        cf.write_text("\n".join(lines))
        p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"IA-64 cert compile failed:\n{p.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("ia64", r, (x[0] for x in stubs))


def certify_risc_with_mutation_controls() -> Dict[str, RiscCertReport]:
    """Run instruction-level semantic certification + mutation controls across MIPS, Alpha, PowerPC, and IA-64."""
    out: Dict[str, RiscCertReport] = {}
    for arch, fn in [
        ("mips_le", certify_mips_semantics),
        ("alpha_le", certify_alpha_semantics),
        ("ppc_le", certify_ppc_semantics),
        ("ia64", certify_ia64_semantics),
    ]:
        rep = fn(inject_mutation=False)
        mut = fn(inject_mutation=True)
        rep.mutation_caught = mutation_detected(rep, mut)
        out[arch] = rep
    return out


# ============================================================================
# Native Apple Silicon AArch64 Hardware-Faithful Differential Certifier
# ============================================================================
A64_NZCV_ALL = 0xF0000000
A64_NZ_ONLY = 0xC0000000
A64_NO_FLAGS = 0x00000000


@dataclass
class Arm64FormSpec:
    name: str
    asm: str
    flag_mask: int


def build_arm64_form_catalog() -> List[Arm64FormSpec]:
    """Catalog of 90 AArch64 instruction forms certified against native Apple Silicon hardware."""
    forms: List[Arm64FormSpec] = []

    def add(name: str, asm: str, mask: int = A64_NO_FLAGS) -> None:
        forms.append(Arm64FormSpec(name=name, asm=asm, flag_mask=mask))

    # 64-bit & 32-bit ALU (add/adds/sub/subs/cmp/cmn/neg/negs/adc/adcs/sbc/sbcs)
    add("add_x_reg", "add x0, x1, x2")
    add("adds_x_reg", "adds x0, x1, x2", A64_NZCV_ALL)
    add("add_x_imm", "add x0, x1, #0x345")
    add("adds_x_imm_lsl12", "adds x0, x1, #0x12, lsl #12", A64_NZCV_ALL)
    add("add_x_lsl", "add x0, x1, x2, lsl #3")
    add("add_x_sxtw", "add x0, x1, w2, sxtw #2")
    add("add_w_reg", "add w0, w1, w2")
    add("adds_w_reg", "adds w0, w1, w2", A64_NZCV_ALL)
    add("sub_x_reg", "sub x0, x1, x2")
    add("subs_x_reg", "subs x0, x1, x2", A64_NZCV_ALL)
    add("subs_w_reg", "subs w0, w1, w2", A64_NZCV_ALL)
    add("cmp_x_reg", "cmp x1, x2", A64_NZCV_ALL)
    add("cmn_w_imm", "cmn w1, #0x7f", A64_NZCV_ALL)
    add("neg_x", "neg x0, x1")
    add("negs_w", "negs w0, w1", A64_NZCV_ALL)
    add("adc_x", "adc x0, x1, x2")
    add("adcs_x", "adcs x0, x1, x2", A64_NZCV_ALL)
    add("adcs_w", "adcs w0, w1, w2", A64_NZCV_ALL)
    add("sbc_x", "sbc x0, x1, x2")
    add("sbcs_x", "sbcs x0, x1, x2", A64_NZCV_ALL)
    add("sbcs_w", "sbcs w0, w1, w2", A64_NZCV_ALL)

    # Logic (register, shifted, immediate)
    add("and_x_reg", "and x0, x1, x2")
    add("ands_x_reg", "ands x0, x1, x2", A64_NZCV_ALL)
    add("ands_w_imm", "ands w0, w1, #0x0f0f0f0f", A64_NZCV_ALL)
    add("tst_x_imm", "tst x1, #0xff00ff00ff00ff00", A64_NZCV_ALL)
    add("orr_x_reg", "orr x0, x1, x2")
    add("orn_x_asr", "orn x0, x1, x2, asr #5")
    add("mvn_w", "mvn w0, w1")
    add("eor_x_ror", "eor x0, x1, x2, ror #13")
    add("eon_x_reg", "eon x0, x1, x2")
    add("bic_x_reg", "bic x0, x1, x2")
    add("bics_x_reg", "bics x0, x1, x2", A64_NZCV_ALL)

    # Wide moves
    add("movz_x_0", "movz x0, #0xabcd")
    add("movz_x_32", "movz x0, #0x1234, lsl #32")
    add("movn_x_16", "movn x0, #0x5678, lsl #16")
    add("movk_x_48", "movk x0, #0xbeef, lsl #48")
    add("movk_w_16", "movk w0, #0xcafe, lsl #16")

    # Shifts, rotates, bitfields, extr
    add("lslv_x", "lsl x0, x1, x2")
    add("lsrv_x", "lsr x0, x1, x2")
    add("asrv_x", "asr x0, x1, x2")
    add("rorv_x", "ror x0, x1, x2")
    add("lslv_w", "lsl w0, w1, w2")
    add("asrv_w", "asr w0, w1, w2")
    add("rorv_w", "ror w0, w1, w2")
    add("ubfx_x", "ubfx x0, x1, #7, #19")
    add("sbfx_x", "sbfx x0, x1, #5, #12")
    add("bfi_x", "bfi x0, x1, #8, #16")
    add("bfxil_w", "bfxil w0, w1, #4, #12")
    add("ubfiz_x", "ubfiz x0, x1, #12, #20")
    add("sbfiz_w", "sbfiz w0, w1, #3, #9")
    add("uxtb", "uxtb w0, w1")
    add("uxth", "uxth w0, w1")
    add("sxtb_x", "sxtb x0, w1")
    add("sxth_x", "sxth x0, w1")
    add("sxtw", "sxtw x0, w1")
    add("extr_x", "extr x0, x1, x2, #17")
    add("extr_w", "extr w0, w1, w2, #9")

    # Multiply / divide
    add("mul_x", "mul x0, x1, x2")
    add("madd_x", "madd x0, x1, x2, x3")
    add("msub_w", "msub w0, w1, w2, w3")
    add("smull", "smull x0, w1, w2")
    add("umull", "umull x0, w1, w2")
    add("umulh", "umulh x0, x1, x2")
    add("smulh", "smulh x0, x1, x2")
    add("udiv_x", "udiv x0, x1, x2")
    add("sdiv_x", "sdiv x0, x1, x2")
    add("udiv_w", "udiv w0, w1, w2")
    add("sdiv_w", "sdiv w0, w1, w2")

    # Conditional select / compare
    add("csel_eq", "csel x0, x1, x2, eq")
    add("csinc_lt", "csinc x0, x1, x2, lt")
    add("csinv_hi", "csinv x0, x1, x2, hi")
    add("csneg_ge", "csneg x0, x1, x2, ge")
    add("cset_ne", "cset x0, ne")
    add("csetm_le", "csetm w0, le")
    add("ccmp_x_eq", "ccmp x1, x2, #0x5, eq", A64_NZCV_ALL)
    add("ccmn_w_ne", "ccmn w1, #11, #0xa, ne", A64_NZCV_ALL)

    # Bit manipulation
    add("clz_x", "clz x0, x1")
    add("clz_w", "clz w0, w1")
    add("rbit_x", "rbit x0, x1")
    add("rev_x", "rev x0, x1")
    add("rev32_x", "rev32 x0, x1")
    add("rev16_x", "rev16 x0, x1")

    # Memory loads/stores using [x8] 256-byte scratch buffer
    add("mem_str_ldr_x", "str x1, [x8, #16]\nldr x0, [x8, #16]")
    add("mem_strh_ldrsh", "strh w1, [x8, #24]\nldrsh x0, [x8, #24]")
    add("mem_strb_ldrsb", "strb w1, [x8, #31]\nldrsb x0, [x8, #31]")
    add("mem_stp_ldp", "stp x1, x2, [x8, #64]\nldp x3, x4, [x8, #64]")
    add("mem_ldrsw_unscaled", "stur w1, [x8, #44]\nldursw x0, [x8, #44]")

    # Branches (CBZ/CBNZ/TBZ/TBNZ/B.cc)
    add("branch_b_lt", "b.lt 1f\nmov x0, #0x1111\nb 2f\n1:\nmov x0, #0x2222\n2:")
    add("branch_cbz", "cbz x1, 1f\nmov x0, #0x3333\nb 2f\n1:\nmov x0, #0x4444\n2:")
    add("branch_tbnz", "tbnz x1, #7, 1f\nmov x0, #0x5555\nb 2f\n1:\nmov x0, #0x6666\n2:")

    return forms


def _extract_macho64_text_and_syms(obj_path: Path) -> Tuple[bytes, Dict[str, int]]:
    """Extract raw __TEXT,__text bytes and symbol offsets from a 64-bit Mach-O .o file."""
    raw = obj_path.read_bytes()
    magic = struct.unpack_from("<I", raw, 0)[0]
    if magic != 0xFEEDFACF:
        raise RuntimeError(f"Expected 64-bit Mach-O .o, got magic 0x{magic:08x}")
    ncmds = struct.unpack_from("<I", raw, 16)[0]
    off = 32
    text_bytes = b""
    text_addr = 0
    symoff = nsyms = stroff = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", raw, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                sname = raw[soff : soff + 16].split(b"\x00", 1)[0]
                if sname == b"__text":
                    saddr, ssize = struct.unpack_from("<QQ", raw, soff + 32)
                    sfileoff = struct.unpack_from("<I", raw, soff + 48)[0]
                    text_addr = saddr
                    text_bytes = raw[sfileoff : sfileoff + ssize]
                soff += 80
        elif cmd == 0x02:  # LC_SYMTAB
            symoff, nsyms, stroff, _strsize = struct.unpack_from("<4I", raw, off + 8)
        off += cmdsize
    syms: Dict[str, int] = {}
    for i in range(nsyms):
        n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", raw, symoff + i * 16)
        if (n_type & 0x0E) == 0x0E and n_sect == 1:  # N_SECT in __text
            end = raw.index(b"\x00", stroff + n_strx)
            name = raw[stroff + n_strx : end].decode("ascii", errors="replace")
            syms[name] = n_value - text_addr
    return text_bytes, syms


def run_arm64_native_certification(
    states_per_form: int = 16,
    inject_bug_for_mutation_test: bool = False,
) -> CertReport:
    """Certify 90 AArch64 forms against native Apple Silicon AArch64 hardware execution."""
    forms = _control_forms(build_arm64_form_catalog(), states_per_form, inject_bug_for_mutation_test, "adds_x_reg")
    rng = random.Random(0x2026A640)
    edge64 = [
        0x0000000000000000, 0x0000000000000001, 0x000000000000007F, 0x0000000000000080,
        0x000000000000FFFF, 0x000000007FFFFFFF, 0x0000000080000000, 0x00000000FFFFFFFF,
        0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF,
        0xFEDCBA9876543210, 0x0000000100000000, 0xFFFFFFFFFFFFFF80, 0x55555555AAAAAAAA,
    ]
    states: List[Tuple[List[int], int, bytes]] = []
    for i in range(states_per_form):
        if i < len(edge64):
            regs = [edge64[(i + k * 3) % len(edge64)] for k in range(8)]
        else:
            regs = [rng.getrandbits(64) for _ in range(8)]
        nzcv = ((i & 0xF) << 28)
        mem = bytes(rng.getrandbits(8) for _ in range(256))
        states.append((regs, nzcv, mem))

    with tempfile.TemporaryDirectory(prefix="janus_cert_arm64_") as td:
        od = Path(td)
        asm_lines = [".text", ".p2align 2"]
        for i, f in enumerate(forms):
            asm_lines.append(f".globl _a64_form_{i}")
            asm_lines.append(f"_a64_form_{i}:")
            for ln in f.asm.splitlines():
                asm_lines.append(f"    {ln}")
            asm_lines.append("    ret")
        s_path = od / "forms_arm64.s"
        o_path = od / "forms_arm64.o"
        s_path.write_text("\n".join(asm_lines) + "\n")
        p_as = subprocess.run(["clang", "-arch", "arm64", "-c", str(s_path), "-o", str(o_path)], capture_output=True, text=True)
        if p_as.returncode != 0:
            raise RuntimeError(f"ARM64 cert asm failed:\n{p_as.stderr}")

        text_bytes, syms = _extract_macho64_text_and_syms(o_path)
        base_va = 0x0000000100000000
        vas: List[int] = []
        pdatas: List[PdataFunc] = []
        for i in range(len(forms)):
            off_i = syms[f"_a64_form_{i}"]
            va_i = base_va + off_i
            vas.append(va_i)
            end_i = (base_va + syms[f"_a64_form_{i + 1}"]) if (i + 1 < len(forms)) else (base_va + len(text_bytes))
            pdatas.append(PdataFunc(begin_va=va_i, end_va=end_i, prolog_end_va=va_i))

        drv = LoadedDriver(
            name="janus_cert_arm64",
            source_path="<cert_arm64>",
            sha256="0" * 64,
            raw_size=len(text_bytes),
            fmt="PE32+",
            arch="arm64",
            image_base=base_va,
            entry_va=vas[0],
            image=bytearray(text_bytes),
            sections=[SectionInfo(".text", base_va, len(text_bytes), len(text_bytes), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
            pdata_funcs=pdatas,
        )
        lifted = lift_arm64_driver(drv, prefix="ca64", embed_image=False, strict=True)
        c_src = lifted.c_source
        if inject_bug_for_mutation_test:
            mut = c_src.replace("if (carry) f |= A64_FLAG_C;", "if (!carry) f |= A64_FLAG_C;", 1)
            if not (mut != c_src):
                raise RuntimeError("ARM64 1-bit NZCV mutation control replacement did not match!")
            c_src = mut

        # Native AArch64 hardware trampoline invoking _a64_form_<i> with exact x0..x7, x8=mem, NZCV
        tramp_s = od / "tramp_arm64.s"
        tramp_o = od / "tramp_arm64.o"
        tramp_s.write_text(r"""
.text
.p2align 2
.globl _run_native_a64_form
// void run_native_a64_form(void *fn, uint64_t regs[8], uint32_t *nzcv, uint8_t *mem)
// x0=fn, x1=regs, x2=nzcv_ptr, x3=mem
_run_native_a64_form:
    stp x29, x30, [sp, #-64]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    mov x19, x0          // fn
    mov x20, x1          // regs ptr
    mov x21, x2          // nzcv ptr
    mov x22, x3          // mem ptr
    ldr w9, [x21]
    msr nzcv, x9
    ldp x0, x1, [x20, #0]
    ldp x2, x3, [x20, #16]
    ldp x4, x5, [x20, #32]
    ldp x6, x7, [x20, #48]
    mov x8, x22
    blr x19
    mrs x9, nzcv
    str w9, [x21]
    stp x0, x1, [x20, #0]
    stp x2, x3, [x20, #16]
    stp x4, x5, [x20, #32]
    stp x6, x7, [x20, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #64
    ret
""")
        p_tr = subprocess.run(["clang", "-arch", "arm64", "-c", str(tramp_s), "-o", str(tramp_o)], capture_output=True, text=True)
        if p_tr.returncode != 0:
            raise RuntimeError(f"ARM64 trampoline asm failed:\n{p_tr.stderr}")

        runner_lines = [
            c_src,
            "#include <stdio.h>",
            "#include <string.h>",
            "extern void run_native_a64_form(void *fn, uint64_t regs[8], uint32_t *nzcv, uint8_t *mem);",
        ]
        for i in range(len(forms)):
            runner_lines.append(f"extern void a64_form_{i}(void);")
        runner_lines.append("typedef struct { const char *name; void *fn; uint64_t va; uint32_t fmask; } a64_fspec_t;")
        runner_lines.append("static const a64_fspec_t g_forms[] = {")
        for i, f in enumerate(forms):
            runner_lines.append(f'    {{"{f.name}", (void *)&a64_form_{i}, 0x{vas[i]:016x}ull, 0x{f.flag_mask:08x}u}},')
        runner_lines.append("};")
        runner_lines.append("typedef struct { uint64_t r[8]; uint32_t nzcv; uint8_t mem[256]; } a64_st_t;")
        runner_lines.append("static const a64_st_t g_states[] = {")
        for regs, nzcv, mem in states:
            r_csv = ", ".join(f"0x{v:016x}ull" for v in regs)
            m_csv = ", ".join(str(b) for b in mem)
            runner_lines.append(f"    {{{{{r_csv}}}, 0x{nzcv:08x}u, {{{m_csv}}}}},")
        runner_lines.append("};")
        runner_lines.append(r'''
int main(void) {
    int n_forms = (int)(sizeof(g_forms) / sizeof(g_forms[0]));
    int n_states = (int)(sizeof(g_states) / sizeof(g_states[0]));
    int diffs = 0;
    for (int fi = 0; fi < n_forms; ++fi) {
        int f_bad = 0;
        for (int si = 0; si < n_states; ++si) {
            uint64_t nr[8]; memcpy(nr, g_states[si].r, sizeof(nr));
            uint32_t nnz = g_states[si].nzcv;
            uint8_t nmem[256]; memcpy(nmem, g_states[si].mem, 256);
            run_native_a64_form(g_forms[fi].fn, nr, &nnz, nmem);

            uint8_t lmem[256]; memcpy(lmem, g_states[si].mem, 256);
            janus_arm64_bus_t bus; memset(&bus, 0, sizeof(bus));
            janus_arm64_bus_map(&bus, 0x00200000ull, 256, lmem, JANUS_MEM_RAM);
            janus_arm64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
            cpu.bus = &bus;
            for (int k = 0; k < 8; ++k) cpu.x[k] = g_states[si].r[k];
            cpu.x[8] = 0x00200000ull;
            cpu.nzcv = g_states[si].nzcv;
            ca64_call(&cpu, g_forms[fi].va);

            if (bus.trap_count || bus.fault_count) return 2;
            int ok = 1;
            for (int k = 0; k < 8; ++k) if (cpu.x[k] != nr[k]) ok = 0;
            if (memcmp(lmem, nmem, 256) != 0) ok = 0;
            if (EXPECT_CARRY && (!ok || (cpu.nzcv ^ nnz) != 0x20000000u)) return 2;
            if (((cpu.nzcv ^ nnz) & g_forms[fi].fmask) != 0) ok = 0;
            if (!ok) {
                if (!f_bad) {
                    printf("DIFF:%s:state=%d:nz_nat=0x%08x:nz_lif=0x%08x:x0_nat=0x%llx:x0_lif=0x%llx\n",
                           g_forms[fi].name, si, nnz, cpu.nzcv, (unsigned long long)nr[0], (unsigned long long)cpu.x[0]);
                }
                f_bad = 1;
            }
        }
        if (!f_bad) printf("PASS:%s\n", g_forms[fi].name);
        if (f_bad) diffs++;
    }
    puts("DONE");
    return diffs ? 1 : 0;
}
''')
        cf = od / "cert_arm64.c"
        bf = od / "cert_arm64"
        cf.write_text(f"#define EXPECT_CARRY {int(inject_bug_for_mutation_test)}\n" + "\n".join(runner_lines))
        p_cc = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable",
             str(cf), str(o_path), str(tramp_o), "-o", str(bf)],
            capture_output=True, text=True,
        )
        if p_cc.returncode != 0:
            raise RuntimeError(f"ARM64 cert compile failed:\n{p_cc.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=60)
        rows = r.stdout.splitlines()
        if states_per_form < 1 or not forms or len(rows) != len(forms) + 1 or rows[-1] != "DONE" or r.stderr:
            raise RuntimeError("Incomplete ARM64 native certification")
        diffs = []
        for form, row in zip(forms, rows):
            if row == "PASS:" + form.name:
                continue
            import re
            hit = re.fullmatch(r"DIFF:" + re.escape(form.name) + r":state=(\d+):nz_nat=0x([0-9a-f]+):nz_lif=0x([0-9a-f]+):x0_nat=0x([0-9a-f]+):x0_lif=0x([0-9a-f]+)", row)
            if not hit or int(hit[1]) >= states_per_form:
                raise RuntimeError("Malformed ARM64 native mismatch")
            if inject_bug_for_mutation_test and (
                int(hit[1]) != 0 or (int(hit[2], 16) ^ int(hit[3], 16)) != 1 << 29
                or int(hit[4], 16) != int(hit[5], 16)
            ):
                raise RuntimeError("Unexpected ARM64 mutation signature")
            diffs.append(row[5:])
        if r.returncode != int(bool(diffs)):
            raise RuntimeError("Invalid ARM64 native runner exit")
        return CertReport(
            forms_tested=len(forms),
            states_per_form=states_per_form,
            total_runs=len(forms) * states_per_form,
            forms_identical=len(forms) - len(diffs),
            forms_differ=len(diffs),
            diffs=diffs,
            mutation_caught=inject_bug_for_mutation_test and len(diffs) == 1,
        )


def certify_arm64_with_mutation_control(states_per_form: int = 16) -> CertReport:
    """Run native Apple Silicon ARM64 differential certification + 1-bit NZCV mutation control."""
    rep = run_arm64_native_certification(states_per_form=states_per_form, inject_bug_for_mutation_test=False)
    mut = run_arm64_native_certification(states_per_form=min(states_per_form, 4), inject_bug_for_mutation_test=True)
    rep.mutation_caught = _carry_control_passed(rep, mut, len(build_arm64_form_catalog()), states_per_form, "adds_x_reg")
    return rep


# ============================================================================
# Windows RT ARM32 Thumb-2 Semantic Certifier (8 cases + mutation control)
# ============================================================================
def certify_arm32_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Windows RT ARM32 Thumb-2 semantics on native ARM64 (-O2) with mutation control."""
    thumb_c = r'''
#include <stdint.h>
uint32_t c_alu_flags(uint32_t a, uint32_t b) {
    uint64_t sum = (uint64_t)a + (uint64_t)b;
    return (uint32_t)sum + (uint32_t)(sum >> 32);
}
uint32_t c_it_pred(uint32_t x, uint32_t y) {
    uint32_t r = (x > y) ? (x - y) : (y - x);
    if ((r & 1u) == 0u) r += 0x100u; else r ^= 0x55u;
    return r;
}
uint32_t c_bitops(uint32_t v) {
    uint32_t b = (v >> 8) & 0xFFu;
    uint32_t rev = ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | (v >> 24);
    return rev ^ (b * 17u) ^ (uint32_t)__builtin_clz(v | 1u);
}
uint32_t c_mul_div(uint32_t a, uint32_t b) {
    uint64_t p = (uint64_t)a * (uint64_t)b;
    uint32_t q = b ? (a / b) : 0u;
    int32_t sq = (int32_t)b ? ((int32_t)a / (int32_t)b) : 0;
    return (uint32_t)(p >> 16) ^ q ^ (uint32_t)sq;
}
uint32_t c_mem_loop(uint8_t *buf, uint32_t n) {
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 7u + 3u);
        acc = (acc * 33u) ^ buf[i];
    }
    return acc;
}
uint32_t c_switch_tbl(uint32_t k) {
    switch (k & 7u) {
        case 0: return 0x1001u;
        case 1: return 0x2002u;
        case 2: return 0x3003u;
        case 3: return 0x4004u;
        case 4: return 0x5005u;
        case 5: return 0x6006u;
        case 6: return 0x7007u;
        default: return 0x8008u;
    }
}
uint32_t c_shifts(uint32_t x, uint32_t s) {
    uint32_t sh = s & 31u;
    int32_t sx = (int32_t)x;
    return (x << sh) ^ (x >> sh) ^ (uint32_t)(sx >> sh);
}
uint32_t c_call_nested(uint32_t a, uint32_t b) {
    return c_alu_flags(a, b) + c_it_pred(a, b) + c_switch_tbl(a);
}
uint32_t DriverEntry(uint32_t which, uint32_t a, uint32_t b) {
    switch (which) {
        case 0: return c_alu_flags(a, b);
        case 1: return c_it_pred(a, b);
        case 2: return c_bitops(a);
        case 3: return c_mul_div(a, b);
        case 4: return c_mem_loop((uint8_t *)(uintptr_t)a, b);
        case 5: return c_switch_tbl(a);
        case 6: return c_shifts(a, b);
        default: return c_call_nested(a, b);
    }
}
'''
    with tempfile.TemporaryDirectory(prefix="janus_cert_arm32_") as td:
        od = Path(td)
        c_p = od / "a32.c"
        obj_p = od / "a32.obj"
        sys_p = od / "a32.sys"
        c_p.write_text(thumb_c.replace("b * 17u", "b * 19u") if inject_mutation else thumb_c)
        p1 = subprocess.run(
            ["clang", "-x", "c", "-target", "thumbv7-pc-windows-msvc", "-mcpu=cortex-a15",
             "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(c_p), "-o", str(obj_p)],
            capture_output=True, text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"ARM32 cert compile failed:\n{p1.stderr}")
        p2 = subprocess.run(
            ["lld-link", "/machine:arm", "/subsystem:native", "/driver", "/nodefaultlib",
             "/timestamp:0", "/brepro", "/entry:DriverEntry", f"/out:{sys_p}", str(obj_p)],
            capture_output=True, text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"ARM32 cert link failed:\n{p2.stderr}")

        from .formats import load_driver
        drv = load_driver(sys_p, name="cert_arm32")
        lifted = lift_arm32_driver(drv, prefix="ca32", strict=True)
        c_src = lifted.c_source
        ref_runner = r'''
#include <stdio.h>
#include <string.h>
''' + thumb_c.replace("DriverEntry(", "ref_DriverEntry(") + r'''
int main(void) {
    int failed = 0;
    uint8_t img_ram[CA32_IMAGE_SIZE];
    uint8_t stk_ram[4096];
    uint8_t buf_l[64], buf_r[64];
    struct { const char *name; uint32_t w, a, b; int is_mem; } cases[8] = {
        {"alu_carry_64",   0, 0xF0000010u, 0x20000020u, 0},
        {"it_predication", 1, 0x00000050u, 0x00000013u, 0},
        {"bitops_clz_rev", 2, 0x12345678u, 0u,          0},
        {"mul_div_sdiv",   3, 0x00123456u, 0x00000037u, 0},
        {"mem_loop_64b",   4, 0x50000000u, 32u,         1},
        {"switch_tbh",     5, 5u,          0u,          0},
        {"shifts_asr_lsr", 6, 0x81234567u, 7u,          0},
        {"nested_calls",   7, 0xF0000003u, 0x20000011u, 0},
    };
    for (int i = 0; i < 8; ++i) {
        memcpy(img_ram, ca32_image_bytes, CA32_IMAGE_SIZE);
        memset(stk_ram, 0, sizeof(stk_ram));
        memset(buf_l, 0, sizeof(buf_l));
        memset(buf_r, 0, sizeof(buf_r));
        janus_bus_t bus; memset(&bus, 0, sizeof(bus));
        janus_bus_map(&bus, CA32_IMAGE_BASE, CA32_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
        janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
        janus_bus_map(&bus, 0x50000000u, sizeof(buf_l), buf_l, JANUS_MEM_RAM);
        janus_arm32_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus; cpu.r[13] = 0x40000F00u;
        cpu.r[0] = cases[i].w; cpu.r[1] = cases[i].a; cpu.r[2] = cases[i].b;
        ca32_call(&cpu, CA32_ENTRY_VA);
        uint32_t exp = cases[i].is_mem ? c_mem_loop(buf_r, cases[i].b) : ref_DriverEntry(cases[i].w, cases[i].a, cases[i].b);
        int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.r[0] == exp);
        if (cases[i].is_mem && memcmp(buf_l, buf_r, 64) != 0) ok = 0;
        if (bus.trap_count || bus.fault_count) return 2;
        if (i == 2) printf("VALUE:%s:%llx\n", cases[i].name, (unsigned long long)cpu.r[0]);
        printf("%s:%s\n", ok ? "PASS" : "FAIL", cases[i].name);
        if (!ok) failed++;
    }
    puts("DONE");
    return failed ? 1 : 0;
}
'''
        cf = od / "run_a32.c"
        bf = od / "run_a32"
        cf.write_text(c_src + "\n" + ref_runner)
        p3 = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)],
            capture_output=True, text=True,
        )
        if p3.returncode != 0:
            raise RuntimeError(f"ARM32 cert runner compile failed:\n{p3.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("arm32", r, ['alu_carry_64', 'it_predication', 'bitops_clz_rev', 'mul_div_sdiv', 'mem_loop_64b', 'switch_tbh', 'shifts_asr_lsr', 'nested_calls'])


# ============================================================================
# Windows 3.1 16-bit x86 NE Semantic Certifier (8 cases + mutation control)
# ============================================================================
def certify_x86_16_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Windows 3.1 16-bit x86 NE segmented semantics on native ARM64 (-O2)."""
    cases: List[Tuple[str, str, str, str]] = [
        ("alu16_add_sub_adc_sbb",
         "mov ax, 0xFFF0\nadd ax, 0x0020\nadc bx, 0x0001\nsub cx, 0x0010\nsbb dx, 0\nret",
         "cpu.r[X16_BX]=0x100; cpu.r[X16_CX]=0x0005; cpu.r[X16_DX]=0x0010;",
         "cpu.r[X16_AX]==0x0010 && cpu.r[X16_BX]==0x0102 && cpu.r[X16_CX]==0xFFF5 && cpu.r[X16_DX]==0x000F"),
        ("shift_rot16_8",
         "mov ax, 0x8005\nshl ax, 1\nmov bx, 0x8004\nsar bx, 2\nmov cx, 0x1234\nrol cx, 4\nmov dx, 0xABCD\nror dx, 4\nret",
         "",
         "cpu.r[X16_AX]==0x000A && cpu.r[X16_BX]==0xE001 && cpu.r[X16_CX]==0x2341 && cpu.r[X16_DX]==0xDABC"),
        ("mul_div_cbw_cwd",
         "mov al, 0xF0\ncbw\nmov bx, ax\nmov ax, 1000\ncwd\nmov cx, 7\nidiv cx\nret",
         "",
         "cpu.r[X16_BX]==0xFFF0 && cpu.r[X16_AX]==142 && cpu.r[X16_DX]==6"),
        ("seg_ds_es_ss_bp_wrap",
         "push bp\nmov bp, sp\nmov word [ds:0x0010], 0xCAFE\nmov ax, [ds:0x0010]\nmov [es:0x0020], ax\nmov bx, [es:0x0020]\npop bp\nret",
         "",
         "cpu.r[X16_AX]==0xCAFE && cpu.r[X16_BX]==0xCAFE"),
        ("rep_movsb_stosw_df0",
         "cld\nmov di, 0x0040\nmov ax, 0x5A3C\nmov cx, 4\nrep stosw\nmov si, 0x0040\nmov di, 0x0060\nmov cx, 8\nrep movsb\nmov ax, [es:0x0066]\nret",
         "cpu.seg[X16_DS]=2; cpu.seg[X16_ES]=2;",
         "cpu.r[X16_AX]==0x5A3C && cpu.r[X16_CX]==0"),
        ("port_io_8_16_outsb",
         "mov dx, 0x0300\nmov al, 0x21\nout dx, al\nin al, dx\nmov ah, 0x42\nret",
         "",
         "cpu.r[X16_AX]==0x4221"),
        ("loop_jcxz_jcc",
         "xor ax, ax\nmov cx, 10\n.lp:\nadd ax, cx\nloop .lp\njcxz .ok\nmov ax, 0xFFFF\n.ok:\nret",
         "",
         "cpu.r[X16_AX]==55 && cpu.r[X16_CX]==0"),
        ("far_retf_and_call",
         "call .sub\nadd ax, 7\nretf\n.sub:\nmov ax, 35\nret",
         "",
         "cpu.r[X16_AX]==42"),
    ]
    code_seg = bytearray(0x1000)
    data_seg = bytearray(0x1000)
    stride = 0x100
    vas: List[int] = []
    for i, (_nm, asm_body, _ic, _cc) in enumerate(cases):
        raw_b = _assemble_nasm(16, asm_body)
        if not (len(raw_b) <= stride):
            raise RuntimeError('Invalid certification input: len(raw_b) <= stride')
        code_seg[i * stride : i * stride + len(raw_b)] = raw_b
        vas.append(0x00010000 + i * stride)

    img = bytearray(0x20000)
    img[0 : len(code_seg)] = code_seg
    img[0x10000 : 0x10000 + len(data_seg)] = data_seg
    drv = LoadedDriver(
        name="janus_cert_x86_16",
        source_path="<cert_x86_16>",
        sha256="0" * 64,
        raw_size=len(img),
        fmt="NE",
        arch="x86_16",
        image_base=0x00010000,
        entry_va=vas[0],
        image=img,
        sections=[
            SectionInfo("CODE1", 0x00010000, 0x10000, len(code_seg), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
            SectionInfo("DATA2", 0x00020000, 0x10000, len(data_seg), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
        ],
        ne_seg_bases={1: 0x00010000, 2: 0x00020000},
        ne_entry_cs=1,
        ne_entry_ip=0,
        ne_auto_ds=2,
    )
    lifted = lift_x86_16_driver(drv, prefix="cx16", extra_roots=vas, strict=True)
    c_src = lifted.c_source
    if inject_mutation:
        mut = c_src.replace("if (sum > mask) fl |= X86_CF;", "if (sum <= mask) fl |= X86_CF;", 1)
        if not (mut != c_src):
            raise RuntimeError("x86-16 mutation control replacement did not match!")
        c_src = mut

    lines = [
        c_src,
        "#include <stdio.h>",
        "#include <string.h>",
        "static uint8_t g_last_port_val = 0;",
        "static uint32_t c_pin(janus_bus_t *b, uint16_t p, int w) { (void)b; (void)p; (void)w; return g_last_port_val; }",
        "static void c_pout(janus_bus_t *b, uint16_t p, uint32_t v, int w) { (void)b; (void)p; (void)w; g_last_port_val = (uint8_t)v; }",
        "int main(void) { int failed = 0; static uint8_t img_ram[CX16_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];",
    ]
    for i, (nm, _a, init_c, check_c) in enumerate(cases):
        lines.append("    { memcpy(img_ram, cx16_image_bytes, CX16_IMAGE_SIZE); memset(stk_ram, 0, sizeof(stk_ram)); g_last_port_val = 0;")
        lines.append("      janus_bus_t bus; memset(&bus, 0, sizeof(bus)); bus.port_in = c_pin; bus.port_out = c_pout;")
        lines.append("      janus_bus_map(&bus, CX16_IMAGE_BASE, CX16_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);")
        lines.append("      janus_bus_map(&bus, 0x00030000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);")
        lines.append("      janus_x86_16_cpu_t cpu; memset(&cpu, 0, sizeof(cpu)); cpu.bus = &bus;")
        lines.append("      cx16_init_segs(&cpu); cpu.seg_base[3] = 0x00030000u; cpu.seg[X16_SS] = 3; cpu.seg[X16_DS] = 2; cpu.seg[X16_ES] = 2; cpu.r[X16_SP] = 0x8000u;")
        lines.append(f"      {init_c}")
        lines.append(f"      cx16_call(&cpu, 0x{vas[i]:08x}u);")
        if nm in _MUTATION_FAILURES["x86_16"]:
            lines.append("      if (cpu.r[X16_AX] != 0x10 || cpu.r[X16_CX] != 0xfff5 || cpu.r[X16_DX] != 15) return 2;")
            lines.append(f'      printf("VALUE:{nm}:%llx\\n", (unsigned long long)cpu.r[X16_BX]);')
        lines.append(f'      if (bus.trap_count || bus.fault_count) return 2; if (!({check_c})) {{ printf("FAIL:{nm}\\n"); failed++; }} else puts("PASS:{nm}"); }}')
    lines.append("    puts(\"DONE\"); return failed ? 1 : 0; }")

    with tempfile.TemporaryDirectory(prefix="janus_cx16_") as td:
        cf, bf = Path(td) / "cx16.c", Path(td) / "cx16"
        cf.write_text("\n".join(lines))
        p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"x86-16 cert compile failed:\n{p.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("x86_16", r, (x[0] for x in cases))


def certify_all_9_isas(states_per_form: int = 16) -> Dict[str, object]:
    """Run hardware-faithful differential & semantic certification across ALL 9 Windows ISAs."""
    r32 = certify_with_mutation_control(states_per_form=states_per_form)
    r64 = certify_x64_with_mutation_control(states_per_form=states_per_form)
    ra64 = certify_arm64_with_mutation_control(states_per_form=states_per_form)
    rr = certify_risc_with_mutation_controls()
    ra32 = certify_arm32_semantics(inject_mutation=False)
    ra32.mutation_caught = mutation_detected(ra32, certify_arm32_semantics(inject_mutation=True))
    rx16 = certify_x86_16_semantics(inject_mutation=False)
    rx16.mutation_caught = mutation_detected(rx16, certify_x86_16_semantics(inject_mutation=True))
    xstates = states_per_form
    count32, count64 = len(build_form_catalog()), len(build_x64_form_catalog())
    all_ok = (
        _forms_passed(r32, count32, xstates) and r32.mutation_caught
        and _forms_passed(r64, count64, xstates) and r64.mutation_caught
        and _forms_passed(ra64, len(build_arm64_form_catalog()), states_per_form) and ra64.mutation_caught
        and _suite_passed({"arm32": ra32, "x86_16": rx16}, {"arm32", "x86_16"})
        and risc_suite_passed(rr)
    )
    return {
        "x86_32": asdict(r32),
        "x86_64": asdict(r64),
        "arm64": asdict(ra64),
        "arm32": asdict(ra32),
        "x86_16": asdict(rx16),
        "risc": {k: asdict(v) for k, v in rr.items()},
        "all_passed": all_ok,
    }


def _find_llvm_clang() -> str:
    hb = Path("/opt/homebrew/opt/llvm/bin/clang")
    return str(hb) if hb.is_file() else "clang"


# ============================================================================
# Classic Mac OS System 1-7 Motorola 68k Semantic Certifier (6 cases + mutation)
# ============================================================================
def certify_m68k_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Classic Mac OS System 7 Motorola 68000-68040 semantics on native ARM64 (-O2)."""
    from .formats import load_driver_bytes

    raw = build_system7_68k_ne2000_drvr()
    drv = load_driver_bytes(raw, name="sys7_cert.drvr")
    lifted = lift_m68k_driver(drv, prefix="cm68k", strict=True)
    c_src = lifted.c_source
    if inject_mutation:
        mut = c_src.replace("case 7: return zf;", "case 7: return !zf;", 1)
        if not (mut != c_src):
            raise RuntimeError("m68k mutation control replacement did not match!")
        c_src = mut

    open_va = drv.exports["drvrOpen"]
    prime_va = drv.exports["drvrPrime"]
    close_va = drv.exports["drvrClose"]
    mac = bytes.fromhex("080007680007")
    frame = (b"\xff" * 6 + mac + bytes.fromhex("08060001080006040001") + mac
             + bytes([10, 0, 2, 15]) + bytes(6) + b"JANUS-SYS7-68K-DRVR!!\0")
    frame_c = ", ".join(map(str, frame))
    runner = f'''
#include <stdio.h>
#include <string.h>
static uint8_t g_regs[32];
static const uint8_t expected_frame[60] = {{ {frame_c} }};
static uint8_t g_tx_buf[128];
static uint32_t g_tx_pos = 0;
static int g_absent = 0;
static int g_tx_kicked = 0;
static uint32_t g_traps_seen = 0;
static uint16_t g_last_trap = 0;
static uint32_t m_mmio_r(janus_bus_t *b, uint32_t addr, int w) {{
    (void)b; (void)w;
    if (g_absent) return 0xFFu;
    uint32_t off = addr & 0x1Fu;
    if (off == 0x07u) return g_tx_kicked ? 0x42u : 0x40u;
    return g_regs[off];
}}
static void m_mmio_w(janus_bus_t *b, uint32_t addr, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t off = addr & 0x1Fu;
    g_regs[off] = (uint8_t)v;
    if (off == 0x10u && g_tx_pos < sizeof(g_tx_buf)) g_tx_buf[g_tx_pos++] = (uint8_t)v;
    if (off == 0x00u && (v & 0x04u)) g_tx_kicked = 1;
}}
static void m_on_trap(janus_m68k_cpu_t *c, uint16_t tw) {{
    (void)c; g_traps_seen++; g_last_trap = tw;
}}
int main(void) {{
    int failed = 0;
    uint8_t img_ram[CM68K_IMAGE_SIZE];
    uint8_t stk_ram[4096];
    memcpy(img_ram, cm68k_image_bytes, CM68K_IMAGE_SIZE);
    memset(stk_ram, 0, sizeof(stk_ram));
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.mmio_read = m_mmio_r; bus.mmio_write = m_mmio_w;
    janus_bus_map(&bus, CM68K_IMAGE_BASE, CM68K_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x00200000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xF0000000u, 0x100u, 0, JANUS_MEM_MMIO);

    janus_m68k_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.on_trap = m_on_trap; cpu.a[7] = 0x00200F00u; cpu.a[0] = 0xF0000000u;
    cm68k_call(&cpu, 0x{open_va:08x}u);
    if (!(cpu.d[0] == 0u && bus.trap_count == 0 && bus.fault_count == 0)) {{ printf("FAIL:drvr_open\\n"); failed++; }} else puts("PASS:drvr_open");
    if (bus.trap_count || bus.fault_count) return 2;
    if (!(g_traps_seen == 1u && g_last_trap == 0xA029u)) {{ printf("FAIL:aline_trap_0xA029\\n"); failed++; }} else puts("PASS:aline_trap_0xA029");
    if (bus.trap_count || bus.fault_count) return 2;
    if (!(g_regs[0x0E] == 0x48u && g_regs[0x01] == 0x46u && g_regs[0x02] == 0x80u)) {{ printf("FAIL:dp8390_init_regs\\n"); failed++; }} else puts("PASS:dp8390_init_regs");
    if (bus.trap_count || bus.fault_count) return 2;

    cpu.a[7] = 0x00200F00u; cpu.a[0] = 0xF0000000u;
    cm68k_call(&cpu, 0x{prime_va:08x}u);
    if (g_tx_pos != 60 || !g_tx_kicked || memcmp(g_tx_buf, expected_frame, 60)) return 2;
    printf("VALUE:drvr_prime_tx60:%x\\n", cpu.d[0]);
    if (!(cpu.d[0] == 60u && g_tx_pos == 60u && g_tx_kicked == 1 && memcmp(g_tx_buf + 38, "JANUS-SYS7-68K-DRVR!!", 21) == 0)) {{
        printf("FAIL:drvr_prime_tx60\\n"); failed++;
    }} else puts("PASS:drvr_prime_tx60");
    if (bus.trap_count || bus.fault_count) return 2;

    g_absent = 1; g_tx_pos = 0; g_tx_kicked = 0;
    cpu.a[7] = 0x00200F00u; cpu.a[0] = 0xF0000000u;
    cm68k_call(&cpu, 0x{prime_va:08x}u);
    if (g_tx_pos != 60 || !g_tx_kicked || memcmp(g_tx_buf, expected_frame, 60)) return 2;
    printf("VALUE:absent_nic_guard:%x\\n", cpu.d[0]);
    if (!(cpu.d[0] == 0u)) {{ printf("FAIL:absent_nic_guard\\n"); failed++; }} else puts("PASS:absent_nic_guard");
    if (bus.trap_count || bus.fault_count) return 2;

    g_absent = 0;
    cpu.a[7] = 0x00200F00u; cpu.a[0] = 0xF0000000u;
    cm68k_call(&cpu, 0x{close_va:08x}u);
    if (!(cpu.d[0] == 0u && g_regs[0x00] == 0x21u)) {{ printf("FAIL:drvr_close\\n"); failed++; }} else puts("PASS:drvr_close");
    if (bus.trap_count || bus.fault_count) return 2;
    puts("DONE");
    return failed ? 1 : 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_cm68k_") as td:
        cf, bf = Path(td) / "cm68k.c", Path(td) / "cm68k"
        cf.write_text(c_src + "\n" + runner)
        p = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"m68k cert compile failed:\n{p.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("m68k", r, ['drvr_open', 'aline_trap_0xA029', 'dp8390_init_regs', 'drvr_prime_tx60', 'absent_nic_guard', 'drvr_close'])


# ============================================================================
# Big-Endian PowerPC 32-bit Semantic Certifier (8 cases + mutation control)
# ============================================================================
def certify_ppc_be_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Big-Endian PowerPC 32-bit (Mac OS 9 PEF / OS X PPC / Linux PPC) semantics."""
    from .formats import load_driver

    ppc_c = r'''
#include <stdint.h>
uint32_t p_alu(uint32_t a, uint32_t b) { return (a + b) ^ (a - b) ^ (a * 37u); }
uint32_t p_mul_div(uint32_t a, uint32_t b) {
    uint64_t hi = ((uint64_t)a * (uint64_t)b) >> 32;
    uint32_t q = b ? (a / b) : 0u;
    int32_t sq = (int32_t)b ? ((int32_t)a / (int32_t)b) : 0;
    return (uint32_t)hi ^ q ^ (uint32_t)sq;
}
uint32_t p_shifts_rot(uint32_t x, uint32_t s) {
    uint32_t sh = s & 31u;
    uint32_t rot = sh ? ((x << sh) | (x >> (32u - sh))) : x;
    return rot ^ (x >> 7) ^ (uint32_t)((int32_t)x >> 5) ^ (uint32_t)__builtin_clz(x | 1u);
}
uint32_t p_branch(uint32_t a, uint32_t b) {
    uint32_t r = ((int32_t)a < (int32_t)b) ? (a + 0x100u) : (b + 0x200u);
    if (a > b) r ^= 0x55AAu;
    return r;
}
uint32_t p_mem_be(uint8_t *buf, uint32_t n) {
    uint32_t acc = 0xCAFEBABEu;
    for (uint32_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 11u + 5u);
        acc = (acc * 31u) ^ buf[i];
    }
    return acc;
}
uint32_t p_ext(uint32_t v) {
    int32_t sb = (int8_t)(v & 0xFFu);
    int32_t sh = (int16_t)(v & 0xFFFFu);
    return (uint32_t)(sb + sh);
}
uint32_t p_bitfield(uint32_t a, uint32_t b) {
    return (a & 0xFFFF000Fu) | ((b & 0x0FFFu) << 4);
}
uint32_t DriverEntry(uint32_t which, uint32_t a, uint32_t b) {
    switch (which) {
        case 0: return p_alu(a, b);
        case 1: return p_mul_div(a, b);
        case 2: return p_shifts_rot(a, b);
        case 3: return p_branch(a, b);
        case 4: return p_mem_be((uint8_t *)(uintptr_t)a, b);
        case 5: return p_ext(a);
        case 6: return p_bitfield(a, b);
        default: return p_alu(a, b) + p_branch(a, b);
    }
}
'''
    with tempfile.TemporaryDirectory(prefix="janus_cppcbe_") as td:
        od = Path(td)
        c_p, o_p = od / "p.c", od / "p.o"
        c_p.write_text(ppc_c.replace("a * 37u", "a * 39u") if inject_mutation else ppc_c)
        p1 = subprocess.run(
            [_find_llvm_clang(), "-x", "c", "-target", "powerpc-unknown-linux-gnu",
             "-O2", "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-pie", "-fno-stack-protector",
             "-c", str(c_p), "-o", str(o_p)],
            capture_output=True, text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"PPC-BE cert compile failed:\n{p1.stderr}")
        drv = load_driver(o_p, name="cert_ppc_be")
        lifted = lift_ppc_be_driver(drv, prefix="cppcbe", strict=True)
        c_src = lifted.c_source
        runner = "#include <stdio.h>\n#include <string.h>\n" + ppc_c.replace("DriverEntry(", "ref_DriverEntry(") + r'''
int main(void) {
    int failed = 0;
    uint8_t img_ram[CPPCBE_IMAGE_SIZE], stk_ram[4096], buf_l[64], buf_r[64];
    struct { const char *name; uint32_t w, a, b; int is_mem; } cases[8] = {
        {"alu_basic",   0, 0x12345678u, 0x00ABCDEFu, 0},
        {"mul_div",     1, 0xF0001234u, 0x00000037u, 0},
        {"shifts_rot",  2, 0x81234567u, 11u,         0},
        {"branch_cr",   3, 0xFFFFFFF0u, 0x00000010u, 0},
        {"mem_be_loop", 4, 0x50000000u, 32u,         1},
        {"sign_ext",    5, 0x000080F5u, 0u,          0},
        {"rlwimi_bf",   6, 0xAA000005u, 0x00000123u, 0},
        {"nested_call", 7, 0x00000050u, 0x00000020u, 0},
    };
    for (int i = 0; i < 8; ++i) {
        memcpy(img_ram, cppcbe_image_bytes, CPPCBE_IMAGE_SIZE);
        memset(stk_ram, 0, sizeof(stk_ram)); memset(buf_l, 0, 64); memset(buf_r, 0, 64);
        janus_bus_t bus; memset(&bus, 0, sizeof(bus));
        janus_bus_map(&bus, CPPCBE_IMAGE_BASE, CPPCBE_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
        janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
        janus_bus_map(&bus, 0x50000000u, sizeof(buf_l), buf_l, JANUS_MEM_RAM);
        janus_ppc_be_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus; cpu.gpr[1] = 0x40000F00u;
        cpu.gpr[3] = cases[i].w; cpu.gpr[4] = cases[i].a; cpu.gpr[5] = cases[i].b;
        cppcbe_call(&cpu, CPPCBE_ENTRY_VA);
        uint32_t exp = cases[i].is_mem ? p_mem_be(buf_r, cases[i].b) : ref_DriverEntry(cases[i].w, cases[i].a, cases[i].b);
        int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.gpr[3] == exp);
        if (cases[i].is_mem && memcmp(buf_l, buf_r, 64) != 0) ok = 0;
        if (bus.trap_count || bus.fault_count) return 2;
        if (i == 0 || i == 7) printf("VALUE:%s:%llx\n", cases[i].name, (unsigned long long)cpu.gpr[3]);
        printf("%s:%s\n", ok ? "PASS" : "FAIL", cases[i].name);
        if (!ok) failed++;
    }
    puts("DONE");
    return failed ? 1 : 0;
}
'''
        cf, bf = od / "run_ppc.c", od / "run_ppc"
        cf.write_text(c_src + "\n" + runner)
        p2 = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p2.returncode != 0:
            raise RuntimeError(f"PPC-BE cert runner compile failed:\n{p2.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("ppc_be", r, ['alu_basic', 'mul_div', 'shifts_rot', 'branch_cr', 'mem_be_loop', 'sign_ext', 'rlwimi_bf', 'nested_call'])


# ============================================================================
# Linux RISC-V 64-bit (RV64IMAC) Semantic Certifier (8 cases + mutation control)
# ============================================================================
def certify_riscv64_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Linux RISC-V 64-bit (RV64IMAC) semantics on native ARM64 (-O2)."""
    from .formats import load_driver

    rv_c = r'''
#include <stdint.h>
uint64_t r_alu64(uint64_t a, uint64_t b) { return (a + b) ^ (a - b) ^ ((uint64_t)(int64_t)(int32_t)(a + 7u)); }
uint64_t r_mul_div(uint64_t a, uint64_t b) {
    uint64_t p = a * b;
    uint64_t q = b ? (a / b) : ~0ull;
    uint64_t rm = b ? (a % b) : a;
    return p ^ q ^ rm;
}
uint64_t r_shifts(uint64_t x, uint64_t s) {
    uint32_t sh = (uint32_t)(s & 63u);
    return (x << sh) ^ (x >> sh) ^ (uint64_t)((int64_t)x >> sh);
}
uint64_t r_branch(uint64_t a, uint64_t b) {
    uint64_t r = ((int64_t)a < (int64_t)b) ? (a + 0x1000ull) : (b + 0x2000ull);
    if (a > b) r ^= 0x55AA55AAull;
    return r;
}
uint64_t r_mem_loop(uint8_t *buf, uint64_t n) {
    uint64_t acc = 0x1122334455667788ull;
    for (uint64_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 13u + 7u);
        acc = (acc * 33ull) ^ buf[i];
    }
    return acc;
}
uint64_t r_atomic(uint64_t *slot, uint64_t delta) {
    return __atomic_fetch_add(slot, delta, __ATOMIC_SEQ_CST);
}
uint64_t r_signed_div(int64_t a, int64_t b) {
    return b ? (uint64_t)((a / b) ^ (a % b)) : 0ull;
}
uint64_t DriverEntry(uint64_t which, uint64_t a, uint64_t b) {
    switch (which) {
        case 0: return r_alu64(a, b);
        case 1: return r_mul_div(a, b);
        case 2: return r_shifts(a, b);
        case 3: return r_branch(a, b);
        case 4: return r_mem_loop((uint8_t *)(uintptr_t)a, b);
        case 5: return r_atomic((uint64_t *)(uintptr_t)a, b);
        case 6: return r_signed_div((int64_t)a, (int64_t)b);
        default: return r_alu64(a, b) + r_branch(a, b);
    }
}
'''
    with tempfile.TemporaryDirectory(prefix="janus_crv64_") as td:
        od = Path(td)
        c_p, o_p = od / "r.c", od / "r.o"
        c_p.write_text(rv_c)
        p1 = subprocess.run(
            [_find_llvm_clang(), "-x", "c", "-target", "riscv64-unknown-linux-gnu",
             "-O2", "-mno-relax", "-fno-jump-tables", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(c_p), "-o", str(o_p)],
            capture_output=True, text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"RISC-V 64 cert compile failed:\n{p1.stderr}")
        drv = load_driver(o_p, name="cert_rv64")
        lifted = lift_riscv64_driver(drv, prefix="crv64", strict=True)
        c_src = lifted.c_source
        if inject_mutation:
            mut = c_src.replace("return (v >> 63) ? ((v >> sh) | (~0ull << (64u - sh))) : (v >> sh);",
                                "return (v >> sh);", 1)
            if not (mut != c_src):
                raise RuntimeError("RISC-V 64 mutation control replacement did not match!")
            c_src = mut

        runner = "#include <stdio.h>\n#include <string.h>\n" + rv_c.replace("DriverEntry(", "ref_DriverEntry(") + r'''
int main(void) {
    int failed = 0;
    uint8_t img_ram[CRV64_IMAGE_SIZE], stk_ram[4096], buf_l[64], buf_r[64];
    struct { const char *name; uint64_t w, a, b; int mode; } cases[8] = {
        {"alu64_w",     0, 0x0123456789ABCDEFULL, 0x00000000FEDCBA98ULL, 0},
        {"mul_divu",    1, 0x123456789ABCDEF0ULL, 0x0000000000000037ULL, 0},
        {"shifts_sra",  2, 0x8000123456789ABCULL, 13ULL,                 0},
        {"branch_blt",  3, 0xFFFFFFFFFFFFFFF0ULL, 0x0000000000000010ULL, 0},
        {"mem_loop",    4, 0x0000000050000000ULL, 32ULL,                 1},
        {"amo_add",     5, 0x0000000050000000ULL, 42ULL,                 2},
        {"signed_div",  6, 0xFFFFFFFFFFFFFC18ULL, 7ULL,                  0},
        {"nested_call", 7, 0x0000000000000050ULL, 0x0000000000000020ULL, 0},
    };
    for (int i = 0; i < 8; ++i) {
        memcpy(img_ram, crv64_image_bytes, CRV64_IMAGE_SIZE);
        memset(stk_ram, 0, sizeof(stk_ram)); memset(buf_l, 0, 64); memset(buf_r, 0, 64);
        if (cases[i].mode == 2) { uint64_t init = 100ULL; memcpy(buf_l, &init, 8); memcpy(buf_r, &init, 8); }
        janus_rv64_bus_t bus; memset(&bus, 0, sizeof(bus));
        janus_rv64_bus_map(&bus, CRV64_IMAGE_BASE, CRV64_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
        janus_rv64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
        janus_rv64_bus_map(&bus, 0x0000000050000000ull, sizeof(buf_l), buf_l, JANUS_MEM_RAM);
        janus_rv64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus; cpu.x[2] = 0x0000000040000F00ull;
        cpu.x[10] = cases[i].w; cpu.x[11] = cases[i].a; cpu.x[12] = cases[i].b;
        crv64_call(&cpu, CRV64_ENTRY_VA);
        uint64_t exp = 0;
        if (cases[i].mode == 1) exp = r_mem_loop(buf_r, cases[i].b);
        else if (cases[i].mode == 2) exp = r_atomic((uint64_t *)buf_r, cases[i].b);
        else exp = ref_DriverEntry(cases[i].w, cases[i].a, cases[i].b);
        int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.x[10] == exp);
        if (cases[i].mode != 0 && memcmp(buf_l, buf_r, 64) != 0) ok = 0;
        if (bus.trap_count || bus.fault_count) return 2;
        if (i == 2) printf("VALUE:%s:%llx\n", cases[i].name, (unsigned long long)cpu.x[10]);
        printf("%s:%s\n", ok ? "PASS" : "FAIL", cases[i].name);
        if (!ok) failed++;
    }
    puts("DONE");
    return failed ? 1 : 0;
}
'''
        cf, bf = od / "run_rv64.c", od / "run_rv64"
        cf.write_text(c_src + "\n" + runner)
        p2 = subprocess.run(["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)], capture_output=True, text=True)
        if p2.returncode != 0:
            raise RuntimeError(f"RISC-V 64 cert runner compile failed:\n{p2.stderr}")
        r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
        return _semantic_report("riscv64", r, ['alu64_w', 'mul_divu', 'shifts_sra', 'branch_blt', 'mem_loop', 'amo_add', 'signed_div', 'nested_call'])


# ============================================================================
# Apple II (1977) MOS 6502 Differential & Semantic Certifier (8 cases + mutation)
# ============================================================================
def certify_6502_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify MOS 6502 semantics (binary/BCD ALU, shifts, branches, wrap quirks, Apple II Slot 3 ROM)."""
    from .formats import load_driver_bytes

    cases_asm: List[Tuple[str, str]] = [
        (
            "binary_adc_sbc_v_c",
            "CLC\nLDA #$7F\nADC #$01\nSTA $20\nPHP\nPLA\nSTA $21\nSEC\nLDA #$10\nSBC #$25\nSTA $22\nPHP\nPLA\nSTA $23\nRTS\n",
        ),
        (
            "bcd_decimal_adc_sbc",
            "SED\nCLC\nLDA #$49\nADC #$38\nSTA $24\nSEC\nLDA #$83\nSBC #$29\nSTA $25\nCLD\nRTS\n",
        ),
        (
            "shifts_rotates_mem",
            "LDA #$85\nASL A\nSTA $26\nROL A\nSTA $27\nROR A\nSTA $28\nLSR A\nSTA $29\nRTS\n",
        ),
        (
            "branches_and_bit",
            "LDA #$C0\nSTA $30\nLDA #$40\nBIT $30\nBVS vset\nLDA #$00\nBEQ done\nvset:\nBMI nset\nLDA #$11\nBNE done\nnset:\nLDA #$A5\ndone:\nSTA $31\nRTS\n",
        ),
        (
            "zp_wrap_indirect_y",
            "LDA #$00\nSTA $FE\nLDA #$03\nSTA $FF\nLDA #$5A\nSTA $0305\nLDY #$05\nLDA ($FE),Y\nEOR #$FF\nSTA $32\nLDX #$FF\nLDA #$77\nSTA $02\nLDA $03,X\nSTA $33\nRTS\n",
        ),
        (
            "jmp_indirect_page_wrap",
            "LDA #<target_lbl\nSTA $02FF\nLDA #>target_lbl\nSTA $0200\nLDA #$99\nSTA $0300\nJMP ($02FF)\ntarget_lbl:\nLDA #$42\nSTA $34\nRTS\n",
        ),
        (
            "jsr_rts_php_plp",
            "LDA #$12\nJSR sub_fn\nSTA $35\nRTS\nsub_fn:\nCLC\nADC #$30\nPHA\nLDA #$00\nPLA\nRTS\n",
        ),
    ]

    values = []
    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_c6502_") as td:
        od = Path(td)
        # Cases 1..7: differential check against independent Python run_6502_cpu
        for cname, asm_src in cases_asm:
            code, _syms = assemble_6502(asm_src, origin=0x0800)
            bfile = package_apple2_dos33_bin(code, load_addr=0x0800)
            ref = run_6502_cpu(code, 0x0800, load_addr=0x0800)
            drv = load_driver_bytes(bfile, name=f"c6502_{cname}.bin")
            lifted = lift_6502_driver(drv, prefix="c65", extra_roots=sorted(set(_syms.values())), strict=True)
            c_src = lifted.c_source
            if inject_mutation:
                mut = c_src.replace(
                    "uint16_t bin = (uint16_t)c->a + (uint16_t)val + cin;",
                    "uint16_t bin = (uint16_t)c->a + (uint16_t)val + cin + 1u;",
                    1,
                )
                if not (mut != c_src):
                    raise RuntimeError("MOS 6502 mutation control replacement did not match!")
                c_src = mut
            ref_zp = ", ".join(f"0x{b:02x}u" for b in ref.ram[0x20:0x40])
            if ref.halted:
                raise RuntimeError(f"6502 reference halted during {cname}")
            guard = _machine_guard(
                "mos6502", cname, {"a": ref.a, "x": ref.x, "y": ref.y, "sp": ref.sp, "p": ref.p},
                ref.ram[0x20:0x40], 0x20, inject_mutation,
            )
            runner = f'''
#include <stdio.h>
#include <string.h>
static const uint8_t k_ref_zp[32] = {{ {ref_zp} }};
int main(void) {{
    uint8_t ram[0x10000];
    memset(ram, 0, sizeof(ram));
    memcpy(ram + C65_IMAGE_BASE, c65_image_bytes, C65_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, 0x0000u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_6502_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.sp = 0xFDu; cpu.p = 0x24u;
    c65_call(&cpu, C65_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0
        && cpu.a == 0x{ref.a:02x}u && cpu.x == 0x{ref.x:02x}u && cpu.y == 0x{ref.y:02x}u
        && memcmp(ram + 0x20, k_ref_zp, 32) == 0);
    if (bus.trap_count || bus.fault_count || cpu.halted) return 2;
    if (cpu.sp != {ref.sp}u || cpu.p != {ref.p}u) return 2;
    {guard}
    puts(ok ? "PASS:{cname}" : "FAIL:{cname}");
    puts("DONE");
    return ok ? 0 : 1;
}}
'''
            cf, bf = od / f"{cname}.c", od / cname
            cf.write_text("#include <stdio.h>\n" + c_src + "\n" + runner)
            p = subprocess.run(
                ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf), "-o", str(bf)],
                capture_output=True, text=True,
            )
            if p.returncode != 0:
                raise RuntimeError(f"6502 cert compile failed ({cname}):\n{p.stderr}")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            result = _semantic_report("mos6502", r, [cname])
            fails.extend(result.failures)
            values.extend(result.observed_values)

        # Case 8: Authentic 1977 Apple II Slot 3 Peripheral Card ROM DP8390 60-byte ARP TX + absent-card guard
        rom = build_apple2_6502_ne2000_rom()
        exp_arp = expected_apple2_arp_frame()
        drv_rom = load_driver_bytes(rom, name="apple2_slot3.rom")
        lifted_rom = lift_6502_driver(drv_rom, prefix="a2r", strict=True)
        c_rom = lifted_rom.c_source
        if inject_mutation:
            mut = c_rom.replace(
                "uint16_t bin = (uint16_t)c->a + (uint16_t)val + cin;",
                "uint16_t bin = (uint16_t)c->a + (uint16_t)val + cin + 1u;",
                1,
            )
            if not (mut != c_rom):
                raise RuntimeError("MOS 6502 ROM mutation control replacement did not match!")
            c_rom = mut
        exp_arp_c = ", ".join(f"0x{b:02x}u" for b in exp_arp)
        rom_runner = f'''
#include <stdio.h>
#include <string.h>
static const uint8_t k_exp_arp[60] = {{ {exp_arp_c} }};
static uint8_t g_regs[16];
static uint8_t g_tx[128];
static uint32_t g_tx_len = 0;
static int g_kicked = 0;
static int g_absent = 0;
static uint32_t a2_r(janus_bus_t *b, uint32_t addr, int w) {{
    (void)b; (void)w;
    if (g_absent) return 0xFFu;
    uint32_t off = addr & 0x0Fu;
    if (off == 0x07u) return g_kicked ? 0x42u : 0x40u;
    return g_regs[off];
}}
static void a2_w(janus_bus_t *b, uint32_t addr, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t off = addr & 0x0Fu;
    g_regs[off] = (uint8_t)v;
    if (off == 0x0Fu && g_tx_len < sizeof(g_tx)) g_tx[g_tx_len++] = (uint8_t)v;
    if (off == 0x00u && (v & 0x04u)) g_kicked = 1;
}}
int main(void) {{
    uint8_t ram[0x0800];
    uint8_t rom_copy[A2R_IMAGE_SIZE];
    memset(ram, 0, sizeof(ram));
    memcpy(rom_copy, a2r_image_bytes, A2R_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.mmio_read = a2_r; bus.mmio_write = a2_w;
    janus_bus_map(&bus, 0x0000u, sizeof(ram), ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xC0B0u, 0x10u, 0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, A2R_IMAGE_BASE, A2R_IMAGE_SIZE, rom_copy, JANUS_MEM_RAM);
    janus_6502_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.sp = 0xFDu; cpu.p = 0x24u;
    a2r_call(&cpu, A2R_ENTRY_VA);
    if (cpu.halted) return 2;
    int ok1 = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.a == 60u && g_kicked == 1
               && g_tx_len == 60u && memcmp(g_tx, k_exp_arp, 60) == 0);
    g_absent = 1; g_tx_len = 0; g_kicked = 0;
    memset(&cpu, 0, sizeof(cpu)); cpu.bus = &bus; cpu.sp = 0xFDu; cpu.p = 0x24u;
    a2r_call(&cpu, A2R_ENTRY_VA);
    if (cpu.halted) return 2;
    int ok2 = (cpu.a == 0xFFu && g_tx_len == 0u && g_kicked == 0);
    if (bus.trap_count || bus.fault_count) return 2;
    puts(ok1 && ok2 ? "PASS:apple2_slot3_ne2000_rom" : "FAIL:apple2_slot3_ne2000_rom");
    puts("DONE");
    return (ok1 && ok2) ? 0 : 1;
}}
'''
        cf_r, bf_r = od / "slot3_rom.c", od / "slot3_rom"
        cf_r.write_text("#include <stdio.h>\n" + c_rom + "\n" + rom_runner)
        pr = subprocess.run(
            ["clang", "-arch", "arm64", "-O2", "-Wno-unused-function", "-Wno-unused-const-variable", str(cf_r), "-o", str(bf_r)],
            capture_output=True, text=True,
        )
        if pr.returncode != 0:
            raise RuntimeError(f"6502 ROM cert compile failed:\n{pr.stderr}")
        rr = subprocess.run([str(bf_r)], capture_output=True, text=True, timeout=10)
        fails.extend(_checked_cases(rr, ["apple2_slot3_ne2000_rom"]))

    return RiscCertReport("mos6502", 8, 8 - len(fails), len(fails), fails, False, tuple(values))


def certify_sparc32_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Sun SPARC V8 (32-bit) semantics on native ARM64 (-O2)."""
    from .solaris_shims import certify_sparc_semantics

    return certify_sparc_semantics(is64=False, inject_mutation=inject_mutation)


def certify_sparc64_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Sun UltraSPARC V9 (64-bit) semantics on native ARM64 (-O2)."""
    from .solaris_shims import certify_sparc_semantics

    return certify_sparc_semantics(is64=True, inject_mutation=inject_mutation)


def certify_pdp11_isa_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify 1975 DEC PDP-11 Research Unix V7 semantics on native ARM64 (-O2)."""
    from .pdp11_unix_reversible import certify_pdp11_semantics

    return certify_pdp11_semantics(inject_mutation=inject_mutation)


def certify_z80_isa_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify 1974 Digital Research CP/M-80 Zilog Z80 semantics on native ARM64 (-O2)."""
    from .cpm_z80_reversible import certify_z80_semantics

    return certify_z80_semantics(inject_mutation=inject_mutation)


def certify_mips_be_isa_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify SGI IRIX / Linux Big-Endian MIPS semantics on native ARM64 (-O2)."""
    from .lift_mips_be import certify_mips_be_semantics

    return certify_mips_be_semantics(inject_mutation=inject_mutation)


def certify_s390x_isa_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify IBM Mainframe z/Architecture s390x semantics on native ARM64 (-O2)."""
    from .lift_s390x import certify_s390x_semantics

    return certify_s390x_semantics(inject_mutation=inject_mutation)


def certify_all_19_isas(states_per_form: int = 16, rosetta_free: bool = False) -> Dict[str, object]:
    """Run hardware-faithful differential & semantic certification across ALL 19 ISAs (Rosetta-free capable)."""
    from .rosetta_free_oracle import (
        _CURATED_X86_32_FORM_NAMES,
        _CURATED_X86_64_FORM_NAMES,
        certify_x64_qemu_tcg_rosetta_free,
        certify_x86_qemu_tcg_rosetta_free,
        rosetta_available,
    )

    use_rosetta = (not rosetta_free) and rosetta_available()
    if use_rosetta:
        r32 = certify_with_mutation_control(states_per_form=states_per_form)
        r64 = certify_x64_with_mutation_control(states_per_form=states_per_form)
    else:
        r32 = certify_x86_qemu_tcg_rosetta_free(states_per_form=min(states_per_form, 8))
        r64 = certify_x64_qemu_tcg_rosetta_free(states_per_form=min(states_per_form, 8))

    ra64 = certify_arm64_with_mutation_control(states_per_form=states_per_form)
    rr = certify_risc_with_mutation_controls()
    extra_sem: Dict[str, RiscCertReport] = {}
    for arch, fn in [
        ("arm32", certify_arm32_semantics),
        ("x86_16", certify_x86_16_semantics),
        ("m68k", certify_m68k_semantics),
        ("ppc_be", certify_ppc_be_semantics),
        ("riscv64", certify_riscv64_semantics),
        ("mos6502", certify_6502_semantics),
        ("sparc", certify_sparc32_semantics),
        ("sparc64", certify_sparc64_semantics),
        ("pdp11", certify_pdp11_isa_semantics),
        ("z80", certify_z80_isa_semantics),
        ("mips_be", certify_mips_be_isa_semantics),
        ("s390x", certify_s390x_isa_semantics),
    ]:
        rep = fn(inject_mutation=False)
        rep.mutation_caught = mutation_detected(rep, fn(inject_mutation=True))
        extra_sem[arch] = rep

    xstates = states_per_form if use_rosetta else min(states_per_form, 8)
    count32 = len(build_form_catalog()) if use_rosetta else len(_CURATED_X86_32_FORM_NAMES)
    count64 = len(build_x64_form_catalog()) if use_rosetta else len(_CURATED_X86_64_FORM_NAMES)
    all_ok = (
        _forms_passed(r32, count32, xstates) and r32.mutation_caught
        and _forms_passed(r64, count64, xstates) and r64.mutation_caught
        and _forms_passed(ra64, len(build_arm64_form_catalog()), states_per_form) and ra64.mutation_caught
        and risc_suite_passed(rr)
        and _suite_passed(extra_sem, _CASE_COUNTS.keys() - _RISC_COUNTS.keys())
    )
    return {
        "x86_oracle": "rosetta2" if use_rosetta else "qemu_tcg_rosetta_free",
        "x86_32": asdict(r32),
        "x86_64": asdict(r64),
        "arm64": asdict(ra64),
        "risc": {k: asdict(v) for k, v in rr.items()},
        **{k: asdict(v) for k, v in extra_sem.items()},
        "case_only_controls": sorted(extra_sem.keys() - _EXPECTED_VALUES.keys()),
        "all_passed": all_ok,
    }


def certify_all_16_isas(states_per_form: int = 16, rosetta_free: bool = False) -> Dict[str, object]:
    """Backwards-compatible alias delegating to certify_all_19_isas."""
    return certify_all_19_isas(states_per_form=states_per_form, rosetta_free=rosetta_free)


def certify_all_13_isas(states_per_form: int = 16, rosetta_free: bool = False) -> Dict[str, object]:
    """Backwards-compatible alias delegating to certify_all_19_isas."""
    return certify_all_19_isas(states_per_form=states_per_form, rosetta_free=rosetta_free)


def certify_all_12_isas(states_per_form: int = 16, rosetta_free: bool = False) -> Dict[str, object]:
    """Backwards-compatible alias delegating to certify_all_19_isas."""
    return certify_all_19_isas(states_per_form=states_per_form, rosetta_free=rosetta_free)
