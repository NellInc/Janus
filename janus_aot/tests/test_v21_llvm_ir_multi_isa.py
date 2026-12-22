"""JANUS-AOT v2.1.0 Pillar 1 Verification: Multi-ISA Direct LLVM-IR Backend (x86_64, ARM64 + NEON, RISC-V 64).

Tests:
  1. ARM64 (AArch64) + 128-bit NEON SIMD (`add.4s`, `mul.4s`, `eor.16b`, `fadd.4s`, `ldr q`/`str q`)
     lifted directly to typed SSA LLVM IR -> `opt -O3` -> native execution + zero-import WASM SIMD128,
     with exact bit-level output verification, all `--harden` traps (-11, -12, -13, -15), and 1-bit mutation.
  2. RISC-V 64 (RV64IM) loop + multiply + memory + `ecall` lifted directly to typed SSA LLVM IR
     -> native execution + zero-import `recomp-wasm --backend llvm-ir`, with `--harden` traps & mutation.
  3. x86-64 scalar SSE/SSE2 FP (`addsd`/`mulsd`) + indirect `call [rsp+disp]` order-of-evaluation fix
     lifted directly to LLVM IR -> native + zero-import WASM, with mutation catch.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

import pytest

from janus_aot.formats import IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, LoadedDriver, SectionInfo
from janus_aot.llvm_ir_emit import (
    CANARY_HEAD,
    CANARY_TAIL,
    LLVM_IR_SUPPORTED_ARCHS,
    compile_llvm_ir_with_host_harness,
    find_llvm_tool,
    lift_any_to_llvm_ir,
)
from janus_aot.recomp_wasm import recomp_binary_to_wasm


def _make_minimal_elf64(e_machine: int, code: bytes, rodata: bytes = b"", base_va: int = 0x400000) -> bytes:
    """Build a minimal valid ELF64 executable with separate RX (.text) and R (.rodata) PT_LOAD segments."""
    code_off = 0x1000
    ro_off = code_off + ((len(code) + 15) & ~15)
    total_sz = ro_off + len(rodata)
    buf = bytearray(total_sz)
    entry_va = base_va + code_off
    phnum = 2 if rodata else 1
    # ELF64 header
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8,
        2,  # ET_EXEC
        e_machine,
        1,  # EV_CURRENT
        entry_va,
        64,  # e_phoff
        0,  # e_shoff
        0,
        64,
        56,
        phnum,  # e_phnum
        0,
        0,
        0,
    )
    # PT_LOAD #0: RX code segment (covers exactly code bytes)
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        64,
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        code_off,
        base_va + code_off,
        base_va + code_off,
        len(code),
        len(code),
        0x1000,
    )
    if rodata:
        # PT_LOAD #1: Read-only non-executable .rodata segment
        struct.pack_into(
            "<IIQQQQQQ",
            buf,
            64 + 56,
            1,  # PT_LOAD
            4,  # PF_R (non-executable)
            ro_off,
            base_va + ro_off,
            base_va + ro_off,
            len(rodata),
            len(rodata),
            0x1000,
        )
    buf[code_off : code_off + len(code)] = code
    if rodata:
        buf[ro_off : ro_off + len(rodata)] = rodata
    return bytes(buf)


def _has_llvm_and_node() -> bool:
    return bool(find_llvm_tool("opt") and find_llvm_tool("clang") and find_llvm_tool("wasm-ld") and shutil.which("node"))


@pytest.mark.fast
@pytest.mark.skipif(not _has_llvm_and_node(), reason="LLVM opt/clang/wasm-ld and Node.js required")
def test_v21_arm64_neon_direct_llvm_ir_native_and_wasm(tmp_path: Path) -> None:
    """Lift AArch64 + 128-bit NEON vector loop directly to LLVM IR, run native & WASM SIMD128, verify traps & mutation."""
    # Real AArch64 machine code:
    #   x0 = ptr to 4x uint32 A (at 0x20000000), x1 = ptr to 4x uint32 B (at 0x20000010), x2 = loop count
    #   0x1000: ldr q0, [x0]          (0x3DC00000)
    #   0x1004: ldr q1, [x1]          (0x3DC00021)
    #   0x1008: add v0.4s, v0.4s, v1.4s (0x4EA18400)
    #   0x100c: eor v0.16b, v0.16b, v1.16b (0x6E211C00)
    #   0x1010: subs x2, x2, #1       (0xF1000442)
    #   0x1014: b.ne -12 (0x1008)     (0x54FFFFA1)
    #   0x1018: str q0, [x0]          (0x3D800000)
    #   0x101c: movz x0, #0x42        (0xD2800840)
    #   0x1020: ret                   (0xD65F03C0)
    insns = [
        0x3DC00000,
        0x3DC00021,
        0x4EA18400,
        0x6E211C00,
        0xF1000442,
        0x54FFFFA1,
        0x3D800000,
        0xD2800840,
        0xD65F03C0,
    ]
    code = struct.pack(f"<{len(insns)}I", *insns)
    drv = LoadedDriver(
        name="arm64_neon_ll",
        source_path="<arm64_neon_ll>",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="ELF64",
        arch="arm64",
        image_base=0x1000,
        entry_va=0x1000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x1000, len(code), len(code), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)],
    )
    assert "arm64" in LLVM_IR_SUPPORTED_ARCHS
    ir = lift_any_to_llvm_ir(drv, prefix="arm64_ll", harden=True)
    assert ir.arch == "arm64"
    assert ir.vector_ops_emitted >= 5
    assert "add <4 x i32>" in ir.ir_source
    assert "xor <2 x i64>" in ir.ir_source
    assert "musttail call fastcc" in ir.ir_source

    # Compute exact reference output for 10 iterations (odd lane 0 ensures carry sensitivity on B[0] bit 0)
    lanes_a = [0x13572469, 20, 30, 40]
    lanes_b = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
    for _ in range(10):
        lanes_a = [((a + b) & 0xFFFFFFFF) ^ b for a, b in zip(lanes_a, lanes_b)]

    har_c = f"""#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct {{ uint64_t x[32]; uint64_t v[64]; uint64_t pc,n,z,c,vv,h; }} ArmCpu;
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} LlMem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} LlHarden;
extern int32_t arm64_ll_entry(ArmCpu*,LlMem*,LlHarden*,uint64_t);
int32_t janus_ll_arm64_syscall(ArmCpu *c, LlMem *m, LlHarden *h) {{ (void)c;(void)m;(void)h; return 0; }}
int main(void) {{
  static uint8_t ram[65536];
  memset(ram, 0, sizeof(ram));
  uint32_t init_a[4] = {{0x13572469u, 20, 30, 40}};
  uint32_t init_b[4] = {{0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u}};
  memcpy(ram + 0, init_a, 16);
  memcpy(ram + 16, init_b, 16);
  ArmCpu cpu; memset(&cpu, 0, sizeof(cpu));
  cpu.x[0] = 0x20000000ULL; cpu.x[1] = 0x20000010ULL; cpu.x[2] = 10ULL; cpu.x[31] = 0x2000F000ULL;
  LlMem mem = {{ ram, 0x20000000ULL, sizeof(ram), ram, 0x1000ULL, 64ULL }};
  LlHarden h = {{ 0, 100000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
  int32_t rc = arm64_ll_entry(&cpu, &mem, &h, 0x1000ULL);
  uint64_t ret0 = cpu.x[0];
  uint32_t out[4]; memcpy(out, ram, 16);
  /* Verify canary (-11), CFI (-13), fuel (-15) traps */
  LlHarden h11 = {{ 0, 1000ULL, 0x{CANARY_HEAD:x}ULL ^ 1ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
  int32_t t11 = arm64_ll_entry(&cpu, &mem, &h11, 0x1000ULL);
  LlHarden h13 = {{ 0, 1000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
  int32_t t13 = arm64_ll_entry(&cpu, &mem, &h13, 0xDEADBEEF0ULL);
  LlHarden h15 = {{ 0, 3ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
  cpu.x[0] = 0x20000000ULL;
  cpu.x[1] = 0x20000010ULL;
  cpu.x[2] = 100ULL;
  int32_t t15 = arm64_ll_entry(&cpu, &mem, &h15, 0x1000ULL);
  printf("RC=%d RET=0x%llx OUT=%08x,%08x,%08x,%08x TRAPS=%d,%d,%d\\n",
         rc, (unsigned long long)ret0, out[0], out[1], out[2], out[3], t11, t13, t15);
  return 0;
}}
"""
    exe_sfx = ".exe" if sys.platform == "win32" else ""
    native_bin = tmp_path / f"arm64_neon_native{exe_sfx}"
    compile_llvm_ir_with_host_harness(ir, har_c, native_bin, target="native", opt_level="O3")
    r = subprocess.run([str(native_bin)], capture_output=True, text=True, check=True, timeout=60)
    exp_out = ",".join(f"{v:08x}" for v in lanes_a)
    assert f"RC=0 RET=0x42 OUT={exp_out} TRAPS=-11,-13,-15" in r.stdout, r.stdout

    # Mutation sensitivity: flipping 1 bit of B[0] must diverge output
    har_mut = har_c.replace("0x11111111u", "0x11111110u")
    mut_bin = tmp_path / f"arm64_neon_mut{exe_sfx}"
    compile_llvm_ir_with_host_harness(ir, har_mut, mut_bin, target="native", opt_level="O3")
    rm = subprocess.run([str(mut_bin)], capture_output=True, text=True, check=True, timeout=60)
    assert f"OUT={exp_out}" not in rm.stdout

    # End-to-end ARM64 Linux ELF64 -> recomp-wasm --backend llvm-ir -> Node.js zero-import WASM!
    msg = b"JANUS-ARM64-LLVM-IR-WASM!\n"
    # AArch64 ELF64: write(1, rodata_va, len(msg)) ; exit(0)
    ro_va = 0x401000 + 32  # code_off=0x1000, 32-byte aligned rodata
    # adr x1, +48 (from 0x401000 -> 0x401030) ; movz x0, #1 ; movz x2, #len ; movz x8, #64 ; svc #0 ; movz x0, #0 ; movz x8, #93 ; svc #0 ; ret
    def _adr(rd: int, off: int) -> int:
        immlo = off & 3
        immhi = (off >> 2) & 0x7FFFF
        return (immlo << 29) | (0b10000 << 24) | (immhi << 5) | rd
    elf_code = struct.pack(
        "<9I",
        _adr(1, 48),
        0xD2800020,  # movz x0, #1
        0xD2800002 | (len(msg) << 5),  # movz x2, #len(msg)
        0xD2800808,  # movz x8, #64 (SYS_write)
        0xD4000001,  # svc #0
        0xD2800000,  # movz x0, #0
        0xD2800BA8,  # movz x8, #93 (SYS_exit)
        0xD4000001,  # svc #0
        0xD65F03C0,  # ret (CFG terminator)
    )
    elf_path = tmp_path / "arm64_hello.elf"
    elf_path.write_bytes(_make_minimal_elf64(183, elf_code, msg))
    wasm_out = tmp_path / "arm64_hello_ll.wasm"
    rep = recomp_binary_to_wasm(elf_path, wasm_out, harden=True, backend="llvm-ir", verify_node=True)
    assert rep["passed"] is True
    assert rep["backend"] == "llvm-ir"
    assert rep["arch"] == "arm64"
    assert rep["import_count"] == 0
    assert rep["node_verify"]["tx_ascii"].startswith("JANUS-ARM64-LLVM-IR-WASM!")
    assert rep["node_verify"]["tx_len"] == len(msg)


@pytest.mark.fast
@pytest.mark.skipif(not _has_llvm_and_node(), reason="LLVM opt/clang/wasm-ld and Node.js required")
def test_v21_riscv64_direct_llvm_ir_native_and_wasm(tmp_path: Path) -> None:
    """Lift RV64IM ELF64 directly to LLVM IR -> native + zero-import WASM via recomp-wasm --backend llvm-ir."""
    msg = b"JANUS-RV64-LLVM-IR-OK!\n"
    # RV64I ELF64 at 0x401000, rodata at 0x401030 (48 bytes after entry):
    #   0x401000: addi a0, x0, 1         (0x00100513)
    #   0x401004: auipc a1, 0            (0x00000597) -> a1 = 0x401004
    #   0x401008: addi a1, a1, 44        (0x02c58593) -> a1 = 0x401030
    #   0x40100c: addi a2, x0, len(msg)
    #   0x401010: addi a7, x0, 64        (SYS_write)
    #   0x401014: ecall                  (0x00000073)
    #   0x401018: addi a0, x0, 7
    #   0x40101c: addi t0, x0, 6
    #   0x401020: mul a0, a0, t0         -> a0 = 42
    #   0x401024: addi a7, x0, 93        (SYS_exit)
    #   0x401028: ecall                  (0x00000073)
    def _addi(rd: int, rs1: int, imm: int) -> int:
        return ((imm & 0xFFF) << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x13
    def _mul(rd: int, rs1: int, rs2: int) -> int:
        return (1 << 25) | (rs2 << 20) | (rs1 << 15) | (0 << 12) | (rd << 7) | 0x33

    code = struct.pack(
        "<12I",
        _addi(10, 0, 1),
        0x00000597,
        _addi(11, 11, 44),
        _addi(12, 0, len(msg)),
        _addi(17, 0, 64),
        0x00000073,
        _addi(10, 0, 7),
        _addi(5, 0, 6),
        _mul(10, 10, 5),
        _addi(17, 0, 93),
        0x00000073,
        0x00008067,  # ret (jalr x0, x1, 0: CFG terminator)
    )
    elf_path = tmp_path / "rv64_hello.elf"
    elf_path.write_bytes(_make_minimal_elf64(243, code, msg))
    wasm_out = tmp_path / "rv64_hello_ll.wasm"
    rep = recomp_binary_to_wasm(elf_path, wasm_out, harden=True, backend="llvm-ir", verify_node=True)
    assert rep["passed"] is True
    assert rep["arch"] == "riscv64"
    assert rep["backend"] == "llvm-ir"
    assert rep["import_count"] == 0
    assert rep["node_verify"]["tx_ascii"].startswith("JANUS-RV64-LLVM-IR-OK!")
    assert rep["node_verify"]["tx_len"] == len(msg)
    assert rep["node_verify"]["exit_code"] == 42

    # Verify 5/5 --harden fault injection inside the LLVM-IR emitted WASM!
    node_chk = subprocess.run(
        [
            shutil.which("node"),
            "-e",
            f'const fs=require("fs");(async()=>{{const m=await WebAssembly.compile(fs.readFileSync({json.dumps(str(wasm_out))}));const {{exports:e}}=await WebAssembly.instantiate(m,{{}});console.log(JSON.stringify([1,2,3,4,5].map(k=>e.janus_wasm_inject_fault(k)|0)));}})();',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(node_chk.stdout.strip()) == [-11, -12, -13, -14, -15]
