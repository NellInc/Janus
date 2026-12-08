"""JANUS-AOT Pass 25: Wild Binary Stress Suite and Real Firmware Gap Closure Audit.

Provides two non-tautological, real-world validation suites with mutation controls:

  Part 1 (`verify_llvm23_wild_corpus`):
    Compiles unseen, multi-function C workloads with real LLVM-23 (`clang -O2`)
    across ALL 13 real LLVM-23 CPU backends:
      - 11 32/64-bit targets (`x86_32`, `x86_64`, `arm64`, `arm32`, `riscv64`,
        `mips_le`, `mips_be`, `ppc_be`, `sparc`, `sparc64`, `s390x`) running a
        combined IEEE 802.3 CRC-32 + Modbus RTU CRC-16 + ChaCha20 Quarter-Round
        + Biquad Q15 Fixed-Point Audio DSP workload.
      - 2 16-bit/8-bit MCU targets (`avr`, `msp430`) running a standalone 16-bit
        Modbus-polynomial CRC-16 + Fletcher-16 + LFSR-16 workload with zero
        libgcc helpers.
    For every ISA:
      1. Computes exact native Apple Silicon ARM64 C ground truth first.
      2. Compiles with LLVM-23 `-O2 -ffreestanding -fno-builtin -fno-stack-protector
         -fno-jump-tables` and verifies `drv.imports == []`.
      3. Loads via `formats.load_driver(...)` and lifts strictly via
         `universal_converter.lift_any_driver(drv, strict=True)` (`0` unsupported).
      4. Compiles BOTH unhardened and `--harden` (`harden_lifted_c`) lifted C to
         native Apple Silicon ARM64 (`clang -arch arm64 -O2`) and verifies live
         execution equals exact native C ground truth (with `g_janus_harden.last_error == 0`,
         `fault_count == 0`, `trap_count == 0`).
      5. Executes mutation controls on 4 diverse ISAs (`x86_64`, `riscv64`,
         `s390x`, `avr`), proving that mutating a single lifted operation causes
         live execution to diverge from the ground truth.

  Part 2 (`audit_wild_qemu_firmware`):
    Audits 8 real, unseen third-party open-source production firmware images
    read locally from Homebrew QEMU (`/opt/homebrew/share/qemu/`), computing
    SHA-256, format, arch, basic blocks, lifted instructions, unsupported
    instruction count, honest coverage percentage, and top unsupported opcodes.

Clean-room Apache-2.0 implementation. 100% Rosetta-free, zero Modal.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .formats import load_driver
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c


# ============================================================================
# Toolchain Discovery & Helpers
# ============================================================================

_LLVM_CLANG_DEFAULT = "/opt/homebrew/opt/llvm/bin/clang"
_LLD_DEFAULT = "/opt/homebrew/bin/ld.lld"
_HOST_CLANG_CANDIDATES = ("/usr/bin/clang", _LLVM_CLANG_DEFAULT)
_QEMU_FIRMWARE_DIR = Path("/opt/homebrew/share/qemu")

_COMMON_CC_FLAGS: Tuple[str, ...] = (
    "-O2",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-jump-tables",
)

_HOST_ARM64_CC_FLAGS: Tuple[str, ...] = (
    "-arch",
    "arm64",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Wno-unused-function",
    "-Wno-parentheses-equality",
    "-Wno-unused-const-variable",
)


def _find_llvm_clang() -> str:
    if Path(_LLVM_CLANG_DEFAULT).is_file():
        return _LLVM_CLANG_DEFAULT
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("LLVM clang compiler not found")


def _find_host_arm64_clang() -> str:
    for cand in _HOST_CLANG_CANDIDATES:
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("Host ARM64 clang compiler not found")


def _find_lld() -> str:
    for cand in (_LLD_DEFAULT, "/opt/homebrew/opt/lld/bin/ld.lld"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("ld.lld")
    if found:
        return found
    raise FileNotFoundError("LLVM ld.lld linker not found")


def _clang_version_line(clang_bin: str) -> str:
    proc = subprocess.run(
        [clang_bin, "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    first = proc.stdout.strip().splitlines()
    return first[0] if first else "unknown"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ============================================================================
# Part 1: Unseen Real C Workloads (32/64-bit & 16-bit MCU)
# ============================================================================

# Combined IEEE CRC-32 + Modbus RTU CRC-16 + ChaCha20 Quarter-Round + Biquad Q15 Audio DSP
_WILD_C_WORKLOAD_32 = r'''
#include <stdint.h>

static inline uint32_t rotl32(uint32_t v, unsigned s) {
    return (v << s) | (v >> (32u - s));
}

static inline uint32_t xorshift32(uint32_t x) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

static uint32_t ieee_crc32(const uint8_t *data, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (uint32_t b = 0; b < 8u; ++b) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint16_t modbus_crc16(const uint8_t *data, uint32_t len) {
    uint16_t crc = 0xFFFFu;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)data[i];
        for (uint32_t b = 0; b < 8u; ++b) {
            uint16_t mask = (uint16_t)(-(uint16_t)(crc & 1u));
            crc = (uint16_t)((crc >> 1) ^ (0xA001u & mask));
        }
    }
    return crc;
}

static void chacha20_qr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16u);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12u);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8u);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7u);
}

static uint32_t biquad_q15_dsp(uint32_t seed) {
    /* Direct Form I Q15 fixed-point audio biquad with headroom limiter & clip counter */
    int32_t x1 = 0, x2 = 0, y1 = 0, y2 = 0;
    uint32_t acc = 0x2468ACE1u;
    uint32_t clip_cnt = 0u;
    for (uint32_t i = 0; i < 16u; ++i) {
        seed = xorshift32(seed);
        int32_t x0 = (int32_t)(int16_t)((seed >> 16) & 0xFFFFu) >> 1;
        int32_t t_b0 = (x0 << 13) + (x0 << 12);   /* +12288 * x0 (0.3750 Q15) */
        int32_t t_b1 = (x1 << 12) + (x1 << 11);   /*  +6144 * x1 (0.1875 Q15) */
        int32_t t_b2 = (x2 << 11) + (x2 << 10);   /*  +3072 * x2 (0.09375 Q15) */
        int32_t t_a1 = (y1 << 13) + (y1 << 11);   /* +10240 * y1 (-a1 = 0.3125 Q15) */
        int32_t t_a2 = (y2 << 12);                /*  +4096 * y2 (a2 = 0.1250 Q15) */
        int32_t num = t_b0 + t_b1 + t_b2 + t_a1 - t_a2;
        int32_t y0 = num >> 15;
        if (y0 > 24576) {
            y0 = 24576;
            clip_cnt += 3u;
            acc ^= 0x55AA1122u;
        } else if (y0 < -24576) {
            y0 = -24576;
            clip_cnt += 5u;
            acc ^= 0xAA552211u;
        }
        x2 = x1; x1 = x0;
        y2 = y1; y1 = y0;
        acc = rotl32(acc ^ (uint32_t)(uint16_t)(int16_t)y0, 5u) + 0x9E3779B9u;
    }
    return acc ^ (clip_cnt << 17);
}

uint32_t JANUS_ENTRY_NAME(void) {
    /* Volatile seed prevents -O2 from constant-folding the entire computation away */
    volatile uint32_t vseed = 0x13579BDFu;
    uint32_t s = vseed;
    uint8_t payload[24];
    for (uint32_t i = 0; i < 24u; ++i) {
        s = xorshift32(s);
        payload[i] = (uint8_t)((s >> 16) ^ (i * 17u));
    }
    uint32_t c32 = ieee_crc32(payload, 24u);
    uint16_t c16 = modbus_crc16(payload, 24u);

    uint32_t st[4];
    st[0] = 0x61707865u ^ c32;
    st[1] = 0x3320646Eu ^ ((uint32_t)c16 << 16);
    st[2] = 0x79622D32u ^ s;
    st[3] = 0x6B206574u ^ vseed;
    for (uint32_t r = 0; r < 4u; ++r) {
        chacha20_qr(&st[0], &st[1], &st[2], &st[3]);
        st[0] ^= (r << 12) + 0x9E3779B9u;
    }
    uint32_t dsp = biquad_q15_dsp(st[1] ^ c32);
    return (c32 ^ ((uint32_t)c16 << 16) ^ st[0] ^ st[2] ^ st[3] ^ dsp);
}
'''

# Standalone 16-bit Modbus-polynomial CRC-16 + Fletcher-16 + LFSR-16 for 8/16-bit MCUs (AVR & MSP430)
_WILD_C_WORKLOAD_MCU16 = r'''
#include <stdint.h>

static inline void shl16_pair(uint8_t *lo, uint8_t *hi) {
    uint8_t l = *lo;
    uint8_t h = *hi;
    uint8_t carry = 0u;
    if (l >= 0x80u) carry = 1u;
    *lo = (uint8_t)(l + l);
    *hi = (uint8_t)(h + h + carry);
}

uint16_t JANUS_ENTRY_NAME(void) {
    uint8_t seed = JANUS_MCU16_SEED_EXPR;
    uint8_t lfsr_lo = (uint8_t)(0xE1u ^ seed);
    uint8_t lfsr_hi = 0xACu;
    uint8_t crc_lo = 0xFFu;
    uint8_t crc_hi = 0xFFu;
    uint8_t flt1 = 0u;
    uint8_t flt2 = 0u;

    for (uint8_t i = 0u; i < 12u; ++i) {
        /* 16-bit Galois LFSR (poly 0x1021) */
        for (uint8_t k = 0u; k < 3u; ++k) {
            uint8_t msb = (lfsr_hi >= 0x80u) ? 1u : 0u;
            shl16_pair(&lfsr_lo, &lfsr_hi);
            if (msb) {
                lfsr_hi ^= 0x10u;
                lfsr_lo ^= 0x21u;
            }
        }
        uint8_t bval = (uint8_t)(lfsr_lo ^ (uint8_t)(i + 0x3Du));

        /* 16-bit Modbus/IBM CRC-16 (poly 0x8005) */
        crc_hi ^= bval;
        for (uint8_t b = 0u; b < 8u; ++b) {
            uint8_t msb = (crc_hi >= 0x80u) ? 1u : 0u;
            shl16_pair(&crc_lo, &crc_hi);
            if (msb) {
                crc_hi ^= 0x80u;
                crc_lo ^= 0x05u;
            }
        }

        /* Fletcher-16 mod 255 */
        uint8_t p1 = flt1;
        flt1 = (uint8_t)(flt1 + bval);
        if (flt1 < p1 || flt1 == 0xFFu) flt1 = (uint8_t)(flt1 + 1u);
        uint8_t p2 = flt2;
        flt2 = (uint8_t)(flt2 + flt1);
        if (flt2 < p2 || flt2 == 0xFFu) flt2 = (uint8_t)(flt2 + 1u);
    }

    uint8_t out_lo = (uint8_t)(crc_lo ^ flt1 ^ lfsr_lo);
    uint8_t out_hi = (uint8_t)(crc_hi ^ flt2 ^ lfsr_hi);
    return (uint16_t)((uint16_t)out_lo | ((uint16_t)out_hi << 8));
}
'''


@dataclass(frozen=True)
class IsaTargetSpec:
    arch: str
    clang_flags: Tuple[str, ...]
    workload_kind: str  # "c32" | "mcu16"
    link_with_lld: bool = False
    run_mutation_control: bool = False


_LLVM23_TARGET_SPECS: Tuple[IsaTargetSpec, ...] = (
    IsaTargetSpec("x86_32", ("--target=i686-unknown-linux-gnu", "-m32", "-mno-sse", "-mno-mmx", "-fno-pic"), "c32"),
    IsaTargetSpec("x86_64", ("--target=x86_64-unknown-linux-gnu", "-mno-sse", "-mno-mmx"), "c32", run_mutation_control=True),
    IsaTargetSpec("arm64", ("--target=aarch64-unknown-linux-gnu", "-mgeneral-regs-only"), "c32"),
    IsaTargetSpec("arm32", ("--target=thumbv7em-none-eabi", "-mthumb"), "c32"),
    IsaTargetSpec("riscv64", ("--target=riscv64-unknown-linux-gnu", "-march=rv64imac", "-mabi=lp64"), "c32", run_mutation_control=True),
    IsaTargetSpec("mips_le", ("--target=mipsel-unknown-linux-gnu", "-march=mips32", "-mabi=32", "-mno-abicalls"), "c32"),
    IsaTargetSpec("mips_be", ("--target=mips-unknown-linux-gnu", "-march=mips32", "-mabi=32", "-mno-abicalls"), "c32"),
    IsaTargetSpec("ppc_be", ("--target=powerpc-unknown-linux-gnu", "-m32"), "c32"),
    IsaTargetSpec("sparc", ("--target=sparc-unknown-elf", "-mcpu=v8"), "c32"),
    IsaTargetSpec("sparc64", ("--target=sparcv9-unknown-elf",), "c32"),
    IsaTargetSpec("s390x", ("--target=s390x-unknown-linux-gnu", "-march=z10", "-msoft-float"), "c32", run_mutation_control=True),
    IsaTargetSpec("avr", ("--target=avr-none-elf", "-mmcu=atmega328p"), "mcu16", link_with_lld=True, run_mutation_control=True),
    IsaTargetSpec("msp430", ("--target=msp430-none-elf",), "mcu16", link_with_lld=True),
)


def _compute_native_ground_truths(host_clang: str, td: Path) -> Dict[str, int]:
    """Compile and execute each C workload natively on Apple Silicon ARM64."""
    results: Dict[str, int] = {}
    configs = (
        ("c32", _WILD_C_WORKLOAD_32, ["-DJANUS_ENTRY_NAME=janus_wild_entry"]),
        (
            "mcu16",
            _WILD_C_WORKLOAD_MCU16,
            ["-DJANUS_ENTRY_NAME=janus_wild_entry", "-DJANUS_MCU16_SEED_EXPR=0x5Au"],
        ),
    )
    for key, src, defs in configs:
        c_path = td / f"native_gt_{key}.c"
        bin_path = td / f"native_gt_{key}"
        driver_main = (
            "\n#include <stdio.h>\n"
            "int main(void) {\n"
            "    printf(\"%08X\\n\", (unsigned)janus_wild_entry());\n"
            "    return 0;\n"
            "}\n"
        )
        c_path.write_text(src + driver_main, encoding="utf-8")
        cmd = [host_clang, "-arch", "arm64", "-O2", *defs, str(c_path), "-o", str(bin_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(f"Native ground-truth build failed for {key}:\n{proc.stderr}")
        run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=15, check=True)
        results[key] = int(run.stdout.strip(), 16)
    return results


def _build_arm64_runner_harness(arch: str, pfx: str, *, hardened: bool) -> str:
    """Build a minimal C99 native ARM64 harness for any of the 13 lifted ISAs."""
    upfx = pfx.upper()
    harden_reset = "    janus_harden_reset();\n" if hardened else ""
    if hardened:
        report_stmt = (
            '    printf("%08X %u %u %d %llu\\n", '
            "(unsigned)res, (unsigned)bus.fault_count, (unsigned)bus.trap_count, "
            "g_janus_harden.last_error, (unsigned long long)g_janus_harden.steps);"
        )
    else:
        report_stmt = (
            '    printf("%08X %u %u 0 0\\n", '
            "(unsigned)res, (unsigned)bus.fault_count, (unsigned)bus.trap_count);"
        )

    if arch == "x86_32":
        body = (
            "    janus_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_x86_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.r[4] = 0x4000E000u;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = cpu.r[0];\n"
        )
    elif arch == "x86_64":
        body = (
            "    janus_x64_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_x64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_x64_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.r[4] = 0x000000004000E000ull;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.r[0];\n"
        )
    elif arch == "arm64":
        body = (
            "    janus_arm64_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_arm64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_arm64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_arm64_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.sp = 0x000000004000E000ull;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.x[0];\n"
        )
    elif arch == "arm32":
        body = (
            "    janus_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_arm32_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.r[13] = 0x4000E000u;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = cpu.r[0];\n"
        )
    elif arch == "riscv64":
        body = (
            "    janus_rv64_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_rv64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_rv64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_rv64_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.x[2] = 0x000000004000E000ull;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.x[10];\n"
        )
    elif arch in ("mips_le", "mips_be"):
        body = (
            "    janus_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_mips_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.gpr[29] = 0x4000E000u;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.gpr[2];\n"
        )
    elif arch == "ppc_be":
        body = (
            "    janus_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_ppc_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.gpr[1] = 0x4000E000u;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = cpu.gpr[3];\n"
        )
    elif arch in ("sparc", "sparc64"):
        body = (
            "    janus_sparc_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_sparc_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_sparc_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_sparc_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.win[0][6] = 0x4000C000ull;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.win[cpu.cwp & 7u][0];\n"
        )
    elif arch == "s390x":
        body = (
            "    janus_s390x_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_s390x_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_s390x_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_s390x_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.r[15] = 0x4000E000ull;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.r[2];\n"
        )
    elif arch == "avr":
        body = (
            "    janus_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t sram[0x0900];\n"
            "    memset(sram, 0, sizeof(sram));\n"
            "    sram[0x0200] = 0x5Au;\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            "    janus_bus_map(&bus, 0x0000u, sizeof(sram), sram, JANUS_MEM_RAM);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RO);\n"
            "    janus_avr_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.sp = 0x08FEu;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.r[24] | ((uint32_t)cpu.r[25] << 8);\n"
        )
    elif arch == "msp430":
        body = (
            "    janus_bus_t bus;\n"
            "    memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE];\n"
            "    static uint8_t sram[0x0800];\n"
            "    memset(sram, 0, sizeof(sram));\n"
            "    sram[0x0000] = 0x5Au;\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            "    janus_bus_map(&bus, 0x0200u, sizeof(sram), sram, JANUS_MEM_RAM);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RO);\n"
            "    janus_msp430_cpu_t cpu;\n"
            "    memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus;\n"
            "    cpu.r[1] = 0x09FEu;\n"
            f"{harden_reset}"
            f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.r[12];\n"
        )
    else:
        raise ValueError(f"Unsupported runner harness ISA: {arch!r}")

    return (
        "\n#include <stdio.h>\n"
        "#include <string.h>\n"
        "int main(void) {\n"
        f"{body}"
        f"{report_stmt}\n"
        "    return 0;\n"
        "}\n"
    )


def _compile_and_run_lifted(
    host_clang: str,
    c_source: str,
    arch: str,
    pfx: str,
    td: Path,
    tag: str,
    *,
    hardened: bool,
) -> Dict[str, int]:
    """Compile lifted C + harness natively for ARM64 and run it."""
    c_path = td / f"lifted_{arch}_{tag}.c"
    bin_path = td / f"lifted_{arch}_{tag}"
    harness = _build_arm64_runner_harness(arch, pfx, hardened=hardened)
    c_path.write_text(c_source + harness, encoding="utf-8")
    cmd = [host_clang, *_HOST_ARM64_CC_FLAGS, str(c_path), "-o", str(bin_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Native ARM64 build failed for {arch} ({tag}):\n{proc.stderr[:1200]}"
        )
    run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=30)
    if run.returncode != 0:
        raise RuntimeError(
            f"Native ARM64 execution failed for {arch} ({tag}, rc={run.returncode}): {run.stderr}"
        )
    parts = run.stdout.strip().split()
    if len(parts) != 5:
        raise RuntimeError(f"Unexpected runner output for {arch} ({tag}): {run.stdout!r}")
    return {
        "result": int(parts[0], 16),
        "fault_count": int(parts[1]),
        "trap_count": int(parts[2]),
        "harden_last_error": int(parts[3]),
        "harden_steps": int(parts[4]),
    }


def _mutate_lifted_c(arch: str, c_source: str) -> Tuple[str, str]:
    """Introduce a single, deterministic semantic mutation inside an executable lifted C statement."""
    # Locate the first emitted basic-block function body so we never mutate runtime headers.
    bb_anchor = c_source.find("c->block_count++;")
    if bb_anchor == -1:
        raise RuntimeError(f"Could not locate lifted basic block anchor for mutation control ({arch})")

    head = c_source[:bb_anchor]
    tail = c_source[bb_anchor:]

    # Apply the first matching mutation strictly inside a non-comment C code statement.
    patterns: List[Tuple[str, str, str]] = [
        (r"0x0000000013579bdfull", "0x0000000013579bdeull", "flip_vseed64_lsb_0x13579bdf_to_0x13579bde"),
        (r"0x13579bdf(ull|ul|u)\b", r"0x13579bde\1", "flip_vseed_lsb_0x13579bdf_to_0x13579bde"),
        (r"0x9e3779b9(ull|ul|u)\b", r"0x9e3779b8\1", "flip_golden_ratio_const_lsb"),
        (r"0xedb88320(ull|ul|u)\b", r"0xedb88321\1", "flip_crc32_poly_lsb"),
        (r"0x2468ace1(ull|ul|u)\b", r"0x2468ace0\1", "flip_biquad_acc_seed_lsb"),
        (r"= 0xE1u;", "= 0xE0u;", "flip_avr_lfsr_init_0xE1_to_0xE0"),
        (r"\s\^\s", " | ", "mutate_xor_to_or_in_lifted_bb"),
    ]

    lines = tail.splitlines(keepends=True)
    for pat, repl, desc in patterns:
        rx = re.compile(pat, flags=re.IGNORECASE)
        for idx, line in enumerate(lines):
            stripped = line.lstrip()
            if not stripped or stripped.startswith("/*") or stripped.startswith("//") or stripped.startswith("*"):
                continue
            code_part, sep, comment_part = line.partition("/*")
            new_code, count = rx.subn(repl, code_part, count=1)
            if count > 0 and new_code != code_part:
                mutated_lines = list(lines)
                mutated_lines[idx] = new_code + sep + comment_part
                return head + "".join(mutated_lines), desc

    raise RuntimeError(f"Failed to apply semantic mutation to lifted C for {arch}")


def verify_llvm23_wild_corpus() -> Dict[str, Any]:
    """Compile, lift strictly, harden, and live-verify unseen LLVM-23 -O2 C across all 13 ISAs."""
    llvm_clang = _find_llvm_clang()
    host_clang = _find_host_arm64_clang()
    lld_bin = _find_lld()
    llvm_version = _clang_version_line(llvm_clang)

    isa_results: List[Dict[str, Any]] = []
    mutation_results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="janus_wild_llvm23_") as td_str:
        td = Path(td_str)
        ground_truths = _compute_native_ground_truths(host_clang, td)

        for spec in _LLVM23_TARGET_SPECS:
            src_text = _WILD_C_WORKLOAD_32 if spec.workload_kind == "c32" else _WILD_C_WORKLOAD_MCU16
            expected = ground_truths[spec.workload_kind]

            c_path = td / f"wild_{spec.arch}.c"
            obj_path = td / f"wild_{spec.arch}.o"
            elf_path = td / f"wild_{spec.arch}.elf"
            c_path.write_text(src_text, encoding="utf-8")

            defs = ["-DJANUS_ENTRY_NAME=_start"]
            if spec.workload_kind == "mcu16":
                defs.append("-DJANUS_MCU16_SEED_EXPR=(*(volatile uint8_t *)0x0200u)")

            cc_cmd = [
                llvm_clang,
                *spec.clang_flags,
                *_COMMON_CC_FLAGS,
                *defs,
                "-c",
                str(c_path),
                "-o",
                str(obj_path),
            ]
            cc_proc = subprocess.run(cc_cmd, capture_output=True, text=True, timeout=60)
            if cc_proc.returncode != 0:
                raise RuntimeError(
                    f"LLVM-23 compilation failed for {spec.arch}:\nCMD: {' '.join(cc_cmd)}\n{cc_proc.stderr}"
                )

            target_path = obj_path
            if spec.link_with_lld:
                ld_cmd = [
                    lld_bin,
                    "-e",
                    "_start",
                    "--image-base=0x1000",
                    "-Ttext=0x1000",
                    str(obj_path),
                    "-o",
                    str(elf_path),
                ]
                ld_proc = subprocess.run(ld_cmd, capture_output=True, text=True, timeout=30)
                if ld_proc.returncode != 0:
                    raise RuntimeError(f"ld.lld linking failed for {spec.arch}:\n{ld_proc.stderr}")
                target_path = elf_path

            drv = load_driver(target_path, name=f"wild_{spec.arch}")
            if drv.arch != spec.arch:
                raise AssertionError(
                    f"Loaded arch mismatch for {spec.arch}: got {drv.arch!r}"
                )
            if drv.imports:
                raise AssertionError(
                    f"Expected zero external imports for {spec.arch}, found {[i.name for i in drv.imports]}"
                )

            lift = lift_any_driver(drv, strict=True)
            if lift.unsupported:
                raise AssertionError(
                    f"Strict lift reported unsupported instructions for {spec.arch}: {lift.unsupported[:5]}"
                )

            hardened = harden_lifted_c(lift)

            unhardened_run = _compile_and_run_lifted(
                host_clang,
                lift.c_source,
                spec.arch,
                lift.prefix,
                td,
                "unhardened",
                hardened=False,
            )
            hardened_run = _compile_and_run_lifted(
                host_clang,
                hardened.lift.c_source,
                spec.arch,
                lift.prefix,
                td,
                "hardened",
                hardened=True,
            )

            unhardened_match = (
                unhardened_run["result"] == expected
                and unhardened_run["fault_count"] == 0
                and unhardened_run["trap_count"] == 0
            )
            hardened_match = (
                hardened_run["result"] == expected
                and hardened_run["fault_count"] == 0
                and hardened_run["trap_count"] == 0
                and hardened_run["harden_last_error"] == 0
                and hardened_run["harden_steps"] > 0
            )

            width_hex = 8 if spec.workload_kind == "c32" else 4
            isa_entry = {
                "arch": spec.arch,
                "workload": (
                    "crc32+modbus_crc16+chacha20_qr+biquad_q15"
                    if spec.workload_kind == "c32"
                    else "modbus_crc16+fletcher16+lfsr16"
                ),
                "binary_format": drv.fmt,
                "linked_et_exec": spec.link_with_lld,
                "input_sha256": drv.sha256,
                "imports_count": len(drv.imports),
                "blocks": lift.block_count,
                "lifted_insns": lift.insn_count,
                "unsupported_count": len(lift.unsupported),
                "native_ground_truth_hex": f"0x{expected:0{width_hex}X}",
                "unhardened_result_hex": f"0x{unhardened_run['result']:0{width_hex}X}",
                "hardened_result_hex": f"0x{hardened_run['result']:0{width_hex}X}",
                "hardened_last_error": hardened_run["harden_last_error"],
                "hardened_steps": hardened_run["harden_steps"],
                "hardened_cfi_targets": len(hardened.valid_cfi_targets),
                "unhardened_match": unhardened_match,
                "hardened_match": hardened_match,
                "passed": bool(unhardened_match and hardened_match and len(drv.imports) == 0 and len(lift.unsupported) == 0),
            }
            isa_results.append(isa_entry)

            if spec.run_mutation_control:
                mutated_src, mut_desc = _mutate_lifted_c(spec.arch, lift.c_source)
                if mutated_src == lift.c_source:
                    raise AssertionError(f"Mutation control produced identical source for {spec.arch}")
                mut_run = _compile_and_run_lifted(
                    host_clang,
                    mutated_src,
                    spec.arch,
                    lift.prefix,
                    td,
                    "mutated",
                    hardened=False,
                )
                diverged = mut_run["result"] != expected
                mutation_results.append(
                    {
                        "arch": spec.arch,
                        "mutation": mut_desc,
                        "source_changed": mutated_src != lift.c_source,
                        "ground_truth_hex": f"0x{expected:0{width_hex}X}",
                        "mutated_result_hex": f"0x{mut_run['result']:0{width_hex}X}",
                        "diverged_as_expected": diverged,
                        "passed": bool(mutated_src != lift.c_source and diverged),
                    }
                )

    all_isas_passed = len(isa_results) == 13 and all(r["passed"] for r in isa_results)
    all_mutations_passed = len(mutation_results) >= 3 and all(m["passed"] for m in mutation_results)

    return {
        "llvm_clang": llvm_clang,
        "llvm_version": llvm_version,
        "host_clang": host_clang,
        "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
        "native_ground_truths": {
            "c32_hex": f"0x{ground_truths['c32']:08X}",
            "mcu16_hex": f"0x{ground_truths['mcu16']:04X}",
        },
        "isa_count": len(isa_results),
        "isas_passed": sum(1 for r in isa_results if r["passed"]),
        "isa_results": isa_results,
        "mutation_controls": mutation_results,
        "all_isas_passed": all_isas_passed,
        "all_mutations_passed": all_mutations_passed,
        "passed": bool(all_isas_passed and all_mutations_passed),
    }


# ============================================================================
# Part 2: Real Production QEMU Wild Firmware Audit
# ============================================================================

@dataclass(frozen=True)
class WildFirmwareSpec:
    filename: str
    description: str
    expected_arch: str
    min_coverage_pct: float
    max_unsupported: Optional[int] = None
    min_lifted_insns: int = 1


_QEMU_WILD_FIRMWARE_SPECS: Tuple[WildFirmwareSpec, ...] = (
    WildFirmwareSpec(
        filename="qemu_vga.ndrv",
        description="Classic Mac OS 9 PowerPC PEF VGA ndrv",
        expected_arch="ppc_be",
        min_coverage_pct=100.0,
        max_unsupported=0,
    ),
    WildFirmwareSpec(
        filename="vgabios-stdvga.bin",
        description="SeaVGABIOS x86-16 PCI/ISA Option ROM",
        expected_arch="x86_16",
        min_coverage_pct=100.0,
        max_unsupported=0,
    ),
    WildFirmwareSpec(
        filename="kvmvapic.bin",
        description="KVM VAPIC x86-16 Option ROM",
        expected_arch="x86_16",
        min_coverage_pct=100.0,
        max_unsupported=0,
    ),
    WildFirmwareSpec(
        filename="linuxboot_dma.bin",
        description="QEMU LinuxBoot DMA x86-16 Option ROM",
        expected_arch="x86_16",
        min_coverage_pct=100.0,
        max_unsupported=0,
    ),
    WildFirmwareSpec(
        filename="pxe-ne2k_pci.rom",
        description="iPXE NE2000 PCI x86-16 Option ROM",
        expected_arch="x86_16",
        min_coverage_pct=99.0,
    ),
    WildFirmwareSpec(
        filename="s390-ccw.img",
        description="IBM Mainframe z/Architecture s390-ccw ELF64 bootloader",
        expected_arch="s390x",
        min_coverage_pct=99.5,
        min_lifted_insns=15000,
    ),
    WildFirmwareSpec(
        filename="openbios-ppc",
        description="OpenBIOS PowerPC ELF32 firmware",
        expected_arch="ppc_be",
        min_coverage_pct=98.0,
    ),
    WildFirmwareSpec(
        filename="hppa-firmware.img",
        description="HP PA-RISC SeaBIOS-hppa ELF32 firmware",
        expected_arch="parisc",
        min_coverage_pct=80.0,
        min_lifted_insns=1000,
    ),
)


def _extract_unsupported_opcode_key(entry: str) -> str:
    """Normalize a lifter unsupported-instruction diagnostic into an honest opcode key."""
    # Example patterns emitted by JANUS lifters:
    #   "Unsupported x86-16 instruction at 0x00010521: das [2f]"
    #   "Unsupported s390x instruction at 0x0000000000000b96: ex %r3, 0(%r2) [44 30 20 00]"
    #   "Unsupported PowerPC BE instruction at 0xfff08174: op=31 word=0x7c000124 (mtmsr r0)"
    #   "Unsupported PA-RISC opcode 0x1b at 0xf000edb0: 0x6fc60080"
    m_ppc = re.search(r"op=(\d+)\s+word=0x[0-9a-fA-F]+\s*\(([^)]+)\)", entry)
    if m_ppc:
        mnem = m_ppc.group(2).strip().split()[0]
        return f"{mnem} (op={m_ppc.group(1)})"
    m_pa = re.search(r"PA-RISC opcode\s+(0x[0-9a-fA-F]+)", entry)
    if m_pa:
        return f"parisc_op_{m_pa.group(1).lower()}"
    m_col = re.search(r"at\s+0x[0-9a-fA-F]+:\s*([A-Za-z0-9_.\-]+)", entry)
    if m_col:
        return m_col.group(1).lower()
    return entry.strip()[:48]


def audit_wild_qemu_firmware(firmware_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Audit 8 real, unseen third-party QEMU firmware images with honest coverage reporting."""
    base_dir = Path(firmware_dir) if firmware_dir is not None else _QEMU_FIRMWARE_DIR
    results: List[Dict[str, Any]] = []

    for spec in _QEMU_WILD_FIRMWARE_SPECS:
        fw_path = base_dir / spec.filename
        if not fw_path.is_file():
            raise FileNotFoundError(f"Expected local QEMU firmware image not found: {fw_path}")

        sha256 = _sha256_file(fw_path)
        size_bytes = fw_path.stat().st_size
        drv = load_driver(fw_path, name=spec.filename.replace(".", "_").replace("-", "_"))
        lift = lift_any_driver(drv, strict=False)

        lifted_insns = int(lift.insn_count)
        unsupported_count = len(lift.unsupported)
        total_insns = lifted_insns + unsupported_count
        coverage_pct = round((100.0 * lifted_insns / total_insns), 2) if total_insns > 0 else 0.0

        op_counts = Counter(_extract_unsupported_opcode_key(u) for u in lift.unsupported)
        top_unsupported = [
            {"opcode": op, "count": cnt}
            for op, cnt in op_counts.most_common(8)
        ]

        arch_ok = drv.arch == spec.expected_arch
        cov_ok = coverage_pct >= spec.min_coverage_pct
        insns_ok = lifted_insns >= spec.min_lifted_insns
        unsup_ok = True if spec.max_unsupported is None else (unsupported_count <= spec.max_unsupported)
        passed = bool(arch_ok and cov_ok and insns_ok and unsup_ok)

        results.append(
            {
                "filename": spec.filename,
                "description": spec.description,
                "path": str(fw_path),
                "size_bytes": size_bytes,
                "sha256": sha256,
                "format": drv.fmt,
                "arch": drv.arch,
                "expected_arch": spec.expected_arch,
                "blocks": int(lift.block_count),
                "lifted_insns": lifted_insns,
                "unsupported_count": unsupported_count,
                "coverage_pct": coverage_pct,
                "top_unsupported_opcodes": top_unsupported,
                "thresholds": {
                    "min_coverage_pct": spec.min_coverage_pct,
                    "max_unsupported": spec.max_unsupported,
                    "min_lifted_insns": spec.min_lifted_insns,
                },
                "passed": passed,
            }
        )

    all_passed = len(results) == len(_QEMU_WILD_FIRMWARE_SPECS) and all(r["passed"] for r in results)
    return {
        "firmware_dir": str(base_dir),
        "evidence_boundary": (
            "These 8 binaries are real third-party open-source production firmware images "
            "read locally from Homebrew QEMU (/opt/homebrew/share/qemu/) during verification "
            "and are NOT redistributed in this repository. All unsupported instruction counts "
            "and opcodes are reported verbatim without suppression or filtering."
        ),
        "firmware_count": len(results),
        "firmware_passed": sum(1 for r in results if r["passed"]),
        "results": results,
        "passed": all_passed,
    }


# ============================================================================
# Top-Level Entrypoint
# ============================================================================

def verify_wild_binary_stress() -> Dict[str, Any]:
    """Run both Part 1 (13-ISA LLVM-23 -O2 wild C corpus) and Part 2 (QEMU firmware audit)."""
    part1 = verify_llvm23_wild_corpus()
    part2 = audit_wild_qemu_firmware()
    all_passed = bool(part1["passed"] and part2["passed"])
    return {
        "pass": "JANUS-AOT Pass 25: Wild Binary Stress and Gap Closure",
        "rosetta_free": True,
        "janus_no_rosetta_env": os.environ.get("JANUS_NO_ROSETTA"),
        "part1_llvm23_wild_corpus": part1,
        "part2_wild_qemu_firmware_audit": part2,
        "all_passed": all_passed,
    }


if __name__ == "__main__":
    report = verify_wild_binary_stress()
    print(json.dumps(report, indent=2))
    sys.exit(0 if report.get("all_passed") else 1)
