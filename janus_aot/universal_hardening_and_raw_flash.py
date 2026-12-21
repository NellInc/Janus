"""JANUS-AOT Pass 24: Universal Auto-Hardening Lifter Pass (`--harden`) and
Bare-Metal Raw Flash Auto-Discovery Loader (`--raw-flash`).

Provides two clean-room, Apache-2.0 capabilities across JANUS-AOT's 33 CPU ISAs:

  Part A (`--harden` / `harden_lifted_c`):
    Universal C99 hardening pass applicable to any `LiftResult` emitted by any
    JANUS-AOT lifter (switch-based or binary-search dispatchers, 16/32/64-bit
    buses, `halted` / `halt_flag` / `fault` CPU state layouts). Injects:
      1. Stack canary sentinel (`janus_harden_canary_frame_t`, `JANUS_HARDEN_ERR_CANARY`=-11)
         plus bounds-checked buffer write guard (`JANUS_HARDEN_ERR_OOB`=-12).
      2. Strict indirect-target CFI allowlist (`janus_harden_cfi_targets[]`,
         `janus_harden_cfi_valid`, `JANUS_HARDEN_ERR_CFI`=-13).
      3. MMIO / DMA bounds and wraparound guard (`janus_harden_check_mmio`,
         `JANUS_HARDEN_ERR_MMIO`=-14) wired into `JANUS_MEM_MMIO` accesses
         without altering `janus_bus_t` or any 64-bit bus ABI.
      4. Execution-budget loop tripwire (`janus_harden_step_budget`,
         `JANUS_HARDEN_ERR_LOOP_BUDGET`=-15) across every lifted basic block
         and dispatch loop.

  Part B (`--raw-flash` / `parse_intel_hex`, `parse_motorola_srec`,
          `discover_raw_flash`, `load_raw_flash_driver`):
    Strict fail-closed Intel HEX (00/01/02/03/04/05) and Motorola S-Record
    (S0/S1/S2/S3/S5/S6/S7/S8/S9) parsers + encoders, and deterministic
    explainable bare-metal EPROM auto-discovery across 10 MCU/microcomputer
    ISAs: ARM Cortex-M (`arm32`), Motorola 68k (`m68k`), Atmel AVR (`avr`),
    MOS 6502 (`mos6502`), Zilog Z80 (`z80`), Intel 8051 (`mcs51`), Microchip
    PIC18 (`pic18`), TI MSP430 (`msp430`), RISC-V (`riscv64`), and x86
    (`x86_32`).

Clean-room Apache-2.0 implementation with zero Rosetta and zero Modal.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    LoadedDriver,
    SectionInfo,
    load_driver_bytes,
)
from .lift_6502 import (
    APPLE2_SLOT3_ROM_BASE,
    assemble_6502,
    build_apple2_6502_ne2000_rom,
    lift_6502_driver,
)
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import lift_m68k_driver
from .lift_wireless_mcu_isas import (
    AVR_LOAD_VA,
    AVR_MMIO_NE2K_BASE,
    AVR_SRAM_BASE,
    AVR_SRAM_SIZE,
    AvrAsm,
    ESP32_DRAM_BASE,
    ESP32_DRAM_SIZE,
    ESP32_DRAM_STACK_INIT,
    ESP32_IRAM_BASE,
    ESP32_MMIO_NE2K_BASE,
    build_sample_avr_fw,
    build_sample_esp32_xtensa_bin,
    expected_avr_mcu_arp_frame,
    expected_esp32_xtensa_arp_frame,
    lift_avr_driver,
    lift_xtensa_driver,
    parse_avr_fw_bin,
    parse_esp32_bin,
)
from .lift_x86 import LiftResult, lift_x86_driver


# ============================================================================
# Constants & Shared Helpers
# ============================================================================

JANUS_HARDEN_OK = 0
JANUS_HARDEN_ERR_CANARY = -11
JANUS_HARDEN_ERR_OOB = -12
JANUS_HARDEN_ERR_CFI = -13
JANUS_HARDEN_ERR_MMIO = -14
JANUS_HARDEN_ERR_LOOP_BUDGET = -15

_HARDEN_MARKER = "/* JANUS_HARDEN_APPLIED_V1 */"

_ARCH_ALIASES: Dict[str, str] = {
    "arm32": "arm32",
    "arm": "arm32",
    "arm_thumb": "arm32",
    "cortex-m": "arm32",
    "cortex_m": "arm32",
    "thumb": "arm32",
    "m68k": "m68k",
    "68k": "m68k",
    "68000": "m68k",
    "avr": "avr",
    "atmega": "avr",
    "mos6502": "mos6502",
    "m6502": "mos6502",
    "6502": "mos6502",
    "z80": "z80",
    "mcs51": "mcs51",
    "8051": "mcs51",
    "i8051": "mcs51",
    "pic18": "pic18",
    "msp430": "msp430",
    "pi32v2": "pi32v2",
    "jieli": "pi32v2",
    "ac7911b": "pi32v2",
    "riscv64": "riscv64",
    "riscv32": "riscv64",
    "riscv": "riscv64",
    "rv32": "riscv64",
    "rv64": "riscv64",
    "x86_32": "x86_32",
    "i386": "x86_32",
    "x86": "x86_32",
    "x86_16": "x86_32",
}

_ARCH_ENDIANNESS: Dict[str, str] = {
    "arm32": "little",
    "m68k": "big",
    "avr": "little",
    "mos6502": "little",
    "z80": "little",
    "mcs51": "big",
    "pic18": "little",
    "msp430": "little",
    "riscv64": "little",
    "x86_32": "little",
}

_BUS64_ARCHES = frozenset({"arm64", "x86_64", "riscv64", "ia64", "sparc", "sparc64", "s390x"})


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sanitize_ident(name: str, fallback: str = "raw_flash") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", name.strip().lower()).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = f"{fallback}_{cleaned}"
    return cleaned[:48]


def _find_arm64_clang() -> str:
    for cand in ("/usr/bin/clang", "/opt/homebrew/opt/llvm/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found for Apple Silicon ARM64 verification")


def _compile_arm64_c(c_source: str, out_bin: Path, *, opt: str = "-O2") -> None:
    clang = _find_arm64_clang()
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(c_source, encoding="utf-8")
    cmd = [
        clang,
        "-arch",
        "arm64",
        opt,
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        str(c_path),
        "-o",
        str(out_bin),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ARM64 clang compilation failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )


def _run_native_bin(bin_path: Path, args: Optional[List[str]] = None) -> subprocess.CompletedProcess[str]:
    cmd = [str(bin_path)] + (args or [])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


# ============================================================================
# Part A: Universal `--harden` Auto-Hardening Lifter Pass
# ============================================================================

@dataclass
class HardeningPolicy:
    enable_stack_canary: bool = True
    enable_cfi_allowlist: bool = True
    enable_mmio_bounds: bool = True
    enable_loop_budget: bool = True
    max_blocks: int = 500000
    canary_value: int = 0x5A1E7A5EC0DEC0DE
    mmio_min_addr: int = 0
    mmio_max_addr: int = 0xFFFFFFFFFFFFFFFF

    def __post_init__(self) -> None:
        if self.canary_value == 0:
            raise ValueError("HardeningPolicy.canary_value must be nonzero")
        if self.max_blocks <= 0:
            raise ValueError("HardeningPolicy.max_blocks must be > 0")
        if self.mmio_min_addr < 0 or self.mmio_max_addr < self.mmio_min_addr:
            raise ValueError("HardeningPolicy MMIO bounds are invalid (min > max or negative)")
        if self.mmio_max_addr > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("HardeningPolicy.mmio_max_addr exceeds uint64_t range")


@dataclass
class HardenedLiftResult:
    lift: LiftResult
    policy: HardeningPolicy
    valid_cfi_targets: List[int]
    instrumented_blocks: int
    hardening_header_sha256: str
    applied_guards: List[str]
    warnings: List[str]


_DEFAULT_HARDENING_WARNINGS: List[str] = [
    (
        "Scope note: JANUS-AOT hardening protects the lifted C execution wrapper, "
        "basic-block indirect dispatch (CFI allowlist), MMIO/DMA helper boundaries, "
        "stack frame canary sentinel, and runaway-loop execution budget; it does not "
        "prove semantic correctness of unmodelled external host callbacks or mask-ROM "
        "hardware peripherals."
    )
]


def _extract_cfi_targets(c_source: str, lift: LiftResult) -> List[int]:
    """Extract all valid basic-block CFI targets from any JANUS-AOT lifted C unit."""
    targets: set[int] = set()

    # 1. Dispatch switch cases that invoke a lifted basic block (tail-call or direct).
    #    Scoped to `case <hex|dec>: ... (JANUS_MUSTTAIL return ... | ..._bb_...)`
    #    so non-dispatch helper switches (e.g. condition-code tables) are excluded.
    for m in re.finditer(
        r"case\s+(0x[0-9a-fA-F]+|\d+)(?:u|ul|ull|U|UL|ULL)?\s*:\s*[^\n]*(?:JANUS_MUSTTAIL|_bb_|\bB_|\bA_|\bM_|\bP_)",
        c_source,
    ):
        tok = m.group(1)
        targets.add(int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10))

    # 2. Binary-search block map tables (x86_32, alpha_le, mips_le, ppc_le):
    #    `{ 0x12345678u, B_12345678 },`
    map_match = re.search(
        r"_block_map\[\d+\]\s*=\s*\{(.*?)\};",
        c_source,
        flags=re.S,
    )
    if map_match:
        for m in re.finditer(
            r"\{\s*(0x[0-9a-fA-F]+)(?:u|ul|ull|U|UL|ULL)?\s*,\s*[A-Za-z_][A-Za-z0-9_]*\s*\}",
            map_match.group(1),
        ):
            targets.add(int(m.group(1), 16))

    # 3. Union with discovered_vas and entry_va recorded on LiftResult.
    for va in lift.discovered_vas:
        targets.add(int(va))
    if targets or lift.block_count > 0:
        targets.add(int(lift.entry_va))

    return sorted(targets)


def _detect_halt_statement(c_source: str) -> str:
    """Detect the CPU struct halt statement used by this ISA lifter.

    Inspects the actual CPU struct for the lifted block functions rather than
    naive substring matching against shared `RUNTIME_HEADER` helpers.
    """
    from .runtime_h import RUNTIME_HEADER

    hdr_idx = c_source.find(RUNTIME_HEADER)
    body = c_source[hdr_idx + len(RUNTIME_HEADER):] if hdr_idx >= 0 else c_source
    # Find the CPU type name used by the lifted block/dispatch functions
    cpu_type = ""
    for m in re.finditer(r"\b(janus_[a-z0-9_]+_cpu(?:_t)?)\s*\*\s*c\b", body):
        cpu_type = m.group(1)
        break
    if cpu_type:
        base = cpu_type[:-2] if cpu_type.endswith("_t") else cpu_type
        sm = (
            re.search(rf"\bstruct\s+{re.escape(base)}\s*\{{([^}}]*)\}}", c_source, re.S)
            or re.search(rf"\btypedef\s+struct(?:\s+[a-zA-Z0-9_]+)?\s*\{{([^}}]*)\}}\s*{re.escape(cpu_type)}\s*;", c_source, re.S)
        )
        if sm:
            fields = sm.group(1)
            if re.search(r"\bhalted\s*;", fields):
                return "c->halted = 1;"
            if re.search(r"\bhalt_flag\s*;", fields):
                return "c->halt_flag = 1u; c->fault++;"
            if re.search(r"\bfault\s*;", fields):
                return "c->fault++;"
            return "(void)c;"

    if "c->halt_flag" in body:
        return "c->halt_flag = 1u; c->fault++;"
    if "c->halted" in body:
        return "c->halted = 1;"
    if "c->fault" in body:
        return "c->fault++;"
    return "(void)c;"


def _build_hardening_preamble(
    policy: HardeningPolicy,
    cfi_targets: Sequence[int],
) -> str:
    """Build freestanding C99 hardening preamble compiling cleanly with -Wall -Wextra -Werror."""
    canary_u64 = policy.canary_value & 0xFFFFFFFFFFFFFFFF
    cfi_count = len(cfi_targets)
    if cfi_targets:
        rows: List[str] = []
        for i in range(0, len(cfi_targets), 4):
            chunk = cfi_targets[i : i + 4]
            rows.append("    " + ", ".join(f"0x{va & 0xFFFFFFFFFFFFFFFF:016x}ULL" for va in chunk) + ",")
        cfi_body = "\n".join(rows)
    else:
        cfi_body = "    0x0000000000000000ULL,"

    return (
        f"{_HARDEN_MARKER}\n"
        "#ifndef JANUS_HARDEN_RUNTIME_DEFINED\n"
        "#define JANUS_HARDEN_RUNTIME_DEFINED 1\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "\n"
        "#define JANUS_HARDEN_OK               0\n"
        "#define JANUS_HARDEN_ERR_CANARY      (-11)\n"
        "#define JANUS_HARDEN_ERR_OOB         (-12)\n"
        "#define JANUS_HARDEN_ERR_CFI         (-13)\n"
        "#define JANUS_HARDEN_ERR_MMIO        (-14)\n"
        "#define JANUS_HARDEN_ERR_LOOP_BUDGET (-15)\n"
        "\n"
        f"#define JANUS_HARDEN_CANARY_VALUE    0x{canary_u64:016x}ULL\n"
        f"#define JANUS_HARDEN_CANARY_XOR_MASK 0xA5A55A5A5A5AA5A5ULL\n"
        f"#define JANUS_HARDEN_MAX_BLOCKS      {int(policy.max_blocks)}ULL\n"
        f"#define JANUS_HARDEN_MMIO_MIN        0x{policy.mmio_min_addr & 0xFFFFFFFFFFFFFFFF:016x}ULL\n"
        f"#define JANUS_HARDEN_MMIO_MAX        0x{policy.mmio_max_addr & 0xFFFFFFFFFFFFFFFF:016x}ULL\n"
        f"#define JANUS_HARDEN_EN_CANARY       {1 if policy.enable_stack_canary else 0}\n"
        f"#define JANUS_HARDEN_EN_CFI          {1 if policy.enable_cfi_allowlist else 0}\n"
        f"#define JANUS_HARDEN_EN_MMIO         {1 if policy.enable_mmio_bounds else 0}\n"
        f"#define JANUS_HARDEN_EN_BUDGET       {1 if policy.enable_loop_budget else 0}\n"
        "\n"
        "typedef struct janus_harden_canary_frame {\n"
        "    uint64_t head_canary;\n"
        "    uint64_t magic_xor;\n"
        "    uint64_t tail_canary;\n"
        "} janus_harden_canary_frame_t;\n"
        "\n"
        "typedef struct janus_harden_state {\n"
        "    int last_error;\n"
        "    uint64_t fault_count;\n"
        "    uint64_t last_fault_pc;\n"
        "    uint64_t last_fault_addr;\n"
        "    uint64_t steps;\n"
        "    uint64_t max_blocks;\n"
        "    uint64_t mmio_min_addr;\n"
        "    uint64_t mmio_max_addr;\n"
        "    int canary_enabled;\n"
        "    int cfi_enabled;\n"
        "    int mmio_enabled;\n"
        "    int budget_enabled;\n"
        "    janus_harden_canary_frame_t frame;\n"
        "} janus_harden_state_t;\n"
        "\n"
        f"static const uint64_t janus_harden_cfi_targets[{max(1, cfi_count)}] = {{\n"
        f"{cfi_body}\n"
        "};\n"
        f"static const size_t janus_harden_cfi_target_count = {cfi_count}u;\n"
        "\n"
        "#ifdef JANUS_X64_THREAD_LOCAL\n"
        "static _Thread_local janus_harden_state_t g_janus_harden = {\n"
        "#else\n"
        "static janus_harden_state_t g_janus_harden = {\n"
        "#endif\n"
        "    JANUS_HARDEN_OK,\n"
        "    0ULL,\n"
        "    0ULL,\n"
        "    0ULL,\n"
        "    0ULL,\n"
        "    JANUS_HARDEN_MAX_BLOCKS,\n"
        "    JANUS_HARDEN_MMIO_MIN,\n"
        "    JANUS_HARDEN_MMIO_MAX,\n"
        "    JANUS_HARDEN_EN_CANARY,\n"
        "    JANUS_HARDEN_EN_CFI,\n"
        "    JANUS_HARDEN_EN_MMIO,\n"
        "    JANUS_HARDEN_EN_BUDGET,\n"
        "    {\n"
        "        JANUS_HARDEN_CANARY_VALUE,\n"
        "        JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK,\n"
        "        ~JANUS_HARDEN_CANARY_VALUE\n"
        "    }\n"
        "};\n"
        "\n"
        "static inline void janus_harden_canary_init(janus_harden_canary_frame_t *frame) {\n"
        "    if (!frame) return;\n"
        "    frame->head_canary = JANUS_HARDEN_CANARY_VALUE;\n"
        "    frame->magic_xor = JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK;\n"
        "    frame->tail_canary = ~JANUS_HARDEN_CANARY_VALUE;\n"
        "}\n"
        "\n"
        "static inline void janus_harden_reset(void) {\n"
        "    g_janus_harden.last_error = JANUS_HARDEN_OK;\n"
        "    g_janus_harden.fault_count = 0ULL;\n"
        "    g_janus_harden.last_fault_pc = 0ULL;\n"
        "    g_janus_harden.last_fault_addr = 0ULL;\n"
        "    g_janus_harden.steps = 0ULL;\n"
        "    g_janus_harden.max_blocks = JANUS_HARDEN_MAX_BLOCKS;\n"
        "    g_janus_harden.mmio_min_addr = JANUS_HARDEN_MMIO_MIN;\n"
        "    g_janus_harden.mmio_max_addr = JANUS_HARDEN_MMIO_MAX;\n"
        "    g_janus_harden.canary_enabled = JANUS_HARDEN_EN_CANARY;\n"
        "    g_janus_harden.cfi_enabled = JANUS_HARDEN_EN_CFI;\n"
        "    g_janus_harden.mmio_enabled = JANUS_HARDEN_EN_MMIO;\n"
        "    g_janus_harden.budget_enabled = JANUS_HARDEN_EN_BUDGET;\n"
        "    janus_harden_canary_init(&g_janus_harden.frame);\n"
        "}\n"
        "\n"
        "static inline int janus_harden_last_error(void) {\n"
        "    return g_janus_harden.last_error;\n"
        "}\n"
        "\n"
        "static inline void janus_harden_set_mmio_window(uint64_t min_addr, uint64_t max_addr) {\n"
        "    g_janus_harden.mmio_min_addr = min_addr;\n"
        "    g_janus_harden.mmio_max_addr = max_addr;\n"
        "}\n"
        "\n"
        "static inline void janus_harden_set_max_blocks(uint64_t max_blocks) {\n"
        "    g_janus_harden.max_blocks = max_blocks;\n"
        "}\n"
        "\n"
        "static inline int janus_harden_check_canary(const janus_harden_canary_frame_t *frame) {\n"
        "    if (!frame ||\n"
        "        frame->head_canary != JANUS_HARDEN_CANARY_VALUE ||\n"
        "        frame->magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK) ||\n"
        "        frame->tail_canary != (~JANUS_HARDEN_CANARY_VALUE)) {\n"
        "        g_janus_harden.last_error = JANUS_HARDEN_ERR_CANARY;\n"
        "        g_janus_harden.fault_count++;\n"
        "        return JANUS_HARDEN_ERR_CANARY;\n"
        "    }\n"
        "    return JANUS_HARDEN_OK;\n"
        "}\n"
        "\n"
        "static inline int janus_harden_guard_buffer_write(\n"
        "    uint8_t *dst,\n"
        "    size_t cap,\n"
        "    size_t offset,\n"
        "    const uint8_t *src,\n"
        "    size_t len,\n"
        "    janus_harden_canary_frame_t *frame\n"
        ") {\n"
        "    if (janus_harden_check_canary(frame) != JANUS_HARDEN_OK) {\n"
        "        return JANUS_HARDEN_ERR_CANARY;\n"
        "    }\n"
        "    if (!dst || (!src && len > 0u) || offset > cap || len > (cap - offset)) {\n"
        "        g_janus_harden.last_error = JANUS_HARDEN_ERR_OOB;\n"
        "        g_janus_harden.fault_count++;\n"
        "        return JANUS_HARDEN_ERR_OOB;\n"
        "    }\n"
        "    for (size_t i = 0u; i < len; ++i) {\n"
        "        dst[offset + i] = src[i];\n"
        "    }\n"
        "    return janus_harden_check_canary(frame);\n"
        "}\n"
        "\n"
        "static inline int janus_harden_cfi_valid(uint64_t target_pc) {\n"
        "    size_t lo = 0u;\n"
        "    size_t hi = janus_harden_cfi_target_count;\n"
        "    while (lo < hi) {\n"
        "        size_t mid = lo + ((hi - lo) >> 1);\n"
        "        uint64_t v = janus_harden_cfi_targets[mid];\n"
        "        if (v == target_pc) return 1;\n"
        "        if (v < target_pc) lo = mid + 1u;\n"
        "        else hi = mid;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "\n"
        "static inline int janus_harden_check_mmio(\n"
        "    uint64_t addr,\n"
        "    uint32_t size,\n"
        "    uint64_t min_addr,\n"
        "    uint64_t max_addr\n"
        ") {\n"
        "    if (size == 0u) {\n"
        "        g_janus_harden.last_error = JANUS_HARDEN_ERR_MMIO;\n"
        "        g_janus_harden.fault_count++;\n"
        "        g_janus_harden.last_fault_addr = addr;\n"
        "        return JANUS_HARDEN_ERR_MMIO;\n"
        "    }\n"
        "    uint64_t end_addr = addr + (uint64_t)(size - 1u);\n"
        "    if (end_addr < addr || addr < min_addr || end_addr > max_addr) {\n"
        "        g_janus_harden.last_error = JANUS_HARDEN_ERR_MMIO;\n"
        "        g_janus_harden.fault_count++;\n"
        "        g_janus_harden.last_fault_addr = addr;\n"
        "        return JANUS_HARDEN_ERR_MMIO;\n"
        "    }\n"
        "    return JANUS_HARDEN_OK;\n"
        "}\n"
        "\n"
        "static inline int janus_harden_step_budget(uint64_t *steps, uint64_t max_steps) {\n"
        "    if (!steps) {\n"
        "        g_janus_harden.last_error = JANUS_HARDEN_ERR_LOOP_BUDGET;\n"
        "        g_janus_harden.fault_count++;\n"
        "        return JANUS_HARDEN_ERR_LOOP_BUDGET;\n"
        "    }\n"
        "    (*steps)++;\n"
        "    if (*steps > max_steps) {\n"
        "        g_janus_harden.last_error = JANUS_HARDEN_ERR_LOOP_BUDGET;\n"
        "        g_janus_harden.fault_count++;\n"
        "        return JANUS_HARDEN_ERR_LOOP_BUDGET;\n"
        "    }\n"
        "    return JANUS_HARDEN_OK;\n"
        "}\n"
        "#endif /* JANUS_HARDEN_RUNTIME_DEFINED */\n"
    )


_BUS_CHECKED_WRAPPER_C = (
    "\n#ifndef JANUS_HARDEN_BUS_WRAPPERS_DEFINED\n"
    "#define JANUS_HARDEN_BUS_WRAPPERS_DEFINED 1\n"
    "static inline int janus_harden_bus_read(\n"
    "    janus_bus_t *bus, uint32_t addr, uint32_t width, uint64_t *out_val\n"
    ") {\n"
    "    if (!bus || !out_val) return JANUS_HARDEN_ERR_MMIO;\n"
    "    if (g_janus_harden.mmio_enabled &&\n"
    "        janus_harden_check_mmio((uint64_t)addr, width, g_janus_harden.mmio_min_addr, g_janus_harden.mmio_max_addr) != JANUS_HARDEN_OK) {\n"
    "        bus->fault_count++;\n"
    "        bus->last_fault_addr = addr;\n"
    "        *out_val = 0ULL;\n"
    "        return JANUS_HARDEN_ERR_MMIO;\n"
    "    }\n"
    "    if (width == 1u) { *out_val = (uint64_t)janus_mem_r8(bus, addr); return JANUS_HARDEN_OK; }\n"
    "    if (width == 2u) { *out_val = (uint64_t)janus_mem_r16(bus, addr); return JANUS_HARDEN_OK; }\n"
    "    if (width == 4u) { *out_val = (uint64_t)janus_mem_r32(bus, addr); return JANUS_HARDEN_OK; }\n"
    "    if (width == 8u) { *out_val = janus_mem_r64(bus, addr); return JANUS_HARDEN_OK; }\n"
    "    return JANUS_HARDEN_ERR_MMIO;\n"
    "}\n"
    "static inline int janus_harden_bus_write(\n"
    "    janus_bus_t *bus, uint32_t addr, uint64_t val, uint32_t width\n"
    ") {\n"
    "    if (!bus) return JANUS_HARDEN_ERR_MMIO;\n"
    "    if (g_janus_harden.mmio_enabled &&\n"
    "        janus_harden_check_mmio((uint64_t)addr, width, g_janus_harden.mmio_min_addr, g_janus_harden.mmio_max_addr) != JANUS_HARDEN_OK) {\n"
    "        bus->fault_count++;\n"
    "        bus->last_fault_addr = addr;\n"
    "        return JANUS_HARDEN_ERR_MMIO;\n"
    "    }\n"
    "    if (width == 1u) { janus_mem_w8(bus, addr, (uint8_t)val); return JANUS_HARDEN_OK; }\n"
    "    if (width == 2u) { janus_mem_w16(bus, addr, (uint16_t)val); return JANUS_HARDEN_OK; }\n"
    "    if (width == 4u) { janus_mem_w32(bus, addr, (uint32_t)val); return JANUS_HARDEN_OK; }\n"
    "    if (width == 8u) { janus_mem_w64(bus, addr, val); return JANUS_HARDEN_OK; }\n"
    "    return JANUS_HARDEN_ERR_MMIO;\n"
    "}\n"
    "#endif /* JANUS_HARDEN_BUS_WRAPPERS_DEFINED */\n"
)


def _bus_has_last_fault_addr(c_source: str, match_pos: int) -> bool:
    """Return True iff the bus struct enclosing `match_pos` defines `last_fault_addr`."""
    ctx = c_source[max(0, match_pos - 700) : match_pos]
    m_bus = re.findall(r"\b(janus_[a-z0-9_]*bus)_t\s*\*\s*bus\b", ctx)
    if not m_bus:
        return True
    bus_struct = m_bus[-1]
    sm = re.search(rf"struct\s+{re.escape(bus_struct)}\s*\{{([^}}]*)\}}", c_source, flags=re.S)
    if sm is None:
        return True
    return "last_fault_addr" in sm.group(1)


def _inject_mmio_bounds_checks(c_source: str) -> str:
    """Wrap ALL JANUS_MEM_MMIO read/write paths in RUNTIME_HEADER with fail-closed bounds checks.

    Handles both multi-line and single-line `if (fl & JANUS_MEM_MMIO) { ... }` blocks across
    all 32-bit and 64-bit JANUS bus runtimes (`janus_bus_t`, `janus_x64_bus_t`,
    `janus_ia64_bus_t`, `janus_arm64_bus_t`, `janus_rv64_bus_t`, `janus_sparc_bus_t`,
    `janus_s390x_bus_t`), regardless of value variable name (`val` vs `v`), ternary form,
    or whether the bus struct defines `last_fault_addr`.
    """
    # 1. Single-line `if (fl & JANUS_MEM_MMIO) { ... mmio_read(bus, addr, W) ... }`
    def _wrap_block(m: re.Match[str]) -> str:
        prefix = m.group(1)
        body = m.group(2)
        rd_m = re.search(r"bus->mmio_read\(bus,\s*addr,\s*(\d+)\)", body)
        wr_m = re.search(r"bus->mmio_write\(bus,\s*addr,\s*[^,]+,\s*(\d+)\)", body)
        lfa = " bus->last_fault_addr = addr;" if _bus_has_last_fault_addr(c_source, m.start()) else ""
        if rd_m:
            w = rd_m.group(1)
            guard = (
                f" if (g_janus_harden.mmio_enabled && "
                f"janus_harden_check_mmio((uint64_t)addr, {w}u, g_janus_harden.mmio_min_addr, g_janus_harden.mmio_max_addr) != JANUS_HARDEN_OK) "
                f"{{ bus->fault_count++;{lfa} return 0; }}"
            )
            return prefix + guard + body
        if wr_m:
            w = wr_m.group(1)
            guard = (
                f" if (g_janus_harden.mmio_enabled && "
                f"janus_harden_check_mmio((uint64_t)addr, {w}u, g_janus_harden.mmio_min_addr, g_janus_harden.mmio_max_addr) != JANUS_HARDEN_OK) "
                f"{{ bus->fault_count++;{lfa} return; }}"
            )
            return prefix + guard + body
        return m.group(0)

    # Match `if (fl & JANUS_MEM_MMIO) {` followed by up to ~320 chars containing the mmio_read/write call
    return re.sub(
        r"(if \(fl & JANUS_MEM_MMIO\) \{)([^\n]*(?:\n[^\n]*){0,4})",
        _wrap_block,
        c_source,
    )


def _rebind_cpu_param(stmt: str, param: str) -> str:
    """Rewrite `c->` references in `stmt` to `<param>->` when the function uses another CPU pointer name."""
    if param == "c":
        return stmt
    return re.sub(r"\bc->", f"{param}->", stmt)


def _extract_first_ptr_param(sig_header: str) -> str:
    """Extract the first pointer parameter identifier (e.g. `c` or `cpu`) from a C function header."""
    pm = re.search(r"\([^,)]*\*\s*([A-Za-z_][A-Za-z0-9_]*)", sig_header)
    return pm.group(1) if pm else "c"


def _inject_cfi_in_dispatcher(
    c_source: str,
    halt_stmt: str,
    is_bus64: bool,
) -> str:
    """Inject strict CFI allowlist validation into both switch-based and binary-search dispatchers."""
    cast_t = "uint64_t" if is_bus64 else "uint32_t"

    # Find each dispatcher function definition (excluding forward declarations ending in `;`)
    # Handles:
    #   static void <pfx>_dispatch(<cpu> *c) { ... }
    #   static JANUS_NOINLINE void <pfx>_dispatch(<cpu> *c) { ... }
    #   static void <pfx>_dispatch_pc(<cpu> *c) { ... }
    #   static void <pfx>_dispatch_ip(<cpu> *c) { ... }
    #   static void janus_<isa>_dispatch(<cpu> *c) { ... }
    disp_re = re.compile(
        r"(static\s+(?:JANUS_NOINLINE\s+)?void\s+[A-Za-z0-9_]*dispatch(?:_pc|_ip)?\s*\([^)]*\)\s*\{)(.*?)(\n\})",
        flags=re.S,
    )

    def _patch_disp(m: re.Match[str]) -> str:
        header, body, close = m.group(1), m.group(2), m.group(3)
        # Skip thin wrapper dispatchers that just call `<pfx>_dispatch_pc(c)` / `<pfx>_dispatch_ip(c)`
        if "switch (" not in body and "_block_map[" not in body:
            return m.group(0)

        cpu_p = _extract_first_ptr_param(header)
        eff_halt = _rebind_cpu_param(halt_stmt, cpu_p)
        has_ltt = "last_trap_target" in body

        # Case 1: switch (<expr>) {
        sw_match = re.search(r"([ \t]*)switch\s*\(([^)]+)\)\s*\{", body)
        if sw_match:
            indent = sw_match.group(1)
            expr = sw_match.group(2).strip()
            ltt_stmt = f" {cpu_p}->bus->last_trap_target = ({cast_t})({expr});" if has_ltt else ""
            cfi_guard = (
                f"{indent}if (g_janus_harden.cfi_enabled && !janus_harden_cfi_valid((uint64_t)({expr}))) {{\n"
                f"{indent}    g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;\n"
                f"{indent}    g_janus_harden.fault_count++;\n"
                f"{indent}    g_janus_harden.last_fault_pc = (uint64_t)({expr});\n"
                f"{indent}    if ({cpu_p}->bus) {{ {cpu_p}->bus->trap_count++;{ltt_stmt} }}\n"
                f"{indent}    {eff_halt}\n"
                f"{indent}    return;\n"
                f"{indent}}}\n"
            )
            pos = sw_match.start()
            body = body[:pos] + cfi_guard + body[pos:]
            return header + body + close

        # Case 2: binary-search dispatcher (`size_t lo = 0, hi = ...; while (lo < hi) {`)
        bs_match = re.search(r"([ \t]*)size_t\s+lo\s*=\s*0", body)
        if bs_match:
            indent = bs_match.group(1)
            ltt_stmt = f" {cpu_p}->bus->last_trap_target = ({cast_t})target;" if has_ltt else ""
            cfi_guard = (
                f"{indent}if (g_janus_harden.cfi_enabled && !janus_harden_cfi_valid((uint64_t)target)) {{\n"
                f"{indent}    g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;\n"
                f"{indent}    g_janus_harden.fault_count++;\n"
                f"{indent}    g_janus_harden.last_fault_pc = (uint64_t)target;\n"
                f"{indent}    if ({cpu_p}->bus) {{ {cpu_p}->bus->trap_count++;{ltt_stmt} }}\n"
                f"{indent}    {eff_halt}\n"
                f"{indent}    return;\n"
                f"{indent}}}\n"
            )
            pos = bs_match.start()
            body = body[:pos] + cfi_guard + body[pos:]
            return header + body + close

        return m.group(0)

    return disp_re.sub(_patch_disp, c_source)


def _inject_entry_canary_check(c_source: str, prefix: str, halt_stmt: str) -> str:
    """Inject entry/exit stack canary verification into `<prefix>_call(...)`."""
    call_re = re.compile(
        rf"(static\s+void\s+{re.escape(prefix)}_call\s*\([^)]*\)\s*\{{)",
    )

    def _patch_call(m: re.Match[str]) -> str:
        header = m.group(1)
        cpu_p = _extract_first_ptr_param(header)
        eff_halt = _rebind_cpu_param(halt_stmt, cpu_p)
        return (
            f"{header}\n"
            "    if (g_janus_harden.canary_enabled && janus_harden_check_canary(&g_janus_harden.frame) != JANUS_HARDEN_OK) {\n"
            f"        {eff_halt}\n"
            "        return;\n"
            "    }"
        )

    return call_re.sub(_patch_call, c_source, count=1)


def harden_lifted_c(
    lift: LiftResult,
    policy: Optional[HardeningPolicy] = None,
) -> HardenedLiftResult:
    """Apply universal C99 auto-hardening to ANY JANUS-AOT `LiftResult`.

    Idempotent: calling `harden_lifted_c` on an already-hardened `LiftResult`
    returns an equivalent `HardenedLiftResult` without double-injecting guards.
    """
    eff_policy = policy if policy is not None else HardeningPolicy()
    applied_guards: List[str] = []
    if eff_policy.enable_stack_canary:
        applied_guards.append("stack_canary")
    if eff_policy.enable_cfi_allowlist:
        applied_guards.append("cfi_allowlist")
    if eff_policy.enable_mmio_bounds:
        applied_guards.append("mmio_bounds")
    if eff_policy.enable_loop_budget:
        applied_guards.append("loop_budget")

    src = lift.c_source
    cfi_targets = _extract_cfi_targets(src, lift)

    # Idempotency check: if already hardened, do not double-inject.
    if _HARDEN_MARKER in src:
        pre_m = re.search(
            r"/\* JANUS_HARDEN_APPLIED_V1 \*/.*?#endif /\* JANUS_HARDEN_RUNTIME_DEFINED \*/\n?",
            src,
            flags=re.S,
        )
        hdr_sha = _sha256_text(pre_m.group(0)) if pre_m else _sha256_text(_build_hardening_preamble(eff_policy, cfi_targets))
        inst_blocks = src.count("janus_harden_step_budget(")
        if inst_blocks == 0:
            inst_blocks = src.count("c->block_count++;")
        else:
            # Subtract 1 for the inline function definition itself
            inst_blocks = max(0, inst_blocks - 1)
        out_lift = LiftResult(
            c_source=src,
            prefix=lift.prefix,
            driver_name=lift.driver_name,
            input_sha256=lift.input_sha256,
            arch=lift.arch,
            entry_va=lift.entry_va,
            block_count=lift.block_count,
            insn_count=lift.insn_count,
            discovered_vas=list(lift.discovered_vas),
            import_names=list(lift.import_names),
            vmm_services=list(lift.vmm_services),
            unsupported=list(lift.unsupported),
        )
        out_lift.notes = list(getattr(lift, "notes", []))  # type: ignore[attr-defined]
        out_lift.metadata = dict(getattr(lift, "metadata", {}))  # type: ignore[attr-defined]
        return HardenedLiftResult(
            lift=out_lift,
            policy=eff_policy,
            valid_cfi_targets=cfi_targets,
            instrumented_blocks=inst_blocks,
            hardening_header_sha256=hdr_sha,
            applied_guards=applied_guards,
            warnings=list(_DEFAULT_HARDENING_WARNINGS),
        )

    preamble = _build_hardening_preamble(eff_policy, cfi_targets)
    hdr_sha = _sha256_text(preamble)
    halt_stmt = _detect_halt_statement(src)
    is_bus64 = lift.arch in _BUS64_ARCHES

    # 1. Inject hardening preamble BEFORE RUNTIME_HEADER's memory helpers so
    #    MMIO checks inside RUNTIME_HEADER see `janus_harden_check_mmio`.
    inc_anchor = "#include <stddef.h>\n"
    if inc_anchor in src:
        hardened = src.replace(inc_anchor, inc_anchor + "\n" + preamble + "\n", 1)
    else:
        hardened = preamble + "\n" + src

    # 2. Inject safe `janus_harden_bus_read/write` wrappers right after RUNTIME_HEADER
    #    (where `janus_bus_t` and `janus_mem_*` are defined).
    rt_end = "#endif /* JANUS_AOT_RUNTIME_H */"
    if rt_end in hardened and "typedef struct janus_bus janus_bus_t;" in hardened:
        hardened = hardened.replace(rt_end, rt_end + _BUS_CHECKED_WRAPPER_C, 1)

    # 3. MMIO bounds guard inside RUNTIME_HEADER `bus->mmio_read`/`bus->mmio_write` paths.
    if eff_policy.enable_mmio_bounds:
        hardened = _inject_mmio_bounds_checks(hardened)

    # 4. Per-basic-block instrumentation right after `c->block_count++;`:
    #    - Prior MMIO/guard fault propagation (fail-closed halt)
    #    - Stack canary check
    #    - Execution-budget loop tripwire
    bb_guards: List[str] = [
        f"    if (g_janus_harden.last_error != JANUS_HARDEN_OK) {{ {halt_stmt} return; }}"
    ]
    if eff_policy.enable_stack_canary:
        bb_guards.append(
            "    if (g_janus_harden.canary_enabled && janus_harden_check_canary(&g_janus_harden.frame) != JANUS_HARDEN_OK) "
            f"{{ {halt_stmt} return; }}"
        )
    if eff_policy.enable_loop_budget:
        bb_guards.append(
            "    if (g_janus_harden.budget_enabled && janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_blocks) != JANUS_HARDEN_OK) "
            f"{{ {halt_stmt} return; }}"
        )
    bb_inject = "\n".join(bb_guards)

    instrumented_blocks = hardened.count("    c->block_count++;") + hardened.count("    cpu->block_count++;")
    hardened = hardened.replace(
        "    c->block_count++;",
        "    c->block_count++;\n" + bb_inject,
    )
    if "    cpu->block_count++;" in hardened:
        hardened = hardened.replace(
            "    cpu->block_count++;",
            "    cpu->block_count++;\n" + _rebind_cpu_param(bb_inject, "cpu"),
        )

    # 5. Strict indirect-target CFI allowlist in dispatcher.
    if eff_policy.enable_cfi_allowlist:
        hardened = _inject_cfi_in_dispatcher(hardened, halt_stmt, is_bus64)

    # 6. Stack canary entry check in `<prefix>_call(...)`.
    if eff_policy.enable_stack_canary:
        hardened = _inject_entry_canary_check(hardened, lift.prefix, halt_stmt)

    out_lift = LiftResult(
        c_source=hardened,
        prefix=lift.prefix,
        driver_name=lift.driver_name,
        input_sha256=lift.input_sha256,
        arch=lift.arch,
        entry_va=lift.entry_va,
        block_count=lift.block_count,
        insn_count=lift.insn_count,
        discovered_vas=list(lift.discovered_vas),
        import_names=list(lift.import_names),
        vmm_services=list(lift.vmm_services),
        unsupported=list(lift.unsupported),
    )
    existing_notes = list(getattr(lift, "notes", []))
    existing_notes.append(
        f"JANUS-AOT hardened ({', '.join(applied_guards)}): "
        f"{len(cfi_targets)} CFI targets, {instrumented_blocks} instrumented blocks, "
        f"max_blocks={eff_policy.max_blocks}"
    )
    existing_meta = dict(getattr(lift, "metadata", {}))
    existing_meta["hardening"] = {
        "applied_guards": list(applied_guards),
        "valid_cfi_target_count": len(cfi_targets),
        "instrumented_blocks": instrumented_blocks,
        "hardening_header_sha256": hdr_sha,
        "max_blocks": eff_policy.max_blocks,
        "mmio_min_addr": eff_policy.mmio_min_addr,
        "mmio_max_addr": eff_policy.mmio_max_addr,
    }
    out_lift.notes = existing_notes  # type: ignore[attr-defined]
    out_lift.metadata = existing_meta  # type: ignore[attr-defined]

    return HardenedLiftResult(
        lift=out_lift,
        policy=eff_policy,
        valid_cfi_targets=cfi_targets,
        instrumented_blocks=instrumented_blocks,
        hardening_header_sha256=hdr_sha,
        applied_guards=applied_guards,
        warnings=list(_DEFAULT_HARDENING_WARNINGS),
    )


# ============================================================================
# Part B: `--raw-flash` Bare-Metal Parsers, Encoders & Auto-Discovery
# ============================================================================

@dataclass
class RawFlashImage:
    container: str  # "INTEL_HEX" | "MOTOROLA_SREC" | "RAW_BIN"
    base_address: int
    entry_point: Optional[int]
    payload: bytes
    segments: List[Tuple[int, int]]
    record_count: int
    header_text: str
    payload_sha256: str


@dataclass
class RawFlashDiscovery:
    container: str  # "INTEL_HEX" | "MOTOROLA_SREC" | "RAW_BIN"
    detected_arch: str
    endianness: str
    base_address: int
    entry_point: int
    confidence: float
    candidate_scores: Dict[str, float]
    evidence: List[str]
    image_size: int
    payload_sha256: str
    warnings: List[str]


def _coalesce_byte_map(byte_map: Dict[int, int], *, fill_byte: int = 0xFF) -> Tuple[int, bytes, List[Tuple[int, int]]]:
    """Flatten sparse address->byte map into contiguous flash image (erased gaps = 0xFF)."""
    if not byte_map:
        return 0, b"", []
    addrs = sorted(byte_map.keys())
    base_addr = addrs[0]
    max_addr = addrs[-1]
    span = max_addr - base_addr + 1
    if span > 64 * 1024 * 1024:
        raise ValueError(f"Raw flash address span too large ({span} bytes: 0x{base_addr:X}..0x{max_addr:X})")
    buf = bytearray([fill_byte]) * span
    segments: List[Tuple[int, int]] = []
    seg_start = addrs[0]
    prev = addrs[0]
    buf[0] = byte_map[addrs[0]]
    for addr in addrs[1:]:
        buf[addr - base_addr] = byte_map[addr]
        if addr != prev + 1:
            segments.append((seg_start, prev - seg_start + 1))
            seg_start = addr
        prev = addr
    segments.append((seg_start, prev - seg_start + 1))
    return base_addr, bytes(buf), segments


def parse_intel_hex(raw: bytes) -> RawFlashImage:
    """Parse Intel HEX (record types 00, 01, 02, 03, 04, 05) fail-closed."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Intel HEX must be valid ASCII: {exc}") from exc

    byte_map: Dict[int, int] = {}
    upper_addr = 0
    entry_point: Optional[int] = None
    seen_eof = False
    data_records = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if seen_eof:
            raise ValueError(f"Intel HEX line {lineno}: unexpected record after EOF (01)")
        if not line.startswith(":"):
            raise ValueError(f"Intel HEX line {lineno}: missing leading ':'")
        hex_body = line[1:]
        if len(hex_body) < 10 or (len(hex_body) & 1) != 0:
            raise ValueError(f"Intel HEX line {lineno}: truncated or odd-length record")
        if not re.fullmatch(r"[0-9A-Fa-f]+", hex_body):
            raise ValueError(f"Intel HEX line {lineno}: invalid hexadecimal characters")

        rec = bytes.fromhex(hex_body)
        byte_count = rec[0]
        if len(rec) != byte_count + 5:
            raise ValueError(
                f"Intel HEX line {lineno}: byte count mismatch (declared {byte_count}, got {len(rec) - 5})"
            )
        checksum_acc = sum(rec) & 0xFF
        if checksum_acc != 0:
            raise ValueError(
                f"Intel HEX line {lineno}: checksum mismatch (sum & 0xFF = 0x{checksum_acc:02X}, expected 0x00)"
            )

        addr16 = (rec[1] << 8) | rec[2]
        rec_type = rec[3]
        data = rec[4 : 4 + byte_count]

        if rec_type == 0x00:
            data_records += 1
            for idx, b in enumerate(data):
                byte_map[upper_addr + addr16 + idx] = b
        elif rec_type == 0x01:
            if byte_count != 0:
                raise ValueError(f"Intel HEX line {lineno}: EOF record must have 0 data bytes")
            seen_eof = True
        elif rec_type == 0x02:
            if byte_count != 2 or addr16 != 0:
                raise ValueError(f"Intel HEX line {lineno}: invalid Extended Segment Address (02)")
            upper_addr = ((data[0] << 8) | data[1]) << 4
        elif rec_type == 0x03:
            if byte_count != 4 or addr16 != 0:
                raise ValueError(f"Intel HEX line {lineno}: invalid Start Segment Address (03)")
            cs = (data[0] << 8) | data[1]
            ip = (data[2] << 8) | data[3]
            entry_point = (cs << 4) + ip
        elif rec_type == 0x04:
            if byte_count != 2 or addr16 != 0:
                raise ValueError(f"Intel HEX line {lineno}: invalid Extended Linear Address (04)")
            upper_addr = ((data[0] << 8) | data[1]) << 16
        elif rec_type == 0x05:
            if byte_count != 4 or addr16 != 0:
                raise ValueError(f"Intel HEX line {lineno}: invalid Start Linear Address (05)")
            entry_point = struct.unpack(">I", data)[0]
        else:
            raise ValueError(f"Intel HEX line {lineno}: unsupported record type 0x{rec_type:02X}")

    if not seen_eof:
        raise ValueError("Intel HEX missing mandatory EOF (01) record")
    if data_records == 0 or not byte_map:
        raise ValueError("Intel HEX contains no data records")

    base_addr, payload, segments = _coalesce_byte_map(byte_map)
    return RawFlashImage(
        container="INTEL_HEX",
        base_address=base_addr,
        entry_point=entry_point,
        payload=payload,
        segments=segments,
        record_count=data_records,
        header_text="",
        payload_sha256=_sha256_bytes(payload),
    )


def _ihex_line(addr16: int, rec_type: int, data: bytes) -> str:
    hdr = bytes([len(data), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rec_type & 0xFF]) + data
    chk = (-sum(hdr)) & 0xFF
    return ":" + (hdr + bytes([chk])).hex().upper()


def encode_intel_hex(
    base_addr: int,
    payload: bytes,
    start_addr: Optional[int] = None,
    *,
    record_len: int = 16,
) -> bytes:
    """Encode raw bytes into canonical Intel HEX (types 04/00/05/01)."""
    if base_addr < 0:
        raise ValueError("base_addr must be non-negative")
    if not (1 <= record_len <= 255):
        raise ValueError("record_len must be in 1..255")

    lines: List[str] = []
    cur_upper = -1
    pos = 0
    total = len(payload)
    while pos < total:
        addr = base_addr + pos
        upper = (addr >> 16) & 0xFFFF
        low = addr & 0xFFFF
        if upper != cur_upper and (upper != 0 or cur_upper != -1):
            lines.append(_ihex_line(0, 0x04, struct.pack(">H", upper)))
            cur_upper = upper
        elif cur_upper == -1:
            cur_upper = 0
        chunk_max = min(record_len, total - pos, 0x10000 - low)
        chunk = payload[pos : pos + chunk_max]
        lines.append(_ihex_line(low, 0x00, chunk))
        pos += chunk_max

    if start_addr is not None:
        lines.append(_ihex_line(0, 0x05, struct.pack(">I", start_addr & 0xFFFFFFFF)))
    lines.append(_ihex_line(0, 0x01, b""))
    return ("\n".join(lines) + "\n").encode("ascii")


def parse_motorola_srec(raw: bytes) -> RawFlashImage:
    """Parse Motorola S-Record (S0/S1/S2/S3/S5/S6/S7/S8/S9) fail-closed."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Motorola S-Record must be valid ASCII: {exc}") from exc

    addr_lens = {
        "0": 2,
        "1": 2,
        "2": 3,
        "3": 4,
        "5": 2,
        "6": 3,
        "7": 4,
        "8": 3,
        "9": 2,
    }

    byte_map: Dict[int, int] = {}
    entry_point: Optional[int] = None
    header_text = ""
    data_records = 0
    seen_term = False

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if seen_term:
            raise ValueError(f"Motorola S-Record line {lineno}: unexpected record after terminator")
        if len(line) < 10 or line[0] != "S" or line[1] not in addr_lens:
            raise ValueError(f"Motorola S-Record line {lineno}: invalid record prefix {line[:4]!r}")
        stype = line[1]
        hex_body = line[2:]
        if (len(hex_body) & 1) != 0 or not re.fullmatch(r"[0-9A-Fa-f]+", hex_body):
            raise ValueError(f"Motorola S-Record line {lineno}: invalid hexadecimal payload")

        rec = bytes.fromhex(hex_body)
        byte_count = rec[0]
        if len(rec) != byte_count + 1:
            raise ValueError(
                f"Motorola S-Record line {lineno}: byte count mismatch (declared {byte_count}, got {len(rec) - 1})"
            )
        addr_len = addr_lens[stype]
        if byte_count < addr_len + 1:
            raise ValueError(f"Motorola S-Record line {lineno}: byte count too small for S{stype}")

        checksum_acc = sum(rec) & 0xFF
        if checksum_acc != 0xFF:
            raise ValueError(
                f"Motorola S-Record line {lineno}: checksum mismatch (sum & 0xFF = 0x{checksum_acc:02X}, expected 0xFF)"
            )

        addr = int.from_bytes(rec[1 : 1 + addr_len], "big")
        data = rec[1 + addr_len : -1]

        if stype == "0":
            header_text = data.decode("latin-1", errors="replace")
        elif stype in ("1", "2", "3"):
            data_records += 1
            for idx, b in enumerate(data):
                byte_map[addr + idx] = b
        elif stype in ("5", "6"):
            if len(data) != 0:
                raise ValueError(f"Motorola S-Record line {lineno}: S{stype} count record must have no data bytes")
            if addr != data_records:
                raise ValueError(
                    f"Motorola S-Record line {lineno}: S{stype} record count mismatch "
                    f"(expected {data_records}, got {addr})"
                )
        elif stype in ("7", "8", "9"):
            if len(data) != 0:
                raise ValueError(f"Motorola S-Record line {lineno}: S{stype} terminator must have no data bytes")
            entry_point = addr
            seen_term = True

    if not seen_term:
        raise ValueError("Motorola S-Record missing mandatory terminator (S7/S8/S9)")
    if data_records == 0 or not byte_map:
        raise ValueError("Motorola S-Record contains no data records")

    base_addr, payload, segments = _coalesce_byte_map(byte_map)
    return RawFlashImage(
        container="MOTOROLA_SREC",
        base_address=base_addr,
        entry_point=entry_point,
        payload=payload,
        segments=segments,
        record_count=data_records,
        header_text=header_text,
        payload_sha256=_sha256_bytes(payload),
    )


def _srec_line(stype: str, addr_len: int, addr: int, data: bytes) -> str:
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = addr_len + len(data) + 1
    body = bytes([byte_count]) + addr_bytes + data
    chk = (~sum(body)) & 0xFF
    return f"S{stype}" + (body + bytes([chk])).hex().upper()


def encode_motorola_srec(
    base_addr: int,
    payload: bytes,
    start_addr: Optional[int] = None,
    header: str = "JANUS-AOT",
    *,
    record_len: int = 16,
) -> bytes:
    """Encode raw bytes into canonical Motorola S-Record (S0, S1/S2/S3, S5/S6, S9/S8/S7)."""
    if base_addr < 0:
        raise ValueError("base_addr must be non-negative")
    if not (1 <= record_len <= 240):
        raise ValueError("record_len must be in 1..240")

    end_addr = base_addr + max(0, len(payload) - 1)
    if end_addr <= 0xFFFF and (start_addr is None or start_addr <= 0xFFFF):
        dtype, ttype, addr_len = "1", "9", 2
    elif end_addr <= 0xFFFFFF and (start_addr is None or start_addr <= 0xFFFFFF):
        dtype, ttype, addr_len = "2", "8", 3
    else:
        dtype, ttype, addr_len = "3", "7", 4

    lines: List[str] = [_srec_line("0", 2, 0, header.encode("ascii", errors="replace"))]
    data_records = 0
    for off in range(0, len(payload), record_len):
        chunk = payload[off : off + record_len]
        lines.append(_srec_line(dtype, addr_len, base_addr + off, chunk))
        data_records += 1

    if data_records <= 0xFFFF:
        lines.append(_srec_line("5", 2, data_records, b""))
    else:
        lines.append(_srec_line("6", 3, data_records, b""))

    eff_start = base_addr if start_addr is None else start_addr
    lines.append(_srec_line(ttype, addr_len, eff_start, b""))
    return ("\n".join(lines) + "\n").encode("ascii")


def _detect_flash_container(raw: bytes) -> str:
    """Classify input buffer as INTEL_HEX, MOTOROLA_SREC, or RAW_BIN."""
    stripped = raw.lstrip(b" \t\r\n")
    if not stripped:
        return "RAW_BIN"
    first_line = stripped.splitlines()[0].strip()
    if first_line.startswith(b":") and len(first_line) >= 11:
        # Check ASCII printable line starting with `:` and hex characters
        if all(b in b"0123456789ABCDEFabcdef" for b in first_line[1:]):
            return "INTEL_HEX"
    if (
        len(first_line) >= 10
        and first_line[0:1] == b"S"
        and first_line[1:2] in b"012356789"
        and all(b in b"0123456789ABCDEFabcdef" for b in first_line[2:])
    ):
        return "MOTOROLA_SREC"
    return "RAW_BIN"


def _is_blank_eprom(payload: bytes) -> Tuple[bool, str]:
    """Detect empty or unprogrammed (all-0xFF / all-0x00) EPROM images."""
    if not payload:
        return True, "empty_image"
    unique = set(payload)
    if unique == {0xFF}:
        return True, "all_0xff_erased_flash"
    if unique == {0x00}:
        return True, "all_0x00_zeroed_image"
    if len(payload) >= 16:
        ff_ratio = payload.count(0xFF) / len(payload)
        z_ratio = payload.count(0x00) / len(payload)
        if ff_ratio >= 0.99 or z_ratio >= 0.99:
            return True, "uniform_blank_fill"
    return False, ""


def _u16_le(b: bytes, off: int) -> int:
    return b[off] | (b[off + 1] << 8)


def _u16_be(b: bytes, off: int) -> int:
    return (b[off] << 8) | b[off + 1]


def _u32_le(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def _u32_be(b: bytes, off: int) -> int:
    return struct.unpack_from(">I", b, off)[0]


def _score_bare_metal_isas(
    payload: bytes,
    *,
    container: str,
    known_base: Optional[int],
    known_entry: Optional[int],
) -> Tuple[Dict[str, float], Dict[str, List[str]], Dict[str, Tuple[int, int]]]:
    """Deterministic explainable scoring across 10 bare-metal MCU/microcomputer ISAs.

    Returns (scores_by_arch, evidence_by_arch, inferred_base_entry_by_arch).
    """
    n = len(payload)
    scores: Dict[str, float] = {k: 0.0 for k in _ARCH_ENDIANNESS}
    ev: Dict[str, List[str]] = {k: [] for k in _ARCH_ENDIANNESS}
    base_entry: Dict[str, Tuple[int, int]] = {}

    def _add(arch: str, pts: float, note: str) -> None:
        scores[arch] = round(min(1.0, max(0.0, scores[arch] + pts)), 4)
        ev[arch].append(note)

    # ------------------------------------------------------------------
    # 1. ARM Cortex-M (`arm32` Thumb / Thumb-2)
    # ------------------------------------------------------------------
    arm_base = known_base if known_base is not None else 0x08000000
    arm_entry = known_entry if known_entry is not None else arm_base
    if n >= 16:
        sp = _u32_le(payload, 0)
        reset = _u32_le(payload, 4)
        nmi = _u32_le(payload, 8)
        hf = _u32_le(payload, 12)
        sp_ok = ((0x20000000 <= sp <= 0x20080000) or (0x10000000 <= sp <= 0x10040000)) and ((sp & 3) == 0)
        rst_va = reset & ~1
        rst_ok = (reset & 1) == 1 and (0x00000008 <= rst_va <= 0x08200000)
        if sp_ok:
            _add("arm32", 0.44, f"Cortex-M initial SP in SRAM (0x{sp:08X}, 4-byte aligned)")
        if rst_ok:
            _add("arm32", 0.30, f"Cortex-M odd Thumb Reset_Handler (0x{reset:08X})")
            if known_base is None:
                arm_base = 0x08000000 if rst_va >= 0x08000000 else 0x00000000
            if known_entry is None:
                arm_entry = rst_va
            if arm_base <= rst_va < arm_base + n:
                _add("arm32", 0.10, f"Reset_Handler 0x{rst_va:08X} lies within image window")
        if sp_ok and rst_ok and (nmi & 1) == 1 and (hf & 1) == 1:
            if (0x00000008 <= (nmi & ~1) <= 0x08200000) and (0x00000008 <= (hf & ~1) <= 0x08200000):
                _add("arm32", 0.14, f"NMI (0x{nmi:08X}) and HardFault (0x{hf:08X}) Thumb vectors valid")
        # Scan Thumb 16-bit opcodes
        thumb_hits = 0
        for off in range(16 if sp_ok else 0, n - 1, 2):
            hw = _u16_le(payload, off)
            if hw == 0x4770 or (hw & 0xFF00) == 0xB500 or (hw & 0xFF00) == 0xBD00:
                thumb_hits += 1
        if thumb_hits >= 2:
            _add("arm32", min(0.18, 0.06 * thumb_hits), f"{thumb_hits} Thumb prologue/return opcodes (PUSH/POP/BX LR)")
    base_entry["arm32"] = (arm_base, arm_entry)

    # ------------------------------------------------------------------
    # 2. Motorola 68k (`m68k`, big-endian)
    # ------------------------------------------------------------------
    m68k_base = known_base if known_base is not None else 0x00000000
    m68k_entry = known_entry if known_entry is not None else m68k_base
    if n >= 8:
        ssp = _u32_be(payload, 0)
        pc0 = _u32_be(payload, 4)
        ssp_ok = (ssp & 1) == 0 and (0x00000400 <= ssp <= 0x02000000 or 0xFFFF0000 <= ssp <= 0xFFFFFFFE)
        pc0_ok = (pc0 & 1) == 0 and (m68k_base + 8 <= pc0 < m68k_base + n)
        if ssp_ok and pc0_ok:
            _add("m68k", 0.44, f"68k big-endian vector table (SSP=0x{ssp:08X}, PC=0x{pc0:08X})")
            if known_entry is None:
                m68k_entry = pc0
    rts_68k = 0
    link_unlk_68k = 0
    movem_lea_dbra_68k = 0
    move_68k = 0
    for off in range(0, n - 1, 2):
        w = _u16_be(payload, off)
        if w in (0x4E75, 0x4E73):
            rts_68k += 1
        elif (w & 0xFFF8) in (0x4E50, 0x4E58):
            link_unlk_68k += 1
        elif w in (0x48E7, 0x4CDF, 0x41FA, 0x41E8) or (w & 0xFFF8) == 0x51C8 or (w & 0xF100) == 0x7000:
            movem_lea_dbra_68k += 1
        elif w in (0x10BC, 0x117C, 0x10FC, 0x13FC) or (0x2000 <= w <= 0x3FFF and w != 0xFFFF):
            move_68k += 1
    if rts_68k > 0:
        _add("m68k", min(0.24, 0.14 + 0.05 * (rts_68k - 1)), f"{rts_68k} 68k RTS/RTE (0x4E75/0x4E73) opcodes")
    if link_unlk_68k > 0:
        _add("m68k", min(0.20, 0.10 * link_unlk_68k), f"{link_unlk_68k} 68k LINK/UNLK frame opcodes")
    if movem_lea_dbra_68k >= 2:
        _add("m68k", min(0.24, 0.06 * movem_lea_dbra_68k), f"{movem_lea_dbra_68k} 68k MOVEM/LEA/DBRA/MOVEQ opcodes")
    if move_68k >= 4 and (rts_68k > 0 or movem_lea_dbra_68k > 0):
        _add("m68k", 0.12, f"{move_68k} 68k MOVE opcodes")
    base_entry["m68k"] = (m68k_base, m68k_entry)

    # ------------------------------------------------------------------
    # 3. Atmel / Microchip AVR (`avr`, 16-bit LE)
    # ------------------------------------------------------------------
    avr_base = known_base if known_base is not None else 0x0000
    avr_entry = known_entry if known_entry is not None else avr_base
    if n >= 4:
        w0 = _u16_le(payload, 0)
        rjmp_ok = (w0 & 0xF000) == 0xC000
        jmp_ok = (w0 & 0xFE0E) == 0x940C and n >= 4
        if rjmp_ok:
            rel12 = w0 & 0x0FFF
            if rel12 & 0x800:
                rel12 -= 0x1000
            tgt_off = 2 + rel12 * 2
            if 0 <= tgt_off < n:
                _add("avr", 0.36, f"AVR reset vector RJMP at offset 0 -> +0x{tgt_off:X}")
                # Check if additional interrupt vectors follow
                extra_vec = 0
                for vo in range(2, min(tgt_off, 16), 2):
                    vw = _u16_le(payload, vo)
                    if (vw & 0xF000) == 0xC000:
                        extra_vec += 1
                if extra_vec > 0:
                    _add("avr", min(0.12, 0.04 * extra_vec), f"{extra_vec} additional AVR RJMP interrupt vectors")
        elif jmp_ok:
            w1 = _u16_le(payload, 2)
            tgt_byte = w1 * 2
            if 0 <= tgt_byte < n:
                _add("avr", 0.36, f"AVR reset vector JMP at offset 0 -> +0x{tgt_byte:X}")

        avr_ret = 0
        avr_ldi = 0
        avr_io = 0
        avr_sts_lds = 0
        for off in range(0, n - 1, 2):
            w = _u16_le(payload, off)
            if w in (0x9508, 0x9518):
                avr_ret += 1
            elif (w & 0xF000) == 0xE000:
                avr_ldi += 1
            elif (w & 0xF000) == 0xB000:
                avr_io += 1
            elif (w & 0xFE0F) in (0x9000, 0x9200):
                avr_sts_lds += 1
        if avr_ret > 0:
            _add("avr", min(0.24, 0.16 + 0.04 * (avr_ret - 1)), f"{avr_ret} AVR RET/RETI (0x9508/0x9518) opcodes")
        if avr_ldi >= 2:
            _add("avr", min(0.22, 0.04 * avr_ldi), f"{avr_ldi} AVR LDI (0xExxx) opcodes")
        if avr_io + avr_sts_lds >= 2 and (avr_ret > 0 or avr_ldi >= 2 or rjmp_ok or jmp_ok):
            _add("avr", min(0.16, 0.03 * (avr_io + avr_sts_lds)), f"{avr_io} IN/OUT + {avr_sts_lds} LDS/STS opcodes")
    base_entry["avr"] = (avr_base, avr_entry)

    # ------------------------------------------------------------------
    # 4. MOS 6502 (`mos6502`, 8-bit LE, top-of-ROM vectors $FFFA..$FFFF)
    # ------------------------------------------------------------------
    inferred_6502_base = known_base if known_base is not None else ((0x10000 - n) & 0xFFFF if n <= 0x10000 else 0x8000)
    m6502_entry = known_entry if known_entry is not None else inferred_6502_base
    has_msp_wdt = b"\xb2\x40\x80\x5a" in payload
    if n >= 16 and n <= 0x10000:
        nmi_v = _u16_le(payload, n - 6)
        rst_v = _u16_le(payload, n - 4)
        irq_v = _u16_le(payload, n - 2)
        rom_hi = inferred_6502_base + n
        if (
            inferred_6502_base <= rst_v < rom_hi
            and rst_v not in (0x0000, 0xFFFF)
            and not has_msp_wdt
        ):
            _add("mos6502", 0.36, f"6502 reset vector $FFFC=0x{rst_v:04X} inside ROM [0x{inferred_6502_base:04X}..0x{rom_hi - 1:04X}]")
            if known_entry is None:
                m6502_entry = rst_v
            if inferred_6502_base <= nmi_v < rom_hi and inferred_6502_base <= irq_v < rom_hi:
                _add("mos6502", 0.16, f"6502 NMI=0x{nmi_v:04X} and IRQ=0x{irq_v:04X} vectors valid")
            # Inspect entry prologue bytes at reset vector
            ep_off = rst_v - inferred_6502_base
            head = payload[ep_off : min(n, ep_off + 12)]
            prologue_hits = sum(1 for b in head if b in (0x78, 0xD8, 0xA2, 0x9A, 0xA9, 0x8D, 0x20, 0x4C))
            if prologue_hits >= 2:
                _add("mos6502", min(0.24, 0.06 * prologue_hits), f"6502 reset prologue opcodes at 0x{rst_v:04X} (SEI/CLD/LDA/STA/JSR)")
    # Global 6502 opcode markers (only strongly weighted if not obviously 16/32-bit ISA)
    op_rts_6502 = payload.count(0x60)
    op_lda_6502 = payload.count(0xA9)
    op_sta_6502 = payload.count(0x8D)
    op_sei_6502 = payload.count(0x78)
    if (op_rts_6502 >= 1 and op_lda_6502 >= 2 and op_sta_6502 >= 2) and not has_msp_wdt:
        _add("mos6502", 0.22, f"6502 opcode cluster (LDA#={op_lda_6502}, STA={op_sta_6502}, RTS={op_rts_6502}, SEI={op_sei_6502})")
    base_entry["mos6502"] = (inferred_6502_base, m6502_entry)

    # ------------------------------------------------------------------
    # 5. Zilog Z80 (`z80`, 8-bit LE)
    # ------------------------------------------------------------------
    z80_base = known_base if known_base is not None else 0x0000
    z80_entry = known_entry if known_entry is not None else z80_base
    if n >= 8:
        b0 = payload[0]
        if b0 == 0xC3 and n >= 3:
            tgt = _u16_le(payload, 1)
            if z80_base <= tgt < z80_base + n:
                _add("z80", 0.36, f"Z80 reset JP 0x{tgt:04X} at offset 0")
        elif b0 == 0xF3:  # DI
            _add("z80", 0.24, "Z80 reset DI (0xF3) at offset 0")
            if payload[1] == 0x31:  # LD SP, nn
                _add("z80", 0.16, "Z80 DI; LD SP, nn (0xF3 0x31) startup sequence")
            elif payload[1] == 0xC3 and n >= 4:
                tgt = _u16_le(payload, 2)
                if z80_base <= tgt < z80_base + n:
                    _add("z80", 0.16, f"Z80 DI; JP 0x{tgt:04X} startup sequence")
        elif b0 == 0x31 and n >= 3:
            _add("z80", 0.20, "Z80 LD SP, nn (0x31) at offset 0")

        z80_ret = payload.count(0xC9)
        z80_ed_ops = sum(
            payload.count(seq)
            for seq in (b"\xed\x4d", b"\xed\xb0", b"\xed\xb3", b"\xed\x56", b"\xed\x5e")
        )
        z80_io = payload.count(0xD3) + payload.count(0xDB)
        z80_ld_hl = payload.count(0x21)
        z80_call = payload.count(0xCD)
        if z80_ret >= 1 and (b0 in (0xC3, 0xF3, 0x31) or z80_ed_ops > 0):
            _add("z80", min(0.20, 0.12 + 0.04 * (z80_ret - 1)), f"{z80_ret} Z80 RET (0xC9) opcodes")
        if z80_ed_ops >= 1:
            _add("z80", min(0.26, 0.14 * z80_ed_ops), f"{z80_ed_ops} Z80 ED-prefix instructions (RETI/LDIR/OTIR/IM)")
        if z80_io >= 1 and (z80_ld_hl >= 1 or z80_call >= 1) and z80_ret >= 1:
            _add("z80", 0.14, f"Z80 I/O + control cluster (OUT/IN={z80_io}, LD HL={z80_ld_hl}, CALL={z80_call})")
    base_entry["z80"] = (z80_base, z80_entry)

    # ------------------------------------------------------------------
    # 6. Intel 8051 / MCS-51 (`mcs51`, 8-bit big-endian 16-bit addr)
    # ------------------------------------------------------------------
    mcs_base = known_base if known_base is not None else 0x0000
    mcs_entry = known_entry if known_entry is not None else mcs_base
    if n >= 8:
        b0 = payload[0]
        if b0 == 0x02 and n >= 3:
            tgt = _u16_be(payload, 1)
            if mcs_base <= tgt < mcs_base + n:
                _add("mcs51", 0.40, f"8051 reset LJMP 0x{tgt:04X} at 0x0000")
        elif (b0 & 0x1F) == 0x01 and n >= 2:
            tgt = ((b0 & 0xE0) << 3) | payload[1]
            if mcs_base <= tgt < mcs_base + n:
                _add("mcs51", 0.34, f"8051 reset AJMP 0x{tgt:04X} at 0x0000")
        # Check classic 8051 ISR slots (0x03, 0x0B, 0x13, 0x1B, 0x23)
        isr_hits = sum(1 for s in (0x03, 0x0B, 0x13, 0x1B, 0x23) if s < n and payload[s] in (0x02, 0x32))
        if isr_hits >= 2:
            _add("mcs51", min(0.18, 0.06 * isr_hits), f"{isr_hits} 8051 interrupt vector slots (LJMP/RETI at 0x03/0x0B/...)")
        mcs_ret = payload.count(0x22)
        mcs_reti = payload.count(0x32)
        mcs_mov_a = payload.count(0x74)
        mcs_dptr = payload.count(0x90)
        mcs_movx = payload.count(0xF0) + payload.count(0xE0)
        if (mcs_ret + mcs_reti) >= 1 and (b0 == 0x02 or (b0 & 0x1F) == 0x01 or mcs_dptr >= 1):
            _add("mcs51", 0.16, f"8051 RET/RETI ({mcs_ret}/{mcs_reti})")
        if mcs_mov_a >= 2 and mcs_dptr >= 1:
            _add("mcs51", 0.20, f"8051 MOV A,# ({mcs_mov_a}) + MOV DPTR,# ({mcs_dptr}) + MOVX ({mcs_movx})")
    base_entry["mcs51"] = (mcs_base, mcs_entry)

    # ------------------------------------------------------------------
    # 7. Microchip PIC18 (`pic18`, 16-bit LE)
    # ------------------------------------------------------------------
    pic_base = known_base if known_base is not None else 0x0000
    pic_entry = known_entry if known_entry is not None else pic_base
    if n >= 8:
        w0 = _u16_le(payload, 0)
        w1 = _u16_le(payload, 2)
        pic_goto_ok = (w0 & 0xFF00) == 0xEF00 and (w1 & 0xF000) == 0xF000
        pic_bra_ok = (w0 & 0xF800) == 0xD000
        if pic_goto_ok:
            tgt_word = (w0 & 0x00FF) | ((w1 & 0x0FFF) << 8)
            tgt_byte = tgt_word * 2
            if 0 <= tgt_byte < n:
                _add("pic18", 0.42, f"PIC18 reset GOTO (0x{w0:04X} 0x{w1:04X}) -> +0x{tgt_byte:X}")
        elif pic_bra_ok:
            rel11 = w0 & 0x07FF
            if rel11 & 0x400:
                rel11 -= 0x800
            tgt_byte = 2 + rel11 * 2
            if 0 <= tgt_byte < n:
                _add("pic18", 0.30, f"PIC18 reset BRA -> +0x{tgt_byte:X}")

        pic_ret = 0
        pic_movlw = 0
        pic_movwf = 0
        pic_lfsr = 0
        for off in range(0, n - 1, 2):
            w = _u16_le(payload, off)
            if w in (0x0012, 0x0013, 0x0010, 0x0011):
                pic_ret += 1
            elif (w & 0xFF00) == 0x0E00:
                pic_movlw += 1
            elif (w & 0xFE00) == 0x6E00:
                pic_movwf += 1
            elif (w & 0xFFC0) == 0xEE00 and off + 2 < n - 1 and (_u16_le(payload, off + 2) & 0xFF00) == 0xF000:
                pic_lfsr += 1
        if pic_ret >= 1:
            _add("pic18", min(0.24, 0.16 + 0.04 * (pic_ret - 1)), f"{pic_ret} PIC18 RETURN/RETFIE (0x0012/0x0010) opcodes")
        if pic_movlw >= 2 and pic_movwf >= 2:
            _add("pic18", 0.24, f"PIC18 MOVLW ({pic_movlw}) + MOVWF ({pic_movwf}) opcodes")
        if pic_lfsr >= 1:
            _add("pic18", min(0.14, 0.07 * pic_lfsr), f"{pic_lfsr} PIC18 LFSR 32-bit load sequences")
    base_entry["pic18"] = (pic_base, pic_entry)

    # ------------------------------------------------------------------
    # 8. TI MSP430 (`msp430`, 16-bit LE, reset vector at top 2 bytes)
    # ------------------------------------------------------------------
    inferred_msp_base = known_base if known_base is not None else ((0x10000 - n) & 0xFFFF if n <= 0x10000 else 0xC000)
    msp_entry = known_entry if known_entry is not None else inferred_msp_base
    if n >= 8:
        rst_msp = _u16_le(payload, n - 2)
        if (
            (rst_msp & 1) == 0
            and inferred_msp_base <= rst_msp < inferred_msp_base + n
            and rst_msp not in (0x0000, 0xFFFE)
        ):
            _add("msp430", 0.30, f"MSP430 even reset vector 0x{rst_msp:04X} at top of flash")
            if known_entry is None:
                msp_entry = rst_msp
        if has_msp_wdt:
            _add("msp430", 0.42, "MSP430 watchdog stop signature MOV #0x5A80, &WDTCTL (0x40B2 0x5A80)")
        msp_ret = 0
        msp_mov_imm = 0
        for off in range(0, n - 1, 2):
            w = _u16_le(payload, off)
            if w in (0x4130, 0x1300):
                msp_ret += 1
            elif (w & 0xFFF0) == 0x4030 or w == 0x40B2:
                msp_mov_imm += 1
        if msp_ret >= 1:
            _add("msp430", min(0.22, 0.14 + 0.04 * (msp_ret - 1)), f"{msp_ret} MSP430 RET/RETI (0x4130/0x1300) opcodes")
        if msp_mov_imm >= 2:
            _add("msp430", min(0.16, 0.04 * msp_mov_imm), f"{msp_mov_imm} MSP430 MOV #imm opcodes")
    base_entry["msp430"] = (inferred_msp_base, msp_entry)

    # ------------------------------------------------------------------
    # 9. RISC-V (`riscv64` / RV32/RV64, 32-bit LE)
    # ------------------------------------------------------------------
    rv_base = known_base if known_base is not None else 0x80000000
    rv_entry = known_entry if known_entry is not None else rv_base
    if n >= 16 and scores["arm32"] < 0.50:
        valid_rv_ops = {0x17, 0x37, 0x6F, 0x67, 0x13, 0x33, 0x03, 0x23, 0x63, 0x73, 0x1B, 0x3B}
        total_w = 0
        rv_valid_w = 0
        rv_ret = 0
        rv_auipc_lui = 0
        rv_jal = 0
        for off in range(0, n - 3, 4):
            w = _u32_le(payload, off)
            if w in (0x00000000, 0xFFFFFFFF):
                continue
            total_w += 1
            op7 = w & 0x7F
            if (w & 0x3) == 0x3 and op7 in valid_rv_ops:
                rv_valid_w += 1
            if w == 0x00008067:
                rv_ret += 1
            elif op7 in (0x17, 0x37):
                rv_auipc_lui += 1
            elif op7 == 0x6F:
                rv_jal += 1
        if total_w >= 4:
            ratio = rv_valid_w / total_w
            if ratio >= 0.75:
                _add("riscv64", 0.44, f"{rv_valid_w}/{total_w} ({ratio:.0%}) 32-bit words match RISC-V opcodes")
        if rv_ret >= 1:
            _add("riscv64", min(0.28, 0.20 + 0.04 * (rv_ret - 1)), f"{rv_ret} RISC-V RET (0x00008067) instructions")
        if rv_auipc_lui >= 2:
            _add("riscv64", min(0.18, 0.06 * rv_auipc_lui), f"{rv_auipc_lui} RISC-V AUIPC/LUI instructions")
        if rv_jal >= 1 and rv_valid_w >= 4:
            _add("riscv64", 0.10, f"{rv_jal} RISC-V JAL instructions")
    base_entry["riscv64"] = (rv_base, rv_entry)

    # ------------------------------------------------------------------
    # 10. x86 16/32-bit (`x86_32`, LE)
    # ------------------------------------------------------------------
    x86_base = known_base if known_base is not None else 0x000C0000
    x86_entry = known_entry if known_entry is not None else x86_base
    if n >= 8:
        if payload[0] == 0x55 and payload[1] == 0xAA:
            _add("x86_32", 0.50, "x86 BIOS Option ROM signature 0x55 0xAA at offset 0")
            if n >= 4 and payload[3] in (0xE9, 0xEB):
                _add("x86_32", 0.22, f"x86 Option ROM entry JMP (0x{payload[3]:02X}) at offset 3")
                if known_entry is None:
                    x86_entry = x86_base + 3
        pro_cnt = payload.count(b"\x55\x89\xe5") + payload.count(b"\x55\x8b\xec")
        epi_cnt = payload.count(b"\x5d\xc3") + payload.count(b"\xc9\xc3")
        if pro_cnt >= 1:
            _add("x86_32", min(0.42, 0.28 + 0.07 * (pro_cnt - 1)), f"{pro_cnt} x86 stack-frame prologues (push ebp; mov ebp, esp)")
            if known_base is None and not (payload[0] == 0x55 and payload[1] == 0xAA):
                x86_base = 0x00010000
                if known_entry is None:
                    x86_entry = x86_base
        if epi_cnt >= 1:
            _add("x86_32", min(0.28, 0.20 + 0.04 * (epi_cnt - 1)), f"{epi_cnt} x86 epilogues (pop ebp/leave; ret)")
        if (pro_cnt >= 1 or (payload[0] == 0x55 and payload[1] == 0xAA)):
            x86_misc = payload.count(0xC3) + payload.count(0xE8) + payload.count(0xB8)
            if x86_misc >= 2:
                _add("x86_32", min(0.18, 0.04 * x86_misc), f"x86 RET/CALL/MOV EAX cluster ({x86_misc})")
    base_entry["x86_32"] = (x86_base, x86_entry)

    return scores, ev, base_entry


def discover_raw_flash(
    raw: bytes,
    *,
    hint_arch: Optional[str] = None,
    hint_base: Optional[int] = None,
) -> RawFlashDiscovery:
    """Auto-discover container, CPU ISA, endianness, load base, and entry point from raw flash."""
    container = _detect_flash_container(raw)
    if container == "INTEL_HEX":
        flash_img = parse_intel_hex(raw)
        known_base: Optional[int] = hint_base if hint_base is not None else flash_img.base_address
        known_entry: Optional[int] = flash_img.entry_point
    elif container == "MOTOROLA_SREC":
        flash_img = parse_motorola_srec(raw)
        known_base = hint_base if hint_base is not None else flash_img.base_address
        known_entry = flash_img.entry_point
    else:
        base_val = hint_base if hint_base is not None else 0
        flash_img = RawFlashImage(
            container="RAW_BIN",
            base_address=base_val,
            entry_point=None,
            payload=bytes(raw),
            segments=[(base_val, len(raw))] if raw else [],
            record_count=0,
            header_text="",
            payload_sha256=_sha256_bytes(raw),
        )
        known_base = hint_base
        known_entry = None

    warnings: List[str] = []
    if container == "RAW_BIN":
        warnings.append(
            "Headerless raw EPROM binary: architecture, load base, and entry point are "
            "heuristic; pass hint_arch/hint_base to override on small or ambiguous dumps."
        )

    is_blank, blank_reason = _is_blank_eprom(flash_img.payload)
    if is_blank:
        warnings.append("blank_eprom")
        warnings.append(f"Rejected blank or unprogrammed EPROM image ({blank_reason}).")
        return RawFlashDiscovery(
            container=container,
            detected_arch="unknown",
            endianness="unknown",
            base_address=flash_img.base_address,
            entry_point=flash_img.entry_point if flash_img.entry_point is not None else flash_img.base_address,
            confidence=0.0,
            candidate_scores={k: 0.0 for k in _ARCH_ENDIANNESS},
            evidence=[f"Blank EPROM detected: {blank_reason}"],
            image_size=len(flash_img.payload),
            payload_sha256=flash_img.payload_sha256,
            warnings=warnings,
        )

    scores, ev_map, base_entry_map = _score_bare_metal_isas(
        flash_img.payload,
        container=container,
        known_base=known_base,
        known_entry=known_entry,
    )

    if hint_arch is not None:
        norm = _ARCH_ALIASES.get(hint_arch.strip().lower())
        if norm is None:
            raise ValueError(f"Unknown hint_arch {hint_arch!r}; known: {sorted(set(_ARCH_ALIASES.values()))}")
        best_arch = norm
        confidence = max(0.85, scores.get(best_arch, 0.0))
        evidence = [f"User hint_arch={hint_arch!r} -> {best_arch!r}"] + list(ev_map.get(best_arch, []))
    else:
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        best_arch, best_score = ranked[0]
        second_score = ranked[1][1] if len(ranked) > 1 else 0.0
        if best_score < 0.25:
            warnings.append("low_confidence_discovery")
            best_arch = "unknown"
            confidence = round(best_score, 4)
            evidence = ["No bare-metal ISA exceeded minimum heuristic score threshold (0.25)."]
        else:
            margin_bonus = min(0.08, max(0.0, (best_score - second_score) * 0.25))
            confidence = round(min(1.0, best_score + margin_bonus), 4)
            evidence = list(ev_map[best_arch])
            if best_score - second_score < 0.10:
                warnings.append(
                    f"Close runner-up ISA {ranked[1][0]!r} (score={second_score:.2f} vs {best_score:.2f})."
                )

    if best_arch == "unknown":
        eff_base = known_base if known_base is not None else 0
        eff_entry = known_entry if known_entry is not None else eff_base
        endianness = "unknown"
    else:
        inferred_base, inferred_entry = base_entry_map[best_arch]
        eff_base = known_base if known_base is not None else inferred_base
        eff_entry = known_entry if known_entry is not None else inferred_entry
        endianness = _ARCH_ENDIANNESS[best_arch]

    return RawFlashDiscovery(
        container=container,
        detected_arch=best_arch,
        endianness=endianness,
        base_address=eff_base,
        entry_point=eff_entry,
        confidence=confidence,
        candidate_scores=scores,
        evidence=evidence,
        image_size=len(flash_img.payload),
        payload_sha256=flash_img.payload_sha256,
        warnings=warnings,
    )


def load_raw_flash_driver(
    raw: bytes,
    *,
    source_name: str = "raw_flash.bin",
    hint_arch: Optional[str] = None,
    hint_base: Optional[int] = None,
) -> LoadedDriver:
    """Load Intel HEX, Motorola S-Record, or headerless EPROM `.bin` into a `LoadedDriver`."""
    disc = discover_raw_flash(raw, hint_arch=hint_arch, hint_base=hint_base)
    if disc.detected_arch == "unknown":
        raise ValueError(
            f"Raw flash auto-discovery failed closed for {source_name!r}: "
            f"warnings={disc.warnings}, confidence={disc.confidence}"
        )

    if disc.container == "INTEL_HEX":
        payload = parse_intel_hex(raw).payload
    elif disc.container == "MOTOROLA_SREC":
        payload = parse_motorola_srec(raw).payload
    else:
        payload = bytes(raw)

    stem = Path(source_name).stem or "raw_flash"
    sec = SectionInfo(
        name=".flash",
        vaddr=disc.base_address,
        vsize=len(payload),
        raw_size=len(payload),
        characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    )
    return LoadedDriver(
        name=_sanitize_ident(stem, "raw_flash"),
        source_path=source_name,
        sha256=_sha256_bytes(raw),
        raw_size=len(raw),
        fmt=disc.container,
        arch=disc.detected_arch,
        image_base=disc.base_address,
        entry_va=disc.entry_point,
        image=bytearray(payload),
        sections=[sec],
    )


# ============================================================================
# Synthetic Bare-Metal Firmware & Driver Builders for Verification
# ============================================================================

def _build_arp_frame(mac: bytes, sentinel: bytes) -> bytes:
    assert len(mac) == 6 and len(sentinel) == 24
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")
    frame.extend(mac)
    frame.extend(struct.pack(">H", 0x0806))
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))
    frame.extend(mac)
    frame.extend(bytes([10, 0, 2, 15]))
    frame.extend(b"\x00\x00\x00\x00")
    frame.extend(sentinel)
    assert len(frame) == 60
    return bytes(frame)


X86_MMIO_NE2K_BASE = 0xE0000000
X86_IMAGE_BASE = 0x00010000
X86_ARP_FRAME = _build_arp_frame(bytes([0x52, 0x54, 0x00, 0x38, 0x36, 0x24]), b"JANUS-HARDEN-X86-32-OK!!")

ARM64_MMIO_NE2K_BASE = 0x00000000E0000000
ARM64_IMAGE_BASE = 0x0000000140000000
ARM64_ARP_FRAME = _build_arp_frame(bytes([0x52, 0x54, 0x00, 0x64, 0xA6, 0x24]), b"JANUS-HARDEN-ARM64-OK!!!")

M68K_MMIO_NE2K_BASE = 0x00F00000
M68K_SREC_BASE = 0x00010000
M68K_ARP_FRAME = _build_arp_frame(bytes([0x52, 0x54, 0x00, 0x68, 0x00, 0x24]), b"JANUS-SREC-68K-HARDENED!")

AVR_IHEX_BASE = 0x1000
AVR_IHEX_ARP_FRAME = _build_arp_frame(bytes([0x52, 0x54, 0x00, 0x0A, 0x24, 0x16]), b"JANUS-IHEX-AVR-HARDENED!")
APPLE2_SLOT3_MMIO_BASE = 0xC0B0


def _build_x86_32_dp8390_driver(*, infinite_loop: bool = False) -> LoadedDriver:
    """Build a clean-room x86-32 DP8390 MMIO driver (or infinite-loop mutant)."""
    code = bytearray()
    if infinite_loop:
        # push ebp; mov ebp, esp; L: nop; jmp L
        code.extend(b"\x55\x89\xE5\x90\xEB\xFD")
    else:
        frame_va = X86_IMAGE_BASE + 0x180
        # push ebp; mov ebp, esp; push esi; push ecx
        code.extend(b"\x55\x89\xE5\x56\x51")
        # mov edx, X86_MMIO_NE2K_BASE
        code.extend(b"\xBA" + struct.pack("<I", X86_MMIO_NE2K_BASE))
        # mov al, [edx + 7] (probe ISR)
        code.extend(b"\x8A\x42\x07")
        # cmp al, 0xFF; jne +9
        code.extend(b"\x3C\xFF\x75\x09")
        # mov eax, -19; pop ecx; pop esi; pop ebp; ret
        code.extend(b"\xB8" + struct.pack("<i", -19) + b"\x59\x5E\x5D\xC3")

        # Program DP8390 init + DMA registers via mov byte ptr [edx+off], imm8 (C6 42 off imm8)
        for off, val in (
            (0x00, 0x21),
            (0x0E, 0x48),
            (0x01, 0x46),
            (0x02, 0x80),
            (0x03, 0x46),
            (0x07, 0xFF),
            (0x00, 0x22),
            (0x0C, 0x04),
            (0x0D, 0x00),
            (0x08, 0x00),
            (0x09, 0x40),
            (0x0A, 0x3C),
            (0x0B, 0x00),
            (0x00, 0x12),
        ):
            code.extend(bytes([0xC6, 0x42, off, val]))

        # Stream 60-byte ARP frame from frame_va into [edx + 0x0F]
        # mov esi, frame_va
        code.extend(b"\xBE" + struct.pack("<I", frame_va))
        # mov ecx, 60
        code.extend(b"\xB9" + struct.pack("<I", 60))
        loop_pos = len(code)
        # mov al, [esi]; mov [edx + 0x0F], al; inc esi; dec ecx; jnz loop_pos
        code.extend(b"\x8A\x06\x88\x42\x0F\x46\x49")
        rel8 = (loop_pos - (len(code) + 2)) & 0xFF
        code.extend(bytes([0x75, rel8]))

        # Trigger TX: TPSR=0x40, TBCR0=60, TBCR1=0, CR=0x26
        for off, val in ((0x04, 0x40), (0x05, 0x3C), (0x06, 0x00), (0x00, 0x26)):
            code.extend(bytes([0xC6, 0x42, off, val]))
        # mov eax, 60; pop ecx; pop esi; pop ebp; ret
        code.extend(b"\xB8" + struct.pack("<I", 60) + b"\x59\x5E\x5D\xC3")

        assert len(code) <= 0x180
        code.extend(b"\x90" * (0x180 - len(code)))
        code.extend(X86_ARP_FRAME)

    raw = bytes(code)
    return LoadedDriver(
        name="x86_dp8390_loop" if infinite_loop else "x86_dp8390",
        source_path="x86_dp8390.bin",
        sha256=_sha256_bytes(raw),
        raw_size=len(raw),
        fmt="RAW_BIN",
        arch="x86_32",
        image_base=X86_IMAGE_BASE,
        entry_va=X86_IMAGE_BASE,
        image=bytearray(raw),
        sections=[
            SectionInfo(
                name=".text",
                vaddr=X86_IMAGE_BASE,
                vsize=len(raw),
                raw_size=len(raw),
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            )
        ],
    )


def _a64_movz(rd: int, imm16: int, hw: int = 0, sf: int = 1) -> int:
    return (sf << 31) | (0b10 << 29) | (0b100101 << 23) | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def _a64_movk(rd: int, imm16: int, hw: int = 0, sf: int = 1) -> int:
    return (sf << 31) | (0b11 << 29) | (0b100101 << 23) | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def _a64_strb_uimm(rt: int, rn: int, imm12: int) -> int:
    return 0x39000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)


def _a64_ldrb_uimm(rt: int, rn: int, imm12: int) -> int:
    return 0x39400000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)


def _a64_add_imm(rd: int, rn: int, imm12: int, sf: int = 1) -> int:
    return (sf << 31) | 0x11000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)


def _a64_subs_imm(rd: int, rn: int, imm12: int, sf: int = 1) -> int:
    return (sf << 31) | 0x71000000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)


def _a64_b(imm_words: int) -> int:
    return 0x14000000 | (imm_words & 0x03FFFFFF)


def _a64_b_cond(cond: int, imm_words: int) -> int:
    return 0x54000000 | ((imm_words & 0x7FFFF) << 5) | (cond & 0xF)


def _build_arm64_dp8390_driver(*, infinite_loop: bool = False) -> LoadedDriver:
    """Build a clean-room AArch64 DP8390 MMIO driver (or infinite-loop mutant)."""
    words: List[int] = []
    if infinite_loop:
        # L: b L
        words.append(_a64_b(0))
    else:
        frame_va = ARM64_IMAGE_BASE + 0x200
        # x1 = ARM64_MMIO_NE2K_BASE (0xE0000000)
        words.append(_a64_movz(1, 0xE000, hw=1, sf=1))
        # w2 = [x1 + 7] (ISR)
        words.append(_a64_ldrb_uimm(2, 1, 7))
        # subs wzr, w2, #0xFF; b.ne +3 words (skip movn + ret)
        words.append(_a64_subs_imm(31, 2, 0xFF, sf=0))
        words.append(_a64_b_cond(0x1, 3))  # B.NE +3
        # movn x0, #18 (-19); ret
        words.append((1 << 31) | (0b00 << 29) | (0b100101 << 23) | (18 << 5) | 0)
        words.append(0xD65F03C0)  # RET

        for off, val in (
            (0x00, 0x21),
            (0x0E, 0x48),
            (0x01, 0x46),
            (0x02, 0x80),
            (0x03, 0x46),
            (0x07, 0xFF),
            (0x00, 0x22),
            (0x0C, 0x04),
            (0x0D, 0x00),
            (0x08, 0x00),
            (0x09, 0x40),
            (0x0A, 0x3C),
            (0x0B, 0x00),
            (0x00, 0x12),
        ):
            words.append(_a64_movz(2, val, hw=0, sf=0))
            words.append(_a64_strb_uimm(2, 1, off))

        # x3 = frame_va (0x00000001_40000200)
        words.append(_a64_movz(3, frame_va & 0xFFFF, hw=0, sf=1))
        words.append(_a64_movk(3, (frame_va >> 16) & 0xFFFF, hw=1, sf=1))
        words.append(_a64_movk(3, (frame_va >> 32) & 0xFFFF, hw=2, sf=1))
        # x4 = 60
        words.append(_a64_movz(4, 60, hw=0, sf=1))
        loop_idx = len(words)
        # ldrb w2, [x3]; strb w2, [x1, #0x0F]; add x3, x3, #1; subs x4, x4, #1; b.ne loop_idx
        words.append(_a64_ldrb_uimm(2, 3, 0))
        words.append(_a64_strb_uimm(2, 1, 0x0F))
        words.append(_a64_add_imm(3, 3, 1, sf=1))
        words.append(_a64_subs_imm(4, 4, 1, sf=1))
        words.append(_a64_b_cond(0x1, loop_idx - len(words)))  # B.NE loop_idx

        for off, val in ((0x04, 0x40), (0x05, 0x3C), (0x06, 0x00), (0x00, 0x26)):
            words.append(_a64_movz(2, val, hw=0, sf=0))
            words.append(_a64_strb_uimm(2, 1, off))

        words.append(_a64_movz(0, 60, hw=0, sf=1))
        words.append(0xD65F03C0)  # RET

    code = bytearray().join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)
    if not infinite_loop:
        assert len(code) <= 0x200
        code.extend(b"\x1F\x20\x03\xD5" * ((0x200 - len(code)) // 4))  # NOP pad
        code.extend(ARM64_ARP_FRAME)

    raw = bytes(code)
    return LoadedDriver(
        name="arm64_dp8390_loop" if infinite_loop else "arm64_dp8390",
        source_path="arm64_dp8390.bin",
        sha256=_sha256_bytes(raw),
        raw_size=len(raw),
        fmt="RAW_BIN",
        arch="arm64",
        image_base=ARM64_IMAGE_BASE,
        entry_va=ARM64_IMAGE_BASE,
        image=bytearray(raw),
        sections=[
            SectionInfo(
                name=".text",
                vaddr=ARM64_IMAGE_BASE,
                vsize=len(raw),
                raw_size=len(raw),
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            )
        ],
    )


def _build_avr_ihex_dp8390_image(*, infinite_loop: bool = False) -> bytes:
    """Build a raw AVR DP8390 firmware with authentic RJMP reset vector at offset 0."""
    a = AvrAsm(origin=AVR_IHEX_BASE)
    if infinite_loop:
        a.label("spin")
        a.rjmp("spin")
        out = a.finish()
        return out[0] if isinstance(out, tuple) else bytes(out)

    a.rjmp("reset")
    a.rjmp("reset")
    a.rjmp("reset")
    a.label("reset")
    # Probe DP8390 ISR at 0xE007
    a.lds(16, AVR_MMIO_NE2K_BASE + 0x07)
    a.cpi(16, 0xFF)
    a.brne("present")
    a.ldi(24, (-19) & 0xFF).ldi(25, 0xFF)
    a.ret()

    a.label("present")
    for reg_off, val in (
        (0x00, 0x21),
        (0x0E, 0x48),
        (0x01, 0x46),
        (0x02, 0x80),
        (0x03, 0x46),
        (0x07, 0xFF),
        (0x00, 0x22),
        (0x0C, 0x04),
        (0x0D, 0x00),
        (0x08, 0x00),
        (0x09, 0x40),
        (0x0A, 0x3C),
        (0x0B, 0x00),
        (0x00, 0x12),
    ):
        a.ldi(16, val).sts(AVR_MMIO_NE2K_BASE + reg_off, 16)

    for b in AVR_IHEX_ARP_FRAME:
        a.ldi(16, b).sts(AVR_MMIO_NE2K_BASE + 0x0F, 16)

    for reg_off, val in ((0x04, 0x40), (0x05, 0x3C), (0x06, 0x00), (0x00, 0x26)):
        a.ldi(16, val).sts(AVR_MMIO_NE2K_BASE + reg_off, 16)

    a.ldi(24, 60).ldi(25, 0)
    a.ret()
    out = a.finish()
    return out[0] if isinstance(out, tuple) else bytes(out)


def _build_m68k_srec_dp8390_image() -> Tuple[bytes, int]:
    """Build a Motorola 68000 bare-metal ROM with big-endian vector table + DP8390 TX."""
    buf = bytearray()

    def w16(v: int) -> None:
        buf.extend(struct.pack(">H", v & 0xFFFF))

    def w32(v: int) -> None:
        buf.extend(struct.pack(">I", v & 0xFFFFFFFF))

    # Vector table at offset 0: SSP = 0x00020000, Initial PC = M68K_SREC_BASE + 0x10
    w32(0x00020000)
    w32(M68K_SREC_BASE + 0x10)
    w32(0x00000000)
    w32(0x00000000)
    assert len(buf) == 0x10

    entry_va = M68K_SREC_BASE + len(buf)
    # Program DP8390 MMIO registers at (A0)
    for disp, val in (
        (0x00, 0x21),
        (0x0E, 0x48),
        (0x01, 0x46),
        (0x02, 0x80),
        (0x03, 0x46),
        (0x07, 0xFF),
        (0x00, 0x22),
        (0x0C, 0x04),
        (0x0D, 0x00),
        (0x08, 0x00),
        (0x09, 0x40),
        (0x0A, 0x3C),
        (0x0B, 0x00),
        (0x00, 0x12),
    ):
        if disp == 0:
            w16(0x10BC)  # MOVE.B #imm8, (A0)
            w16(val)
        else:
            w16(0x117C)  # MOVE.B #imm8, d16(A0)
            w16(val)
            w16(disp)

    # LEA arp_frame(PC), A1 (patch disp16 after code)
    w16(0x43FA)  # LEA d16(PC), A1
    lea_patch_off = len(buf)
    w16(0x0000)

    # MOVEQ #59, D1 (DBRA iterates 60 times)
    w16(0x723B)
    loop_off = len(buf)
    # MOVE.B (A1)+, 0x0F(A0): 0001 000 101 011 001 = 0x1159, disp=0x000F
    w16(0x1159)
    w16(0x000F)
    # DBRA D1, loop_off: 0x51C9, rel16 relative to disp word
    w16(0x51C9)
    dbra_disp_off = len(buf)
    w16((loop_off - dbra_disp_off) & 0xFFFF)

    # Trigger TX: TPSR=0x40, TBCR0=60, TBCR1=0, CR=0x26
    for disp, val in ((0x04, 0x40), (0x05, 0x3C), (0x06, 0x00), (0x00, 0x26)):
        if disp == 0:
            w16(0x10BC)
            w16(val)
        else:
            w16(0x117C)
            w16(val)
            w16(disp)

    # MOVEQ #60, D0; RTS
    w16(0x703C)
    w16(0x4E75)

    arp_off = len(buf)
    struct.pack_into(">h", buf, lea_patch_off, arp_off - lea_patch_off)
    buf.extend(M68K_ARP_FRAME)
    return bytes(buf), entry_va


def _build_10_bare_metal_eprom_fixtures() -> Dict[str, Tuple[bytes, str, int, int]]:
    """Build 10 authentic synthetic headerless EPROM `.bin` fixtures (one per MCU/micro ISA).

    Returns dict[fixture_name -> (raw_bytes, expected_arch, expected_base, expected_entry)].
    """
    fixtures: Dict[str, Tuple[bytes, str, int, int]] = {}

    # 1. ARM Cortex-M (STM32-style vector table at 0x08000000 + Thumb code)
    cm = bytearray()
    cm.extend(struct.pack("<IIII", 0x20010000, 0x08000011, 0x08000021, 0x08000023))
    # Thumb code at +0x10: PUSH {r4, lr}; MOVS r0, #1; POP {r4, pc}; BX LR
    for hw in (0xB510, 0x2001, 0xBD10, 0x4770, 0xB500, 0x2000, 0x4770, 0x4770, 0xE7FE, 0x4770):
        cm.extend(struct.pack("<H", hw))
    fixtures["cortex_m_eprom"] = (bytes(cm), "arm32", 0x08000000, 0x08000010)

    # 2. Motorola 68k (big-endian SSP/PC vectors + LINK/UNLK/MOVEQ/RTS)
    m68k_raw, m68k_entry = _build_m68k_srec_dp8390_image()
    # Adjust PC vector for base 0x00000000 in headerless ROM
    m68k_bin = bytearray(m68k_raw)
    struct.pack_into(">I", m68k_bin, 4, 0x00000010)
    fixtures["m68k_eprom"] = (bytes(m68k_bin), "m68k", 0x00000000, 0x00000010)

    # 3. Atmel AVR (RJMP reset vector + LDI/STS/RET)
    avr_bin = _build_avr_ihex_dp8390_image()
    fixtures["avr_eprom"] = (avr_bin, "avr", 0x0000, 0x0000)

    # 4. MOS 6502 (256-byte ROM at $FF00..$FFFF with NMI/RESET/IRQ vectors at $FFFA..$FFFF)
    src_6502 = """
        .org $FF00
reset_handler:
        SEI
        CLD
        LDX #$FF
        TXS
        LDA #$21
        STA $C0B0
        LDA #$48
        STA $C0BE
        JSR helper
        RTS
helper:
        LDA #$3C
        STA $C0B5
        RTS
nmi_handler:
        RTI
irq_handler:
        RTI
    """
    code_6502, lbls_6502 = assemble_6502(src_6502, origin=0xFF00)
    rom_6502 = bytearray(b"\xEA" * 256)  # NOP fill
    rom_6502[: len(code_6502)] = code_6502
    struct.pack_into("<HHH", rom_6502, 250, lbls_6502["nmi_handler"], lbls_6502["reset_handler"], lbls_6502["irq_handler"])
    fixtures["mos6502_eprom"] = (bytes(rom_6502), "mos6502", 0xFF00, lbls_6502["reset_handler"])

    # 5. Zilog Z80 (DI; LD SP, 0xFFFF; JP main; LD HL, ...; OUT; LDIR; RET; RETI)
    z80 = bytearray(
        b"\xF3\x31\xFF\xFF\xC3\x10\x00"  # DI; LD SP, 0xFFFF; JP 0x0010
        + b"\x00" * 9
        + b"\x21\x40\x00\x01\x10\x00\x11\x00\x80\xED\xB0\x3E\x22\xD3\x10\xCD\x28\x00\xC9"
        + b"\x00" * 5
        + b"\xDB\x10\xED\x4D\xC9"
    )
    fixtures["z80_eprom"] = (bytes(z80), "z80", 0x0000, 0x0000)

    # 6. Intel 8051 / MCS-51 (LJMP 0x0030 at 0x0000, RETI at ISR vectors, MOV DPTR/A/MOVX/RET)
    m51 = bytearray(b"\x00" * 0x48)
    m51[0x00:0x03] = b"\x02\x00\x30"  # LJMP 0x0030
    for slot in (0x03, 0x0B, 0x13, 0x1B, 0x23):
        m51[slot] = 0x32  # RETI
    m51[0x30:0x42] = b"\x90\xE0\x00\x74\x21\xF0\x74\x48\xF0\x74\x22\xF0\x12\x00\x42\x22\x00\x00"
    m51[0x42:0x45] = b"\x74\x3C\x22"  # MOV A, #0x3C; RET
    fixtures["mcs51_eprom"] = (bytes(m51), "mcs51", 0x0000, 0x0000)

    # 7. Microchip PIC18 (GOTO 0x0010 + LFSR + MOVLW/MOVWF + RETURN)
    pic_words = [
        0xEF08, 0xF000,  # GOTO word 0x0008 (byte 0x0010)
        0x0010, 0x0010,  # RETFIE placeholders
        0x0000, 0x0000, 0x0000, 0x0000,
        0xEE00, 0xF020,  # LFSR 0, 0x020
        0x0E21, 0x6E10,  # MOVLW 0x21; MOVWF 0x10
        0x0E48, 0x6E11,  # MOVLW 0x48; MOVWF 0x11
        0x0E22, 0x6E12,  # MOVLW 0x22; MOVWF 0x12
        0x0E3C, 0x0012,  # MOVLW 0x3C; RETURN
    ]
    pic_bin = b"".join(struct.pack("<H", w) for w in pic_words)
    fixtures["pic18_eprom"] = (pic_bin, "pic18", 0x0000, 0x0000)

    # 8. TI MSP430 (256-byte flash at 0xFF00..0xFFFF: watchdog stop 0x40B2 0x5A80 + MOV + RET + reset vec)
    msp_words = [
        0x4031, 0x0400,  # MOV #0x0400, SP
        0x40B2, 0x5A80, 0x0120,  # MOV #0x5A80, &WDTCTL
        0x403E, 0x0021,  # MOV #0x0021, R14
        0x403F, 0x0048,  # MOV #0x0048, R15
        0x4130,          # RET
        0x1300,          # RETI
    ]
    msp_buf = bytearray(b"\x03\x43" * 128)  # NOP (0x4303) fill
    for idx, w in enumerate(msp_words):
        struct.pack_into("<H", msp_buf, idx * 2, w)
    struct.pack_into("<H", msp_buf, 254, 0xFF00)  # Reset vector -> 0xFF00
    fixtures["msp430_eprom"] = (bytes(msp_buf), "msp430", 0xFF00, 0xFF00)

    # 9. RISC-V (AUIPC + ADDI + LUI + SW + JAL + RET)
    rv_words = [
        0x00000297,  # auipc t0, 0
        0x01028293,  # addi t0, t0, 16
        0xE0000337,  # lui t1, 0xE0000
        0x02100393,  # addi t2, x0, 0x21
        0x00730023,  # sb t2, 0(t1)
        0x008000EF,  # jal ra, +8
        0x00008067,  # ret
        0x03C00513,  # addi a0, x0, 60
        0x00008067,  # ret
    ]
    rv_bin = b"".join(struct.pack("<I", w) for w in rv_words)
    fixtures["riscv_eprom"] = (rv_bin, "riscv64", 0x80000000, 0x80000000)

    # 10. x86 Option ROM (55 AA 02 E9 ... + push ebp; mov ebp, esp; ... pop ebp; ret)
    x86_rom = bytearray(b"\x90" * 64)
    x86_rom[0:6] = b"\x55\xAA\x02\xE9\x0A\x00"  # 55 AA, size=2, jmp +10 -> offset 0x10
    x86_rom[0x10:0x22] = b"\x55\x89\xE5\xB8\x3C\x00\x00\x00\xE8\x03\x00\x00\x00\x5D\xC3\x55\x89\xE5"
    x86_rom[0x22:0x25] = b"\xC9\xC3\xC3"
    fixtures["x86_option_rom"] = (bytes(x86_rom), "x86_32", 0x000C0000, 0x000C0003)

    return fixtures


# ============================================================================
# Unified DP8390 C Harness Helper for Live ARM64 Verification
# ============================================================================

def _dp8390_c_model(mmio_base: int, *, bus_type: str = "janus_bus_t", addr_type: str = "uint32_t") -> str:
    lit_sfx = "ULL" if addr_type == "uint64_t" else "u"
    val_type = addr_type
    return f'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct pass24_dp8390 {{
    int card_present;
    uint8_t regs[16];
    uint8_t sram[0x10000];
    uint16_t dma_addr;
    uint16_t dma_rem;
    uint32_t dma_bytes_written;
    uint8_t tx_frame[256];
    uint16_t tx_len;
    uint32_t tx_count;
}} pass24_dp8390_t;

static {val_type} pass24_mmio_read({bus_type} *bus, {addr_type} addr, int width) {{
    pass24_dp8390_t *nic = (pass24_dp8390_t *)bus->user_ctx;
    if (addr < 0x{mmio_base:X}{lit_sfx} || addr > 0x{mmio_base + 0x0F:X}{lit_sfx}) return 0xFFu;
    if (!nic->card_present) return 0xFFu;
    uint32_t off = (uint32_t)(addr - 0x{mmio_base:X}{lit_sfx});
    {val_type} val = 0u;
    for (int i = 0; i < width; ++i) {{
        uint32_t r = off + (uint32_t)i;
        uint8_t b = (r <= 0x0Fu) ? ((r == 0x07u) ? (uint8_t)(nic->regs[0x07] & 0x7Fu) : nic->regs[r]) : 0u;
        val |= (({val_type})b) << (8 * i);
    }}
    return val;
}}

static void pass24_dp8390_wbyte(pass24_dp8390_t *nic, uint32_t reg, uint8_t b) {{
    if (reg == 0x07u) {{
        nic->regs[0x07] = (uint8_t)(nic->regs[0x07] & (uint8_t)~b);
        return;
    }}
    nic->regs[reg] = b;
    if (reg == 0x00u) {{
        if ((b & 0x38u) == 0x10u) {{
            nic->dma_addr = (uint16_t)((uint16_t)nic->regs[0x08] | ((uint16_t)nic->regs[0x09] << 8));
            nic->dma_rem = (uint16_t)((uint16_t)nic->regs[0x0A] | ((uint16_t)nic->regs[0x0B] << 8));
        }}
        if ((b & 0x07u) == 0x06u) {{
            uint32_t tx_start = (uint32_t)nic->regs[0x04] << 8;
            uint32_t tx_len = (uint32_t)nic->regs[0x05] | ((uint32_t)nic->regs[0x06] << 8);
            if (tx_len > 0u && tx_len <= sizeof(nic->tx_frame) && tx_start + tx_len <= sizeof(nic->sram)) {{
                memcpy(nic->tx_frame, &nic->sram[tx_start], tx_len);
                nic->tx_len = (uint16_t)tx_len;
                nic->tx_count++;
            }}
        }}
    }} else if (reg == 0x0Fu) {{
        if (nic->dma_rem > 0u) {{
            nic->sram[nic->dma_addr] = b;
            nic->dma_addr = (uint16_t)(nic->dma_addr + 1u);
            nic->dma_rem--;
            nic->dma_bytes_written++;
        }}
    }}
}}

static void pass24_mmio_write({bus_type} *bus, {addr_type} addr, {val_type} val, int width) {{
    pass24_dp8390_t *nic = (pass24_dp8390_t *)bus->user_ctx;
    if (!nic->card_present) return;
    if (addr < 0x{mmio_base:X}{lit_sfx} || addr > 0x{mmio_base + 0x0F:X}{lit_sfx}) return;
    uint32_t off = (uint32_t)(addr - 0x{mmio_base:X}{lit_sfx});
    for (int i = 0; i < width; ++i) {{
        uint32_t r = off + (uint32_t)i;
        if (r <= 0x0Fu) pass24_dp8390_wbyte(nic, r, (uint8_t)((val >> (8 * i)) & 0xFFu));
    }}
}}

static void pass24_print_json(int rc, int harden_err, uint32_t halted, const pass24_dp8390_t *nic) {{
    printf("{{\\"rc\\":%d,\\"harden_err\\":%d,\\"halted\\":%u,\\"tx_count\\":%u,\\"tx_len\\":%u,\\"tx_hex\\":\\"",
           rc, harden_err, halted, nic->tx_count, (unsigned)nic->tx_len);
    for (uint16_t i = 0; i < nic->tx_len; ++i) printf("%02x", nic->tx_frame[i]);
    printf("\\"}}\\n");
}}
'''


def _run_json_harness(c_source: str, tmpdir: Path, name: str, args: Optional[List[str]] = None) -> Dict[str, Any]:
    out_bin = tmpdir / name
    _compile_arm64_c(c_source, out_bin)
    proc = _run_native_bin(out_bin, args)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Native ARM64 binary {name} failed (rc={proc.returncode}): "
            f"STDERR={proc.stderr!r} STDOUT={proc.stdout!r}"
        )
    return json.loads(proc.stdout.strip())


def _build_isa_harness_main(
    isa: str,
    prefix: str,
    entry_va: int,
    mmio_base: int,
    *,
    hardened: bool,
) -> str:
    """Emit a C `main(int argc, char **argv)` supporting normal + fault-injection modes."""
    harden_err_expr = "janus_harden_last_error()" if hardened else "0"
    harden_reset_stmt = "janus_harden_reset();" if hardened else ""
    fault_modes = ""
    if hardened:
        forged_pc = "0xDEADu" if isa in ("mos6502", "avr") else "0xDEADBEEFu"
        fault_modes = f'''
    if (argc > 1 && strcmp(argv[1], "fault_oob") == 0) {{
        janus_harden_canary_frame_t f;
        janus_harden_canary_init(&f);
        uint8_t buf[16];
        uint8_t src[8] = {{1, 2, 3, 4, 5, 6, 7, 8}};
        int r = janus_harden_guard_buffer_write(buf, sizeof(buf), 12u, src, sizeof(src), &f);
        int c_ok = janus_harden_check_canary(&f);
        printf("{{\\"oob_rc\\":%d,\\"canary_intact\\":%d,\\"harden_err\\":%d}}\\n", r, c_ok == 0 ? 1 : 0, janus_harden_last_error());
        return 0;
    }}
    if (argc > 1 && strcmp(argv[1], "fault_canary") == 0) {{
        g_janus_harden.frame.tail_canary ^= 1ULL;
    }}
    if (argc > 1 && strcmp(argv[1], "fault_cfi") == 0) {{
        call_entry = {forged_pc};
    }}
    if (argc > 1 && strcmp(argv[1], "fault_mmio") == 0) {{
        janus_harden_set_mmio_window(0x{mmio_base:X}ULL, 0x{mmio_base + 0x07:X}ULL);
    }}
    if (argc > 1 && strcmp(argv[1], "fault_mmio_wrap") == 0) {{
        int w_rc = janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCULL, 8u, 0ULL, 0xFFFFFFFFFFFFFFFFULL);
        printf("{{\\"wrap_rc\\":%d,\\"harden_err\\":%d}}\\n", w_rc, janus_harden_last_error());
        return 0;
    }}
'''

    if isa == "x86_32":
        return (
            _dp8390_c_model(mmio_base)
            + f'''
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    {harden_reset_stmt}
    pass24_dp8390_t nic;
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    uint8_t img[sizeof({prefix}_image_bytes)];
    memcpy(img, {prefix}_image_bytes, sizeof(img));
    uint8_t stack[0x4000];
    memset(stack, 0, sizeof(stack));
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = pass24_mmio_read;
    bus.mmio_write = pass24_mmio_write;
    bus.user_ctx = &nic;
    janus_bus_map(&bus, 0x{X86_IMAGE_BASE:X}u, (uint32_t)sizeof(img), img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x00200000u, (uint32_t)sizeof(stack), stack, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{mmio_base:X}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_x86_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X86_ESP] = 0x00203000u;
    uint32_t call_entry = 0x{entry_va:X}u;
    {fault_modes}
    {prefix}_call(&cpu, call_entry);
    pass24_print_json((int32_t)cpu.r[X86_EAX], {harden_err_expr}, (uint32_t)(cpu.halted != 0), &nic);
    return 0;
}}
'''
        )

    if isa == "arm64":
        return (
            _dp8390_c_model(mmio_base, bus_type="janus_arm64_bus_t", addr_type="uint64_t")
            + f'''
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    {harden_reset_stmt}
    pass24_dp8390_t nic;
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    uint8_t img[sizeof({prefix}_image_bytes)];
    memcpy(img, {prefix}_image_bytes, sizeof(img));
    uint8_t stack[0x4000];
    memset(stack, 0, sizeof(stack));
    janus_arm64_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = pass24_mmio_read;
    bus.mmio_write = pass24_mmio_write;
    bus.user_ctx = &nic;
    janus_arm64_bus_map(&bus, 0x{ARM64_IMAGE_BASE:X}ULL, (uint64_t)sizeof(img), img, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000200000000ULL, (uint64_t)sizeof(stack), stack, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x{mmio_base:X}ULL, 0x100ULL, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_arm64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = 0x0000000200003000ULL;
    uint64_t call_entry = 0x{entry_va:X}ULL;
    {fault_modes}
    {prefix}_call(&cpu, call_entry);
    pass24_print_json((int)(int64_t)cpu.x[0], {harden_err_expr}, (uint32_t)(cpu.halted != 0), &nic);
    return 0;
}}
'''
        )

    if isa == "mos6502":
        return (
            _dp8390_c_model(mmio_base)
            + f'''
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    {harden_reset_stmt}
    pass24_dp8390_t nic;
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    uint8_t ram[0x10000];
    memset(ram, 0, sizeof(ram));
    memcpy(&ram[0x{APPLE2_SLOT3_ROM_BASE:X}u], {prefix}_image_bytes, sizeof({prefix}_image_bytes));
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = pass24_mmio_read;
    bus.mmio_write = pass24_mmio_write;
    bus.user_ctx = &nic;
    janus_bus_map(&bus, 0x{mmio_base:X}u, 0x10u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, 0x0000u, 0x10000u, ram, JANUS_MEM_RAM);
    janus_6502_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = 0xFFu;
    uint16_t call_entry = 0x{entry_va:X}u;
    {fault_modes}
    {prefix}_call(&cpu, call_entry);
    pass24_print_json((int)cpu.a, {harden_err_expr}, (uint32_t)(cpu.halted != 0), &nic);
    return 0;
}}
'''
        )

    if isa == "xtensa":
        return (
            _dp8390_c_model(mmio_base)
            + f'''
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    {harden_reset_stmt}
    pass24_dp8390_t nic;
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    uint8_t img[sizeof({prefix}_image_bytes)];
    memcpy(img, {prefix}_image_bytes, sizeof(img));
    static uint8_t dram[0x{ESP32_DRAM_SIZE:X}u];
    memset(dram, 0, sizeof(dram));
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = pass24_mmio_read;
    bus.mmio_write = pass24_mmio_write;
    bus.user_ctx = &nic;
    janus_bus_map(&bus, 0x{ESP32_IRAM_BASE:X}u, (uint32_t)sizeof(img), img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{ESP32_DRAM_BASE:X}u, (uint32_t)sizeof(dram), dram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{mmio_base:X}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_xtensa_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.a[1] = 0x{ESP32_DRAM_STACK_INIT:X}u;
    uint32_t call_entry = 0x{entry_va:X}u;
    {fault_modes}
    {prefix}_call(&cpu, call_entry);
    pass24_print_json((int32_t)cpu.a[2], {harden_err_expr}, (uint32_t)(cpu.halted != 0), &nic);
    return 0;
}}
'''
        )

    if isa == "avr":
        return (
            _dp8390_c_model(mmio_base)
            + f'''
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    {harden_reset_stmt}
    pass24_dp8390_t nic;
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    uint8_t sram[0x{AVR_SRAM_SIZE:X}u];
    memset(sram, 0, sizeof(sram));
    uint8_t img[sizeof({prefix}_image_bytes)];
    memcpy(img, {prefix}_image_bytes, sizeof(img));
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = pass24_mmio_read;
    bus.mmio_write = pass24_mmio_write;
    bus.user_ctx = &nic;
    janus_bus_map(&bus, 0x{AVR_SRAM_BASE:X}u, (uint32_t)sizeof(sram), sram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{AVR_LOAD_VA:X}u, (uint32_t)sizeof(img), img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{mmio_base:X}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_avr_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = 0x0FF0u;
    uint32_t call_entry = 0x{entry_va:X}u;
    {fault_modes}
    {prefix}_call(&cpu, call_entry);
    int16_t ret_val = (int16_t)((uint16_t)cpu.r[24] | ((uint16_t)cpu.r[25] << 8));
    pass24_print_json((int)ret_val, {harden_err_expr}, (uint32_t)(cpu.halted != 0), &nic);
    return 0;
}}
'''
        )

    if isa == "m68k":
        return (
            _dp8390_c_model(mmio_base)
            + f'''
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    {harden_reset_stmt}
    pass24_dp8390_t nic;
    memset(&nic, 0, sizeof(nic));
    nic.card_present = 1;
    uint8_t img[sizeof({prefix}_image_bytes)];
    memcpy(img, {prefix}_image_bytes, sizeof(img));
    uint8_t stack[0x4000];
    memset(stack, 0, sizeof(stack));
    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.mmio_read = pass24_mmio_read;
    bus.mmio_write = pass24_mmio_write;
    bus.user_ctx = &nic;
    janus_bus_map(&bus, 0x{M68K_SREC_BASE:X}u, (uint32_t)sizeof(img), img, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x00020000u, (uint32_t)sizeof(stack), stack, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x{mmio_base:X}u, 0x100u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_m68k_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.a[0] = 0x{mmio_base:X}u;
    cpu.a[7] = 0x00023000u;
    uint32_t call_entry = 0x{entry_va:X}u;
    {fault_modes}
    {prefix}_call(&cpu, call_entry);
    pass24_print_json((int32_t)cpu.d[0], {harden_err_expr}, (uint32_t)(cpu.halted != 0), &nic);
    return 0;
}}
'''
        )

    raise ValueError(f"Unsupported harness ISA: {isa!r}")


def verify_hardening_live_arm64() -> Dict[str, Any]:
    """Compile and execute real native ARM64 binaries (-O2 -Wall -Wextra -Werror)
    across 5 diverse ISAs (x86_32, arm64, mos6502, xtensa, avr), proving:
      1. Bit-exact normal execution (unhardened vs --harden)
      2. Idempotent hardening (`harden_lifted_c(harden_lifted_c(lift).lift)`)
      3. 4/4 live fail-closed fault-injection mutation proofs (stack canary/OOB,
         CFI illegal target, MMIO out-of-bounds + wraparound, loop budget)
    """
    isa_cases: List[Tuple[str, LiftResult, int, int, bytes]] = []

    # 1. x86_32 (binary-search dispatcher)
    x86_drv = _build_x86_32_dp8390_driver()
    isa_cases.append(("x86_32", lift_x86_driver(x86_drv, prefix="h_x86"), X86_MMIO_NE2K_BASE, 60, X86_ARP_FRAME))

    # 2. arm64 (64-bit bus + switch dispatcher)
    a64_drv = _build_arm64_dp8390_driver()
    isa_cases.append(("arm64", lift_arm64_driver(a64_drv, prefix="h_arm64", strict=True), ARM64_MMIO_NE2K_BASE, 60, ARM64_ARP_FRAME))

    # 3. mos6502 (Apple II Slot 3 16-bit ROM)
    a2_drv = load_driver_bytes(build_apple2_6502_ne2000_rom(), "apple2_slot3.rom")
    a2_lift = lift_6502_driver(a2_drv, prefix="h_6502", strict=True)
    # Expected 60-byte ARP frame checked via unhardened vs hardened bit-exact equality
    isa_cases.append(("mos6502", a2_lift, APPLE2_SLOT3_MMIO_BASE, 60, b""))

    # 4. xtensa (ESP32 LX6)
    xt_drv = parse_esp32_bin(build_sample_esp32_xtensa_bin())
    isa_cases.append(
        ("xtensa", lift_xtensa_driver(xt_drv, prefix="h_xtensa", strict=True), ESP32_MMIO_NE2K_BASE, 60, expected_esp32_xtensa_arp_frame())
    )

    # 5. avr (ATmega328P)
    avr_drv = parse_avr_fw_bin(build_sample_avr_fw())
    isa_cases.append(
        ("avr", lift_avr_driver(avr_drv, prefix="h_avr", strict=True), AVR_MMIO_NE2K_BASE, 60, expected_avr_mcu_arp_frame())
    )

    isa_reports: Dict[str, Any] = {}
    all_passed = True

    with tempfile.TemporaryDirectory(prefix="janus_p24_harden_") as td:
        tmp = Path(td)
        for isa, raw_lift, mmio_base, exp_rc, exp_frame in isa_cases:
            policy = HardeningPolicy(
                mmio_min_addr=mmio_base,
                mmio_max_addr=mmio_base + 0x0F,
            )
            hardened = harden_lifted_c(raw_lift, policy=policy)
            hardened_twice = harden_lifted_c(hardened.lift, policy=policy)
            idempotent = (
                hardened.lift.c_source == hardened_twice.lift.c_source
                and hardened.hardening_header_sha256 == hardened_twice.hardening_header_sha256
            )

            unhardened_src = raw_lift.c_source + "\n" + _build_isa_harness_main(
                isa, raw_lift.prefix, raw_lift.entry_va, mmio_base, hardened=False
            )
            hardened_src = hardened.lift.c_source + "\n" + _build_isa_harness_main(
                isa, hardened.lift.prefix, hardened.lift.entry_va, mmio_base, hardened=True
            )

            unh_res = _run_json_harness(unhardened_src, tmp, f"unh_{isa}")
            hrd_bin = tmp / f"hrd_{isa}"
            _compile_arm64_c(hardened_src, hrd_bin)
            hrd_norm = json.loads(_run_native_bin(hrd_bin).stdout.strip())
            hrd_oob = json.loads(_run_native_bin(hrd_bin, ["fault_oob"]).stdout.strip())
            hrd_canary = json.loads(_run_native_bin(hrd_bin, ["fault_canary"]).stdout.strip())
            hrd_cfi = json.loads(_run_native_bin(hrd_bin, ["fault_cfi"]).stdout.strip())
            hrd_mmio = json.loads(_run_native_bin(hrd_bin, ["fault_mmio"]).stdout.strip())
            hrd_wrap = json.loads(_run_native_bin(hrd_bin, ["fault_mmio_wrap"]).stdout.strip())

            frame_match = (unh_res["tx_hex"] == hrd_norm["tx_hex"]) and (hrd_norm["tx_len"] == 60)
            if exp_frame:
                frame_match = frame_match and (hrd_norm["tx_hex"] == exp_frame.hex())

            bit_exact = (
                unh_res["rc"] == exp_rc
                and hrd_norm["rc"] == unh_res["rc"]
                and hrd_norm["harden_err"] == JANUS_HARDEN_OK
                and hrd_norm["tx_count"] == 1
                and frame_match
            )
            canary_caught = (
                hrd_oob["oob_rc"] == JANUS_HARDEN_ERR_OOB
                and hrd_oob["canary_intact"] == 1
                and hrd_canary["harden_err"] == JANUS_HARDEN_ERR_CANARY
                and hrd_canary["halted"] == 1
                and hrd_canary["tx_count"] == 0
            )
            cfi_caught = (
                hrd_cfi["harden_err"] == JANUS_HARDEN_ERR_CFI
                and hrd_cfi["halted"] == 1
                and hrd_cfi["tx_count"] == 0
            )
            mmio_caught = (
                hrd_mmio["harden_err"] == JANUS_HARDEN_ERR_MMIO
                and hrd_mmio["tx_count"] == 0
                and hrd_wrap["wrap_rc"] == JANUS_HARDEN_ERR_MMIO
            )

            isa_ok = bit_exact and idempotent and canary_caught and cfi_caught and mmio_caught
            if not isa_ok:
                all_passed = False

            isa_reports[isa] = {
                "passed": isa_ok,
                "bit_exact_normal": bit_exact,
                "idempotent": idempotent,
                "valid_cfi_target_count": len(hardened.valid_cfi_targets),
                "instrumented_blocks": hardened.instrumented_blocks,
                "applied_guards": hardened.applied_guards,
                "hardening_header_sha256": hardened.hardening_header_sha256,
                "normal_rc": hrd_norm["rc"],
                "normal_tx_len": hrd_norm["tx_len"],
                "mutations": {
                    "stack_canary_and_oob_caught": canary_caught,
                    "cfi_forged_target_caught": cfi_caught,
                    "mmio_oob_and_wrap_caught": mmio_caught,
                },
            }

        # Live runaway/infinite loop budget exhaustion proof (max_blocks=16) across 3 distinct ISAs
        loop_proofs: Dict[str, Any] = {}
        loop_targets = [
            ("x86_32", lift_x86_driver(_build_x86_32_dp8390_driver(infinite_loop=True), prefix="h_x86_loop"), X86_MMIO_NE2K_BASE),
            ("arm64", lift_arm64_driver(_build_arm64_dp8390_driver(infinite_loop=True), prefix="h_a64_loop", strict=True), ARM64_MMIO_NE2K_BASE),
            (
                "avr",
                lift_avr_driver(
                    LoadedDriver(
                        name="avr_loop",
                        source_path="avr_loop.bin",
                        sha256=_sha256_bytes(_build_avr_ihex_dp8390_image(infinite_loop=True)),
                        raw_size=2,
                        fmt="RAW_BIN",
                        arch="avr",
                        image_base=AVR_IHEX_BASE,
                        entry_va=AVR_IHEX_BASE,
                        image=bytearray(_build_avr_ihex_dp8390_image(infinite_loop=True)),
                        sections=[
                            SectionInfo(".flash", AVR_IHEX_BASE, 2, 2, IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)
                        ],
                    ),
                    prefix="h_avr_loop",
                    strict=True,
                ),
                AVR_MMIO_NE2K_BASE,
            ),
        ]
        for l_isa, l_lift, l_mmio in loop_targets:
            l_hard = harden_lifted_c(l_lift, policy=HardeningPolicy(max_blocks=16))
            l_src = l_hard.lift.c_source + "\n" + _build_isa_harness_main(
                l_isa, l_hard.lift.prefix, l_hard.lift.entry_va, l_mmio, hardened=True
            )
            l_res = _run_json_harness(l_src, tmp, f"loop_{l_isa}")
            caught = l_res["harden_err"] == JANUS_HARDEN_ERR_LOOP_BUDGET and l_res["halted"] == 1
            if not caught:
                all_passed = False
            loop_proofs[l_isa] = {
                "max_blocks": 16,
                "harden_err": l_res["harden_err"],
                "halted": l_res["halted"],
                "caught": caught,
            }

    return {
        "all_passed": all_passed,
        "isas_verified": len(isa_reports),
        "isa_reports": isa_reports,
        "loop_budget_proofs": loop_proofs,
    }


def _verify_raw_flash_and_e2e_arm64() -> Dict[str, Any]:
    """Verify 10/10 headerless EPROM discovery, 3/3 IHEX/SREC discovery + roundtrip,
    4/4 fail-closed mutation controls, and live native ARM64 execution of auto-discovered
    Intel HEX (AVR) and Motorola S-Record (68k) hardened firmwares.
    """
    fixtures = _build_10_bare_metal_eprom_fixtures()
    eprom_results: Dict[str, Any] = {}
    eprom_passed = 0

    for name, (raw_bytes, exp_arch, exp_base, exp_entry) in fixtures.items():
        disc = discover_raw_flash(raw_bytes)
        ok = (
            disc.container == "RAW_BIN"
            and disc.detected_arch == exp_arch
            and disc.endianness == _ARCH_ENDIANNESS[exp_arch]
            and disc.base_address == exp_base
            and disc.entry_point == exp_entry
            and disc.confidence >= 0.50
        )
        if ok:
            eprom_passed += 1
        eprom_results[name] = {
            "passed": ok,
            "detected_arch": disc.detected_arch,
            "expected_arch": exp_arch,
            "endianness": disc.endianness,
            "base_address": hex(disc.base_address),
            "entry_point": hex(disc.entry_point),
            "confidence": disc.confidence,
            "evidence": disc.evidence[:3],
        }

    # Container fixtures (Intel HEX AVR, Intel HEX 6502, Motorola SREC 68k)
    avr_raw = _build_avr_ihex_dp8390_image()
    avr_ihex = encode_intel_hex(AVR_IHEX_BASE, avr_raw, start_addr=AVR_IHEX_BASE)
    avr_parsed = parse_intel_hex(avr_ihex)
    avr_disc = discover_raw_flash(avr_ihex)

    rom_6502_raw, _, base_6502, entry_6502 = fixtures["mos6502_eprom"]
    ihex_6502 = encode_intel_hex(base_6502, rom_6502_raw, start_addr=entry_6502)
    disc_6502 = discover_raw_flash(ihex_6502)

    m68k_raw, m68k_entry = _build_m68k_srec_dp8390_image()
    m68k_srec = encode_motorola_srec(M68K_SREC_BASE, m68k_raw, start_addr=m68k_entry, header="JANUS-68K")
    m68k_parsed = parse_motorola_srec(m68k_srec)
    m68k_disc = discover_raw_flash(m68k_srec)

    container_results = {
        "intel_hex_avr": {
            "passed": (
                avr_parsed.payload == avr_raw
                and avr_disc.container == "INTEL_HEX"
                and avr_disc.detected_arch == "avr"
                and avr_disc.base_address == AVR_IHEX_BASE
                and avr_disc.entry_point == AVR_IHEX_BASE
            ),
            "detected_arch": avr_disc.detected_arch,
            "confidence": avr_disc.confidence,
            "records": avr_parsed.record_count,
        },
        "intel_hex_6502": {
            "passed": (
                disc_6502.container == "INTEL_HEX"
                and disc_6502.detected_arch == "mos6502"
                and disc_6502.base_address == base_6502
                and disc_6502.entry_point == entry_6502
            ),
            "detected_arch": disc_6502.detected_arch,
            "confidence": disc_6502.confidence,
        },
        "motorola_srec_68k": {
            "passed": (
                m68k_parsed.payload == m68k_raw
                and m68k_parsed.header_text == "JANUS-68K"
                and m68k_disc.container == "MOTOROLA_SREC"
                and m68k_disc.detected_arch == "m68k"
                and m68k_disc.base_address == M68K_SREC_BASE
                and m68k_disc.entry_point == m68k_entry
            ),
            "detected_arch": m68k_disc.detected_arch,
            "confidence": m68k_disc.confidence,
            "records": m68k_parsed.record_count,
            "header": m68k_parsed.header_text,
        },
    }

    # Mutation controls (4/4 fail-closed)
    mutations: Dict[str, bool] = {}

    # 1. Corrupted Intel HEX checksum -> ValueError
    ihex_lines = avr_ihex.decode("ascii").splitlines()
    bad_chk = f"{(int(ihex_lines[0][-2:], 16) ^ 0xFF):02X}"
    bad_ihex = ("\n".join([ihex_lines[0][:-2] + bad_chk] + ihex_lines[1:]) + "\n").encode("ascii")
    try:
        parse_intel_hex(bad_ihex)
        mutations["corrupted_ihex_checksum_rejected"] = False
    except ValueError:
        mutations["corrupted_ihex_checksum_rejected"] = True

    # 2. Corrupted Motorola S-Record checksum -> ValueError
    srec_lines = m68k_srec.decode("ascii").splitlines()
    bad_schk = f"{(int(srec_lines[1][-2:], 16) ^ 0xFF):02X}"
    bad_srec = ("\n".join([srec_lines[0], srec_lines[1][:-2] + bad_schk] + srec_lines[2:]) + "\n").encode("ascii")
    try:
        parse_motorola_srec(bad_srec)
        mutations["corrupted_srec_checksum_rejected"] = False
    except ValueError:
        mutations["corrupted_srec_checksum_rejected"] = True

    # 3. Corrupted Motorola S-Record S5 record count -> ValueError
    bad_s5_lines = list(srec_lines)
    for idx, ln in enumerate(bad_s5_lines):
        if ln.startswith("S5"):
            bad_s5_lines[idx] = _srec_line("5", 2, m68k_parsed.record_count + 7, b"")
    try:
        parse_motorola_srec(("\n".join(bad_s5_lines) + "\n").encode("ascii"))
        mutations["corrupted_srec_s5_count_rejected"] = False
    except ValueError:
        mutations["corrupted_srec_s5_count_rejected"] = True

    # 4. Blank all-0xFF EPROM -> low confidence + "blank_eprom" warning + fail-closed load_raw_flash_driver
    blank_disc = discover_raw_flash(b"\xFF" * 256)
    blank_load_rejected = False
    try:
        load_raw_flash_driver(b"\xFF" * 256, source_name="blank.bin")
    except ValueError:
        blank_load_rejected = True
    mutations["blank_eprom_rejected"] = (
        blank_disc.detected_arch == "unknown"
        and blank_disc.confidence == 0.0
        and "blank_eprom" in blank_disc.warnings
        and blank_load_rejected
    )

    # End-to-end live native ARM64 execution:
    # (a) Intel HEX AVR -> load_raw_flash_driver -> lift_avr_driver -> harden_lifted_c -> native ARM64 run
    # (b) Motorola S-Record 68k -> load_raw_flash_driver -> lift_m68k_driver -> harden_lifted_c -> native ARM64 run
    with tempfile.TemporaryDirectory(prefix="janus_p24_flash_") as td:
        tmp = Path(td)

        drv_avr_ihex = load_raw_flash_driver(avr_ihex, source_name="avr_nic.hex")
        lift_avr_ihex = lift_avr_driver(drv_avr_ihex, prefix="e2e_avr_hex", strict=True)
        hard_avr_ihex = harden_lifted_c(
            lift_avr_ihex,
            policy=HardeningPolicy(mmio_min_addr=AVR_MMIO_NE2K_BASE, mmio_max_addr=AVR_MMIO_NE2K_BASE + 0x0F),
        )
        avr_src = hard_avr_ihex.lift.c_source + "\n" + _build_isa_harness_main(
            "avr", hard_avr_ihex.lift.prefix, hard_avr_ihex.lift.entry_va, AVR_MMIO_NE2K_BASE, hardened=True
        )
        avr_run = _run_json_harness(avr_src, tmp, "e2e_avr_hex")
        avr_e2e_ok = (
            avr_run["rc"] == 60
            and avr_run["harden_err"] == JANUS_HARDEN_OK
            and avr_run["tx_count"] == 1
            and avr_run["tx_hex"] == AVR_IHEX_ARP_FRAME.hex()
        )

        drv_68k_srec = load_raw_flash_driver(m68k_srec, source_name="m68k_nic.srec")
        lift_68k_srec = lift_m68k_driver(drv_68k_srec, prefix="e2e_68k_srec", strict=True)
        hard_68k_srec = harden_lifted_c(
            lift_68k_srec,
            policy=HardeningPolicy(mmio_min_addr=M68K_MMIO_NE2K_BASE, mmio_max_addr=M68K_MMIO_NE2K_BASE + 0x0F),
        )
        m68k_src = hard_68k_srec.lift.c_source + "\n" + _build_isa_harness_main(
            "m68k", hard_68k_srec.lift.prefix, hard_68k_srec.lift.entry_va, M68K_MMIO_NE2K_BASE, hardened=True
        )
        m68k_run = _run_json_harness(m68k_src, tmp, "e2e_68k_srec")
        m68k_e2e_ok = (
            m68k_run["rc"] == 60
            and m68k_run["harden_err"] == JANUS_HARDEN_OK
            and m68k_run["tx_count"] == 1
            and m68k_run["tx_hex"] == M68K_ARP_FRAME.hex()
        )

    e2e_results = {
        "intel_hex_avr_hardened_arm64": {
            "passed": avr_e2e_ok,
            "rc": avr_run["rc"],
            "harden_err": avr_run["harden_err"],
            "tx_len": avr_run["tx_len"],
            "cfi_targets": len(hard_avr_ihex.valid_cfi_targets),
        },
        "motorola_srec_68k_hardened_arm64": {
            "passed": m68k_e2e_ok,
            "rc": m68k_run["rc"],
            "harden_err": m68k_run["harden_err"],
            "tx_len": m68k_run["tx_len"],
            "cfi_targets": len(hard_68k_srec.valid_cfi_targets),
        },
    }

    all_passed = (
        eprom_passed == len(fixtures)
        and all(v["passed"] for v in container_results.values())
        and all(mutations.values())
        and all(v["passed"] for v in e2e_results.values())
    )

    return {
        "all_passed": all_passed,
        "eprom_discovery_passed": f"{eprom_passed}/{len(fixtures)}",
        "eprom_results": eprom_results,
        "container_results": container_results,
        "mutation_controls": mutations,
        "e2e_arm64_hardened_flash": e2e_results,
    }


def run_universal_hardening_and_raw_flash_verification() -> Dict[str, Any]:
    """Run full Pass 24 verification suite (Part A live ARM64 hardening + Part B raw flash)."""
    part_a = verify_hardening_live_arm64()
    part_b = _verify_raw_flash_and_e2e_arm64()
    return {
        "pass": "JANUS-AOT Pass 24 (Universal --harden & --raw-flash)",
        "all_passed": bool(part_a["all_passed"] and part_b["all_passed"]),
        "part_a_hardening": part_a,
        "part_b_raw_flash": part_b,
    }


if __name__ == "__main__":
    report = run_universal_hardening_and_raw_flash_verification()
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["all_passed"] else 1)
