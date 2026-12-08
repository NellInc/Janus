"""Clean-room General-Purpose User-Space Binary Recompilation Benchmark for JANUS-AOT.

Proves JANUS-AOT beyond kernel drivers and firmware by compiling three real,
unseen general-purpose user-space C programs across six diverse CPU ISAs
(x86-32, x86-64, ARM64, RISC-V 64, Big-Endian MIPS32, and Big-Endian 64-bit
IBM z/Architecture s390x) using real LLVM clang -O2:

  1. `crc32_adler32`        : IEEE 802.3 CRC-32 + RFC 1950 Adler-32 integrity utility
  2. `rle_codec_roundtrip`  : Lossless run-length encoder + decoder with byte-exact roundtrip
  3. `chacha20_block_cipher`: RFC 7539 ChaCha20 20-round block mixer & stream digest

For every (program, ISA) pair:
  - Computes native host C ground truth independently.
  - Compiles freestanding ELF object with LLVM clang -O2 (zero external imports).
  - Parses via fail-closed `safe_load_driver_bytes` and lifts strictly (`strict=True`,
    0 unsupported opcodes) into human-readable C.
  - Applies universal `--harden` (`harden_lifted_c`) and verifies idempotency.
  - Compiles both unhardened and hardened lifted C to a native host executable
    (portable across macOS ARM64 and Linux x86-64 CI) and proves bit-exact output
    with `fault_count == 0`, `trap_count == 0`, and `last_error == 0`.
  - Runs mutation-sensitivity controls (corrupting lifted output causes divergence)
    and all five `--harden` fail-closed fault-injection traps (`-11`..-15).

Clean-room Apache-2.0 implementation. 100% Rosetta-free.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Sequence, Tuple

from .parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c

_LLVM_CLANG_DEFAULT = "/opt/homebrew/opt/llvm/bin/clang"

_COMMON_CC_FLAGS: Tuple[str, ...] = (
    "-O2",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-jump-tables",
)

# ---------------------------------------------------------------------------
# Three real general-purpose user-space C programs (zero MMIO, zero drivers)
# ---------------------------------------------------------------------------

USERSPACE_PROGRAMS: Dict[str, str] = {
    "crc32_adler32": r"""
#include <stdint.h>

static uint32_t ieee_crc32(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0u; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (uint32_t b = 0u; b < 8u; ++b) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint32_t adler32_sum(const uint8_t *buf, uint32_t len) {
    uint32_t a = 1u;
    uint32_t b = 0u;
    for (uint32_t i = 0u; i < len; ++i) {
        a += (uint32_t)buf[i];
        if (a >= 65521u) a -= 65521u;
        b += a;
        if (b >= 65521u) b -= 65521u;
    }
    return (b << 16) | a;
}

uint32_t JANUS_ENTRY_NAME(void) {
    volatile uint32_t seed = 0x4A414E55u;
    uint8_t msg[32];
    uint32_t s = seed;
    for (uint32_t i = 0u; i < 32u; ++i) {
        s = (s * 1664525u) + 1013904223u;
        msg[i] = (uint8_t)((s >> 24) ^ (uint8_t)(i * 13u + 7u));
    }
    uint32_t c = ieee_crc32(msg, 32u);
    uint32_t a = adler32_sum(msg, 32u);
    return c ^ ((a << 7) | (a >> 25));
}
""",
    "rle_codec_roundtrip": r"""
#include <stdint.h>

static uint32_t rle_encode(const uint8_t *in, uint32_t len, uint8_t *out, uint32_t out_cap) {
    uint32_t i = 0u;
    uint32_t o = 0u;
    while (i < len) {
        uint8_t v = in[i];
        uint32_t run = 1u;
        while ((i + run) < len && in[i + run] == v && run < 255u) {
            run++;
        }
        if (o + 2u > out_cap) return 0u;
        out[o++] = (uint8_t)run;
        out[o++] = v;
        i += run;
    }
    return o;
}

static uint32_t rle_decode(const uint8_t *in, uint32_t len, uint8_t *out, uint32_t out_cap) {
    uint32_t i = 0u;
    uint32_t o = 0u;
    while (i + 1u < len) {
        uint32_t run = (uint32_t)in[i++];
        uint8_t v = in[i++];
        for (uint32_t k = 0u; k < run; ++k) {
            if (o >= out_cap) return 0u;
            out[o++] = v;
        }
    }
    return o;
}

uint32_t JANUS_ENTRY_NAME(void) {
    volatile uint8_t base = 0x31u;
    uint8_t src[48];
    uint8_t enc[96];
    uint8_t dec[48];
    for (uint32_t i = 0u; i < 48u; ++i) {
        src[i] = (uint8_t)(base + (uint8_t)((i >> 2) & 7u));
    }
    src[19] = 0x7Eu;
    src[37] = 0x2Au;

    uint32_t enc_len = rle_encode(src, 48u, enc, 96u);
    uint32_t dec_len = rle_decode(enc, enc_len, dec, 48u);
    if (dec_len != 48u) return 0xBAD00001u;

    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < 48u; ++i) {
        if (dec[i] != src[i]) return 0xBAD00002u ^ i;
        h ^= (uint32_t)dec[i];
        h *= 16777619u;
    }
    return h ^ (enc_len << 20);
}
""",
    "chacha20_block_cipher": r"""
#include <stdint.h>

static inline uint32_t rotl32(uint32_t v, unsigned s) {
    return (v << s) | (v >> (32u - s));
}

static void qr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16u);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12u);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8u);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7u);
}

uint32_t JANUS_ENTRY_NAME(void) {
    volatile uint32_t ctr = 1u;
    uint32_t init[16];
    uint32_t st[16];
    init[0] = 0x61707865u;
    init[1] = 0x3320646Eu;
    init[2] = 0x79622D32u;
    init[3] = 0x6B206574u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        init[4u + i] = 0x03020100u + (i * 0x04040404u);
    }
    init[12] = ctr;
    init[13] = 0x09000000u;
    init[14] = 0x4A000000u;
    init[15] = 0x00000000u;

    for (uint32_t i = 0u; i < 16u; ++i) st[i] = init[i];

    for (uint32_t r = 0u; r < 10u; ++r) {
        qr(&st[0], &st[4], &st[8],  &st[12]);
        qr(&st[1], &st[5], &st[9],  &st[13]);
        qr(&st[2], &st[6], &st[10], &st[14]);
        qr(&st[3], &st[7], &st[11], &st[15]);
        qr(&st[0], &st[5], &st[10], &st[15]);
        qr(&st[1], &st[6], &st[11], &st[12]);
        qr(&st[2], &st[7], &st[8],  &st[13]);
        qr(&st[3], &st[4], &st[9],  &st[14]);
    }

    uint32_t digest = 0x9E3779B9u;
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint32_t w = st[i] + init[i];
        digest = rotl32(digest ^ w, 5u) + 0x7F4A7C15u;
    }
    return digest;
}
""",
}

# 6 diverse CPU ISAs (little-endian + big-endian, 32-bit + 64-bit, CISC + RISC + mainframe)
BENCHMARK_ISA_SPECS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("x86_32", ("--target=i686-unknown-linux-gnu", "-m32", "-mno-sse", "-mno-mmx", "-fno-pic")),
    ("x86_64", ("--target=x86_64-unknown-linux-gnu", "-mno-sse", "-mno-mmx")),
    ("arm64", ("--target=aarch64-unknown-linux-gnu", "-mgeneral-regs-only")),
    ("riscv64", ("--target=riscv64-unknown-linux-gnu", "-march=rv64imac", "-mabi=lp64")),
    ("mips_be", ("--target=mips-unknown-linux-gnu", "-march=mips32", "-mabi=32", "-mno-abicalls")),
    ("s390x", ("--target=s390x-unknown-linux-gnu", "-march=z10", "-msoft-float")),
)


@dataclass
class BinaryBenchEntry:
    program: str
    arch: str
    elf_sha256: str
    elf_bytes: int
    block_count: int
    insn_count: int
    unsupported_count: int
    expected_hex: str
    unhardened_hex: str
    hardened_hex: str
    hardened_blocks: int
    hardened_error: int
    fault_count: int
    trap_count: int
    passed: bool


def _find_llvm_clang() -> str:
    if Path(_LLVM_CLANG_DEFAULT).is_file():
        return _LLVM_CLANG_DEFAULT
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("clang compiler not found")


def _find_host_clang() -> str:
    for cand in ("/usr/bin/clang", _LLVM_CLANG_DEFAULT):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("host clang compiler not found")


def _build_portable_runner_harness(arch: str, pfx: str, *, hardened: bool, test_faults: bool = False) -> str:
    """Portable C99 native runner (macOS ARM64 or Linux x86-64) for lifted user-space ELF."""
    upfx = pfx.upper()
    harden_reset = "    janus_harden_reset();\n" if hardened else ""

    if arch == "x86_32":
        body = (
            "    janus_bus_t bus; memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_x86_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus; cpu.r[4] = 0x4000E000u;\n"
            f"{harden_reset}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = cpu.r[0];\n"
        )
    elif arch == "x86_64":
        body = (
            "    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_x64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus; cpu.r[4] = 0x000000004000E000ull;\n"
            f"{harden_reset}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.r[0];\n"
        )
    elif arch == "arm64":
        body = (
            "    janus_arm64_bus_t bus; memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_arm64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_arm64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_arm64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus; cpu.sp = 0x000000004000E000ull;\n"
            f"{harden_reset}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.x[0];\n"
        )
    elif arch == "riscv64":
        body = (
            "    janus_rv64_bus_t bus; memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_rv64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_rv64_bus_map(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_rv64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus; cpu.x[2] = 0x000000004000E000ull;\n"
            f"{harden_reset}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.x[10];\n"
        )
    elif arch in ("mips_le", "mips_be"):
        body = (
            "    janus_bus_t bus; memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_mips_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus; cpu.gpr[29] = 0x4000E000u;\n"
            f"{harden_reset}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.gpr[2];\n"
        )
    elif arch == "s390x":
        body = (
            "    janus_s390x_bus_t bus; memset(&bus, 0, sizeof(bus));\n"
            f"    static uint8_t img_ram[{upfx}_IMAGE_SIZE]; static uint8_t stk_ram[0x10000];\n"
            f"    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);\n"
            f"    janus_s390x_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);\n"
            "    janus_s390x_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);\n"
            "    janus_s390x_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));\n"
            "    cpu.bus = &bus; cpu.r[15] = 0x4000E000ull;\n"
            f"{harden_reset}    {pfx}_call(&cpu, {upfx}_ENTRY_VA);\n"
            "    uint32_t res = (uint32_t)cpu.r[2];\n"
        )
    else:
        raise ValueError(f"Unsupported benchmark arch: {arch}")

    fault_block = ""
    if hardened and test_faults:
        fault_block = (
            "    janus_harden_reset();\n"
            "    g_janus_harden.frame.head_canary ^= 0x1u;\n"
            "    int e11 = janus_harden_check_canary(&g_janus_harden.frame);\n"
            "    janus_harden_reset();\n"
            "    uint8_t tiny[4] = {0}; uint8_t srcb[8] = {1,2,3,4,5,6,7,8};\n"
            "    int e12 = janus_harden_guard_buffer_write(tiny, 4u, 2u, srcb, 4u, &g_janus_harden.frame);\n"
            "    int e13 = janus_harden_cfi_valid(0xDEADBEEFull) ? 0 : JANUS_HARDEN_ERR_CFI;\n"
            "    int e14 = janus_harden_check_mmio(0xFFFFFFFFull, 8u, 0xE300ull, 0xE3FFull);\n"
            "    uint64_t steps = 10u;\n"
            "    int e15 = janus_harden_step_budget(&steps, 10u);\n"
            '    printf("FAULTS %d %d %d %d %d\\n", e11, e12, e13, e14, e15);\n'
        )

    if hardened:
        report = (
            '    printf("%08X %u %u %d\\n", '
            "(unsigned)res, (unsigned)bus.fault_count, (unsigned)bus.trap_count, "
            "g_janus_harden.last_error);\n"
        )
    else:
        report = (
            '    printf("%08X %u %u 0\\n", '
            "(unsigned)res, (unsigned)bus.fault_count, (unsigned)bus.trap_count);\n"
        )

    return (
        "\n#include <stdio.h>\n"
        "#include <string.h>\n"
        "int main(void) {\n"
        f"{body}{report}{fault_block}"
        "    return 0;\n"
        "}\n"
    )


def _compile_and_run_c(host_clang: str, c_source: str, work_dir: Path, stem: str) -> str:
    c_path = work_dir / f"{stem}.c"
    bin_path = work_dir / (f"{stem}.exe" if sys.platform == "win32" else stem)
    c_path.write_text(c_source, encoding="utf-8")
    proc = subprocess.run(
        [
            host_clang,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Wno-unused-function",
            "-Wno-parentheses-equality",
            "-Wno-unused-const-variable",
            str(c_path),
            "-o",
            str(bin_path),
        ],
        capture_output=True,
        text=True,
        timeout=45,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Host compile failed for {stem}:\n{proc.stderr}")
    run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=20, check=True)
    return run.stdout.strip()


def verify_general_userspace_benchmark(
    isas: Sequence[str] | None = None,
    programs: Sequence[str] | None = None,
) -> Dict[str, Any]:
    """Run the clean-room general user-space binary recompilation benchmark with mutation controls."""
    llvm_clang = _find_llvm_clang()
    host_clang = _find_host_clang()

    selected_progs = list(programs) if programs else list(USERSPACE_PROGRAMS.keys())
    selected_specs = [
        (arch, flags)
        for arch, flags in BENCHMARK_ISA_SPECS
        if isas is None or arch in isas
    ]

    entries: List[BinaryBenchEntry] = []
    mutation_control: Dict[str, Any] = {}
    fault_traps: Dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="janus_userspace_bench_") as td_str:
        td = Path(td_str)

        # 1. Native host ground truth for every user-space program
        ground_truths: Dict[str, int] = {}
        for pname in selected_progs:
            src = USERSPACE_PROGRAMS[pname]
            gt_c = (
                f"#define JANUS_ENTRY_NAME janus_bench_entry\n{src}\n"
                "#include <stdio.h>\n"
                "int main(void) { printf(\"%08X\\n\", (unsigned)janus_bench_entry()); return 0; }\n"
            )
            out = _compile_and_run_c(host_clang, gt_c, td, f"gt_{pname}")
            ground_truths[pname] = int(out, 16)

        # 2. Cross-compile -> fail-closed parse -> strict lift -> harden -> native verify
        for pname in selected_progs:
            src = USERSPACE_PROGRAMS[pname]
            src_file = td / f"{pname}.c"
            src_file.write_text(src, encoding="utf-8")
            expected = ground_truths[pname]

            for arch, target_flags in selected_specs:
                obj_file = td / f"{pname}_{arch}.o"
                cc_proc = subprocess.run(
                    [
                        llvm_clang,
                        *target_flags,
                        *_COMMON_CC_FLAGS,
                        "-DJANUS_ENTRY_NAME=janus_bench_entry",
                        "-c",
                        str(src_file),
                        "-o",
                        str(obj_file),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if cc_proc.returncode != 0:
                    raise RuntimeError(f"LLVM compile failed for {pname}/{arch}:\n{cc_proc.stderr}")

                raw_elf = obj_file.read_bytes()
                elf_sha = hashlib.sha256(raw_elf).hexdigest()
                drv = safe_load_driver_bytes(raw_elf, name=obj_file.name)
                assert drv.imports == [], f"Unexpected external imports in {pname}/{arch}: {drv.imports}"

                pfx = f"ub_{pname[:6]}_{arch}"
                lift = lift_any_driver(drv, prefix=pfx, strict=True)
                assert len(lift.unsupported) == 0, f"Unsupported opcodes in {pname}/{arch}: {lift.unsupported}"

                h1 = harden_lifted_c(lift)
                h2 = harden_lifted_c(h1.lift)
                assert h1.lift.c_source == h2.lift.c_source, f"Non-idempotent harden on {pname}/{arch}"

                # Execute unhardened lifted C natively
                unh_src = lift.c_source + _build_portable_runner_harness(arch, pfx, hardened=False)
                unh_parts = _compile_and_run_c(host_clang, unh_src, td, f"run_{pfx}_raw").split()
                unh_val = int(unh_parts[0], 16)

                # Execute hardened lifted C natively (plus 5 fault traps on first entry)
                do_faults = not fault_traps
                hrd_src = h1.lift.c_source + _build_portable_runner_harness(
                    arch, pfx, hardened=True, test_faults=do_faults
                )
                hrd_lines = _compile_and_run_c(host_clang, hrd_src, td, f"run_{pfx}_hrd").splitlines()
                hrd_parts = hrd_lines[0].split()
                hrd_val = int(hrd_parts[0], 16)
                f_cnt = int(hrd_parts[1])
                t_cnt = int(hrd_parts[2])
                h_err = int(hrd_parts[3])

                if do_faults:
                    fline = [ln for ln in hrd_lines if ln.startswith("FAULTS ")][0].split()
                    fault_traps = {
                        "canary": int(fline[1]),
                        "oob": int(fline[2]),
                        "cfi": int(fline[3]),
                        "mmio": int(fline[4]),
                        "loop_budget": int(fline[5]),
                    }

                ok = (
                    unh_val == expected
                    and hrd_val == expected
                    and f_cnt == 0
                    and t_cnt == 0
                    and h_err == 0
                    and len(lift.unsupported) == 0
                )

                entries.append(
                    BinaryBenchEntry(
                        program=pname,
                        arch=arch,
                        elf_sha256=elf_sha,
                        elf_bytes=len(raw_elf),
                        block_count=lift.block_count,
                        insn_count=lift.insn_count,
                        unsupported_count=len(lift.unsupported),
                        expected_hex=f"0x{expected:08X}",
                        unhardened_hex=f"0x{unh_val:08X}",
                        hardened_hex=f"0x{hrd_val:08X}",
                        hardened_blocks=h1.instrumented_blocks,
                        hardened_error=h_err,
                        fault_count=f_cnt,
                        trap_count=t_cnt,
                        passed=ok,
                    )
                )

                # Mutation sensitivity control on first (crc32_adler32, s390x) or first entry
                if not mutation_control and arch in ("s390x", selected_specs[0][0]):
                    mut_lines = []
                    mutated = False
                    for ln in lift.c_source.splitlines():
                        stripped = ln.lstrip()
                        if not stripped.startswith("/*") and not stripped.startswith("//"):
                            new_ln = re.sub(r"0x[eE][dD][bB]88320([uU][lL]*)", r"0xedb88321\1", ln)
                            if new_ln != ln:
                                ln = new_ln
                                mutated = True
                        mut_lines.append(ln)
                    mutated_c = "\n".join(mut_lines)
                    assert mutated and mutated_c != lift.c_source, "Mutation did not alter executable lifted C"
                    mut_src = mutated_c + _build_portable_runner_harness(arch, pfx, hardened=False)
                    mut_val = int(_compile_and_run_c(host_clang, mut_src, td, f"mut_{pfx}").split()[0], 16)
                    mutation_control = {
                        "program": pname,
                        "arch": arch,
                        "expected_hex": f"0x{expected:08X}",
                        "mutated_hex": f"0x{mut_val:08X}",
                        "diverged_caught": mut_val != expected,
                    }

    all_passed = (
        len(entries) == len(selected_progs) * len(selected_specs)
        and all(e.passed for e in entries)
        and bool(mutation_control.get("diverged_caught"))
        and fault_traps == {"canary": -11, "oob": -12, "cfi": -13, "mmio": -14, "loop_budget": -15}
    )

    return {
        "passed": all_passed,
        "total_binaries": len(entries),
        "passed_binaries": sum(1 for e in entries if e.passed),
        "programs": selected_progs,
        "isas": [arch for arch, _ in selected_specs],
        "ground_truths": {k: f"0x{v:08X}" for k, v in ground_truths.items()},
        "mutation_control": mutation_control,
        "harden_fault_traps": fault_traps,
        "entries": [asdict(e) for e in entries],
    }
