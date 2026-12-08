"""Clean-room POSIX Syscall Bridge & Multi-ISA Static Linux ELF User-Space Executable Suite.

Extends JANUS-AOT beyond freestanding compute functions and hardware drivers into
real OS-calling user-space CLI executables (`SYS_read`, `SYS_write`, `SYS_brk`,
`SYS_exit` / `SYS_exit_group`) across three 64-bit Linux CPU architectures:

  - Linux x86-64  (`syscall`, opcode `0f 05`, nr in `rax`)
  - Linux ARM64   (`svc #0`, opcode `0xD4000001`, nr in `x8`)
  - Linux RISC-V  (`ecall`, opcode `0x00000073`, nr in `a7/x17`)

Each architecture compiles a real multi-function `janus-wc` CLI filter that streams
arbitrary bytes from `stdin` via `SYS_read(0, ...)`, counts lines, words, bytes,
and IEEE 802.3 CRC-32, formats an ASCII summary, emits it to `stdout` via
`SYS_write(1, ...)`, and terminates via `SYS_exit(0)`.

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
import zlib

from .parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c

_LLVM_CLANG_DEFAULT = "/opt/homebrew/opt/llvm/bin/clang"

_COMMON_FLAGS: Tuple[str, ...] = (
    "-O2",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-jump-tables",
)

# Real POSIX stdin->stdout CLI filter invoking native Linux syscall/svc/ecall instructions
LINUX_CLI_WC_C = r"""
#include <stdint.h>

#if defined(__x86_64__)
#define SYS_READ  0
#define SYS_WRITE 1
#define SYS_EXIT  60
static inline int64_t sys3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    int64_t ret;
    __asm__ volatile (
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory"
    );
    return ret;
}
#elif defined(__aarch64__)
#define SYS_READ  63
#define SYS_WRITE 64
#define SYS_EXIT  93
static inline int64_t sys3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    register int64_t x8 __asm__("x8") = nr;
    register int64_t x0 __asm__("x0") = a0;
    register int64_t x1 __asm__("x1") = a1;
    register int64_t x2 __asm__("x2") = a2;
    __asm__ volatile ("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
#elif defined(__riscv)
#define SYS_READ  63
#define SYS_WRITE 64
#define SYS_EXIT  93
static inline int64_t sys3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    register int64_t a7 __asm__("a7") = nr;
    register int64_t r0 __asm__("a0") = a0;
    register int64_t r1 __asm__("a1") = a1;
    register int64_t r2 __asm__("a2") = a2;
    __asm__ volatile ("ecall" : "+r"(r0) : "r"(a7), "r"(r1), "r"(r2) : "memory");
    return r0;
}
#else
#error "Unsupported Linux syscall architecture"
#endif

static uint32_t fmt_dec(char *dst, uint32_t val) {
    char rev[16];
    uint32_t n = 0u;
    if (val == 0u) {
        dst[0] = '0';
        return 1u;
    }
    while (val > 0u) {
        uint32_t q = val / 10u;
        uint32_t rem = val - (q * 10u);
        rev[n++] = (char)('0' + rem);
        val = q;
    }
    for (uint32_t i = 0u; i < n; ++i) dst[i] = rev[n - 1u - i];
    return n;
}

static uint32_t fmt_hex8(char *dst, uint32_t val) {
    for (uint32_t i = 0u; i < 8u; ++i) {
        uint32_t nib = (val >> ((7u - i) * 4u)) & 0xFu;
        dst[i] = (char)((nib < 10u) ? ('0' + nib) : ('A' + (nib - 10u)));
    }
    return 8u;
}

static uint32_t append_str(char *dst, uint32_t pos, const char *s) {
    while (*s) dst[pos++] = *s++;
    return pos;
}

void _start(void) {
    uint8_t buf[64];
    uint32_t lines = 0u;
    uint32_t words = 0u;
    uint32_t bytes = 0u;
    uint32_t in_word = 0u;
    uint32_t crc = 0xFFFFFFFFu;

    for (;;) {
        int64_t n = sys3(SYS_READ, 0, (int64_t)(uintptr_t)buf, 64);
        if (n <= 0) break;
        for (int64_t i = 0; i < n; ++i) {
            uint8_t ch = buf[i];
            bytes++;
            if (ch == '\n') lines++;
            uint32_t is_sp = (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') ? 1u : 0u;
            if (!is_sp && !in_word) {
                words++;
                in_word = 1u;
            } else if (is_sp) {
                in_word = 0u;
            }
            crc ^= (uint32_t)ch;
            for (uint32_t b = 0u; b < 8u; ++b) {
                uint32_t mask = -(crc & 1u);
                crc = (crc >> 1) ^ (0xEDB88320u & mask);
            }
        }
    }
    crc = ~crc;

    char out[128];
    uint32_t p = 0u;
    p = append_str(out, p, "lines=");
    p += fmt_dec(out + p, lines);
    p = append_str(out, p, " words=");
    p += fmt_dec(out + p, words);
    p = append_str(out, p, " bytes=");
    p += fmt_dec(out + p, bytes);
    p = append_str(out, p, " crc32=0x");
    p += fmt_hex8(out + p, crc);
    out[p++] = '\n';

    int64_t w = sys3(SYS_WRITE, 1, (int64_t)(uintptr_t)out, (int64_t)p);
    int64_t code = (w == (int64_t)p) ? 0 : 2;
    sys3(SYS_EXIT, code, 0, 0);
}
"""

SYSCALL_ISA_SPECS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("x86_64", ("--target=x86_64-unknown-linux-gnu", "-mno-sse", "-mno-mmx", "-fno-pic")),
    ("arm64", ("--target=aarch64-unknown-linux-gnu", "-mgeneral-regs-only", "-fno-pic")),
    ("riscv64", ("--target=riscv64-unknown-linux-gnu", "-march=rv64imac", "-mabi=lp64", "-fno-pic")),
)


@dataclass
class SyscallExecEntry:
    arch: str
    elf_sha256: str
    elf_bytes: int
    block_count: int
    insn_count: int
    unsupported_count: int
    read_syscalls: int
    write_syscalls: int
    exit_code: int
    stdout: str
    expected_stdout: str
    harden_error: int
    passed: bool


def _find_llvm_clang() -> str:
    if Path(_LLVM_CLANG_DEFAULT).is_file():
        return _LLVM_CLANG_DEFAULT
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("clang not found")


def _find_host_clang() -> str:
    for cand in ("/usr/bin/clang", _LLVM_CLANG_DEFAULT):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("host clang not found")


def expected_wc_output(stdin_bytes: bytes) -> str:
    lines = stdin_bytes.count(b"\n")
    words = 0
    in_word = False
    for ch in stdin_bytes:
        is_sp = ch in (0x20, 0x09, 0x0A, 0x0D)
        if not is_sp and not in_word:
            words += 1
            in_word = True
        elif is_sp:
            in_word = False
    crc = zlib.crc32(stdin_bytes) & 0xFFFFFFFF
    return f"lines={lines} words={words} bytes={len(stdin_bytes)} crc32=0x{crc:08X}\n"


def build_posix_syscall_shim_c(arch: str, pfx: str, *, deny_write: bool = False) -> str:
    """Build portable clean-room POSIX syscall bridge C harness for lifted x86_64/arm64/riscv64 ELF."""
    upfx = pfx.upper()
    deny_flag = "1" if deny_write else "0"

    if arch == "x86_64":
        cpu_ty, bus_ty, map_fn, r8_fn, w8_fn = (
            "janus_x64_cpu_t", "janus_x64_bus_t", "janus_x64_bus_map", "janus_x64_mem_r8", "janus_x64_mem_w8"
        )
        sig = "static void _janus_posix_syscall(janus_x64_cpu_t *c, uint32_t idx)"
        nr_e, a0_e, a1_e, a2_e = "c->r[0]", "c->r[7]", "c->r[6]", "c->r[2]"
        ret_set = "c->r[0] = (uint64_t)(int64_t)(res);"
        sys_read, sys_write, sys_exit, sys_exit_grp = 0, 1, 60, 231
        sp_init = "cpu.r[4] = 0x000000004000E000ull;"
    elif arch == "arm64":
        cpu_ty, bus_ty, map_fn, r8_fn, w8_fn = (
            "janus_arm64_cpu_t", "janus_arm64_bus_t", "janus_arm64_bus_map", "janus_arm64_mem_r8", "janus_arm64_mem_w8"
        )
        sig = "static void _janus_posix_syscall(janus_arm64_cpu_t *c, uint32_t idx, const char *name)"
        nr_e, a0_e, a1_e, a2_e = "c->x[8]", "c->x[0]", "c->x[1]", "c->x[2]"
        ret_set = "c->x[0] = (uint64_t)(int64_t)(res);"
        sys_read, sys_write, sys_exit, sys_exit_grp = 63, 64, 93, 94
        sp_init = "cpu.sp = 0x000000004000E000ull;"
    elif arch == "riscv64":
        cpu_ty, bus_ty, map_fn, r8_fn, w8_fn = (
            "janus_rv64_cpu_t", "janus_rv64_bus_t", "janus_rv64_bus_map", "janus_rv64_mem_r8", "janus_rv64_mem_w8"
        )
        sig = "static void _janus_posix_syscall(janus_rv64_cpu_t *c, uint32_t idx, const char *name)"
        nr_e, a0_e, a1_e, a2_e = "c->x[17]", "c->x[10]", "c->x[11]", "c->x[12]"
        ret_set = "c->x[10] = (uint64_t)(int64_t)(res);"
        sys_read, sys_write, sys_exit, sys_exit_grp = 63, 64, 93, 94
        sp_init = "cpu.x[2] = 0x000000004000E000ull;"
    else:
        raise ValueError(f"Unsupported syscall arch: {arch}")

    unused_name = "(void)name;" if arch != "x86_64" else ""

    return f"""
#include <stdio.h>
#include <string.h>

typedef struct {{
    const uint8_t *stdin_data;
    size_t stdin_len;
    size_t stdin_pos;
    uint8_t stdout_buf[4096];
    size_t stdout_len;
    uint32_t read_calls;
    uint32_t write_calls;
    int exit_called;
    int exit_code;
    int deny_write;
}} janus_posix_ctx_t;

static janus_posix_ctx_t g_posix;

{sig} {{
    {unused_name}
    if (idx != 0xFFFF0000u) {{ c->halted = 1; return; }}
    uint64_t nr = {nr_e};
    uint64_t a0 = {a0_e};
    uint64_t a1 = {a1_e};
    uint64_t a2 = {a2_e};
    int64_t res = -38; /* -ENOSYS */

    if (nr == {sys_read}ull) {{
        g_posix.read_calls++;
        if (a0 == 0ull) {{
            size_t avail = (g_posix.stdin_pos < g_posix.stdin_len) ? (g_posix.stdin_len - g_posix.stdin_pos) : 0u;
            size_t want = (size_t)a2;
            size_t take = (want < avail) ? want : avail;
            for (size_t i = 0u; i < take; ++i) {{
                {w8_fn}(c->bus, a1 + (uint64_t)i, g_posix.stdin_data[g_posix.stdin_pos + i]);
            }}
            g_posix.stdin_pos += take;
            res = (int64_t)take;
        }} else {{
            res = -9; /* -EBADF */
        }}
    }} else if (nr == {sys_write}ull) {{
        g_posix.write_calls++;
        if (g_posix.deny_write) {{
            res = -1; /* -EPERM */
        }} else if (a0 == 1ull || a0 == 2ull) {{
            size_t want = (size_t)a2;
            size_t room = sizeof(g_posix.stdout_buf) - g_posix.stdout_len;
            size_t take = (want < room) ? want : room;
            for (size_t i = 0u; i < take; ++i) {{
                g_posix.stdout_buf[g_posix.stdout_len++] = {r8_fn}(c->bus, a1 + (uint64_t)i);
            }}
            res = (int64_t)take;
        }} else {{
            res = -9;
        }}
    }} else if (nr == {sys_exit}ull || nr == {sys_exit_grp}ull) {{
        g_posix.exit_called = 1;
        g_posix.exit_code = (int)a0;
        c->halted = 1;
        return;
    }}
    {ret_set}
}}

int main(void) {{
    static const char INPUT_STR[] = "Any binary. Any silicon. Universally.\\nJANUS POSIX syscall bridge live across x86-64, ARM64, and RISC-V 64!\\n";
    memset(&g_posix, 0, sizeof(g_posix));
    g_posix.stdin_data = (const uint8_t *)INPUT_STR;
    g_posix.stdin_len = sizeof(INPUT_STR) - 1u;
    g_posix.deny_write = {deny_flag};

    {bus_ty} bus;
    memset(&bus, 0, sizeof(bus));
    static uint8_t img_ram[{upfx}_IMAGE_SIZE];
    static uint8_t stk_ram[0x10000];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    {map_fn}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    {map_fn}(&bus, 0x0000000040000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);

    {cpu_ty} cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.on_import = _janus_posix_syscall;
    {sp_init}

    janus_harden_reset();
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("META %u %u %d %d %d %u\\n",
           g_posix.read_calls, g_posix.write_calls, g_posix.exit_called,
           g_posix.exit_code, g_janus_harden.last_error, (unsigned)bus.fault_count);
    fwrite(g_posix.stdout_buf, 1u, g_posix.stdout_len, stdout);
    return 0;
}}
"""


def _compile_and_run(host_clang: str, c_src: str, td: Path, stem: str) -> str:
    c_path = td / f"{stem}.c"
    b_path = td / (f"{stem}.exe" if sys.platform == "win32" else stem)
    c_path.write_text(c_src, encoding="utf-8")
    proc = subprocess.run(
        [
            host_clang, "-O2", "-Wall", "-Wextra",
            "-Wno-unused-function", "-Wno-parentheses-equality", "-Wno-unused-const-variable",
            str(c_path), "-o", str(b_path),
        ],
        capture_output=True,
        text=True,
        timeout=45,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Host compile failed ({stem}):\n{proc.stderr}")
    run = subprocess.run([str(b_path)], capture_output=True, text=True, timeout=20, check=True)
    return run.stdout


def verify_posix_syscall_userspace_exec(isas: Sequence[str] | None = None) -> Dict[str, Any]:
    """Compile, lift, harden, and run real syscall-issuing static Linux CLI binaries across 3 ISAs."""
    llvm_clang = _find_llvm_clang()
    host_clang = _find_host_clang()
    sample_stdin = (
        b"Any binary. Any silicon. Universally.\n"
        b"JANUS POSIX syscall bridge live across x86-64, ARM64, and RISC-V 64!\n"
    )
    expected = expected_wc_output(sample_stdin)

    selected = [(a, fl) for a, fl in SYSCALL_ISA_SPECS if isas is None or a in isas]
    entries: List[SyscallExecEntry] = []
    negative_control: Dict[str, Any] = {}
    mutation_control: Dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="janus_posix_exec_") as td_str:
        td = Path(td_str)
        src_c = td / "janus_wc.c"
        src_c.write_text(LINUX_CLI_WC_C, encoding="utf-8")

        for arch, tflags in selected:
            obj = td / f"janus_wc_{arch}.o"
            cc = subprocess.run(
                [llvm_clang, *tflags, *_COMMON_FLAGS, "-c", str(src_c), "-o", str(obj)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if cc.returncode != 0:
                raise RuntimeError(f"LLVM compile failed for {arch}:\n{cc.stderr}")

            raw = obj.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            drv = safe_load_driver_bytes(raw, name=obj.name)
            assert drv.imports == [], f"Unexpected imports in {arch}: {drv.imports}"

            pfx = f"posix_wc_{arch}"
            lift = lift_any_driver(drv, prefix=pfx, strict=True)
            assert len(lift.unsupported) == 0, f"Unsupported opcodes in {arch}: {lift.unsupported}"

            h1 = harden_lifted_c(lift)
            h2 = harden_lifted_c(h1.lift)
            assert h1.lift.c_source == h2.lift.c_source

            out_raw = _compile_and_run(
                host_clang,
                h1.lift.c_source + build_posix_syscall_shim_c(arch, pfx, deny_write=False),
                td,
                f"run_{pfx}",
            )
            first_nl = out_raw.index("\n")
            meta = out_raw[:first_nl].split()
            captured_stdout = out_raw[first_nl + 1:]
            r_calls, w_calls, ex_called, ex_code, h_err, faults = (
                int(meta[1]), int(meta[2]), int(meta[3]), int(meta[4]), int(meta[5]), int(meta[6])
            )
            ok = (
                r_calls >= 2
                and w_calls == 1
                and ex_called == 1
                and ex_code == 0
                and h_err == 0
                and faults == 0
                and captured_stdout == expected
            )
            entries.append(
                SyscallExecEntry(
                    arch=arch,
                    elf_sha256=sha,
                    elf_bytes=len(raw),
                    block_count=lift.block_count,
                    insn_count=lift.insn_count,
                    unsupported_count=len(lift.unsupported),
                    read_syscalls=r_calls,
                    write_syscalls=w_calls,
                    exit_code=ex_code,
                    stdout=captured_stdout,
                    expected_stdout=expected,
                    harden_error=h_err,
                    passed=ok,
                )
            )

            # Negative control (blocked SYS_write) + Mutation control on x86_64
            if not negative_control and arch == selected[0][0]:
                neg_raw = _compile_and_run(
                    host_clang,
                    h1.lift.c_source + build_posix_syscall_shim_c(arch, pfx, deny_write=True),
                    td,
                    f"neg_{pfx}",
                )
                n_nl = neg_raw.index("\n")
                n_meta = neg_raw[:n_nl].split()
                n_stdout = neg_raw[n_nl + 1:]
                negative_control = {
                    "arch": arch,
                    "exit_code": int(n_meta[4]),
                    "stdout_len": len(n_stdout),
                    "blocked_caught": (int(n_meta[4]) == 2 and len(n_stdout) == 0),
                }

                # Mutation control: corrupt CRC-32 polynomial in executable lifted C
                mut_lines = []
                mutated = False
                for ln in h1.lift.c_source.splitlines():
                    st = ln.lstrip()
                    if not st.startswith("/*") and not st.startswith("//"):
                        new_ln = re.sub(r"0x[eE][dD][bB]88320([uU][lL]*)", r"0xedb88321\1", ln)
                        if new_ln != ln:
                            ln = new_ln
                            mutated = True
                    mut_lines.append(ln)
                assert mutated
                mut_raw = _compile_and_run(
                    host_clang,
                    "\n".join(mut_lines) + build_posix_syscall_shim_c(arch, pfx, deny_write=False),
                    td,
                    f"mut_{pfx}",
                )
                m_stdout = mut_raw[mut_raw.index("\n") + 1:]
                mutation_control = {
                    "arch": arch,
                    "expected_stdout": expected,
                    "mutated_stdout": m_stdout,
                    "diverged_caught": m_stdout != expected,
                }

    passed = (
        len(entries) == len(selected)
        and all(e.passed for e in entries)
        and bool(negative_control.get("blocked_caught"))
        and bool(mutation_control.get("diverged_caught"))
    )
    return {
        "passed": passed,
        "total_executables": len(entries),
        "passed_executables": sum(1 for e in entries if e.passed),
        "expected_stdout": expected,
        "negative_control": negative_control,
        "mutation_control": mutation_control,
        "entries": [asdict(e) for e in entries],
    }
