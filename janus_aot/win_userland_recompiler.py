"""Pass 38: Windows PE32 / PE32+ Userland .exe / .dll Recompiler (MS x64 & x86 cdecl/stdcall).

Extends JANUS-AOT userland recompilation to Windows userland PE32+ (`x86_64`, Microsoft
x64 ABI: `RCX`/`RDX`/`R8`/`R9` + 32-byte shadow space) and Windows PE32 (`x86_32`,
`cdecl`/`stdcall` with 32-to-64 pointer marshaling across a dedicated 32-bit guest
virtual arena) with `msvcrt.dll` / `ucrtbase.dll` / `kernel32.dll` IAT thunks:
  - Compiles real unseen Windows C CLI utilities and compute DLLs with Homebrew LLVM-23
    (`-target x86_64-pc-windows-msvc` and `-target i686-pc-windows-msvc`) + `lld-link`
    carrying genuine PE IAT entries (`KERNEL32.dll`, `msvcrt.dll`).
  - Lifts strictly (`0` unsupported instructions), optionally applies `--harden`, and:
    1. Executes both lifted Windows PE32+ (`x86_64`) and PE32 (`x86_32`) userland
       binaries LIVE bit-exact on Apple Silicon ARM64 (`JANUS_NO_ROSETTA=1`), including
       re-entrant MS x64 `qsort` callbacks, Win32 `HeapAlloc`/`HeapFree`/`WriteFile`/
       `GetStdHandle`, and `msvcrt` `snprintf`/`printf`, plus live 1-byte mutation controls.
    2. Emits a genuine, W^X-clean native **Windows 11 ARM64 PE32+ `.exe`**
       (`Machine=0xAA64`, `Subsystem=3` CUI, `NX_COMPAT | DYNAMIC_BASE | HIGH_ENTROPY_VA`),
       audited by `pefile` with an RWX mutation control.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

import pefile

from .formats import LoadedDriver, load_driver_bytes
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver
from .universal_hardening_and_raw_flash import harden_lifted_c
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang, _find_llvm_clang


def _find_lld_link() -> Optional[str]:
    for cand in (
        "/opt/homebrew/bin/lld-link",
        "/opt/homebrew/opt/lld/bin/lld-link",
        "/opt/homebrew/opt/llvm/bin/lld-link",
        shutil.which("lld-link") or "",
    ):
        if cand and Path(cand).is_file():
            return cand
    return None


def _build_minimal_import_lib(
    llvm_lib: str,
    dll_name: str,
    symbols: List[Tuple[str, bool]],
    arch_machine: str,
    out_lib: Path,
) -> None:
    """Create a clean-room Windows `.lib` import library via `llvm-dlltool` / `llvm-lib`."""
    def_path = out_lib.with_suffix(".def")
    lines = [f"LIBRARY {dll_name}", "EXPORTS"]
    for sym, _is_stdcall in symbols:
        lines.append(f"    {sym}")
    def_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(
        [llvm_lib, f"/def:{def_path}", f"/machine:{arch_machine}", f"/out:{out_lib}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _find_llvm_lib() -> Optional[str]:
    for cand in (
        "/opt/homebrew/opt/llvm/bin/llvm-lib",
        "/opt/homebrew/bin/llvm-lib",
        shutil.which("llvm-lib") or "",
    ):
        if cand and Path(cand).is_file():
            return cand
    return None


# ============================================================================
# 1. Windows PE32+ (x86_64, MS x64 ABI) Userland Runtime & IAT Thunk Engine
# ============================================================================

def _emit_win_x64_thunk_case(norm: str) -> str:
    """Emit C99 MS-x64 ABI (RCX, RDX, R8, R9, stack[RSP+0x28..]) thunk for Windows IAT imports."""
    if norm == "malloc":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)malloc((size_t)rcx);"
    if norm == "calloc":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)calloc((size_t)rcx, (size_t)rdx);"
    if norm == "realloc":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)realloc(janus_w_ptr(rcx), (size_t)rdx);"
    if norm == "free":
        return "free(janus_w_ptr(rcx)); c->r[X64_RAX] = 0ull;"
    if norm == "memcpy":
        return "void *_r = memcpy(janus_w_ptr(rcx), janus_w_ptr(rdx), (size_t)r8); c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
    if norm == "memmove":
        return "void *_r = memmove(janus_w_ptr(rcx), janus_w_ptr(rdx), (size_t)r8); c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
    if norm == "memset":
        return "void *_r = memset(janus_w_ptr(rcx), (int)(unsigned char)rdx, (size_t)r8); c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
    if norm == "memcmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)memcmp(janus_w_ptr(rcx), janus_w_ptr(rdx), (size_t)r8);"
    if norm in ("strlen", "lstrlenA"):
        return "c->r[X64_RAX] = (uint64_t)strlen((const char *)janus_w_ptr(rcx));"
    if norm == "strcmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strcmp((const char *)janus_w_ptr(rcx), (const char *)janus_w_ptr(rdx));"
    if norm == "strncmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strncmp((const char *)janus_w_ptr(rcx), (const char *)janus_w_ptr(rdx), (size_t)r8);"
    if norm == "strcpy":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strcpy((char *)janus_w_ptr(rcx), (const char *)janus_w_ptr(rdx));"
    if norm == "strncpy":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strncpy((char *)janus_w_ptr(rcx), (const char *)janus_w_ptr(rdx), (size_t)r8);"
    if norm == "strchr":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strchr((const char *)janus_w_ptr(rcx), (int)(int32_t)rdx);"
    if norm == "strstr":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strstr((const char *)janus_w_ptr(rcx), (const char *)janus_w_ptr(rdx));"
    if norm == "strtol":
        return "char *_ep = NULL; long _v = strtol((const char *)janus_w_ptr(rcx), rdx ? &_ep : NULL, (int)r8); if (rdx) { uint64_t _ev = (uint64_t)(uintptr_t)_ep; memcpy(janus_w_ptr(rdx), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)(int64_t)_v;"
    if norm == "strtoul":
        return "char *_ep = NULL; unsigned long _v = strtoul((const char *)janus_w_ptr(rcx), rdx ? &_ep : NULL, (int)r8); if (rdx) { uint64_t _ev = (uint64_t)(uintptr_t)_ep; memcpy(janus_w_ptr(rdx), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)_v;"
    if norm == "qsort":
        return (
            "uint64_t _prev = g_win_cb_va; g_win_cb_va = r9; "
            "qsort(janus_w_ptr(rcx), (size_t)rdx, (size_t)r8, janus_win_qsort_tramp); "
            "g_win_cb_va = _prev; c->r[X64_RAX] = 0ull;"
        )
    if norm in ("printf", "janus_win_printf"):
        return (
            "char _buf[4096]; int _n = janus_msx64_vformat(_buf, sizeof(_buf), (const char *)janus_w_ptr(rcx), c, 1); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), stdout); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_n;"
        )
    if norm == "fprintf":
        return (
            "FILE *_f = (FILE *)janus_w_ptr(rcx); "
            "char _buf[4096]; int _n = janus_msx64_vformat(_buf, sizeof(_buf), (const char *)janus_w_ptr(rdx), c, 2); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), _f ? _f : stdout); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_n;"
        )
    if norm in ("snprintf", "_snprintf"):
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_msx64_vformat((char *)janus_w_ptr(rcx), (size_t)rdx, (const char *)janus_w_ptr(r8), c, 3);"
    if norm == "sprintf":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_msx64_vformat((char *)janus_w_ptr(rcx), 65536u, (const char *)janus_w_ptr(rdx), c, 2);"
    if norm == "__stdio_common_vfprintf":
        return (
            "FILE *_f = (FILE *)janus_w_ptr(rdx); "
            "const char *_fmt = (const char *)janus_w_ptr(r8); "
            "uint64_t _va = janus_msx64_arg(c, 4); "
            "char _buf[4096]; int _n = janus_msx64_vformat_valist(_buf, sizeof(_buf), _fmt, c->bus, _va); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), _f ? _f : stdout); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_n;"
        )
    if norm in ("__stdio_common_vsprintf", "__stdio_common_vsnprintf_s"):
        return (
            "char *_dst = (char *)janus_w_ptr(rdx); size_t _cap = (size_t)r8; "
            "const char *_fmt = (const char *)janus_w_ptr(r9); "
            "uint64_t _va = janus_msx64_arg(c, 5); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)janus_msx64_vformat_valist(_dst, _cap, _fmt, c->bus, _va);"
        )
    if norm == "__acrt_iob_func":
        return "FILE *_io = (rcx == 0ull) ? stdin : ((rcx == 1ull) ? stdout : stderr); c->r[X64_RAX] = (uint64_t)(uintptr_t)_io;"
    if norm == "fopen":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)fopen((const char *)janus_w_ptr(rcx), (const char *)janus_w_ptr(rdx));"
    if norm == "fread":
        return "c->r[X64_RAX] = (uint64_t)fread(janus_w_ptr(rcx), (size_t)rdx, (size_t)r8, (FILE *)janus_w_ptr(r9));"
    if norm == "fwrite":
        return "c->r[X64_RAX] = (uint64_t)fwrite(janus_w_ptr(rcx), (size_t)rdx, (size_t)r8, (FILE *)janus_w_ptr(r9));"
    if norm == "fclose":
        return "FILE *_f = (FILE *)janus_w_ptr(rcx); c->r[X64_RAX] = (uint64_t)(int64_t)(_f ? fclose(_f) : 0);"
    if norm == "fflush":
        return "FILE *_f = (FILE *)janus_w_ptr(rcx); c->r[X64_RAX] = (uint64_t)(int64_t)fflush(_f);"
    if norm == "setvbuf":
        return "c->r[X64_RAX] = 0ull;"
    if norm == "fputs":
        return "FILE *_f = (FILE *)janus_w_ptr(rdx); c->r[X64_RAX] = (uint64_t)(int64_t)fputs((const char *)janus_w_ptr(rcx), _f ? _f : stdout);"
    if norm == "puts":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)puts((const char *)janus_w_ptr(rcx));"
    if norm == "putchar":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)putchar((int)(unsigned char)rcx);"
    if norm == "fgets":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)fgets((char *)janus_w_ptr(rcx), (int)rdx, (FILE *)janus_w_ptr(r8));"
    if norm == "__p___argc":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)&g_win_argc;"
    if norm == "__p___argv":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)&g_win_argv;"
    if norm == "__p__environ":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)&g_win_envp;"
    if norm == "__p__commode":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)&g_win_commode;"
    if norm == "__p__fmode":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)&g_win_fmode;"
    if norm in ("_initterm", "_initterm_e"):
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_win_initterm(rcx, rdx, c->bus, c->on_import);"
    if norm in (
        "_configure_narrow_argv", "_initialize_narrow_environment", "_set_new_mode",
        "_configthreadlocale", "__setusermatherr", "_set_app_type",
        "_set_invalid_parameter_handler", "_cexit", "_crt_atexit", "signal",
        "__C_specific_handler", "InitializeCriticalSection", "DeleteCriticalSection",
        "EnterCriticalSection", "LeaveCriticalSection", "SetUnhandledExceptionFilter",
        "Sleep", "GetLastError", "SetLastError",
    ):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "TlsAlloc":
        return "uint32_t _s = (g_win_tls_next < 64u) ? g_win_tls_next++ : 0xFFFFFFFFu; c->r[X64_RAX] = (uint64_t)_s;"
    if norm == "TlsGetValue":
        return "c->r[X64_RAX] = (rcx < 64ull) ? g_win_tls[rcx] : 0ull;"
    if norm == "TlsSetValue":
        return "if (rcx < 64ull) g_win_tls[rcx] = rdx; c->r[X64_RAX] = 1ull;"
    if norm == "VirtualQuery":
        return (
            "uint64_t _mbi[6] = { rcx & ~0xFFFull, rcx & ~0xFFFull, 0x40ull, 0x100000ull, 0x0000004000001000ull, 0x20000ull }; "
            "size_t _cp = ((size_t)r8 < sizeof(_mbi)) ? (size_t)r8 : sizeof(_mbi); "
            "if (rdx) memcpy(janus_w_ptr(rdx), _mbi, _cp); c->r[X64_RAX] = (uint64_t)_cp;"
        )
    if norm == "VirtualProtect":
        return "if (r9) { uint32_t _old = 0x40u; memcpy(janus_w_ptr(r9), &_old, 4u); } c->r[X64_RAX] = 1ull;"
    if norm == "GetProcessHeap":
        return "c->r[X64_RAX] = 0x10000001ull;"
    if norm == "HeapAlloc":
        return "size_t _sz = (size_t)r8; void *_p = ((rdx & 8u) ? calloc(1u, _sz) : malloc(_sz)); c->r[X64_RAX] = (uint64_t)(uintptr_t)_p;"
    if norm == "HeapReAlloc":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)realloc(janus_w_ptr(r8), (size_t)r9);"
    if norm == "HeapFree":
        return "free(janus_w_ptr(r8)); c->r[X64_RAX] = 1ull;"
    if norm == "GetStdHandle":
        return "c->r[X64_RAX] = (rcx == 0xFFFFFFF5ull || (int32_t)rcx == -11) ? 1ull : ((rcx == 0xFFFFFFF4ull || (int32_t)rcx == -12) ? 2ull : 0ull);"
    if norm == "WriteFile":
        return (
            "FILE *_f = (rcx == 2ull) ? stderr : stdout; "
            "size_t _nw = fwrite(janus_w_ptr(rdx), 1u, (size_t)(uint32_t)r8, _f); "
            "if (r9) { uint32_t _w32 = (uint32_t)_nw; memcpy(janus_w_ptr(r9), &_w32, 4u); } "
            "c->r[X64_RAX] = 1ull;"
        )
    if norm == "GetTickCount":
        return "c->r[X64_RAX] = 123456ull;"
    if norm in ("ExitProcess", "exit", "_exit"):
        return "fflush(stdout); fflush(stderr); exit((int)(uint32_t)rcx);"
    if norm == "abort":
        return "abort();"
    return f'fprintf(stderr, "JANUS_WIN_UNBOUND_IMPORT {norm}\\n"); c->halted = 1; return;'


_WIN32_SUPPORTED_IMPORTS = frozenset({
    "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp",
    "GetProcessHeap", "HeapAlloc", "HeapFree", "GetStdHandle", "WriteFile",
    "lstrlenA", "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "qsort",
    "ExitProcess", "exit", "_exit", "abort", "fflush", "setvbuf", "fopen", "fread",
    "fwrite", "fclose", "fputs", "puts", "putchar",
    "DeleteCriticalSection", "EnterCriticalSection", "InitializeCriticalSection",
    "LeaveCriticalSection", "GetLastError", "SetLastError", "SetUnhandledExceptionFilter",
    "Sleep", "TlsAlloc", "TlsGetValue", "TlsSetValue", "VirtualProtect", "VirtualQuery",
    "__p__environ", "__p___argc", "__p___argv", "__p__commode", "__p__fmode",
    "_set_new_mode", "_configthreadlocale", "__setusermatherr", "_cexit",
    "_configure_narrow_argv", "_crt_atexit", "_initialize_narrow_environment",
    "_initterm", "_initterm_e", "_set_app_type", "_set_invalid_parameter_handler",
    "signal", "__acrt_iob_func", "__stdio_common_vfprintf", "__stdio_common_vsprintf",
})


def is_win_import_supported(raw_name: str, *, arch: str = "x86_64") -> bool:
    """Return True if Windows userland thunk tables for `arch` (`x86_64` or `x86_32`) implement `raw_name`."""
    base = raw_name.split("@", 1)[0]
    norm = base.lstrip("_")
    if arch == "x86_32":
        return base in _WIN32_SUPPORTED_IMPORTS or norm in _WIN32_SUPPORTED_IMPORTS
    return ("JANUS_WIN_UNBOUND_IMPORT" not in _emit_win_x64_thunk_case(base)) or ("JANUS_WIN_UNBOUND_IMPORT" not in _emit_win_x64_thunk_case(norm))


def _build_win_x64_host_harness_c(driver: LoadedDriver, *, pfx: str, harden: bool = False) -> str:
    upfx = pfx.upper()
    lines: List[str] = [
        "/* JANUS-AOT Windows PE32+ (MS x64 ABI) Userland Recompiler Host Runner */",
        "#include <ctype.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        f'#include "{pfx}_lifted.c"',
        "",
        "static uint8_t *g_win_img = NULL;",
        "static uint8_t g_win_stack[256 * 1024] __attribute__((aligned(16)));",
        "static uint64_t g_win_cb_calls = 0ull;",
        "static janus_x64_bus_t *g_win_cb_bus = NULL;",
        "static void (*g_win_cb_on_import)(janus_x64_cpu_t *, uint32_t) = NULL;",
        "static uint64_t g_win_cb_va = 0ull;",
        "static int g_win_cb_depth = 0;",
        "static uint8_t g_win_cb_stacks[4][32 * 1024] __attribute__((aligned(16)));",
        "static int g_win_argc = 1;",
        "static char **g_win_argv = NULL;",
        "static char *g_win_empty_env[2] = { NULL, NULL };",
        "static char **g_win_envp = g_win_empty_env;",
        "static int g_win_commode = 0;",
        "static int g_win_fmode = 0;",
        "static uint64_t g_win_tls[64];",
        "static uint32_t g_win_tls_next = 1u;",
        "",
        f"static inline void *janus_w_ptr(uint64_t va) {{",
        "    if (va == 0ull) return NULL;",
        f"    if (va >= {upfx}_IMAGE_BASE && va < ({upfx}_IMAGE_BASE + (uint64_t){upfx}_IMAGE_SIZE)) {{",
        f"        return (void *)(g_win_img + (va - {upfx}_IMAGE_BASE));",
        "    }",
        "    return (void *)(uintptr_t)va;",
        "}",
        "static uint64_t janus_w_mem_r(janus_x64_bus_t *bus, uint64_t addr, int width) {",
        "    (void)bus; void *p = janus_w_ptr(addr); if (!p) return 0ull;",
        "    uint64_t v = 0ull;",
        "    if (width == 1) { uint8_t x=0; memcpy(&x, p, 1); v=x; }",
        "    else if (width == 2) { uint16_t x=0; memcpy(&x, p, 2); v=x; }",
        "    else if (width == 4) { uint32_t x=0; memcpy(&x, p, 4); v=x; }",
        "    else { memcpy(&v, p, 8); }",
        "    return v;",
        "}",
        "static void janus_w_mem_w(janus_x64_bus_t *bus, uint64_t addr, uint64_t val, int width) {",
        "    (void)bus; void *p = janus_w_ptr(addr); if (!p) return;",
        "    if (width == 1) { uint8_t x=(uint8_t)val; memcpy(p, &x, 1); }",
        "    else if (width == 2) { uint16_t x=(uint16_t)val; memcpy(p, &x, 2); }",
        "    else if (width == 4) { uint32_t x=(uint32_t)val; memcpy(p, &x, 4); }",
        "    else { memcpy(p, &val, 8); }",
        "}",
        "static uint32_t janus_w_pin(janus_x64_bus_t *b, uint16_t p, int w) { (void)b;(void)p;(void)w; return 0u; }",
        "static void janus_w_pout(janus_x64_bus_t *b, uint16_t p, uint32_t v, int w) { (void)b;(void)p;(void)v;(void)w; }",
        "",
        "static int janus_win_qsort_tramp(const void *a, const void *b) {",
        "    int d = g_win_cb_depth; if (d < 0 || d >= 4) return 0;",
        "    g_win_cb_depth++; g_win_cb_calls++;",
        "    janus_x64_cpu_t sub; memset(&sub, 0, sizeof(sub));",
        "    sub.bus = g_win_cb_bus; sub.on_import = g_win_cb_on_import;",
        "    sub.r[X64_RSP] = (uint64_t)(uintptr_t)(g_win_cb_stacks[d] + sizeof(g_win_cb_stacks[d]) - 64u);",
        "    sub.r[X64_RCX] = (uint64_t)(uintptr_t)a;",
        "    sub.r[X64_RDX] = (uint64_t)(uintptr_t)b;",
        f"    {pfx}_call(&sub, g_win_cb_va);",
        "    g_win_cb_depth--;",
        "    return (int)(int32_t)sub.r[X64_RAX];",
        "}",
        "",
        "static uint64_t janus_msx64_arg(const janus_x64_cpu_t *c, int idx) {",
        "    if (idx == 0) return c->r[X64_RCX];",
        "    if (idx == 1) return c->r[X64_RDX];",
        "    if (idx == 2) return c->r[X64_R8];",
        "    if (idx == 3) return c->r[X64_R9];",
        "    /* Return addr at [RSP], 32-byte shadow space at [RSP+8..RSP+0x27], 5th arg at [RSP+0x28] */",
        "    return janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull + (uint64_t)idx * 8ull);",
        "}",
        "static int janus_msx64_vformat(char *dst, size_t cap, const char *fmt, const janus_x64_cpu_t *c, int arg_start) {",
        "    int ai = arg_start; size_t pos = 0u; if (!fmt) return 0;",
        "    const char *p = fmt;",
        "    while (*p) {",
        "        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }",
        "        const char *st = p++;",
        "        if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }",
        '        while (*p && strchr("-+ #0", *p)) p++;',
        "        while (*p && isdigit((unsigned char)*p)) p++;",
        "        if (*p == '.') { p++; while (*p && isdigit((unsigned char)*p)) p++; }",
        "        int lcnt = 0; while (*p == 'l') { lcnt++; p++; }",
        "        if (*p == 'z' || *p == 'j') { lcnt = 2; p++; }",
        "        char conv = *p ? *p++ : '\\0';",
        "        size_t sl = (size_t)(p - st); char sp[64]; if (sl >= sizeof(sp)) sl = sizeof(sp) - 1u;",
        "        memcpy(sp, st, sl); sp[sl] = '\\0';",
        "        char tmp[256]; int n = 0;",
        "        uint64_t v = janus_msx64_arg(c, ai++);",
        "        if (conv == 'd' || conv == 'i') { n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (long long)v) : snprintf(tmp, sizeof(tmp), sp, (int)(int32_t)v); }",
        "        else if (conv == 'u' || conv == 'x' || conv == 'X') { n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (unsigned long long)v) : snprintf(tmp, sizeof(tmp), sp, (unsigned int)(uint32_t)v); }",
        "        else if (conv == 's') { const char *s = (const char *)janus_w_ptr(v); n = snprintf(tmp, sizeof(tmp), sp, s ? s : \"(null)\"); }",
        "        else { tmp[0] = conv; tmp[1] = '\\0'; n = conv ? 1 : 0; }",
        "        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }",
        "    }",
        "    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\\0';",
        "    return (int)pos;",
        "}",
        "static int janus_msx64_vformat_valist(char *dst, size_t cap, const char *fmt, janus_x64_bus_t *bus, uint64_t va_ptr) {",
        "    int ai = 0; size_t pos = 0u; if (!fmt) return 0;",
        "    const char *p = fmt;",
        "    while (*p) {",
        "        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }",
        "        const char *st = p++;",
        "        if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }",
        '        while (*p && strchr("-+ #0", *p)) p++;',
        "        while (*p && isdigit((unsigned char)*p)) p++;",
        "        if (*p == '.') { p++; while (*p && isdigit((unsigned char)*p)) p++; }",
        "        int lcnt = 0; while (*p == 'l') { lcnt++; p++; }",
        "        if (*p == 'z' || *p == 'j' || *p == 'I') { lcnt = 2; p++; if (*p == '6' && p[1] == '4') p += 2; }",
        "        char conv = *p ? *p++ : '\\0';",
        "        size_t sl = (size_t)(p - st); char sp[64]; if (sl >= sizeof(sp)) sl = sizeof(sp) - 1u;",
        "        memcpy(sp, st, sl); sp[sl] = '\\0';",
        "        char tmp[512]; int n = 0;",
        "        uint64_t v = janus_x64_mem_r64(bus, va_ptr + (uint64_t)(ai++) * 8ull);",
        "        if (conv == 'd' || conv == 'i') { n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (long long)v) : snprintf(tmp, sizeof(tmp), sp, (int)(int32_t)v); }",
        "        else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') { n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (unsigned long long)v) : snprintf(tmp, sizeof(tmp), sp, (unsigned int)(uint32_t)v); }",
        "        else if (conv == 'c') { n = snprintf(tmp, sizeof(tmp), sp, (int)(unsigned char)v); }",
        "        else if (conv == 'f' || conv == 'g' || conv == 'e') { double dv; memcpy(&dv, &v, 8u); n = snprintf(tmp, sizeof(tmp), sp, dv); }",
        "        else if (conv == 's') { const char *s = (const char *)janus_w_ptr(v); n = snprintf(tmp, sizeof(tmp), sp, s ? s : \"(null)\"); }",
        "        else { tmp[0] = conv; tmp[1] = '\\0'; n = conv ? 1 : 0; }",
        "        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }",
        "    }",
        "    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\\0';",
        "    return (int)pos;",
        "}",
        "static int janus_win_initterm(uint64_t start_va, uint64_t end_va, janus_x64_bus_t *bus, void (*on_imp)(janus_x64_cpu_t *, uint32_t)) {",
        "    for (uint64_t p = start_va; p < end_va; p += 8ull) {",
        "        uint64_t fn = janus_x64_mem_r64(bus, p);",
        "        if (fn == 0ull) continue;",
        "        janus_x64_cpu_t sub; memset(&sub, 0, sizeof(sub));",
        "        sub.bus = bus; sub.on_import = on_imp;",
        "        sub.r[X64_RSP] = (uint64_t)(uintptr_t)(g_win_cb_stacks[3] + sizeof(g_win_cb_stacks[3]) - 64u);",
        f"        {pfx}_call(&sub, fn);",
        "    }",
        "    return 0;",
        "}",
        "",
        "static void janus_win_on_import(janus_x64_cpu_t *c, uint32_t idx) {",
        "    uint64_t rcx = c->r[X64_RCX], rdx = c->r[X64_RDX], r8 = c->r[X64_R8], r9 = c->r[X64_R9];",
        "    (void)rcx; (void)rdx; (void)r8; (void)r9;",
        "    switch (idx) {",
    ]
    for ie in driver.imports:
        body = _emit_win_x64_thunk_case(ie.name)
        lines.append(f"        case {ie.index}u: /* {ie.dll}!{ie.name} */ {{ {body} break; }}")
    lines.extend([
        "        default: c->halted = 1; return;",
        "    }",
        "    c->rip = x64_pop64(c);",
        "}",
        "",
        "int main(int argc, char **argv) {",
        "    g_win_argc = argc; g_win_argv = argv;",
        f"    g_win_img = (uint8_t *)calloc(1u, {upfx}_IMAGE_SIZE);",
        f"    memcpy(g_win_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);",
    ])
    if harden:
        lines.append("    janus_harden_reset();")
        lines.append("    janus_harden_set_mmio_window(0ull, 0xFFFFFFFFFFFFFFFFull);")
        lines.append("    janus_harden_set_max_blocks(50000000ull);")
    lines.extend([
        "    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));",
        f"    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_win_img, JANUS_MEM_RAM);",
        "    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_win_stack, sizeof(g_win_stack), g_win_stack, JANUS_MEM_RAM);",
        "    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_win_cb_stacks, sizeof(g_win_cb_stacks), (uint8_t *)g_win_cb_stacks, JANUS_MEM_RAM);",
        "    janus_x64_bus_map(&bus, 0x1000ull, 0xFFFFFFFFFFFFE000ull, NULL, JANUS_MEM_MMIO);",
        "    bus.mmio_read = janus_w_mem_r; bus.mmio_write = janus_w_mem_w;",
        "    bus.port_in = janus_w_pin; bus.port_out = janus_w_pout;",
        "    g_win_cb_bus = &bus; g_win_cb_on_import = janus_win_on_import;",
        "    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "    cpu.bus = &bus; cpu.on_import = janus_win_on_import;",
        "    cpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_win_stack + sizeof(g_win_stack) - 64u);",
        f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);",
        "    int rc = (cpu.halted || bus.trap_count > 0u) ? 124 : (int)(int32_t)cpu.r[X64_RAX];",
        "    free(g_win_img);",
        "    return rc;",
        "}",
    ])
    return "\n".join(lines) + "\n"


# ============================================================================
# 2. Windows PE32 (x86_32, cdecl/stdcall + 32-to-64 Guest Arena Marshaling)
# ============================================================================

def _build_win_x86_host_harness_c(driver: LoadedDriver, *, pfx: str, harden: bool = False) -> str:
    """Emit C99 32-to-64 marshaled runner for Windows PE32 (x86_32) executables."""
    upfx = pfx.upper()
    lines: List[str] = [
        "/* JANUS-AOT Windows PE32 (x86_32 cdecl/stdcall) 32-to-64 Marshaled Runner */",
        "#include <ctype.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        f'#include "{pfx}_lifted.c"',
        "",
        "#define WIN32_ARENA_BASE  0x20000000u",
        "#define WIN32_ARENA_SIZE  (4u * 1024u * 1024u)",
        "#define WIN32_STACK_BASE  0x30000000u",
        "#define WIN32_STACK_SIZE  (256u * 1024u)",
        "#define WIN32_CBSTK_BASE  0x31000000u",
        "#define WIN32_CBSTK_SIZE  (64u * 1024u)",
        "static uint8_t *g_w32_img = NULL;",
        "static uint8_t g_w32_arena[WIN32_ARENA_SIZE];",
        "static uint8_t g_w32_stack[WIN32_STACK_SIZE];",
        "static uint8_t g_w32_cbstk[WIN32_CBSTK_SIZE];",
        "static uint32_t g_w32_heap_bump = 0x1000u;",
        "static uint32_t g_w32_argc_va = WIN32_ARENA_BASE + 0x100u;",
        "static uint32_t g_w32_argv_ptr_va = WIN32_ARENA_BASE + 0x104u;",
        "static uint32_t g_w32_envp_ptr_va = WIN32_ARENA_BASE + 0x108u;",
        "static uint32_t g_w32_commode_va = WIN32_ARENA_BASE + 0x10Cu;",
        "static uint32_t g_w32_fmode_va = WIN32_ARENA_BASE + 0x110u;",
        "static uint32_t g_w32_tls[64];",
        "static uint32_t g_w32_tls_next = 1u;",
        "static FILE *g_w32_files[64];",
        "static uint32_t g_w32_file_cnt = 4u;",
        "static janus_bus_t *g_w32_cb_bus = NULL;",
        "static void (*g_w32_cb_on_import)(janus_x86_cpu_t *, uint32_t) = NULL;",
        "static uint32_t g_w32_cb_va = 0u;",
        "",
        f"static void *w32_ptr(uint32_t va) {{",
        "    if (va == 0u) return NULL;",
        f"    if (va >= {upfx}_IMAGE_BASE && va < ({upfx}_IMAGE_BASE + {upfx}_IMAGE_SIZE)) return g_w32_img + (va - {upfx}_IMAGE_BASE);",
        "    if (va >= WIN32_ARENA_BASE && va < (WIN32_ARENA_BASE + WIN32_ARENA_SIZE)) return g_w32_arena + (va - WIN32_ARENA_BASE);",
        "    if (va >= WIN32_STACK_BASE && va < (WIN32_STACK_BASE + WIN32_STACK_SIZE)) return g_w32_stack + (va - WIN32_STACK_BASE);",
        "    if (va >= WIN32_CBSTK_BASE && va < (WIN32_CBSTK_BASE + WIN32_CBSTK_SIZE)) return g_w32_cbstk + (va - WIN32_CBSTK_BASE);",
        "    return NULL;",
        "}",
        "static uint32_t w32_host_to_va(const void *p) {",
        "    const uint8_t *b = (const uint8_t *)p;",
        "    if (!b) return 0u;",
        "    if (b >= g_w32_arena && b < g_w32_arena + WIN32_ARENA_SIZE) return WIN32_ARENA_BASE + (uint32_t)(b - g_w32_arena);",
        f"    if (b >= g_w32_img && b < g_w32_img + {upfx}_IMAGE_SIZE) return {upfx}_IMAGE_BASE + (uint32_t)(b - g_w32_img);",
        "    if (b >= g_w32_stack && b < g_w32_stack + WIN32_STACK_SIZE) return WIN32_STACK_BASE + (uint32_t)(b - g_w32_stack);",
        "    return 0u;",
        "}",
        "static uint32_t w32_alloc(uint32_t sz, int zero) {",
        "    uint32_t n = (sz + 15u) & ~15u; if (n == 0u) n = 16u;",
        "    if (g_w32_heap_bump + n > WIN32_ARENA_SIZE) return 0u;",
        "    uint32_t va = WIN32_ARENA_BASE + g_w32_heap_bump;",
        "    g_w32_heap_bump += n;",
        "    if (zero) memset(w32_ptr(va), 0, n);",
        "    return va;",
        "}",
        "static FILE *w32_file(uint32_t h) {",
        "    if (h == 0x1F000001u) return stdin;",
        "    if (h == 0x1F000002u) return stdout;",
        "    if (h == 0x1F000003u) return stderr;",
        "    if ((h & 0xFFFF0000u) == 0x1F000000u) { uint32_t i = h & 0xFFFFu; if (i < 64u) return g_w32_files[i]; }",
        "    return stdout;",
        "}",
        "static uint32_t w32_arg(const janus_x86_cpu_t *c, uint32_t idx) {",
        "    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + idx * 4u);",
        "}",
        "static int w32_qsort_tramp(const void *pa, const void *pb) {",
        "    janus_x86_cpu_t sub; memset(&sub, 0, sizeof(sub));",
        "    sub.bus = g_w32_cb_bus; sub.on_import = g_w32_cb_on_import;",
        "    sub.r[X86_ESP] = WIN32_CBSTK_BASE + WIN32_CBSTK_SIZE - 64u;",
        "    x86_push32(&sub, w32_host_to_va(pb));",
        "    x86_push32(&sub, w32_host_to_va(pa));",
        f"    {pfx}_call(&sub, g_w32_cb_va);",
        "    return (int)(int32_t)sub.r[X86_EAX];",
        "}",
        "static int w32_vformat_valist(char *dst, size_t cap, const char *fmt, janus_bus_t *bus, uint32_t va_ptr) {",
        "    uint32_t cur = va_ptr; size_t pos = 0u; if (!fmt) return 0;",
        "    const char *p = fmt;",
        "    while (*p) {",
        "        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }",
        "        const char *st = p++; if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }",
        '        while (*p && strchr("-+ #0", *p)) p++;',
        "        while (*p && isdigit((unsigned char)*p)) p++;",
        "        if (*p == '.') { p++; while (*p && isdigit((unsigned char)*p)) p++; }",
        "        int lcnt = 0; while (*p == 'l') { lcnt++; p++; }",
        "        if (*p == 'I' && p[1] == '6' && p[2] == '4') { lcnt = 2; p += 3; }",
        "        char conv = *p ? *p++ : '\\0';",
        "        size_t sl = (size_t)(p - st); char sp[64]; if (sl >= sizeof(sp)) sl = sizeof(sp) - 1u;",
        "        memcpy(sp, st, sl); sp[sl] = '\\0'; char tmp[512]; int n = 0;",
        "        if (conv == 'f' || conv == 'g' || conv == 'e') {",
        "            uint64_t bits = (uint64_t)janus_mem_r32(bus, cur) | ((uint64_t)janus_mem_r32(bus, cur + 4u) << 32); cur += 8u;",
        "            double dv; memcpy(&dv, &bits, 8u); n = snprintf(tmp, sizeof(tmp), sp, dv);",
        "        } else if (lcnt >= 2) {",
        "            uint64_t v = (uint64_t)janus_mem_r32(bus, cur) | ((uint64_t)janus_mem_r32(bus, cur + 4u) << 32); cur += 8u;",
        "            if (conv == 'd' || conv == 'i') n = snprintf(tmp, sizeof(tmp), sp, (long long)v);",
        "            else n = snprintf(tmp, sizeof(tmp), sp, (unsigned long long)v);",
        "        } else {",
        "            uint32_t v = janus_mem_r32(bus, cur); cur += 4u;",
        "            if (conv == 'd' || conv == 'i') n = snprintf(tmp, sizeof(tmp), sp, (int32_t)v);",
        "            else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') n = snprintf(tmp, sizeof(tmp), sp, v);",
        "            else if (conv == 'c') n = snprintf(tmp, sizeof(tmp), sp, (int)(unsigned char)v);",
        '            else if (conv == \'s\') { const char *s = (const char *)w32_ptr(v); n = snprintf(tmp, sizeof(tmp), sp, s ? s : "(null)"); }',
        "            else { tmp[0] = conv; tmp[1] = '\\0'; n = conv ? 1 : 0; }",
        "        }",
        "        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }",
        "    }",
        "    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\\0';",
        "    return (int)pos;",
        "}",
        "static void janus_w32_on_import(janus_x86_cpu_t *c, uint32_t idx) {",
        "    uint32_t a0 = w32_arg(c, 0u), a1 = w32_arg(c, 1u), a2 = w32_arg(c, 2u), a3 = w32_arg(c, 3u), a4 = w32_arg(c, 4u), a5 = w32_arg(c, 5u);",
        "    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;",
        "    uint32_t stdcall_pop = 0u;",
        "    switch (idx) {",
    ]
    for ie in driver.imports:
        raw_n = ie.name
        base = raw_n.split("@", 1)[0]
        norm = base.lstrip("_")
        pop_n = 0
        if "@" in raw_n:
            try:
                pop_n = int(raw_n.split("@", 1)[1])
            except ValueError:
                pop_n = 0
        if base == "malloc":
            body = "c->r[X86_EAX] = w32_alloc(a0, 0);"
        elif base == "calloc":
            body = "c->r[X86_EAX] = w32_alloc(a0 * a1, 1);"
        elif base == "realloc":
            body = "uint32_t _nv = w32_alloc(a1, 1); if (a0 && _nv) memcpy(w32_ptr(_nv), w32_ptr(a0), a1); c->r[X86_EAX] = _nv;"
        elif base == "free":
            body = "c->r[X86_EAX] = 0u;"
        elif base == "memcpy":
            body = "if (a0 && a1) memcpy(w32_ptr(a0), w32_ptr(a1), a2); c->r[X86_EAX] = a0;"
        elif base == "memmove":
            body = "if (a0 && a1) memmove(w32_ptr(a0), w32_ptr(a1), a2); c->r[X86_EAX] = a0;"
        elif base == "memset":
            body = "if (a0) memset(w32_ptr(a0), (int)(unsigned char)a1, a2); c->r[X86_EAX] = a0;"
        elif base == "memcmp":
            body = "c->r[X86_EAX] = (uint32_t)(int32_t)memcmp(w32_ptr(a0), w32_ptr(a1), a2);"
        elif base == "strcmp":
            body = "c->r[X86_EAX] = (uint32_t)(int32_t)strcmp((const char *)w32_ptr(a0), (const char *)w32_ptr(a1));"
        elif base == "strncmp":
            body = "c->r[X86_EAX] = (uint32_t)(int32_t)strncmp((const char *)w32_ptr(a0), (const char *)w32_ptr(a1), a2);"
        elif base == "strcpy":
            body = "strcpy((char *)w32_ptr(a0), (const char *)w32_ptr(a1)); c->r[X86_EAX] = a0;"
        elif base == "strncpy":
            body = "strncpy((char *)w32_ptr(a0), (const char *)w32_ptr(a1), a2); c->r[X86_EAX] = a0;"
        elif base == "qsort":
            body = "uint32_t _pr = g_w32_cb_va; g_w32_cb_va = a3; qsort(w32_ptr(a0), a1, a2, w32_qsort_tramp); g_w32_cb_va = _pr; c->r[X86_EAX] = 0u;"
        elif norm == "GetProcessHeap":
            body = "c->r[X86_EAX] = 0x10000001u;"
        elif norm == "HeapAlloc":
            body = "c->r[X86_EAX] = w32_alloc(a2, (a1 & 8u) != 0u); stdcall_pop = 12u;"
        elif norm == "HeapFree":
            body = "c->r[X86_EAX] = 1u; stdcall_pop = 12u;"
        elif norm == "GetStdHandle":
            body = "c->r[X86_EAX] = (a0 == 0xFFFFFFF5u) ? 1u : 2u; stdcall_pop = 4u;"
        elif norm == "WriteFile":
            body = (
                "FILE *_f = (a0 == 2u) ? stderr : stdout; "
                "size_t _nw = fwrite(w32_ptr(a1), 1u, (size_t)a2, _f); "
                "if (a3) { uint32_t _w = (uint32_t)_nw; memcpy(w32_ptr(a3), &_w, 4u); } "
                "c->r[X86_EAX] = 1u; stdcall_pop = 20u;"
            )
        elif norm in ("lstrlenA", "strlen"):
            sp = f" stdcall_pop = {pop_n}u;" if pop_n else (" stdcall_pop = 4u;" if norm == "lstrlenA" else "")
            body = f"c->r[X86_EAX] = (uint32_t)strlen((const char *)w32_ptr(a0));{sp}"
        elif base == "__p___argc":
            body = "c->r[X86_EAX] = g_w32_argc_va;"
        elif base == "__p___argv":
            body = "c->r[X86_EAX] = g_w32_argv_ptr_va;"
        elif base == "__p__environ":
            body = "c->r[X86_EAX] = g_w32_envp_ptr_va;"
        elif base == "__p__commode":
            body = "c->r[X86_EAX] = g_w32_commode_va;"
        elif base == "__p__fmode":
            body = "c->r[X86_EAX] = g_w32_fmode_va;"
        elif base == "__acrt_iob_func":
            body = "c->r[X86_EAX] = (a0 == 0u) ? 0x1F000001u : ((a0 == 1u) ? 0x1F000002u : 0x1F000003u);"
        elif base == "__stdio_common_vfprintf":
            # Win32 x86: a0,a1 = uint64 options; a2 = stream; a3 = fmt; a4 = locale; a5 = va_list
            body = (
                "FILE *_f = w32_file(a2); char _buf[4096]; "
                "int _n = w32_vformat_valist(_buf, sizeof(_buf), (const char *)w32_ptr(a3), c->bus, a5); "
                "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), _f); "
                "c->r[X86_EAX] = (uint32_t)_n;"
            )
        elif base == "__stdio_common_vsprintf":
            body = (
                "uint32_t _va = w32_arg(c, 6u); "
                "c->r[X86_EAX] = (uint32_t)w32_vformat_valist((char *)w32_ptr(a2), (size_t)a3, (const char *)w32_ptr(a4), c->bus, _va);"
            )
        elif base == "fopen":
            body = "FILE *_f = fopen((const char *)w32_ptr(a0), (const char *)w32_ptr(a1)); uint32_t _h = 0u; if (_f && g_w32_file_cnt < 64u) { g_w32_files[g_w32_file_cnt] = _f; _h = 0x1F000000u | g_w32_file_cnt++; } c->r[X86_EAX] = _h;"
        elif base == "fread":
            body = "c->r[X86_EAX] = (uint32_t)fread(w32_ptr(a0), a1, a2, w32_file(a3));"
        elif base == "fwrite":
            body = "c->r[X86_EAX] = (uint32_t)fwrite(w32_ptr(a0), a1, a2, w32_file(a3));"
        elif base == "fclose":
            body = "FILE *_f = w32_file(a0); c->r[X86_EAX] = (uint32_t)((_f && _f != stdin && _f != stdout && _f != stderr) ? fclose(_f) : 0);"
        elif base == "fflush":
            body = "c->r[X86_EAX] = (uint32_t)fflush(a0 ? w32_file(a0) : NULL);"
        elif base == "setvbuf":
            body = "c->r[X86_EAX] = 0u;"
        elif base == "fputs":
            body = "c->r[X86_EAX] = (uint32_t)fputs((const char *)w32_ptr(a0), w32_file(a1));"
        elif base == "puts":
            body = "c->r[X86_EAX] = (uint32_t)puts((const char *)w32_ptr(a0));"
        elif base == "putchar":
            body = "c->r[X86_EAX] = (uint32_t)putchar((int)(unsigned char)a0);"
        elif base in ("_initterm", "_initterm_e"):
            body = (
                "for (uint32_t _p = a0; _p < a1; _p += 4u) { "
                "uint32_t _fn = janus_mem_r32(c->bus, _p); if (!_fn) continue; "
                "janus_x86_cpu_t _sub; memset(&_sub, 0, sizeof(_sub)); "
                "_sub.bus = c->bus; _sub.on_import = c->on_import; "
                "_sub.r[X86_ESP] = WIN32_CBSTK_BASE + WIN32_CBSTK_SIZE - 64u; "
                f"{pfx}_call(&_sub, _fn); }} c->r[X86_EAX] = 0u;"
            )
        elif norm in ("InitializeCriticalSection", "DeleteCriticalSection", "EnterCriticalSection", "LeaveCriticalSection", "SetUnhandledExceptionFilter", "Sleep", "SetLastError"):
            body = "c->r[X86_EAX] = 0u; stdcall_pop = 4u;"
        elif norm == "GetLastError":
            body = "c->r[X86_EAX] = 0u;"
        elif norm == "TlsAlloc":
            body = "c->r[X86_EAX] = (g_w32_tls_next < 64u) ? g_w32_tls_next++ : 0xFFFFFFFFu;"
        elif norm == "TlsGetValue":
            body = "c->r[X86_EAX] = (a0 < 64u) ? g_w32_tls[a0] : 0u; stdcall_pop = 4u;"
        elif norm == "TlsSetValue":
            body = "if (a0 < 64u) g_w32_tls[a0] = a1; c->r[X86_EAX] = 1u; stdcall_pop = 8u;"
        elif norm == "VirtualQuery":
            body = (
                "uint32_t _mbi[7] = { a0 & ~0xFFFu, a0 & ~0xFFFu, 0x40u, 0x100000u, 0x1000u, 0x40u, 0x20000u }; "
                "size_t _cp = (a2 < sizeof(_mbi)) ? a2 : sizeof(_mbi); "
                "if (a1) memcpy(w32_ptr(a1), _mbi, _cp); c->r[X86_EAX] = (uint32_t)_cp; stdcall_pop = 12u;"
            )
        elif norm == "VirtualProtect":
            body = "if (a3) { uint32_t _old = 0x40u; memcpy(w32_ptr(a3), &_old, 4u); } c->r[X86_EAX] = 1u; stdcall_pop = 16u;"
        elif base in (
            "_configure_narrow_argv", "_initialize_narrow_environment", "_set_new_mode",
            "_configthreadlocale", "__setusermatherr", "_set_app_type",
            "_set_invalid_parameter_handler", "_cexit", "_crt_atexit", "signal",
        ):
            body = "c->r[X86_EAX] = 0u;"
        elif norm in ("ExitProcess", "exit"):
            body = "fflush(stdout); fflush(stderr); exit((int)a0);"
        elif base == "abort":
            body = "abort();"
        else:
            body = f'fprintf(stderr, "JANUS_W32_UNBOUND {raw_n}\\n"); c->halted = 1; return;'
        if pop_n and "stdcall_pop" not in body:
            body += f" stdcall_pop = {pop_n}u;"
        lines.append(f"        case {ie.index}u: /* {ie.dll}!{raw_n} */ {{ {body} break; }}")
    lines.extend([
        "        default: c->halted = 1; return;",
        "    }",
        "    uint32_t ra = x86_pop32(c);",
        "    c->r[X86_ESP] += stdcall_pop;",
        "    c->eip = ra;",
        "}",
        "",
        "int main(int argc, char **argv) {",
        f"    g_w32_img = (uint8_t *)calloc(1u, {upfx}_IMAGE_SIZE);",
        f"    memcpy(g_w32_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);",
        "    /* Populate 32-bit argc/argv/envp inside WIN32_ARENA_BASE */",
        "    uint32_t _ac = (uint32_t)argc; memcpy(w32_ptr(g_w32_argc_va), &_ac, 4u);",
        "    uint32_t _av_arr = w32_alloc((uint32_t)(argc + 1) * 4u, 1);",
        "    for (int _i = 0; _i < argc; ++_i) {",
        "        size_t _sl = strlen(argv[_i]) + 1u; uint32_t _sv = w32_alloc((uint32_t)_sl, 1);",
        "        memcpy(w32_ptr(_sv), argv[_i], _sl); memcpy(w32_ptr(_av_arr + (uint32_t)_i * 4u), &_sv, 4u);",
        "    }",
        "    memcpy(w32_ptr(g_w32_argv_ptr_va), &_av_arr, 4u);",
        "    uint32_t _ev_arr = w32_alloc(8u, 1); memcpy(w32_ptr(g_w32_envp_ptr_va), &_ev_arr, 4u);",
    ])
    if harden:
        lines.append("    janus_harden_reset();")
        lines.append("    janus_harden_set_mmio_window(0ull, 0xFFFFFFFFFFFFFFFFull);")
        lines.append("    janus_harden_set_max_blocks(50000000ull);")
    lines.extend([
        "    janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_w32_img, JANUS_MEM_RAM);",
        "    janus_bus_map(&bus, WIN32_ARENA_BASE, WIN32_ARENA_SIZE, g_w32_arena, JANUS_MEM_RAM);",
        "    janus_bus_map(&bus, WIN32_STACK_BASE, WIN32_STACK_SIZE, g_w32_stack, JANUS_MEM_RAM);",
        "    janus_bus_map(&bus, WIN32_CBSTK_BASE, WIN32_CBSTK_SIZE, g_w32_cbstk, JANUS_MEM_RAM);",
        "    g_w32_cb_bus = &bus; g_w32_cb_on_import = janus_w32_on_import;",
        "    janus_x86_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "    cpu.bus = &bus; cpu.on_import = janus_w32_on_import;",
        "    cpu.r[X86_ESP] = WIN32_STACK_BASE + WIN32_STACK_SIZE - 64u;",
        f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);",
        "    int rc = (cpu.halted || bus.trap_count > 0u) ? 124 : (int)(int32_t)cpu.r[X86_EAX];",
        "    free(g_w32_img);",
        "    return rc;",
        "}",
    ])
    return "\n".join(lines) + "\n"


# ============================================================================
# 3. Native Windows 11 ARM64 PE32+ .exe Builder & pefile W^X Auditor
# ============================================================================

def _build_native_win_arm64_pe_exe(
    driver: LoadedDriver,
    *,
    pfx: str,
    lifted_c: str,
    out_dir: Path,
) -> Dict[str, Any]:
    """Cross-compile lifted PE32+/PE32 userland binary into a W^X-clean Windows ARM64 PE32+ .exe."""
    llvm_cc = _find_llvm_clang()
    lld_link = _find_lld_link()
    if not llvm_cc or not lld_link:
        raise RuntimeError("Homebrew LLVM clang / lld-link required for win_arm64 PE32+ build")
    out_dir.mkdir(parents=True, exist_ok=True)
    lifted_p = out_dir / f"{pfx}_lifted.c"
    lifted_p.write_text(lifted_c, encoding="utf-8")

    # Freestanding Windows ARM64 PE32+ CUI entry point (Machine=0xAA64, Subsystem=3)
    upfx = pfx.upper()
    is64 = (driver.arch == "x86_64")
    entry_c = f"""
#include <stdint.h>
#include "{pfx}_lifted.c"

static uint8_t g_w_arm64_img[{upfx}_IMAGE_SIZE];
static uint8_t g_w_arm64_stk[65536];

int mainCRTStartup(void) {{
    for (uint32_t i = 0u; i < {upfx}_IMAGE_SIZE; ++i) g_w_arm64_img[i] = {pfx}_image_bytes[i];
    {"janus_x64_bus_t bus; for (uint32_t i = 0u; i < sizeof(bus); ++i) ((uint8_t*)&bus)[i] = 0u;" if is64 else "janus_bus_t bus; for (uint32_t i = 0u; i < sizeof(bus); ++i) ((uint8_t*)&bus)[i] = 0u;"}
    {"janus_x64_bus_map(&bus, " + upfx + "_IMAGE_BASE, " + upfx + "_IMAGE_SIZE, g_w_arm64_img, JANUS_MEM_RAM);" if is64 else "janus_bus_map(&bus, " + upfx + "_IMAGE_BASE, " + upfx + "_IMAGE_SIZE, g_w_arm64_img, JANUS_MEM_RAM);"}
    {"janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_w_arm64_stk, sizeof(g_w_arm64_stk), g_w_arm64_stk, JANUS_MEM_RAM);" if is64 else "janus_bus_map(&bus, 0x30000000u, sizeof(g_w_arm64_stk), g_w_arm64_stk, JANUS_MEM_RAM);"}
    {"janus_x64_cpu_t cpu; for (uint32_t i = 0u; i < sizeof(cpu); ++i) ((uint8_t*)&cpu)[i] = 0u; cpu.bus = &bus; cpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_w_arm64_stk + sizeof(g_w_arm64_stk) - 64u);" if is64 else "janus_x86_cpu_t cpu; for (uint32_t i = 0u; i < sizeof(cpu); ++i) ((uint8_t*)&cpu)[i] = 0u; cpu.bus = &bus; cpu.r[X86_ESP] = 0x30000000u + sizeof(g_w_arm64_stk) - 64u;"}
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);
    return (int){"cpu.r[X64_RAX]" if is64 else "cpu.r[X86_EAX]"};
}}
"""
    entry_p = out_dir / f"{pfx}_win_arm64_entry.c"
    entry_p.write_text(entry_c, encoding="utf-8")
    obj_p = out_dir / f"{pfx}_win_arm64_entry.obj"
    exe_p = out_dir / f"{pfx}_win_arm64.exe"
    subprocess.run(
        [
            llvm_cc, "-target", "aarch64-pc-windows-msvc", "-O2", "-ffreestanding",
            "-mno-stack-arg-probe", "-fno-stack-protector",
            "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
            "-I", str(out_dir), "-c", str(entry_p), "-o", str(obj_p),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    subprocess.run(
        [
            lld_link, "/MACHINE:ARM64", "/SUBSYSTEM:CONSOLE", "/ENTRY:mainCRTStartup",
            "/NODEFAULTLIB", "/NXCOMPAT", "/DYNAMICBASE", "/HIGHENTROPYVA",
            f"/OUT:{exe_p}", str(obj_p),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return _audit_win_arm64_pe(exe_p)


def _audit_win_arm64_pe(pe_path: Path) -> Dict[str, Any]:
    raw = pe_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=True)
    rwx = []
    for sec in pe.sections:
        ch = sec.Characteristics
        if (ch & 0x20000000) and (ch & 0x80000000):
            rwx.append(sec.Name.decode("latin-1", "replace").rstrip("\x00"))
    machine = pe.FILE_HEADER.Machine
    subsys = pe.OPTIONAL_HEADER.Subsystem
    dll_ch = pe.OPTIONAL_HEADER.DllCharacteristics
    nx_compat = bool(dll_ch & 0x0100)
    dyn_base = bool(dll_ch & 0x0040)
    high_entropy_va = bool(dll_ch & 0x0020)
    valid = (machine == 0xAA64 and subsys == 3 and len(rwx) == 0 and nx_compat and dyn_base and high_entropy_va)
    return {
        "path": str(pe_path),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "machine": hex(machine),
        "subsystem": subsys,
        "wx_clean": len(rwx) == 0,
        "rwx_sections": rwx,
        "nx_compat": nx_compat,
        "dynamic_base": dyn_base,
        "high_entropy_va": high_entropy_va,
        "valid": valid,
    }


@dataclass
class WinUserlandRecompResult:
    source_format: str
    source_arch: str
    target_os: str
    output_binary: str
    output_size: int
    output_sha256: str
    block_count: int
    insn_count: int
    import_count: int
    hardened: bool
    passed: bool
    pe_audit: Dict[str, Any] = field(default_factory=dict)


def recompile_windows_userland_pe(
    raw_bytes: bytes,
    *,
    name: str = "win_app",
    target_os: str = "macos_arm64",
    out_dir: str | Path,
    harden: bool = False,
) -> WinUserlandRecompResult:
    """Recompile a Windows PE32+ (x86_64) or PE32 (x86_32) userland binary to ARM64 host or win_arm64 .exe."""
    if target_os not in ("macos_arm64", "win_arm64"):
        raise ValueError(f"Unsupported Windows userland target_os={target_os!r}; use 'macos_arm64' or 'win_arm64'")
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "w_" + pfx

    drv = load_driver_bytes(raw_bytes, name=name)
    if drv.arch == "x86_64":
        lift = lift_x64_driver(drv, prefix=pfx, strict=True)
    elif drv.arch == "x86_32":
        lift = lift_x86_driver(drv, prefix=pfx, strict=True)
    else:
        raise ValueError(f"recompile_windows_userland_pe requires x86_64 or x86_32 PE, got {drv.arch}")

    if harden:
        lift = harden_lifted_c(lift).lift

    if target_os == "win_arm64":
        audit = _build_native_win_arm64_pe_exe(drv, pfx=pfx, lifted_c=lift.c_source, out_dir=out_p)
        return WinUserlandRecompResult(
            source_format=drv.fmt,
            source_arch=drv.arch,
            target_os=target_os,
            output_binary=audit["path"],
            output_size=audit["size_bytes"],
            output_sha256=audit["sha256"],
            block_count=lift.block_count,
            insn_count=lift.insn_count,
            import_count=len(drv.imports),
            hardened=harden,
            passed=bool(audit["valid"]),
            pe_audit=audit,
        )

    (out_p / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")
    harness = (
        _build_win_x64_host_harness_c(drv, pfx=pfx, harden=harden)
        if drv.arch == "x86_64"
        else _build_win_x86_host_harness_c(drv, pfx=pfx, harden=harden)
    )
    hpath = out_p / f"{pfx}_win_host_main.c"
    hpath.write_text(harness, encoding="utf-8")
    out_bin = out_p / f"{pfx}_macos_arm64"
    cc = _find_host_arm64_clang()
    cp = subprocess.run(
        [
            cc, "-arch", "arm64", "-O2", "-I", str(out_p),
            "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
            str(hpath), "-o", str(out_bin),
        ],
        capture_output=True,
        text=True,
        timeout=90,
    )
    if cp.returncode != 0:
        raise RuntimeError(f"Windows userland ARM64 runner compile failed:\n{cp.stderr[-1200:]}")
    raw_out = out_bin.read_bytes()
    return WinUserlandRecompResult(
        source_format=drv.fmt,
        source_arch=drv.arch,
        target_os=target_os,
        output_binary=str(out_bin),
        output_size=len(raw_out),
        output_sha256=hashlib.sha256(raw_out).hexdigest(),
        block_count=lift.block_count,
        insn_count=lift.insn_count,
        import_count=len(drv.imports),
        hardened=harden,
        passed=True,
    )


# ============================================================================
# Pass 38 End-to-End Verification: Real Compiled PE32+ (x64) & PE32 (x86) .exe
# ============================================================================

WIN64_CLI_C = r'''
#include <stdint.h>

typedef unsigned long long size_t;
typedef void *HANDLE;

__declspec(dllimport) HANDLE GetProcessHeap(void);
__declspec(dllimport) void *HeapAlloc(HANDLE hHeap, uint32_t dwFlags, size_t dwBytes);
__declspec(dllimport) int HeapFree(HANDLE hHeap, uint32_t dwFlags, void *lpMem);
__declspec(dllimport) HANDLE GetStdHandle(uint32_t nStdHandle);
__declspec(dllimport) int WriteFile(HANDLE hFile, const void *buf, uint32_t nBytes, uint32_t *lpWritten, void *lpOverlapped);
__declspec(dllimport) void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
__declspec(dllimport) int snprintf(char *buf, size_t cap, const char *fmt, ...);

static int cmp_u32(const void *pa, const void *pb) {
    uint32_t a = *(const uint32_t *)pa;
    uint32_t b = *(const uint32_t *)pb;
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

int mainCRTStartup(void) {
    HANDLE heap = GetProcessHeap();
    uint32_t *arr = (uint32_t *)HeapAlloc(heap, 8u, 16u * sizeof(uint32_t));
    if (!arr) return 2;
    uint32_t s = 0x2468ACE1u;
    for (int i = 0; i < 16; ++i) {
        s = s * 1664525u + 1013904223u;
        arr[i] = (s >> 16) & 0xFFFFu;
    }
    qsort(arr, 16u, sizeof(uint32_t), cmp_u32);
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; ++i) {
        h ^= arr[i];
        h *= 16777619u;
    }
    char out[128];
    int n = snprintf(out, sizeof(out), "JANUS_WIN64_OK MIN=%u MAX=%u H=%08x\n", arr[0], arr[15], h);
    uint32_t written = 0u;
    WriteFile(GetStdHandle(0xFFFFFFF5u), out, (uint32_t)n, &written, (void *)0);
    HeapFree(heap, 0u, arr);
    return 0;
}
'''

WIN32_CLI_C = r'''
#include <stdint.h>

typedef void *HANDLE;

__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) void * __stdcall HeapAlloc(HANDLE hHeap, uint32_t dwFlags, uint32_t dwBytes);
__declspec(dllimport) int __stdcall HeapFree(HANDLE hHeap, uint32_t dwFlags, void *lpMem);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(uint32_t nStdHandle);
__declspec(dllimport) int __stdcall WriteFile(HANDLE hFile, const void *buf, uint32_t nBytes, uint32_t *lpWritten, void *lpOverlapped);
__declspec(dllimport) int __stdcall lstrlenA(const char *s);

static void write_hex8(char *dst, uint32_t v) {
    static const char hex[16] = "0123456789abcdef";
    for (int i = 7; i >= 0; --i) {
        dst[i] = hex[v & 0xFu];
        v >>= 4;
    }
}

int mainCRTStartup(void) {
    HANDLE heap = GetProcessHeap();
    uint32_t *buf = (uint32_t *)HeapAlloc(heap, 8u, 64u);
    if (!buf) return 2;
    uint32_t acc = 0x811C9DC5u;
    for (uint32_t i = 0u; i < 16u; ++i) {
        buf[i] = (i + 1u) * 2654435761u;
        acc ^= buf[i];
        acc = (acc << 5) | (acc >> 27);
    }
    char msg[32];
    const char *pfx = "JANUS_WIN32_OK H=";
    int len = lstrlenA(pfx);
    for (int i = 0; i < len; ++i) msg[i] = pfx[i];
    write_hex8(msg + len, acc);
    msg[len + 8] = '\n';
    msg[len + 9] = '\0';
    uint32_t written = 0u;
    WriteFile(GetStdHandle(0xFFFFFFF5u), msg, (uint32_t)(len + 9), &written, (void *)0);
    HeapFree(heap, 0u, buf);
    return 0;
}
'''


def build_demo_win64_pe_bytes() -> bytes:
    """Compile the clean-room Win64 PE32+ CLI demo (`WIN64_CLI_C`) into raw `.exe` bytes."""
    llvm_cc = _find_llvm_clang()
    lld_link = _find_lld_link()
    llvm_lib = _find_llvm_lib()
    if not (llvm_cc and lld_link and llvm_lib):
        raise RuntimeError("Homebrew LLVM clang / lld-link / llvm-lib required to build demo Win64 PE32+")
    with tempfile.TemporaryDirectory(prefix="janus_demo_w64_") as td_str:
        td = Path(td_str)
        k32_64 = td / "kernel32_64.lib"
        crt_64 = td / "msvcrt_64.lib"
        _build_minimal_import_lib(
            llvm_lib, "KERNEL32.dll",
            [("GetProcessHeap", False), ("HeapAlloc", False), ("HeapFree", False),
             ("GetStdHandle", False), ("WriteFile", False)],
            "x64", k32_64,
        )
        _build_minimal_import_lib(
            llvm_lib, "msvcrt.dll",
            [("qsort", False), ("snprintf", False)],
            "x64", crt_64,
        )
        w64_c = td / "win64_cli.c"
        w64_c.write_text(WIN64_CLI_C, encoding="utf-8")
        w64_obj = td / "win64_cli.obj"
        w64_exe = td / "win64_cli.exe"
        subprocess.run(
            [llvm_cc, "-target", "x86_64-pc-windows-msvc", "-O2", "-ffreestanding",
             "-fno-stack-protector", "-mno-stack-arg-probe", "-c", str(w64_c), "-o", str(w64_obj)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        subprocess.run(
            [lld_link, "/MACHINE:X64", "/SUBSYSTEM:CONSOLE", "/ENTRY:mainCRTStartup",
             "/NODEFAULTLIB", f"/OUT:{w64_exe}", str(w64_obj), str(k32_64), str(crt_64)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        return w64_exe.read_bytes()


def verify_pass38_windows_pe_userland() -> Dict[str, Any]:
    """Verify Pass 38: Windows PE32+ (x64) & PE32 (x86) userland recomp -> live ARM64 + W^X win_arm64 .exe."""
    llvm_cc = _find_llvm_clang()
    lld_link = _find_lld_link()
    llvm_lib = _find_llvm_lib()
    if not (llvm_cc and lld_link and llvm_lib):
        return {"passed": False, "error": "LLVM clang / lld-link / llvm-lib unavailable"}

    with tempfile.TemporaryDirectory(prefix="janus_pass38_win_") as td_str:
        td = Path(td_str)

        # ---- 1) Compile real Windows PE32+ (x86_64) .exe with KERNEL32.dll & msvcrt.dll IAT ----
        k32_64 = td / "kernel32_64.lib"
        crt_64 = td / "msvcrt_64.lib"
        _build_minimal_import_lib(
            llvm_lib, "KERNEL32.dll",
            [("GetProcessHeap", False), ("HeapAlloc", False), ("HeapFree", False),
             ("GetStdHandle", False), ("WriteFile", False)],
            "x64", k32_64,
        )
        _build_minimal_import_lib(
            llvm_lib, "msvcrt.dll",
            [("qsort", False), ("snprintf", False)],
            "x64", crt_64,
        )
        w64_c = td / "win64_cli.c"
        w64_c.write_text(WIN64_CLI_C, encoding="utf-8")
        w64_obj = td / "win64_cli.obj"
        w64_exe = td / "win64_cli.exe"
        subprocess.run(
            [llvm_cc, "-target", "x86_64-pc-windows-msvc", "-O2", "-ffreestanding",
             "-fno-stack-protector", "-mno-stack-arg-probe", "-c", str(w64_c), "-o", str(w64_obj)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        subprocess.run(
            [lld_link, "/MACHINE:X64", "/SUBSYSTEM:CONSOLE", "/ENTRY:mainCRTStartup",
             "/NODEFAULTLIB", f"/OUT:{w64_exe}", str(w64_obj), str(k32_64), str(crt_64)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        w64_bytes = w64_exe.read_bytes()

        # Compute exact expected Win64 output in Python for ground-truth check
        s = 0x2468ACE1
        arr = []
        for _ in range(16):
            s = (s * 1664525 + 1013904223) & 0xFFFFFFFF
            arr.append((s >> 16) & 0xFFFF)
        arr.sort()
        h = 2166136261
        for v in arr:
            h = ((h ^ v) * 16777619) & 0xFFFFFFFF
        expected_w64 = f"JANUS_WIN64_OK MIN={arr[0]} MAX={arr[15]} H={h:08x}"

        # Recompile Win64 PE32+ -> live Apple Silicon ARM64 (plain + --harden + 1-byte mutation)
        w64_plain = recompile_windows_userland_pe(
            w64_bytes, name="win64_plain", target_os="macos_arm64", out_dir=td / "w64_plain", harden=False,
        )
        w64_run = subprocess.run([w64_plain.output_binary], capture_output=True, text=True, timeout=15)
        w64_plain_ok = (w64_run.returncode == 0 and w64_run.stdout.strip() == expected_w64)

        w64_hard = recompile_windows_userland_pe(
            w64_bytes, name="win64_hard", target_os="macos_arm64", out_dir=td / "w64_hard", harden=True,
        )
        w64_hrun = subprocess.run([w64_hard.output_binary], capture_output=True, text=True, timeout=15)
        w64_hard_ok = (w64_hrun.returncode == 0 and w64_hrun.stdout.strip() == expected_w64)

        w64_mut_b = bytearray(w64_bytes)
        w64_m_off = w64_mut_b.find(b"JANUS_WIN64_OK")
        assert w64_m_off != -1
        w64_mut_b[w64_m_off + 6] ^= 0x01  # 'W' -> 'V' -> "JANUS_VIN64_OK"
        w64_mut = recompile_windows_userland_pe(
            bytes(w64_mut_b), name="win64_mut", target_os="macos_arm64", out_dir=td / "w64_mut", harden=False,
        )
        w64_mrun = subprocess.run([w64_mut.output_binary], capture_output=True, text=True, timeout=15)
        w64_mut_caught = (w64_mrun.returncode == 0 and w64_mrun.stdout.strip() != expected_w64 and "JANUS_VIN64_OK" in w64_mrun.stdout)

        # Cross-compile Win64 PE32+ -> native W^X-clean Windows 11 ARM64 PE32+ .exe + RWX mutation control
        w64_arm_pe = recompile_windows_userland_pe(
            w64_bytes, name="win64_to_arm64", target_os="win_arm64", out_dir=td / "w64_win_arm64", harden=True,
        )
        rwx_mut_path = td / "w64_rwx_mut.exe"
        rwx_raw = bytearray(Path(w64_arm_pe.output_binary).read_bytes())
        pe_tmp = pefile.PE(data=bytes(rwx_raw), fast_load=True)
        sec0_ch_off = pe_tmp.sections[0].get_field_absolute_offset("Characteristics")
        orig_ch = struct.unpack_from("<I", rwx_raw, sec0_ch_off)[0]
        struct.pack_into("<I", rwx_raw, sec0_ch_off, orig_ch | 0x20000000 | 0x80000000)
        rwx_mut_path.write_bytes(bytes(rwx_raw))
        rwx_audit = _audit_win_arm64_pe(rwx_mut_path)
        pe_rwx_mutation_caught = (not rwx_audit["valid"] and not rwx_audit["wx_clean"])

        # ---- 2) Compile real Windows PE32 (x86_32 stdcall) .exe with KERNEL32.dll IAT ----
        k32_32 = td / "kernel32_32.lib"
        _build_minimal_import_lib(
            llvm_lib, "KERNEL32.dll",
            [("_GetProcessHeap@0", True), ("_HeapAlloc@12", True), ("_HeapFree@12", True),
             ("_GetStdHandle@4", True), ("_WriteFile@20", True), ("_lstrlenA@4", True)],
            "x86", k32_32,
        )
        w32_c = td / "win32_cli.c"
        w32_c.write_text(WIN32_CLI_C, encoding="utf-8")
        w32_obj = td / "win32_cli.obj"
        w32_exe = td / "win32_cli.exe"
        subprocess.run(
            [llvm_cc, "-target", "i686-pc-windows-msvc", "-O2", "-ffreestanding",
             "-fno-stack-protector", "-mno-stack-arg-probe", "-c", str(w32_c), "-o", str(w32_obj)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        subprocess.run(
            [lld_link, "/MACHINE:X86", "/SUBSYSTEM:CONSOLE", "/ENTRY:mainCRTStartup",
             "/NODEFAULTLIB", f"/OUT:{w32_exe}", str(w32_obj), str(k32_32)],
            check=True, capture_output=True, text=True, timeout=60,
        )
        w32_bytes = w32_exe.read_bytes()

        acc = 0x811C9DC5
        for i in range(16):
            v = ((i + 1) * 2654435761) & 0xFFFFFFFF
            acc ^= v
            acc = ((acc << 5) | (acc >> 27)) & 0xFFFFFFFF
        expected_w32 = f"JANUS_WIN32_OK H={acc:08x}"

        w32_plain = recompile_windows_userland_pe(
            w32_bytes, name="win32_plain", target_os="macos_arm64", out_dir=td / "w32_plain", harden=False,
        )
        w32_run = subprocess.run([w32_plain.output_binary], capture_output=True, text=True, timeout=15)
        w32_plain_ok = (w32_run.returncode == 0 and w32_run.stdout.strip() == expected_w32)

        w32_hard = recompile_windows_userland_pe(
            w32_bytes, name="win32_hard", target_os="macos_arm64", out_dir=td / "w32_hard", harden=True,
        )
        w32_hrun = subprocess.run([w32_hard.output_binary], capture_output=True, text=True, timeout=15)
        w32_hard_ok = (w32_hrun.returncode == 0 and w32_hrun.stdout.strip() == expected_w32)

        w32_mut_b = bytearray(w32_bytes)
        w32_m_off = w32_mut_b.find(b"JANUS_WIN32_OK")
        assert w32_m_off != -1
        w32_mut_b[w32_m_off + 6] ^= 0x01  # 'W' -> 'V' -> "JANUS_VIN32_OK"
        w32_mut = recompile_windows_userland_pe(
            bytes(w32_mut_b), name="win32_mut", target_os="macos_arm64", out_dir=td / "w32_mut", harden=False,
        )
        w32_mrun = subprocess.run([w32_mut.output_binary], capture_output=True, text=True, timeout=15)
        w32_mut_caught = (w32_mrun.returncode == 0 and w32_mrun.stdout.strip() != expected_w32 and "JANUS_VIN32_OK" in w32_mrun.stdout)

        w32_arm_pe = recompile_windows_userland_pe(
            w32_bytes, name="win32_to_arm64", target_os="win_arm64", out_dir=td / "w32_win_arm64", harden=True,
        )

    w64_all = bool(w64_plain_ok and w64_hard_ok and w64_mut_caught and w64_arm_pe.passed and pe_rwx_mutation_caught)
    w32_all = bool(w32_plain_ok and w32_hard_ok and w32_mut_caught and w32_arm_pe.passed)
    return {
        "win64_pe32plus": {
            "passed": w64_all,
            "plain_passed": w64_plain_ok,
            "hardened_passed": w64_hard_ok,
            "mutation_control_caught": w64_mut_caught,
            "win_arm64_pe_valid": w64_arm_pe.passed,
            "pe_rwx_mutation_caught": pe_rwx_mutation_caught,
            "block_count": w64_plain.block_count,
            "insn_count": w64_plain.insn_count,
            "import_count": w64_plain.import_count,
            "expected_stdout": expected_w64,
            "actual_stdout": w64_run.stdout.strip(),
            "win_arm64_pe_audit": w64_arm_pe.pe_audit,
        },
        "win32_pe32_marshaled": {
            "passed": w32_all,
            "plain_passed": w32_plain_ok,
            "hardened_passed": w32_hard_ok,
            "mutation_control_caught": w32_mut_caught,
            "win_arm64_pe_valid": w32_arm_pe.passed,
            "block_count": w32_plain.block_count,
            "insn_count": w32_plain.insn_count,
            "import_count": w32_plain.import_count,
            "expected_stdout": expected_w32,
            "actual_stdout": w32_run.stdout.strip(),
            "win_arm64_pe_audit": w32_arm_pe.pe_audit,
        },
        "passed": bool(w64_all and w32_all),
    }
