"""Pass 41: Shared Library Rescue (`recomp-lib`: .dylib / .so / .dll -> Native ARM64 .dylib / .so).

Recompiles x86_64 shared libraries (macOS `.dylib`, Linux ELF64 `.so`, and Windows
PE32+ `.dll`) directly into native ARM64 shared libraries (`lib<name>_arm64.dylib` or
`lib<name>_arm64.so`) whose exported C ABI functions can be loaded and invoked directly
from native ARM64 host processes (`dlopen`/`dlsym`, Python `ctypes.CDLL`, C/Swift/Rust):
  - Seeds every exported function symbol VA from Mach-O `LC_SYMTAB`, ELF64 `SHT_DYNSYM`,
    or PE32+ `DIRECTORY_ENTRY_EXPORT` into strict `lift_x64_driver`.
  - Emits thread-safe `_Thread_local` guest stack/TLS/SSE/AVX2/hardening state plus
    one-time `pthread_once` image & GOT initialization.
  - Emits one genuine `__attribute__((visibility("default")))` C ABI symbol per exported
    guest function (plus `<sym>_f64` companion entry points for SSE2 float64 signatures),
    bridging either SysV AMD64 (`RDI..R9`) or Windows MS x64 (`RCX/RDX/R8/R9` + 32-byte
    shadow space + `KERNEL32`/`msvcrt` IAT thunks).

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from .formats import LoadedDriver, load_driver_bytes
from .lift_x64 import lift_x64_driver, lift_x64_sharded
from .stock_linux_ko_and_io_bridges import KBUILD_DOCKER_IMAGE, _ensure_kbuild_docker_image
from .universal_hardening_and_raw_flash import harden_lifted_c
from .userland_recompiler import _DATA_IMPORT_NAMES, _emit_thunk_case
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang, _find_llvm_clang
from .win_userland_recompiler import (
    _build_minimal_import_lib,
    _emit_win_x64_thunk_case,
    _find_lld_link,
    _find_llvm_lib,
)


_SKIP_EXPORT_NAMES = frozenset({
    "__mh_dylib_header",
    "__mh_execute_header",
    "_init",
    "_fini",
    "init",
    "fini",
    "__bss_start",
    "_edata",
    "_end",
    "edata",
    "end",
    "DllMain",
    "_DllMainCRTStartup",
    "DllMainCRTStartup",
})

_VALID_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _select_code_exports(
    driver: LoadedDriver,
    explicit_exports: Optional[List[str]] = None,
) -> List[Tuple[str, int]]:
    """Return deterministic sorted list of `(c_export_name, va)` for exported guest functions."""
    wanted = set(explicit_exports) if explicit_exports else None
    seen: Dict[str, int] = {}
    for raw_name, va in sorted(driver.exports.items()):
        if not driver.is_code_va(va):
            continue
        clean = raw_name[1:] if (driver.fmt == "MACHO" and raw_name.startswith("_")) else raw_name
        if raw_name in _SKIP_EXPORT_NAMES or clean in _SKIP_EXPORT_NAMES:
            continue
        if not _VALID_C_IDENT_RE.fullmatch(clean):
            continue
        if wanted is not None and clean not in wanted and raw_name not in wanted:
            continue
        if clean not in seen:
            seen[clean] = va
    return sorted(seen.items(), key=lambda kv: kv[0])


def _build_shared_lib_wrapper_c(
    driver: LoadedDriver,
    exports: List[Tuple[str, int]],
    *,
    pfx: str,
    harden: bool = False,
    sharded: bool = False,
) -> str:
    """Emit C99 native ARM64 shared library exporting every lifted guest symbol directly."""
    upfx = pfx.upper()
    is_win_pe = (driver.fmt in ("PE32+", "PE32"))
    data_slots: List[Tuple[int, str]] = []
    seen_slots: set[int] = set()
    if not is_win_pe:
        for ie in driver.imports:
            va = ie.iat_va
            if driver.image_base <= va < driver.image_base + len(driver.image):
                norm = ie.name.lstrip("_")
                if norm in _DATA_IMPORT_NAMES and va not in seen_slots:
                    seen_slots.add(va)
                    data_slots.append((va, _DATA_IMPORT_NAMES[norm]))

    lines: List[str] = [
        "/* JANUS-AOT Clean-Room Native ARM64 Recompiled Shared Library Wrapper */",
        "#define _DARWIN_C_SOURCE 1",
        "#define _GNU_SOURCE 1",
        "#define JANUS_X64_THREAD_LOCAL 1",
        "#define JANUS_X64_ATOMIC_LOCK 1",
        "#include <ctype.h>",
        "#include <dirent.h>",
        "#include <dlfcn.h>",
        "#include <errno.h>",
        "#include <iconv.h>",
        "#include <langinfo.h>",
        "#include <fcntl.h>",
        "#include <fnmatch.h>",
        "#include <getopt.h>",
        "#include <inttypes.h>",
        "#include <libgen.h>",
        "#include <locale.h>",
        "#include <math.h>",
        "#include <pthread.h>",
        "#include <pwd.h>",
        "#include <sched.h>",
        "#include <signal.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <sys/mman.h>",
        "#include <sys/stat.h>",
        "#include <sys/time.h>",
        "#include <sys/wait.h>",
        "#include <time.h>",
        "#include <unistd.h>",
        "#include <utime.h>",
        "#include <wchar.h>",
        "#ifdef JANUS_HAS_ZLIB",
        "#include <zlib.h>",
        "#endif",
        "#ifdef __APPLE__",
        "#include <copyfile.h>",
        "#include <fts.h>",
        "#include <runetype.h>",
        "#include <sys/attr.h>",
        "#include <sys/event.h>",
        "#endif",
        f'#include "{pfx}_common.h"' if sharded else f'#include "{pfx}_lifted.c"',
        "",
        f"static void janus_cb_dispatch(janus_x64_cpu_t *c) {{ {pfx}_dispatch(c); }}",
        "",
        "static uint8_t *g_janus_img = NULL;",
        "static pthread_once_t g_janus_lib_once = PTHREAD_ONCE_INIT;",
        "static FILE *g_janus_host_stdin = NULL;",
        "static FILE *g_janus_host_stdout = NULL;",
        "static FILE *g_janus_host_stderr = NULL;",
        "extern char **environ;",
        "static char **g_janus_host_environ = NULL;",
        "static uint64_t g_janus_stack_guard = 0x5A17C0DECAFEBABEull;",
        "static int g_janus_mb_cur_max = 1;",
        "static char *g_janus_progname = (char *)\"janus\";",
        "static uint64_t g_janus_import_calls = 0ull;",
        "static uint64_t g_janus_cb_calls = 0ull;",
        "static uint64_t g_janus_sig_calls = 0ull;",
        "static uint64_t g_janus_sig_handlers[64];",
        "static void janus_sig_tramp(int sig) { (void)sig; }",
        "static int janus_run_main_va(uint64_t main_va, int argc, char **argv) { (void)main_va; (void)argc; (void)argv; return 0; }",
        "static void *g_janus_dlsym_slots[64];",
        "static uint32_t g_janus_dlsym_count = 0u;",
        "static pthread_mutex_t g_janus_mtx_meta = PTHREAD_MUTEX_INITIALIZER;",
        "static pthread_mutex_t *janus_get_host_mutex(void *guest_slot, int recursive) {",
        "    if (!guest_slot) return NULL;",
        "    pthread_mutex_t *m = NULL; memcpy(&m, guest_slot, sizeof(m));",
        "    if (m && ((uintptr_t)m >= 0x10000ull)) return m;",
        "    pthread_mutex_lock(&g_janus_mtx_meta);",
        "    memcpy(&m, guest_slot, sizeof(m));",
        "    if (!m || ((uintptr_t)m < 0x10000ull)) {",
        "        m = (pthread_mutex_t *)calloc(1u, sizeof(pthread_mutex_t));",
        "        if (m) {",
        "            if (recursive) { pthread_mutexattr_t ma; pthread_mutexattr_init(&ma); pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_RECURSIVE); pthread_mutex_init(m, &ma); pthread_mutexattr_destroy(&ma); }",
        "            else { pthread_mutex_init(m, NULL); }",
        "            memcpy(guest_slot, &m, sizeof(m));",
        "        }",
        "    }",
        "    pthread_mutex_unlock(&g_janus_mtx_meta);",
        "    return m;",
        "}",
        "static uint64_t janus_dlsym_register(void *sym) {",
        "    if (!sym) return 0ull;",
        "    for (uint32_t i = 0u; i < g_janus_dlsym_count && i < 64u; ++i) {",
        "        if (g_janus_dlsym_slots[i] == sym) return JANUS_X64_IMPORT_BASE | (0x40000000ull + (uint64_t)i);",
        "    }",
        "    uint32_t slot = __atomic_fetch_add(&g_janus_dlsym_count, 1u, __ATOMIC_RELAXED);",
        "    if (slot >= 64u) return 0ull;",
        "    g_janus_dlsym_slots[slot] = sym;",
        "    return JANUS_X64_IMPORT_BASE | (0x40000000ull + (uint64_t)slot);",
        "}",
        "#ifdef __APPLE__",
        "static _Thread_local uint64_t g_janus_fts_cb_va = 0ull;",
        "static int janus_fts_tramp(const FTSENT **a, const FTSENT **b) { (void)a; (void)b; return 0; }",
        "#endif",
        "static _Thread_local uint8_t g_lib_stack[128 * 1024] __attribute__((aligned(16)));",
        "static _Thread_local uint8_t g_lib_tls[4096] __attribute__((aligned(16)));",
        "static _Thread_local int g_lib_tls_ready = 0;",
        "static _Thread_local uint64_t g_lib_last_rdx = 0ull;",
        "static _Thread_local janus_x64_bus_t g_lib_bus;",
        "static _Thread_local janus_x64_bus_t *g_janus_cb_bus = NULL;",
        "static void (*g_janus_cb_on_import)(janus_x64_cpu_t *, uint32_t) = NULL;",
        "static _Thread_local uint64_t g_janus_cb_va = 0ull;",
        "static _Thread_local uint64_t g_janus_cb_arg = 0ull;",
        "static _Thread_local int g_janus_cb_depth = 0;",
        "static _Thread_local uint8_t g_janus_cb_stacks[4][32 * 1024] __attribute__((aligned(16)));",
        "",
        f"static inline void *janus_u_ptr(uint64_t va) {{",
        "    if (va == 0ull) return NULL;",
        f"    if (va >= {upfx}_IMAGE_BASE && va < ({upfx}_IMAGE_BASE + (uint64_t){upfx}_IMAGE_SIZE)) {{",
        f"        return (void *)(g_janus_img + (va - {upfx}_IMAGE_BASE));",
        "    }",
        "    return (void *)(uintptr_t)va;",
        "}",
        "static inline uint64_t janus_host_to_u(const void *p) {",
        "    if (!p) return 0ull;",
        "    uintptr_t u = (uintptr_t)p;",
        "    uintptr_t b = (uintptr_t)g_janus_img;",
        f"    if (g_janus_img && u >= b && u < b + (uintptr_t){upfx}_IMAGE_SIZE) {{",
        f"        return (uint64_t){upfx}_IMAGE_BASE + (uint64_t)(u - b);",
        "    }",
        "    return (uint64_t)u;",
        "}",
        "#define janus_w_ptr janus_u_ptr",
        "#define g_win_cb_va g_janus_cb_va",
        "",
        "static uint64_t janus_u_mem_r(janus_x64_bus_t *bus, uint64_t addr, int width) {",
        "    (void)bus; void *p = janus_u_ptr(addr); if (!p) return 0ull;",
        "    uint64_t v = 0ull;",
        "    if (width == 1) { uint8_t x = 0; memcpy(&x, p, 1); v = x; }",
        "    else if (width == 2) { uint16_t x = 0; memcpy(&x, p, 2); v = x; }",
        "    else if (width == 4) { uint32_t x = 0; memcpy(&x, p, 4); v = x; }",
        "    else { memcpy(&v, p, 8); }",
        "    return v;",
        "}",
        "static void janus_u_mem_w(janus_x64_bus_t *bus, uint64_t addr, uint64_t val, int width) {",
        "    (void)bus; void *p = janus_u_ptr(addr); if (!p) return;",
        "    if (width == 1) { uint8_t x = (uint8_t)val; memcpy(p, &x, 1); }",
        "    else if (width == 2) { uint16_t x = (uint16_t)val; memcpy(p, &x, 2); }",
        "    else if (width == 4) { uint32_t x = (uint32_t)val; memcpy(p, &x, 4); }",
        "    else { memcpy(p, &val, 8); }",
        "}",
        "static uint32_t janus_u_port_in(janus_x64_bus_t *b, uint16_t p, int w) { (void)b;(void)p;(void)w; return 0u; }",
        "static void janus_u_port_out(janus_x64_bus_t *b, uint16_t p, uint32_t v, int w) { (void)b;(void)p;(void)v;(void)w; }",
        "",
        "static int janus_qsort_tramp(const void *a, const void *b) {",
        "    int d = g_janus_cb_depth; if (d < 0 || d >= 4) return 0;",
        "    g_janus_cb_depth++;",
        "    __atomic_fetch_add(&g_janus_cb_calls, 1ull, __ATOMIC_RELAXED);",
        "    janus_x64_cpu_t sub; memset(&sub, 0, sizeof(sub));",
        "    sub.bus = g_janus_cb_bus; sub.on_import = g_janus_cb_on_import;",
        "    sub.r[X64_RSP] = (uint64_t)(uintptr_t)(g_janus_cb_stacks[d] + sizeof(g_janus_cb_stacks[d]) - 64u);",
        f"    sub.r[{'X64_RCX' if is_win_pe else 'X64_RDI'}] = (uint64_t)(uintptr_t)a;",
        f"    sub.r[{'X64_RDX' if is_win_pe else 'X64_RSI'}] = (uint64_t)(uintptr_t)b;",
        ("" if is_win_pe else "    sub.r[X64_RDX] = g_janus_cb_arg;"),
        f"    {pfx}_call(&sub, g_janus_cb_va);",
        "    g_janus_cb_depth--;",
        "    return (int)(int32_t)sub.r[X64_RAX];",
        "}",
        "#define janus_win_qsort_tramp janus_qsort_tramp",
        "",
        "static uint64_t janus_sysv_next_gp(const janus_x64_cpu_t *c, int *gp_idx, int *stk_idx) {",
        "    static const int gp_regs[6] = { X64_RDI, X64_RSI, X64_RDX, X64_RCX, X64_R8, X64_R9 };",
        "    if (*gp_idx < 6) return c->r[gp_regs[(*gp_idx)++]];",
        "    uint64_t addr = c->r[X64_RSP] + 8ull + (uint64_t)(*stk_idx) * 8ull;",
        "    (*stk_idx)++; return janus_x64_mem_r64(c->bus, addr);",
        "}",
        "static double janus_sysv_next_fp(const janus_x64_cpu_t *c, int *fp_idx, int *stk_idx) {",
        "    if (*fp_idx < 8) return x64_u64_f64(janus_x64_xmm_lo[(*fp_idx)++]);",
        "    uint64_t addr = c->r[X64_RSP] + 8ull + (uint64_t)(*stk_idx) * 8ull;",
        "    (*stk_idx)++; return x64_u64_f64(janus_x64_mem_r64(c->bus, addr));",
        "}",
        "static int janus_sysv_vformat(char *dst, size_t cap, const char *fmt, const janus_x64_cpu_t *c, int gp_start) {",
        "    int gp_i = gp_start, fp_i = 0, stk_i = 0; size_t pos = 0u; if (!fmt) return 0;",
        "    const char *p = fmt;",
        "    while (*p) {",
        "        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }",
        "        const char *st = p++; if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }",
        '        char sp[64]; size_t sp_pos = 0u; sp[sp_pos++] = \'%\';',
        '        while (*p && strchr("-+ #0", *p)) { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; p++; }',
        "        if (*p == '*') { p++; int _w = (int)(int32_t)janus_sysv_next_gp(c, &gp_i, &stk_i); sp_pos += (size_t)snprintf(sp + sp_pos, sizeof(sp) - sp_pos, \"%d\", _w); }",
        "        else { while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; p++; } }",
        "        if (*p == '.') { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = '.'; p++; if (*p == '*') { p++; int _pr = (int)(int32_t)janus_sysv_next_gp(c, &gp_i, &stk_i); sp_pos += (size_t)snprintf(sp + sp_pos, sizeof(sp) - sp_pos, \"%d\", _pr); } else { while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; p++; } } }",
        "        int lcnt = 0; while (*p == 'l') { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; lcnt++; p++; }",
        "        if (*p == 'z' || *p == 'j' || *p == 't' || *p == 'q') { if (sp_pos + 2u < sizeof(sp)) { sp[sp_pos++] = 'l'; sp[sp_pos++] = 'l'; } lcnt = 2; p++; }",
        "        char conv = *p ? *p++ : '\\0';",
        "        if (conv && sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = conv; sp[sp_pos] = '\\0';",
        "        char tmp[512]; int n = 0;",
        "        if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {",
        "            double dv = janus_sysv_next_fp(c, &fp_i, &stk_i); n = snprintf(tmp, sizeof(tmp), sp, dv);",
        "        } else {",
        "            uint64_t v = janus_sysv_next_gp(c, &gp_i, &stk_i);",
        "            if (conv == 'd' || conv == 'i') n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (long long)v) : snprintf(tmp, sizeof(tmp), sp, (int)(int32_t)v);",
        "            else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (unsigned long long)v) : snprintf(tmp, sizeof(tmp), sp, (unsigned int)(uint32_t)v);",
        "            else if (conv == 'c') n = snprintf(tmp, sizeof(tmp), sp, (int)(unsigned char)v);",
        "            else if (conv == 'p') n = snprintf(tmp, sizeof(tmp), sp, (void *)(uintptr_t)v);",
        '            else if (conv == \'s\') { const char *s = (const char *)janus_u_ptr(v); n = snprintf(tmp, sizeof(tmp), sp, s ? s : "(null)"); }',
        "            else { tmp[0] = conv; tmp[1] = '\\0'; n = conv ? 1 : 0; }",
        "        }",
        "        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }",
        "    }",
        "    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\\0';",
        "    return (int)pos;",
        "}",
        "static int janus_sysv_va_format(char *dst, size_t cap, const char *fmt, const janus_x64_cpu_t *c, uint64_t va_ptr) {",
        "    (void)c; (void)va_ptr; return fmt ? snprintf(dst, cap, \"%s\", fmt) : 0;",
        "}",
        "static uint64_t janus_msx64_arg(const janus_x64_cpu_t *c, int idx) {",
        "    if (idx == 0) return c->r[X64_RCX];",
        "    if (idx == 1) return c->r[X64_RDX];",
        "    if (idx == 2) return c->r[X64_R8];",
        "    if (idx == 3) return c->r[X64_R9];",
        "    return janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull + (uint64_t)idx * 8ull);",
        "}",
        "static int janus_msx64_vformat(char *dst, size_t cap, const char *fmt, const janus_x64_cpu_t *c, int arg_start) {",
        "    int ai = arg_start; size_t pos = 0u; if (!fmt) return 0; const char *p = fmt;",
        "    while (*p) {",
        "        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }",
        "        const char *st = p++; if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }",
        '        while (*p && strchr("-+ #0", *p)) p++;',
        "        while (*p && isdigit((unsigned char)*p)) p++;",
        "        int lcnt = 0; while (*p == 'l') { lcnt++; p++; }",
        "        char conv = *p ? *p++ : '\\0';",
        "        size_t sl = (size_t)(p - st); char sp[64]; if (sl >= sizeof(sp)) sl = sizeof(sp) - 1u;",
        "        memcpy(sp, st, sl); sp[sl] = '\\0'; char tmp[256]; int n = 0;",
        "        uint64_t v = janus_msx64_arg(c, ai++);",
        "        if (conv == 'd' || conv == 'i') n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (long long)v) : snprintf(tmp, sizeof(tmp), sp, (int)(int32_t)v);",
        "        else if (conv == 'u' || conv == 'x' || conv == 'X') n = (lcnt >= 2) ? snprintf(tmp, sizeof(tmp), sp, (unsigned long long)v) : snprintf(tmp, sizeof(tmp), sp, (unsigned int)(uint32_t)v);",
        '        else if (conv == \'s\') { const char *s = (const char *)janus_u_ptr(v); n = snprintf(tmp, sizeof(tmp), sp, s ? s : "(null)"); }',
        "        else { tmp[0] = conv; tmp[1] = '\\0'; n = conv ? 1 : 0; }",
        "        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }",
        "    }",
        "    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\\0';",
        "    return (int)pos;",
        "}",
        "",
        "typedef struct { uint64_t start_va; uint64_t arg_va; } janus_pthread_start_t;",
        "static void *janus_pthread_tramp(void *raw_arg) { free(raw_arg); return NULL; }",
        "",
        "static void janus_lib_on_import(janus_x64_cpu_t *c, uint32_t idx) {",
        "    __atomic_fetch_add(&g_janus_import_calls, 1ull, __ATOMIC_RELAXED);",
        "    uint64_t rdi = c->r[X64_RDI], rsi = c->r[X64_RSI], rdx = c->r[X64_RDX];",
        "    uint64_t rcx = c->r[X64_RCX], r8 = c->r[X64_R8], r9 = c->r[X64_R9];",
        "    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;",
        "    switch (idx) {",
    ]
    for ie in driver.imports:
        if is_win_pe:
            body = _emit_win_x64_thunk_case(ie.name)
        else:
            norm = ie.name.lstrip("_").split("@", 1)[0].split("$", 1)[0]
            body = _emit_thunk_case(norm)
        lines.append(f"        case {ie.index}u: /* {ie.name} */ {{\n{body}\n        break; }}")
    lines.extend([
        "        default: c->halted = 1; return;",
        "    }",
        "    c->rip = x64_pop64(c);",
        "}",
        "",
        "static void janus_lib_global_init(void) {",
        f"    g_janus_img = (uint8_t *)calloc(1u, {upfx}_IMAGE_SIZE);",
        f"    if (g_janus_img) memcpy(g_janus_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);",
        "    g_janus_host_stdin = stdin; g_janus_host_stdout = stdout; g_janus_host_stderr = stderr;",
        "    g_janus_host_environ = environ;",
        "    g_janus_cb_on_import = janus_lib_on_import;",
    ])
    for slot_va, kind in data_slots:
        off = slot_va - driver.image_base
        if kind == "stderr":
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&g_janus_host_stderr; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "stdout":
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&g_janus_host_stdout; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "stdin":
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&g_janus_host_stdin; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "stack_chk_guard":
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&g_janus_stack_guard; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "environ":
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&g_janus_host_environ; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
    lines.extend([
        "}",
        "",
        "static pthread_once_t g_janus_ctors_once = PTHREAD_ONCE_INIT;",
        "static void janus_lib_run_ctors_once(void) {",
    ])
    for ctor_va in driver.init_funcs:
        lines.extend([
            "    {",
            "        janus_x64_cpu_t _c; memset(&_c, 0, sizeof(_c));",
            "        _c.bus = &g_lib_bus; _c.on_import = janus_lib_on_import;",
            "        _c.r[X64_RSP] = (uint64_t)(uintptr_t)(g_lib_stack + sizeof(g_lib_stack) - 96u);",
            f"        {pfx}_call(&_c, 0x{ctor_va:x}ull);",
            "    }",
        ])
    lines.extend([
        "}",
        "",
        "static void janus_lib_ensure_thread(void) {",
        "    pthread_once(&g_janus_lib_once, janus_lib_global_init);",
        "    if (!g_lib_tls_ready) {",
        "        memset(g_lib_tls, 0, sizeof(g_lib_tls));",
        "        janus_x64_fs_base = (uint64_t)(uintptr_t)(g_lib_tls + 2048u);",
        "        janus_x64_gs_base = (uint64_t)(uintptr_t)(g_lib_tls + 2048u);",
        "        memcpy(g_lib_tls + 2048u + 0x28u, &g_janus_stack_guard, 8u);",
        "        memcpy(g_lib_tls + 2048u + 0x30u, &g_janus_stack_guard, 8u);",
        "        memset(&g_lib_bus, 0, sizeof(g_lib_bus));",
        f"        janus_x64_bus_map(&g_lib_bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_janus_img, JANUS_MEM_RAM);",
        "        janus_x64_bus_map(&g_lib_bus, (uint64_t)(uintptr_t)g_lib_stack, sizeof(g_lib_stack), g_lib_stack, JANUS_MEM_RAM);",
        "        janus_x64_bus_map(&g_lib_bus, (uint64_t)(uintptr_t)g_lib_tls, sizeof(g_lib_tls), g_lib_tls, JANUS_MEM_RAM);",
        "        janus_x64_bus_map(&g_lib_bus, (uint64_t)(uintptr_t)g_janus_cb_stacks, sizeof(g_janus_cb_stacks), (uint8_t *)g_janus_cb_stacks, JANUS_MEM_RAM);",
        "        janus_x64_bus_map(&g_lib_bus, 0x1000ull, 0xFFFFFFFFFFFFE000ull, NULL, JANUS_MEM_MMIO);",
        "        g_lib_bus.mmio_read = janus_u_mem_r; g_lib_bus.mmio_write = janus_u_mem_w;",
        "        g_lib_bus.port_in = janus_u_port_in; g_lib_bus.port_out = janus_u_port_out;",
        "        g_janus_cb_bus = &g_lib_bus;",
        "        g_lib_tls_ready = 1;",
        "    }",
    ])
    if harden:
        lines.append("    janus_harden_reset();")
        lines.append("    janus_harden_set_mmio_window(0ull, 0xFFFFFFFFFFFFFFFFull);")
        lines.append("    janus_harden_set_max_blocks(500000000ull);")
    if driver.init_funcs:
        lines.append("    pthread_once(&g_janus_ctors_once, janus_lib_run_ctors_once);")
    lines.extend([
        "}",
        "",
        "__attribute__((visibility(\"default\")))",
        f"uint32_t janus_lib_export_count(void) {{ return {len(exports)}u; }}",
        "__attribute__((visibility(\"default\")))",
        f"const char *janus_lib_source_format(void) {{ return \"{driver.fmt}\"; }}",
        "__attribute__((visibility(\"default\")))",
        "uint64_t janus_lib_last_rdx(void) { return g_lib_last_rdx; }",
        "",
    ])

    for sym, va in exports:
        if is_win_pe:
            arg_setup = (
                "    cpu.r[X64_RCX] = a0; cpu.r[X64_RDX] = a1; cpu.r[X64_R8] = a2; cpu.r[X64_R9] = a3;\n"
                "    cpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_lib_stack + sizeof(g_lib_stack) - 96u);\n"
                "    janus_x64_mem_w64(cpu.bus, cpu.r[X64_RSP] + 32ull, a4);\n"
                "    janus_x64_mem_w64(cpu.bus, cpu.r[X64_RSP] + 40ull, a5);\n"
                "    (void)a6; (void)a7;"
            )
        else:
            arg_setup = (
                "    cpu.r[X64_RDI] = a0; cpu.r[X64_RSI] = a1; cpu.r[X64_RDX] = a2;\n"
                "    cpu.r[X64_RCX] = a3; cpu.r[X64_R8] = a4; cpu.r[X64_R9] = a5;\n"
                "    cpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_lib_stack + sizeof(g_lib_stack) - 64u);\n"
                "    janus_x64_mem_w64(cpu.bus, cpu.r[X64_RSP] + 0ull, a6);\n"
                "    janus_x64_mem_w64(cpu.bus, cpu.r[X64_RSP] + 8ull, a7);"
            )
        lines.extend([
            "__attribute__((visibility(\"default\")))",
            f"uint64_t {sym}(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7) {{",
            "    janus_lib_ensure_thread();",
            "    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
            "    cpu.bus = &g_lib_bus; cpu.on_import = janus_lib_on_import;",
            arg_setup,
            f"    {pfx}_call(&cpu, 0x{va:x}ull);",
            "    g_lib_last_rdx = cpu.r[X64_RDX];",
            "    return cpu.r[X64_RAX];",
            "}",
            "__attribute__((visibility(\"default\")))",
            f"double {sym}_f64(double x0, double x1, double x2, double x3) {{",
            "    janus_lib_ensure_thread();",
            "    janus_x64_xmm_lo[0] = x64_f64_u64(x0); janus_x64_xmm_lo[1] = x64_f64_u64(x1);",
            "    janus_x64_xmm_lo[2] = x64_f64_u64(x2); janus_x64_xmm_lo[3] = x64_f64_u64(x3);",
            "    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
            "    cpu.bus = &g_lib_bus; cpu.on_import = janus_lib_on_import;",
            "    cpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_lib_stack + sizeof(g_lib_stack) - 96u);",
            f"    {pfx}_call(&cpu, 0x{va:x}ull);",
            "    return x64_u64_f64(janus_x64_xmm_lo[0]);",
            "}",
            "",
        ])
    return "\n".join(lines) + "\n"


@dataclass
class LibraryRecompResult:
    source_format: str
    source_arch: str
    target_os: str
    output_library: str
    output_size: int
    output_sha256: str
    exported_symbols: List[str]
    block_count: int
    insn_count: int
    import_count: int
    hardened: bool
    passed: bool


def recompile_userland_library(
    raw_bytes: bytes,
    *,
    name: str = "rescued_lib",
    target_os: str = "macos_arm64",
    out_dir: str | Path,
    harden: bool = False,
    sharded: bool = False,
    blocks_per_shard: int = 256,
    exports: Optional[List[str]] = None,
) -> LibraryRecompResult:
    """Recompile an x86_64 `.dylib`, `.so`, or Windows PE32+ `.dll` into a native ARM64 `.dylib`/`.so`."""
    if target_os not in ("macos_arm64", "linux_arm64"):
        raise ValueError(f"Unsupported target_os={target_os!r}; use 'macos_arm64' or 'linux_arm64'")
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "lib_" + pfx

    drv = load_driver_bytes(raw_bytes, name=name, slice_arch="x86_64")
    if drv.arch != "x86_64":
        raise ValueError(f"recompile_userland_library requires x86_64 library, got {drv.arch}")

    sel_exports = _select_code_exports(drv, explicit_exports=exports)
    if not sel_exports:
        raise ValueError(f"No liftable code exports discovered in {name}")

    seed_vas = [va for _sym, va in sel_exports] + list(drv.init_funcs)
    c_units: List[Path] = []
    if sharded:
        lift, files = lift_x64_sharded(
            drv, prefix=pfx, strict=True, extra_seeds=seed_vas,
            blocks_per_shard=blocks_per_shard, harden=harden,
        )
        for fname, content in files.items():
            fp = out_p / fname
            fp.write_text(content, encoding="utf-8")
            if fname.endswith(".c"):
                c_units.append(fp)
    else:
        lift = lift_x64_driver(drv, prefix=pfx, strict=True, extra_seeds=seed_vas)
        if harden:
            lift = harden_lifted_c(lift).lift
        (out_p / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")

    wrap_c = _build_shared_lib_wrapper_c(drv, sel_exports, pfx=pfx, harden=harden, sharded=sharded)
    wrap_p = out_p / f"{pfx}_lib_exports.c"
    wrap_p.write_text(wrap_c, encoding="utf-8")
    c_units.append(wrap_p)

    mt_defs = ["-DJANUS_X64_THREAD_LOCAL=1", "-DJANUS_X64_ATOMIC_LOCK=1"]
    _imp_norms = {imp.name.lstrip("_").split("@", 1)[0].split("$", 1)[0] for imp in drv.imports}
    _uses_zlib = bool(_imp_norms & {
        "deflateInit2_", "deflate", "deflateEnd", "deflateReset",
        "inflateInit2_", "inflate", "inflateEnd", "inflateReset", "inflateReset2", "crc32",
    })
    _extra_libs = ["-lm"]
    if _uses_zlib:
        mt_defs.append("-DJANUS_HAS_ZLIB=1")
        _extra_libs.append("-lz")
    if target_os == "macos_arm64":
        out_lib = out_p / f"lib{pfx}_arm64.dylib"
        cc = _find_host_arm64_clang()
        if sharded and len(c_units) > 1:
            from concurrent.futures import ThreadPoolExecutor
            def _c1(src: Path) -> Path:
                obj = src.with_suffix(".o")
                p = subprocess.run(
                    [cc, "-arch", "arm64", "-fPIC", "-O2", "-pthread", "-I", str(out_p),
                     "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
                     *mt_defs, "-c", str(src), "-o", str(obj)],
                    capture_output=True, text=True, timeout=180,
                )
                if p.returncode != 0:
                    raise RuntimeError(f"dylib shard compile failed ({src.name}):\n{p.stderr[-1200:]}")
                return obj
            with ThreadPoolExecutor(max_workers=min(4, len(c_units))) as ex:
                objs = list(ex.map(_c1, c_units))
            cp = subprocess.run(
                [cc, "-arch", "arm64", "-dynamiclib", "-O2", "-pthread", *[str(o) for o in objs], *_extra_libs, "-o", str(out_lib)],
                capture_output=True, text=True, timeout=180,
            )
        else:
            cp = subprocess.run(
                [
                    cc, "-arch", "arm64", "-dynamiclib", "-O2", "-pthread",
                    "-I", str(out_p),
                    "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
                    *mt_defs, str(wrap_p), *_extra_libs, "-o", str(out_lib),
                ],
                capture_output=True, text=True, timeout=180,
            )
        if cp.returncode != 0:
            raise RuntimeError(f"Native ARM64 dylib compile failed:\n{cp.stderr[-1200:]}")
    else:
        if not _ensure_kbuild_docker_image():
            raise RuntimeError(f"Docker image {KBUILD_DOCKER_IMAGE} unavailable for linux_arm64 .so compile")
        out_lib = out_p / f"lib{pfx}_arm64.so"
        mt_str = " ".join(mt_defs)
        if sharded and len(c_units) > 1:
            unit_names = " ".join(u.name for u in c_units)
            obj_names = " ".join(u.with_suffix(".o").name for u in c_units)
            cmd = (
                f"cd /work && printf '%s\\n' {unit_names} | xargs -P 4 -I{{}} sh -c "
                f"'gcc -fPIC -O2 -pthread -I/work -Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable "
                f"{mt_str} -c \"/work/$1\" -o \"/work/${{1%.c}}.o\"' _ {{}} "
                f"&& gcc -shared -fPIC -O2 -pthread {obj_names} -lm -o /work/{out_lib.name}"
            )
        else:
            cmd = (
                f"cd /work && gcc -shared -fPIC -O2 -pthread -I/work "
                f"-Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable "
                f"{mt_str} {wrap_p.name} -lm -o /work/{out_lib.name}"
            )
        dp = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "-v", f"{out_p.resolve()}:/work",
                KBUILD_DOCKER_IMAGE,
                "sh", "-c", cmd,
            ],
            capture_output=True, text=True, timeout=300,
        )
        if dp.returncode != 0:
            raise RuntimeError(f"Native Linux ARM64 .so compile failed:\n{dp.stderr[-1200:]}")

    raw_out = out_lib.read_bytes()
    return LibraryRecompResult(
        source_format=drv.fmt,
        source_arch=drv.arch,
        target_os=target_os,
        output_library=str(out_lib),
        output_size=len(raw_out),
        output_sha256=hashlib.sha256(raw_out).hexdigest(),
        exported_symbols=[sym for sym, _va in sel_exports],
        block_count=lift.block_count,
        insn_count=lift.insn_count,
        import_count=len(drv.imports),
        hardened=harden,
        passed=True,
    )


# ============================================================================
# Pass 41 Live Verification: macOS .dylib, Windows PE32+ .dll, and Linux .so
# ============================================================================

MACOS_DYLIB_C = r'''
#include <stdint.h>
#include <stdlib.h>

static int cmp_u32(const void *pa, const void *pb) {
    uint32_t a = *(const uint32_t *)pa;
    uint32_t b = *(const uint32_t *)pb;
    return (a < b) ? -1 : (a > b ? 1 : 0);
}

__attribute__((visibility("default")))
uint32_t janus_crc32(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0u; i < len; ++i) {
        crc ^= buf[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

__attribute__((visibility("default")))
uint32_t janus_sort_checksum(uint32_t *arr, uint32_t n) {
    qsort(arr, (size_t)n, sizeof(uint32_t), cmp_u32);
    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < n; ++i) {
        h ^= arr[i];
        h *= 16777619u;
    }
    return h;
}

__attribute__((visibility("default")))
double janus_biquad_step(double x, double gain, double bias) {
    return (x * gain) + bias;
}
'''

WIN64_DLL_C = r'''
#include <stdint.h>

typedef unsigned long long size_t;
typedef void *HANDLE;

__declspec(dllimport) HANDLE GetProcessHeap(void);
__declspec(dllimport) void *HeapAlloc(HANDLE hHeap, uint32_t dwFlags, size_t dwBytes);
__declspec(dllimport) int HeapFree(HANDLE hHeap, uint32_t dwFlags, void *lpMem);

__declspec(dllexport) uint32_t win_fnv1a(const uint8_t *buf, uint32_t len) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < len; ++i) {
        h ^= buf[i];
        h *= 16777619u;
    }
    return h;
}

__declspec(dllexport) uint32_t win_heap_mix(uint32_t seed, uint32_t count) {
    HANDLE heap = GetProcessHeap();
    uint32_t *a = (uint32_t *)HeapAlloc(heap, 8u, (size_t)count * sizeof(uint32_t));
    if (!a) return 0u;
    uint32_t s = seed;
    for (uint32_t i = 0u; i < count; ++i) {
        s = s * 1664525u + 1013904223u;
        a[i] = s ^ (i * 0x9E3779B1u);
    }
    uint32_t out = 0u;
    for (uint32_t i = 0u; i < count; ++i) out ^= a[i];
    HeapFree(heap, 0u, a);
    return out;
}

int DllMainCRTStartup(void) { return 1; }
'''

LINUX_SO_C = r'''
#include <stdint.h>

__attribute__((visibility("default")))
uint32_t linux_adler32(const uint8_t *buf, uint32_t len) {
    uint32_t s1 = 1u, s2 = 0u;
    for (uint32_t i = 0u; i < len; ++i) {
        s1 = (s1 + buf[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    return (s2 << 16) | s1;
}

__attribute__((visibility("default")))
uint64_t linux_mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}
'''


def verify_pass41_shared_libs_and_linux_rescue() -> Dict[str, Any]:
    """Verify Pass 41: x86_64 .dylib, Windows PE32+ .dll, and Linux .so -> native ARM64 shared libraries."""
    cc = _find_host_arm64_clang()
    llvm_cc = _find_llvm_clang()
    lld_link = _find_lld_link()
    llvm_lib = _find_llvm_lib()

    with tempfile.TemporaryDirectory(prefix="janus_pass41_lib_") as td_str:
        td = Path(td_str)

        # ---- 1) macOS x86_64 .dylib -> native ARM64 .dylib loaded directly via Python ctypes.CDLL ----
        mac_c = td / "mac_dsp.c"
        mac_c.write_text(MACOS_DYLIB_C, encoding="utf-8")
        mac_x64 = td / "libmac_dsp_x64.dylib"
        subprocess.run([cc, "-arch", "x86_64", "-dynamiclib", "-O2", str(mac_c), "-o", str(mac_x64)], check=True, timeout=60)
        mac_x64_bytes = mac_x64.read_bytes()

        # Ground truth in Python
        payload = b"JANUS-AOT-SHARED-LIBRARY-RESCUE-2026"
        import zlib
        exp_crc = zlib.crc32(payload) & 0xFFFFFFFF
        raw_arr = [91, 14, 777, 3, 4096, 12, 88, 1]
        sorted_arr = sorted(raw_arr)
        exp_h = 2166136261
        for v in sorted_arr:
            exp_h = ((exp_h ^ v) * 16777619) & 0xFFFFFFFF
        exp_f64 = 1.5 * 2.25 + 0.125

        mac_res = recompile_userland_library(
            mac_x64_bytes, name="mac_dsp", target_os="macos_arm64", out_dir=td / "mac_arm64_lib", harden=True,
        )
        lib = ctypes.CDLL(mac_res.output_library)
        lib.janus_crc32.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
        lib.janus_crc32.restype = ctypes.c_uint32
        lib.janus_sort_checksum.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
        lib.janus_sort_checksum.restype = ctypes.c_uint32
        lib.janus_biquad_step_f64.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
        lib.janus_biquad_step_f64.restype = ctypes.c_double

        got_crc = int(lib.janus_crc32(payload, len(payload)))
        c_arr = (ctypes.c_uint32 * len(raw_arr))(*raw_arr)
        got_h = int(lib.janus_sort_checksum(c_arr, len(raw_arr)))
        got_sorted = list(c_arr)
        got_f64 = float(lib.janus_biquad_step_f64(1.5, 2.25, 0.125))
        mac_ok = (got_crc == exp_crc and got_h == exp_h and got_sorted == sorted_arr and got_f64 == exp_f64)

        # 1-byte mutation control on input payload proves live computation (not hardcoded)
        mut_payload = bytearray(payload)
        mut_payload[0] ^= 0x01
        mac_mut_caught = (int(lib.janus_crc32(bytes(mut_payload), len(mut_payload))) != exp_crc)

        # ---- 2) Windows x86_64 PE32+ .dll -> native Apple Silicon ARM64 .dylib loaded via Python ctypes.CDLL ----
        win_ok = False
        win_mut_caught = False
        win_exports: List[str] = []
        if llvm_cc and lld_link and llvm_lib:
            k32 = td / "kernel32.lib"
            _build_minimal_import_lib(
                llvm_lib, "KERNEL32.dll",
                [("GetProcessHeap", False), ("HeapAlloc", False), ("HeapFree", False)],
                "x64", k32,
            )
            wc = td / "win_compute.c"
            wc.write_text(WIN64_DLL_C, encoding="utf-8")
            wobj = td / "win_compute.obj"
            wdll = td / "win_compute.dll"
            subprocess.run(
                [llvm_cc, "-target", "x86_64-pc-windows-msvc", "-O2", "-ffreestanding",
                 "-fno-stack-protector", "-mno-stack-arg-probe", "-c", str(wc), "-o", str(wobj)],
                check=True, capture_output=True, text=True, timeout=60,
            )
            subprocess.run(
                [lld_link, "/DLL", "/MACHINE:X64", "/ENTRY:DllMainCRTStartup",
                 "/NODEFAULTLIB", f"/OUT:{wdll}", str(wobj), str(k32)],
                check=True, capture_output=True, text=True, timeout=60,
            )
            win_res = recompile_userland_library(
                wdll.read_bytes(), name="win_compute", target_os="macos_arm64", out_dir=td / "win_to_mac_dylib", harden=True,
            )
            win_exports = list(win_res.exported_symbols)
            wlib = ctypes.CDLL(win_res.output_library)
            wlib.win_fnv1a.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
            wlib.win_fnv1a.restype = ctypes.c_uint32
            wlib.win_heap_mix.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
            wlib.win_heap_mix.restype = ctypes.c_uint32

            exp_fnv = 2166136261
            for b in payload:
                exp_fnv = ((exp_fnv ^ b) * 16777619) & 0xFFFFFFFF
            s = 0xCAFEBABE
            exp_mix = 0
            for i in range(16):
                s = (s * 1664525 + 1013904223) & 0xFFFFFFFF
                exp_mix ^= (s ^ ((i * 0x9E3779B1) & 0xFFFFFFFF))

            got_fnv = int(wlib.win_fnv1a(payload, len(payload)))
            got_mix = int(wlib.win_heap_mix(0xCAFEBABE, 16))
            win_ok = (got_fnv == exp_fnv and got_mix == exp_mix)
            win_mut_caught = (int(wlib.win_fnv1a(bytes(mut_payload), len(mut_payload))) != exp_fnv)

        # ---- 3) Linux x86_64 ELF64 .so -> native Linux AArch64 .so loaded via dlopen/dlsym in Alpine ARM64 ----
        lin_ok = False
        lin_e_machine = 0
        lin_stdout = ""
        if llvm_cc and _ensure_kbuild_docker_image():
            lc = td / "linux_hash.c"
            lc.write_text(LINUX_SO_C, encoding="utf-8")
            lobj = td / "linux_hash.o"
            lso = td / "liblinux_hash_x64.so"
            subprocess.run(
                [llvm_cc, "-target", "x86_64-unknown-linux-gnu", "-O2", "-ffreestanding",
                 "-fno-stack-protector", "-fPIC", "-c", str(lc), "-o", str(lobj)],
                check=True, capture_output=True, text=True, timeout=60,
            )
            lld = next(
                (c for c in ("/opt/homebrew/bin/ld.lld", "/opt/homebrew/opt/lld/bin/ld.lld",
                             str(Path(llvm_cc).parent / "ld.lld"), shutil.which("ld.lld") or "")
                 if c and Path(c).is_file()),
                "ld.lld",
            )
            subprocess.run([lld, "-shared", str(lobj), "-o", str(lso)], check=True, capture_output=True, text=True, timeout=60)
            lin_dir = td / "lin_arm64_so"
            lin_res = recompile_userland_library(
                lso.read_bytes(), name="linux_hash", target_os="linux_arm64", out_dir=lin_dir, harden=True,
            )
            lin_raw = Path(lin_res.output_library).read_bytes()
            lin_e_machine = struct.unpack_from("<H", lin_raw, 18)[0]

            exp_adler = zlib.adler32(payload) & 0xFFFFFFFF
            x = 0x123456789ABCDEF0
            x ^= (x >> 30)
            x = (x * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
            x ^= (x >> 27)
            x = (x * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
            x ^= (x >> 31)
            exp_mix64 = x

            caller_c = lin_dir / "dlopen_caller.c"
            caller_c.write_text(
                f'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
int main(void) {{
    void *h = dlopen("/work/{Path(lin_res.output_library).name}", RTLD_NOW);
    if (!h) {{ fprintf(stderr, "dlopen: %s\\n", dlerror()); return 2; }}
    uint32_t (*adler)(const uint8_t *, uint32_t) = dlsym(h, "linux_adler32");
    uint64_t (*mix64)(uint64_t) = dlsym(h, "linux_mix64");
    if (!adler || !mix64) return 3;
    const char *msg = "{payload.decode("ascii")}";
    uint32_t a = adler((const uint8_t *)msg, (uint32_t)strlen(msg));
    uint64_t m = mix64(0x123456789ABCDEF0ull);
    printf("JANUS_SO_OK ADLER=%08x MIX=%016llx\\n", a, (unsigned long long)m);
    dlclose(h);
    return 0;
}}
''',
                encoding="utf-8",
            )
            dr = subprocess.run(
                [
                    "docker", "run", "--rm", "--platform", "linux/arm64",
                    "-v", f"{lin_dir.resolve()}:/work",
                    KBUILD_DOCKER_IMAGE,
                    "sh", "-c", "gcc -O2 /work/dlopen_caller.c -ldl -o /work/dlopen_caller && /work/dlopen_caller",
                ],
                capture_output=True, text=True, timeout=60,
            )
            lin_stdout = dr.stdout.strip()
            exp_lin_line = f"JANUS_SO_OK ADLER={exp_adler:08x} MIX={exp_mix64:016x}"
            lin_ok = (dr.returncode == 0 and lin_e_machine == 183 and lin_stdout == exp_lin_line)

    passed = bool(mac_ok and mac_mut_caught and win_ok and win_mut_caught and lin_ok)
    return {
        "macos_x64_dylib_to_arm64_ctypes": {
            "passed": bool(mac_ok and mac_mut_caught),
            "exports": mac_res.exported_symbols,
            "crc32_match": got_crc == exp_crc,
            "qsort_checksum_match": got_h == exp_h,
            "biquad_f64_match": got_f64 == exp_f64,
            "mutation_caught": mac_mut_caught,
        },
        "win64_dll_to_macos_arm64_ctypes": {
            "passed": bool(win_ok and win_mut_caught),
            "exports": win_exports,
            "mutation_caught": win_mut_caught,
        },
        "linux_x64_so_to_linux_arm64_dlopen": {
            "passed": lin_ok,
            "output_e_machine": lin_e_machine,
            "stdout": lin_stdout,
        },
        "passed": passed,
    }
