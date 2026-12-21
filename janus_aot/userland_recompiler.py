"""Pass 33: Same-OS Cross-ISA Userland Binary Recompiler & Native libc Thunk Engine.

Recompiles real compiled userland `x86_64` Mach-O (macOS) and `x86_64` ELF64 (Linux)
CLI executables and libraries into native `arm64` Mach-O (Apple Silicon) or native
`arm64` Linux ELF64 executables with:
  - Direct 64-bit native virtual address space (`malloc` heap, guest stack, and `FILE*`
    pointers pass cleanly across host/guest boundaries; image-range VAs translate via
    `janus_user_ptr`)
  - SysV AMD64 to native `libc` / C++ ABI thunk table (`malloc`/`calloc`/`realloc`/`free`,
    `memcpy`/`memmove`/`memset`/`memcmp`, string ops, Apple `*_chk` fortified variants,
    `fopen`/`fclose`/`fread`/`fwrite`/`fseek`/`ftell`/`fflush`/`fgets`/`fputs`/`puts`/`putchar`,
    UB-free SysV format walker for `printf`/`fprintf`/`sprintf`/`snprintf`/`*printf_chk`,
    math/strtol/`__error`/`__errno_location`, and C++ `operator new`/`delete`)
  - GOT / Mach-O dyld data-symbol binding (`__stderrp`/`stderr`, `__stdoutp`/`stdout`,
    `__stdinp`/`stdin`, `__stack_chk_guard`)
  - Native-to-guest re-entrant callback trampolines (`qsort`, `bsearch`)
  - Optional `--harden`, `--sharded` parallel multi-file C compilation, and opt-in
    `--fallback-interp` support

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .formats import LoadedDriver, load_driver_bytes
from .lift_x64 import lift_x64_driver
try:
    from .lift_x64 import lift_x64_sharded
except ImportError:
    lift_x64_sharded = None  # type: ignore[assignment]
from .stock_linux_ko_and_io_bridges import KBUILD_DOCKER_IMAGE, _ensure_kbuild_docker_image
from .universal_hardening_and_raw_flash import harden_lifted_c
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang, _find_lld, _find_llvm_clang


# ============================================================================
# Native C99 Userland Runtime & SysV-AMD64 -> Host libc Thunk Generator
# ============================================================================

_DATA_IMPORT_NAMES = {
    "stderrp": "stderr",
    "stderr": "stderr",
    "stdoutp": "stdout",
    "stdout": "stdout",
    "stdinp": "stdin",
    "stdin": "stdin",
    "stack_chk_guard": "stack_chk_guard",
    "optind": "optind",
    "optarg": "optarg",
    "opterr": "opterr",
    "optopt": "optopt",
    "DefaultRuneLocale": "DefaultRuneLocale",
    "mb_cur_max_var": "mb_cur_max",
    "progname": "progname",
    "progname_full": "progname",
    "program_invocation_name": "progname",
    "program_invocation_short_name": "progname",
    "environ": "environ",
}


def _build_userland_harness_c(
    driver: LoadedDriver,
    *,
    pfx: str,
    sharded: bool = False,
    harden: bool = False,
    fallback_interp: bool = False,
    atomic_lock: bool = True,
) -> str:
    """Emit the native C99 userland runtime, GOT data binder, qsort trampoline, and libc thunks."""
    upfx = pfx.upper()
    # Collect data-symbol GOT / COPY slot VAs that need live host pointers/values written into g_img
    data_slots: List[Tuple[int, str, bool]] = []
    seen_slots: set[int] = set()
    for va, ie in driver.iat_by_va.items():
        if driver.image_base <= va < driver.image_base + len(driver.image):
            norm = ie.name.lstrip("_")
            if norm in _DATA_IMPORT_NAMES and va not in seen_slots:
                seen_slots.add(va)
                data_slots.append((va, _DATA_IMPORT_NAMES[norm], ie.dll == "ELF_COPY"))
    # Also scan driver.imports in case iat_va is inside image
    for ie in driver.imports:
        va = ie.iat_va
        if driver.image_base <= va < driver.image_base + len(driver.image):
            norm = ie.name.lstrip("_")
            if norm in _DATA_IMPORT_NAMES and va not in seen_slots:
                seen_slots.add(va)
                data_slots.append((va, _DATA_IMPORT_NAMES[norm], ie.dll == "ELF_COPY"))

    lines: List[str] = [
        "/* JANUS-AOT Clean-Room Userland Recompiler Host Runtime & SysV-AMD64 Thunk Engine */",
        "#define _DARWIN_C_SOURCE 1",
        "#define _GNU_SOURCE 1",
        "#define JANUS_X64_THREAD_LOCAL 1",
    ]
    if atomic_lock:
        lines.append("#define JANUS_X64_ATOMIC_LOCK 1")
    lines.extend([
        "#include <ctype.h>",
        "#include <dirent.h>",
        "#include <dlfcn.h>",
        "#include <errno.h>",
        "#include <iconv.h>",
        "#include <langinfo.h>",
        "#include <limits.h>",
        "#include <fcntl.h>",
        "#include <fnmatch.h>",
        "#include <getopt.h>",
        "#include <inttypes.h>",
        "#include <libgen.h>",
        "#include <locale.h>",
        "#include <math.h>",
        "#include <pthread.h>",
        "#include <pwd.h>",
        "#include <regex.h>",
        "#include <sched.h>",
        "#include <signal.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <strings.h>",
        "#include <sys/ioctl.h>",
        "#include <sys/mman.h>",
        "#include <sys/stat.h>",
        "#include <sys/time.h>",
        "#include <sys/wait.h>",
        "#include <time.h>",
        "#include <unistd.h>",
        "#include <utime.h>",
        "#include <wchar.h>",
        "#include <wctype.h>",
        "#ifdef __APPLE__",
        "#include <copyfile.h>",
        "#include <err.h>",
        "#include <fts.h>",
        "#include <runetype.h>",
        "#include <sys/attr.h>",
        "#include <sys/event.h>",
        "#endif",
        "#ifdef JANUS_HAS_BZ2",
        "#include <bzlib.h>",
        "#endif",
        "#ifdef JANUS_HAS_ZLIB",
        "#include <zlib.h>",
        "#endif",
    ])
    if sharded:
        lines.append(f'#include "{pfx}_common.h"')
        if fallback_interp:
            lines.append("extern uint64_t janus_x64_fallback_hits;")
            lines.append("extern uint64_t janus_x64_fallback_insns;")
            lines.append("extern uint64_t janus_x64_last_fallback_va;")
            lines.append("extern uint64_t janus_x64_fallback_budget;")
            lines.append("extern int janus_x64_fallback_budget_exceeded;")
    else:
        lines.append(f'#include "{pfx}_lifted.c"')
    lines.append(f"static void janus_cb_dispatch(janus_x64_cpu_t *c) {{ {pfx}_dispatch(c); }}")

    lines.append(r'''
static uint8_t *g_janus_img = NULL;
static uint8_t g_janus_stack[512 * 1024] __attribute__((aligned(16)));
static uint8_t g_janus_tls[4096] __attribute__((aligned(16)));
static FILE *g_janus_host_stdin = NULL;
static FILE *g_janus_host_stdout = NULL;
static FILE *g_janus_host_stderr = NULL;
extern char **environ;
static char **g_janus_host_environ = NULL;
static uint64_t g_janus_stack_guard = 0x5A17C0DECAFEBABEull;
static int g_janus_mb_cur_max = 1;
static char *g_janus_progname = (char *)"janus";
static uint64_t g_janus_import_calls = 0ull;
static uint64_t g_janus_cb_calls = 0ull;
static uint64_t g_janus_sig_calls = 0ull;
static uint64_t g_janus_sig_handlers[64];
static uint8_t g_janus_sig_stack[64 * 1024] __attribute__((aligned(16)));
static uint64_t g_janus_elf_init_sp[256] __attribute__((aligned(16)));
static void *g_janus_dlsym_slots[64];
static uint32_t g_janus_dlsym_count = 0u;

static pthread_mutex_t g_janus_mtx_meta = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t *janus_get_host_mutex(void *guest_slot, int recursive) {
    if (!guest_slot) return NULL;
    pthread_mutex_t *m = NULL;
    memcpy(&m, guest_slot, sizeof(m));
    if (m && ((uintptr_t)m >= 0x10000ull)) return m;
    pthread_mutex_lock(&g_janus_mtx_meta);
    memcpy(&m, guest_slot, sizeof(m));
    if (!m || ((uintptr_t)m < 0x10000ull)) {
        m = (pthread_mutex_t *)calloc(1u, sizeof(pthread_mutex_t));
        if (m) {
            if (recursive) {
                pthread_mutexattr_t ma;
                pthread_mutexattr_init(&ma);
                pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_RECURSIVE);
                pthread_mutex_init(m, &ma);
                pthread_mutexattr_destroy(&ma);
            } else {
                pthread_mutex_init(m, NULL);
            }
            memcpy(guest_slot, &m, sizeof(m));
        }
    }
    pthread_mutex_unlock(&g_janus_mtx_meta);
    return m;
}

static uint64_t janus_dlsym_register(void *sym) {
    if (!sym) return 0ull;
    for (uint32_t i = 0u; i < g_janus_dlsym_count && i < 64u; ++i) {
        if (g_janus_dlsym_slots[i] == sym) {
            return JANUS_X64_IMPORT_BASE | (0x40000000ull + (uint64_t)i);
        }
    }
    uint32_t slot = __atomic_fetch_add(&g_janus_dlsym_count, 1u, __ATOMIC_RELAXED);
    if (slot >= 64u) return 0ull;
    g_janus_dlsym_slots[slot] = sym;
    return JANUS_X64_IMPORT_BASE | (0x40000000ull + (uint64_t)slot);
}
''')

    lines.append(f'''
static inline void *janus_u_ptr(uint64_t va) {{
    if (va == 0ull) return NULL;
    if (va >= {upfx}_IMAGE_BASE && va < ({upfx}_IMAGE_BASE + (uint64_t){upfx}_IMAGE_SIZE)) {{
        return (void *)(g_janus_img + (va - {upfx}_IMAGE_BASE));
    }}
    return (void *)(uintptr_t)va;
}}

static inline uint64_t janus_host_to_u(const void *p) {{
    if (!p) return 0ull;
    uintptr_t u = (uintptr_t)p;
    uintptr_t b = (uintptr_t)g_janus_img;
    if (g_janus_img && u >= b && u < b + (uintptr_t){upfx}_IMAGE_SIZE) {{
        return (uint64_t){upfx}_IMAGE_BASE + (uint64_t)(u - b);
    }}
    return (uint64_t)u;
}}

static uint64_t janus_u_mem_r(janus_x64_bus_t *bus, uint64_t addr, int width) {{
    (void)bus;
    void *p = janus_u_ptr(addr);
    if (!p) return 0ull;
    uint64_t v = 0ull;
    if (width == 1) {{ uint8_t x = 0; memcpy(&x, p, 1); v = x; }}
    else if (width == 2) {{ uint16_t x = 0; memcpy(&x, p, 2); v = x; }}
    else if (width == 4) {{ uint32_t x = 0; memcpy(&x, p, 4); v = x; }}
    else {{ memcpy(&v, p, 8); }}
    return v;
}}

static void janus_u_mem_w(janus_x64_bus_t *bus, uint64_t addr, uint64_t val, int width) {{
    (void)bus;
    void *p = janus_u_ptr(addr);
    if (!p) return;
    if (width == 1) {{ uint8_t x = (uint8_t)val; memcpy(p, &x, 1); }}
    else if (width == 2) {{ uint16_t x = (uint16_t)val; memcpy(p, &x, 2); }}
    else if (width == 4) {{ uint32_t x = (uint32_t)val; memcpy(p, &x, 4); }}
    else {{ memcpy(p, &val, 8); }}
}}

static uint32_t janus_u_port_in(janus_x64_bus_t *bus, uint16_t port, int width) {{ (void)bus; (void)port; (void)width; return 0u; }}
static void janus_u_port_out(janus_x64_bus_t *bus, uint16_t port, uint32_t val, int width) {{ (void)bus; (void)port; (void)val; (void)width; }}
''')

    # Re-entrant native-to-guest callback trampoline (thread-local for qsort / bsearch) + POSIX pthread trampoline
    harden_thr_init = (
        "    janus_harden_reset();\n"
        "    janus_harden_set_mmio_window(0ull, 0xFFFFFFFFFFFFFFFFull);\n"
        "    janus_harden_set_max_blocks(50000000ull);\n"
        if harden else ""
    )
    lines.append(f'''
static _Thread_local janus_x64_bus_t *g_janus_cb_bus = NULL;
static void (*g_janus_cb_on_import)(janus_x64_cpu_t *, uint32_t) = NULL;
static _Thread_local uint64_t g_janus_cb_va = 0ull;
static _Thread_local uint64_t g_janus_cb_arg = 0ull;
static _Thread_local int g_janus_cb_depth = 0;
static _Thread_local uint8_t g_janus_cb_stacks[4][32 * 1024] __attribute__((aligned(16)));

static int janus_qsort_tramp(const void *a, const void *b) {{
    int d = g_janus_cb_depth;
    if (d < 0 || d >= 4) return 0;
    g_janus_cb_depth++;
    __atomic_fetch_add(&g_janus_cb_calls, 1ull, __ATOMIC_RELAXED);
    janus_x64_cpu_t sub;
    memset(&sub, 0, sizeof(sub));
    sub.bus = g_janus_cb_bus;
    sub.on_import = g_janus_cb_on_import;
    sub.r[X64_RSP] = (uint64_t)(uintptr_t)(g_janus_cb_stacks[d] + sizeof(g_janus_cb_stacks[d]) - 64u);
    sub.r[X64_RDI] = (uint64_t)(uintptr_t)a;
    sub.r[X64_RSI] = (uint64_t)(uintptr_t)b;
    sub.r[X64_RDX] = g_janus_cb_arg;
    {pfx}_call(&sub, g_janus_cb_va);
    g_janus_cb_depth--;
    return (int)(int32_t)sub.r[X64_RAX];
}}

static void janus_sig_tramp(int sig) {{
    if (sig <= 0 || sig >= 64) return;
    uint64_t hva = g_janus_sig_handlers[sig];
    if (!hva || !g_janus_cb_bus || !g_janus_cb_on_import) return;
    __atomic_fetch_add(&g_janus_sig_calls, 1ull, __ATOMIC_RELAXED);
    janus_x64_cpu_t sub;
    memset(&sub, 0, sizeof(sub));
    sub.bus = g_janus_cb_bus;
    sub.on_import = g_janus_cb_on_import;
    sub.r[X64_RSP] = (uint64_t)(uintptr_t)(g_janus_sig_stack + sizeof(g_janus_sig_stack) - 64u);
    sub.r[X64_RDI] = (uint64_t)(int64_t)sig;
    {pfx}_call(&sub, hva);
}}

static int janus_run_main_va(uint64_t main_va, int argc, char **argv) {{
    janus_x64_cpu_t mcpu;
    memset(&mcpu, 0, sizeof(mcpu));
    mcpu.bus = g_janus_cb_bus;
    mcpu.on_import = g_janus_cb_on_import;
    mcpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_janus_stack + sizeof(g_janus_stack) - 128u);
    mcpu.r[X64_RDI] = (uint64_t)(uint32_t)argc;
    mcpu.r[X64_RSI] = (uint64_t)(uintptr_t)argv;
    {pfx}_call(&mcpu, main_va);
    return (int)(int32_t)mcpu.r[X64_RAX];
}}

/* Clean-room headless SDL2 software-framebuffer + PCM audio bridge (Passes 48B & 49B) */
typedef struct {{
    int inited;
    int w, h;
    uint32_t frames_presented;
    uint32_t ticks_ms;
    uint64_t fb_fnv;
    uint64_t audio_bytes;
    uint64_t audio_fnv;
    uint32_t *pixels;
    uint32_t key_idx;
    int key_stage;
}} janus_sdl2_state_t;
static janus_sdl2_state_t g_janus_sdl = {{ 0, 0, 0, 0u, 0u, 14695981039346656037ull, 0ull, 14695981039346656037ull, NULL, 0u, 0 }};

static void janus_sdl_hash_bytes(uint64_t *h, const uint8_t *p, size_t n) {{
    uint64_t v = *h;
    for (size_t i = 0; i < n; ++i) {{ v ^= (uint64_t)p[i]; v *= 1099511628211ull; }}
    *h = v;
}}

static void janus_sdl_maybe_dump_ppm(void) {{
    const char *path = getenv("JANUS_SDL_DUMP_PPM");
    if (!path || !path[0] || !g_janus_sdl.pixels || g_janus_sdl.w <= 0 || g_janus_sdl.h <= 0) return;
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    fprintf(fp, "P6\\n%d %d\\n255\\n", g_janus_sdl.w, g_janus_sdl.h);
    size_t n = (size_t)g_janus_sdl.w * (size_t)g_janus_sdl.h;
    for (size_t i = 0; i < n; ++i) {{
        uint32_t px = g_janus_sdl.pixels[i];
        uint8_t rgb[3] = {{ (uint8_t)((px >> 16) & 0xFFu), (uint8_t)((px >> 8) & 0xFFu), (uint8_t)(px & 0xFFu) }};
        fwrite(rgb, 1, 3, fp);
    }}
    fclose(fp);
}}

static void janus_sdl_finish_and_report(void) {{
    janus_sdl_maybe_dump_ppm();
    if (getenv("JANUS_SDL_REPORT")) {{
        fprintf(stdout, "JANUS_SDL2_SUMMARY w=%d h=%d frames=%u fb_fnv=%016llx audio_bytes=%llu audio_fnv=%016llx\\n",
            g_janus_sdl.w, g_janus_sdl.h, g_janus_sdl.frames_presented,
            (unsigned long long)g_janus_sdl.fb_fnv, (unsigned long long)g_janus_sdl.audio_bytes,
            (unsigned long long)g_janus_sdl.audio_fnv);
        fflush(stdout);
    }}
}}

/* Deterministic headless SDL_PollEvent feeder (supports JANUS_SDL_KEYS="frame:keycode,..." + JANUS_SDL_MAX_FRAMES) */
static int janus_sdl_poll_event(uint8_t *ev_buf) {{
    if (!ev_buf) return 0;
    const char *keys_env = getenv("JANUS_SDL_KEYS");
    if (keys_env && keys_env[0]) {{
        const char *p = keys_env;
        uint32_t idx = 0u;
        while (*p) {{
            while (*p == ',' || *p == ' ') p++;
            if (!*p) break;
            char *ep1 = NULL, *ep2 = NULL;
            unsigned long fnum = strtoul(p, &ep1, 0);
            if (!ep1 || *ep1 != ':') break;
            unsigned long kcode = strtoul(ep1 + 1, &ep2, 0);
            p = ep2 ? ep2 : (ep1 + 1);
            if (idx == g_janus_sdl.key_idx) {{
                if (g_janus_sdl.frames_presented >= (uint32_t)fnum && g_janus_sdl.key_stage == 0) {{
                    memset(ev_buf, 0, 56u);
                    uint32_t ty = 0x300u; /* SDL_KEYDOWN */
                    uint32_t sym = (uint32_t)kcode;
                    memcpy(ev_buf + 0, &ty, 4u);
                    memcpy(ev_buf + 16, &sym, 4u);
                    g_janus_sdl.key_stage = 1;
                    return 1;
                }}
                if (g_janus_sdl.frames_presented >= (uint32_t)fnum + 1u && g_janus_sdl.key_stage == 1) {{
                    memset(ev_buf, 0, 56u);
                    uint32_t ty = 0x301u; /* SDL_KEYUP */
                    uint32_t sym = (uint32_t)kcode;
                    memcpy(ev_buf + 0, &ty, 4u);
                    memcpy(ev_buf + 16, &sym, 4u);
                    g_janus_sdl.key_stage = 0;
                    g_janus_sdl.key_idx++;
                    return 1;
                }}
                break;
            }}
            idx++;
        }}
    }}
    const char *max_f = getenv("JANUS_SDL_MAX_FRAMES");
    if (max_f && max_f[0]) {{
        uint32_t lim = (uint32_t)strtoul(max_f, NULL, 10);
        if (lim > 0u && g_janus_sdl.frames_presented >= lim) {{
            janus_sdl_finish_and_report();
            exit(0);
        }}
    }}
    return 0;
}}

#ifdef __APPLE__
static _Thread_local uint64_t g_janus_fts_cb_va = 0ull;
static int janus_fts_tramp(const FTSENT **a, const FTSENT **b) {{
    if (!g_janus_fts_cb_va) return 0;
    uint64_t prev = g_janus_cb_va;
    g_janus_cb_va = g_janus_fts_cb_va;
    int r = janus_qsort_tramp((const void *)a, (const void *)b);
    g_janus_cb_va = prev;
    return r;
}}
#endif

typedef struct {{
    uint64_t start_va;
    uint64_t arg_va;
}} janus_pthread_start_t;

static void *janus_pthread_tramp(void *raw_arg) {{
    janus_pthread_start_t st = *(janus_pthread_start_t *)raw_arg;
    free(raw_arg);
    uint8_t *tstack = (uint8_t *)calloc(1u, 256u * 1024u);
    uint8_t *ttls = (uint8_t *)calloc(1u, 4096u);
    if (!tstack || !ttls) {{
        free(tstack);
        free(ttls);
        return NULL;
    }}
    janus_x64_fs_base = (uint64_t)(uintptr_t)(ttls + 2048u);
    janus_x64_gs_base = (uint64_t)(uintptr_t)(ttls + 2048u);
    memcpy(ttls + 2048u + 0x28u, &g_janus_stack_guard, 8u);
    memcpy(ttls + 2048u + 0x30u, &g_janus_stack_guard, 8u);
{harden_thr_init}    janus_x64_bus_t tbus;
    memset(&tbus, 0, sizeof(tbus));
    janus_x64_bus_map(&tbus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_janus_img, JANUS_MEM_RAM);
    janus_x64_bus_map(&tbus, (uint64_t)(uintptr_t)tstack, 256u * 1024u, tstack, JANUS_MEM_RAM);
    janus_x64_bus_map(&tbus, (uint64_t)(uintptr_t)ttls, 4096u, ttls, JANUS_MEM_RAM);
    janus_x64_bus_map(&tbus, (uint64_t)(uintptr_t)g_janus_cb_stacks, sizeof(g_janus_cb_stacks), (uint8_t *)g_janus_cb_stacks, JANUS_MEM_RAM);
    janus_x64_bus_map(&tbus, 0x1000ull, 0xFFFFFFFFFFFFE000ull, NULL, JANUS_MEM_MMIO);
    tbus.mmio_read = janus_u_mem_r;
    tbus.mmio_write = janus_u_mem_w;
    tbus.port_in = janus_u_port_in;
    tbus.port_out = janus_u_port_out;
    g_janus_cb_bus = &tbus;
    janus_x64_cpu_t tcpu;
    memset(&tcpu, 0, sizeof(tcpu));
    tcpu.bus = &tbus;
    tcpu.on_import = g_janus_cb_on_import;
    tcpu.r[X64_RSP] = (uint64_t)(uintptr_t)(tstack + (256u * 1024u) - 64u);
    tcpu.r[X64_RDI] = st.arg_va;
    {pfx}_call(&tcpu, st.start_va);
    void *ret_ptr = (void *)(uintptr_t)tcpu.r[X64_RAX];
    free(tstack);
    free(ttls);
    return ret_ptr;
}}
''')

    # Clean-room UB-free SysV AMD64 variadic format walker
    lines.append(r'''
static uint64_t janus_sysv_next_gp(const janus_x64_cpu_t *c, int *gp_idx, int *stk_idx) {
    static const int gp_regs[6] = { X64_RDI, X64_RSI, X64_RDX, X64_RCX, X64_R8, X64_R9 };
    if (*gp_idx < 6) {
        return c->r[gp_regs[(*gp_idx)++]];
    }
    /* Return address sits at [RSP]; 7th+ integer args start at [RSP + 8] */
    uint64_t addr = c->r[X64_RSP] + 8ull + (uint64_t)(*stk_idx) * 8ull;
    (*stk_idx)++;
    return janus_x64_mem_r64(c->bus, addr);
}

static double janus_sysv_next_fp(const janus_x64_cpu_t *c, int *fp_idx, int *stk_idx) {
    if (*fp_idx < 8) {
        return x64_u64_f64(janus_x64_xmm_lo[(*fp_idx)++]);
    }
    uint64_t addr = c->r[X64_RSP] + 8ull + (uint64_t)(*stk_idx) * 8ull;
    (*stk_idx)++;
    return x64_u64_f64(janus_x64_mem_r64(c->bus, addr));
}

static int janus_sysv_vformat(
    char *dst,
    size_t cap,
    const char *fmt,
    const janus_x64_cpu_t *c,
    int gp_start
) {
    int gp_i = gp_start;
    int fp_i = 0;
    int stk_i = 0;
    size_t pos = 0u;
    if (!fmt) return 0;
    const char *p = fmt;
    while (*p) {
        if (*p != '%') {
            if (dst && pos + 1u < cap) dst[pos] = *p;
            pos++;
            p++;
            continue;
        }
        const char *spec_start = p++;
        if (*p == '%') {
            if (dst && pos + 1u < cap) dst[pos] = '%';
            pos++;
            p++;
            continue;
        }
        char spec[64];
        size_t sp_pos = 0u;
        spec[sp_pos++] = '%';
        while (*p && strchr("-+ #0", *p)) { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        if (*p == '*') {
            p++;
            int _w = (int)(int32_t)janus_sysv_next_gp(c, &gp_i, &stk_i);
            if (sp_pos + 1u < sizeof(spec)) {
                int _n = snprintf(spec + sp_pos, sizeof(spec) - sp_pos, "%d", _w);
                if (_n > 0) sp_pos += ((size_t)_n < sizeof(spec) - sp_pos) ? (size_t)_n : (sizeof(spec) - 1u - sp_pos);
            }
        } else {
            while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        }
        if (*p == '.') {
            p++;
            if (*p == '*') {
                p++;
                int _pr = (int)(int32_t)janus_sysv_next_gp(c, &gp_i, &stk_i);
                if (_pr >= 0 && sp_pos + 1u < sizeof(spec)) {
                    spec[sp_pos++] = '.';
                    if (sp_pos + 1u < sizeof(spec)) {
                        int _n = snprintf(spec + sp_pos, sizeof(spec) - sp_pos, "%d", _pr);
                        if (_n > 0) sp_pos += ((size_t)_n < sizeof(spec) - sp_pos) ? (size_t)_n : (sizeof(spec) - 1u - sp_pos);
                    }
                }
            } else {
                if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = '.';
                while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
            }
        }
        int lcnt = 0;
        int is_z = 0;
        while (*p == 'l') { lcnt++; if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        if (*p == 'q') { lcnt = 2; if (sp_pos + 2u < sizeof(spec)) { spec[sp_pos++] = 'l'; spec[sp_pos++] = 'l'; } p++; }
        else if (*p == 'z' || *p == 'j' || *p == 't') { is_z = 1; if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        else if (*p == 'h') { while (*p == 'h') { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; } }
        char conv = *p ? *p++ : '\0';
        if (conv && sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = conv;
        spec[(sp_pos < sizeof(spec)) ? sp_pos : (sizeof(spec) - 1u)] = '\0';
        (void)spec_start;

        char tmp[512];
        int n = 0;
        if (conv == 'd' || conv == 'i') {
            uint64_t v = janus_sysv_next_gp(c, &gp_i, &stk_i);
            if (lcnt >= 2) n = snprintf(tmp, sizeof(tmp), spec, (long long)v);
            else if (lcnt == 1 || is_z) n = snprintf(tmp, sizeof(tmp), spec, (long)v);
            else n = snprintf(tmp, sizeof(tmp), spec, (int)(int32_t)v);
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            uint64_t v = janus_sysv_next_gp(c, &gp_i, &stk_i);
            if (lcnt >= 2) n = snprintf(tmp, sizeof(tmp), spec, (unsigned long long)v);
            else if (lcnt == 1 || is_z) n = snprintf(tmp, sizeof(tmp), spec, (unsigned long)v);
            else n = snprintf(tmp, sizeof(tmp), spec, (unsigned int)(uint32_t)v);
        } else if (conv == 'p') {
            uint64_t v = janus_sysv_next_gp(c, &gp_i, &stk_i);
            n = snprintf(tmp, sizeof(tmp), spec, janus_u_ptr(v));
        } else if (conv == 's') {
            uint64_t v = janus_sysv_next_gp(c, &gp_i, &stk_i);
            const char *sp = (const char *)janus_u_ptr(v);
            n = snprintf(tmp, sizeof(tmp), spec, sp ? sp : "(null)");
        } else if (conv == 'c') {
            uint64_t v = janus_sysv_next_gp(c, &gp_i, &stk_i);
            n = snprintf(tmp, sizeof(tmp), spec, (int)(unsigned char)v);
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            double dv = janus_sysv_next_fp(c, &fp_i, &stk_i);
            n = snprintf(tmp, sizeof(tmp), spec, dv);
        } else {
            tmp[0] = conv;
            tmp[1] = '\0';
            n = conv ? 1 : 0;
        }
        if (n < 0) n = 0;
        for (int i = 0; i < n; ++i) {
            if (dst && pos + 1u < cap) dst[pos] = tmp[i];
            pos++;
        }
    }
    if (dst && cap > 0u) {
        dst[(pos < cap) ? pos : (cap - 1u)] = '\0';
    }
    return (int)pos;
}

typedef struct {
    uint32_t gp_offset;
    uint32_t fp_offset;
    uint64_t overflow_arg_area;
    uint64_t reg_save_area;
} janus_sysv_valist_t;

static uint64_t janus_sysv_va_next_gp(const janus_x64_cpu_t *c, janus_sysv_valist_t *vl) {
    if (vl->gp_offset <= 40u) {
        uint64_t v = janus_x64_mem_r64(c->bus, vl->reg_save_area + (uint64_t)vl->gp_offset);
        vl->gp_offset += 8u;
        return v;
    }
    uint64_t v = janus_x64_mem_r64(c->bus, vl->overflow_arg_area);
    vl->overflow_arg_area += 8ull;
    return v;
}

static double janus_sysv_va_next_fp(const janus_x64_cpu_t *c, janus_sysv_valist_t *vl) {
    if (vl->fp_offset <= 160u) {
        uint64_t v = janus_x64_mem_r64(c->bus, vl->reg_save_area + (uint64_t)vl->fp_offset);
        vl->fp_offset += 16u;
        return x64_u64_f64(v);
    }
    uint64_t v = janus_x64_mem_r64(c->bus, vl->overflow_arg_area);
    vl->overflow_arg_area += 8ull;
    return x64_u64_f64(v);
}

static int janus_sysv_va_format(char *dst, size_t cap, const char *fmt, const janus_x64_cpu_t *c, uint64_t va_ptr) {
    if (!fmt) return 0;
    janus_sysv_valist_t *vl_mem = (janus_sysv_valist_t *)janus_u_ptr(va_ptr);
    if (!vl_mem) return snprintf(dst, cap, "%s", fmt);
    janus_sysv_valist_t vl = *vl_mem;
    size_t pos = 0u;
    const char *p = fmt;
    while (*p) {
        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }
        p++;
        if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }
        char spec[64]; size_t sp_pos = 0u; spec[sp_pos++] = '%';
        while (*p && strchr("-+ #0", *p)) { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        if (*p == '*') {
            p++; int _w = (int)(int32_t)janus_sysv_va_next_gp(c, &vl);
            if (sp_pos + 1u < sizeof(spec)) { int _n = snprintf(spec + sp_pos, sizeof(spec) - sp_pos, "%d", _w); if (_n > 0) sp_pos += ((size_t)_n < sizeof(spec) - sp_pos) ? (size_t)_n : (sizeof(spec) - 1u - sp_pos); }
        } else { while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; } }
        if (*p == '.') {
            p++;
            if (*p == '*') {
                p++; int _pr = (int)(int32_t)janus_sysv_va_next_gp(c, &vl);
                if (_pr >= 0 && sp_pos + 1u < sizeof(spec)) { spec[sp_pos++] = '.'; int _n = snprintf(spec + sp_pos, sizeof(spec) - sp_pos, "%d", _pr); if (_n > 0) sp_pos += ((size_t)_n < sizeof(spec) - sp_pos) ? (size_t)_n : (sizeof(spec) - 1u - sp_pos); }
            } else { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = '.'; while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; } }
        }
        int lcnt = 0, is_z = 0;
        while (*p == 'l') { lcnt++; if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        if (*p == 'q') { lcnt = 2; if (sp_pos + 2u < sizeof(spec)) { spec[sp_pos++] = 'l'; spec[sp_pos++] = 'l'; } p++; }
        else if (*p == 'z' || *p == 'j' || *p == 't') { is_z = 1; if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; }
        else if (*p == 'h') { while (*p == 'h') { if (sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = *p; p++; } }
        char conv = *p ? *p++ : '\0';
        if (conv && sp_pos + 1u < sizeof(spec)) spec[sp_pos++] = conv;
        spec[(sp_pos < sizeof(spec)) ? sp_pos : (sizeof(spec) - 1u)] = '\0';
        char tmp[512]; int n = 0;
        if (conv == 'd' || conv == 'i') {
            uint64_t v = janus_sysv_va_next_gp(c, &vl);
            if (lcnt >= 2) n = snprintf(tmp, sizeof(tmp), spec, (long long)v);
            else if (lcnt == 1 || is_z) n = snprintf(tmp, sizeof(tmp), spec, (long)v);
            else n = snprintf(tmp, sizeof(tmp), spec, (int)(int32_t)v);
        } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
            uint64_t v = janus_sysv_va_next_gp(c, &vl);
            if (lcnt >= 2) n = snprintf(tmp, sizeof(tmp), spec, (unsigned long long)v);
            else if (lcnt == 1 || is_z) n = snprintf(tmp, sizeof(tmp), spec, (unsigned long)v);
            else n = snprintf(tmp, sizeof(tmp), spec, (unsigned int)(uint32_t)v);
        } else if (conv == 'p') {
            uint64_t v = janus_sysv_va_next_gp(c, &vl);
            n = snprintf(tmp, sizeof(tmp), spec, janus_u_ptr(v));
        } else if (conv == 's') {
            uint64_t v = janus_sysv_va_next_gp(c, &vl);
            const char *sp = (const char *)janus_u_ptr(v);
            n = snprintf(tmp, sizeof(tmp), spec, sp ? sp : "(null)");
        } else if (conv == 'c') {
            uint64_t v = janus_sysv_va_next_gp(c, &vl);
            n = snprintf(tmp, sizeof(tmp), spec, (int)(unsigned char)v);
        } else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {
            double dv = janus_sysv_va_next_fp(c, &vl);
            n = snprintf(tmp, sizeof(tmp), spec, dv);
        } else { tmp[0] = conv; tmp[1] = '\0'; n = conv ? 1 : 0; }
        if (n < 0) n = 0;
        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }
    }
    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\0';
    *vl_mem = vl;
    return (int)pos;
}
''')

    # Generate import dispatcher switch over driver.imports
    lines.append(f"static void janus_u_on_import(janus_x64_cpu_t *c, uint32_t idx) {{")
    lines.append("    __atomic_fetch_add(&g_janus_import_calls, 1ull, __ATOMIC_RELAXED);")
    lines.append("    uint64_t rdi = c->r[X64_RDI], rsi = c->r[X64_RSI], rdx = c->r[X64_RDX];")
    lines.append("    uint64_t rcx = c->r[X64_RCX], r8 = c->r[X64_R8], r9 = c->r[X64_R9];")
    lines.append("    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;")
    lines.append("    if (idx == 0xFFFF0000u) {")
    lines.append("        uint64_t _nr = c->r[X64_RAX];")
    lines.append("        if (_nr == 1ull) { /* SYS_write */")
    lines.append("            const void *_p = janus_u_ptr(rsi);")
    lines.append("            ssize_t _w = _p ? write((int)rdi, _p, (size_t)rdx) : -14;")
    lines.append("            c->r[X64_RAX] = (uint64_t)_w;")
    lines.append("            return;")
    lines.append("        } else if (_nr == 0ull) { /* SYS_read */")
    lines.append("            void *_p = janus_u_ptr(rsi);")
    lines.append("            ssize_t _r = _p ? read((int)rdi, _p, (size_t)rdx) : -14;")
    lines.append("            c->r[X64_RAX] = (uint64_t)_r;")
    lines.append("            return;")
    lines.append("        } else if (_nr == 3ull) { /* SYS_close */")
    lines.append("            c->r[X64_RAX] = (uint64_t)(int64_t)close((int)rdi);")
    lines.append("            return;")
    lines.append("        } else if (_nr == 60ull || _nr == 231ull) { /* SYS_exit / SYS_exit_group */")
    lines.append("            fflush(stdout); fflush(stderr);")
    lines.append("            _exit((int)(rdi & 0xFFu));")
    lines.append("        }")
    lines.append("        c->r[X64_RAX] = (uint64_t)(-38ll);")
    lines.append("        return;")
    lines.append("    }")
    lines.append("    if (idx >= 0x40000000u && idx < 0x40000040u) {")
    lines.append("        void *_fp = g_janus_dlsym_slots[idx - 0x40000000u];")
    lines.append("        if (!_fp) { fprintf(stderr, \"JANUS_NULL_DLSYM_SLOT idx=%u\\n\", idx); c->halted = 1; return; }")
    lines.append("        typedef uint64_t (*janus_dyn_fn_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);")
    lines.append("        janus_dyn_fn_t _fn = (janus_dyn_fn_t)(uintptr_t)_fp;")
    lines.append("        c->r[X64_RAX] = _fn(")
    lines.append("            (uint64_t)(uintptr_t)janus_u_ptr(rdi), (uint64_t)(uintptr_t)janus_u_ptr(rsi),")
    lines.append("            (uint64_t)(uintptr_t)janus_u_ptr(rdx), (uint64_t)(uintptr_t)janus_u_ptr(rcx),")
    lines.append("            (uint64_t)(uintptr_t)janus_u_ptr(r8), (uint64_t)(uintptr_t)janus_u_ptr(r9)")
    lines.append("        );")
    lines.append("        c->rip = x64_pop64(c);")
    lines.append("        return;")
    lines.append("    }")
    lines.append("    switch (idx) {")
    for ie in driver.imports:
        norm = ie.name.lstrip("_")
        # Strip ELF version suffix e.g. malloc@GLIBC_2.2.5
        if "@" in norm:
            norm = norm.split("@", 1)[0]
        # Strip Darwin $UNIX2003 / $INODE64 suffix
        if "$" in norm:
            norm = norm.split("$", 1)[0]
        body = _emit_thunk_case(norm)
        lines.append(f"        case {ie.index}u: /* {ie.name} */ {{")
        lines.append(f"            {body}")
        lines.append("            break;")
        lines.append("        }")
    lines.append("        default:")
    lines.append('            fprintf(stderr, "JANUS_UNBOUND_IMPORT idx=%u\\n", idx);')
    lines.append("            c->halted = 1;")
    lines.append("            return;")
    lines.append("    }")
    lines.append("    c->rip = x64_pop64(c);")
    lines.append("}")
    lines.append("")

    # main(): set up image, GOT data bindings, TLS, argv, invoke guest main
    lines.append("int main(int argc, char **argv) {")
    lines.append(f"    g_janus_img = (uint8_t *)calloc(1u, {upfx}_IMAGE_SIZE);")
    lines.append("    if (!g_janus_img) return 125;")
    lines.append(f"    memcpy(g_janus_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);")
    lines.append("    g_janus_host_stdin = stdin;")
    lines.append("    g_janus_host_stdout = stdout;")
    lines.append("    g_janus_host_stderr = stderr;")
    lines.append("    g_janus_host_environ = environ;")
    lines.append("    g_janus_progname = (argc > 0 && argv && argv[0]) ? argv[0] : (char *)\"janus\";")
    lines.append("    memset(g_janus_sig_handlers, 0, sizeof(g_janus_sig_handlers));")
    lines.append("    memset(g_janus_tls, 0, sizeof(g_janus_tls));")
    lines.append("    janus_x64_fs_base = (uint64_t)(uintptr_t)(g_janus_tls + 2048u);")
    lines.append("    janus_x64_gs_base = (uint64_t)(uintptr_t)(g_janus_tls + 2048u);")
    lines.append("    memcpy(g_janus_tls + 2048u + 0x28u, &g_janus_stack_guard, 8u);")
    lines.append("    memcpy(g_janus_tls + 2048u + 0x30u, &g_janus_stack_guard, 8u);")
    # Patch data GOT / ELF_COPY slots
    for slot_va, kind, is_copy in data_slots:
        off = slot_va - driver.image_base
        if kind == "stderr":
            val_expr = "(uint64_t)(uintptr_t)g_janus_host_stderr" if is_copy else "(uint64_t)(uintptr_t)&g_janus_host_stderr"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "stdout":
            val_expr = "(uint64_t)(uintptr_t)g_janus_host_stdout" if is_copy else "(uint64_t)(uintptr_t)&g_janus_host_stdout"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "stdin":
            val_expr = "(uint64_t)(uintptr_t)g_janus_host_stdin" if is_copy else "(uint64_t)(uintptr_t)&g_janus_host_stdin"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "stack_chk_guard":
            val_expr = "g_janus_stack_guard" if is_copy else "(uint64_t)(uintptr_t)&g_janus_stack_guard"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "optind":
            if is_copy:
                lines.append(f"    {{ int _v = optind; memcpy(g_janus_img + 0x{off:x}u, &_v, 4u); }}")
            else:
                lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&optind; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "optarg":
            val_expr = "(uint64_t)(uintptr_t)optarg" if is_copy else "(uint64_t)(uintptr_t)&optarg"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "opterr":
            if is_copy:
                lines.append(f"    {{ int _v = opterr; memcpy(g_janus_img + 0x{off:x}u, &_v, 4u); }}")
            else:
                lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&opterr; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "optopt":
            if is_copy:
                lines.append(f"    {{ int _v = optopt; memcpy(g_janus_img + 0x{off:x}u, &_v, 4u); }}")
            else:
                lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&optopt; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "DefaultRuneLocale":
            lines.append("#ifdef __APPLE__")
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&_DefaultRuneLocale; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
            lines.append("#endif")
        elif kind == "mb_cur_max":
            lines.append(f"    g_janus_mb_cur_max = (int)MB_CUR_MAX;")
            lines.append(f"    {{ uint64_t _p = (uint64_t)(uintptr_t)&g_janus_mb_cur_max; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "progname":
            val_expr = "(uint64_t)(uintptr_t)g_janus_progname" if is_copy else "(uint64_t)(uintptr_t)&g_janus_progname"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")
        elif kind == "environ":
            val_expr = "(uint64_t)(uintptr_t)g_janus_host_environ" if is_copy else "(uint64_t)(uintptr_t)&g_janus_host_environ"
            lines.append(f"    {{ uint64_t _p = {val_expr}; memcpy(g_janus_img + 0x{off:x}u, &_p, 8u); }}")

    if harden:
        lines.append("    janus_harden_reset();")
        lines.append("    janus_harden_set_mmio_window(0ull, 0xFFFFFFFFFFFFFFFFull);")
        lines.append("    janus_harden_set_max_blocks(50000000ull);")

    lines.append("    janus_x64_bus_t bus;")
    lines.append("    memset(&bus, 0, sizeof(bus));")
    lines.append(f"    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_janus_img, JANUS_MEM_RAM);")
    lines.append("    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_janus_stack, sizeof(g_janus_stack), g_janus_stack, JANUS_MEM_RAM);")
    lines.append("    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_janus_tls, sizeof(g_janus_tls), g_janus_tls, JANUS_MEM_RAM);")
    lines.append("    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_janus_cb_stacks, sizeof(g_janus_cb_stacks), (uint8_t *)g_janus_cb_stacks, JANUS_MEM_RAM);")
    lines.append("    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_janus_sig_stack, sizeof(g_janus_sig_stack), g_janus_sig_stack, JANUS_MEM_RAM);")
    lines.append("    janus_x64_bus_map(&bus, (uint64_t)(uintptr_t)g_janus_elf_init_sp, sizeof(g_janus_elf_init_sp), (uint8_t *)g_janus_elf_init_sp, JANUS_MEM_RAM);")
    lines.append("    janus_x64_bus_map(&bus, 0x1000ull, 0xFFFFFFFFFFFFE000ull, NULL, JANUS_MEM_MMIO);")
    lines.append("    bus.mmio_read = janus_u_mem_r;")
    lines.append("    bus.mmio_write = janus_u_mem_w;")
    lines.append("    bus.port_in = janus_u_port_in;")
    lines.append("    bus.port_out = janus_u_port_out;")
    lines.append("    g_janus_cb_bus = &bus;")
    lines.append("    g_janus_cb_on_import = janus_u_on_import;")
    lines.append("")
    lines.append("    janus_x64_cpu_t cpu;")
    lines.append("    memset(&cpu, 0, sizeof(cpu));")
    lines.append("    cpu.bus = &bus;")
    lines.append("    cpu.on_import = janus_u_on_import;")
    uses_elf_crt_start = (
        driver.fmt.startswith("ELF")
        and "main" not in driver.exports
        and any(ie.name.lstrip("_").split("@", 1)[0] == "libc_start_main" for ie in driver.imports)
    )
    if uses_elf_crt_start:
        lines.append("    /* Linux x86-64 ELF _start expects kernel initial stack: [RSP]=argc, [RSP+8]=argv[0]..NULL, envp=NULL */")
        lines.append("    memset(g_janus_elf_init_sp, 0, sizeof(g_janus_elf_init_sp));")
        lines.append("    int _narg = (argc < 200) ? argc : 200;")
        lines.append("    g_janus_elf_init_sp[32] = (uint64_t)(uint32_t)_narg;")
        lines.append("    for (int _ai = 0; _ai < _narg; ++_ai) g_janus_elf_init_sp[33 + _ai] = (uint64_t)(uintptr_t)argv[_ai];")
        lines.append("    g_janus_elf_init_sp[33 + _narg] = 0ull;")
        lines.append("    g_janus_elf_init_sp[34 + _narg] = 0ull;")
        lines.append("    cpu.r[X64_RSP] = (uint64_t)(uintptr_t)&g_janus_elf_init_sp[32];")
        lines.append(f"    cpu.rip = {upfx}_ENTRY_VA;")
        lines.append(f"    {pfx}_dispatch(&cpu);")
    else:
        lines.append("    cpu.r[X64_RSP] = (uint64_t)(uintptr_t)(g_janus_stack + sizeof(g_janus_stack) - 64u);")
        lines.append("    cpu.r[X64_RDI] = (uint64_t)(uint32_t)argc;")
        lines.append("    cpu.r[X64_RSI] = (uint64_t)(uintptr_t)argv;")
        lines.append(f"    {pfx}_call(&cpu, {upfx}_ENTRY_VA);")
    if fallback_interp:
        lines.append('    if (getenv("JANUS_PRINT_FALLBACK_STATS")) {')
        lines.append(
            '        fprintf(stderr, "JANUS_FALLBACK_STATS hits=%llu insns=%llu last_va=0x%llx budget_exceeded=%d halted=%d traps=%u\\n",'
            " (unsigned long long)janus_x64_fallback_hits,"
            " (unsigned long long)janus_x64_fallback_insns,"
            " (unsigned long long)janus_x64_last_fallback_va,"
            " janus_x64_fallback_budget_exceeded, (int)cpu.halted, (unsigned)bus.trap_count);"
        )
        lines.append("    }")
    else:
        lines.append('    if (getenv("JANUS_PRINT_FALLBACK_STATS")) {')
        lines.append(
            '        fprintf(stderr, "JANUS_STRICT_STATS halted=%d traps=%u last_trap=0x%llx blocks=%llu imports=%llu callbacks=%llu\\n",'
            " (int)cpu.halted, (unsigned)bus.trap_count, (unsigned long long)bus.last_trap_target,"
            " (unsigned long long)cpu.block_count, (unsigned long long)g_janus_import_calls, (unsigned long long)g_janus_cb_calls);"
        )
        lines.append("    }")
    lines.append("    int rc = (cpu.halted || bus.trap_count > 0u) ? 124 : (int)(int32_t)cpu.r[X64_RAX];")
    lines.append("    free(g_janus_img);")
    lines.append("    return rc;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _emit_thunk_case(norm: str) -> str:
    """Return C99 statement body for a normalized SysV-AMD64 libc / C++ import."""
    if norm in ("malloc", "Znwm", "Znam", "malloc_type_malloc"):
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)malloc((size_t)rdi);"
    if norm in ("calloc", "malloc_type_calloc"):
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)calloc((size_t)rdi, (size_t)rsi);"
    if norm in ("realloc", "malloc_type_realloc"):
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)realloc(janus_u_ptr(rdi), (size_t)rsi);"
    if norm in ("free", "ZdlPv", "ZdaPv", "ZdlPvm", "ZdaPvm"):
        return "free(janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm in ("memcpy", "memcpy_chk"):
        return "void *_r = memcpy(janus_u_ptr(rdi), janus_u_ptr(rsi), (size_t)rdx); c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
    if norm in ("memmove", "memmove_chk"):
        return "void *_r = memmove(janus_u_ptr(rdi), janus_u_ptr(rsi), (size_t)rdx); c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
    if norm in ("memset", "memset_chk"):
        return "void *_r = memset(janus_u_ptr(rdi), (int)(unsigned char)rsi, (size_t)rdx); c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
    if norm in ("memset_pattern4", "memset_pattern8", "memset_pattern16"):
        psz = 4 if norm == "memset_pattern4" else (8 if norm == "memset_pattern8" else 16)
        return (
            f"uint8_t *_d = (uint8_t *)janus_u_ptr(rdi); const uint8_t *_p = (const uint8_t *)janus_u_ptr(rsi); "
            f"size_t _n = (size_t)rdx; for (size_t _i = 0u; _i < _n; ++_i) _d[_i] = _p[_i % {psz}u]; c->r[X64_RAX] = 0ull;"
        )
    if norm == "bzero":
        return "memset(janus_u_ptr(rdi), 0, (size_t)rsi); c->r[X64_RAX] = 0ull;"
    if norm == "memcmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)memcmp(janus_u_ptr(rdi), janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "strlen":
        return "c->r[X64_RAX] = (uint64_t)strlen((const char *)janus_u_ptr(rdi));"
    if norm == "strnlen":
        return "c->r[X64_RAX] = (uint64_t)strnlen((const char *)janus_u_ptr(rdi), (size_t)rsi);"
    if norm == "strcmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strcmp((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "strncmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strncmp((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm in ("strcpy", "strcpy_chk"):
        return "char *_r = strcpy((char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi)); c->r[X64_RAX] = janus_host_to_u(_r);"
    if norm in ("strncpy", "strncpy_chk"):
        return "char *_r = strncpy((char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx); c->r[X64_RAX] = janus_host_to_u(_r);"
    if norm == "strchr":
        return "c->r[X64_RAX] = janus_host_to_u(strchr((const char *)janus_u_ptr(rdi), (int)rsi));"
    if norm == "strrchr":
        return "c->r[X64_RAX] = janus_host_to_u(strrchr((const char *)janus_u_ptr(rdi), (int)rsi));"
    if norm == "strstr":
        return "c->r[X64_RAX] = janus_host_to_u(strstr((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi)));"
    if norm == "fopen":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)fopen((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "fclose":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fclose((FILE *)janus_u_ptr(rdi));"
    if norm == "fread":
        return "c->r[X64_RAX] = (uint64_t)fread(janus_u_ptr(rdi), (size_t)rsi, (size_t)rdx, (FILE *)janus_u_ptr(rcx));"
    if norm == "fwrite":
        return "c->r[X64_RAX] = (uint64_t)fwrite(janus_u_ptr(rdi), (size_t)rsi, (size_t)rdx, (FILE *)janus_u_ptr(rcx));"
    if norm == "fseek":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fseek((FILE *)janus_u_ptr(rdi), (long)rsi, (int)rdx);"
    if norm == "ftell":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ftell((FILE *)janus_u_ptr(rdi));"
    if norm == "fflush":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fflush((FILE *)janus_u_ptr(rdi));"
    if norm == "fgets":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)fgets((char *)janus_u_ptr(rdi), (int)rsi, (FILE *)janus_u_ptr(rdx));"
    if norm == "fputs":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fputs((const char *)janus_u_ptr(rdi), (FILE *)janus_u_ptr(rsi));"
    if norm in ("fputc", "putc"):
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fputc((int)rdi, (FILE *)janus_u_ptr(rsi));"
    if norm in ("fgetc", "getc"):
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fgetc((FILE *)janus_u_ptr(rdi));"
    if norm == "puts":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)puts((const char *)janus_u_ptr(rdi));"
    if norm == "putchar":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)putchar((int)rdi);"
    if norm == "remove":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)remove((const char *)janus_u_ptr(rdi));"
    if norm == "printf":
        return (
            "char _buf[4096]; int _n = janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rdi), c, 1); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), stdout); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_n;"
        )
    if norm == "fprintf":
        return (
            "char _buf[4096]; int _n = janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rsi), c, 2); "
            "FILE *_f = (FILE *)janus_u_ptr(rdi); if (!_f) _f = stderr; "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), _f); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_n;"
        )
    if norm == "sprintf":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_sysv_vformat((char *)janus_u_ptr(rdi), 4096u, (const char *)janus_u_ptr(rsi), c, 2);"
    if norm == "snprintf":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_sysv_vformat((char *)janus_u_ptr(rdi), (size_t)rsi, (const char *)janus_u_ptr(rdx), c, 3);"
    if norm == "snprintf_chk":
        # Darwin: __snprintf_chk(dst, cap, flag, dstlen, fmt, ...) -> fmt is r8 (gp_idx 4 -> args start at 5)
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_sysv_vformat((char *)janus_u_ptr(rdi), (size_t)rsi, (const char *)janus_u_ptr(r8), c, 5);"
    if norm == "sprintf_chk":
        # Darwin: __sprintf_chk(dst, flag, dstlen, fmt, ...) -> fmt is rcx (gp_idx 3 -> args start at 4)
        return "c->r[X64_RAX] = (uint64_t)(int64_t)janus_sysv_vformat((char *)janus_u_ptr(rdi), 4096u, (const char *)janus_u_ptr(rcx), c, 4);"
    if norm == "qsort":
        return (
            "uint64_t _prev_cb = g_janus_cb_va, _prev_arg = g_janus_cb_arg; "
            "g_janus_cb_va = rcx; g_janus_cb_arg = 0ull; "
            "qsort(janus_u_ptr(rdi), (size_t)rsi, (size_t)rdx, janus_qsort_tramp); "
            "g_janus_cb_va = _prev_cb; g_janus_cb_arg = _prev_arg; c->r[X64_RAX] = 0ull;"
        )
    if norm == "qsort_r":
        return (
            "uint64_t _prev_cb = g_janus_cb_va, _prev_arg = g_janus_cb_arg; "
            "g_janus_cb_va = rcx; g_janus_cb_arg = r8; "
            "qsort(janus_u_ptr(rdi), (size_t)rsi, (size_t)rdx, janus_qsort_tramp); "
            "g_janus_cb_va = _prev_cb; g_janus_cb_arg = _prev_arg; c->r[X64_RAX] = 0ull;"
        )
    if norm == "bsearch":
        return (
            "uint64_t _prev_cb = g_janus_cb_va; g_janus_cb_va = r8; "
            "void *_r = bsearch(janus_u_ptr(rdi), janus_u_ptr(rsi), (size_t)rdx, (size_t)rcx, janus_qsort_tramp); "
            "g_janus_cb_va = _prev_cb; c->r[X64_RAX] = (uint64_t)(uintptr_t)_r;"
        )
    if norm in ("atoi", "atol"):
        return "c->r[X64_RAX] = (uint64_t)(int64_t)atol((const char *)janus_u_ptr(rdi));"
    if norm == "strtol":
        return "char *_ep = NULL; long _v = strtol((const char *)janus_u_ptr(rdi), &_ep, (int)rdx); if (rsi) { uint64_t _ev = janus_host_to_u(_ep); memcpy(janus_u_ptr(rsi), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)(int64_t)_v;"
    if norm == "strtoul":
        return "char *_ep = NULL; unsigned long _v = strtoul((const char *)janus_u_ptr(rdi), &_ep, (int)rdx); if (rsi) { uint64_t _ev = janus_host_to_u(_ep); memcpy(janus_u_ptr(rsi), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)_v;"
    if norm in ("error", "errno_location"):
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)&errno;"
    if norm == "getenv":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)getenv((const char *)janus_u_ptr(rdi));"
    if norm in ("exit", "_exit"):
        return "exit((int)rdi);"
    if norm in ("abort", "stack_chk_fail", "cxa_pure_virtual"):
        return 'fprintf(stderr, "JANUS_GUEST_ABORT\\n"); c->halted = 1; return;'
    if norm in ("cxa_atexit", "tlv_atexit"):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "sqrt":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(sqrt(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "sin":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(sin(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "cos":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(cos(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "fabs":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(fabs(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "floor":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(floor(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "ceil":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(ceil(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "open":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)open((const char *)janus_u_ptr(rdi), (int)rsi, (mode_t)rdx);"
    if norm == "read":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)read((int)rdi, janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "write":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)write((int)rdi, janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "close":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)close((int)rdi);"
    if norm == "getopt":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getopt((int)rdi, (char *const *)janus_u_ptr(rsi), (const char *)janus_u_ptr(rdx));"
    if norm == "getopt_long":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getopt_long((int)rdi, (char *const *)janus_u_ptr(rsi), (const char *)janus_u_ptr(rdx), (const struct option *)janus_u_ptr(rcx), (int *)janus_u_ptr(r8));"
    if norm == "ferror":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ferror((FILE *)janus_u_ptr(rdi));"
    if norm == "feof":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)feof((FILE *)janus_u_ptr(rdi));"
    if norm == "clearerr":
        return "clearerr((FILE *)janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm == "freopen":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)freopen((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (FILE *)janus_u_ptr(rdx));"
    if norm == "setlocale":
        return "char *_loc = setlocale((int)rdi, (const char *)janus_u_ptr(rsi)); g_janus_mb_cur_max = (int)MB_CUR_MAX; c->r[X64_RAX] = (uint64_t)(uintptr_t)_loc;"
    if norm == "getwchar":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getwchar();"
    if norm == "putwchar":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)putwchar((wchar_t)(int32_t)rdi);"
    if norm == "wcwidth":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)wcwidth((wchar_t)(int32_t)rdi);"
    if norm == "wcrtomb":
        return "c->r[X64_RAX] = (uint64_t)wcrtomb((char *)janus_u_ptr(rdi), (wchar_t)(int32_t)rsi, (mbstate_t *)janus_u_ptr(rdx));"
    if norm == "wmemmove":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)wmemmove((wchar_t *)janus_u_ptr(rdi), (const wchar_t *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "fgetwln":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(uintptr_t)fgetwln((FILE *)janus_u_ptr(rdi), (size_t *)janus_u_ptr(rsi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "fgetln":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(uintptr_t)fgetln((FILE *)janus_u_ptr(rdi), (size_t *)janus_u_ptr(rsi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "maskrune":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)__maskrune((__darwin_ct_rune_t)(int32_t)rdi, (unsigned long)rsi);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "strtoimax":
        return "char *_ep = NULL; intmax_t _v = strtoimax((const char *)janus_u_ptr(rdi), &_ep, (int)rdx); if (rsi) { uint64_t _ev = janus_host_to_u(_ep); memcpy(janus_u_ptr(rsi), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)_v;"
    if norm == "signal":
        return (
            "int _sig = (int)rdi; "
            "if (rsi <= 1ull) { "
            "if (_sig > 0 && _sig < 64) g_janus_sig_handlers[_sig] = 0ull; "
            "c->r[X64_RAX] = (uint64_t)(uintptr_t)signal(_sig, (void (*)(int))(uintptr_t)rsi); "
            "} else if (_sig > 0 && _sig < 64) { "
            "uint64_t _prev = g_janus_sig_handlers[_sig]; g_janus_sig_handlers[_sig] = rsi; "
            "signal(_sig, janus_sig_tramp); c->r[X64_RAX] = _prev; "
            "} else { c->r[X64_RAX] = 0ull; }"
        )
    if norm in ("err", "errx"):
        with_errno = (norm == "err")
        tail = ' fprintf(stderr, ": %s", strerror(errno));' if with_errno else ""
        return (
            f"if (rsi) {{ char _buf[1024]; janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rsi), c, 2); "
            f'fprintf(stderr, "%s", _buf); }}{tail} fprintf(stderr, "\\n"); exit((int)rdi);'
        )
    if norm in ("warn", "warnx"):
        with_errno = (norm == "warn")
        tail = ' fprintf(stderr, ": %s", strerror(errno));' if with_errno else ""
        return (
            f"if (rdi) {{ char _buf[1024]; janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rdi), c, 1); "
            f'fprintf(stderr, "%s", _buf); }}{tail} fprintf(stderr, "\\n"); c->r[X64_RAX] = 0ull;'
        )
    if norm == "pthread_create":
        return (
            "janus_pthread_start_t *_st = (janus_pthread_start_t *)malloc(sizeof(janus_pthread_start_t)); "
            "if (!_st) { c->r[X64_RAX] = (uint64_t)ENOMEM; } else { "
            "_st->start_va = rdx; _st->arg_va = rcx; "
            "int _rc = pthread_create((pthread_t *)janus_u_ptr(rdi), (const pthread_attr_t *)janus_u_ptr(rsi), janus_pthread_tramp, _st); "
            "if (_rc != 0) free(_st); c->r[X64_RAX] = (uint64_t)(int64_t)_rc; }"
        )
    if norm == "pthread_join":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_join((pthread_t)(uintptr_t)rdi, (void **)janus_u_ptr(rsi));"
    if norm == "pthread_detach":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_detach((pthread_t)(uintptr_t)rdi);"
    if norm == "pthread_self":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)pthread_self();"
    if norm == "pthread_equal":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_equal((pthread_t)(uintptr_t)rdi, (pthread_t)(uintptr_t)rsi);"
    if norm == "pthread_mutex_init":
        return "void *_gs = janus_u_ptr(rdi); if (_gs) { memset(_gs, 0, sizeof(void *)); (void)janus_get_host_mutex(_gs, rsi != 0ull); } c->r[X64_RAX] = 0ull;"
    if norm in ("pthread_mutexattr_init", "pthread_mutexattr_destroy", "pthread_mutexattr_settype"):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "pthread_mutex_destroy":
        return "void *_gs = janus_u_ptr(rdi); if (_gs) { pthread_mutex_t *_m = NULL; memcpy(&_m, _gs, sizeof(_m)); if (_m && (uintptr_t)_m >= 0x10000ull) { pthread_mutex_destroy(_m); free(_m); } memset(_gs, 0, sizeof(_m)); } c->r[X64_RAX] = 0ull;"
    if norm == "pthread_mutex_lock":
        return "pthread_mutex_t *_m = janus_get_host_mutex(janus_u_ptr(rdi), 1); c->r[X64_RAX] = _m ? (uint64_t)(int64_t)pthread_mutex_lock(_m) : 0ull;"
    if norm == "pthread_mutex_trylock":
        return "pthread_mutex_t *_m = janus_get_host_mutex(janus_u_ptr(rdi), 1); c->r[X64_RAX] = _m ? (uint64_t)(int64_t)pthread_mutex_trylock(_m) : 0ull;"
    if norm == "pthread_mutex_unlock":
        return "pthread_mutex_t *_m = janus_get_host_mutex(janus_u_ptr(rdi), 1); c->r[X64_RAX] = _m ? (uint64_t)(int64_t)pthread_mutex_unlock(_m) : 0ull;"
    if norm == "pthread_cond_init":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_cond_init((pthread_cond_t *)janus_u_ptr(rdi), (const pthread_condattr_t *)janus_u_ptr(rsi));"
    if norm == "pthread_cond_destroy":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_cond_destroy((pthread_cond_t *)janus_u_ptr(rdi));"
    if norm == "pthread_cond_wait":
        return "pthread_mutex_t *_m = janus_get_host_mutex(janus_u_ptr(rsi), 1); c->r[X64_RAX] = _m ? (uint64_t)(int64_t)pthread_cond_wait((pthread_cond_t *)janus_u_ptr(rdi), _m) : 0ull;"
    if norm == "pthread_cond_signal":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_cond_signal((pthread_cond_t *)janus_u_ptr(rdi));"
    if norm == "pthread_cond_broadcast":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_cond_broadcast((pthread_cond_t *)janus_u_ptr(rdi));"
    if norm == "pthread_key_create":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_key_create((pthread_key_t *)janus_u_ptr(rdi), NULL);"
    if norm == "pthread_setspecific":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pthread_setspecific((pthread_key_t)rdi, janus_u_ptr(rsi));"
    if norm == "pthread_getspecific":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)pthread_getspecific((pthread_key_t)rdi);"
    if norm == "sched_yield":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)sched_yield();"
    if norm == "usleep":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)usleep((useconds_t)rdi);"
    if norm == "tolower":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)tolower((int)rdi);"
    if norm == "toupper":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)toupper((int)rdi);"
    if norm == "mb_cur_max":
        return "c->r[X64_RAX] = (uint64_t)MB_CUR_MAX;"
    if norm == "getwc":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getwc((FILE *)janus_u_ptr(rdi));"
    if norm == "btowc":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)btowc((int)rdi);"
    if norm == "wctob":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)wctob((wint_t)(int32_t)rdi);"
    if norm == "mbrlen":
        return "c->r[X64_RAX] = (uint64_t)mbrlen((const char *)janus_u_ptr(rdi), (size_t)rsi, (mbstate_t *)janus_u_ptr(rdx));"
    if norm == "mbrtowc":
        return "c->r[X64_RAX] = (uint64_t)mbrtowc((wchar_t *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx, (mbstate_t *)janus_u_ptr(rcx));"
    if norm == "mbsrtowcs":
        return "c->r[X64_RAX] = (uint64_t)mbsrtowcs((wchar_t *)janus_u_ptr(rdi), (const char **)janus_u_ptr(rsi), (size_t)rdx, (mbstate_t *)janus_u_ptr(rcx));"
    if norm == "mbstowcs":
        return "c->r[X64_RAX] = (uint64_t)mbstowcs((wchar_t *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "mbtowc":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)mbtowc((wchar_t *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "wcscoll":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)wcscoll((const wchar_t *)janus_u_ptr(rdi), (const wchar_t *)janus_u_ptr(rsi));"
    if norm == "wcsdup":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)wcsdup((const wchar_t *)janus_u_ptr(rdi));"
    if norm == "wctype":
        return "c->r[X64_RAX] = (uint64_t)wctype((const char *)janus_u_ptr(rdi));"
    if norm == "nextwctype":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)nextwctype((wint_t)(int32_t)rdi, (wctype_t)rsi);\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
    if norm == "wprintf":
        return (
            "const wchar_t *_wf = (const wchar_t *)janus_u_ptr(rdi); int _wr = 0; "
            "if (_wf && wcscmp(_wf, L\"%.*ls\\n\") == 0) { _wr = wprintf(L\"%.*ls\\n\", (int)rsi, (const wchar_t *)janus_u_ptr(rdx)); } "
            "else if (_wf && wcscmp(_wf, L\"%.*ls\") == 0) { _wr = wprintf(L\"%.*ls\", (int)rsi, (const wchar_t *)janus_u_ptr(rdx)); } "
            "else if (_wf && wcscmp(_wf, L\"%ls\\n\") == 0) { _wr = wprintf(L\"%ls\\n\", (const wchar_t *)janus_u_ptr(rsi)); } "
            "else if (_wf) { _wr = wprintf(L\"%ls\", _wf); } "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_wr;"
        )
    if norm == "getline":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getline((char **)janus_u_ptr(rdi), (size_t *)janus_u_ptr(rsi), (FILE *)janus_u_ptr(rdx));"
    if norm == "asprintf":
        return (
            "char _buf[4096]; int _n = janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rsi), c, 2); "
            "size_t _sz = (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1); "
            "char *_s = (char *)malloc(_sz + 1u); if (_s) { memcpy(_s, _buf, _sz); _s[_sz] = '\\0'; } "
            "if (rdi) { uint64_t _p = (uint64_t)(uintptr_t)_s; memcpy(janus_u_ptr(rdi), &_p, 8u); } "
            "c->r[X64_RAX] = (uint64_t)(int64_t)(_s ? (int)_sz : -1);"
        )
    if norm == "strdup":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strdup((const char *)janus_u_ptr(rdi));"
    if norm == "strndup":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strndup((const char *)janus_u_ptr(rdi), (size_t)rsi);"
    if norm == "strsep":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strsep((char **)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "strpbrk":
        return "c->r[X64_RAX] = janus_host_to_u(strpbrk((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi)));"
    if norm == "strcasecmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strcasecmp((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "strncasecmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strncasecmp((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "strcoll":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)strcoll((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "memchr":
        return "c->r[X64_RAX] = janus_host_to_u(memchr(janus_u_ptr(rdi), (int)rsi, (size_t)rdx));"
    if norm == "ungetc":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ungetc((int)rdi, (FILE *)janus_u_ptr(rsi));"
    if norm == "strerror":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)strerror((int)rdi);"
    if norm in ("strlcpy", "strlcpy_chk"):
        return (
            "char *_d = (char *)janus_u_ptr(rdi); const char *_s = (const char *)janus_u_ptr(rsi); size_t _n = (size_t)rdx; "
            "size_t _sl = strlen(_s); if (_n > 0u) { size_t _cp = (_sl < _n - 1u) ? _sl : (_n - 1u); memcpy(_d, _s, _cp); _d[_cp] = '\\0'; } "
            "c->r[X64_RAX] = (uint64_t)_sl;"
        )
    if norm in ("strlcat", "strlcat_chk"):
        return (
            "char *_d = (char *)janus_u_ptr(rdi); const char *_s = (const char *)janus_u_ptr(rsi); size_t _n = (size_t)rdx; "
            "size_t _dl = strnlen(_d, _n); size_t _sl = strlen(_s); "
            "if (_dl < _n) { size_t _rem = _n - _dl - 1u; size_t _cp = (_sl < _rem) ? _sl : _rem; memcpy(_d + _dl, _s, _cp); _d[_dl + _cp] = '\\0'; } "
            "c->r[X64_RAX] = (uint64_t)(_dl + _sl);"
        )
    if norm == "strtonum":
        return (
            "const char *_ns = (const char *)janus_u_ptr(rdi); long long _lo = (long long)rsi, _hi = (long long)rdx; "
            "const char *_es = NULL; long long _v = 0ll; "
            "if (!_ns || !_ns[0] || _lo > _hi) { _es = \"invalid\"; } else { "
            "char *_ep = NULL; errno = 0; _v = strtoll(_ns, &_ep, 10); "
            "if ((_ep && *_ep) || _ep == _ns) _es = \"invalid\"; "
            "else if (errno == ERANGE && _v == LLONG_MIN) _es = \"too small\"; "
            "else if (errno == ERANGE && _v == LLONG_MAX) _es = \"too large\"; "
            "else if (_v < _lo) _es = \"too small\"; else if (_v > _hi) _es = \"too large\"; } "
            "if (rcx) { uint64_t _p = (uint64_t)(uintptr_t)_es; memcpy(janus_u_ptr(rcx), &_p, 8u); } "
            "c->r[X64_RAX] = (uint64_t)(_es ? 0ll : _v);"
        )
    if norm == "mergesort":
        return (
            "uint64_t _prev_cb = g_janus_cb_va; g_janus_cb_va = rcx; "
            "qsort(janus_u_ptr(rdi), (size_t)rsi, (size_t)rdx, janus_qsort_tramp); "
            "g_janus_cb_va = _prev_cb; c->r[X64_RAX] = 0ull;"
        )
    if norm == "regcomp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)regcomp((regex_t *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (int)rdx);"
    if norm == "regexec":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)regexec((const regex_t *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (size_t)rdx, (regmatch_t *)janus_u_ptr(rcx), (int)r8);"
    if norm == "regerror":
        return "c->r[X64_RAX] = (uint64_t)regerror((int)rdi, (const regex_t *)janus_u_ptr(rsi), (char *)janus_u_ptr(rdx), (size_t)rcx);"
    if norm == "regfree":
        return "regfree((regex_t *)janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm == "fmtcheck":
        return "c->r[X64_RAX] = rdi ? rdi : rsi;"
    if norm == "fileno":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fileno((FILE *)janus_u_ptr(rdi));"
    if norm == "isatty":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)isatty((int)rdi);"
    if norm == "fstat":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fstat((int)rdi, (struct stat *)janus_u_ptr(rsi));"
    if norm == "lstat":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)lstat((const char *)janus_u_ptr(rdi), (struct stat *)janus_u_ptr(rsi));"
    if norm == "stat":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)stat((const char *)janus_u_ptr(rdi), (struct stat *)janus_u_ptr(rsi));"
    if norm == "getpid":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getpid();"
    if norm == "getprogname":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(uintptr_t)getprogname();\n#else\nc->r[X64_RAX] = (uint64_t)(uintptr_t)\"janus\";\n#endif"
    if norm == "setbuf":
        return "setbuf((FILE *)janus_u_ptr(rdi), (char *)janus_u_ptr(rsi)); c->r[X64_RAX] = 0ull;"
    if norm == "setvbuf":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)setvbuf((FILE *)janus_u_ptr(rdi), (char *)janus_u_ptr(rsi), (int)rdx, (size_t)rcx);"
    if norm == "setlinebuf":
        return "setvbuf((FILE *)janus_u_ptr(rdi), NULL, _IOLBF, 0u); c->r[X64_RAX] = 0ull;"
    if norm == "basename":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)basename((char *)janus_u_ptr(rdi));"
    if norm == "dirname":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)dirname((char *)janus_u_ptr(rdi));"
    if norm == "rename":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)rename((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "unlink":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)unlink((const char *)janus_u_ptr(rdi));"
    if norm == "link":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)link((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "fchmod":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fchmod((int)rdi, (mode_t)rsi);"
    if norm == "fchown":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fchown((int)rdi, (uid_t)rsi, (gid_t)rdx);"
    if norm == "ioctl":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ioctl((int)rdi, (unsigned long)rsi, janus_u_ptr(rdx));"
    if norm == "time":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)time((time_t *)janus_u_ptr(rdi));"
    if norm == "srand":
        return "srand((unsigned int)rdi); c->r[X64_RAX] = 0ull;"
    if norm == "rand":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)rand();"
    if norm == "raise":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)raise((int)rdi);"
    if norm == "sigaction":
        return (
            "int _sig = (int)rdi; "
            "if (rdx && _sig > 0 && _sig < 64) { "
            "memset(janus_u_ptr(rdx), 0, 32u); "
            "uint64_t _prev = g_janus_sig_handlers[_sig]; memcpy(janus_u_ptr(rdx), &_prev, 8u); } "
            "if (rsi && _sig > 0 && _sig < 64) { "
            "uint64_t _h = 0ull; memcpy(&_h, janus_u_ptr(rsi), 8u); "
            "if (_h <= 1ull) { g_janus_sig_handlers[_sig] = 0ull; signal(_sig, (void (*)(int))(uintptr_t)_h); } "
            "else { g_janus_sig_handlers[_sig] = _h; signal(_sig, janus_sig_tramp); } } "
            "c->r[X64_RAX] = 0ull;"
        )
    if norm in ("setjmp", "sigsetjmp"):
        return (
            "uint64_t *_jb = (uint64_t *)janus_u_ptr(rdi); "
            "if (_jb) { "
            "uint64_t _ret = janus_x64_mem_r64(c->bus, c->r[X64_RSP]); "
            "_jb[0] = c->r[X64_RBX]; _jb[1] = c->r[X64_RBP]; "
            "_jb[2] = c->r[X64_R12]; _jb[3] = c->r[X64_R13]; "
            "_jb[4] = c->r[X64_R14]; _jb[5] = c->r[X64_R15]; "
            "_jb[6] = c->r[X64_RSP] + 8ull; _jb[7] = _ret; } "
            "c->r[X64_RAX] = 0ull;"
        )
    if norm in ("longjmp", "siglongjmp"):
        return (
            "const uint64_t *_jb = (const uint64_t *)janus_u_ptr(rdi); "
            "if (_jb && _jb[7] != 0ull) { "
            "c->r[X64_RBX] = _jb[0]; c->r[X64_RBP] = _jb[1]; "
            "c->r[X64_R12] = _jb[2]; c->r[X64_R13] = _jb[3]; "
            "c->r[X64_R14] = _jb[4]; c->r[X64_R15] = _jb[5]; "
            "c->r[X64_RSP] = _jb[6]; c->rip = _jb[7]; "
            "int _v = (int)(int32_t)rsi; c->r[X64_RAX] = (uint64_t)(int64_t)(_v ? _v : 1); "
            "return; } "
            "exit(1);"
        )
    if norm == "vfprintf":
        return "char _vb[4096]; int _vn = janus_sysv_va_format(_vb, sizeof(_vb), (const char *)janus_u_ptr(rsi), c, rdx); FILE *_vf = (FILE *)janus_u_ptr(rdi); if (_vf && _vn > 0) fwrite(_vb, 1u, (size_t)_vn < sizeof(_vb) ? (size_t)_vn : sizeof(_vb) - 1u, _vf); c->r[X64_RAX] = (uint64_t)(int64_t)_vn;"
    if norm in ("el_init", "el_end", "el_gets", "el_set", "el_source", "history", "history_init", "history_end"):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "collate_lookup_l":
        return "c->r[X64_RAX] = 0ull;"
    if norm == "assert_rtn":
        return 'fprintf(stderr, "JANUS_GUEST_ASSERT\\n"); c->halted = 1; return;'
    if norm == "errc":
        return (
            "if (rdx) { char _buf[1024]; janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rdx), c, 3); "
            'fprintf(stderr, "%s: %s\\n", _buf, strerror((int)rsi)); } exit((int)rdi);'
        )
    if norm == "warnc":
        return (
            "if (rsi) { char _buf[1024]; janus_sysv_vformat(_buf, sizeof(_buf), (const char *)janus_u_ptr(rsi), c, 2); "
            'fprintf(stderr, "%s: %s\\n", _buf, strerror((int)rdi)); } c->r[X64_RAX] = 0ull;'
        )
    if norm in ("chkstk_darwin", "dyld_stub_binder"):
        return "/* stack probe / stub binder no-op */"
    if norm == "dlopen":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)dlopen((const char *)janus_u_ptr(rdi), (int)rsi);"
    if norm == "dlsym":
        return "void *_s = dlsym((void *)(uintptr_t)rdi, (const char *)janus_u_ptr(rsi)); c->r[X64_RAX] = janus_dlsym_register(_s);"
    if norm == "dlclose":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)dlclose((void *)(uintptr_t)rdi);"
    if norm == "dlerror":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)dlerror();"
    if norm == "mmap":
        return "void *_m = mmap(janus_u_ptr(rdi), (size_t)rsi, (int)rdx, (int)rcx, (int)r8, (off_t)r9); c->r[X64_RAX] = (uint64_t)(uintptr_t)_m;"
    if norm == "munmap":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)munmap(janus_u_ptr(rdi), (size_t)rsi);"
    if norm == "madvise":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)madvise(janus_u_ptr(rdi), (size_t)rsi, (int)rdx);"
    if norm == "getpagesize":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getpagesize();"
    if norm == "lseek":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)lseek((int)rdi, (off_t)rsi, (int)rdx);"
    if norm == "readlink":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)readlink((const char *)janus_u_ptr(rdi), (char *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "umask":
        return "c->r[X64_RAX] = (uint64_t)umask((mode_t)rdi);"
    if norm == "utime":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)utime((const char *)janus_u_ptr(rdi), (const struct utimbuf *)janus_u_ptr(rsi));"
    if norm == "fdopen":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)fdopen((int)rdi, (const char *)janus_u_ptr(rsi));"
    if norm == "fseeko":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fseeko((FILE *)janus_u_ptr(rdi), (off_t)rsi, (int)rdx);"
    if norm == "ftello":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ftello((FILE *)janus_u_ptr(rdi));"
    if norm == "rewind":
        return "rewind((FILE *)janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm == "getchar":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)getchar();"
    if norm == "perror":
        return "perror((const char *)janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm == "bcmp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)memcmp(janus_u_ptr(rdi), janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "strtoll":
        return "char *_ep = NULL; long long _v = strtoll((const char *)janus_u_ptr(rdi), &_ep, (int)rdx); if (rsi) { uint64_t _ev = janus_host_to_u(_ep); memcpy(janus_u_ptr(rsi), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)_v;"
    if norm == "strtoull":
        return "char *_ep = NULL; unsigned long long _v = strtoull((const char *)janus_u_ptr(rdi), &_ep, (int)rdx); if (rsi) { uint64_t _ev = janus_host_to_u(_ep); memcpy(janus_u_ptr(rsi), &_ev, 8u); } c->r[X64_RAX] = (uint64_t)_v;"
    if norm == "strspn":
        return "c->r[X64_RAX] = (uint64_t)strspn((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "strcspn":
        return "c->r[X64_RAX] = (uint64_t)strcspn((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "fnmatch":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fnmatch((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (int)rdx);"
    if norm == "getpwnam":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)getpwnam((const char *)janus_u_ptr(rdi));"
    if norm == "setprogname":
        return "#ifdef __APPLE__\nsetprogname((const char *)janus_u_ptr(rdi));\n#endif\nc->r[X64_RAX] = 0ull;"
    if norm == "compat_mode":
        return "c->r[X64_RAX] = 1ull;"
    if norm == "setmode":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(uintptr_t)setmode((const char *)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "getmode":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)getmode(janus_u_ptr(rdi), (mode_t)rsi);\n#else\nc->r[X64_RAX] = (uint64_t)(mode_t)rsi;\n#endif"
    if norm == "expand_number":
        return (
            "const char *_s = (const char *)janus_u_ptr(rdi); char *_ep = NULL; errno = 0; "
            "unsigned long long _v = _s ? strtoull(_s, &_ep, 0) : 0ull; int _rc = 0; "
            "if (!_s || _ep == _s || errno == ERANGE) { errno = EINVAL; _rc = -1; } else if (_ep && *_ep) { "
            "int _sh = -1; char _ch = (char)tolower((unsigned char)*_ep); "
            "if (_ch == 'k') _sh = 10; else if (_ch == 'm') _sh = 20; else if (_ch == 'g') _sh = 30; "
            "else if (_ch == 't') _sh = 40; else if (_ch == 'p') _sh = 50; else if (_ch == 'e') _sh = 60; "
            "if (_sh < 0) { errno = EINVAL; _rc = -1; } else { _v <<= _sh; } } "
            "if (_rc == 0 && rsi) { int64_t _out = (int64_t)_v; memcpy(janus_u_ptr(rsi), &_out, 8u); } "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_rc;"
        )
    if norm == "fcopyfile":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fcopyfile((int)rdi, (int)rsi, (copyfile_state_t)janus_u_ptr(rdx), (copyfile_flags_t)rcx);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "fgetattrlist":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fgetattrlist((int)rdi, janus_u_ptr(rsi), janus_u_ptr(rdx), (size_t)rcx, (unsigned int)r8);\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
    if norm == "fsetattrlist":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fsetattrlist((int)rdi, janus_u_ptr(rsi), janus_u_ptr(rdx), (size_t)rcx, (unsigned int)r8);\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
    if norm == "fts_open":
        return "#ifdef __APPLE__\ng_janus_fts_cb_va = rdx; c->r[X64_RAX] = (uint64_t)(uintptr_t)fts_open((char *const *)janus_u_ptr(rdi), (int)rsi, rdx ? janus_fts_tramp : NULL);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "fts_read":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(uintptr_t)fts_read((FTS *)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "fts_set":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fts_set((FTS *)janus_u_ptr(rdi), (FTSENT *)janus_u_ptr(rsi), (int)rdx);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "fts_close":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fts_close((FTS *)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "BZ2_bzReadOpen":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(uintptr_t)BZ2_bzReadOpen((int *)janus_u_ptr(rdi), (FILE *)janus_u_ptr(rsi), (int)rdx, (int)rcx, janus_u_ptr(r8), (int)r9);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "BZ2_bzRead":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(int64_t)BZ2_bzRead((int *)janus_u_ptr(rdi), (BZFILE *)janus_u_ptr(rsi), janus_u_ptr(rdx), (int)rcx);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "BZ2_bzReadGetUnused":
        return "#ifdef JANUS_HAS_BZ2\nBZ2_bzReadGetUnused((int *)janus_u_ptr(rdi), (BZFILE *)janus_u_ptr(rsi), (void **)janus_u_ptr(rdx), (int *)janus_u_ptr(rcx));\n#endif\nc->r[X64_RAX] = 0ull;"
    if norm == "BZ2_bzReadClose":
        return "#ifdef JANUS_HAS_BZ2\nBZ2_bzReadClose((int *)janus_u_ptr(rdi), (BZFILE *)janus_u_ptr(rsi));\n#endif\nc->r[X64_RAX] = 0ull;"
    if norm == "BZ2_bzWriteOpen":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(uintptr_t)BZ2_bzWriteOpen((int *)janus_u_ptr(rdi), (FILE *)janus_u_ptr(rsi), (int)rdx, (int)rcx, (int)r8);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "BZ2_bzWrite":
        return "#ifdef JANUS_HAS_BZ2\nBZ2_bzWrite((int *)janus_u_ptr(rdi), (BZFILE *)janus_u_ptr(rsi), janus_u_ptr(rdx), (int)rcx);\n#endif\nc->r[X64_RAX] = 0ull;"
    if norm == "BZ2_bzWriteClose":
        return "#ifdef JANUS_HAS_BZ2\nBZ2_bzWriteClose((int *)janus_u_ptr(rdi), (BZFILE *)janus_u_ptr(rsi), (int)rdx, (unsigned int *)janus_u_ptr(rcx), (unsigned int *)janus_u_ptr(r8));\n#endif\nc->r[X64_RAX] = 0ull;"
    if norm == "BZ2_bzWriteClose64":
        return (
            "#ifdef JANUS_HAS_BZ2\n"
            "uint64_t _a7 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull); "
            "BZ2_bzWriteClose64((int *)janus_u_ptr(rdi), (BZFILE *)janus_u_ptr(rsi), (int)rdx, "
            "(unsigned int *)janus_u_ptr(rcx), (unsigned int *)janus_u_ptr(r8), "
            "(unsigned int *)janus_u_ptr(r9), (unsigned int *)janus_u_ptr(_a7));\n"
            "#endif\nc->r[X64_RAX] = 0ull;"
        )
    if norm == "BZ2_bzlibVersion":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(uintptr_t)BZ2_bzlibVersion();\n#else\nc->r[X64_RAX] = (uint64_t)(uintptr_t)\"1.0.8\";\n#endif"
    if norm == "BZ2_bzdopen":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(uintptr_t)BZ2_bzdopen((int)rdi, (const char *)janus_u_ptr(rsi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "gzdopen":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(uintptr_t)gzdopen((int)rdi, (const char *)janus_u_ptr(rsi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "gzread":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)gzread((gzFile)janus_u_ptr(rdi), janus_u_ptr(rsi), (unsigned int)rdx);\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
    if norm == "gzwrite":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)gzwrite((gzFile)janus_u_ptr(rdi), janus_u_ptr(rsi), (unsigned int)rdx);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "gzclose":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)gzclose((gzFile)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "gzerror":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(uintptr_t)gzerror((gzFile)janus_u_ptr(rdi), (int *)janus_u_ptr(rsi));\n#else\nc->r[X64_RAX] = (uint64_t)(uintptr_t)\"\";\n#endif"
    if norm in ("lzma_alone_decoder", "lzma_stream_decoder", "lzma_code", "lzma_end",
                "lzma_index_cat", "lzma_index_decoder", "lzma_index_end", "lzma_index_stream_flags",
                "lzma_index_stream_padding", "lzma_index_total_size", "lzma_index_uncompressed_size",
                "lzma_stream_flags_compare", "lzma_stream_footer_decode", "lzma_stream_header_decode"):
        return "c->r[X64_RAX] = 11ull;"
    # Pass 46: Linux ELF64 CRT / POSIX / musl / glibc + zlib + bzip2 + Apple diff/gzip thunks
    if norm == "libc_start_main":
        return "int _rc = janus_run_main_va(rdi, (int)rsi, (char **)janus_u_ptr(rdx)); exit(_rc);"
    if norm in ("cxa_finalize", "register_frame_info", "deregister_frame_info",
                "ITM_registerTMCloneTable", "ITM_deregisterTMCloneTable", "fseterr",
                "add_history", "stifle_history", "unstifle_history", "using_history"):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "assert_fail":
        return 'fprintf(stderr, "JANUS_GUEST_ASSERT_FAIL\\n"); c->halted = 1; return;'
    if norm == "isalnum":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)isalnum((int)(unsigned char)rdi);"
    if norm == "strcat":
        return "c->r[X64_RAX] = janus_host_to_u(strcat((char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi)));"
    if norm == "stpcpy":
        return "c->r[X64_RAX] = janus_host_to_u(stpcpy((char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi)));"
    if norm == "mempcpy":
        return "uint8_t *_d = (uint8_t *)janus_u_ptr(rdi); memcpy(_d, janus_u_ptr(rsi), (size_t)rdx); c->r[X64_RAX] = janus_host_to_u(_d + (size_t)rdx);"
    if norm == "reallocarray":
        return "size_t _tot = (size_t)rsi * (size_t)rdx; c->r[X64_RAX] = (uint64_t)(uintptr_t)realloc(janus_u_ptr(rdi), _tot);"
    if norm == "chmod":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)chmod((const char *)janus_u_ptr(rdi), (mode_t)rsi);"
    if norm == "chown":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)chown((const char *)janus_u_ptr(rdi), (uid_t)rsi, (gid_t)rdx);"
    if norm == "mkstemp":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)mkstemp((char *)janus_u_ptr(rdi));"
    if norm == "realpath":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)realpath((const char *)janus_u_ptr(rdi), (char *)janus_u_ptr(rsi));"
    if norm == "nl_langinfo":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)nl_langinfo((nl_item)rdi);"
    if norm == "wcstombs":
        return "c->r[X64_RAX] = (uint64_t)wcstombs((char *)janus_u_ptr(rdi), (const wchar_t *)janus_u_ptr(rsi), (size_t)rdx);"
    if norm == "pathconf":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pathconf((const char *)janus_u_ptr(rdi), (int)rsi);"
    if norm == "popen":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)popen((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "pclose":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pclose((FILE *)janus_u_ptr(rdi));"
    if norm == "system":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)system((const char *)janus_u_ptr(rdi));"
    if norm == "tmpfile":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)tmpfile();"
    if norm == "random":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)random();"
    if norm == "readline":
        return "c->r[X64_RAX] = 0ull;"
    if norm == "fcntl":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fcntl((int)rdi, (int)rsi, (long)rdx);"
    if norm == "flockfile":
        return "flockfile((FILE *)janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm == "funlockfile":
        return "funlockfile((FILE *)janus_u_ptr(rdi)); c->r[X64_RAX] = 0ull;"
    if norm == "ferror_unlocked":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ferror((FILE *)janus_u_ptr(rdi));"
    if norm == "fflush_unlocked":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fflush((FILE *)janus_u_ptr(rdi));"
    if norm in ("fputc_unlocked", "putc_unlocked"):
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fputc((int)rdi, (FILE *)janus_u_ptr(rsi));"
    if norm == "fputs_unlocked":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fputs((const char *)janus_u_ptr(rdi), (FILE *)janus_u_ptr(rsi));"
    if norm == "fsync":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fsync((int)rdi);"
    if norm == "fdatasync":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fsync((int)rdi);\n#else\nc->r[X64_RAX] = (uint64_t)(int64_t)fdatasync((int)rdi);\n#endif"
    if norm == "clock_gettime":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)clock_gettime((clockid_t)rdi, (struct timespec *)janus_u_ptr(rsi));"
    if norm == "gettimeofday":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)gettimeofday((struct timeval *)janus_u_ptr(rdi), (void *)janus_u_ptr(rsi));"
    if norm == "localtime":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)localtime((const time_t *)janus_u_ptr(rdi));"
    if norm == "localtime_r":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)localtime_r((const time_t *)janus_u_ptr(rdi), (struct tm *)janus_u_ptr(rsi));"
    if norm == "ctime":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)ctime((const time_t *)janus_u_ptr(rdi));"
    if norm == "strftime":
        return "c->r[X64_RAX] = (uint64_t)strftime((char *)janus_u_ptr(rdi), (size_t)rsi, (const char *)janus_u_ptr(rdx), (const struct tm *)janus_u_ptr(rcx));"
    if norm == "utimes":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)utimes((const char *)janus_u_ptr(rdi), (const struct timeval *)janus_u_ptr(rsi));"
    if norm == "futimes":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)futimes((int)rdi, (const struct timeval *)janus_u_ptr(rsi));"
    if norm == "futimens":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)futimens((int)rdi, (const struct timespec *)janus_u_ptr(rsi));"
    if norm == "utimensat":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)utimensat((int)rdi, (const char *)janus_u_ptr(rsi), (const struct timespec *)janus_u_ptr(rdx), (int)rcx);"
    if norm == "futimesat":
        return "c->r[X64_RAX] = 0ull;"
    if norm == "opendir":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)opendir((const char *)janus_u_ptr(rdi));"
    if norm == "fdopendir":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)fdopendir((int)rdi);"
    if norm == "readdir":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)readdir((DIR *)janus_u_ptr(rdi));"
    if norm == "closedir":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)closedir((DIR *)janus_u_ptr(rdi));"
    if norm == "dirfd":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)dirfd((DIR *)janus_u_ptr(rdi));"
    if norm == "openat":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)openat((int)rdi, (const char *)janus_u_ptr(rsi), (int)rdx, (mode_t)rcx);"
    if norm == "unlinkat":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)unlinkat((int)rdi, (const char *)janus_u_ptr(rsi), (int)rdx);"
    if norm == "dup":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)dup((int)rdi);"
    if norm == "dup2":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)dup2((int)rdi, (int)rsi);"
    if norm == "pipe":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pipe((int *)janus_u_ptr(rdi));"
    if norm == "fork":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)fork();"
    if norm == "waitpid":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)waitpid((pid_t)rdi, (int *)janus_u_ptr(rsi), (int)rdx);"
    if norm == "execl":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)-1;"
    if norm == "pread":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pread((int)rdi, janus_u_ptr(rsi), (size_t)rdx, (off_t)rcx);"
    if norm == "sigemptyset":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)sigemptyset((sigset_t *)janus_u_ptr(rdi));"
    if norm == "sigaddset":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)sigaddset((sigset_t *)janus_u_ptr(rdi), (int)rsi);"
    if norm == "sigismember":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)sigismember((const sigset_t *)janus_u_ptr(rdi), (int)rsi);"
    if norm == "sigprocmask":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)sigprocmask((int)rdi, (const sigset_t *)janus_u_ptr(rsi), (sigset_t *)janus_u_ptr(rdx));"
    if norm == "sigaltstack":
        return "c->r[X64_RAX] = 0ull;"
    if norm == "strerror_r":
        return "char *_b = (char *)janus_u_ptr(rsi); if (_b && rdx) { snprintf(_b, (size_t)rdx, \"%s\", strerror((int)rdi)); } c->r[X64_RAX] = 0ull;"
    if norm == "iconv_open":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)iconv_open((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi));"
    if norm == "iconv":
        return "c->r[X64_RAX] = (uint64_t)iconv((iconv_t)(uintptr_t)rdi, (char **)janus_u_ptr(rsi), (size_t *)janus_u_ptr(rdx), (char **)janus_u_ptr(rcx), (size_t *)janus_u_ptr(r8));"
    if norm == "iconv_close":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)iconv_close((iconv_t)(uintptr_t)rdi);"
    if norm == "fchflags":
        return "#ifdef __APPLE__\nc->r[X64_RAX] = (uint64_t)(int64_t)fchflags((int)rdi, (u_int)rsi);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "alphasort":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)alphasort((const struct dirent **)janus_u_ptr(rdi), (const struct dirent **)janus_u_ptr(rsi));"
    if norm == "fdscandir":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)-1;"
    if norm == "tls_get_addr":
        return "uint64_t _off = rdi ? janus_x64_mem_r64(c->bus, rdi + 8ull) : 0ull; c->r[X64_RAX] = janus_x64_fs_base + 256ull + (_off & 0xFFFu);"
    if norm in ("kqueue", "kevent", "funopen", "mincore"):
        return "c->r[X64_RAX] = 0ull;"
    if norm in ("vasprintf", "vwarn", "vwarnx"):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "BZ2_bzDecompressInit":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(int64_t)BZ2_bzDecompressInit((bz_stream *)janus_u_ptr(rdi), (int)rsi, (int)rdx);\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
    if norm == "BZ2_bzDecompress":
        return (
            "#ifdef JANUS_HAS_BZ2\n"
            "bz_stream *_bs = (bz_stream *)janus_u_ptr(rdi); "
            "char *_oi = _bs->next_in, *_oo = _bs->next_out; "
            "char *_ti = (char *)janus_u_ptr((uint64_t)(uintptr_t)_oi), *_to = (char *)janus_u_ptr((uint64_t)(uintptr_t)_oo); "
            "_bs->next_in = _ti; _bs->next_out = _to; "
            "int _br = BZ2_bzDecompress(_bs); "
            "_bs->next_in = _oi + (_bs->next_in - _ti); _bs->next_out = _oo + (_bs->next_out - _to); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_br;\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
        )
    if norm == "BZ2_bzDecompressEnd":
        return "#ifdef JANUS_HAS_BZ2\nc->r[X64_RAX] = (uint64_t)(int64_t)BZ2_bzDecompressEnd((bz_stream *)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "deflateInit2_":
        return (
            "#ifdef JANUS_HAS_ZLIB\n"
            "z_streamp _zs = (z_streamp)janus_u_ptr(rdi); "
            "if (_zs) { _zs->zalloc = Z_NULL; _zs->zfree = Z_NULL; _zs->opaque = Z_NULL; } "
            "uint64_t _a7 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull); "
            "uint64_t _a8 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 16ull); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)deflateInit2_(_zs, (int)rsi, (int)rdx, (int)rcx, (int)r8, (int)r9, (const char *)janus_u_ptr(_a7), (int)_a8);\n"
            "#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
        )
    if norm == "deflate":
        return (
            "#ifdef JANUS_HAS_ZLIB\n"
            "z_streamp _zs = (z_streamp)janus_u_ptr(rdi); "
            "Bytef *_oi = _zs->next_in, *_oo = _zs->next_out; "
            "Bytef *_ti = (Bytef *)janus_u_ptr((uint64_t)(uintptr_t)_oi), *_to = (Bytef *)janus_u_ptr((uint64_t)(uintptr_t)_oo); "
            "_zs->next_in = _ti; _zs->next_out = _to; "
            "int _zr = deflate(_zs, (int)rsi); "
            "_zs->next_in = _oi + (_zs->next_in - _ti); _zs->next_out = _oo + (_zs->next_out - _to); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_zr;\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
        )
    if norm == "deflateEnd":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)deflateEnd((z_streamp)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "deflateReset":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)deflateReset((z_streamp)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "inflateInit2_":
        return (
            "#ifdef JANUS_HAS_ZLIB\n"
            "z_streamp _zs = (z_streamp)janus_u_ptr(rdi); "
            "if (_zs) { _zs->zalloc = Z_NULL; _zs->zfree = Z_NULL; _zs->opaque = Z_NULL; } "
            "c->r[X64_RAX] = (uint64_t)(int64_t)inflateInit2_(_zs, (int)rsi, (const char *)janus_u_ptr(rdx), (int)rcx);\n"
            "#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
        )
    if norm == "inflateReset":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)inflateReset((z_streamp)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "inflateReset2":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)inflateReset2((z_streamp)janus_u_ptr(rdi), (int)rsi);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "inflate":
        return (
            "#ifdef JANUS_HAS_ZLIB\n"
            "z_streamp _zs = (z_streamp)janus_u_ptr(rdi); "
            "Bytef *_oi = _zs->next_in, *_oo = _zs->next_out; "
            "Bytef *_ti = (Bytef *)janus_u_ptr((uint64_t)(uintptr_t)_oi), *_to = (Bytef *)janus_u_ptr((uint64_t)(uintptr_t)_oo); "
            "_zs->next_in = _ti; _zs->next_out = _to; "
            "int _zr = inflate(_zs, (int)rsi); "
            "_zs->next_in = _oi + (_zs->next_in - _ti); _zs->next_out = _oo + (_zs->next_out - _to); "
            "c->r[X64_RAX] = (uint64_t)(int64_t)_zr;\n#else\nc->r[X64_RAX] = (uint64_t)-1;\n#endif"
        )
    if norm == "inflateEnd":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)(int64_t)inflateEnd((z_streamp)janus_u_ptr(rdi));\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    if norm == "crc32":
        return "#ifdef JANUS_HAS_ZLIB\nc->r[X64_RAX] = (uint64_t)crc32((uLong)rdi, (const Bytef *)janus_u_ptr(rsi), (uInt)rdx);\n#else\nc->r[X64_RAX] = 0ull;\n#endif"
    # Standard C <math.h> (SysV AMD64 double-FP ABI: XMM0, XMM1 -> XMM0)
    _math_unary = (
        "sin", "cos", "tan", "asin", "acos", "atan", "sinh", "cosh", "tanh",
        "asinh", "acosh", "atanh", "exp", "exp2", "expm1", "log", "log2", "log10",
        "log1p", "sqrt", "cbrt", "fabs", "floor", "ceil", "round", "trunc",
        "nearbyint", "erf", "erfc", "lgamma", "tgamma", "logb",
    )
    if norm in _math_unary:
        return f"janus_x64_xmm_lo[0] = x64_f64_u64({norm}(x64_u64_f64(janus_x64_xmm_lo[0])));"
    _math_unary_f = (
        "sinf", "cosf", "tanf", "asinf", "acosf", "atanf", "sinhf", "coshf", "tanhf",
        "expf", "exp2f", "expm1f", "logf", "log2f", "log10f", "log1pf", "sqrtf", "cbrtf",
        "fabsf", "floorf", "ceilf", "roundf", "truncf", "nearbyintf",
    )
    if norm in _math_unary_f:
        return f"janus_x64_xmm_lo[0] = (uint64_t)x64_f32_u32({norm}(x64_u32_f32((uint32_t)janus_x64_xmm_lo[0])));"
    _math_binary = ("pow", "atan2", "fmod", "remainder", "hypot", "fmin", "fmax", "fdim", "nextafter")
    if norm in _math_binary:
        return f"janus_x64_xmm_lo[0] = x64_f64_u64({norm}(x64_u64_f64(janus_x64_xmm_lo[0]), x64_u64_f64(janus_x64_xmm_lo[1])));"
    _math_binary_f = ("powf", "atan2f", "fmodf", "remainderf", "hypotf", "fminf", "fmaxf", "fdimf", "nextafterf")
    if norm in _math_binary_f:
        return f"janus_x64_xmm_lo[0] = (uint64_t)x64_f32_u32({norm}(x64_u32_f32((uint32_t)janus_x64_xmm_lo[0]), x64_u32_f32((uint32_t)janus_x64_xmm_lo[1])));"
    if norm == "sincosf_stret":
        return "{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[0]); janus_x64_xmm_lo[0] = (uint64_t)x64_f32_u32(sinf(_a)) | ((uint64_t)x64_f32_u32(cosf(_a)) << 32); }"
    if norm == "sincos_stret":
        return "{ double _a = x64_u64_f64(janus_x64_xmm_lo[0]); janus_x64_xmm_lo[0] = x64_f64_u64(sin(_a)); janus_x64_xmm_lo[1] = x64_f64_u64(cos(_a)); }"
    if norm == "sincosf":
        return "{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[0]); if (rdi) *(float *)janus_u_ptr(rdi) = sinf(_a); if (rsi) *(float *)janus_u_ptr(rsi) = cosf(_a); }"
    if norm == "sincos":
        return "{ double _a = x64_u64_f64(janus_x64_xmm_lo[0]); if (rdi) *(double *)janus_u_ptr(rdi) = sin(_a); if (rsi) *(double *)janus_u_ptr(rsi) = cos(_a); }"
    if norm in ("lround", "llround"):
        return "c->r[X64_RAX] = (uint64_t)llround(x64_u64_f64(janus_x64_xmm_lo[0]));"
    if norm in ("lroundf", "llroundf"):
        return "c->r[X64_RAX] = (uint64_t)llroundf(x64_u32_f32((uint32_t)janus_x64_xmm_lo[0]));"
    if norm == "memset_pattern16":
        return "{ uint8_t *_d = (uint8_t *)janus_u_ptr(rdi); const uint8_t *_p = (const uint8_t *)janus_u_ptr(rsi); if (_d && _p) { for (size_t _i = 0; _i < (size_t)rdx; ++_i) _d[_i] = _p[_i & 15u]; } }"
    if norm == "ZNSt3__112__next_primeEm":
        return "{ size_t _n = (size_t)rdi; if (_n <= 2u) _n = 2u; else { if ((_n & 1u) == 0u) _n++; for (;;) { int _ok = 1; for (size_t _k = 3u; _k * _k <= _n; _k += 2u) { if ((_n % _k) == 0u) { _ok = 0; break; } } if (_ok) break; _n += 2u; } } c->r[X64_RAX] = (uint64_t)_n; }"
    if norm == "exp10":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(pow(10.0, x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "drem":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(remainder(x64_u64_f64(janus_x64_xmm_lo[0]), x64_u64_f64(janus_x64_xmm_lo[1])));"
    if norm == "fma":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(fma(x64_u64_f64(janus_x64_xmm_lo[0]), x64_u64_f64(janus_x64_xmm_lo[1]), x64_u64_f64(janus_x64_xmm_lo[2])));"
    if norm == "ldexp":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(ldexp(x64_u64_f64(janus_x64_xmm_lo[0]), (int)(int32_t)rdi));"
    if norm == "scalbln":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(scalbln(x64_u64_f64(janus_x64_xmm_lo[0]), (long)rdi));"
    if norm == "scalb":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(ldexp(x64_u64_f64(janus_x64_xmm_lo[0]), (int)x64_u64_f64(janus_x64_xmm_lo[1])));"
    if norm == "frexp":
        return "int _e = 0; double _r = frexp(x64_u64_f64(janus_x64_xmm_lo[0]), &_e); if (rdi) *(int *)janus_u_ptr(rdi) = _e; janus_x64_xmm_lo[0] = x64_f64_u64(_r);"
    if norm == "modf":
        return "double _ip = 0.0; double _r = modf(x64_u64_f64(janus_x64_xmm_lo[0]), &_ip); if (rdi) *(double *)janus_u_ptr(rdi) = _ip; janus_x64_xmm_lo[0] = x64_f64_u64(_r);"
    if norm == "significand":
        return "int _e = 0; double _x = x64_u64_f64(janus_x64_xmm_lo[0]); janus_x64_xmm_lo[0] = x64_f64_u64(frexp(_x, &_e) * 2.0);"
    if norm == "nexttoward":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(nextafter(x64_u64_f64(janus_x64_xmm_lo[0]), x64_u64_f64(janus_x64_xmm_lo[1])));"
    if norm == "lgamma_r":
        return "double _r = lgamma(x64_u64_f64(janus_x64_xmm_lo[0])); if (rdi) *(int *)janus_u_ptr(rdi) = 1; janus_x64_xmm_lo[0] = x64_f64_u64(_r);"
    if norm in ("j0", "j1", "y0", "y1"):
        return f"janus_x64_xmm_lo[0] = x64_f64_u64({norm}(x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm in ("jn", "yn"):
        return f"janus_x64_xmm_lo[0] = x64_f64_u64({norm}((int)(int32_t)rdi, x64_u64_f64(janus_x64_xmm_lo[0])));"
    if norm == "difftime":
        return "janus_x64_xmm_lo[0] = x64_f64_u64(difftime((time_t)rdi, (time_t)rsi));"
    if norm == "strtod":
        return (
            "char *_ep = NULL; double _dv = strtod((const char *)janus_u_ptr(rdi), rsi ? &_ep : NULL); "
            "if (rsi) { uint64_t _ev = janus_host_to_u(_ep); memcpy(janus_u_ptr(rsi), &_ev, 8u); } "
            "janus_x64_xmm_lo[0] = x64_f64_u64(_dv);"
        )
    if norm in ("ispunct", "isxdigit", "iscntrl"):
        return f"c->r[X64_RAX] = (uint64_t)(int64_t){norm}((int)(unsigned char)rdi);"
    if norm == "getc_unlocked":
        return "FILE *_f = (FILE *)janus_u_ptr(rdi); c->r[X64_RAX] = (uint64_t)(int64_t)getc(_f ? _f : stdin);"
    if norm == "gmtime_r":
        return "time_t _t = *(const time_t *)janus_u_ptr(rdi); c->r[X64_RAX] = (uint64_t)(uintptr_t)gmtime_r(&_t, (struct tm *)janus_u_ptr(rsi));"
    if norm == "mktime":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)mktime((struct tm *)janus_u_ptr(rdi));"
    if norm == "timegm":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)timegm((struct tm *)janus_u_ptr(rdi));"
    if norm == "clock":
        return "c->r[X64_RAX] = (uint64_t)clock();"
    if norm == "localeconv":
        return "c->r[X64_RAX] = (uint64_t)(uintptr_t)localeconv();"
    if norm == "memmem":
        return "c->r[X64_RAX] = janus_host_to_u(memmem(janus_u_ptr(rdi), (size_t)rsi, janus_u_ptr(rdx), (size_t)rcx));"
    if norm == "getentropy":
        return "uint8_t *_gb = (uint8_t *)janus_u_ptr(rdi); for (size_t _i = 0u; _i < (size_t)rsi; ++_i) _gb[_i] = (uint8_t)((_i * 73u + 19u) & 0xFFu); c->r[X64_RAX] = 0ull;"
    if norm == "strptime":
        return "c->r[X64_RAX] = janus_host_to_u(strptime((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), (struct tm *)janus_u_ptr(rdx)));"
    if norm == "pthread_once":
        return (
            "int *_oc = (int *)janus_u_ptr(rdi); "
            "if (_oc && __sync_bool_compare_and_swap(_oc, 0, 1)) { "
            "janus_x64_cpu_t _sub; memset(&_sub, 0, sizeof(_sub)); "
            "_sub.bus = c->bus; _sub.on_import = c->on_import; "
            "_sub.r[X64_RSP] = (uint64_t)(uintptr_t)(g_janus_cb_stacks[0] + sizeof(g_janus_cb_stacks[0]) - 64u); "
            "x64_push64(&_sub, JANUS_X64_RET_SENTINEL); _sub.rip = rsi; "
            "janus_cb_dispatch(&_sub); } c->r[X64_RAX] = 0ull;"
        )
    if norm in ("atexit", "flt_rounds", "assert_fail"):
        if norm == "flt_rounds":
            return "c->r[X64_RAX] = 1ull;"
        if norm == "assert_fail":
            return "abort();"
        return "c->r[X64_RAX] = 0ull;"
    if norm == "vsnprintf":
        return "int _vr = janus_sysv_va_format((char *)janus_u_ptr(rdi), (size_t)rsi, (const char *)janus_u_ptr(rdx), c, rcx); c->r[X64_RAX] = (uint64_t)(int64_t)_vr;"
    if norm in (
        "ZSTD_trace_compress_begin", "ZSTD_trace_compress_end",
        "ZSTD_trace_decompress_begin", "ZSTD_trace_decompress_end",
    ):
        return "c->r[X64_RAX] = 0ull;"
    # Clean-room SDL2 software-framebuffer + PCM audio thunks (Passes 48B & 49B)
    if norm == "SDL_Init":
        return "g_janus_sdl.inited = 1; g_janus_sdl.frames_presented = 0u; g_janus_sdl.ticks_ms = 0u; g_janus_sdl.fb_fnv = 14695981039346656037ull; g_janus_sdl.audio_bytes = 0ull; g_janus_sdl.audio_fnv = 14695981039346656037ull; g_janus_sdl.key_idx = 0u; g_janus_sdl.key_stage = 0; c->r[X64_RAX] = 0ull;"
    if norm == "SDL_CreateWindow":
        return "g_janus_sdl.w = (int)(int32_t)rcx; g_janus_sdl.h = (int)(int32_t)r8; if (g_janus_sdl.w <= 0) g_janus_sdl.w = 64; if (g_janus_sdl.h <= 0) g_janus_sdl.h = 64; free(g_janus_sdl.pixels); g_janus_sdl.pixels = (uint32_t *)calloc((size_t)g_janus_sdl.w * (size_t)g_janus_sdl.h, sizeof(uint32_t)); c->r[X64_RAX] = 0x5D100001ull;"
    if norm == "SDL_CreateRenderer":
        return "c->r[X64_RAX] = 0x5D100002ull;"
    if norm == "SDL_CreateTexture":
        return "int _tw = (int)(int32_t)rcx, _th = (int)(int32_t)r8; if (_tw > 0 && _th > 0 && (_tw != g_janus_sdl.w || _th != g_janus_sdl.h)) { g_janus_sdl.w = _tw; g_janus_sdl.h = _th; free(g_janus_sdl.pixels); g_janus_sdl.pixels = (uint32_t *)calloc((size_t)_tw * (size_t)_th, sizeof(uint32_t)); } c->r[X64_RAX] = 0x5D100003ull;"
    if norm == "SDL_UpdateTexture":
        return "const uint8_t *_px = (const uint8_t *)janus_u_ptr(rdx); int _pitch = (int)(int32_t)rcx; if (_px && g_janus_sdl.pixels && g_janus_sdl.w > 0 && g_janus_sdl.h > 0) { size_t _rb = (size_t)g_janus_sdl.w * 4u; for (int _y = 0; _y < g_janus_sdl.h; ++_y) memcpy((uint8_t *)g_janus_sdl.pixels + (size_t)_y * _rb, _px + (size_t)_y * (size_t)_pitch, _rb); } c->r[X64_RAX] = 0ull;"
    if norm in ("SDL_RenderClear", "SDL_RenderCopy", "SDL_SetWindowTitle", "SDL_PauseAudioDevice", "SDL_CloseAudioDevice", "SDL_DestroyTexture", "SDL_DestroyRenderer", "SDL_DestroyWindow"):
        return "c->r[X64_RAX] = 0ull;"
    if norm == "SDL_RenderPresent":
        return "g_janus_sdl.frames_presented++; if (g_janus_sdl.pixels && g_janus_sdl.w > 0 && g_janus_sdl.h > 0) janus_sdl_hash_bytes(&g_janus_sdl.fb_fnv, (const uint8_t *)g_janus_sdl.pixels, (size_t)g_janus_sdl.w * (size_t)g_janus_sdl.h * 4u); c->r[X64_RAX] = 0ull;"
    if norm == "SDL_PollEvent":
        return "c->r[X64_RAX] = (uint64_t)(uint32_t)janus_sdl_poll_event((uint8_t *)janus_u_ptr(rdi));"
    if norm == "SDL_Delay":
        return "g_janus_sdl.ticks_ms += (uint32_t)rdi; c->r[X64_RAX] = 0ull;"
    if norm == "SDL_GetTicks":
        return "if (getenv(\"JANUS_SDL_AUTO_TICK\")) g_janus_sdl.ticks_ms += 10u; c->r[X64_RAX] = (uint64_t)g_janus_sdl.ticks_ms;"
    if norm == "SDL_OpenAudioDevice":
        return "c->r[X64_RAX] = 2ull;"
    if norm == "SDL_QueueAudio":
        return "const uint8_t *_ab = (const uint8_t *)janus_u_ptr(rsi); uint32_t _al = (uint32_t)rdx; if (_ab && _al > 0u) { g_janus_sdl.audio_bytes += (uint64_t)_al; janus_sdl_hash_bytes(&g_janus_sdl.audio_fnv, _ab, (size_t)_al); } c->r[X64_RAX] = 0ull;"
    if norm == "SDL_Quit":
        return "janus_sdl_finish_and_report(); free(g_janus_sdl.pixels); g_janus_sdl.pixels = NULL; g_janus_sdl.inited = 0; c->r[X64_RAX] = 0ull;"
    if norm == "mkdir":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)mkdir((const char *)janus_u_ptr(rdi), (mode_t)rsi);"
    if norm == "atof":
        return "double _av = atof((const char *)janus_u_ptr(rdi)); uint64_t _ab = 0ull; memcpy(&_ab, &_av, 8u); janus_x64_xmm_lo[0] = _ab; c->r[X64_RAX] = 0ull;"
    if norm == "sscanf":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)sscanf((const char *)janus_u_ptr(rdi), (const char *)janus_u_ptr(rsi), janus_u_ptr(rdx), janus_u_ptr(rcx), janus_u_ptr(r8), janus_u_ptr(r9));"
    if norm == "access":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)access((const char *)janus_u_ptr(rdi), (int)rsi);"
    if norm == "ftruncate":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ftruncate((int)rdi, (off_t)rsi);"
    if norm == "getcwd":
        return "char *_gc = getcwd((char *)janus_u_ptr(rdi), (size_t)rsi); c->r[X64_RAX] = janus_host_to_u(_gc);"
    if norm == "geteuid":
        return "c->r[X64_RAX] = (uint64_t)geteuid();"
    if norm == "rmdir":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)rmdir((const char *)janus_u_ptr(rdi));"
    if norm == "pwrite":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)pwrite((int)rdi, janus_u_ptr(rsi), (size_t)rdx, (off_t)rcx);"
    if norm == "nanosleep":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)nanosleep((const struct timespec *)janus_u_ptr(rdi), (struct timespec *)janus_u_ptr(rsi));"
    if norm == "sysconf":
        return "long _sc = sysconf((int)rdi); c->r[X64_RAX] = (uint64_t)(int64_t)(_sc > 0 ? _sc : 4096l);"
    if norm == "posix_fallocate":
        return "c->r[X64_RAX] = (uint64_t)(int64_t)ftruncate((int)rdi, (off_t)(rsi + rdx));"
    if norm == "mremap":
        return "errno = ENOSYS; c->r[X64_RAX] = (uint64_t)-1;"
    if norm == "gmtime":
        return "struct tm *_gt = gmtime((const time_t *)janus_u_ptr(rdi)); c->r[X64_RAX] = janus_host_to_u(_gt);"
    if norm in _DATA_IMPORT_NAMES:
        return "c->r[X64_RAX] = 0ull;"
    return f'fprintf(stderr, "JANUS_UNIMPLEMENTED_IMPORT {norm}\\n"); c->halted = 1; return;'


def is_sysv_import_supported(raw_name: str) -> bool:
    """Return True if `_emit_thunk_case` implements a thunk or data binding for `raw_name`."""
    norm = raw_name.lstrip("_")
    if "@" in norm:
        norm = norm.split("@", 1)[0]
    if "$" in norm:
        norm = norm.split("$", 1)[0]
    return "JANUS_UNIMPLEMENTED_IMPORT" not in _emit_thunk_case(norm)


@dataclass
class UserlandRecompResult:
    target_os: str
    source_format: str
    source_arch: str
    output_binary: str
    output_size: int
    output_sha256: str
    block_count: int
    insn_count: int
    import_count: int
    shard_count: int
    hardened: bool
    fallback_interp: bool
    lift_seconds: float
    compile_seconds: float
    passed: bool
    details: Dict[str, Any] = field(default_factory=dict)


def recompile_userland_binary(
    raw_bytes: bytes,
    *,
    name: str = "user_app",
    target_os: str = "macos_arm64",
    out_dir: str | Path,
    harden: bool = False,
    sharded: bool = False,
    blocks_per_shard: int = 48,
    fallback_interp: bool = False,
    extra_seeds: Optional[List[int]] = None,
    max_workers: int = 4,
    atomic_lock: bool = True,
) -> UserlandRecompResult:
    """Lift and recompile a userland x86_64 Mach-O or ELF64 executable to native ARM64."""
    if target_os not in ("macos_arm64", "linux_arm64"):
        raise ValueError(f"Unsupported userland target_os={target_os!r}; use 'macos_arm64' or 'linux_arm64'")
    if harden and fallback_interp:
        raise ValueError("Cannot combine --harden (strict static CFI allowlist) with --fallback-interp (dynamic code execution)")
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "u_" + pfx

    t_lift0 = time.monotonic()
    drv = load_driver_bytes(raw_bytes, name=name, slice_arch="x86_64")
    if drv.arch != "x86_64":
        raise ValueError(f"recompile_userland_binary currently targets x86_64 sources, got {drv.arch}")

    c_units: List[Path] = []
    shard_count = 1
    if sharded:
        lift, files = lift_x64_sharded(
            drv,
            prefix=pfx,
            strict=True,
            extra_seeds=extra_seeds,
            blocks_per_shard=blocks_per_shard,
            fallback_interp=fallback_interp,
            harden=harden,
        )
        shard_count = sum(1 for k in files if k.startswith(f"{pfx}_shard_") and k.endswith(".c"))
        for fname, content in files.items():
            fp = out_p / fname
            fp.write_text(content, encoding="utf-8")
            if fname.endswith(".c"):
                c_units.append(fp)
    else:
        lift = lift_x64_driver(
            drv,
            prefix=pfx,
            strict=True,
            extra_seeds=extra_seeds,
            fallback_interp=fallback_interp,
        )
        if harden:
            lift = harden_lifted_c(lift).lift
        (out_p / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")

    harness_c = _build_userland_harness_c(
        drv,
        pfx=pfx,
        sharded=sharded,
        harden=harden,
        fallback_interp=fallback_interp,
        atomic_lock=atomic_lock,
    )
    harness_path = out_p / f"{pfx}_userland_main.c"
    harness_path.write_text(harness_c, encoding="utf-8")
    c_units.append(harness_path)
    lift_s = round(time.monotonic() - t_lift0, 3)

    t_comp0 = time.monotonic()
    out_bin = out_p / f"{pfx}_{target_os}"
    norm_imports = {ie.name.lstrip("_").split("@", 1)[0].split("$", 1)[0] for ie in drv.imports}
    needs_bz2 = any(nm.startswith("BZ2_") for nm in norm_imports)
    needs_zlib = any(
        nm in (
            "gzdopen", "gzread", "gzwrite", "gzclose", "gzerror",
            "deflateInit2_", "deflate", "deflateEnd", "deflateReset",
            "inflateInit2_", "inflate", "inflateEnd", "inflateReset", "inflateReset2", "crc32",
        )
        for nm in norm_imports
    )
    mt_defines = ["-DJANUS_X64_THREAD_LOCAL=1"] + (["-DJANUS_X64_ATOMIC_LOCK=1"] if atomic_lock else [])
    extra_libs: List[str] = ["-lm"]
    if target_os == "macos_arm64":
        if needs_bz2:
            mt_defines.append("-DJANUS_HAS_BZ2=1")
            extra_libs.append("-lbz2")
        if needs_zlib:
            mt_defines.append("-DJANUS_HAS_ZLIB=1")
            extra_libs.append("-lz")
        cc = _find_host_arm64_clang()
        base_flags = [
            cc, "-arch", "arm64", "-O2", "-pthread", "-I", str(out_p),
            "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
        ] + mt_defines
        if sharded and len(c_units) > 1:
            objs: List[Path] = []

            def _compile_one(src: Path) -> Path:
                obj = src.with_suffix(".o")
                p = subprocess.run(
                    base_flags + ["-c", str(src), "-o", str(obj)],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if p.returncode != 0:
                    raise RuntimeError(f"Shard compile failed ({src.name}):\n{p.stderr[-1200:]}")
                return obj

            with ThreadPoolExecutor(max_workers=min(max_workers, len(c_units))) as ex:
                objs = list(ex.map(_compile_one, c_units))
            lnk = subprocess.run(
                [cc, "-arch", "arm64", "-O2", "-pthread"] + [str(o) for o in objs] + extra_libs + ["-o", str(out_bin)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if lnk.returncode != 0:
                raise RuntimeError(f"Userland arm64 link failed:\n{lnk.stderr[-1200:]}")
        else:
            cp = subprocess.run(
                base_flags + [str(harness_path)] + extra_libs + ["-o", str(out_bin)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if cp.returncode != 0:
                raise RuntimeError(f"Userland macOS arm64 compile failed:\n{cp.stderr[-1200:]}")
    else:
        if not _ensure_kbuild_docker_image():
            raise RuntimeError(f"Docker image {KBUILD_DOCKER_IMAGE} unavailable for linux_arm64 compile")
        c_names = " ".join(u.name for u in c_units)
        mt_str = " ".join(mt_defines)
        if sharded and len(c_units) > 1:
            cmd = (
                f"cd /work && printf '%s\\n' {c_names} | xargs -P {max(1, min(max_workers, len(c_units)))} -I{{}} "
                f"gcc -O2 -pthread {mt_str} -I/work -Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable -c {{}} -o {{}}.o "
                f"&& gcc -O2 -pthread /work/*.c.o -lm -ldl -o /work/{out_bin.name}"
            )
        else:
            cmd = (
                f"cd /work && gcc -O2 -pthread {mt_str} -I/work -Wno-unused-function -Wno-unused-variable -Wno-unused-const-variable "
                f"{c_names} -lm -ldl -o /work/{out_bin.name}"
            )
        dp = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "-v", f"{out_p.resolve()}:/work",
                KBUILD_DOCKER_IMAGE,
                "sh", "-c", cmd,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if dp.returncode != 0:
            raise RuntimeError(f"Userland Linux arm64 compile failed:\n{dp.stderr[-1200:]}")

    compile_s = round(time.monotonic() - t_comp0, 3)
    bin_bytes = out_bin.read_bytes()
    return UserlandRecompResult(
        target_os=target_os,
        source_format=drv.fmt,
        source_arch=drv.arch,
        output_binary=str(out_bin),
        output_size=len(bin_bytes),
        output_sha256=hashlib.sha256(bin_bytes).hexdigest(),
        block_count=lift.block_count,
        insn_count=lift.insn_count,
        import_count=len(drv.imports),
        shard_count=shard_count,
        hardened=harden,
        fallback_interp=fallback_interp,
        lift_seconds=lift_s,
        compile_seconds=compile_s,
        passed=True,
        details={"import_names": [ie.name for ie in drv.imports]},
    )


# ============================================================================
# Pass 33 End-to-End Verification: Real x86_64 Mach-O & Linux ELF64 CLI Utilities
# ============================================================================

USERLAND_CLI_WORKLOAD_C = r'''
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t key;
    uint32_t val;
} Rec;

static int cmp_rec(const void *pa, const void *pb) {
    const Rec *a = (const Rec *)pa;
    const Rec *b = (const Rec *)pb;
    if (a->key < b->key) return -1;
    if (a->key > b->key) return 1;
    return (a->val < b->val) ? -1 : (a->val > b->val ? 1 : 0);
}

static uint32_t fnv1a_32(const uint8_t *buf, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint32_t)buf[i];
        h *= 16777619u;
    }
    return h;
}

int main(int argc, char **argv) {
    const char *io_path = (argc >= 2) ? argv[1] : NULL;
    size_t n = 24u;
    Rec *arr = (Rec *)malloc(n * sizeof(Rec));
    if (!arr) return 2;

    uint32_t s = 0x13579BDFu;
    for (size_t i = 0; i < n; ++i) {
        s = s * 1664525u + 1013904223u;
        arr[i].key = (s >> 16) & 0xFFFFu;
        arr[i].val = (uint32_t)(i * 17u + 3u);
    }

    /* Native libc qsort invoking our lifted guest comparator callback! */
    qsort(arr, n, sizeof(Rec), cmp_rec);

    /* Grow via realloc and verify bsearch callback too */
    arr = (Rec *)realloc(arr, (n + 4u) * sizeof(Rec));
    if (!arr) return 3;
    Rec probe = arr[7];
    Rec *found = (Rec *)bsearch(&probe, arr, n, sizeof(Rec), cmp_rec);
    uint32_t found_val = found ? found->val : 0xDEADu;

    /* Format summary into stack buffer and round-trip through real file I/O */
    char line[256];
    uint32_t h_arr = fnv1a_32((const uint8_t *)arr, n * sizeof(Rec));
    int len = snprintf(
        line, sizeof(line),
        "N=%zu MIN=%u MAX=%u FOUND=%u H=%08x",
        n, arr[0].key, arr[n - 1].key, found_val, h_arr
    );

    uint32_t file_hash = 0u;
    if (io_path) {
        FILE *fw = fopen(io_path, "wb");
        if (!fw) return 4;
        fwrite(line, 1u, (size_t)len, fw);
        fclose(fw);

        char rb[256];
        memset(rb, 0, sizeof(rb));
        FILE *fr = fopen(io_path, "rb");
        if (!fr) return 5;
        size_t got = fread(rb, 1u, sizeof(rb) - 1u, fr);
        fclose(fr);
        file_hash = fnv1a_32((const uint8_t *)rb, got);

        /* Exercise missing-file errno path & stderr GOT data import */
        errno = 0;
        FILE *missing = fopen("/nonexistent_janus_pass33_path_xyz", "rb");
        int err_nonzero = (missing == NULL && errno != 0) ? 1 : 0;
        fprintf(stderr, "JANUS_STDERR_OK err=%d\n", err_nonzero);
        printf("JANUS_USER_OK %s FH=%08x ERR=%d\n", rb, file_hash, err_nonzero);
    } else {
        printf("JANUS_USER_OK %s\n", line);
    }

    free(arr);
    return 0;
}
'''


def _build_linux_x64_dynamic_elf(c_src: str, out_elf: Path) -> bool:
    """Compile a dynamically linked x86_64 ELF64 binary with real .plt/.rela.plt/.dynsym imports."""
    llvm_cc = _find_llvm_clang()
    lld = _find_lld()
    if not llvm_cc or not lld:
        return False
    src_p = out_elf.with_suffix(".c")
    obj_p = out_elf.with_suffix(".o")
    src_p.write_text(c_src, encoding="utf-8")
    cp = subprocess.run(
        [
            llvm_cc, "-target", "x86_64-unknown-linux-gnu", "-O2",
            "-fno-stack-protector", "-fPIC",
            "-ffreestanding", "-c", str(src_p), "-o", str(obj_p),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if cp.returncode != 0:
        return False
    # Link as dynamic ELF64 with unresolved libc symbols in .rela.plt / .rela.dyn / .dynsym
    lp = subprocess.run(
        [
            lld, "-m", "elf_x86_64", "-shared", "-Bsymbolic",
            "--allow-shlib-undefined", "--export-dynamic",
            "-e", "main", str(obj_p), "-o", str(out_elf),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return lp.returncode == 0 and out_elf.is_file()


_LINUX_ELF_SELF_CONTAINED_C = r'''
typedef unsigned long size_t;
typedef unsigned int uint32_t;
typedef unsigned char uint8_t;
typedef struct _FILE FILE;

extern void *malloc(size_t n);
extern void *realloc(void *p, size_t n);
extern void free(void *p);
extern void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
extern void *bsearch(const void *key, const void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
extern int snprintf(char *str, size_t size, const char *format, ...);
extern int printf(const char *format, ...);
extern int fprintf(FILE *stream, const char *format, ...);
extern FILE *fopen(const char *path, const char *mode);
extern size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
extern size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
extern int fclose(FILE *stream);
extern void *memset(void *s, int c, size_t n);
extern int *__errno_location(void);
extern FILE *stderr;

typedef struct {
    uint32_t key;
    uint32_t val;
} Rec;

static int cmp_rec(const void *pa, const void *pb) {
    const Rec *a = (const Rec *)pa;
    const Rec *b = (const Rec *)pb;
    if (a->key < b->key) return -1;
    if (a->key > b->key) return 1;
    return (a->val < b->val) ? -1 : (a->val > b->val ? 1 : 0);
}

static uint32_t fnv1a_32(const uint8_t *buf, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) {
        h ^= (uint32_t)buf[i];
        h *= 16777619u;
    }
    return h;
}

int main(int argc, char **argv) {
    const char *io_path = (argc >= 2) ? argv[1] : (const char *)0;
    size_t n = 24u;
    Rec *arr = (Rec *)malloc(n * sizeof(Rec));
    if (!arr) return 2;

    uint32_t s = 0x13579BDFu;
    for (size_t i = 0; i < n; ++i) {
        s = s * 1664525u + 1013904223u;
        arr[i].key = (s >> 16) & 0xFFFFu;
        arr[i].val = (uint32_t)(i * 17u + 3u);
    }

    qsort(arr, n, sizeof(Rec), cmp_rec);
    arr = (Rec *)realloc(arr, (n + 4u) * sizeof(Rec));
    if (!arr) return 3;
    Rec probe = arr[7];
    Rec *found = (Rec *)bsearch(&probe, arr, n, sizeof(Rec), cmp_rec);
    uint32_t found_val = found ? found->val : 0xDEADu;

    char line[256];
    uint32_t h_arr = fnv1a_32((const uint8_t *)arr, n * sizeof(Rec));
    int len = snprintf(
        line, sizeof(line),
        "N=%zu MIN=%u MAX=%u FOUND=%u H=%08x",
        n, arr[0].key, arr[n - 1].key, found_val, h_arr
    );

    uint32_t file_hash = 0u;
    if (io_path) {
        FILE *fw = fopen(io_path, "wb");
        if (!fw) return 4;
        fwrite(line, 1u, (size_t)len, fw);
        fclose(fw);

        char rb[256];
        memset(rb, 0, sizeof(rb));
        FILE *fr = fopen(io_path, "rb");
        if (!fr) return 5;
        size_t got = fread(rb, 1u, sizeof(rb) - 1u, fr);
        fclose(fr);
        file_hash = fnv1a_32((const uint8_t *)rb, got);

        *__errno_location() = 0;
        FILE *missing = fopen("/nonexistent_janus_pass33_path_xyz", "rb");
        int err_nonzero = (missing == (FILE *)0 && *__errno_location() != 0) ? 1 : 0;
        fprintf(stderr, "JANUS_STDERR_OK err=%d\n", err_nonzero);
        printf("JANUS_USER_OK %s FH=%08x ERR=%d\n", rb, file_hash, err_nonzero);
    } else {
        printf("JANUS_USER_OK %s\n", line);
    }
    free(arr);
    return 0;
}
'''


def verify_pass33_userland_recompiler() -> Dict[str, Any]:
    """Verify Pass 33: live x86_64 -> ARM64 Mach-O & Linux ELF64 userland recompilation + mutation controls."""
    host_cc = _find_host_arm64_clang()
    with tempfile.TemporaryDirectory(prefix="janus_pass33_") as td_str:
        td = Path(td_str)
        src_c = td / "cli_app.c"
        src_c.write_text(USERLAND_CLI_WORKLOAD_C, encoding="utf-8")

        # 1) Ground-truth native Apple Silicon ARM64 Mach-O execution
        ref_bin = td / "cli_ref_arm64"
        subprocess.run([host_cc, "-arch", "arm64", "-O2", str(src_c), "-o", str(ref_bin)], check=True, timeout=60)
        ref_io = td / "ref_io.txt"
        ref_run = subprocess.run([str(ref_bin), str(ref_io)], capture_output=True, text=True, check=True, timeout=15)
        ref_stdout = ref_run.stdout.strip()
        ref_stderr = ref_run.stderr.strip()

        # 2) Compile real Intel x86_64 Mach-O binary (NEVER run under Rosetta!)
        x64_macho = td / "cli_src_x86_64"
        subprocess.run([host_cc, "-arch", "x86_64", "-O2", str(src_c), "-o", str(x64_macho)], check=True, timeout=60)
        x64_macho_bytes = x64_macho.read_bytes()

        # Recompile x86_64 Mach-O -> native ARM64 Mach-O (unhardened)
        mac_res = recompile_userland_binary(
            x64_macho_bytes, name="cli_macho", target_os="macos_arm64", out_dir=td / "mac_plain", harden=False,
        )
        mac_io = td / "mac_io.txt"
        env_stats = dict(os.environ)
        env_stats["JANUS_PRINT_FALLBACK_STATS"] = "1"
        mac_run = subprocess.run(
            [mac_res.output_binary, str(mac_io)], capture_output=True, text=True, env=env_stats, timeout=15,
        )
        cb_match = re.search(r"callbacks=(\d+)", mac_run.stderr)
        cb_count = int(cb_match.group(1)) if cb_match else 0
        mac_ok = (
            mac_run.returncode == 0
            and mac_run.stdout.strip() == ref_stdout
            and "JANUS_STDERR_OK err=1" in mac_run.stderr
            and cb_count >= 20
        )

        # Recompile x86_64 Mach-O -> native ARM64 Mach-O (--harden)
        mac_h_res = recompile_userland_binary(
            x64_macho_bytes, name="cli_macho_h", target_os="macos_arm64", out_dir=td / "mac_harden", harden=True,
        )
        mac_h_io = td / "mac_h_io.txt"
        mac_h_run = subprocess.run(
            [mac_h_res.output_binary, str(mac_h_io)], capture_output=True, text=True, timeout=15,
        )
        mac_h_ok = (
            mac_h_run.returncode == 0
            and mac_h_run.stdout.strip() == ref_stdout
            and "JANUS_STDERR_OK err=1" in mac_h_run.stderr
        )

        # Live 1-byte mutation control on x86_64 Mach-O (flip 1 byte: 'U' -> 'T' -> "JANUS_TSER_OK")
        mut_bytes = bytearray(x64_macho_bytes)
        marker_off = mut_bytes.find(b"JANUS_USER_OK")
        assert marker_off != -1, "Expected JANUS_USER_OK marker in compiled x86_64 Mach-O"
        mut_bytes[marker_off + 6] ^= 0x01
        mut_res = recompile_userland_binary(
            bytes(mut_bytes), name="cli_macho_mut", target_os="macos_arm64", out_dir=td / "mac_mut", harden=False,
        )
        mut_io = td / "mut_io.txt"
        mut_run = subprocess.run(
            [mut_res.output_binary, str(mut_io)], capture_output=True, text=True, timeout=15,
        )
        mac_mutation_caught = (mut_run.returncode == 0 and mut_run.stdout.strip() != ref_stdout and "JANUS_TSER_OK" in mut_run.stdout)

        # 3) Real Linux x86_64 ELF64 (dynamic .rela.plt/.rela.dyn/.dynsym) -> native Linux ARM64 ELF64
        linux_elf_src = td / "cli_linux_x64.so"
        linux_ok = False
        linux_details: Dict[str, Any] = {}
        if _build_linux_x64_dynamic_elf(_LINUX_ELF_SELF_CONTAINED_C, linux_elf_src) and _ensure_kbuild_docker_image():
            elf_bytes = linux_elf_src.read_bytes()
            lin_dir = td / "lin_arm64"
            lin_res = recompile_userland_binary(
                elf_bytes, name="cli_linux", target_os="linux_arm64", out_dir=lin_dir, harden=True,
            )
            # Execute the native Linux ARM64 ELF64 binary live inside Alpine Linux ARM64
            lin_run = subprocess.run(
                [
                    "docker", "run", "--rm", "--platform", "linux/arm64",
                    "-v", f"{lin_dir.resolve()}:/work",
                    KBUILD_DOCKER_IMAGE,
                    "sh", "-c", f"/work/{Path(lin_res.output_binary).name} /work/lin_io.txt",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            # Live 1-byte mutation control on Linux ELF64
            lin_mut_bytes = bytearray(elf_bytes)
            lm_off = lin_mut_bytes.find(b"JANUS_USER_OK")
            assert lm_off != -1
            lin_mut_bytes[lm_off + 6] ^= 0x01
            lin_mut_dir = td / "lin_arm64_mut"
            lin_mut_res = recompile_userland_binary(
                bytes(lin_mut_bytes), name="cli_linux_mut", target_os="linux_arm64", out_dir=lin_mut_dir, harden=True,
            )
            lin_mut_run = subprocess.run(
                [
                    "docker", "run", "--rm", "--platform", "linux/arm64",
                    "-v", f"{lin_mut_dir.resolve()}:/work",
                    KBUILD_DOCKER_IMAGE,
                    "sh", "-c", f"/work/{Path(lin_mut_res.output_binary).name} /work/lin_mut_io.txt",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            lin_mut_caught = (
                lin_mut_run.returncode == 0
                and lin_mut_run.stdout.strip() != ref_stdout
                and "JANUS_TSER_OK" in lin_mut_run.stdout
            )
            # Verify output ELF header is genuine ELF64 AArch64 (e_machine == 183)
            out_elf_raw = Path(lin_res.output_binary).read_bytes()
            e_machine = struct.unpack_from("<H", out_elf_raw, 18)[0] if len(out_elf_raw) > 20 else 0
            linux_ok = (
                lin_run.returncode == 0
                and e_machine == 183
                and lin_run.stdout.strip() == ref_stdout
                and "JANUS_STDERR_OK err=1" in lin_run.stderr
                and lin_mut_caught
            )
            linux_details = {
                "passed": linux_ok,
                "output_e_machine": e_machine,
                "block_count": lin_res.block_count,
                "insn_count": lin_res.insn_count,
                "import_count": lin_res.import_count,
                "hardened": lin_res.hardened,
                "mutation_control_caught": lin_mut_caught,
                "stdout": lin_run.stdout.strip(),
                "stderr": lin_run.stderr.strip(),
            }
        else:
            linux_details = {"passed": False, "error": "llvm/lld or Alpine ARM64 Docker unavailable"}

    return {
        "macos_x64_to_arm64": {
            "passed": mac_ok,
            "hardened_passed": mac_h_ok,
            "mutation_control_caught": mac_mutation_caught,
            "callback_count": cb_count,
            "block_count": mac_res.block_count,
            "insn_count": mac_res.insn_count,
            "import_count": mac_res.import_count,
            "ref_stdout": ref_stdout,
            "recomp_stdout": mac_run.stdout.strip(),
            "stats_stderr": mac_run.stderr.strip(),
        },
        "linux_x64_to_arm64": linux_details,
        "passed": bool(mac_ok and mac_h_ok and mac_mutation_caught and linux_ok),
    }
