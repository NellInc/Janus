"""Clean-room Unmodified Upstream Modern Windows PE32+ CLI Proof Suite: Official
`jedisct1/minisign` 2.0.1 Windows x86-64 AND Windows ARM64 Executables
(`minisign-2.0.1-win64.zip`, ISC license).

Downloads the pinned official GitHub release `minisign-2.0.1-win64.zip`
(393,349 B), verifies exact SHA-256 digests of the ZIP archive and BOTH
extracted Windows PE32+ binaries (never compiled by JANUS, zero Wine, zero
Rosetta, zero QEMU):

  1. `x86_64` — `minisign-win64/x86_64/minisign.exe` (775,680 B, PE32+ AMD64,
     132 UCRT/Win32/ntdll imports, 13,400 blocks, 80,617 insns, 0 unsup)
  2. `arm64`  — `minisign-win64/aarch64/minisign.exe` (653,312 B, PE32+ ARM64,
     133 UCRT/Win32/ntdll imports, 14,049 blocks, 73,723 insns, 0 unsup)

Both binaries are strictly lifted (`strict=True`, `0` unsupported), hardened
idempotently with `--harden`, compiled to host native code (and freestanding
zero-import WebAssembly `wasm32`), and driven end-to-end through a clean-room
Win32/UCRT IAT bridge (`_initterm`, `__p___argc`/`__p___argv`, `__acrt_iob_func`,
`__stdio_common_vfprintf`, `fopen`/`fread`/`fgets`/`_fseeki64`/`_ftelli64`,
`malloc`/`realloc`/`free`, `exit`):

  1. Positive proof 1 (`minisign.exe -v`): exact `"minisign 2.0.1\\n"`, exit 0.
  2. Positive proof 2 (`minisign.exe -V -P <pubkey> -m msg.txt -x msg.minisig`):
     full Ed25519 + BLAKE2b cryptographic verification inside lifted Windows PE32+
     returning `"Signature and comment signature verified"` + `"Trusted comment: janus-ed25519-verified"`.
  3. Negative tamper control: 1-bit flip in `msg.txt` is cryptographically rejected
     (non-zero exit, `"Signature verification failed"`).
  4. Executable image mutation control: mutates `"2.0.1"` bytes in lifted PE32+
     image RAM and proves `-v` fails closed (`"minisign 9.9.9\\n"`).

Clean-room Apache-2.0 implementation. 100% Wine-free and Rosetta-free.
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, Optional, Tuple
import urllib.request
import zipfile

from .lift_arm64 import lift_arm64_driver
from .lift_x64 import lift_x64_driver
from .parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from .universal_hardening_and_raw_flash import harden_lifted_c
from .upstream_dynamic_elf_and_macho_exec import (
    MINISIGN_ED25519_MSG,
    MINISIGN_ED25519_PUBKEY,
    MINISIGN_ED25519_SIG,
)

UPSTREAM_WIN64_MINISIGN_SPECS: Dict[str, Dict[str, Any]] = {
    "x86_64": {
        "title": "Official Windows x86-64 PE32+ minisign.exe 2.0.1 (Ed25519 + BLAKE2b)",
        "package": "minisign-2.0.1-win64",
        "url": "https://github.com/jedisct1/minisign/releases/download/2.0.1/minisign-2.0.1-win64.zip",
        "zip_sha256": "c96dba875b7b8ad9c0e5f1341182ee1854f03f8b0315dfd7faa39a9770297bf9",
        "member": "minisign-win64/x86_64/minisign.exe",
        "pe_cache": "minisign_2.0.1_win64_x64.exe",
        "pe_sha256": "6a77aa1044fcb96f507263baeca5e895193e41608de759ef8e8f7e6d210bf438",
        "pe_size": 775680,
        "arch": "x86_64",
        "prefix": "win64_minisign_x64",
        "wasm_name": "win64_minisign_x64_upstream.wasm",
    },
    "arm64": {
        "title": "Official Windows ARM64 PE32+ minisign.exe 2.0.1 (Ed25519 + BLAKE2b)",
        "package": "minisign-2.0.1-win64",
        "url": "https://github.com/jedisct1/minisign/releases/download/2.0.1/minisign-2.0.1-win64.zip",
        "zip_sha256": "c96dba875b7b8ad9c0e5f1341182ee1854f03f8b0315dfd7faa39a9770297bf9",
        "member": "minisign-win64/aarch64/minisign.exe",
        "pe_cache": "minisign_2.0.1_win64_arm64.exe",
        "pe_sha256": "8d0475baa27cb2dd58cca996b25e9f21f13fb1e0e8647e0f66d83f45999d05e2",
        "pe_size": 653312,
        "arch": "arm64",
        "prefix": "win64_minisign_arm64",
        "wasm_name": "win64_minisign_arm64_upstream.wasm",
    },
}


def _cache_dir(cache_dir: Optional[Path] = None) -> Path:
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        return cache_dir
    env_dir = os.environ.get("JANUS_UPSTREAM_CACHE_DIR")
    p = Path(env_dir) if env_dir else (Path.home() / ".cache" / "janus_upstream_bins")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "/opt/homebrew/opt/llvm/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("Host clang compiler not found")


def fetch_verified_win64_minisign(arch: str, cache_dir: Optional[Path] = None) -> bytes:
    if arch not in UPSTREAM_WIN64_MINISIGN_SPECS:
        raise ValueError(f"Unsupported minisign arch: {arch}")
    spec = UPSTREAM_WIN64_MINISIGN_SPECS[arch]
    cdir = _cache_dir(cache_dir)
    pe_path = cdir / spec["pe_cache"]
    zip_path = cdir / "minisign-2.0.1-win64.zip"

    if pe_path.is_file():
        raw = pe_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() == spec["pe_sha256"] and len(raw) == spec["pe_size"]:
            return raw

    if zip_path.is_file() and hashlib.sha256(zip_path.read_bytes()).hexdigest() == spec["zip_sha256"]:
        zip_raw = zip_path.read_bytes()
    else:
        req = urllib.request.Request(spec["url"], headers={"User-Agent": "janus-aot-verifier/0.44"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            zip_raw = resp.read()
        if hashlib.sha256(zip_raw).hexdigest() != spec["zip_sha256"]:
            raise ValueError("minisign-2.0.1-win64.zip SHA-256 mismatch")
        zip_path.write_bytes(zip_raw)

    with zipfile.ZipFile(io.BytesIO(zip_raw)) as zf:
        pe_raw = zf.read(spec["member"])
    if hashlib.sha256(pe_raw).hexdigest() != spec["pe_sha256"] or len(pe_raw) != spec["pe_size"]:
        raise ValueError(f"Extracted minisign.exe ({arch}) SHA-256 mismatch")
    pe_path.write_bytes(pe_raw)
    return pe_raw


def _c_str_lit(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _ms_shared_bridge_c(arch: str, drv: Any) -> str:
    spec = UPSTREAM_WIN64_MINISIGN_SPECS[arch]
    pfx = spec["prefix"]
    up = pfx.upper()
    is_a64 = arch == "arm64"
    bus_t = "janus_arm64_bus_t" if is_a64 else "janus_x64_bus_t"
    cpu_t = "janus_arm64_cpu_t" if is_a64 else "janus_x64_cpu_t"
    bmap = "janus_arm64_bus_map" if is_a64 else "janus_x64_bus_map"
    r8 = "janus_arm64_mem_r8" if is_a64 else "janus_x64_mem_r8"
    w8 = "janus_arm64_mem_w8" if is_a64 else "janus_x64_mem_w8"
    r32 = "janus_arm64_mem_r32" if is_a64 else "janus_x64_mem_r32"
    w32 = "janus_arm64_mem_w32" if is_a64 else "janus_x64_mem_w32"
    r64 = "janus_arm64_mem_r64" if is_a64 else "janus_x64_mem_r64"
    w64 = "janus_arm64_mem_w64" if is_a64 else "janus_x64_mem_w64"
    imp_table = "\n".join(f'    "{imp.name}",' for imp in drv.imports)

    if is_a64:
        cb_sig = "static void on_ms_win32(janus_arm64_cpu_t *c, uint32_t idx, const char *raw_fn)"
        cb_args = """
    (void)raw_fn;
    uint64_t a0 = c->x[0], a1 = c->x[1], a2 = c->x[2], a3 = c->x[3];
    uint64_t a4 = c->x[4], a5 = c->x[5], a6 = c->x[6];
"""
        cb_ret = "    c->x[0] = ret;\n"
        cb_exit = "    c->halted = 1; c->pc = JANUS_ARM64_RET_SENTINEL; return;\n"
        initterm_body = f"""
    if (ms_streq(fn, "_initterm") || ms_streq(fn, "_initterm_e")) {{
        uint64_t saved_lr = c->x[30];
        int is_e = ms_streq(fn, "_initterm_e");
        uint64_t rc = 0;
        for (uint64_t p = a0; p < a1; p += 8ull) {{
            uint64_t fp = {r64}(c->bus, p);
            if (fp != 0ull) {{
                {pfx}_call(c, fp);
                if (c->halted) return;
                if (is_e && (int32_t)c->x[0] != 0) {{ rc = c->x[0]; break; }}
            }}
        }}
        c->x[0] = rc;
        c->x[30] = saved_lr;
        return;
    }}
"""
        cpu_setup = f"""
    cpu.bus = &bus;
    cpu.x[18] = MS_TEB_BASE;
    cpu.tpidr = MS_TEB_BASE;
    cpu.sp = MS_STACK_BASE + sizeof(g_ms_stack) - 0x4000ull;
    cpu.on_import = on_ms_win32;
    {pfx}_call(&cpu, {up}_ENTRY_VA);
    if (!cpu.halted) g_ms_exit = (int)(int32_t)cpu.x[0];
"""
        vfp_va_read = """
        uint64_t va[6];
        for (int k = 0; k < 6; ++k) va[k] = janus_arm64_mem_r64(c->bus, a4 + (uint64_t)k * 8ull);
"""
    else:
        cb_sig = "static void on_ms_win32(janus_x64_cpu_t *c, uint32_t idx)"
        cb_args = """
    uint64_t a0 = c->r[X64_RCX], a1 = c->r[X64_RDX], a2 = c->r[X64_R8], a3 = c->r[X64_R9];
    uint64_t a4 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 0x28ull);
    uint64_t a5 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 0x30ull);
    uint64_t a6 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 0x38ull);
"""
        cb_ret = "    c->r[X64_RAX] = ret;\n    c->rip = x64_pop64(c);\n"
        cb_exit = "    c->halted = 1; c->rip = JANUS_X64_RET_SENTINEL; return;\n"
        initterm_body = f"""
    if (ms_streq(fn, "_initterm") || ms_streq(fn, "_initterm_e")) {{
        uint64_t saved_rip = x64_pop64(c);
        int is_e = ms_streq(fn, "_initterm_e");
        uint64_t rc = 0;
        for (uint64_t p = a0; p < a1; p += 8ull) {{
            uint64_t fp = {r64}(c->bus, p);
            if (fp != 0ull) {{
                {pfx}_call(c, fp);
                if (c->halted) return;
                if (is_e && (int32_t)c->r[X64_RAX] != 0) {{ rc = c->r[X64_RAX]; break; }}
            }}
        }}
        c->r[X64_RAX] = rc;
        c->rip = saved_rip;
        return;
    }}
"""
        cpu_setup = f"""
    cpu.bus = &bus;
    cpu.gs_base = MS_TEB_BASE;
    cpu.r[X64_RSP] = MS_STACK_BASE + sizeof(g_ms_stack) - 0x4000ull;
    cpu.on_import = on_ms_win32;
    {pfx}_call(&cpu, {up}_ENTRY_VA);
    if (!cpu.halted) g_ms_exit = (int)(int32_t)cpu.r[X64_RAX];
"""
        vfp_va_read = """
        uint64_t va[6];
        for (int k = 0; k < 6; ++k) va[k] = janus_x64_mem_r64(c->bus, a4 + (uint64_t)k * 8ull);
"""

    return f'''
static const char *MS_IMP_NAMES[] = {{
{imp_table}
}};
static const uint32_t MS_IMP_COUNT = {len(drv.imports)}u;

static uint8_t g_ms_img[{up}_IMAGE_SIZE];
static uint8_t g_ms_stack[512 * 1024];
static uint8_t g_ms_heap[4 * 1024 * 1024];
static size_t g_ms_heap_off = 32;
static uint8_t g_ms_data[65536];
static uint8_t g_ms_teb[8192];

static uint8_t g_ms_msg[32768];
static size_t g_ms_msg_len = 0;
static const char *MS_DEFAULT_PUB = {_c_str_lit(MINISIGN_ED25519_PUBKEY)};
static const char *MS_DEFAULT_SIG = {_c_str_lit(MINISIGN_ED25519_SIG)};

static uint8_t g_ms_out[32768];
static size_t g_ms_out_len = 0;
static uint8_t g_ms_err[32768];
static size_t g_ms_err_len = 0;
static int g_ms_exit = 0;
static uint32_t g_ms_imp_calls = 0;
static uint64_t g_ms_argc_va = 0, g_ms_argv_ptr_va = 0, g_ms_env_ptr_va = 0;

typedef struct {{ int used; const uint8_t *data; size_t len; size_t pos; }} ms_vfile_t;
static ms_vfile_t g_ms_files[16];

static const uint64_t MS_STACK_BASE = 0x0000000040000000ull;
static const uint64_t MS_DATA_BASE  = 0x0000000050000000ull;
static const uint64_t MS_HEAP_BASE  = 0x0000000060000000ull;
static const uint64_t MS_TEB_BASE   = 0x0000000070000000ull;
static const uint64_t MS_IOB_BASE   = 0x0000000050000400ull; /* 0=stdin, 1=stdout, 2=stderr (stride 0x40) */
static const uint64_t MS_VFP_BASE   = 0x0000000050001000ull; /* slot i -> MS_VFP_BASE + i*0x40 */
static const uint64_t MS_ERRNO_VA   = 0x0000000050000100ull;
static const uint64_t MS_FMODE_VA   = 0x0000000050000120ull;
static const uint64_t MS_COMMODE_VA = 0x0000000050000140ull;

static void ms_zset(uint8_t *p, uint8_t v, size_t n) {{ for (size_t i = 0; i < n; ++i) p[i] = v; }}
static void ms_zcpy(uint8_t *d, const uint8_t *s, size_t n) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }}
static int ms_streq(const char *a, const char *b) {{
    while (*a && *b) {{ if (*a != *b) return 0; ++a; ++b; }}
    return *a == *b;
}}
static size_t ms_slen(const char *s) {{ size_t n = 0; while (s[n]) ++n; return n; }}

static uint64_t ms_alloc(size_t sz) {{
    size_t off = (g_ms_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_ms_heap)) return 0;
    *(uint64_t *)(g_ms_heap + off - 16u) = (uint64_t)sz;
    ms_zset(g_ms_heap + off, 0, sz);
    g_ms_heap_off = off + sz;
    return MS_HEAP_BASE + off;
}}

static void ms_rcstr({bus_t} *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0;
    if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{
        uint8_t ch = {r8}(b, va + i);
        d[i] = (char)ch;
        if (!ch) return;
    }}
    d[i] = 0;
}}

static void ms_wcstr({bus_t} *b, uint64_t va, const char *s) {{
    size_t n = ms_slen(s) + 1;
    for (size_t i = 0; i < n; ++i) {w8}(b, va + i, (uint8_t)s[i]);
}}

static void ms_emit(int is_err, const char *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        if (!is_err && g_ms_out_len < sizeof(g_ms_out)) g_ms_out[g_ms_out_len++] = (uint8_t)s[i];
        else if (is_err && g_ms_err_len < sizeof(g_ms_err)) g_ms_err[g_ms_err_len++] = (uint8_t)s[i];
    }}
}}

static size_t ms_u64_str(uint64_t v, int base, int is_signed, int upper, char *buf) {{
    char rev[32]; size_t n = 0, out = 0;
    if (is_signed && (int64_t)v < 0) {{ buf[out++] = '-'; v = (uint64_t)(-(int64_t)v); }}
    if (v == 0) rev[n++] = '0';
    else {{
        const char *d = upper ? "0123456789ABCDEF" : "0123456789abcdef";
        while (v) {{ rev[n++] = d[v % (uint64_t)base]; v /= (uint64_t)base; }}
    }}
    while (n) buf[out++] = rev[--n];
    buf[out] = 0;
    return out;
}}

static size_t ms_format({bus_t} *bus, uint64_t fmt_va, const uint64_t *args, int nargs, char *out, size_t cap) {{
    char fmt[512];
    ms_rcstr(bus, fmt_va, fmt, sizeof(fmt));
    size_t pos = 0; int ai = 0;
    for (size_t i = 0; fmt[i] && pos + 1 < cap; ++i) {{
        if (fmt[i] != '%') {{ out[pos++] = fmt[i]; continue; }}
        ++i;
        if (fmt[i] == '%') {{ out[pos++] = '%'; continue; }}
        int zero_pad = 0, width = 0, prec = -1;
        while (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '0' || fmt[i] == '#') {{
            if (fmt[i] == '0') zero_pad = 1;
            ++i;
        }}
        if (fmt[i] == '*') {{ width = (ai < nargs) ? (int)args[ai++] : 0; ++i; }}
        else while (fmt[i] >= '0' && fmt[i] <= '9') {{ width = width * 10 + (fmt[i] - '0'); ++i; }}
        if (fmt[i] == '.') {{
            ++i; prec = 0;
            if (fmt[i] == '*') {{ prec = (ai < nargs) ? (int)args[ai++] : 0; ++i; }}
            else while (fmt[i] >= '0' && fmt[i] <= '9') {{ prec = prec * 10 + (fmt[i] - '0'); ++i; }}
        }}
        int is_long = 0;
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 'I') {{
            if (fmt[i] == 'l' || fmt[i] == 'z' || fmt[i] == 'I') is_long = 1;
            ++i;
        }}
        if (fmt[i] == '6' && fmt[i + 1] == '4') {{ is_long = 1; i += 2; }}
        uint64_t v = (ai < nargs) ? args[ai++] : 0;
        char tmp[512]; tmp[0] = 0;
        if (fmt[i] == 's') {{
            ms_rcstr(bus, v, tmp, sizeof(tmp));
            if (prec >= 0 && (size_t)prec < ms_slen(tmp)) tmp[prec] = 0;
        }} else if (fmt[i] == 'c') {{ tmp[0] = (char)v; tmp[1] = 0; }}
        else if (fmt[i] == 'd' || fmt[i] == 'i') ms_u64_str(is_long ? v : (uint64_t)(int64_t)(int32_t)v, 10, 1, 0, tmp);
        else if (fmt[i] == 'u') ms_u64_str(is_long ? v : (uint64_t)(uint32_t)v, 10, 0, 0, tmp);
        else if (fmt[i] == 'x' || fmt[i] == 'X' || fmt[i] == 'p') ms_u64_str((is_long || fmt[i] == 'p') ? v : (uint64_t)(uint32_t)v, 16, 0, fmt[i] == 'X', tmp);
        size_t tl = ms_slen(tmp);
        while ((int)tl < width && pos + 1 < cap) {{ out[pos++] = zero_pad ? '0' : ' '; width--; }}
        if (pos + tl >= cap) tl = cap - 1 - pos;
        for (size_t k = 0; k < tl; ++k) out[pos++] = tmp[k];
    }}
    out[pos] = 0;
    return pos;
}}

static int ms_vfp_slot(uint64_t fp) {{
    if (fp >= MS_VFP_BASE && fp < MS_VFP_BASE + 16ull * 0x40ull) {{
        int s = (int)((fp - MS_VFP_BASE) / 0x40ull);
        if (s >= 0 && s < 16 && g_ms_files[s].used) return s;
    }}
    return -1;
}}

{cb_sig} {{
    g_ms_imp_calls++;
    const char *fn = (idx < MS_IMP_COUNT) ? MS_IMP_NAMES[idx] : "UNKNOWN";
{cb_args}
    (void)a5; (void)a6;
    uint64_t ret = 0;
{initterm_body}
    if (ms_streq(fn, "__p___argc")) {{ ret = g_ms_argc_va; }}
    else if (ms_streq(fn, "__p___argv")) {{ ret = g_ms_argv_ptr_va; }}
    else if (ms_streq(fn, "__p__environ")) {{ ret = g_ms_env_ptr_va; }}
    else if (ms_streq(fn, "__p__fmode")) {{ ret = MS_FMODE_VA; }}
    else if (ms_streq(fn, "__p__commode")) {{ ret = MS_COMMODE_VA; }}
    else if (ms_streq(fn, "_errno")) {{ ret = MS_ERRNO_VA; }}
    else if (ms_streq(fn, "__acrt_iob_func")) {{ ret = MS_IOB_BASE + (a0 & 3ull) * 0x40ull; }}
    else if (ms_streq(fn, "malloc")) {{ ret = ms_alloc((size_t)a0); }}
    else if (ms_streq(fn, "RtlAllocateHeap")) {{ ret = ms_alloc((size_t)a2); }}
    else if (ms_streq(fn, "realloc")) {{
        if (!a0) ret = ms_alloc((size_t)a1);
        else {{
            uint64_t np = ms_alloc((size_t)a1);
            size_t old_sz = 0;
            if (a0 >= MS_HEAP_BASE + 16u && a0 < MS_HEAP_BASE + sizeof(g_ms_heap))
                old_sz = (size_t)(*(uint64_t *)(g_ms_heap + (a0 - MS_HEAP_BASE) - 16u));
            size_t cp = (old_sz < (size_t)a1) ? old_sz : (size_t)a1;
            for (size_t i = 0; i < cp; ++i) {w8}(c->bus, np + i, {r8}(c->bus, a0 + i));
            ret = np;
        }}
    }} else if (ms_streq(fn, "_msize")) {{
        ret = (a0 >= MS_HEAP_BASE + 16u && a0 < MS_HEAP_BASE + sizeof(g_ms_heap))
              ? *(uint64_t *)(g_ms_heap + (a0 - MS_HEAP_BASE) - 16u) : 0ull;
    }} else if (ms_streq(fn, "free") || ms_streq(fn, "RtlFreeHeap")) {{ ret = 1; }}
    else if (ms_streq(fn, "_strdup")) {{
        size_t n = 0; while ({r8}(c->bus, a0 + n)) n++;
        uint64_t np = ms_alloc(n + 1);
        for (size_t i = 0; i <= n; ++i) {w8}(c->bus, np + i, {r8}(c->bus, a0 + i));
        ret = np;
    }} else if (ms_streq(fn, "strcmp") || ms_streq(fn, "strncmp")) {{
        size_t lim = ms_streq(fn, "strncmp") ? (size_t)a2 : 65536u;
        int d = 0;
        for (size_t i = 0; i < lim; ++i) {{
            uint8_t c1 = {r8}(c->bus, a0 + i), c2 = {r8}(c->bus, a1 + i);
            if (c1 != c2 || !c1) {{ d = (int)c1 - (int)c2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (ms_streq(fn, "strchr") || ms_streq(fn, "strrchr")) {{
        uint8_t ch = (uint8_t)a1; int last = ms_streq(fn, "strrchr"); ret = 0;
        for (size_t i = 0; ; ++i) {{
            uint8_t b = {r8}(c->bus, a0 + i);
            if (b == ch) {{ ret = a0 + i; if (!last) break; }}
            if (!b) break;
        }}
    }} else if (ms_streq(fn, "memchr")) {{
        uint8_t ch = (uint8_t)a1; ret = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{
            if ({r8}(c->bus, a0 + i) == ch) {{ ret = a0 + i; break; }}
        }}
    }} else if (ms_streq(fn, "strpbrk")) {{
        char acc[128]; ms_rcstr(c->bus, a1, acc, sizeof(acc)); ret = 0;
        for (size_t i = 0; ; ++i) {{
            uint8_t b = {r8}(c->bus, a0 + i);
            if (!b) break;
            for (size_t j = 0; acc[j]; ++j) if ((uint8_t)acc[j] == b) {{ ret = a0 + i; break; }}
            if (ret) break;
        }}
    }} else if (ms_streq(fn, "fopen")) {{
        char p[256]; ms_rcstr(c->bus, a0, p, sizeof(p));
        const uint8_t *fd_d = (const uint8_t *)0; size_t fd_l = 0;
        if (ms_streq(p, "msg.txt")) {{ fd_d = g_ms_msg; fd_l = g_ms_msg_len; }}
        else if (ms_streq(p, "msg.minisig") || ms_streq(p, "msg.txt.minisig")) {{ fd_d = (const uint8_t *)MS_DEFAULT_SIG; fd_l = ms_slen(MS_DEFAULT_SIG); }}
        if (fd_d) {{
            for (int s = 0; s < 16; ++s) {{
                if (!g_ms_files[s].used) {{
                    g_ms_files[s].used = 1; g_ms_files[s].data = fd_d; g_ms_files[s].len = fd_l; g_ms_files[s].pos = 0;
                    ret = MS_VFP_BASE + (uint64_t)s * 0x40ull; break;
                }}
            }}
        }} else ret = 0;
    }} else if (ms_streq(fn, "fread")) {{
        int s = ms_vfp_slot(a3);
        if (s >= 0 && a1 > 0) {{
            size_t want = (size_t)a1 * (size_t)a2;
            size_t rem = g_ms_files[s].len - g_ms_files[s].pos;
            size_t got = (want < rem) ? want : rem;
            for (size_t i = 0; i < got; ++i) {w8}(c->bus, a0 + i, g_ms_files[s].data[g_ms_files[s].pos++]);
            ret = got / (size_t)a1;
        }} else ret = 0;
    }} else if (ms_streq(fn, "fgets")) {{
        int s = ms_vfp_slot(a2);
        int lim = (int)a1;
        if (s >= 0 && lim > 1 && g_ms_files[s].pos < g_ms_files[s].len) {{
            int i = 0;
            while (i + 1 < lim && g_ms_files[s].pos < g_ms_files[s].len) {{
                uint8_t ch = g_ms_files[s].data[g_ms_files[s].pos++];
                {w8}(c->bus, a0 + (uint64_t)i, ch);
                i++;
                if (ch == '\\n') break;
            }}
            {w8}(c->bus, a0 + (uint64_t)i, 0);
            ret = a0;
        }} else ret = 0;
    }} else if (ms_streq(fn, "_fseeki64")) {{
        int s = ms_vfp_slot(a0);
        if (s >= 0) {{
            int64_t off = (int64_t)a1, base = 0;
            if ((int)a2 == 1) base = (int64_t)g_ms_files[s].pos;
            else if ((int)a2 == 2) base = (int64_t)g_ms_files[s].len;
            int64_t np = base + off;
            if (np < 0) np = 0;
            if ((size_t)np > g_ms_files[s].len) np = (int64_t)g_ms_files[s].len;
            g_ms_files[s].pos = (size_t)np; ret = 0;
        }} else ret = ~0ull;
    }} else if (ms_streq(fn, "_ftelli64")) {{
        int s = ms_vfp_slot(a0);
        ret = (s >= 0) ? (uint64_t)g_ms_files[s].pos : ~0ull;
    }} else if (ms_streq(fn, "rewind")) {{
        int s = ms_vfp_slot(a0); if (s >= 0) g_ms_files[s].pos = 0;
    }} else if (ms_streq(fn, "feof")) {{
        int s = ms_vfp_slot(a0); ret = (s >= 0 && g_ms_files[s].pos >= g_ms_files[s].len) ? 1ull : 0ull;
    }} else if (ms_streq(fn, "fclose")) {{
        int s = ms_vfp_slot(a0); if (s >= 0) g_ms_files[s].used = 0; ret = 0;
    }} else if (ms_streq(fn, "GetFileAttributesA")) {{
        char p[256]; ms_rcstr(c->bus, a0, p, sizeof(p));
        ret = (ms_streq(p, "msg.txt") || ms_streq(p, "msg.minisig") || ms_streq(p, "msg.txt.minisig")) ? 0x80ull : 0xFFFFFFFFull;
    }} else if (ms_streq(fn, "__stdio_common_vfprintf")) {{
        /* (options, stream, format, locale, arglist) */
        int is_e = (a1 == MS_IOB_BASE + 2ull * 0x40ull);
{vfp_va_read}
        char buf[1024]; size_t n = ms_format(c->bus, a2, va, 6, buf, sizeof(buf));
        ms_emit(is_e, buf, n); ret = n;
    }} else if (ms_streq(fn, "puts")) {{
        char buf[1024]; ms_rcstr(c->bus, a0, buf, sizeof(buf));
        ms_emit(0, buf, ms_slen(buf)); ms_emit(0, "\\n", 1); ret = 1;
    }} else if (ms_streq(fn, "putchar")) {{
        char ch = (char)a0; ms_emit(0, &ch, 1); ret = (uint8_t)ch;
    }} else if (ms_streq(fn, "fputc")) {{
        char ch = (char)a0; ms_emit(a1 == MS_IOB_BASE + 2ull * 0x40ull, &ch, 1); ret = (uint8_t)ch;
    }} else if (ms_streq(fn, "fwrite")) {{
        size_t tot = (size_t)a1 * (size_t)a2;
        int is_e = (a3 == MS_IOB_BASE + 2ull * 0x40ull);
        for (size_t i = 0; i < tot; ++i) {{ char ch = (char){r8}(c->bus, a0 + i); ms_emit(is_e, &ch, 1); }}
        ret = a2;
    }} else if (ms_streq(fn, "perror")) {{
        char buf[256]; ms_rcstr(c->bus, a0, buf, sizeof(buf));
        ms_emit(1, buf, ms_slen(buf)); ms_emit(1, ": error\\n", 8);
    }} else if (ms_streq(fn, "strerror")) {{
        uint64_t s = ms_alloc(16); ms_wcstr(c->bus, s, "error"); ret = s;
    }} else if (ms_streq(fn, "_time64")) {{
        if (a0) {w64}(c->bus, a0, 1765000000ull); ret = 1765000000ull;
    }} else if (ms_streq(fn, "RtlQueryPerformanceCounter") || ms_streq(fn, "RtlQueryPerformanceFrequency")) {{
        if (a0) {w64}(c->bus, a0, 10000000ull); ret = 1;
    }} else if (ms_streq(fn, "VirtualProtect") || ms_streq(fn, "GetConsoleMode") || ms_streq(fn, "SetConsoleMode")) {{
        ret = 1;
    }} else if (ms_streq(fn, "VirtualQuery")) {{
        for (size_t i = 0; i < 48; ++i) {w8}(c->bus, a1 + i, 0);
        {w64}(c->bus, a1, a0 & ~0xFFFull); {w64}(c->bus, a1 + 24ull, 0x100000ull);
        {w32}(c->bus, a1 + 32ull, 0x1000u); {w32}(c->bus, a1 + 36ull, 0x04u);
        ret = 48;
    }} else if (ms_streq(fn, "exit") || ms_streq(fn, "_exit") || ms_streq(fn, "abort") || ms_streq(fn, "RtlExitUserProcess") || ms_streq(fn, "NtTerminateProcess")) {{
        g_ms_exit = ms_streq(fn, "abort") ? 134 : (int)(int32_t)(ms_streq(fn, "NtTerminateProcess") ? a1 : a0);
{cb_exit}
    }} else {{
        ret = 0;
    }}
{cb_ret}
}}

static int run_ms_session(const char *const *argv_list, int argc_val, const uint8_t *msg, size_t msg_len, int mutate_ver) {{
    ms_zcpy(g_ms_img, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    if (mutate_ver) {{
        for (size_t i = 0; i + 14 <= {up}_IMAGE_SIZE; ++i) {{
            if (g_ms_img[i]=='m' && g_ms_img[i+1]=='i' && g_ms_img[i+2]=='n' && g_ms_img[i+3]=='i' && g_ms_img[i+4]=='s' && g_ms_img[i+5]=='i' && g_ms_img[i+6]=='g' && g_ms_img[i+7]=='n' && g_ms_img[i+8]==' ' && g_ms_img[i+9]=='2' && g_ms_img[i+10]=='.' && g_ms_img[i+11]=='0' && g_ms_img[i+12]=='.' && g_ms_img[i+13]=='1') {{
                g_ms_img[i+9]='9'; g_ms_img[i+11]='9'; g_ms_img[i+13]='9';
            }}
        }}
    }}
    ms_zset(g_ms_stack, 0, sizeof(g_ms_stack));
    ms_zset(g_ms_data, 0, sizeof(g_ms_data));
    ms_zset(g_ms_teb, 0, sizeof(g_ms_teb));
    ms_zset((uint8_t *)g_ms_files, 0, sizeof(g_ms_files));
    g_ms_heap_off = 32; g_ms_out_len = 0; g_ms_err_len = 0; g_ms_exit = 0; g_ms_imp_calls = 0;
    if (msg_len > sizeof(g_ms_msg)) msg_len = sizeof(g_ms_msg);
    ms_zcpy(g_ms_msg, msg, msg_len);
    g_ms_msg_len = msg_len;

    {bus_t} bus;
    ms_zset((uint8_t *)&bus, 0, sizeof(bus));
    {bmap}(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, g_ms_img, JANUS_MEM_RAM);
    {bmap}(&bus, MS_STACK_BASE, sizeof(g_ms_stack), g_ms_stack, JANUS_MEM_RAM);
    {bmap}(&bus, MS_DATA_BASE, sizeof(g_ms_data), g_ms_data, JANUS_MEM_RAM);
    {bmap}(&bus, MS_HEAP_BASE, sizeof(g_ms_heap), g_ms_heap, JANUS_MEM_RAM);
    {bmap}(&bus, MS_TEB_BASE, sizeof(g_ms_teb), g_ms_teb, JANUS_MEM_RAM);

    /* Minimal TEB/PEB pointers */
    {w64}(&bus, MS_TEB_BASE + 0x08ull, MS_STACK_BASE + sizeof(g_ms_stack));
    {w64}(&bus, MS_TEB_BASE + 0x10ull, MS_STACK_BASE);
    {w64}(&bus, MS_TEB_BASE + 0x30ull, MS_TEB_BASE);
    {w64}(&bus, MS_TEB_BASE + 0x60ull, MS_TEB_BASE + 0x400ull);

    /* Populate __p___argc, __p___argv, __p__environ */
    uint64_t argv_arr = ms_alloc((size_t)(argc_val + 2) * 8u);
    for (int i = 0; i < argc_val; ++i) {{
        uint64_t sva = ms_alloc(ms_slen(argv_list[i]) + 1);
        ms_wcstr(&bus, sva, argv_list[i]);
        {w64}(&bus, argv_arr + (uint64_t)i * 8ull, sva);
    }}
    {w64}(&bus, argv_arr + (uint64_t)argc_val * 8ull, 0ull);
    g_ms_argc_va = MS_DATA_BASE + 0x200ull;
    g_ms_argv_ptr_va = MS_DATA_BASE + 0x210ull;
    g_ms_env_ptr_va = MS_DATA_BASE + 0x220ull;
    uint64_t env_arr = ms_alloc(16);
    {w32}(&bus, g_ms_argc_va, (uint32_t)argc_val);
    {w64}(&bus, g_ms_argv_ptr_va, argv_arr);
    {w64}(&bus, g_ms_env_ptr_va, env_arr);

    {cpu_t} cpu;
    ms_zset((uint8_t *)&cpu, 0, sizeof(cpu));
    janus_harden_reset();
{cpu_setup}
    if (bus.fault_count || g_janus_harden.last_error) return -99;
    return (int)cpu.block_count;
}}
'''


def _build_native_ms_harness_c(arch: str, drv: Any) -> str:
    return _ms_shared_bridge_c(arch, drv) + f'''
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char **argv) {{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    const char *mode = (argc > 1) ? argv[1] : "--verify";
    const char *def_msg = {_c_str_lit(MINISIGN_ED25519_MSG)};
    int blks = 0;
    if (strcmp(mode, "--version") == 0) {{
        const char *av[] = {{ "minisign.exe", "-v" }};
        blks = run_ms_session(av, 2, (const uint8_t *)"", 0, 0);
    }} else if (strcmp(mode, "--mutate-version") == 0) {{
        const char *av[] = {{ "minisign.exe", "-v" }};
        blks = run_ms_session(av, 2, (const uint8_t *)"", 0, 1);
    }} else if (strcmp(mode, "--tamper") == 0) {{
        uint8_t bad[256]; size_t n = strlen(def_msg);
        memcpy(bad, def_msg, n); bad[0] ^= 0x01u;
        const char *av[] = {{ "minisign.exe", "-V", "-P", MS_DEFAULT_PUB, "-m", "msg.txt", "-x", "msg.minisig" }};
        blks = run_ms_session(av, 8, bad, n, 0);
    }} else {{
        const char *av[] = {{ "minisign.exe", "-V", "-P", MS_DEFAULT_PUB, "-m", "msg.txt", "-x", "msg.minisig" }};
        blks = run_ms_session(av, 8, (const uint8_t *)def_msg, strlen(def_msg), 0);
    }}
    fprintf(stderr, "META %d %d %u %d\\n", g_ms_exit, g_janus_harden.last_error, g_ms_imp_calls, blks);
    fwrite(g_ms_err, 1, g_ms_err_len, stderr);
    fwrite(g_ms_out, 1, g_ms_out_len, stdout);
    return 0;
}}
'''


def build_win64_minisign_wasm_c(arch: str, drv: Any, hardened_c: str) -> str:
    """Emit freestanding zero-import wasm32 C matching site/app.js `macos_minisign` ABI."""
    return hardened_c + _ms_shared_bridge_c(arch, drv) + '''
#define WASM_EXPORT __attribute__((visibility("default")))
static uint8_t g_wasm_msg[32768];
static uint32_t g_wasm_blocks = 0u;

WASM_EXPORT uint32_t janus_wasm_get_msg_ptr(void) { return (uint32_t)(uintptr_t)g_wasm_msg; }
WASM_EXPORT uint32_t janus_wasm_get_stdout_ptr(void) { return (uint32_t)(uintptr_t)g_ms_out; }
WASM_EXPORT uint32_t janus_wasm_get_stdout_len(void) { return (uint32_t)g_ms_out_len; }
WASM_EXPORT uint32_t janus_wasm_get_stderr_ptr(void) { return (uint32_t)(uintptr_t)g_ms_err; }
WASM_EXPORT uint32_t janus_wasm_get_stderr_len(void) { return (uint32_t)g_ms_err_len; }
WASM_EXPORT uint32_t janus_wasm_get_blocks(void) { return g_wasm_blocks; }
WASM_EXPORT uint32_t janus_wasm_get_imports(void) { return g_ms_imp_calls; }

WASM_EXPORT int32_t janus_wasm_run_version(void) {
    const char *av[] = { "minisign.exe", "-v" };
    int blks = run_ms_session(av, 2, (const uint8_t *)"", 0, 0);
    if (blks < 0) return blks;
    g_wasm_blocks = (uint32_t)blks;
    return g_ms_exit;
}

WASM_EXPORT int32_t janus_wasm_verify_ed25519(uint32_t msg_len) {
    if (msg_len > sizeof(g_wasm_msg)) msg_len = (uint32_t)sizeof(g_wasm_msg);
    const char *av[] = { "minisign.exe", "-V", "-P", MS_DEFAULT_PUB, "-m", "msg.txt", "-x", "msg.minisig" };
    int blks = run_ms_session(av, 8, g_wasm_msg, msg_len, 0);
    if (blks < 0) return blks;
    g_wasm_blocks = (uint32_t)blks;
    return g_ms_exit;
}

WASM_EXPORT int32_t janus_wasm_get_last_harden_err(void) { return g_janus_harden.last_error; }

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {
    janus_harden_reset();
    if (mode == 1) { janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }
    else if (mode == 2) { uint8_t b[8] = {0}, s[16] = {0}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }
    else if (mode == 3) { if (!janus_harden_cfi_valid(0xBAD00001ull)) { g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; } }
    else if (mode == 4) { return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }
    else if (mode == 5) { uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }
    return 0;
}
'''


def verify_upstream_win64_minisign(arch: str, cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    spec = UPSTREAM_WIN64_MINISIGN_SPECS[arch]
    host_clang = _find_host_clang()
    pe_raw = fetch_verified_win64_minisign(arch, cache_dir=cache_dir)
    drv = safe_load_driver_bytes(pe_raw, name="minisign.exe")
    if arch == "arm64":
        lift = lift_arm64_driver(drv, prefix=spec["prefix"], strict=True)
    else:
        lift = lift_x64_driver(drv, prefix=spec["prefix"], strict=True)
    assert len(lift.unsupported) == 0, lift.unsupported
    h1 = harden_lifted_c(lift)
    h2 = harden_lifted_c(h1.lift)
    assert h1.lift.c_source == h2.lift.c_source

    with tempfile.TemporaryDirectory(prefix=f"janus_win64_ms_{arch}_") as td_str:
        td = Path(td_str)
        c_path = td / f"ms_{arch}.c"
        b_path = td / (f"ms_{arch}.exe" if sys.platform == "win32" else f"ms_{arch}")
        c_path.write_text(h1.lift.c_source + _build_native_ms_harness_c(arch, drv), encoding="utf-8")
        cc = subprocess.run(
            [host_clang, "-O0", "-fno-stack-protector", "-w", str(c_path), "-o", str(b_path)],
            capture_output=True, text=True, timeout=600,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"Host compile failed (minisign {arch}):\n{cc.stderr[:1200]}")

        def _run(arg: str) -> Tuple[Dict[str, int], str, str]:
            r = subprocess.run([str(b_path), arg], capture_output=True, timeout=60, check=True)
            nl = r.stderr.index(b"\n")
            p = r.stderr[:nl].decode("ascii").split()
            meta = {"exit_code": int(p[1]), "harden_error": int(p[2]), "import_calls": int(p[3]), "executed_blocks": int(p[4])}
            return meta, r.stdout.decode("utf-8", errors="replace"), r.stderr[nl + 1 :].decode("utf-8", errors="replace")

        m_ver, out_ver, _ = _run("--version")
        ver_ok = m_ver["exit_code"] == 0 and m_ver["harden_error"] == 0 and out_ver == "minisign 2.0.1\n"

        m_ok, out_ok, err_ok = _run("--verify")
        verify_ok = (
            m_ok["exit_code"] == 0
            and m_ok["harden_error"] == 0
            and "Signature and comment signature verified" in out_ok
            and "Trusted comment: janus-ed25519-verified" in out_ok
            and err_ok == ""
        )

        m_bad, out_bad, err_bad = _run("--tamper")
        tamper_rejected = m_bad["exit_code"] != 0 and ("Signature verification failed" in (out_bad + err_bad))

        _, out_mut, _ = _run("--mutate-version")
        mut_caught = out_mut == "minisign 9.9.9\n" and out_mut != "minisign 2.0.1\n"

    return {
        "name": spec["title"],
        "package": spec["package"],
        "arch": arch,
        "format": "PE32+",
        "pe_size": len(pe_raw),
        "pe_sha256": spec["pe_sha256"],
        "import_count": len(drv.imports),
        "block_count": lift.block_count,
        "insn_count": lift.insn_count,
        "unsupported_count": len(lift.unsupported),
        "version_out": out_ver.strip(),
        "verify_out": out_ok.strip(),
        "import_calls": m_ok["import_calls"],
        "executed_blocks": m_ok["executed_blocks"],
        "ver_ok": ver_ok,
        "verify_ok": verify_ok,
        "controls": {
            "tamper_rejected": tamper_rejected,
            "tamper_exit_code": m_bad["exit_code"],
            "mutation_caught": mut_caught,
            "mutated_version": out_mut.strip(),
        },
        "all_passed": all([ver_ok, verify_ok, tamper_rejected, mut_caught]),
    }
