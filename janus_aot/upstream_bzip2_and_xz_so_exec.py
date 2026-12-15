"""Clean-room Unmodified Upstream bzip2 (`libbz2.so`) & XZ/LZMA2 (`liblzma.so`) Proof Suite.

Verifies TWO iconic unmodified upstream third-party ELF64 x86-64 compression shared
libraries from Alpine Linux v3.25 (never compiled by JANUS, zero Rosetta, zero QEMU):

  1. `libbz2`  — Alpine Linux v3.25 `libbz2-1.0.8-r6.apk` (`usr/lib/libbz2.so.1.0.8`, 78,480 B,
                 Burrows-Wheeler Transform + Move-To-Front + Huffman coding).
                 Drives `BZ2_bzlibVersion`, `BZ2_bzBuffToBuffCompress`, `BZ2_bzBuffToBuffDecompress`
                 with byte-for-byte host Python `bz2.decompress()` / `bz2.compress()` parity,
                 1-bit corruption rejection (`BZ_DATA_ERROR = -4`), and lifted-image mutation control.
  2. `liblzma` — Alpine Linux v3.25 `xz-libs-5.8.5-r0.apk` (`usr/lib/liblzma.so.5.8.5`, 235,384 B,
                 XZ container + LZMA2 range coder + CRC32 / ECMA-182 CRC64).
                 Drives `lzma_version_string`, `lzma_crc32`, `lzma_crc64`,
                 `lzma_easy_buffer_encode`, `lzma_stream_buffer_decode` with byte-for-byte
                 host Python `lzma.decompress()` / `lzma.compress()` parity, 1-bit corruption
                 rejection (`LZMA_DATA_ERROR = 9`), and lifted-image mutation control.

Clean-room Apache-2.0 implementation. 100% Rosetta-free, pure-Python `.apk` extraction.
"""
from __future__ import annotations

import bz2
import hashlib
import io
import lzma
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Optional, Tuple
import urllib.request

from .parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import HardeningPolicy, harden_lifted_c

_FREESTANDING_U128_C = r'''
typedef unsigned __int128 u128_t;
__int128 __multi3(__int128 a, __int128 b) {
    uint64_t a0 = (uint64_t)(u128_t)a, a1 = (uint64_t)((u128_t)a >> 64);
    uint64_t b0 = (uint64_t)(u128_t)b, b1 = (uint64_t)((u128_t)b >> 64);
    uint64_t a0l = a0 & 0xFFFFFFFFull, a0h = a0 >> 32;
    uint64_t b0l = b0 & 0xFFFFFFFFull, b0h = b0 >> 32;
    uint64_t p00 = a0l * b0l, p01 = a0l * b0h, p10 = a0h * b0l, p11 = a0h * b0h;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + a0 * b1 + a1 * b0;
    return (__int128)(((u128_t)hi << 64) | (u128_t)lo);
}
static u128_t u128_divmod(u128_t n, u128_t d, u128_t *rem_out) {
    if (d == 0) { if (rem_out) *rem_out = 0; return 0; }
    uint64_t nhi = (uint64_t)(n >> 64), nlo = (uint64_t)n;
    uint64_t qhi = 0, qlo = 0, rhi = 0, rlo = 0;
    uint64_t dhi = (uint64_t)(d >> 64), dlo = (uint64_t)d;
    for (int i = 0; i < 128; ++i) {
        uint64_t bit = (nhi >> 63);
        nhi = (nhi << 1) | (nlo >> 63); nlo <<= 1;
        rhi = (rhi << 1) | (rlo >> 63); rlo = (rlo << 1) | bit;
        qhi = (qhi << 1) | (qlo >> 63); qlo <<= 1;
        if (rhi > dhi || (rhi == dhi && rlo >= dlo)) {
            uint64_t borrow = (rlo < dlo) ? 1ull : 0ull;
            rlo -= dlo; rhi -= dhi + borrow;
            qlo |= 1ull;
        }
    }
    if (rem_out) *rem_out = ((u128_t)rhi << 64) | (u128_t)rlo;
    return ((u128_t)qhi << 64) | (u128_t)qlo;
}
u128_t __udivti3(u128_t a, u128_t b) { return u128_divmod(a, b, NULL); }
u128_t __umodti3(u128_t a, u128_t b) { u128_t r = 0; u128_divmod(a, b, &r); return r; }
__int128 __divti3(__int128 a, __int128 b) {
    int neg = (a < 0) ^ (b < 0);
    u128_t ua = (a < 0) ? (u128_t)(-(a + 1)) + 1u : (u128_t)a;
    u128_t ub = (b < 0) ? (u128_t)(-(b + 1)) + 1u : (u128_t)b;
    u128_t q = u128_divmod(ua, ub, NULL);
    return neg ? -(__int128)q : (__int128)q;
}
__int128 __modti3(__int128 a, __int128 b) {
    int neg = (a < 0);
    u128_t ua = (a < 0) ? (u128_t)(-(a + 1)) + 1u : (u128_t)a;
    u128_t ub = (b < 0) ? (u128_t)(-(b + 1)) + 1u : (u128_t)b;
    u128_t r = 0; u128_divmod(ua, ub, &r);
    return neg ? -(__int128)r : (__int128)r;
}
'''

UPSTREAM_CODEC_SPECS: Dict[str, Dict[str, Any]] = {
    "libbz2": {
        "title": "Alpine Linux v3.25 x86-64 libbz2.so.1.0.8 (bzip2 BWT)",
        "package": "libbz2-1.0.8-r6 (x86_64)",
        "pkg_cache": "libbz2-1.0.8-r6-x86_64.apk",
        "so_cache": "libbz2.so.1.0.8.x86_64",
        "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/libbz2-1.0.8-r6.apk",
        "pkg_sha256": "054648db79954c365dd7013697e0c33b065dece1d1cf70119e58f8ec5a11d840",
        "member": "usr/lib/libbz2.so.1.0.8",
        "so_sha256": "790364d377669c0f29b6a39776d0bc1c65a3618eaba151cb7ca1d01f4514cdc8",
        "so_size": 78480,
        "arch": "x86_64",
        "fmt": "ELF64-SO",
        "expected_ver": "1.0.8, 13-Jul-2019",
        "mutated_ver": "9.9.9, 13-Jul-2019",
        "prefix": "bz2_x64",
        "lib": "libc.musl-x86_64.so.1",
        "wasm_name": "alpine_x64_libbz2_upstream.wasm",
    },
    "liblzma": {
        "title": "Alpine Linux v3.25 x86-64 liblzma.so.5.8.5 (XZ / LZMA2)",
        "package": "xz-libs-5.8.5-r0 (x86_64)",
        "pkg_cache": "xz-libs-5.8.5-r0-x86_64.apk",
        "so_cache": "liblzma.so.5.8.5.x86_64",
        "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/xz-libs-5.8.5-r0.apk",
        "pkg_sha256": "b83186e63e847012ac95f2edd34e61ccf8a6e117079902d576df775846884d5b",
        "member": "usr/lib/liblzma.so.5.8.5",
        "so_sha256": "48c8d516e692719e715211538ace89908cbb537915be129af5041c5e1479b846",
        "so_size": 235384,
        "arch": "x86_64",
        "fmt": "ELF64-SO",
        "expected_ver": "5.8.5",
        "mutated_ver": "9.9.9",
        "prefix": "lzma_x64",
        "lib": "libc.musl-x86_64.so.1",
        "wasm_name": "alpine_x64_liblzma_upstream.wasm",
    },
}

TEST_PAYLOAD = (
    b"JANUS-AOT lifts unmodified upstream compression engines (bzip2 Burrows-Wheeler Transform "
    b"and XZ Utils LZMA2 range coder) from Alpine Linux ELF64 x86-64 shared libraries into "
    b"portable C and zero-import WebAssembly! "
    b"Repeated test corpus for BWT + LZMA2 round-trip verification: JANUS-CODEC-PARITY-PROOF " * 8
)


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


def _extract_apk_member(apk_bytes: bytes, member_name: str) -> bytes:
    gz_magic = b"\x1f\x8b\x08"
    starts: List[int] = []
    pos = 0
    while True:
        idx = apk_bytes.find(gz_magic, pos)
        if idx == -1:
            break
        starts.append(idx)
        pos = idx + 1
    for st in reversed(starts):
        try:
            with tarfile.open(fileobj=io.BytesIO(apk_bytes[st:]), mode="r:gz") as tf:
                for m in tf.getmembers():
                    if m.name.lstrip("./") == member_name and m.isfile():
                        f = tf.extractfile(m)
                        if f is not None:
                            return f.read()
        except Exception:
            continue
    raise FileNotFoundError(f"Member {member_name} not found in APK")


def fetch_verified_codec_so(codec: str, cache_dir: Optional[Path] = None) -> bytes:
    if codec not in UPSTREAM_CODEC_SPECS:
        raise ValueError(f"Unknown codec spec: {codec}")
    spec = UPSTREAM_CODEC_SPECS[codec]
    cdir = _cache_dir(cache_dir)
    so_path = cdir / spec["so_cache"]
    pkg_path = cdir / spec["pkg_cache"]

    if so_path.is_file():
        raw = so_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() == spec["so_sha256"] and len(raw) == spec["so_size"]:
            return raw

    if pkg_path.is_file() and hashlib.sha256(pkg_path.read_bytes()).hexdigest() == spec["pkg_sha256"]:
        pkg_raw = pkg_path.read_bytes()
    else:
        req = urllib.request.Request(spec["url"], headers={"User-Agent": "janus-aot-verifier/0.48"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            pkg_raw = resp.read()
        if hashlib.sha256(pkg_raw).hexdigest() != spec["pkg_sha256"]:
            raise ValueError(f"Package SHA-256 mismatch for {codec}")
        pkg_path.write_bytes(pkg_raw)

    so_raw = _extract_apk_member(pkg_raw, spec["member"])
    if hashlib.sha256(so_raw).hexdigest() != spec["so_sha256"] or len(so_raw) != spec["so_size"]:
        raise ValueError(f"Extracted .so SHA-256 mismatch for {codec}")
    so_path.write_bytes(so_raw)
    return so_raw


def _c_hex_array(name: str, data: bytes) -> str:
    body = ", ".join(f"0x{b:02x}" for b in data)
    return f"static const uint8_t {name}[{len(data)}] = {{ {body} }};"


def _x64_libc_common(pfx: str, up: str, heap_mb: int) -> str:
    return f'''
static uint8_t g_heap[{heap_mb} * 1024 * 1024];
static uint64_t g_heap_off = 32ull;
static uint8_t g_data[65536];
static uint32_t g_imp_calls = 0u;

static const uint64_t STACK_BASE  = 0x40000000ull;
static const uint64_t STACK_TOP   = 0x4003E000ull;
static const uint64_t DATA_BASE   = 0x50000000ull;
static const uint64_t TLS_BASE    = 0x50008000ull;
static const uint64_t HEAP_BASE   = 0x60000000ull;

static void z_memset(uint8_t *p, uint8_t v, size_t n) {{ for (size_t i = 0; i < n; ++i) p[i] = v; }}
static void z_memcpy(uint8_t *d, const uint8_t *s, size_t n) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }}
static int str_eq(const char *a, const char *b) {{
    while (*a && *b) {{ if (*a != *b) return 0; ++a; ++b; }}
    return *a == *b;
}}
static const char *strip_bang(const char *fn) {{
    if (!fn) return "UNKNOWN";
    for (const char *p = fn; *p; ++p) if (*p == '!') return p + 1;
    return fn;
}}
static uint64_t g_alloc(uint64_t sz) {{
    uint64_t off = (g_heap_off + 16ull + 15ull) & ~15ull;
    if (!sz) sz = 16ull;
    if (off + sz > (uint64_t)sizeof(g_heap)) return 0ull;
    z_memset(g_heap + off, 0, (size_t)sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void w_bytes(janus_x64_bus_t *b, uint64_t va, const uint8_t *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(b, va + i, s[i]);
}}
static void on_libc(janus_x64_cpu_t *c, uint32_t idx) {{
    g_imp_calls++;
    const char *fn = (idx < {up}_IMPORT_COUNT) ? {pfx}_import_names[idx] : "";
    fn = strip_bang(fn);
    janus_x64_bus_t *bus = c->bus;
    uint64_t a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX];
    uint64_t ret = 0ull;
    if (str_eq(fn, "malloc")) {{
        ret = g_alloc(a0);
    }} else if (str_eq(fn, "calloc")) {{
        ret = g_alloc(a0 * a1);
    }} else if (str_eq(fn, "free")) {{
        ret = 0ull;
    }} else if (str_eq(fn, "memcpy") || str_eq(fn, "memmove")) {{
        if (a0 < a1) {{
            for (uint64_t i = 0; i < a2; ++i) janus_x64_mem_w8(bus, a0 + i, janus_x64_mem_r8(bus, a1 + i));
        }} else if (a0 > a1) {{
            for (uint64_t i = a2; i > 0; --i) janus_x64_mem_w8(bus, a0 + i - 1ull, janus_x64_mem_r8(bus, a1 + i - 1ull));
        }}
        ret = a0;
    }} else if (str_eq(fn, "memset")) {{
        for (uint64_t i = 0; i < a2; ++i) janus_x64_mem_w8(bus, a0 + i, (uint8_t)a1);
        ret = a0;
    }} else if (str_eq(fn, "memcmp")) {{
        int diff = 0;
        for (uint64_t i = 0; i < a2; ++i) {{
            uint8_t x = janus_x64_mem_r8(bus, a0 + i), y = janus_x64_mem_r8(bus, a1 + i);
            if (x != y) {{ diff = (int)x - (int)y; break; }}
        }}
        ret = (uint64_t)(int64_t)diff;
    }} else if (str_eq(fn, "memchr")) {{
        uint8_t ch = (uint8_t)a1; ret = 0ull;
        for (uint64_t i = 0; i < a2; ++i) {{
            if (janus_x64_mem_r8(bus, a0 + i) == ch) {{ ret = a0 + i; break; }}
        }}
    }} else if (str_eq(fn, "strlen")) {{
        uint64_t n = 0; while (janus_x64_mem_r8(bus, a0 + n)) n++; ret = n;
    }} else if (str_eq(fn, "__stack_chk_fail") || str_eq(fn, "exit")) {{
        c->halted = 1;
        return;
    }}
    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}
static uint64_t call_x64_9(
    janus_x64_cpu_t *cpu, uint64_t va,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
    uint64_t a6, uint64_t a7, uint64_t a8
) {{
    uint64_t sp = STACK_TOP - 128ull;
    janus_x64_mem_w64(cpu->bus, sp + 0ull, a6);
    janus_x64_mem_w64(cpu->bus, sp + 8ull, a7);
    janus_x64_mem_w64(cpu->bus, sp + 16ull, a8);
    cpu->r[X64_RSP] = sp;
    cpu->r[X64_RDI] = a0; cpu->r[X64_RSI] = a1; cpu->r[X64_RDX] = a2;
    cpu->r[X64_RCX] = a3; cpu->r[X64_R8]  = a4; cpu->r[X64_R9]  = a5;
    cpu->r[X64_RAX] = 0ull;
    cpu->halted = 0;
    {pfx}_call(cpu, va);
    return cpu->r[X64_RAX];
}}
'''


def _build_bz2_native_harness(drv: Any, py_bz2: bytes) -> str:
    spec = UPSTREAM_CODEC_SPECS["libbz2"]
    pfx, up = spec["prefix"], spec["prefix"].upper()
    exps = drv.exports
    vlen = len(spec["expected_ver"]) + 1
    return f'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
{_c_hex_array("g_plain_in", TEST_PAYLOAD)}
{_c_hex_array("g_py_bz2_in", py_bz2)}
{_x64_libc_common(pfx, up, 8)}
static void r_cstr(janus_x64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0; if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{ uint8_t ch = janus_x64_mem_r8(b, va + i); d[i] = (char)ch; if (!ch) return; }}
    d[i] = 0;
}}
int main(int argc, char **argv) {{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    static uint8_t img_ram[{up}_IMAGE_SIZE];
    memcpy(img_ram, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    static uint8_t stack_ram[256 * 1024];
    memset(stack_ram, 0, sizeof(stack_ram));

    int mode = 0;
    if (argc > 1 && strcmp(argv[1], "--corrupt") == 0) mode = 1;
    else if (argc > 1 && strcmp(argv[1], "--mutate-version") == 0) {{
        mode = 2;
        for (size_t i = 0; i + {vlen} <= {up}_IMAGE_SIZE; ++i) {{
            if (memcmp(img_ram + i, "{spec['expected_ver']}\\0", {vlen}) == 0)
                memcpy(img_ram + i, "{spec['mutated_ver']}\\0", {vlen});
        }}
    }}

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, STACK_BASE, sizeof(stack_ram), stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.fs_base = TLS_BASE; cpu.on_import = on_libc;
    janus_x64_mem_w64(&bus, TLS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);
    janus_harden_reset();

    uint64_t ver_va = call_x64_9(&cpu, {hex(exps["BZ2_bzlibVersion"])}ull, 0,0,0,0,0,0,0,0,0);
    char ver[64]; r_cstr(&bus, ver_va, ver, sizeof(ver));
    if (mode == 2) {{
        fprintf(stderr, "META 0 0 %d %u %u %llu\\n",
                g_janus_harden.last_error, (unsigned)bus.fault_count, g_imp_calls, (unsigned long long)cpu.block_count);
        fputs(ver, stdout);
        return 0;
    }}
    if (mode == 1) {{
        uint64_t z_va = g_alloc(sizeof(g_py_bz2_in) + 16u);
        w_bytes(&bus, z_va, g_py_bz2_in, sizeof(g_py_bz2_in));
        uint64_t mid = sizeof(g_py_bz2_in) / 2u;
        janus_x64_mem_w8(&bus, z_va + mid, (uint8_t)(janus_x64_mem_r8(&bus, z_va + mid) ^ 0xFFu));
        uint64_t out_va = g_alloc(sizeof(g_plain_in) + 128u);
        uint64_t out_len_va = g_alloc(16u);
        janus_x64_mem_w32(&bus, out_len_va, (uint32_t)(sizeof(g_plain_in) + 128u));
        int rc = (int)(int32_t)call_x64_9(&cpu, {hex(exps["BZ2_bzBuffToBuffDecompress"])}ull,
            out_va, out_len_va, z_va, sizeof(g_py_bz2_in), 0, 0, 0, 0, 0);
        fprintf(stderr, "META %d 0 %d %u %u %llu\\n",
                rc, g_janus_harden.last_error, (unsigned)bus.fault_count, g_imp_calls, (unsigned long long)cpu.block_count);
        printf("rc=%d", rc);
        return 0;
    }}

    uint64_t src_va = g_alloc(sizeof(g_plain_in) + 16u);
    w_bytes(&bus, src_va, g_plain_in, sizeof(g_plain_in));
    uint64_t cmp_va = g_alloc(sizeof(g_plain_in) + 2048u);
    uint64_t cmp_len_va = g_alloc(16u);
    janus_x64_mem_w32(&bus, cmp_len_va, (uint32_t)(sizeof(g_plain_in) + 2048u));
    int cmp_rc = (int)(int32_t)call_x64_9(&cpu, {hex(exps["BZ2_bzBuffToBuffCompress"])}ull,
        cmp_va, cmp_len_va, src_va, sizeof(g_plain_in), 1, 0, 30, 0, 0);
    uint32_t cmp_len = janus_x64_mem_r32(&bus, cmp_len_va);

    uint64_t pyz_va = g_alloc(sizeof(g_py_bz2_in) + 16u);
    w_bytes(&bus, pyz_va, g_py_bz2_in, sizeof(g_py_bz2_in));
    uint64_t unc_va = g_alloc(sizeof(g_plain_in) + 128u);
    uint64_t unc_len_va = g_alloc(16u);
    janus_x64_mem_w32(&bus, unc_len_va, (uint32_t)(sizeof(g_plain_in) + 128u));
    int unc_rc = (int)(int32_t)call_x64_9(&cpu, {hex(exps["BZ2_bzBuffToBuffDecompress"])}ull,
        unc_va, unc_len_va, pyz_va, sizeof(g_py_bz2_in), 0, 0, 0, 0, 0);
    uint32_t unc_len = janus_x64_mem_r32(&bus, unc_len_va);
    int unc_match = (unc_len == (uint32_t)sizeof(g_plain_in));
    if (unc_match) {{
        for (size_t i = 0; i < sizeof(g_plain_in); ++i)
            if (janus_x64_mem_r8(&bus, unc_va + i) != g_plain_in[i]) {{ unc_match = 0; break; }}
    }}

    fprintf(stderr, "META %d %d %d %u %u %llu\\n",
            cmp_rc, unc_rc, g_janus_harden.last_error, (unsigned)bus.fault_count,
            g_imp_calls, (unsigned long long)cpu.block_count);
    printf("ver=%s|unc_match=%d|cmp_hex=", ver, unc_match);
    for (uint32_t i = 0; i < cmp_len; ++i) printf("%02x", (unsigned)janus_x64_mem_r8(&bus, cmp_va + i));
    return 0;
}}
'''


def _extract_init_array_ptrs(drv: Any) -> List[int]:
    ptrs: List[int] = []
    for s in drv.sections:
        if s.name == ".init_array" and s.vsize >= 8:
            off = s.vaddr - drv.image_base
            if 0 <= off and off + s.vsize <= len(drv.image):
                for i in range(0, s.vsize, 8):
                    v = struct.unpack_from("<Q", drv.image, off + i)[0]
                    if v and drv.is_code_va(v):
                        ptrs.append(v)
    return ptrs


def _build_lzma_native_harness(drv: Any, py_xz: bytes) -> str:
    spec = UPSTREAM_CODEC_SPECS["liblzma"]
    pfx, up = spec["prefix"], spec["prefix"].upper()
    exps = drv.exports
    vlen = len(spec["expected_ver"]) + 1
    init_calls = "\n    ".join(
        f"call_x64_9(&cpu, {hex(va)}ull, 0,0,0,0,0,0,0,0,0);"
        for va in _extract_init_array_ptrs(drv)
    )
    return f'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
{_c_hex_array("g_plain_in", TEST_PAYLOAD)}
{_c_hex_array("g_py_xz_in", py_xz)}
{_x64_libc_common(pfx, up, 24)}
static void r_cstr(janus_x64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0; if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{ uint8_t ch = janus_x64_mem_r8(b, va + i); d[i] = (char)ch; if (!ch) return; }}
    d[i] = 0;
}}
int main(int argc, char **argv) {{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    static uint8_t img_ram[{up}_IMAGE_SIZE];
    memcpy(img_ram, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    static uint8_t stack_ram[256 * 1024];
    memset(stack_ram, 0, sizeof(stack_ram));

    int mode = 0;
    if (argc > 1 && strcmp(argv[1], "--corrupt") == 0) mode = 1;
    else if (argc > 1 && strcmp(argv[1], "--mutate-version") == 0) {{
        mode = 2;
        for (size_t i = 0; i + {vlen} <= {up}_IMAGE_SIZE; ++i) {{
            if (memcmp(img_ram + i, "{spec['expected_ver']}\\0", {vlen}) == 0)
                memcpy(img_ram + i, "{spec['mutated_ver']}\\0", {vlen});
        }}
    }}

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, STACK_BASE, sizeof(stack_ram), stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.fs_base = TLS_BASE; cpu.on_import = on_libc;
    janus_x64_mem_w64(&bus, TLS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);
    janus_harden_reset();
    {init_calls}

    uint64_t ver_va = call_x64_9(&cpu, {hex(exps["lzma_version_string"])}ull, 0,0,0,0,0,0,0,0,0);
    char ver[64]; r_cstr(&bus, ver_va, ver, sizeof(ver));
    if (mode == 2) {{
        fprintf(stderr, "META 0 0 %d %u %u %llu\\n",
                g_janus_harden.last_error, (unsigned)bus.fault_count, g_imp_calls, (unsigned long long)cpu.block_count);
        fputs(ver, stdout);
        return 0;
    }}
    if (mode == 1) {{
        uint64_t z_va = g_alloc(sizeof(g_py_xz_in) + 16u);
        w_bytes(&bus, z_va, g_py_xz_in, sizeof(g_py_xz_in));
        uint64_t mid = sizeof(g_py_xz_in) / 2u;
        janus_x64_mem_w8(&bus, z_va + mid, (uint8_t)(janus_x64_mem_r8(&bus, z_va + mid) ^ 0xFFu));
        uint64_t memlim_va = g_alloc(16u); janus_x64_mem_w64(&bus, memlim_va, 64ull * 1024ull * 1024ull);
        uint64_t in_pos_va = g_alloc(16u); janus_x64_mem_w64(&bus, in_pos_va, 0ull);
        uint64_t out_pos_va = g_alloc(16u); janus_x64_mem_w64(&bus, out_pos_va, 0ull);
        uint64_t out_va = g_alloc(sizeof(g_plain_in) + 128u);
        int rc = (int)(int32_t)call_x64_9(&cpu, {hex(exps["lzma_stream_buffer_decode"])}ull,
            memlim_va, 0ull, 0ull, z_va, in_pos_va, sizeof(g_py_xz_in),
            out_va, out_pos_va, sizeof(g_plain_in) + 128u);
        fprintf(stderr, "META %d 0 %d %u %u %llu\\n",
                rc, g_janus_harden.last_error, (unsigned)bus.fault_count, g_imp_calls, (unsigned long long)cpu.block_count);
        printf("rc=%d", rc);
        return 0;
    }}

    uint64_t s9_va = g_alloc(16u);
    w_bytes(&bus, s9_va, (const uint8_t *)"123456789", 9);
    uint32_t crc32_v = (uint32_t)call_x64_9(&cpu, {hex(exps["lzma_crc32"])}ull, s9_va, 9ull, 0ull, 0,0,0,0,0,0);
    uint64_t crc64_v = call_x64_9(&cpu, {hex(exps["lzma_crc64"])}ull, s9_va, 9ull, 0ull, 0,0,0,0,0,0);

    uint64_t src_va = g_alloc(sizeof(g_plain_in) + 16u);
    w_bytes(&bus, src_va, g_plain_in, sizeof(g_plain_in));
    uint64_t cmp_va = g_alloc(sizeof(g_plain_in) + 2048u);
    uint64_t cmp_pos_va = g_alloc(16u);
    janus_x64_mem_w64(&bus, cmp_pos_va, 0ull);
    /* preset=0 (fast 256 KiB dict), check=4 (LZMA_CHECK_CRC64), allocator=NULL */
    int cmp_rc = (int)(int32_t)call_x64_9(&cpu, {hex(exps["lzma_easy_buffer_encode"])}ull,
        0ull, 4ull, 0ull, src_va, sizeof(g_plain_in), cmp_va,
        cmp_pos_va, sizeof(g_plain_in) + 2048u, 0ull);
    uint64_t cmp_len = janus_x64_mem_r64(&bus, cmp_pos_va);

    uint64_t pyz_va = g_alloc(sizeof(g_py_xz_in) + 16u);
    w_bytes(&bus, pyz_va, g_py_xz_in, sizeof(g_py_xz_in));
    uint64_t memlim_va = g_alloc(16u); janus_x64_mem_w64(&bus, memlim_va, 64ull * 1024ull * 1024ull);
    uint64_t in_pos_va = g_alloc(16u); janus_x64_mem_w64(&bus, in_pos_va, 0ull);
    uint64_t out_pos_va = g_alloc(16u); janus_x64_mem_w64(&bus, out_pos_va, 0ull);
    uint64_t unc_va = g_alloc(sizeof(g_plain_in) + 128u);
    int unc_rc = (int)(int32_t)call_x64_9(&cpu, {hex(exps["lzma_stream_buffer_decode"])}ull,
        memlim_va, 0ull, 0ull, pyz_va, in_pos_va, sizeof(g_py_xz_in),
        unc_va, out_pos_va, sizeof(g_plain_in) + 128u);
    uint64_t unc_len = janus_x64_mem_r64(&bus, out_pos_va);
    int unc_match = (unc_len == (uint64_t)sizeof(g_plain_in));
    if (unc_match) {{
        for (size_t i = 0; i < sizeof(g_plain_in); ++i)
            if (janus_x64_mem_r8(&bus, unc_va + i) != g_plain_in[i]) {{ unc_match = 0; break; }}
    }}

    fprintf(stderr, "META %d %d %d %u %u %llu\\n",
            cmp_rc, unc_rc, g_janus_harden.last_error, (unsigned)bus.fault_count,
            g_imp_calls, (unsigned long long)cpu.block_count);
    printf("ver=%s|crc32=0x%08x|crc64=0x%016llx|unc_match=%d|cmp_hex=",
           ver, crc32_v, (unsigned long long)crc64_v, unc_match);
    for (uint64_t i = 0; i < cmp_len; ++i) printf("%02x", (unsigned)janus_x64_mem_r8(&bus, cmp_va + i));
    return 0;
}}
'''


def build_codec_wasm_c(codec: str, drv: Any, hardened_c: str) -> str:
    """Emit freestanding zero-import wasm32 C source matching site/app.js `alpine_zlib_so` ABI."""
    spec = UPSTREAM_CODEC_SPECS[codec]
    pfx, up = spec["prefix"], spec["prefix"].upper()
    exps = drv.exports
    heap_mb = 6 if codec == "libbz2" else 18

    if codec == "libbz2":
        body_run = f'''
    uint64_t ver_va = call_x64_9(&cpu, {hex(exps["BZ2_bzlibVersion"])}ull, 0,0,0,0,0,0,0,0,0);
    for (uint32_t i = 0; i + 1 < sizeof(g_ver_buf); ++i) {{
        uint8_t ch = janus_x64_mem_r8(&bus, ver_va + i);
        g_ver_buf[i] = (char)ch;
        if (!ch) {{ g_ver_len = i; break; }}
    }}

    uint64_t src_va = g_alloc(in_len + 16u);
    w_bytes(&bus, src_va, g_in_buf, in_len);
    /* Compute standard IEEE CRC32 + Adler32 of input for telemetry consistency */
    uint32_t c32 = 0xFFFFFFFFu, a_s1 = 1u, a_s2 = 0u;
    for (uint32_t i = 0; i < in_len; ++i) {{
        uint8_t b = g_in_buf[i];
        c32 ^= b;
        for (int k = 0; k < 8; ++k) c32 = (c32 >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c32 & 1u)));
        a_s1 = (a_s1 + b) % 65521u; a_s2 = (a_s2 + a_s1) % 65521u;
    }}
    g_crc32 = ~c32; g_adler32 = (a_s2 << 16) | a_s1;

    int blk100k = (level >= 1 && level <= 3) ? level : 1;
    uint32_t cmp_cap = in_len + 2048u;
    if (cmp_cap > sizeof(g_cmp_buf)) cmp_cap = (uint32_t)sizeof(g_cmp_buf);
    uint64_t cmp_va = g_alloc(cmp_cap);
    uint64_t cmp_len_va = g_alloc(16u);
    janus_x64_mem_w32(&bus, cmp_len_va, cmp_cap);
    int32_t cmp_rc = (int32_t)call_x64_9(&cpu, {hex(exps["BZ2_bzBuffToBuffCompress"])}ull,
        cmp_va, cmp_len_va, src_va, in_len, (uint64_t)blk100k, 0ull, 30ull, 0ull, 0ull);
    g_cmp_len = janus_x64_mem_r32(&bus, cmp_len_va);
    if (g_cmp_len > sizeof(g_cmp_buf)) g_cmp_len = (uint32_t)sizeof(g_cmp_buf);
    for (uint32_t i = 0; i < g_cmp_len; ++i) g_cmp_buf[i] = janus_x64_mem_r8(&bus, cmp_va + i);
    if (cmp_rc != 0) {{ g_blocks = (uint32_t)cpu.block_count; return cmp_rc; }}

    if (corrupt_flag && g_cmp_len > 6u) {{
        uint32_t mid = g_cmp_len / 2u;
        janus_x64_mem_w8(&bus, cmp_va + mid, (uint8_t)(janus_x64_mem_r8(&bus, cmp_va + mid) ^ 0xFFu));
    }}
    uint64_t out_va = g_alloc(sizeof(g_out_buf));
    uint64_t out_len_va = g_alloc(16u);
    janus_x64_mem_w32(&bus, out_len_va, (uint32_t)sizeof(g_out_buf));
    int32_t unc_rc = (int32_t)call_x64_9(&cpu, {hex(exps["BZ2_bzBuffToBuffDecompress"])}ull,
        out_va, out_len_va, cmp_va, g_cmp_len, 0ull, 0ull, 0ull, 0ull, 0ull);
    g_out_len = janus_x64_mem_r32(&bus, out_len_va);
    if (g_out_len > sizeof(g_out_buf)) g_out_len = (uint32_t)sizeof(g_out_buf);
    for (uint32_t i = 0; i < g_out_len; ++i) g_out_buf[i] = janus_x64_mem_r8(&bus, out_va + i);
    g_blocks = (uint32_t)cpu.block_count;
    if (bus.fault_count || g_janus_harden.last_error) return -99;
    return unc_rc;
'''
    else:  # liblzma
        init_calls_w = "\n    ".join(
            f"call_x64_9(&cpu, {hex(va)}ull, 0,0,0,0,0,0,0,0,0);"
            for va in _extract_init_array_ptrs(drv)
        )
        body_run = f'''
    {init_calls_w}
    uint64_t ver_va = call_x64_9(&cpu, {hex(exps["lzma_version_string"])}ull, 0,0,0,0,0,0,0,0,0);
    for (uint32_t i = 0; i + 1 < sizeof(g_ver_buf); ++i) {{
        uint8_t ch = janus_x64_mem_r8(&bus, ver_va + i);
        g_ver_buf[i] = (char)ch;
        if (!ch) {{ g_ver_len = i; break; }}
    }}

    uint64_t src_va = g_alloc(in_len + 16u);
    w_bytes(&bus, src_va, g_in_buf, in_len);
    g_crc32 = (uint32_t)call_x64_9(&cpu, {hex(exps["lzma_crc32"])}ull, src_va, in_len, 0ull, 0,0,0,0,0,0);
    uint64_t c64 = call_x64_9(&cpu, {hex(exps["lzma_crc64"])}ull, src_va, in_len, 0ull, 0,0,0,0,0,0);
    g_adler32 = (uint32_t)(c64 & 0xFFFFFFFFull);

    uint64_t preset = (level >= 1 && level <= 2) ? 1ull : 0ull;
    uint32_t cmp_cap = in_len + 2048u;
    if (cmp_cap > sizeof(g_cmp_buf)) cmp_cap = (uint32_t)sizeof(g_cmp_buf);
    uint64_t cmp_va = g_alloc(cmp_cap);
    uint64_t cmp_pos_va = g_alloc(16u);
    janus_x64_mem_w64(&bus, cmp_pos_va, 0ull);
    int32_t cmp_rc = (int32_t)call_x64_9(&cpu, {hex(exps["lzma_easy_buffer_encode"])}ull,
        preset, 4ull, 0ull, src_va, in_len, cmp_va, cmp_pos_va, (uint64_t)cmp_cap, 0ull);
    uint64_t clen64 = janus_x64_mem_r64(&bus, cmp_pos_va);
    g_cmp_len = (clen64 > sizeof(g_cmp_buf)) ? (uint32_t)sizeof(g_cmp_buf) : (uint32_t)clen64;
    for (uint32_t i = 0; i < g_cmp_len; ++i) g_cmp_buf[i] = janus_x64_mem_r8(&bus, cmp_va + i);
    if (cmp_rc != 0) {{ g_blocks = (uint32_t)cpu.block_count; return -cmp_rc; }}

    if (corrupt_flag && g_cmp_len > 12u) {{
        uint32_t mid = g_cmp_len / 2u;
        janus_x64_mem_w8(&bus, cmp_va + mid, (uint8_t)(janus_x64_mem_r8(&bus, cmp_va + mid) ^ 0xFFu));
    }}
    uint64_t memlim_va = g_alloc(16u); janus_x64_mem_w64(&bus, memlim_va, 64ull * 1024ull * 1024ull);
    uint64_t in_pos_va = g_alloc(16u); janus_x64_mem_w64(&bus, in_pos_va, 0ull);
    uint64_t out_pos_va = g_alloc(16u); janus_x64_mem_w64(&bus, out_pos_va, 0ull);
    uint64_t out_va = g_alloc(sizeof(g_out_buf));
    int32_t unc_rc = (int32_t)call_x64_9(&cpu, {hex(exps["lzma_stream_buffer_decode"])}ull,
        memlim_va, 0ull, 0ull, cmp_va, in_pos_va, (uint64_t)g_cmp_len,
        out_va, out_pos_va, (uint64_t)sizeof(g_out_buf));
    uint64_t olen64 = janus_x64_mem_r64(&bus, out_pos_va);
    g_out_len = (olen64 > sizeof(g_out_buf)) ? (uint32_t)sizeof(g_out_buf) : (uint32_t)olen64;
    for (uint32_t i = 0; i < g_out_len; ++i) g_out_buf[i] = janus_x64_mem_r8(&bus, out_va + i);
    g_blocks = (uint32_t)cpu.block_count;
    if (bus.fault_count || g_janus_harden.last_error) return -99;
    return (unc_rc == 0) ? 0 : -unc_rc;
'''

    return hardened_c + _FREESTANDING_U128_C + f'''
#define WASM_EXPORT __attribute__((visibility("default")))

static uint8_t g_img_ram[{up}_IMAGE_SIZE];
static uint8_t g_stack_ram[256 * 1024];
{_x64_libc_common(pfx, up, heap_mb)}

static uint8_t g_in_buf[65536];
static uint8_t g_cmp_buf[70000];
static uint8_t g_out_buf[65536];
static char g_ver_buf[64];
static uint32_t g_ver_len = 0u, g_cmp_len = 0u, g_out_len = 0u;
static uint32_t g_crc32 = 0u, g_adler32 = 0u, g_blocks = 0u;

WASM_EXPORT uint32_t janus_wasm_get_input_ptr(void) {{ return (uint32_t)(uintptr_t)g_in_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_version_ptr(void) {{ return (uint32_t)(uintptr_t)g_ver_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_version_len(void) {{ return g_ver_len; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_ptr(void) {{ return (uint32_t)(uintptr_t)g_cmp_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_len(void) {{ return g_cmp_len; }}
WASM_EXPORT uint32_t janus_wasm_get_out_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_out_len(void) {{ return g_out_len; }}
WASM_EXPORT uint32_t janus_wasm_get_crc32(void) {{ return g_crc32; }}
WASM_EXPORT uint32_t janus_wasm_get_adler32(void) {{ return g_adler32; }}
WASM_EXPORT uint32_t janus_wasm_get_blocks(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_imports(void) {{ return g_imp_calls; }}

WASM_EXPORT int32_t janus_wasm_run_zlib(uint32_t in_len, int32_t level, int32_t corrupt_flag) {{
    if (in_len > 60000u) in_len = 60000u;
    z_memcpy(g_img_ram, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    z_memset(g_stack_ram, 0, sizeof(g_stack_ram));
    z_memset(g_data, 0, sizeof(g_data));
    g_heap_off = 32ull;
    g_imp_calls = 0u;
    g_ver_len = 0u; g_cmp_len = 0u; g_out_len = 0u; g_crc32 = 0u; g_adler32 = 0u;

    janus_x64_bus_t bus; z_memset((uint8_t *)&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, {up}_IMAGE_BASE, {up}_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, STACK_BASE, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    janus_x64_cpu_t cpu; z_memset((uint8_t *)&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.fs_base = TLS_BASE; cpu.on_import = on_libc;
    janus_x64_mem_w64(&bus, TLS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);
    janus_harden_reset();
{body_run}
}}

WASM_EXPORT int32_t janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{
        janus_harden_canary_frame_t cf;
        janus_harden_canary_init(&cf);
        cf.tail_canary ^= 1ull;
        return janus_harden_check_canary(&cf);
    }} else if (mode == 2) {{
        uint8_t b[8] = {{0}}, s[16] = {{0}};
        return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame);
    }} else if (mode == 3) {{
        if (!janus_harden_cfi_valid(0xBAD00001ull)) {{
            g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;
            return JANUS_HARDEN_ERR_CFI;
        }}
    }} else if (mode == 4) {{
        return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u);
    }} else if (mode == 5) {{
        uint64_t st = 3u;
        return janus_harden_step_budget(&st, 3u);
    }}
    return 0;
}}
'''


def _compile_and_run(
    host_clang: str,
    c_src: str,
    td: Path,
    stem: str,
    run_args: Tuple[str, ...],
) -> Tuple[Dict[str, Any], str]:
    c_path = td / f"{stem}.c"
    exe_name = f"{stem}.exe" if sys.platform == "win32" else stem
    b_path = td / exe_name
    if not b_path.is_file():
        c_path.write_text(c_src, encoding="utf-8")
        cc = subprocess.run(
            [host_clang, "-O0", "-fno-stack-protector", "-w", str(c_path), "-o", str(b_path)],
            capture_output=True,
            text=True,
            timeout=240,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"Host compile failed ({stem}):\n{cc.stderr[:1200]}")
    run = subprocess.run([str(b_path), *run_args], capture_output=True, timeout=60, check=True)
    nl = run.stderr.index(b"\n")
    parts = run.stderr[:nl].decode("ascii").split()
    meta = {
        "rc0": int(parts[1]),
        "rc1": int(parts[2]),
        "harden_error": int(parts[3]),
        "fault_count": int(parts[4]),
        "import_calls": int(parts[5]),
        "executed_blocks": int(parts[6]),
    }
    return meta, run.stdout.decode("utf-8", errors="replace")


def verify_upstream_codec_so(codec: str, cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    spec = UPSTREAM_CODEC_SPECS[codec]
    host_clang = _find_host_clang()
    so_raw = fetch_verified_codec_so(codec, cache_dir=cache_dir)
    drv = safe_load_driver_bytes(so_raw, name=f"{codec}.so")
    lift = lift_any_driver(drv, prefix=spec["prefix"], strict=True)
    assert len(lift.unsupported) == 0, lift.unsupported
    hpolicy = HardeningPolicy(max_blocks=25_000_000)
    h1 = harden_lifted_c(lift, policy=hpolicy)
    h2 = harden_lifted_c(h1.lift, policy=hpolicy)
    assert h1.lift.c_source == h2.lift.c_source

    with tempfile.TemporaryDirectory(prefix=f"janus_{codec}_") as td_str:
        td = Path(td_str)
        if codec == "libbz2":
            py_cmp = bz2.compress(TEST_PAYLOAD, compresslevel=1)
            runner_src = h1.lift.c_source + _build_bz2_native_harness(drv, py_cmp)
            meta_ok, out_ok = _compile_and_run(host_clang, runner_src, td, "bz2_runner", ())
            kv = dict(tok.split("=", 1) for tok in out_ok.strip().split("|"))
            lifted_cmp = bytes.fromhex(kv["cmp_hex"])
            roundtrip = bz2.decompress(lifted_cmp)
            positive_ok = (
                meta_ok["rc0"] == 0
                and meta_ok["rc1"] == 0
                and meta_ok["harden_error"] == 0
                and meta_ok["fault_count"] == 0
                and kv["ver"] == spec["expected_ver"]
                and kv["unc_match"] == "1"
                and lifted_cmp.startswith(b"BZh")
                and len(lifted_cmp) < len(TEST_PAYLOAD)
                and roundtrip == TEST_PAYLOAD
            )
            meta_bad, _ = _compile_and_run(host_clang, runner_src, td, "bz2_runner", ("--corrupt",))
            corrupt_rejected = meta_bad["rc0"] in (-4, -5) and meta_bad["fault_count"] == 0
            _, out_mut = _compile_and_run(host_clang, runner_src, td, "bz2_runner", ("--mutate-version",))
            mut_caught = out_mut == spec["mutated_ver"] and out_mut != spec["expected_ver"]
        else:
            py_cmp = lzma.compress(TEST_PAYLOAD, format=lzma.FORMAT_XZ, preset=0)
            runner_src = h1.lift.c_source + _build_lzma_native_harness(drv, py_cmp)
            meta_ok, out_ok = _compile_and_run(host_clang, runner_src, td, "lzma_runner", ())
            kv = dict(tok.split("=", 1) for tok in out_ok.strip().split("|"))
            lifted_cmp = bytes.fromhex(kv["cmp_hex"])
            roundtrip = lzma.decompress(lifted_cmp)
            positive_ok = (
                meta_ok["rc0"] == 0
                and meta_ok["rc1"] == 0
                and meta_ok["harden_error"] == 0
                and meta_ok["fault_count"] == 0
                and kv["ver"] == spec["expected_ver"]
                and kv["crc32"] == "0xcbf43926"
                and kv["crc64"] == "0x995dc9bbdf1939fa"
                and kv["unc_match"] == "1"
                and lifted_cmp.startswith(b"\xfd7zXZ\x00")
                and len(lifted_cmp) < len(TEST_PAYLOAD)
                and roundtrip == TEST_PAYLOAD
            )
            meta_bad, _ = _compile_and_run(host_clang, runner_src, td, "lzma_runner", ("--corrupt",))
            corrupt_rejected = meta_bad["rc0"] != 0 and meta_bad["fault_count"] == 0
            _, out_mut = _compile_and_run(host_clang, runner_src, td, "lzma_runner", ("--mutate-version",))
            mut_caught = out_mut == spec["mutated_ver"] and out_mut != spec["expected_ver"]

    return {
        "name": spec["title"],
        "package": spec["package"],
        "codec": codec,
        "arch": spec["arch"],
        "format": spec["fmt"],
        "lib": spec["lib"],
        "so_size": len(so_raw),
        "so_sha256": spec["so_sha256"],
        "export_count": len(drv.exports),
        "import_count": len(drv.imports),
        "block_count": lift.block_count,
        "insn_count": lift.insn_count,
        "unsupported_count": len(lift.unsupported),
        "version": kv["ver"],
        "plain_bytes": len(TEST_PAYLOAD),
        "compressed_bytes": len(lifted_cmp),
        "import_calls": meta_ok["import_calls"],
        "executed_blocks": meta_ok["executed_blocks"],
        "positive_ok": positive_ok,
        "controls": {
            "corrupt_rejected": corrupt_rejected,
            "corrupt_rc": meta_bad["rc0"],
            "mutation_caught": mut_caught,
            "mutated_version": out_mut,
        },
        "all_passed": all([positive_ok, corrupt_rejected, mut_caught]),
    }
