#!/usr/bin/env python3
"""JANUS Sprint 85/86 (T028-T030): Unified Multi-ISA Compact Sharded Upstream WASM Re-Lifter.

Re-lifts multi-MB unmodified upstream third-party binaries across x86-64, ARM64, SPARC64,
SPARC32, M68k, PowerPC32 BE, MIPS32 BE/LE, and Alpha AXP into compact zero-import WebAssembly
using:
  1. Function-grouped multi-block shards (`goto L_xxxx;` intra-shard, `musttail` inter-shard).
  2. Outlined single-copy `--harden` tick (`janus_harden_blk_tick`) + outlined memory & ALU
     helpers (eliminating thousands of inlined flag/canary duplicates).
  3. Freestanding LZSS-compressed guest ELF/PE image (bit-exact restoration, zero host imports).
  4. Clang `-Oz -mtail-call -fno-builtin -Wl,--gc-sections -Wl,--strip-all` + safe `wasm-opt -Oz`
     (STRICTLY ZERO Binaryen `--traps-never-happen` / `-tnh`).
  5. Live Node.js v24 verification of every rebuilt `.wasm` (0 imports, exact export parity,
     live round-trip + tamper/corruption rejection + 5/5 `--harden` traps `[-11..-15]`).

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.relift_top_upstream_wasms import (
    COMPACT_HARDEN_C,
    COMPACT_HARDEN_H,
    LZSS_DECOMP_C,
    _emit_c_byte_array,
    _find_tools,
    _trim_non_data_sections,
    lzss_compress,
)

WASM_DIR = REPO_ROOT / "docs" / "assets" / "wasm"

FREESTANDING_LIBC_U128_C = r"""
void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)c;
    return dst;
}
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    if (d < s) { for (size_t i = 0; i < n; ++i) d[i] = s[i]; }
    else if (d > s) { for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }
    return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; ++i) { if (p[i] != q[i]) return (int)p[i] - (int)q[i]; }
    return 0;
}
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
#ifndef JANUS_HAS_U128_RUNTIME
#define JANUS_HAS_U128_RUNTIME 1
typedef unsigned __int128 janus_u128_t;
__int128 __multi3(__int128 a, __int128 b) {
    uint64_t a0 = (uint64_t)(janus_u128_t)a, a1 = (uint64_t)((janus_u128_t)a >> 64);
    uint64_t b0 = (uint64_t)(janus_u128_t)b, b1 = (uint64_t)((janus_u128_t)b >> 64);
    uint64_t a0l = a0 & 0xFFFFFFFFull, a0h = a0 >> 32;
    uint64_t b0l = b0 & 0xFFFFFFFFull, b0h = b0 >> 32;
    uint64_t p00 = a0l * b0l, p01 = a0l * b0h, p10 = a0h * b0l, p11 = a0h * b0h;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + a0 * b1 + a1 * b0;
    return (__int128)(((janus_u128_t)hi << 64) | (janus_u128_t)lo);
}
static janus_u128_t j_u128_divmod(janus_u128_t n, janus_u128_t d, janus_u128_t *rem_out) {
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
    if (rem_out) *rem_out = ((janus_u128_t)rhi << 64) | (janus_u128_t)rlo;
    return ((janus_u128_t)qhi << 64) | (janus_u128_t)qlo;
}
janus_u128_t __udivti3(janus_u128_t a, janus_u128_t b) { return j_u128_divmod(a, b, (janus_u128_t *)0); }
janus_u128_t __umodti3(janus_u128_t a, janus_u128_t b) { janus_u128_t r = 0; j_u128_divmod(a, b, &r); return r; }
__int128 __divti3(__int128 a, __int128 b) {
    int neg = (a < 0) ^ (b < 0);
    janus_u128_t ua = (a < 0) ? (janus_u128_t)(-(a + 1)) + 1u : (janus_u128_t)a;
    janus_u128_t ub = (b < 0) ? (janus_u128_t)(-(b + 1)) + 1u : (janus_u128_t)b;
    janus_u128_t q = j_u128_divmod(ua, ub, (janus_u128_t *)0);
    return neg ? -(__int128)q : (__int128)q;
}
__int128 __modti3(__int128 a, __int128 b) {
    int neg = (a < 0);
    janus_u128_t ua = (a < 0) ? (janus_u128_t)(-(a + 1)) + 1u : (janus_u128_t)a;
    janus_u128_t ub = (b < 0) ? (janus_u128_t)(-(b + 1)) + 1u : (janus_u128_t)b;
    janus_u128_t r = 0; j_u128_divmod(ua, ub, &r);
    return neg ? -(__int128)r : (__int128)r;
}
#endif
"""


def _strip_std_includes(src: str) -> str:
    return re.sub(
        r"^\s*#include\s*<(?:stdint|stddef|string|stdlib|stdio|math|stdbool|limits|ctype)\.h>\s*$",
        "",
        src,
        flags=re.M,
    )


def _strip_duplicate_u128(src: str) -> str:
    """Remove duplicate _FREESTANDING_U128_C definitions from harness tails."""
    return re.sub(
        r"typedef unsigned __int128 u128_t;[\s\S]*?return neg \? -\(__int128\)r : \(__int128\)r;\s*\}",
        "/* u128 runtime provided by compact main.c */",
        src,
        count=1,
    )


def _patch_img_copy_to_lzss(tail_c: str, pfx: str, upfx: str) -> str:
    """Replace `z_memcpy/ms_zcpy/memcpy(g_img_ram, <pfx>_image_bytes, <UP>_IMAGE_SIZE);` with LZSS decompress."""
    pat = re.compile(
        rf"(?:z_memcpy|ms_zcpy|bc_zcpy|memcpy)\(\s*([A-Za-z0-9_]+)\s*,\s*{re.escape(pfx)}_image_bytes\s*,\s*(?:{re.escape(upfx)}_IMAGE_SIZE|sizeof\([^)]+\))\s*\)\s*;"
    )
    out, n = pat.subn(
        rf"janus_lzss_decompress({pfx}_image_lzss, sizeof({pfx}_image_lzss), \1, {upfx}_IMAGE_SIZE);",
        tail_c,
    )
    if n == 0:
        # Handle byte-loop copy `for (size_t i = 0; i < UP_IMAGE_SIZE; ++i) g_img[i] = pfx_image_bytes[i];`
        loop_pat = re.compile(
            rf"for\s*\([^;]+;\s*[a-zA-Z0-9_]+\s*<\s*{re.escape(upfx)}_IMAGE_SIZE\s*;[^)]+\)\s*([A-Za-z0-9_]+)\[[^\]]+\]\s*=\s*{re.escape(pfx)}_image_bytes\[[^\]]+\]\s*;"
        )
        out, n = loop_pat.subn(
            rf"janus_lzss_decompress({pfx}_image_lzss, sizeof({pfx}_image_lzss), \1, {upfx}_IMAGE_SIZE);",
            tail_c,
        )
    assert n >= 1, f"Could not find {pfx}_image_bytes copy in harness tail!"
    return out


def _compile_sharded_wasm(
    *,
    tag: str,
    drv: Any,
    lifted_c: str,
    prefix: str,
    arch: str,
    tail_c: str,
    out_wasm: Path,
    blocks_per_shard: int = 96,
    tu_count: int = 8,
    initial_mem: int = 33554432,
    max_mem: int = 67108864,
    trim_text: bool = True,
    prune_switches: bool = False,
    extra_objs: Optional[List[Path]] = None,
    extra_cflags: Optional[List[str]] = None,
    main_extra_prefix: str = "",
    rename_x64_mem_slow: bool = False,
    use_packed_x64_helpers: bool = True,
    outline_alu_helpers: bool = True,
    inline_harden_tick: bool = False,
    clang_opt: str = "-Oz",
    wasm_opt_level: str = "-Oz",
    reachable_roots: Optional[List[int]] = None,
    raw_binary_bytes: Optional[bytes] = None,
    data_scan_bytes: int = 256,
    pgo_trace_js: Optional[str] = None,
    _pgo_instrument_n: int = 0,
) -> Dict[str, Any]:
    """Generic multi-ISA compact sharded WASM compiler (zero -tnh, full --harden)."""
    t0 = time.perf_counter()
    upfx = prefix.upper()
    clang, wasm_opt, _ = _find_tools()

    # ISA descriptor table (exact regexes for block functions, dispatchers, PC field, outlined helpers)
    if arch == "x86_64":
        cpu_t = "janus_x64_cpu_t"
        pc_field = "c->rip"
        pc_type = "uint64_t"
        blk_pfx = "B64_"
        disp_name = f"{prefix}_dispatch"
        if outline_alu_helpers:
            outline_re = (
                r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
                r"(uint(?:8|16|32|64)_t|void|int)\s+"
                r"(janus_x64_mem_[rw](?:8|16|32|64)|x64_(?:add|sub|inc|dec|logic|shl|shr|sar|rol|ror)_flags|"
                r"x64_cc_(?:o|b|e|be|s|p|l|le)|x64_push64|x64_pop64)\s*"
                r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
            )
        else:
            outline_re = (
                r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
                r"(uint(?:8|16|32|64)_t|void|int)\s+"
                r"(janus_x64_mem_[rw](?:8|16|32|64))\s*"
                r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
            )
        has_32bit_pc = False
    elif arch == "x86_32":
        cpu_t = "janus_x86_cpu_t"
        pc_field = "c->eip"
        pc_type = "uint32_t"
        blk_pfx = "B_"
        disp_name = "janus_x86_dispatch"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|x86_(?:add|sub|inc|dec|logic|shl|shr|sar|rol|ror)_flags|"
            r"x86_cc_(?:o|b|e|be|s|p|l|le)|x86_push32|x86_pop32)\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch == "arm32":
        cpu_t = "janus_arm32_cpu_t"
        pc_field = "c->r[15]"
        pc_type = "uint32_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|arm32_(?:add|sub|adc|sbc|logic)_flags|arm32_cond)\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch == "arm64":
        cpu_t = "janus_arm64_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint64_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_arm64_mem_[rw](?:8|16|32|64)|"
            r"a64_(?:add64|add32|sub64|sub32|sbc64|sbc32|logic64|logic32)_flags|"
            r"a64_(?:cond|ror64|ror32|asr64|asr32|clz64|clz32|rbit64|rbit32|rev64|rev32|rev16_64|udiv64|sdiv64|udiv32|sdiv32|umulh|smulh))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = False
    elif arch in ("sparc", "sparc64"):
        cpu_t = "janus_sparc_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint64_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_sparc_mem_[rw](?:8|16|32|64)|sparc_(?:udiv|sdiv|udivx|sdivx))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = False
    elif arch == "m68k":
        cpu_t = "janus_m68k_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint32_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|janus_be_[rw](?:16|32)|m68k_(?:shift_op|divu16|divs16|bf_op))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch == "ppc_be":
        cpu_t = "janus_ppc_be_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint32_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|janus_be_[rw](?:16|32))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch == "ppc":
        cpu_t = "janus_ppc_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint32_t"
        blk_pfx = "P_"
        disp_name = "janus_ppc_dispatch"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|janus_be_[rw](?:16|32))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch == "mips_be":
        cpu_t = "janus_mips_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint32_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|janus_mips_be_[rw](?:16|32))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch in ("mips", "mips_le"):
        cpu_t = "janus_mips_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint32_t"
        blk_pfx = "M_"
        disp_name = "janus_mips_dispatch"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|janus_mips_be_[rw](?:16|32))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = True
    elif arch == "s390x":
        cpu_t = "janus_s390x_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint64_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_s390x_mem_[rw](?:8|16|32|64))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = False
    elif arch == "riscv64":
        cpu_t = "janus_rv64_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint64_t"
        blk_pfx = f"{prefix}_bb_"
        disp_name = f"{prefix}_dispatch_pc"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_rv64_mem_[rw](?:8|16|32|64))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = False
    elif arch in ("alpha", "alpha_le"):
        cpu_t = "janus_alpha_cpu_t"
        pc_field = "c->pc"
        pc_type = "uint64_t"
        blk_pfx = "A_"
        disp_name = "janus_alpha_dispatch"
        outline_re = (
            r"(?:static\s+JANUS_NOINLINE|JANUS_INLINE)\s+"
            r"(uint(?:8|16|32|64)_t|void|int)\s+"
            r"(janus_mem_[rw](?:8|16|32|64)|alpha_(?:cmpbge|zap))\s*"
            r"\(([^)]+)\)\s*\{(?:[^\n]*\}|[\s\S]*?\n\})"
        )
        has_32bit_pc = False
    else:
        raise ValueError(f"Unsupported arch for compact sharding: {arch}")

    # Parse lifted C into header, blocks, and post-blocks dispatcher+call tail
    blk_def_re = re.compile(
        rf"^static JANUS_NOINLINE void {re.escape(blk_pfx)}([0-9a-fA-F]+)\({re.escape(cpu_t)} \*c\)\s*\{{(.*?)\n\}}\s*$",
        re.M | re.S,
    )
    m_first = blk_def_re.search(lifted_c)
    assert m_first, f"[{tag}] Could not locate first block matching {blk_pfx}"
    # Find forward-decl start (right before dispatcher fwd decl)
    m_fwd = re.search(
        rf"^static\s+(?:JANUS_NOINLINE\s+)?void\s+{re.escape(disp_name)}\({re.escape(cpu_t)} \*c\);",
        lifted_c[: m_first.start()],
        re.M,
    )
    assert m_fwd, f"[{tag}] Could not locate forward decl of {disp_name}"
    header = _strip_std_includes(lifted_c[: m_fwd.start()])
    embedded_img_bytes: Optional[bytes] = None
    m_emb = re.search(
        rf"static const uint8_t {re.escape(prefix)}_image_bytes\[(\d+)\]\s*=\s*\{{([\s\S]*?)\n\}};\n*",
        header,
    )
    if m_emb:
        embedded_img_bytes = bytes(int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", m_emb.group(2)))
        header = header[: m_emb.start()] + header[m_emb.end() :]

    # Locate start of dispatcher definition (after all block bodies)
    m_disp_def = re.search(
        rf"^static\s+(?:JANUS_NOINLINE\s+)?void\s+{re.escape(disp_name)}\({re.escape(cpu_t)} \*c\)\s*\{{",
        lifted_c[m_first.start() :],
        re.M,
    )
    assert m_disp_def, f"[{tag}] Could not locate definition of {disp_name}"
    disp_abs_start = m_first.start() + m_disp_def.start()
    blocks_region = lifted_c[m_first.start() : disp_abs_start]
    post_disp = lifted_c[disp_abs_start:]

    blocks: List[Tuple[int, str, str]] = []
    for m in blk_def_re.finditer(blocks_region):
        hex_va = m.group(1)
        blocks.append((int(hex_va, 16), hex_va, m.group(2)))
    assert blocks, f"[{tag}] Parsed 0 blocks!"
    blocks.sort(key=lambda t: t[0])

    # Optional 2-pass -O0 trace-guided function-granularity pruning (Track B.2 WASM diet).
    # Pass 1 compiles an unoptimized -O0 WASM (~3-6s), exercises ALL supported modes/levels/
    # incompressible/compressible/corrupt/tampered inputs in Node.js, expands every executed block
    # to its entire enclosing ELF FDE / PE .pdata / Mach-O function (+ direct error-path callees),
    # and hands the exact intact function set to Pass 2 (-Oz + safe wasm-opt -Oz, zero -tnh).
    if pgo_trace_js:
        from scripts.wasm_diet_helpers import extract_function_ranges
        import bisect as _bs
        t_pgo0 = time.perf_counter()
        orig_n = len(blocks)
        pgo_res = _compile_sharded_wasm(
            tag=f"{tag}_pgo",
            drv=drv,
            lifted_c=lifted_c,
            prefix=prefix,
            arch=arch,
            tail_c=tail_c,
            out_wasm=out_wasm.with_suffix(".pgo.wasm"),
            blocks_per_shard=64,
            tu_count=min(tu_count, 8),
            initial_mem=initial_mem,
            max_mem=max_mem,
            trim_text=trim_text,
            prune_switches=False,
            extra_objs=extra_objs,
            extra_cflags=extra_cflags,
            main_extra_prefix=main_extra_prefix,
            rename_x64_mem_slow=rename_x64_mem_slow,
            use_packed_x64_helpers=False,
            outline_alu_helpers=True,
            inline_harden_tick=False,
            clang_opt="-O1",
            wasm_opt_level="NONE",
            reachable_roots=None,
            raw_binary_bytes=raw_binary_bytes,
            pgo_trace_js=None,
            _pgo_instrument_n=orig_n,
        )
        cand_pgo = Path(pgo_res["cand_path"])
        try:
            _, _, node_bin = _find_tools()
            tp = subprocess.run([node_bin, "-e", pgo_trace_js, "--", str(cand_pgo)], capture_output=True, text=True, timeout=120)
            if tp.returncode != 0:
                raise RuntimeError(f"[{tag}] PGO trace failed rc={tp.returncode}:\n{tp.stdout}\n{tp.stderr}")
            hit_line = [ln for ln in tp.stdout.splitlines() if ln.startswith("PGO_HITS:")][-1]
            hit_idxs = [int(x) for x in hit_line.split(":", 1)[1].split(",") if x.strip()]
        finally:
            cand_pgo.unlink(missing_ok=True)
            out_wasm.with_suffix(".pgo.wasm").unlink(missing_ok=True)

        hit_vas = {blocks[i][0] for i in hit_idxs if 0 <= i < orig_n}
        # Expand every hit VA to its entire enclosing FDE / .pdata / .dynsym function!
        fn_ranges = extract_function_ranges(drv, raw_bytes=raw_binary_bytes)
        fn_starts = [lo for lo, _ in fn_ranges]
        kept_vas: set[int] = set(hit_vas)
        hit_fids: set[int] = set()
        for hva in hit_vas:
            fi = _bs.bisect_right(fn_starts, hva) - 1
            if fi >= 0 and fn_ranges[fi][0] <= hva < fn_ranges[fi][1]:
                hit_fids.add(fi)
        for va, _, _ in blocks:
            fi = _bs.bisect_right(fn_starts, va) - 1
            if fi in hit_fids:
                kept_vas.add(va)
        # Also keep direct 1-hop error/callee blocks referenced by kept blocks + exercised exports
        all_vas_map = {va: body for va, _, body in blocks}
        jmp_scan = re.compile(rf"\b{re.escape(blk_pfx)}([0-9a-fA-F]+)\s*\(")
        extra_vas: set[int] = set()
        for kva in list(kept_vas):
            for jm in jmp_scan.finditer(all_vas_map[kva]):
                tva = int(jm.group(1), 16)
                if tva in all_vas_map:
                    extra_vas.add(tva)
        kept_vas.update(extra_vas)
        blocks = [t for t in blocks if t[0] in kept_vas]
        print(
            f"[{tag}] PGO-fn pruned {orig_n:,} -> {len(blocks):,} blocks "
            f"({100*len(blocks)/max(1,orig_n):.1f}%, {len(hit_vas):,} hit -> {len(hit_fids)} fns) in {time.perf_counter()-t_pgo0:.1f}s",
            flush=True,
        )
    elif reachable_roots:
        from scripts.wasm_diet_helpers import prune_blocks_by_function_reachability
        orig_n = len(blocks)
        kept_vas = prune_blocks_by_function_reachability(
            drv, blocks, blk_pfx, arch, reachable_roots,
            raw_bytes=raw_binary_bytes, embedded_img_bytes=embedded_img_bytes,
            va_index=0, body_index=2, data_scan_bytes=data_scan_bytes,
        )
        blocks = [t for t in blocks if t[0] in kept_vas]
        print(f"[{tag}] fn-reachability pruned {orig_n:,} -> {len(blocks):,} blocks ({100*len(blocks)/max(1,orig_n):.1f}%)", flush=True)

    n_blocks = len(blocks)
    va_hex_width = len(blocks[0][1])
    shards: List[List[Tuple[int, str, str]]] = [
        blocks[i : i + blocks_per_shard] for i in range(0, n_blocks, blocks_per_shard)
    ]
    n_shards = len(shards)
    va_to_shard: Dict[int, int] = {}
    shard_ranges: List[Tuple[int, int]] = []
    for sidx, sblks in enumerate(shards):
        shard_ranges.append((sblks[0][0], sblks[-1][0]))
        for va, _, _ in sblks:
            va_to_shard[va] = sidx

    # Optional sound switch-entry pruning (used for large x86_64/arm64 binaries)
    switch_vas: set[int]
    if prune_switches:
        va_set = {va for va, _, _ in blocks}
        switch_vas = {drv.entry_va}
        for eva in drv.exports.values():
            if eva in va_set:
                switch_vas.add(eva)
        # Scan data sections for code pointers (respecting arch endianness!)
        raw_full = bytes(drv.image)
        base = drv.image_base
        sw_endian = "big" if arch in ("m68k", "ppc_be", "ppc", "mips_be", "s390x", "sparc", "sparc64") else "little"
        for sec in drv.sections:
            if sec.name in (".data", ".data.rel.ro", ".got", ".rodata", ".rdata", ".init_array", ".fini_array", ".pdata"):
                off = max(0, sec.vaddr - base)
                end = min(len(raw_full), off + sec.raw_size)
                for p in range(off, end - 7, 4):
                    v64 = int.from_bytes(raw_full[p : p + 8], sw_endian)
                    if v64 in va_set:
                        switch_vas.add(v64)
                    v32 = int.from_bytes(raw_full[p : p + 4], sw_endian)
                    if (v32 + base) in va_set:
                        switch_vas.add(v32 + base)
                    if v32 in va_set:
                        switch_vas.add(v32)
        jmp_re = re.compile(rf"(?:JANUS_MUSTTAIL\s+)?return\s+{re.escape(blk_pfx)}([0-9a-fA-F]+)\(c\);")
        const_va_re = re.compile(r"0x([0-9a-fA-F]{3,16})(?:ull|u)?\b")
        indirect_shards: set[int] = set()
        has_local_pred: set[int] = set()
        for va, _, body in blocks:
            sidx = va_to_shard[va]
            # Any block VA referenced as a constant (return addr, lea fn ptr, jump table) stays dispatchable!
            for rm in const_va_re.finditer(body):
                rva = int(rm.group(1), 16)
                if rva in va_set:
                    switch_vas.add(rva)
            for jm in jmp_re.finditer(body):
                tva = int(jm.group(1), 16)
                if va_to_shard.get(tva) != sidx:
                    switch_vas.add(tva)
                else:
                    has_local_pred.add(tva)
            if any(tok in body for tok in ("| br ", "| jmp r", "| jmp qword", "| jmp [", "| jmp (", "| jr ", "| jmpl", "| bctr", "| jalr ", "| bcr ", "| br ", "_dispatch(")):
                indirect_shards.update((sidx - 2, sidx - 1, sidx, sidx + 1, sidx + 2))
            if "| stp x29, x30" in body or "| endbr64" in body or "| push rbp" in body or "| bti" in body or "| paciasp" in body:
                switch_vas.add(va)
        for va, _, _ in blocks:
            if va not in has_local_pred or va_to_shard[va] in indirect_shards:
                switch_vas.add(va)
    else:
        switch_vas = {va for va, _, _ in blocks}

    # Build compact CFI allowlist (sorted uint32_t offsets from va_min -> 4 B/block instead of 8 B/block)
    sorted_vas = [va for va, _, _ in blocks]
    cfi_lo = sorted_vas[0]
    cfi_offs = [va - cfi_lo for va in sorted_vas]
    cfi_arr_lines = [f"static const uint32_t {prefix}_cfi_offs[{len(cfi_offs)}] = {{"]
    for i in range(0, len(cfi_offs), 10):
        cfi_arr_lines.append("  " + ",".join(f"0x{o:x}u" for o in cfi_offs[i : i + 10]) + ",")
    cfi_arr_lines.append("};")
    cfi_arr_c = "\n".join(cfi_arr_lines)

    # Compress guest image (preferring lifter-patched embedded image bytes when present, e.g. Alpha IAT thunks)
    raw_img = embedded_img_bytes if embedded_img_bytes is not None else bytes(drv.image)
    if trim_text:
        raw_img = _trim_non_data_sections(drv, raw_img)
    comp_img = lzss_compress(raw_img)

    print(
        f"[{tag}] arch={arch} blocks={n_blocks:,} shards={n_shards} switch_entries={len(switch_vas):,} "
        f"img={len(drv.image):,} -> lzss={len(comp_img):,} B ({100*len(comp_img)/max(1,len(drv.image)):.1f}%)",
        flush=True,
    )

    # Extract outlined helpers from header so ONLY main.c defines them (1 copy total!)
    outlined_bodies: List[str] = []
    seen_helpers: set[str] = set()

    def _extract_helper(m: re.Match[str]) -> str:
        ret_t, fn_name, params = m.group(1), m.group(2), m.group(3)
        if fn_name in seen_helpers:
            return f"extern {ret_t} {fn_name}({params});"
        seen_helpers.add(fn_name)
        body_part = m.group(0)[m.group(0).index("{") :]
        if rename_x64_mem_slow and fn_name.startswith("janus_x64_mem_"):
            outlined_bodies.append(f"static __attribute__((noinline)) {ret_t} {fn_name}_slow({params}) {body_part}")
        else:
            outlined_bodies.append(f"__attribute__((noinline)) {ret_t} {fn_name}({params}) {body_part}")
        return f"extern {ret_t} {fn_name}({params});"

    header_out = re.sub(outline_re, _extract_helper, header)

    # Extract static import table arrays from header so only main.c defines them
    imp_tables: List[str] = []
    for imp_pat in (
        rf"static const char \*const {re.escape(prefix)}_imports\[\d+\] = \{{[\s\S]*?\n\}};\n(?:#define {re.escape(prefix)}_import_names {re.escape(prefix)}_imports)?",
        rf"static const char \*const {re.escape(prefix)}_import_names\[\d+\] = \{{[\s\S]*?\n\}};",
    ):
        mi = re.search(imp_pat, header_out)
        if mi:
            imp_tables.append(mi.group(0))
            header_out = header_out[: mi.start()] + header_out[mi.end() :]

    # Make arch-specific static register arrays extern in common.h and defined once in main.c
    extra_globals_main = ""
    if arch == "x86_64" and re.search(r"^static\s+.*?uint64_t\s+janus_x64_xmm_lo\[16\]", header_out, re.M):
        header_out = re.sub(
            r"^static\s+.*?(uint64_t\s+janus_x64_xmm_(?:lo|hi)\[16\]).*?;",
            r"extern \1;",
            header_out,
            flags=re.M,
        )
        extra_globals_main = "uint64_t janus_x64_xmm_lo[16] = {0};\nuint64_t janus_x64_xmm_hi[16] = {0};\n"
    elif arch == "s390x":
        header_out = re.sub(
            r"^static\s+.*?(uint(?:32|64)_t\s+janus_s390x_(?:ctrl|ar|fpr)\[16\]).*?;",
            r"extern \1;",
            header_out,
            flags=re.M,
        )
        extra_globals_main = (
            "uint64_t janus_s390x_ctrl[16] = {0};\n"
            "uint32_t janus_s390x_ar[16] = {0};\n"
            "uint64_t janus_s390x_fpr[16] = {0};\n"
        )

    # Extract original dispatcher preamble (sentinel + import handling) and `<pfx>_call` tail!
    # Keep `<pfx>_call` and any `<pfx>_dispatch(c, target)` wrapper from `post_disp`
    m_disp_end = re.search(r"^\}", post_disp, re.M)
    assert m_disp_end, f"[{tag}] Could not find end of {disp_name}"
    orig_disp_body = post_disp[: m_disp_end.end()]
    call_wrappers = post_disp[m_disp_end.end() :]
    # Build the new compact dispatcher by replacing the giant switch / binary-search in orig_disp_body
    # with binary search over `shard_ranges`!
    m_sw = re.search(r"(\s*)(?:switch\s*\([^)]+\)\s*\{[\s\S]*|size_t\s+lo\s*=\s*0[\s\S]*)\Z", orig_disp_body[:-1])
    assert m_sw, f"[{tag}] Could not locate dispatch lookup inside {disp_name}"
    disp_prefix = orig_disp_body[: m_sw.start()]
    # Determine target variable name in disp_prefix (ARM32 Thumb uses `uint32_t t = target & ~1u;`)
    tvar = (
        "t"
        if "uint32_t t =" in disp_prefix
        else ("tgt" if "uint64_t tgt" in disp_prefix else ("target" if "target" in disp_prefix else pc_field))
    )
    disp_prefix = re.sub(rf"^static\s+(?:JANUS_NOINLINE\s+)?void\s+{re.escape(disp_name)}", f"__attribute__((noinline)) void {disp_name}", disp_prefix)
    disp_prefix = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{re.escape(disp_name)}\(c\);", f"__attribute__((musttail)) return {disp_name}(c);", disp_prefix)

    # Preserve any non-block import-thunk redirect cases (e.g. SPARC32/64 PLT iat_va -> IMPORT_BASE|idx)
    extra_imp_cases = "\n".join(
        f"    if (_tv == {m.group(1)}) {{ {pc_field} = ({pc_type})({m.group(2)}); __attribute__((musttail)) return {disp_name}(c); }}"
        for m in re.finditer(
            rf"case\s+(0x[0-9a-fA-F]+[uUlL]*):\s*{re.escape(pc_field)}\s*=\s*(0x[0-9a-fA-F]+[uUlL]*);\s*(?:JANUS_MUSTTAIL\s+)?return\s+{re.escape(disp_name)}\(c\);",
            orig_disp_body,
        )
    )

    range_lines = [
        f"  {{ 0x{lo:x}ull, 0x{hi:x}ull, {prefix}_shard_{sidx} }},"
        for sidx, (lo, hi) in enumerate(shard_ranges)
    ]
    trap_set = "c->bus->last_trap_target = _tv; " if arch in ("x86_64", "arm64", "riscv64", "alpha", "alpha_le", "ppc_be", "mips_be", "mips_le") else ""
    compact_disp_c = f"""
typedef void (*{prefix}_shard_fn_t)({cpu_t} *);
typedef struct {{ uint64_t lo; uint64_t hi; {prefix}_shard_fn_t fn; }} {prefix}_shard_range_t;
static const {prefix}_shard_range_t {prefix}_shard_ranges[{n_shards}] = {{
{chr(10).join(range_lines)}
}};

{disp_prefix}
    uint64_t _tv = (uint64_t)({tvar});
{extra_imp_cases}
    int _lo = 0, _hi = {n_shards - 1};
    while (_lo <= _hi) {{
        int _mid = (_lo + _hi) >> 1;
        if (_tv < {prefix}_shard_ranges[_mid].lo) _hi = _mid - 1;
        else if (_tv > {prefix}_shard_ranges[_mid].hi) _lo = _mid + 1;
        else {{
            {pc_field} = ({pc_type})_tv;
            __attribute__((musttail)) return {prefix}_shard_ranges[_mid].fn(c);
        }}
    }}
    if (c->bus) {{ c->bus->trap_count++; {trap_set}}}
    g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;
    c->halted = 1;
}}
{call_wrappers}
"""
    # Make `call_wrappers` clean if it called `JANUS_MUSTTAIL` or referenced stripped `<prefix>_image_bytes`
    compact_disp_c = compact_disp_c.replace("JANUS_MUSTTAIL return", "__attribute__((musttail)) return")
    compact_disp_c = compact_disp_c.replace(f"(void){prefix}_image_bytes;", "")

    # Patch harness tail: strip duplicate includes/u128, swap image copy to LZSS
    clean_tail = _strip_std_includes(_strip_duplicate_u128(tail_c))
    clean_tail = clean_tail.replace("/*__JANUS_LIFTED_PLACEHOLDER__*/", "")
    clean_tail = _patch_img_copy_to_lzss(clean_tail, prefix, upfx)

    # Emit files and compile with clang -Oz -mtail-call + safe wasm-opt -Oz (ZERO -tnh!)
    with tempfile.TemporaryDirectory(prefix=f"janus_cmp_{tag}_") as td:
        wdir = Path(td)
        common_h = [
            "#pragma once",
            "#include <stdint.h>",
            "#include <stddef.h>",
            "#include <stdbool.h>",
            "extern void *memset(void *, int, size_t);",
            "extern void *memcpy(void *, const void *, size_t);",
            "extern void *memmove(void *, const void *, size_t);",
            "extern int memcmp(const void *, const void *, size_t);",
            "extern size_t strlen(const char *);",
            "#define JANUS_NOINLINE __attribute__((noinline))",
            header_out,
            COMPACT_HARDEN_H,
            (
                f"extern __attribute__((cold, noinline)) int janus_harden_blk_trap({cpu_t} *c);\n"
                f"static inline int janus_harden_blk_tick({cpu_t} *c) {{\n"
                f"  if (__builtin_expect(\n"
                f"      (g_janus_harden.frame.head_canary != JANUS_HARDEN_CANARY_VALUE) |\n"
                f"      (g_janus_harden.frame.magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK)) |\n"
                f"      (g_janus_harden.frame.tail_canary != (~JANUS_HARDEN_CANARY_VALUE)) |\n"
                f"      (g_janus_harden.budget_enabled && (++g_janus_harden.steps > g_janus_harden.max_blocks)), 0))\n"
                f"    return janus_harden_blk_trap(c);\n"
                f"  c->block_count++;\n"
                f"  return 0;\n"
                f"}}"
                if inline_harden_tick
                else f"extern int janus_harden_blk_tick({cpu_t} *c);"
            ),
            f"extern void {disp_name}({cpu_t} *c);",
        ]
        packed_h = ""
        packed_c = ""
        if arch == "x86_64" and use_packed_x64_helpers:
            packed_h = (
                "extern uint8_t xr8(janus_x64_cpu_t *c, uint64_t a);\n"
                "extern uint16_t xr16(janus_x64_cpu_t *c, uint64_t a);\n"
                "extern uint32_t xr32(janus_x64_cpu_t *c, uint64_t a);\n"
                "extern uint64_t xr64(janus_x64_cpu_t *c, uint64_t a);\n"
                "extern void xw8(janus_x64_cpu_t *c, uint64_t a, uint8_t v);\n"
                "extern void xw16(janus_x64_cpu_t *c, uint64_t a, uint16_t v);\n"
                "extern void xw32(janus_x64_cpu_t *c, uint64_t a, uint32_t v);\n"
                "extern void xw64(janus_x64_cpu_t *c, uint64_t a, uint64_t v);\n"
                "extern uint64_t xa64(janus_x64_cpu_t *c, uint64_t a, uint64_t b);\n"
                "extern uint64_t xa32(janus_x64_cpu_t *c, uint64_t a, uint64_t b);\n"
                "extern uint64_t xa8(janus_x64_cpu_t *c, uint64_t a, uint64_t b);\n"
                "extern uint64_t xs64(janus_x64_cpu_t *c, uint64_t a, uint64_t b);\n"
                "extern uint64_t xs32(janus_x64_cpu_t *c, uint64_t a, uint64_t b);\n"
                "extern uint64_t xs8(janus_x64_cpu_t *c, uint64_t a, uint64_t b);\n"
                "extern uint64_t xl64(janus_x64_cpu_t *c, uint64_t r);\n"
                "extern uint64_t xl32(janus_x64_cpu_t *c, uint64_t r);\n"
                "extern uint64_t xl8(janus_x64_cpu_t *c, uint64_t r);\n"
                "extern void xld64(janus_x64_cpu_t *c, int db, int32_t off);\n"
                "extern void xld32(janus_x64_cpu_t *c, int db, int32_t off);\n"
                "extern void xst64(janus_x64_cpu_t *c, int sb, int32_t off);\n"
                "extern void xst32(janus_x64_cpu_t *c, int sb, int32_t off);\n"
                "extern void xpushr(janus_x64_cpu_t *c, int r);\n"
                "extern void xpopr(janus_x64_cpu_t *c, int r);\n"
                "extern void xret(janus_x64_cpu_t *c);\n"
                "extern void xzor32(janus_x64_cpu_t *c, int r);\n"
                "extern void xcmp64i(janus_x64_cpu_t *c, int r, int32_t imm);\n"
                "extern void xcmp32i(janus_x64_cpu_t *c, int r, uint32_t imm);\n"
                "extern void xcmp64r(janus_x64_cpu_t *c, int ab);\n"
                "extern void xcmp32r(janus_x64_cpu_t *c, int ab);\n"
            )
            packed_c = (
                "__attribute__((noinline)) uint8_t xr8(janus_x64_cpu_t *c, uint64_t a) { return janus_x64_mem_r8(c->bus, a); }\n"
                "__attribute__((noinline)) uint16_t xr16(janus_x64_cpu_t *c, uint64_t a) { return janus_x64_mem_r16(c->bus, a); }\n"
                "__attribute__((noinline)) uint32_t xr32(janus_x64_cpu_t *c, uint64_t a) { return janus_x64_mem_r32(c->bus, a); }\n"
                "__attribute__((noinline)) uint64_t xr64(janus_x64_cpu_t *c, uint64_t a) { return janus_x64_mem_r64(c->bus, a); }\n"
                "__attribute__((noinline)) void xw8(janus_x64_cpu_t *c, uint64_t a, uint8_t v) { janus_x64_mem_w8(c->bus, a, v); }\n"
                "__attribute__((noinline)) void xw16(janus_x64_cpu_t *c, uint64_t a, uint16_t v) { janus_x64_mem_w16(c->bus, a, v); }\n"
                "__attribute__((noinline)) void xw32(janus_x64_cpu_t *c, uint64_t a, uint32_t v) { janus_x64_mem_w32(c->bus, a, v); }\n"
                "__attribute__((noinline)) void xw64(janus_x64_cpu_t *c, uint64_t a, uint64_t v) { janus_x64_mem_w64(c->bus, a, v); }\n"
                "__attribute__((noinline)) uint64_t xa64(janus_x64_cpu_t *c, uint64_t a, uint64_t b) { return x64_add_flags(c, a, b, 0ull, 64); }\n"
                "__attribute__((noinline)) uint64_t xa32(janus_x64_cpu_t *c, uint64_t a, uint64_t b) { return x64_add_flags(c, a, b, 0ull, 32); }\n"
                "__attribute__((noinline)) uint64_t xa8(janus_x64_cpu_t *c, uint64_t a, uint64_t b) { return x64_add_flags(c, a, b, 0ull, 8); }\n"
                "__attribute__((noinline)) uint64_t xs64(janus_x64_cpu_t *c, uint64_t a, uint64_t b) { return x64_sub_flags(c, a, b, 0ull, 64); }\n"
                "__attribute__((noinline)) uint64_t xs32(janus_x64_cpu_t *c, uint64_t a, uint64_t b) { return x64_sub_flags(c, a, b, 0ull, 32); }\n"
                "__attribute__((noinline)) uint64_t xs8(janus_x64_cpu_t *c, uint64_t a, uint64_t b) { return x64_sub_flags(c, a, b, 0ull, 8); }\n"
                "__attribute__((noinline)) uint64_t xl64(janus_x64_cpu_t *c, uint64_t r) { return x64_logic_flags(c, r, 64); }\n"
                "__attribute__((noinline)) uint64_t xl32(janus_x64_cpu_t *c, uint64_t r) { return x64_logic_flags(c, r, 32); }\n"
                "__attribute__((noinline)) uint64_t xl8(janus_x64_cpu_t *c, uint64_t r) { return x64_logic_flags(c, r, 8); }\n"
                "__attribute__((noinline)) void xld64(janus_x64_cpu_t *c, int db, int32_t off) { c->r[db >> 4] = janus_x64_mem_r64(c->bus, c->r[db & 15] + (uint64_t)(int64_t)off); }\n"
                "__attribute__((noinline)) void xld32(janus_x64_cpu_t *c, int db, int32_t off) { c->r[db >> 4] = (uint64_t)janus_x64_mem_r32(c->bus, c->r[db & 15] + (uint64_t)(int64_t)off); }\n"
                "__attribute__((noinline)) void xst64(janus_x64_cpu_t *c, int sb, int32_t off) { janus_x64_mem_w64(c->bus, c->r[sb & 15] + (uint64_t)(int64_t)off, c->r[sb >> 4]); }\n"
                "__attribute__((noinline)) void xst32(janus_x64_cpu_t *c, int sb, int32_t off) { janus_x64_mem_w32(c->bus, c->r[sb & 15] + (uint64_t)(int64_t)off, (uint32_t)c->r[sb >> 4]); }\n"
                "__attribute__((noinline)) void xpushr(janus_x64_cpu_t *c, int r) { x64_push64(c, c->r[r]); }\n"
                "__attribute__((noinline)) void xpopr(janus_x64_cpu_t *c, int r) { c->r[r] = x64_pop64(c); }\n"
                f"__attribute__((noinline)) void xret(janus_x64_cpu_t *c) {{ c->rip = x64_pop64(c); __attribute__((musttail)) return {disp_name}(c); }}\n"
                "__attribute__((noinline)) void xzor32(janus_x64_cpu_t *c, int r) { c->r[r] = x64_logic_flags(c, 0ull, 32); }\n"
                "__attribute__((noinline)) void xcmp64i(janus_x64_cpu_t *c, int r, int32_t imm) { (void)x64_sub_flags(c, c->r[r], (uint64_t)(int64_t)imm, 0ull, 64); }\n"
                "__attribute__((noinline)) void xcmp32i(janus_x64_cpu_t *c, int r, uint32_t imm) { (void)x64_sub_flags(c, (uint32_t)c->r[r], (uint64_t)imm, 0ull, 32); }\n"
                "__attribute__((noinline)) void xcmp64r(janus_x64_cpu_t *c, int ab) { (void)x64_sub_flags(c, c->r[ab >> 4], c->r[ab & 15], 0ull, 64); }\n"
                "__attribute__((noinline)) void xcmp32r(janus_x64_cpu_t *c, int ab) { (void)x64_sub_flags(c, (uint32_t)c->r[ab >> 4], (uint32_t)c->r[ab & 15], 0ull, 32); }\n"
            )
        elif arch == "arm64":
            packed_h = (
                "extern void ld64_p(janus_arm64_cpu_t *c, int db, int32_t off);\n"
                "extern void ld32_p(janus_arm64_cpu_t *c, int db, int32_t off);\n"
                "extern void ld16_p(janus_arm64_cpu_t *c, int db, int32_t off);\n"
                "extern void ld8_p(janus_arm64_cpu_t *c, int db, int32_t off);\n"
                "extern void ldsw_p(janus_arm64_cpu_t *c, int db, int32_t off);\n"
                "extern void st64_p(janus_arm64_cpu_t *c, int sb, int32_t off);\n"
                "extern void st32_p(janus_arm64_cpu_t *c, int sb, int32_t off);\n"
                "extern void st16_p(janus_arm64_cpu_t *c, int sb, int32_t off);\n"
                "extern void st8_p(janus_arm64_cpu_t *c, int sb, int32_t off);\n"
                "extern void ldp64_p(janus_arm64_cpu_t *c, int d12b, int32_t off);\n"
                "extern void stp64_p(janus_arm64_cpu_t *c, int s12b, int32_t off);\n"
                "extern void stp64_pre(janus_arm64_cpu_t *c, int s12, int32_t off);\n"
                "extern void ldp64_post(janus_arm64_cpu_t *c, int d12, int32_t off);\n"
                "extern void cmp32_i(janus_arm64_cpu_t *c, int rn, uint32_t imm);\n"
                "extern void cmp32_r(janus_arm64_cpu_t *c, int nm);\n"
                "extern void cmp64_r(janus_arm64_cpu_t *c, int nm);\n"
                "extern void cmp64_i(janus_arm64_cpu_t *c, int rn, int32_t imm);\n"
            )
            packed_c = (
                "static inline uint64_t _ea_p(janus_arm64_cpu_t *c, int base, int32_t off) { return ((base == 31) ? c->sp : c->x[base]) + (uint64_t)(int64_t)off; }\n"
                "__attribute__((noinline)) void ld64_p(janus_arm64_cpu_t *c, int db, int32_t off) { int d = db >> 5, b = db & 31; uint64_t v = janus_arm64_mem_r64(c->bus, _ea_p(c, b, off)); if (d != 31) c->x[d] = v; }\n"
                "__attribute__((noinline)) void ld32_p(janus_arm64_cpu_t *c, int db, int32_t off) { int d = db >> 5, b = db & 31; uint32_t v = janus_arm64_mem_r32(c->bus, _ea_p(c, b, off)); if (d != 31) c->x[d] = (uint64_t)v; }\n"
                "__attribute__((noinline)) void ld16_p(janus_arm64_cpu_t *c, int db, int32_t off) { int d = db >> 5, b = db & 31; uint16_t v = janus_arm64_mem_r16(c->bus, _ea_p(c, b, off)); if (d != 31) c->x[d] = (uint64_t)v; }\n"
                "__attribute__((noinline)) void ld8_p(janus_arm64_cpu_t *c, int db, int32_t off) { int d = db >> 5, b = db & 31; uint8_t v = janus_arm64_mem_r8(c->bus, _ea_p(c, b, off)); if (d != 31) c->x[d] = (uint64_t)v; }\n"
                "__attribute__((noinline)) void ldsw_p(janus_arm64_cpu_t *c, int db, int32_t off) { int d = db >> 5, b = db & 31; int32_t v = (int32_t)janus_arm64_mem_r32(c->bus, _ea_p(c, b, off)); if (d != 31) c->x[d] = (uint64_t)(int64_t)v; }\n"
                "__attribute__((noinline)) void st64_p(janus_arm64_cpu_t *c, int sb, int32_t off) { int s = sb >> 5, b = sb & 31; janus_arm64_mem_w64(c->bus, _ea_p(c, b, off), (s == 31) ? 0ull : c->x[s]); }\n"
                "__attribute__((noinline)) void st32_p(janus_arm64_cpu_t *c, int sb, int32_t off) { int s = sb >> 5, b = sb & 31; janus_arm64_mem_w32(c->bus, _ea_p(c, b, off), (s == 31) ? 0u : (uint32_t)c->x[s]); }\n"
                "__attribute__((noinline)) void st16_p(janus_arm64_cpu_t *c, int sb, int32_t off) { int s = sb >> 5, b = sb & 31; janus_arm64_mem_w16(c->bus, _ea_p(c, b, off), (s == 31) ? 0u : (uint16_t)c->x[s]); }\n"
                "__attribute__((noinline)) void st8_p(janus_arm64_cpu_t *c, int sb, int32_t off) { int s = sb >> 5, b = sb & 31; janus_arm64_mem_w8(c->bus, _ea_p(c, b, off), (s == 31) ? 0u : (uint8_t)c->x[s]); }\n"
                "__attribute__((noinline)) void ldp64_p(janus_arm64_cpu_t *c, int d12b, int32_t off) { int d1=(d12b>>10)&31,d2=(d12b>>5)&31,b=d12b&31; uint64_t ea=_ea_p(c,b,off); uint64_t v1=janus_arm64_mem_r64(c->bus,ea),v2=janus_arm64_mem_r64(c->bus,ea+8ull); if(d1!=31)c->x[d1]=v1; if(d2!=31)c->x[d2]=v2; }\n"
                "__attribute__((noinline)) void stp64_p(janus_arm64_cpu_t *c, int s12b, int32_t off) { int s1=(s12b>>10)&31,s2=(s12b>>5)&31,b=s12b&31; uint64_t ea=_ea_p(c,b,off); janus_arm64_mem_w64(c->bus,ea,(s1==31)?0ull:c->x[s1]); janus_arm64_mem_w64(c->bus,ea+8ull,(s2==31)?0ull:c->x[s2]); }\n"
                "__attribute__((noinline)) void stp64_pre(janus_arm64_cpu_t *c, int s12, int32_t off) { int s1=(s12>>5)&31,s2=s12&31; uint64_t ea=c->sp+(uint64_t)(int64_t)off; janus_arm64_mem_w64(c->bus,ea,(s1==31)?0ull:c->x[s1]); janus_arm64_mem_w64(c->bus,ea+8ull,(s2==31)?0ull:c->x[s2]); c->sp=ea; }\n"
                "__attribute__((noinline)) void ldp64_post(janus_arm64_cpu_t *c, int d12, int32_t off) { int d1=(d12>>5)&31,d2=d12&31; uint64_t ea=c->sp; uint64_t v1=janus_arm64_mem_r64(c->bus,ea),v2=janus_arm64_mem_r64(c->bus,ea+8ull); c->sp=ea+(uint64_t)(int64_t)off; if(d1!=31)c->x[d1]=v1; if(d2!=31)c->x[d2]=v2; }\n"
                "__attribute__((noinline)) void cmp32_i(janus_arm64_cpu_t *c, int rn, uint32_t imm) { (void)a64_sub32_flags(c, (rn==31)?0u:(uint32_t)c->x[rn], imm); }\n"
                "__attribute__((noinline)) void cmp32_r(janus_arm64_cpu_t *c, int nm) { int rn=nm>>5,rm=nm&31; (void)a64_sub32_flags(c,(rn==31)?0u:(uint32_t)c->x[rn],(rm==31)?0u:(uint32_t)c->x[rm]); }\n"
                "__attribute__((noinline)) void cmp64_r(janus_arm64_cpu_t *c, int nm) { int rn=nm>>5,rm=nm&31; (void)a64_sub64_flags(c,(rn==31)?0ull:c->x[rn],(rm==31)?0ull:c->x[rm]); }\n"
                "__attribute__((noinline)) void cmp64_i(janus_arm64_cpu_t *c, int rn, int32_t imm) { (void)a64_sub64_flags(c,(rn==31)?0ull:c->x[rn],(uint64_t)(int64_t)imm); }\n"
            )
        common_h.append(packed_h)
        if _pgo_instrument_n > 0:
            common_h.append(f"extern uint8_t janus_pgo_hit[{_pgo_instrument_n}];")
        for sidx in range(n_shards):
            common_h.append(f"extern void {prefix}_shard_{sidx}({cpu_t} *c);")
        (wdir / "common.h").write_text("\n".join(common_h) + "\n", encoding="utf-8")

        jmp_re = re.compile(rf"JANUS_MUSTTAIL\s+return\s+{re.escape(blk_pfx)}([0-9a-fA-F]+)\(c\);")
        # Also match non-MUSTTAIL calls used by m68k/sparc/ppc/mips/alpha (`return P_xxxx(c);` or `<pfx>_dispatch(c, ...)`!)
        plain_jmp_re = re.compile(rf"(?:JANUS_MUSTTAIL\s+)?return\s+{re.escape(blk_pfx)}([0-9a-fA-F]+)\(c\);")
        call_blk_re = re.compile(rf"\b{re.escape(blk_pfx)}([0-9a-fA-F]+)\(c\);")
        disp_call_re = re.compile(rf"(?:JANUS_MUSTTAIL\s+)?return\s+{re.escape(disp_name)}\(c\);")
        disp2_re = re.compile(rf"{re.escape(prefix)}_dispatch\(c,\s*([^)]+)\);")

        def _rewrite_body(body: str, my_va: int, my_shard: int) -> str:
            body = body.replace("c->block_count++;", "", 1)

            if arch == "x86_64" and use_packed_x64_helpers:
                def _xp(a: str, b: str) -> str:
                    return str((int(a) << 4) | int(b))
                def _xo32(h: str | None) -> str:
                    if not h: return "0"
                    v = int(h, 16)
                    if v >= (1 << 63): v -= (1 << 64)
                    return str(v)
                def _xfit(h: str | None) -> bool:
                    if not h: return True
                    v = int(h, 16)
                    if v >= (1 << 63): v -= (1 << 64)
                    return -(1 << 31) <= v < (1 << 31)
                def _xfit_u32(h: str) -> bool:
                    return int(h, 16) <= 0xFFFFFFFF
                # Fold highest-frequency x86-64 load/store/push/pop/ret/xor/cmp sequences BEFORE generic mem helpers
                body = re.sub(
                    r"x64_w64\(c,\s*(\d+),\s*\(uint64_t\)\(janus_x64_mem_r64\(c->bus,\s*\(uint64_t\)\(\(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)\)\)\);",
                    lambda m: f"xld64(c, {_xp(m.group(1), m.group(2))}, {_xo32(m.group(3))});" if _xfit(m.group(3)) else m.group(0),
                    body,
                )
                body = re.sub(
                    r"x64_w32\(c,\s*(\d+),\s*\(uint32_t\)\(\(uint64_t\)janus_x64_mem_r32\(c->bus,\s*\(uint64_t\)\(\(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)\)\)\);",
                    lambda m: f"xld32(c, {_xp(m.group(1), m.group(2))}, {_xo32(m.group(3))});" if _xfit(m.group(3)) else m.group(0),
                    body,
                )
                body = re.sub(
                    r"janus_x64_mem_w64\(c->bus,\s*\(uint64_t\)\(\(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\),\s*\(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\)\);",
                    lambda m: f"xst64(c, {_xp(m.group(3), m.group(1))}, {_xo32(m.group(2))});" if _xfit(m.group(2)) else m.group(0),
                    body,
                )
                body = re.sub(
                    r"janus_x64_mem_w32\(c->bus,\s*\(uint64_t\)\(\(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\),\s*\(uint32_t\)\(\(uint64_t\)x64_r32\(c,\s*(\d+)\)\)\);",
                    lambda m: f"xst32(c, {_xp(m.group(3), m.group(1))}, {_xo32(m.group(2))});" if _xfit(m.group(2)) else m.group(0),
                    body,
                )
                body = re.sub(r"x64_push64\(c,\s*x64_r64\(c,\s*(\d+)\)\);", r"xpushr(c, \1);", body)
                body = re.sub(r"x64_w64\(c,\s*(\d+),\s*\(uint64_t\)\(x64_pop64\(c\)\)\);", r"xpopr(c, \1);", body)
                body = re.sub(
                    rf"c->rip = x64_pop64\(c\);\s*JANUS_MUSTTAIL return {re.escape(disp_name)}\(c\);",
                    "__attribute__((musttail)) return xret(c);",
                    body,
                )
                body = re.sub(
                    r"\{\s*uint64_t _a = \(uint64_t\)x64_r32\(c,\s*(\d+)\);\s*uint64_t _b = \(uint64_t\)x64_r32\(c,\s*\1\);\s*uint64_t _r = x64_logic_flags\(c,\s*_a \^ _b,\s*32\);\s*\(void\)_r;\s*x64_w32\(c,\s*\1,\s*\(uint32_t\)\(_r\)\);\s*\}",
                    r"xzor32(c, \1);",
                    body,
                )
                body = re.sub(
                    r"\{\s*uint64_t _a = \(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\);\s*uint64_t _b = \(uint64_t\)\(0x([0-9a-fA-F]+)ull\);\s*\(void\)x64_sub_flags\(c,\s*_a,\s*_b,\s*0ull,\s*64\);\s*\}",
                    lambda m: f"xcmp64i(c, {m.group(1)}, {_xo32(m.group(2))});" if _xfit(m.group(2)) else m.group(0),
                    body,
                )
                body = re.sub(
                    r"\{\s*uint64_t _a = \(uint64_t\)x64_r32\(c,\s*(\d+)\);\s*uint64_t _b = \(uint64_t\)\(0x([0-9a-fA-F]+)ull\);\s*\(void\)x64_sub_flags\(c,\s*_a,\s*_b,\s*0ull,\s*32\);\s*\}",
                    lambda m: f"xcmp32i(c, {m.group(1)}, 0x{m.group(2)}u);" if _xfit_u32(m.group(2)) else m.group(0),
                    body,
                )
                body = re.sub(
                    r"\{\s*uint64_t _a = \(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\);\s*uint64_t _b = \(uint64_t\)\(x64_r64\(c,\s*(\d+)\)\);\s*\(void\)x64_sub_flags\(c,\s*_a,\s*_b,\s*0ull,\s*64\);\s*\}",
                    lambda m: f"xcmp64r(c, {_xp(m.group(1), m.group(2))});",
                    body,
                )
                body = re.sub(
                    r"\{\s*uint64_t _a = \(uint64_t\)x64_r32\(c,\s*(\d+)\);\s*uint64_t _b = \(uint64_t\)x64_r32\(c,\s*(\d+)\);\s*\(void\)x64_sub_flags\(c,\s*_a,\s*_b,\s*0ull,\s*32\);\s*\}",
                    lambda m: f"xcmp32r(c, {_xp(m.group(1), m.group(2))});",
                    body,
                )
                body = body.replace("janus_x64_mem_r8(c->bus,", "xr8(c,")
                body = body.replace("janus_x64_mem_r16(c->bus,", "xr16(c,")
                body = body.replace("janus_x64_mem_r32(c->bus,", "xr32(c,")
                body = body.replace("janus_x64_mem_r64(c->bus,", "xr64(c,")
                body = body.replace("janus_x64_mem_w8(c->bus,", "xw8(c,")
                body = body.replace("janus_x64_mem_w16(c->bus,", "xw16(c,")
                body = body.replace("janus_x64_mem_w32(c->bus,", "xw32(c,")
                body = body.replace("janus_x64_mem_w64(c->bus,", "xw64(c,")
                body = re.sub(r"x64_add_flags\(c,\s*([^,]+),\s*([^,]+),\s*0ull,\s*(64|32|8)\)", r"xa\3(c, \1, \2)", body)
                body = re.sub(r"x64_sub_flags\(c,\s*([^,]+),\s*([^,]+),\s*0ull,\s*(64|32|8)\)", r"xs\3(c, \1, \2)", body)
                body = re.sub(r"x64_logic_flags\(c,\s*([^,]+),\s*(64|32|8)\)", r"xl\2(c, \1)", body)
            elif arch == "arm64":
                def _p2(a: str, b: str) -> str:
                    return str((int(a) << 5) | int(b))
                def _p3(a: str, b: str, d: str) -> str:
                    return str((int(a) << 10) | (int(b) << 5) | int(d))
                def _o32(h: str | None) -> str:
                    if not h: return "0"
                    v = int(h, 16)
                    if v >= (1 << 63): v -= (1 << 64)
                    return str(v)
                def _fit(h: str | None) -> bool:
                    if not h: return True
                    v = int(h, 16)
                    if v >= (1 << 63): v -= (1 << 64)
                    return -(1 << 31) <= v < (1 << 31)
                def _mls(fn: str, r: str, b: str | None, ho: str | None, orig: str) -> str:
                    return f"{fn}(c, {_p2(r, b or '31')}, {_o32(ho)});" if _fit(ho) else orig
                def _mlsp(fn: str, r1: str, r2: str, b: str | None, ho: str | None, orig: str) -> str:
                    return f"{fn}(c, {_p3(r1, r2, b or '31')}, {_o32(ho)});" if _fit(ho) else orig
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint64_t _v = janus_arm64_mem_r64\(c->bus,\s*_ea\);\s*a64_w\(c,\s*(\d+),\s*_v\);\s*\}", lambda m: _mls("ld64_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint32_t _v = (?:\(uint32_t\))?janus_arm64_mem_r32\(c->bus,\s*_ea\);\s*a64_w32\(c,\s*(\d+),\s*_v\);\s*\}", lambda m: _mls("ld32_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*(?:uint8_t|uint32_t) _v = (?:\(uint32_t\))?janus_arm64_mem_r8\(c->bus,\s*_ea\);\s*a64_w32\(c,\s*(\d+),\s*(?:\(uint32_t\))?_v\);\s*\}", lambda m: _mls("ld8_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*(?:uint16_t|uint32_t) _v = (?:\(uint32_t\))?janus_arm64_mem_r16\(c->bus,\s*_ea\);\s*a64_w32\(c,\s*(\d+),\s*(?:\(uint32_t\))?_v\);\s*\}", lambda m: _mls("ld16_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*(?:int64_t|uint64_t) _v = \(uint64_t\)\(int64_t\)\(int32_t\)janus_arm64_mem_r32\(c->bus,\s*_ea\);\s*a64_w\(c,\s*(\d+),\s*_v\);\s*\}", lambda m: _mls("ldsw_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w64\(c->bus,\s*_ea,\s*a64_r\(c,\s*(\d+)\)\);\s*\}", lambda m: _mls("st64_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w32\(c->bus,\s*_ea,\s*a64_r32\(c,\s*(\d+)\)\);\s*\}", lambda m: _mls("st32_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w16\(c->bus,\s*_ea,\s*\(uint16_t\)a64_r32\(c,\s*(\d+)\)\);\s*\}", lambda m: _mls("st16_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w8\(c->bus,\s*_ea,\s*\(uint8_t\)a64_r32\(c,\s*(\d+)\)\);\s*\}", lambda m: _mls("st8_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"a64_w\(c,\s*(\d+),\s*janus_arm64_mem_r64\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);", lambda m: _mls("ld64_p", m.group(1), m.group(2), m.group(3), m.group(0)), body)
                body = re.sub(r"a64_w32\(c,\s*(\d+),\s*(?:\(uint32_t\))?janus_arm64_mem_r32\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);", lambda m: _mls("ld32_p", m.group(1), m.group(2), m.group(3), m.group(0)), body)
                body = re.sub(r"janus_arm64_mem_w64\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?,\s*a64_r\(c,\s*(\d+)\)\);", lambda m: _mls("st64_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"janus_arm64_mem_w32\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?,\s*a64_r32\(c,\s*(\d+)\)\);", lambda m: _mls("st32_p", m.group(3), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _base = c->sp;\s*uint64_t _ea = _base \+ 0x([0-9a-fA-F]+)ull;\s*uint64_t _v1 = a64_r\(c,\s*(\d+)\);\s*uint64_t _v2 = a64_r\(c,\s*(\d+)\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea,\s*_v1\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea \+ 8ull,\s*_v2\);\s*c->sp = _ea;\s*\}", lambda m: f"stp64_pre(c, {_p2(m.group(2), m.group(3))}, {_o32(m.group(1))});" if _fit(m.group(1)) else m.group(0), body)
                body = re.sub(r"\{\s*uint64_t _base = c->sp;\s*uint64_t _ea = _base;\s*uint64_t _v1 = janus_arm64_mem_r64\(c->bus,\s*_ea\);\s*uint64_t _v2 = janus_arm64_mem_r64\(c->bus,\s*_ea \+ 8ull\);\s*c->sp = \(_base \+ 0x([0-9a-fA-F]+)ull\);\s*a64_w\(c,\s*(\d+),\s*_v1\);\s*a64_w\(c,\s*(\d+),\s*_v2\);\s*\}", lambda m: f"ldp64_post(c, {_p2(m.group(2), m.group(3))}, {_o32(m.group(1))});" if _fit(m.group(1)) else m.group(0), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint64_t _v1 = janus_arm64_mem_r64\(c->bus,\s*_ea\);\s*uint64_t _v2 = janus_arm64_mem_r64\(c->bus,\s*_ea \+ 8ull\);\s*a64_w\(c,\s*(\d+),\s*_v1\);\s*a64_w\(c,\s*(\d+),\s*_v2\);\s*\}", lambda m: _mlsp("ldp64_p", m.group(3), m.group(4), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint64_t _v1 = a64_r\(c,\s*(\d+)\);\s*uint64_t _v2 = a64_r\(c,\s*(\d+)\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea,\s*_v1\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea \+ 8ull,\s*_v2\);\s*\}", lambda m: _mlsp("stp64_p", m.group(3), m.group(4), m.group(1), m.group(2), m.group(0)), body)
                body = re.sub(r"\(void\)\(a64_sub32_flags\(c,\s*a64_r32\(c,\s*(\d+)\),\s*0x([0-9a-fA-F]+)u?\)\);", r"cmp32_i(c, \1, 0x\2u);", body)
                body = re.sub(r"\(void\)\(a64_sub32_flags\(c,\s*a64_r32\(c,\s*(\d+)\),\s*a64_r32\(c,\s*(\d+)\)\)\);", lambda m: f"cmp32_r(c, {_p2(m.group(1), m.group(2))});", body)
                body = re.sub(r"\(void\)\(a64_sub64_flags\(c,\s*a64_r\(c,\s*(\d+)\),\s*a64_r\(c,\s*(\d+)\)\)\);", lambda m: f"cmp64_r(c, {_p2(m.group(1), m.group(2))});", body)
                body = re.sub(r"\(void\)\(a64_sub64_flags\(c,\s*a64_r\(c,\s*(\d+)\),\s*0x([0-9a-fA-F]+)ull\)\);", lambda m: f"cmp64_i(c, {m.group(1)}, {_o32(m.group(2))});" if _fit(m.group(2)) else m.group(0), body)

            def _repl_target(m: re.Match[str]) -> str:
                tva = int(m.group(1), 16)
                ts = va_to_shard.get(tva)
                if ts == my_shard:
                    if tva <= my_va:
                        return f"{{ if (__builtin_expect(janus_harden_blk_tick(c), 0)) return; goto L_{tva:0{va_hex_width}x}; }}"
                    return f"goto L_{tva:0{va_hex_width}x};"
                if ts is not None:
                    return f"{{ {pc_field} = 0x{tva:x}ull; __attribute__((musttail)) return {prefix}_shard_{ts}(c); }}"
                return f"{{ {pc_field} = 0x{tva:x}ull; __attribute__((musttail)) return {disp_name}(c); }}"

            body = plain_jmp_re.sub(_repl_target, body)
            body = call_blk_re.sub(lambda m: _repl_target(m), body)
            body = disp_call_re.sub(f"__attribute__((musttail)) return {disp_name}(c);", body)
            if disp_name != f"{prefix}_dispatch":
                body = disp2_re.sub(
                    lambda m: f"{{ {pc_field} = ({pc_type})({m.group(1)}); __attribute__((musttail)) return {disp_name}(c); }}",
                    body,
                )
            return body

        va_to_idx = {va: idx for idx, (va, _, _) in enumerate(blocks)} if _pgo_instrument_n > 0 else {}
        shard_files: List[Path] = []
        per_tu = max(1, (n_shards + tu_count - 1) // tu_count)
        for tidx in range(0, n_shards, per_tu):
            tp = wdir / f"s_{tidx // per_tu:02d}.c"
            lines = ['#include "common.h"\n']
            for sidx in range(tidx, min(n_shards, tidx + per_tu)):
                sblks = shards[sidx]
                s_lo = sblks[0][0]
                is_fixed4 = arch in ("arm64", "sparc", "sparc64", "ppc", "ppc_be", "mips", "mips_be", "mips_le", "alpha", "alpha_le")
                lines.append(f"__attribute__((noinline)) void {prefix}_shard_{sidx}({cpu_t} *c) {{")
                lines.append("  if (__builtin_expect(janus_harden_blk_tick(c), 0)) return;")
                if is_fixed4:
                    lines.append(f"  switch ((uint32_t)((uint64_t){pc_field} - 0x{s_lo:x}ull) >> 2) {{")
                    for va, hex_va, _ in sblks:
                        if va in switch_vas:
                            lines.append(f"    case {(va - s_lo) >> 2}u: goto L_{va:0{va_hex_width}x};")
                else:
                    lines.append(f"  switch ((uint64_t){pc_field}) {{")
                    for va, hex_va, _ in sblks:
                        if va in switch_vas:
                            lines.append(f"    case 0x{va:x}ull: goto L_{va:0{va_hex_width}x};")
                lines.append(f"    default: {{ if (c->bus) {{ c->bus->trap_count++; {trap_set.replace('_tv', f'(uint64_t){pc_field}')}}} g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; c->halted = 1; return; }}")
                lines.append("  }")
                for va, hex_va, raw_body in sblks:
                    lines.append(f"L_{va:0{va_hex_width}x}: {{")
                    if _pgo_instrument_n > 0:
                        lines.append(f"  janus_pgo_hit[{va_to_idx[va]}] = 1u;")
                    lines.append(_rewrite_body(raw_body, va, sidx))
                    lines.append("}")
                lines.append("}\n")
            tp.write_text("\n".join(lines), encoding="utf-8")
            shard_files.append(tp)

        pgo_main_c = (
            f'uint8_t janus_pgo_hit[{_pgo_instrument_n}] = {{0}};\n'
            f'__attribute__((visibility("default"))) uint32_t janus_pgo_ptr(void) {{ return (uint32_t)(uintptr_t)janus_pgo_hit; }}\n'
            f'__attribute__((visibility("default"))) uint32_t janus_pgo_len(void) {{ return {_pgo_instrument_n}u; }}\n'
            if _pgo_instrument_n > 0
            else ""
        )

        main_c = f"""
#include "common.h"
{main_extra_prefix}
{pgo_main_c}
janus_harden_state_t g_janus_harden = {{0}};
{extra_globals_main}
{COMPACT_HARDEN_C}

{cfi_arr_c}

static inline int janus_harden_cfi_valid(uint64_t target_pc) {{
    if (target_pc < 0x{cfi_lo:x}ull) return 0;
    uint64_t diff = target_pc - 0x{cfi_lo:x}ull;
    if (diff > 0xFFFFFFFFull) return 0;
    uint32_t key = (uint32_t)diff;
    size_t lo = 0u, hi = {len(cfi_offs)}u;
    while (lo < hi) {{
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t v = {prefix}_cfi_offs[mid];
        if (v == key) return 1;
        if (v < key) lo = mid + 1u;
        else hi = mid;
    }}
    return 0;
}}

__attribute__((cold, noinline)) int janus_harden_blk_trap({cpu_t} *c) {{
    if (janus_harden_check_canary(&g_janus_harden.frame) != JANUS_HARDEN_OK) {{
        c->halted = 1;
        return 1;
    }}
    g_janus_harden.last_error = JANUS_HARDEN_ERR_LOOP_BUDGET;
    g_janus_harden.fault_count++;
    c->halted = 1;
    return 1;
}}

{"" if inline_harden_tick else f"""__attribute__((noinline)) int janus_harden_blk_tick({cpu_t} *c) {{
    if (__builtin_expect(janus_harden_check_canary(&g_janus_harden.frame) != JANUS_HARDEN_OK, 0)) {{
        c->halted = 1;
        return 1;
    }}
    c->block_count++;
    if (__builtin_expect(janus_harden_step_budget(&g_janus_harden.steps, g_janus_harden.max_blocks) != JANUS_HARDEN_OK, 0)) {{
        c->halted = 1;
        return 1;
    }}
    return 0;
}}"""}

{FREESTANDING_LIBC_U128_C}
{LZSS_DECOMP_C}
{chr(10).join(outlined_bodies)}
{packed_c}
{chr(10).join(imp_tables)}
{_emit_c_byte_array(f"{prefix}_image_lzss", comp_img)}

{compact_disp_c}

{clean_tail}
"""
        main_p = wdir / "main.c"
        main_p.write_text(main_c, encoding="utf-8")

        all_c = [main_p, *shard_files]

        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run(
                [
                    clang, "--target=wasm32", clang_opt, "-mtail-call", "-fno-builtin",
                    "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                    "-ffunction-sections", "-fdata-sections", "-w",
                    *(extra_cflags or []),
                    "-c", str(cf), "-o", str(of),
                ],
                check=True,
            )
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            objs = list(ex.map(_cc, all_c))
        if extra_objs:
            objs.extend(extra_objs)

        linked = wdir / f"{tag}_linked.wasm"
        subprocess.run(
            [
                clang, "--target=wasm32", clang_opt, "-mtail-call", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--gc-sections", "-Wl,--strip-all",
                f"-Wl,--initial-memory={initial_mem}", f"-Wl,--max-memory={max_mem}",
                *[str(o) for o in objs], "-o", str(linked),
            ],
            check=True,
        )
        if wasm_opt_level == "NONE":
            raw_opt = linked.read_bytes()
        else:
            opt_p = wdir / f"{tag}_opt.wasm"
            opt_cmd = [
                wasm_opt, wasm_opt_level,
                "--enable-bulk-memory", "--enable-sign-ext", "--enable-nontrapping-float-to-int",
                "--enable-mutable-globals", "--enable-simd", "--enable-tail-call",
                "--enable-reference-types", "--enable-multivalue",
                "--low-memory-unused", "--duplicate-function-elimination",
                "--vacuum", "--dce",
                "--strip-debug", "--strip-producers",
            ]
            if linked.stat().st_size <= 4_500_000:
                opt_cmd.append("--merge-similar-functions")
            for _fl in opt_cmd:
                assert _fl not in ("-tnh", "--traps-never-happen"), f"Forbidden flag {_fl}"
            opt_cmd.extend([str(linked), "-o", str(opt_p)])
            subprocess.run(opt_cmd, check=True)
            raw_opt = opt_p.read_bytes()
        gz_opt = len(gzip.compress(raw_opt, compresslevel=6))
        old_sz = out_wasm.stat().st_size if out_wasm.is_file() else 0
        cand_path = out_wasm.with_suffix(".wasm.cand")
        cand_path.write_bytes(raw_opt)
        res = {
            "tag": tag,
            "file": out_wasm.name,
            "cand_path": str(cand_path),
            "old_bytes": old_sz,
            "new_bytes": len(raw_opt),
            "saved_mb": round((old_sz - len(raw_opt)) / 1048576, 2),
            "new_mb": round(len(raw_opt) / 1048576, 2),
            "gzip_kb": round(gz_opt / 1024, 1),
            "sha256": hashlib.sha256(raw_opt).hexdigest(),
            "elapsed_sec": round(time.perf_counter() - t0, 1),
        }
        print(
            f"[BUILT] {out_wasm.name}: {old_sz/1048576:.2f} MB -> {len(raw_opt)/1048576:.2f} MB "
            f"(saved {res['saved_mb']:.2f} MB, {res['gzip_kb']} KB gz) in {res['elapsed_sec']}s",
            flush=True,
        )
        return res


def _build_zstd16_harness_tail(drv: Any) -> str:
    exps = drv.exports
    return f'''
#define WASM_EXPORT __attribute__((visibility("default")))
static uint8_t g_img_ram[ZSTD16_IMAGE_SIZE];
static uint8_t g_stack_ram[256 * 1024];
static uint8_t g_data[65536];
static uint8_t g_heap[16 * 1024 * 1024];
static size_t g_heap_off = 32;
static uint8_t g_tmp_copy[256 * 1024];

static uint8_t g_in_buf[65536];
static uint8_t g_cmp_buf[70000];
static uint8_t g_out_buf[65536];
static char g_err_buf[256];
static uint32_t g_cmp_len = 0, g_out_len = 0, g_err_len = 0, g_ver = 0;
static int32_t g_is_err = 0;
static uint32_t g_blocks = 0, g_libc_calls = 0, g_faults = 0;

static const uint64_t STACK_BASE = 0x40000000ull;
static const uint64_t DATA_BASE  = 0x50000000ull;
static const uint64_t TLS_BASE   = 0x50008000ull;
static const uint64_t HEAP_BASE  = 0x60000000ull;

static int z_streq(const char *a, const char *b) {{ while (*a && *a == *b) {{ a++; b++; }} return *a == *b; }}
static const char *z_strip(const char *s) {{ if (!s) return ""; for (const char *p = s; *p; ++p) if (*p == '!') return p + 1; return s; }}

static uint64_t z_alloc(size_t sz) {{
    size_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_heap)) return 0;
    *(uint64_t *)(g_heap + off - 16u) = (uint64_t)sz;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}

static void on_zstd_imp(janus_x64_cpu_t *c, uint32_t idx) {{
    g_libc_calls++;
    const char *fn = z_strip(idx < ZSTD16_IMPORT_COUNT ? zstd16_import_names[idx] : "");
    uint64_t a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX];
    uint64_t ret = 0;
    if (z_streq(fn, "malloc")) ret = z_alloc((size_t)a0);
    else if (z_streq(fn, "calloc")) ret = z_alloc((size_t)(a0 * a1));
    else if (z_streq(fn, "realloc")) {{
        uint64_t np = z_alloc((size_t)a1);
        if (a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap) && np) {{
            size_t osz = (size_t)*(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
            size_t cp = osz < (size_t)a1 ? osz : (size_t)a1;
            memcpy(g_heap + (np - HEAP_BASE), g_heap + (a0 - HEAP_BASE), cp);
        }}
        ret = np;
    }} else if (z_streq(fn, "memcpy") || z_streq(fn, "memmove")) {{
        size_t n = (size_t)a2;
        if (n > 0 && n <= sizeof(g_tmp_copy)) {{
            for (size_t i = 0; i < n; ++i) g_tmp_copy[i] = janus_x64_mem_r8(c->bus, a1 + i);
            for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(c->bus, a0 + i, g_tmp_copy[i]);
        }} else if (n > 0) {{
            if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(c->bus, a0 + i, janus_x64_mem_r8(c->bus, a1 + i)); }}
            else {{ for (size_t i = n; i > 0; --i) janus_x64_mem_w8(c->bus, a0 + i - 1, janus_x64_mem_r8(c->bus, a1 + i - 1)); }}
        }}
        ret = a0;
    }} else if (z_streq(fn, "memset")) {{
        for (size_t i = 0; i < (size_t)a2; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)a1);
        ret = a0;
    }} else if (z_streq(fn, "memcmp")) {{
        int d = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{
            uint8_t b1 = janus_x64_mem_r8(c->bus, a0 + i), b2 = janus_x64_mem_r8(c->bus, a1 + i);
            if (b1 != b2) {{ d = (int)b1 - (int)b2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (z_streq(fn, "strlen")) {{
        size_t n = 0; while (janus_x64_mem_r8(c->bus, a0 + n)) n++; ret = n;
    }} else if (z_streq(fn, "__stack_chk_fail") || z_streq(fn, "abort")) {{
        c->halted = 1; return;
    }}
    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}

static uint64_t call_zstd(janus_x64_cpu_t *c, uint64_t va, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {{
    c->r[X64_RSP] = STACK_BASE + sizeof(g_stack_ram) - 0x2000ull;
    c->r[X64_RDI] = a0; c->r[X64_RSI] = a1; c->r[X64_RDX] = a2; c->r[X64_RCX] = a3; c->r[X64_R8] = a4;
    zstd16_call(c, va);
    return c->r[X64_RAX];
}}

WASM_EXPORT uint32_t janus_wasm_get_input_ptr(void) {{ return (uint32_t)(uintptr_t)g_in_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_input_cap(void) {{ return (uint32_t)sizeof(g_in_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_version(void) {{ return g_ver; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_ptr(void) {{ return (uint32_t)(uintptr_t)g_cmp_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_len(void) {{ return g_cmp_len; }}
WASM_EXPORT uint32_t janus_wasm_get_out_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_out_len(void) {{ return g_out_len; }}
WASM_EXPORT uint32_t janus_wasm_get_err_ptr(void) {{ return (uint32_t)(uintptr_t)g_err_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_err_len(void) {{ return g_err_len; }}
WASM_EXPORT int32_t  janus_wasm_get_is_error(void) {{ return g_is_err; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_libc_calls(void) {{ return g_libc_calls; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_zstd(uint32_t in_len, int32_t level, int32_t corrupt_flag) {{
    if (in_len > 60000u) in_len = 60000u;
    memcpy(g_img_ram, zstd16_image_bytes, ZSTD16_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_data, 0, sizeof(g_data));
    g_heap_off = 32; g_libc_calls = 0; g_cmp_len = 0; g_out_len = 0; g_err_len = 0; g_err_buf[0] = 0; g_is_err = 0;

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, ZSTD16_IMAGE_BASE, ZSTD16_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, STACK_BASE, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.fs_base = TLS_BASE; cpu.on_import = on_zstd_imp;
    janus_x64_mem_w64(&bus, TLS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);
    janus_harden_reset();
    janus_harden_set_max_blocks(100000000ull);

    g_ver = (uint32_t)call_zstd(&cpu, {hex(exps["ZSTD_versionNumber"])}ull, 0,0,0,0,0);
    uint64_t src_va = z_alloc(in_len + 16u);
    for (uint32_t i = 0; i < in_len; ++i) janus_x64_mem_w8(&bus, src_va + i, g_in_buf[i]);
    uint64_t bound = call_zstd(&cpu, {hex(exps["ZSTD_compressBound"])}ull, in_len, 0,0,0,0);
    if (bound > sizeof(g_cmp_buf)) bound = sizeof(g_cmp_buf);
    uint64_t cmp_va = z_alloc((size_t)bound + 64u);
    uint64_t csz = call_zstd(&cpu, {hex(exps["ZSTD_compress"])}ull, cmp_va, bound, src_va, in_len, (uint64_t)(int64_t)level);
    int32_t cerr = (int32_t)call_zstd(&cpu, {hex(exps["ZSTD_isError"])}ull, csz, 0,0,0,0);
    if (cerr) {{
        g_is_err = 1;
        uint64_t en = call_zstd(&cpu, {hex(exps["ZSTD_getErrorName"])}ull, csz, 0,0,0,0);
        for (uint32_t i = 0; i + 1 < sizeof(g_err_buf); ++i) {{
            uint8_t ch = janus_x64_mem_r8(&bus, en + i); g_err_buf[i] = (char)ch;
            if (!ch) {{ g_err_len = i; break; }}
        }}
        g_blocks = (uint32_t)cpu.block_count; g_faults = bus.fault_count + bus.trap_count;
        return 1;
    }}
    g_cmp_len = (uint32_t)csz;
    for (uint32_t i = 0; i < g_cmp_len; ++i) g_cmp_buf[i] = janus_x64_mem_r8(&bus, cmp_va + i);
    if (corrupt_flag && g_cmp_len > 0) {{
        janus_x64_mem_w8(&bus, cmp_va, (uint8_t)(janus_x64_mem_r8(&bus, cmp_va) ^ 0xFFu));
    }}
    uint64_t dst_va = z_alloc(sizeof(g_out_buf));
    uint64_t dsz = call_zstd(&cpu, {hex(exps["ZSTD_decompress"])}ull, dst_va, sizeof(g_out_buf), cmp_va, g_cmp_len, 0);
    int32_t derr = (int32_t)call_zstd(&cpu, {hex(exps["ZSTD_isError"])}ull, dsz, 0,0,0,0);
    if (derr) {{
        g_is_err = 1;
        uint64_t en = call_zstd(&cpu, {hex(exps["ZSTD_getErrorName"])}ull, dsz, 0,0,0,0);
        for (uint32_t i = 0; i + 1 < sizeof(g_err_buf); ++i) {{
            uint8_t ch = janus_x64_mem_r8(&bus, en + i); g_err_buf[i] = (char)ch;
            if (!ch) {{ g_err_len = i; break; }}
        }}
        g_blocks = (uint32_t)cpu.block_count; g_faults = bus.fault_count + bus.trap_count;
        return 1;
    }}
    g_out_len = (dsz > sizeof(g_out_buf)) ? (uint32_t)sizeof(g_out_buf) : (uint32_t)dsz;
    for (uint32_t i = 0; i < g_out_len; ++i) g_out_buf[i] = janus_x64_mem_r8(&bus, dst_va + i);
    g_blocks = (uint32_t)cpu.block_count; g_faults = bus.fault_count + bus.trap_count;
    return (g_faults || g_janus_harden.last_error) ? -99 : 0;
}}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
'''


_PGO_TRACE_ZSTD16_JS = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const mkRand=(n)=>{const u=new Uint8Array(n); let s=0x12345678; for(let i=0;i<n;i++){s=(Math.imul(s,1664525)+1013904223)>>>0; u[i]=s>>>24;} return u;};
  const prose1="JANUS-AOT v2.0.0 lifts unmodified Alpine Linux v3.21 x86-64 libzstd.so.1.6.0 (140,675 instructions, 27,307 basic blocks, zero unsupported opcodes) into a deterministic zero-import WebAssembly sandbox with universal --harden containment guards and live WebCrypto SHA-256 verification.";
  const prose2="Physical hardware and specialized software routinely outlive the operating systems and instruction set architectures their binaries were compiled for. Hospital imaging systems, laboratory instruments, factory PLCs, audio DSP plugins, and archival computers remain frozen on unpatchable OS tiers because vendor binaries were never ported forward. JANUS solves this ahead of time with deterministic binary-to-C lifting, formal CBMC proofs, and zero host imports across 33 CPU ISAs.";
  const payloads=[
    Buffer.from("Hi"),
    Buffer.from("123456789"),
    Buffer.from("Wikipedia"),
    Buffer.from(prose1.slice(0, 64)),
    Buffer.from(prose1.slice(0, 140)),
    Buffer.from(prose1.slice(0, 210)),
    Buffer.from(prose1.slice(0, 245)),
    Buffer.from(prose1),
    Buffer.from(prose2),
    Buffer.from(prose1 + "\n" + prose2 + "\n" + prose1.slice(17) + "\n{\"k\":123,\"arr\":[true,false,null,\"xyz\"]}"),
    Buffer.from("JANUS-AOT lifts 140,675 unmodified Alpine x86-64 libzstd 1.6.0 instructions! ".repeat(24)),
    Buffer.from("alpha beta gamma delta 0123456789 ".repeat(40)),
    Buffer.from(mkRand(2048)),
    Buffer.from("A".repeat(4096)),
  ];
  for (const lvl of [1, 3, 6, 9]) {
    for (const p of payloads) {
      new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, p.length).set(p);
      assert.strictEqual(ex.janus_wasm_run_zstd(p.length, lvl, 0)|0, 0);
    }
  }
  for (const p of [payloads[3], payloads[6]]) {
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, p.length).set(p);
    assert.strictEqual(ex.janus_wasm_run_zstd(p.length, 3, 1)|0, 1);
  }
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
})();"""

_PGO_TRACE_MINISIGN_JS = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  assert.strictEqual(ex.janus_wasm_run_version()|0, 0);
  const msgs=[
    Buffer.from("JANUS-AOT lifts unmodified macOS Mach-O binaries with Ed25519 verification.\n"),
    Buffer.from("TAMPERED- lifts unmodified macOS Mach-O binaries with Ed25519 verification.\n"),
    Buffer.from(""),
    Buffer.from("A".repeat(4096)),
  ];
  for (const b of msgs) {
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_msg_ptr()>>>0, b.length).set(b);
    ex.janus_wasm_verify_ed25519(b.length);
  }
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
})();"""

_PGO_TRACE_CODEC_JS = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const mkRand=(n,seed)=>{const u=new Uint8Array(n); let s=seed>>>0; for(let i=0;i<n;i++){s=(Math.imul(s,1664525)+1013904223)>>>0; u[i]=s>>>24;} return u;};
  const allBytes=new Uint8Array(256); for(let i=0;i<256;i++) allBytes[i]=i;
  const prose1="JANUS-AOT lifts unmodified upstream distro libz.so shared libraries across 11 CPU architectures (x86_32, arm32 Thumb-2, PowerPC BE, m68k, MIPS32 BE/LE, RISC-V 64, IBM s390x, SPARC32, UltraSPARC 64, and DEC Alpha AXP) into zero-import WebAssembly with 0 unsupported opcodes.";
  const prose2="RFC 1950 zlib streams combine DEFLATE LZ77 sliding windows with static and dynamic Huffman coding plus Adler-32 integrity checksums. Real English paragraphs with varied punctuation, numbers 0123456789, and mixed casing exercise dynamic tree construction, distance codes, and inflate_fast decoding thoroughly!";
  const payloads=[
    Buffer.from("Hi!"),
    Buffer.from("123456789"),
    Buffer.from("Wikipedia"),
    Buffer.from(allBytes),
    Buffer.from(prose1.slice(0, 64)),
    Buffer.from(prose1.slice(0, 140)),
    Buffer.from(prose1.slice(0, 220)),
    Buffer.from(prose1),
    Buffer.from(prose2),
    Buffer.from(prose1 + "\n" + prose2 + "\n" + prose1.slice(23)),
    Buffer.from("JANUS-AOT compact sharded upstream codec roundtrip test! ".repeat(24)),
    Buffer.from("0123456789abcdefghijklmnopqrstuvwxyz ".repeat(30)),
    Buffer.from(mkRand(1536, 0x9e3779b9)),
    Buffer.from(mkRand(241, 0x1337cafe)),
    Buffer.from("Z".repeat(4096)),
  ];
  try {
    const det = JSON.parse(fs.readFileSync("docs/data/wasm_catalog_details.json", "utf8"));
    for (const [k, v] of Object.entries(det)) {
      if (v && typeof v.defaultInput === "string" && (k.includes("libz") || k.includes("libbz2") || k.includes("liblzma"))) {
        payloads.push(Buffer.from(v.defaultInput, "utf8"));
      }
    }
  } catch (_) {}
  for (const lvl of [1, 6, 9]) {
    for (const p of payloads) {
      new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, p.length).set(p);
      assert.strictEqual(ex.janus_wasm_run_zlib(p.length, lvl, 0)|0, 0);
    }
  }
  for (const p of payloads) {
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, p.length).set(p);
    assert.notStrictEqual(ex.janus_wasm_run_zlib(p.length, 6, 1)|0, 0);
  }
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
})();"""


def _verify_wasm_node(wasm_path: Path, kind: str) -> None:
    _, _, node = _find_tools()
    if kind == "zstd16":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const cases=[
    "JANUS-AOT lifts 140,675 unmodified Alpine x86-64 libzstd 1.6.0 instructions! ".repeat(16),
    "JANUS-AOT v2.0.0 lifts unmodified Alpine Linux v3.21 x86-64 libzstd.so.1.6.0 into zero-import WebAssembly with universal --harden containment guards and live WebCrypto SHA-256 verification. The quick brown fox jumps over the lazy dog 0123456789!",
    "123456789",
    "Wikipedia",
  ];
  for (const txt of cases) {
    const b=Buffer.from(txt);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, b.length).set(b);
    assert.strictEqual(ex.janus_wasm_run_zstd(b.length, 3, 0)|0, 0, "Failed zstd on len="+b.length);
    assert.strictEqual(ex.janus_wasm_get_last_harden_err()|0, 0);
    const out=Buffer.from(ex.memory.buffer, ex.janus_wasm_get_out_ptr()>>>0, ex.janus_wasm_get_out_len()>>>0).toString("utf8");
    assert.strictEqual(out, txt);
  }
  assert.strictEqual(ex.janus_wasm_get_version()>>>0, 10600);
  const b0=Buffer.from(cases[1]);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, b0.length).set(b0);
  assert.strictEqual(ex.janus_wasm_run_zstd(b0.length, 3, 1)|0, 1);
  assert.strictEqual(ex.janus_wasm_get_is_error()|0, 1);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("ZSTD16_OK clen="+(ex.janus_wasm_get_cmp_len()>>>0));
})();"""
    elif kind == "minisign":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  assert.strictEqual(ex.janus_wasm_run_version()|0, 0);
  const ver=Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stdout_ptr()>>>0, ex.janus_wasm_get_stdout_len()>>>0).toString("utf8").trim();
  assert(ver.includes("minisign 2.0.1"), "Bad ver: "+ver);
  const msg=Buffer.from("JANUS-AOT lifts unmodified macOS Mach-O binaries with Ed25519 verification.\n");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_msg_ptr()>>>0, msg.length).set(msg);
  assert.strictEqual(ex.janus_wasm_verify_ed25519(msg.length)|0, 0);
  const bad=Buffer.from("TAMPERED- lifts unmodified macOS Mach-O binaries with Ed25519 verification.\n");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_msg_ptr()>>>0, bad.length).set(bad);
  assert.notStrictEqual(ex.janus_wasm_verify_ed25519(bad.length)|0, 0);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("MINISIGN_OK ver="+ver);
})();"""
    elif kind == "zlib_or_lzma":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const cases=[
    "JANUS-AOT compact sharded upstream codec roundtrip test! ".repeat(20),
    "JANUS-AOT lifts unmodified upstream distro shared libraries across 11 CPU architectures into zero-import WebAssembly. Real English paragraphs with varied punctuation, numbers 0123456789, and mixed casing exercise dynamic Huffman tables!",
    "123456789",
    "Wikipedia",
  ];
  try {
    const det = JSON.parse(fs.readFileSync("docs/data/wasm_catalog_details.json", "utf8"));
    for (const [k, v] of Object.entries(det)) {
      if (v && typeof v.defaultInput === "string" && (k.includes("libz") || k.includes("libbz2") || k.includes("liblzma"))) {
        cases.push(v.defaultInput);
      }
    }
  } catch (_) {}
  for (const txt of cases) {
    const b=Buffer.from(txt);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, b.length).set(b);
    assert.strictEqual(ex.janus_wasm_run_zlib(b.length, 6, 0)|0, 0, "Failed codec on len="+b.length);
    assert.strictEqual(ex.janus_wasm_get_last_harden_err()|0, 0, "hErr!=0 on len="+b.length);
    const out=Buffer.from(ex.memory.buffer, ex.janus_wasm_get_out_ptr()>>>0, ex.janus_wasm_get_out_len()>>>0).toString("utf8");
    assert.strictEqual(out, txt);
  }
  for (const txt of cases) {
    const b1=Buffer.from(txt);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, b1.length).set(b1);
    assert.notStrictEqual(ex.janus_wasm_run_zlib(b1.length, 6, 1)|0, 0, "Corrupt missed on len="+b1.length);
    assert.strictEqual(ex.janus_wasm_get_last_harden_err()|0, 0, "Corrupt hErr!=0 on len="+b1.length);
  }
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  const ver=Buffer.from(ex.memory.buffer, ex.janus_wasm_get_version_ptr()>>>0, ex.janus_wasm_get_version_len()>>>0).toString("utf8");
  console.log("CODEC_OK ver="+ver+" cmp="+(ex.janus_wasm_get_cmp_len()>>>0));
})();"""
    else:
        raise ValueError(kind)
    p = subprocess.run([node, "-e", js, "--", str(wasm_path)], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        print(f"  [VERIFY FAIL] {wasm_path.name}: rc={p.returncode}\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}", flush=True)
        raise RuntimeError(f"Node verify failed for {wasm_path.name} (rc={p.returncode})")
    print(f"  [VERIFY] {wasm_path.name}: {p.stdout.strip()}", flush=True)


def run_targets(names: List[str], force: bool = False) -> List[Dict[str, Any]]:
    from janus_aot.parser_fuzzer_and_host_proxies import safe_load_driver_bytes
    from janus_aot.lift_x64 import lift_x64_driver
    from janus_aot.lift_arm64 import lift_arm64_driver
    from janus_aot.universal_converter import lift_any_driver
    def _fetch_verified_zstd16() -> bytes:
        p = Path.home() / ".cache" / "janus_upstream_bins" / "libzstd.so.1.6.0.x86_64"
        raw_z = p.read_bytes()
        assert hashlib.sha256(raw_z).hexdigest() == "a1475a963dd696221cf0d76e1d424d754fa2601299480ebd34d716aaa35a067e"
        return raw_z
    from janus_aot.upstream_win64_minisign_cli_exec import (
        UPSTREAM_WIN64_MINISIGN_SPECS,
        build_win64_minisign_wasm_c,
        fetch_verified_win64_minisign,
    )
    from janus_aot.upstream_bzip2_and_xz_so_exec import (
        UPSTREAM_CODEC_SPECS,
        build_codec_wasm_c,
        fetch_verified_codec_so,
    )
    from janus_aot.upstream_classic_isa_so_exec import (
        CLASSIC_ISA_ZLIB_SPECS,
        build_classic_zlib_wasm_c,
        fetch_verified_classic_zlib_so,
    )
    from janus_aot.upstream_expanded_isa_so_exec import (
        EXPANDED_ISA_ZLIB_SPECS,
        build_expanded_zlib_wasm_c,
        fetch_verified_expanded_zlib_so,
    )

    def _commit_if_verified(r: Dict[str, Any], out: Path, kind: str) -> Dict[str, Any]:
        cand = Path(r.pop("cand_path"))
        try:
            _verify_wasm_node(cand, kind)
            if force or r["old_bytes"] == 0 or r["new_bytes"] < r["old_bytes"]:
                cand.replace(out)
                r["status"] = "replaced"
                print(f"  [COMMIT] {out.name}: {r['old_bytes']/1048576:.2f} -> {r['new_bytes']/1048576:.2f} MB (saved {r['saved_mb']:.2f} MB)", flush=True)
            else:
                cand.unlink(missing_ok=True)
                r["status"] = "kept_smaller_existing"
                print(f"  [KEEP] {out.name}: existing {r['old_bytes']/1048576:.2f} MB <= new {r['new_bytes']/1048576:.2f} MB", flush=True)
        except Exception:
            cand.unlink(missing_ok=True)
            raise
        return r

    results: List[Dict[str, Any]] = []
    for name in names:
        try:
            if name == "zstd16":
                raw = _fetch_verified_zstd16()
                drv = safe_load_driver_bytes(raw, name="libzstd.so.1.6.0")
                lift = lift_x64_driver(drv, prefix="zstd16", strict=True, embed_image=False)
                tail = _build_zstd16_harness_tail(drv)
                out = WASM_DIR / "alpine_zstd16_upstream.wasm"
                r = _compile_sharded_wasm(tag="zstd16", drv=drv, lifted_c=lift.c_source, prefix="zstd16", arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=200, tu_count=8, prune_switches=False, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_ZSTD16_JS)
                results.append(_commit_if_verified(r, out, "zstd16"))

            elif name in ("minisign_arm64", "minisign_x64"):
                arch_k = "arm64" if name == "minisign_arm64" else "x86_64"
                spec = UPSTREAM_WIN64_MINISIGN_SPECS[arch_k]
                raw = fetch_verified_win64_minisign(arch_k)
                drv = safe_load_driver_bytes(raw, name="minisign.exe")
                if arch_k == "arm64":
                    lift = lift_arm64_driver(drv, prefix=spec["prefix"], strict=True, embed_image=False)
                    isa = "arm64"
                else:
                    lift = lift_x64_driver(drv, prefix=spec["prefix"], strict=True, embed_image=False)
                    isa = "x86_64"
                tail = build_win64_minisign_wasm_c(arch_k, drv, "/*__JANUS_LIFTED_PLACEHOLDER__*/")
                out = WASM_DIR / spec["wasm_name"]
                r = _compile_sharded_wasm(tag=name, drv=drv, lifted_c=lift.c_source, prefix=spec["prefix"], arch=isa, tail_c=tail, out_wasm=out, blocks_per_shard=160, tu_count=6, prune_switches=True, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_MINISIGN_JS)
                results.append(_commit_if_verified(r, out, "minisign"))

            elif name == "liblzma" or name == "libbz2":
                spec = UPSTREAM_CODEC_SPECS[name]
                raw = fetch_verified_codec_so(name)
                drv = safe_load_driver_bytes(raw, name=f"{name}.so")
                lift = lift_x64_driver(drv, prefix=spec["prefix"], strict=True, embed_image=False)
                tail = build_codec_wasm_c(name, drv, "/*__JANUS_LIFTED_PLACEHOLDER__*/")
                out = WASM_DIR / spec["wasm_name"]
                r = _compile_sharded_wasm(tag=name, drv=drv, lifted_c=lift.c_source, prefix=spec["prefix"], arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=160, tu_count=6, prune_switches=True, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_CODEC_JS)
                results.append(_commit_if_verified(r, out, "zlib_or_lzma"))

            elif name in ("arm32_libz", "m68k_libz", "ppc_be_libz", "mips_be_libz", "mips_le_libz"):
                arch_k = name.replace("_libz", "")
                spec = CLASSIC_ISA_ZLIB_SPECS[arch_k]
                raw = fetch_verified_classic_zlib_so(arch_k)
                drv = safe_load_driver_bytes(raw, name=f"libz_{arch_k}.so")
                lift = lift_any_driver(drv, prefix=spec["prefix"], strict=True)
                tail = build_classic_zlib_wasm_c(arch_k, drv, "/*__JANUS_LIFTED_PLACEHOLDER__*/")
                out = WASM_DIR / spec["wasm_name"]
                r = _compile_sharded_wasm(tag=name, drv=drv, lifted_c=lift.c_source, prefix=spec["prefix"], arch=arch_k, tail_c=tail, out_wasm=out, blocks_per_shard=80, tu_count=4, trim_text=False, prune_switches=False, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_CODEC_JS)
                results.append(_commit_if_verified(r, out, "zlib_or_lzma"))

            elif name in ("x86_32_libz", "sparc64_libz", "sparc_libz", "alpha_libz"):
                arch_k = "alpha_le" if name == "alpha_libz" else name.replace("_libz", "")
                spec = EXPANDED_ISA_ZLIB_SPECS[arch_k]
                raw = fetch_verified_expanded_zlib_so(arch_k)
                drv = safe_load_driver_bytes(raw, name=f"libz_{arch_k}.so")
                lift = lift_any_driver(drv, prefix=spec["prefix"], strict=True)
                tail = build_expanded_zlib_wasm_c(arch_k, drv, "/*__JANUS_LIFTED_PLACEHOLDER__*/")
                out = WASM_DIR / spec["wasm_name"]
                r = _compile_sharded_wasm(tag=name, drv=drv, lifted_c=lift.c_source, prefix=spec["prefix"], arch=arch_k, tail_c=tail, out_wasm=out, blocks_per_shard=80, tu_count=4, trim_text=False, prune_switches=False, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_CODEC_JS)
                results.append(_commit_if_verified(r, out, "zlib_or_lzma"))
            else:
                raise ValueError(f"Unknown target: {name}")
        except Exception as exc:
            print(f"  [ERROR] {name}: {exc}", flush=True)
            results.append({"tag": name, "status": "error", "error": str(exc)})

    return results


ALL_TARGETS = [
    "zstd16",
    "minisign_arm64",
    "minisign_x64",
    "liblzma",
    "sparc64_libz",
    "m68k_libz",
    "ppc_be_libz",
    "sparc_libz",
    "mips_be_libz",
    "mips_le_libz",
    "alpha_libz",
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", nargs="*", default=ALL_TARGETS)
    ap.add_argument("--force", action="store_true", help="Commit verified candidate even if slightly larger than previous under-traced file")
    args = ap.parse_args()
    res = run_targets(args.targets, force=args.force)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
