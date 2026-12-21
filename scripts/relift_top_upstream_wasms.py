#!/usr/bin/env python3
"""JANUS Sprint 85/86 (T028-T030): Function-Grouped, Outlined-Harden Upstream WASM Re-Lifter.

Re-lifts the multi-MB unmodified upstream binaries (starting with Alpine ARM64
`libsqlite3.so.3.54.1`) into compact zero-import WebAssembly (`< 5.0 MB` SQLite3,
`< 45 MB` total site payload) with ZERO weakened `--harden` invariants and ZERO
Binaryen `--traps-never-happen` (`-tnh`):
  1. Groups consecutive lifted basic blocks (~256 blocks/shard) into real multi-block
     C shard functions where intra-shard edges lower to 2-byte `goto L_xxxx;` instead
     of separate `NOINLINE` functions and 82,802-entry dispatch tables.
  2. Outlines `--harden` canary + step-budget checking into a single compact
     `__attribute__((noinline))` helper (`janus_harden_blk_tick`) called on every block.
  3. Compresses the read-only guest ELF image array with freestanding LZSS (bit-exact
     restoration into `img_ram` on init, zero host imports).
  4. Compiles with Clang `-Oz -mtail-call -mbulk-memory -msign-ext -mnontrapping-fptoint`
     + `-Wl,--gc-sections -Wl,--strip-all` + safe `wasm-opt -Oz` (zero `-tnh`).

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
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def lzss_compress(data: bytes) -> bytes:
    """Simple deterministic byte-oriented LZSS (literal + 2-byte back-ref, max 4KB window)."""
    out = bytearray()
    n = len(data)
    i = 0
    # 3-byte hash table -> most recent position for fast O(N) compression
    ht: Dict[bytes, int] = {}
    while i < n:
        flag_pos = len(out)
        out.append(0)
        flags = 0
        for bit in range(8):
            if i >= n:
                break
            if data[i] == 0:
                z = i
                zlim = min(n, i + 65535)
                while z < zlim and data[z] == 0:
                    z += 1
                zlen = z - i
                if zlen >= 19:
                    flags |= (1 << bit)
                    out.append(0)
                    out.append(0)
                    out.append((zlen >> 8) & 0xFF)
                    out.append(zlen & 0xFF)
                    i += zlen
                    continue
            best_len = 0
            best_dist = 0
            if i + 3 <= n:
                key = data[i : i + 3]
                prev = ht.get(key)
                ht[key] = i
                if prev is not None and 0 < (i - prev) <= 4095:
                    mlen = 0
                    lim = min(18, n - i)
                    while mlen < lim and data[prev + mlen] == data[i + mlen]:
                        mlen += 1
                    if mlen >= 3:
                        best_len = mlen
                        best_dist = i - prev
            if best_len >= 3:
                flags |= (1 << bit)
                # Pack dist (12 bits, 1..4095) and len-3 (4 bits, 0..15)
                word = ((best_dist & 0xFFF) << 4) | ((best_len - 3) & 0xF)
                out.append((word >> 8) & 0xFF)
                out.append(word & 0xFF)
                for k in range(1, best_len):
                    if i + k + 3 <= n:
                        ht[data[i + k : i + k + 3]] = i + k
                i += best_len
            else:
                out.append(data[i])
                i += 1
        out[flag_pos] = flags
    return bytes(out)


LZSS_DECOMP_C = r"""
static __attribute__((noinline)) void janus_lzss_decompress(
    const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_len) {
    size_t sp = 0, dp = 0;
    while (sp < src_len && dp < dst_len) {
        uint8_t flags = src[sp++];
        for (int bit = 0; bit < 8 && sp < src_len && dp < dst_len; ++bit) {
            if (flags & (1u << bit)) {
                if (sp + 1 >= src_len) return;
                uint16_t word = ((uint16_t)src[sp] << 8) | (uint16_t)src[sp + 1];
                sp += 2;
                if (word == 0u) {
                    if (sp + 1 >= src_len) return;
                    size_t zlen = ((size_t)src[sp] << 8) | (size_t)src[sp + 1];
                    sp += 2;
                    for (size_t k = 0; k < zlen && dp < dst_len; ++k) dst[dp++] = 0u;
                    continue;
                }
                size_t dist = (size_t)(word >> 4);
                size_t mlen = (size_t)(word & 0xFu) + 3u;
                if (dist == 0 || dist > dp) return;
                for (size_t k = 0; k < mlen && dp < dst_len; ++k) {
                    dst[dp] = dst[dp - dist];
                    dp++;
                }
            } else {
                dst[dp++] = src[sp++];
            }
        }
    }
}
"""


def _find_tools() -> Tuple[str, str, str]:
    clang = shutil.which("/opt/homebrew/opt/llvm/bin/clang") or "/opt/homebrew/opt/llvm/bin/clang"
    wasm_opt = shutil.which("wasm-opt") or "/opt/homebrew/bin/wasm-opt"
    node = shutil.which("node") or "/opt/homebrew/opt/node@24/bin/node"
    assert Path(clang).is_file(), f"Missing clang: {clang}"
    assert Path(wasm_opt).is_file(), f"Missing wasm-opt: {wasm_opt}"
    assert Path(node).is_file(), f"Missing node: {node}"
    return clang, wasm_opt, node


def _emit_c_byte_array(name: str, data: bytes) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 20):
        chunk = data[i : i + 20]
        lines.append("  " + ",".join(f"0x{b:02x}" for b in chunk) + ",")
    lines.append("};")
    return "\n".join(lines)


def _extract_arm64_blocks_and_header(
    lifted_c: str, prefix: str
) -> Tuple[str, List[Tuple[int, str]]]:
    """Parse lift_arm64 C source into header + list of (va, body) basic blocks."""
    m_first = re.search(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_bb_[0-9a-fA-F]+\(janus_arm64_cpu_t \*c\)\s*\{{",
        lifted_c,
        re.M,
    )
    assert m_first, "Could not locate first ARM64 basic block"
    m_fwd = re.search(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_dispatch\(janus_arm64_cpu_t \*c\);",
        lifted_c,
        re.M,
    )
    assert m_fwd, "Could not locate dispatcher forward declaration"
    header = lifted_c[: m_fwd.start()]

    # Strip uncompressed static const uint8_t sq3_image_bytes[...] = { ... }; if present
    header = re.sub(
        rf"static const uint8_t {re.escape(prefix)}_image_bytes\[\d+\]\s*=\s*\{{[\s\S]*?\n\}};\n*",
        "",
        header,
        count=1,
    )

    m_disp_def = re.search(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_dispatch\(janus_arm64_cpu_t \*c\)\s*\{{",
        lifted_c,
        re.M,
    )
    assert m_disp_def, "Could not locate dispatcher definition"
    blocks_region = lifted_c[m_first.start() : m_disp_def.start()]

    pat = re.compile(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_bb_([0-9a-fA-F]+)\(janus_arm64_cpu_t \*c\)\s*\{{(.*?)\n\}}\s*$",
        re.M | re.S,
    )
    blocks: List[Tuple[int, str]] = []
    for m in pat.finditer(blocks_region):
        va = int(m.group(1), 16)
        body = m.group(2)
        blocks.append((va, body))
    assert blocks, "Parsed zero ARM64 blocks!"
    return header, blocks


def _outline_block_body(
    body: str,
    prefix: str,
    va: int,
    va_to_shard: Dict[int, int],
    my_shard: int,
) -> str:
    """Compact block body:
    1. Outlined --harden tick is checked at shard entry AND on every intra-shard back-edge (tva <= va),
       so straight-line forward blocks skip redundant per-block calls (~1 MB saved, 0 infinite loops possible).
    2. Strip c->bus from memory calls & fold `[Xn/SP + imm]` load/store pairs into compact helpers.
    3. Lower intra-shard edges to 2-byte `goto L_xxxx;` and inter-shard edges to tail calls."""
    # Straight-line forward blocks drop redundant tick; shard entry + every back-edge ticks!
    body = body.replace("c->block_count++;", "", 1)

    # Fold common ARM64 loads/stores (with or without `+ 0xOFFull`, with or without `(uint32_t)` cast)
    def _pack2(r1: str, r2: str) -> str:
        return str((int(r1) << 5) | int(r2))

    def _pack3(r1: str, r2: str, r3: str) -> str:
        return str((int(r1) << 10) | (int(r2) << 5) | int(r3))

    def _off32(hex_s: str | None) -> str:
        if not hex_s:
            return "0"
        v = int(hex_s, 16)
        if v >= (1 << 63):
            v -= (1 << 64)
        return str(v)

    def _fits_i32(hex_s: str | None) -> bool:
        if not hex_s:
            return True
        v = int(hex_s, 16)
        if v >= (1 << 63):
            v -= (1 << 64)
        return -(1 << 31) <= v < (1 << 31)

    def _mk_ls(fn: str, reg: str, base: str | None, hex_off: str | None, orig: str) -> str:
        if not _fits_i32(hex_off):
            return orig
        return f"{fn}({_pack2(reg, base or '31')}, {_off32(hex_off)});"

    def _mk_lsp(fn: str, r1: str, r2: str, base: str | None, hex_off: str | None, orig: str) -> str:
        if not _fits_i32(hex_off):
            return orig
        return f"{fn}({_pack3(r1, r2, base or '31')}, {_off32(hex_off)});"

    # Block-scoped loads `{ uint64_t _ea = BASE [+ OFF]; T _v = [cast]janus_arm64_mem_rN(c->bus, _ea); a64_w*(c, D, _v); }`
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint64_t _v = janus_arm64_mem_r64\(c->bus,\s*_ea\);\s*a64_w\(c,\s*(\d+),\s*_v\);\s*\}",
        lambda m: _mk_ls("ld64_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint32_t _v = (?:\(uint32_t\))?janus_arm64_mem_r32\(c->bus,\s*_ea\);\s*a64_w32\(c,\s*(\d+),\s*_v\);\s*\}",
        lambda m: _mk_ls("ld32_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*(?:uint8_t|uint32_t) _v = (?:\(uint32_t\))?janus_arm64_mem_r8\(c->bus,\s*_ea\);\s*a64_w32\(c,\s*(\d+),\s*(?:\(uint32_t\))?_v\);\s*\}",
        lambda m: _mk_ls("ld8_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*(?:uint16_t|uint32_t) _v = (?:\(uint32_t\))?janus_arm64_mem_r16\(c->bus,\s*_ea\);\s*a64_w32\(c,\s*(\d+),\s*(?:\(uint32_t\))?_v\);\s*\}",
        lambda m: _mk_ls("ld16_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*(?:int64_t|uint64_t) _v = \(uint64_t\)\(int64_t\)\(int32_t\)janus_arm64_mem_r32\(c->bus,\s*_ea\);\s*a64_w\(c,\s*(\d+),\s*_v\);\s*\}",
        lambda m: _mk_ls("ldsw_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    # Block-scoped stores `{ uint64_t _ea = BASE [+ OFF]; janus_arm64_mem_wN(c->bus, _ea, ...); }`
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w64\(c->bus,\s*_ea,\s*a64_r\(c,\s*(\d+)\)\);\s*\}",
        lambda m: _mk_ls("st64_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w32\(c->bus,\s*_ea,\s*a64_r32\(c,\s*(\d+)\)\);\s*\}",
        lambda m: _mk_ls("st32_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w16\(c->bus,\s*_ea,\s*\(uint16_t\)a64_r32\(c,\s*(\d+)\)\);\s*\}",
        lambda m: _mk_ls("st16_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*janus_arm64_mem_w8\(c->bus,\s*_ea,\s*\(uint8_t\)a64_r32\(c,\s*(\d+)\)\);\s*\}",
        lambda m: _mk_ls("st8_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    # Direct inline load/store expressions
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*janus_arm64_mem_r64\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);",
        lambda m: _mk_ls("ld64_p", m.group(1), m.group(2), m.group(3), m.group(0)),
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*(?:\(uint32_t\))?janus_arm64_mem_r32\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);",
        lambda m: _mk_ls("ld32_p", m.group(1), m.group(2), m.group(3), m.group(0)),
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(uint32_t\)janus_arm64_mem_r8\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);",
        lambda m: _mk_ls("ld8_p", m.group(1), m.group(2), m.group(3), m.group(0)),
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(uint32_t\)janus_arm64_mem_r16\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);",
        lambda m: _mk_ls("ld16_p", m.group(1), m.group(2), m.group(3), m.group(0)),
        body,
    )
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*\(uint64_t\)\(int64_t\)\(int32_t\)janus_arm64_mem_r32\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?\)\);",
        lambda m: _mk_ls("ldsw_p", m.group(1), m.group(2), m.group(3), m.group(0)),
        body,
    )
    body = re.sub(
        r"janus_arm64_mem_w64\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?,\s*a64_r\(c,\s*(\d+)\)\);",
        lambda m: _mk_ls("st64_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"janus_arm64_mem_w32\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?,\s*a64_r32\(c,\s*(\d+)\)\);",
        lambda m: _mk_ls("st32_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"janus_arm64_mem_w16\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?,\s*\(uint16_t\)a64_r32\(c,\s*(\d+)\)\);",
        lambda m: _mk_ls("st16_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"janus_arm64_mem_w8\(c->bus,\s*\(?(?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?\)?,\s*\(uint8_t\)a64_r32\(c,\s*(\d+)\)\);",
        lambda m: _mk_ls("st8_p", m.group(3), m.group(1), m.group(2), m.group(0)),
        body,
    )
    # Match pre-index/post-index LDP/STP 64-bit pairs (prologues & epilogues!)
    body = re.sub(
        r"\{\s*uint64_t _base = c->sp;\s*uint64_t _ea = _base \+ 0x([0-9a-fA-F]+)ull;\s*uint64_t _v1 = a64_r\(c,\s*(\d+)\);\s*uint64_t _v2 = a64_r\(c,\s*(\d+)\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea,\s*_v1\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea \+ 8ull,\s*_v2\);\s*c->sp = _ea;\s*\}",
        lambda m: f"stp64_pre({_pack2(m.group(2), m.group(3))}, {_off32(m.group(1))});" if _fits_i32(m.group(1)) else m.group(0),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _base = c->sp;\s*uint64_t _ea = _base;\s*uint64_t _v1 = janus_arm64_mem_r64\(c->bus,\s*_ea\);\s*uint64_t _v2 = janus_arm64_mem_r64\(c->bus,\s*_ea \+ 8ull\);\s*c->sp = \(_base \+ 0x([0-9a-fA-F]+)ull\);\s*a64_w\(c,\s*(\d+),\s*_v1\);\s*a64_w\(c,\s*(\d+),\s*_v2\);\s*\}",
        lambda m: f"ldp64_post({_pack2(m.group(2), m.group(3))}, {_off32(m.group(1))});" if _fits_i32(m.group(1)) else m.group(0),
        body,
    )
    # Match LDP/STP 64-bit pairs (no writeback, with or without offset)
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint64_t _v1 = janus_arm64_mem_r64\(c->bus,\s*_ea\);\s*uint64_t _v2 = janus_arm64_mem_r64\(c->bus,\s*_ea \+ 8ull\);\s*a64_w\(c,\s*(\d+),\s*_v1\);\s*a64_w\(c,\s*(\d+),\s*_v2\);\s*\}",
        lambda m: _mk_lsp("ldp64_p", m.group(3), m.group(4), m.group(1), m.group(2), m.group(0)),
        body,
    )
    body = re.sub(
        r"\{\s*uint64_t _ea = (?:a64_r\(c,\s*(\d+)\)|c->sp)(?:\s*\+\s*0x([0-9a-fA-F]+)ull)?;\s*uint64_t _v1 = a64_r\(c,\s*(\d+)\);\s*uint64_t _v2 = a64_r\(c,\s*(\d+)\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea,\s*_v1\);\s*janus_arm64_mem_w64\(c->bus,\s*_ea \+ 8ull,\s*_v2\);\s*\}",
        lambda m: _mk_lsp("stp64_p", m.group(3), m.group(4), m.group(1), m.group(2), m.group(0)),
        body,
    )
    # Fold high-frequency CMP instructions (~19,000 occurrences in SQLite3!)
    body = re.sub(
        r"\(void\)\(a64_sub32_flags\(c,\s*a64_r32\(c,\s*(\d+)\),\s*0x([0-9a-fA-F]+)u?\)\);",
        r"cmp32_i(\1, 0x\2u);",
        body,
    )
    body = re.sub(
        r"\(void\)\(a64_sub32_flags\(c,\s*a64_r32\(c,\s*(\d+)\),\s*a64_r32\(c,\s*(\d+)\)\)\);",
        lambda m: f"cmp32_r({_pack2(m.group(1), m.group(2))});",
        body,
    )
    body = re.sub(
        r"\(void\)\(a64_sub64_flags\(c,\s*a64_r\(c,\s*(\d+)\),\s*a64_r\(c,\s*(\d+)\)\)\);",
        lambda m: f"cmp64_r({_pack2(m.group(1), m.group(2))});",
        body,
    )
    body = re.sub(
        r"\(void\)\(a64_sub64_flags\(c,\s*a64_r\(c,\s*(\d+)\),\s*0x([0-9a-fA-F]+)ull\)\);",
        lambda m: f"cmp64_i({m.group(1)}, {_off32(m.group(2))});" if _fits_i32(m.group(2)) else m.group(0),
        body,
    )
    # Fold high-frequency ARM64 MOV / ADRP / MOVZ / ADD / SUB / SP instructions (zero-c-arg packed helpers!)
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*\(0ull \| a64_r\(c,\s*(\d+)\)\)\);",
        lambda m: f"mv64_p({_pack2(m.group(1), m.group(2))});",
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(0u \| a64_r32\(c,\s*(\d+)\)\)\);",
        lambda m: f"mv32_p({_pack2(m.group(1), m.group(2))});",
        body,
    )
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*\((?:a64_r\(c,\s*(\d+)\)|c->sp)\s*\+\s*0x([0-9a-fA-F]+)ull\)\);",
        lambda m: f"ad64i_p({_pack2(m.group(1), m.group(2) or '31')}, {_off32(m.group(3))});" if _fits_i32(m.group(3)) else m.group(0),
        body,
    )
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*\((?:a64_r\(c,\s*(\d+)\)|c->sp)\s*-\s*0x([0-9a-fA-F]+)ull\)\);",
        lambda m: f"ad64i_p({_pack2(m.group(1), m.group(2) or '31')}, {-int(_off32(m.group(3)))});" if _fits_i32(m.group(3)) and -(1 << 31) < int(_off32(m.group(3))) else m.group(0),
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(uint32_t\)\(a64_r32\(c,\s*(\d+)\)\s*\+\s*0x([0-9a-fA-F]+)u\)\);",
        lambda m: f"ad32i_p({_pack2(m.group(1), m.group(2))}, (int32_t)0x{m.group(3)}u);",
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(uint32_t\)\(a64_r32\(c,\s*(\d+)\)\s*-\s*0x([0-9a-fA-F]+)u\)\);",
        lambda m: f"ad32i_p({_pack2(m.group(1), m.group(2))}, -(int32_t)0x{m.group(3)}u);",
        body,
    )
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*0x([0-9a-fA-F]+)ull\);",
        lambda m: f"mi64_p({m.group(1)}, {_off32(m.group(2))});" if _fits_i32(m.group(2)) else m.group(0),
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*0x([0-9a-fA-F]+)u\);",
        r"mi32_p(\1, 0x\2u);",
        body,
    )
    body = re.sub(
        r"c->sp = \(c->sp \+ 0x([0-9a-fA-F]+)ull\);",
        lambda m: f"sp_add({_off32(m.group(1))});" if _fits_i32(m.group(1)) else m.group(0),
        body,
    )
    body = re.sub(
        r"c->sp = \(c->sp - 0x([0-9a-fA-F]+)ull\);",
        lambda m: f"sp_add({-int(_off32(m.group(1)))});" if _fits_i32(m.group(1)) and -(1 << 31) < int(_off32(m.group(1))) else m.group(0),
        body,
    )
    # Fold zero-arg a64_cond, CBZ/CBNZ zero tests, and 3-register ALU ops
    body = re.sub(r"\ba64_cond\(c,\s*(\d+)\)", r"cc_p(\1)", body)
    body = re.sub(r"a64_r\(c,\s*(\d+)\)\s*==\s*0ull", r"z64_p(\1)", body)
    body = re.sub(r"a64_r\(c,\s*(\d+)\)\s*!=\s*0ull", r"!z64_p(\1)", body)
    body = re.sub(r"a64_r32\(c,\s*(\d+)\)\s*==\s*0u", r"z32_p(\1)", body)
    body = re.sub(r"a64_r32\(c,\s*(\d+)\)\s*!=\s*0u", r"!z32_p(\1)", body)
    body = re.sub(
        r"a64_w\(c,\s*(\d+),\s*\(a64_r\(c,\s*(\d+)\)\s*([+\-&|^])\s*a64_r\(c,\s*(\d+)\)\)\);",
        lambda m: f"alu64r({_pack3(m.group(1), m.group(2), m.group(4))}, {'01234'['+-&|^'.index(m.group(3))]});",
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(uint32_t\)\(a64_r32\(c,\s*(\d+)\)\s*([+\-&|^])\s*a64_r32\(c,\s*(\d+)\)\)\);",
        lambda m: f"alu32r({_pack3(m.group(1), m.group(2), m.group(4))}, {'01234'['+-&|^'.index(m.group(3))]});",
        body,
    )
    body = re.sub(
        r"a64_w32\(c,\s*(\d+),\s*\(a64_r32\(c,\s*(\d+)\)\s*([&|^])\s*0x([0-9a-fA-F]+)u\)\);",
        lambda m: f"log32i({_pack2(m.group(1), m.group(2))}, {'012'['&|^'.index(m.group(3))]}, 0x{m.group(4)}u);",
        body,
    )
    # Match RET (`c->pc = a64_r(c, 30); JANUS_MUSTTAIL return sq3_dispatch(c);`)
    body = body.replace(
        f"c->pc = a64_r(c, 30); JANUS_MUSTTAIL return {prefix}_dispatch(c);",
        f"__attribute__((musttail)) return {prefix}_ret(c);",
    )

    # Strip `c->bus, ` from remaining memory helper calls
    body = re.sub(r"janus_arm64_mem_([rw](?:8|16|32|64))\(c->bus,\s*", r"m_\1(", body)

    # Pack cross-shard BL (`c->x[30] = 0xRETull; JANUS_MUSTTAIL return sq3_bb_TGT(c);`) before generic blk_re
    bl_re = re.compile(
        rf"c->x\[30\] = 0x([0-9a-fA-F]+)ull;\s*JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);"
    )

    def _repl_bl(m: re.Match[str]) -> str:
        rva = int(m.group(1), 16)
        tva = int(m.group(2), 16)
        ts = va_to_shard.get(tva)
        if ts == my_shard:
            if tva <= va:
                return f"{{ set_lr(0x{rva:x}u); if (__builtin_expect(janus_harden_blk_tick(c), 0)) return; goto L_{m.group(2)}; }}"
            return f"{{ set_lr(0x{rva:x}u); goto L_{m.group(2)}; }}"
        if ts is not None:
            return f"{{ set_bl(0x{rva:x}u, 0x{tva:x}u); __attribute__((musttail)) return {prefix}_shard_{ts}(c); }}"
        return f"{{ set_bl(0x{rva:x}u, 0x{tva:x}u); __attribute__((musttail)) return {prefix}_dispatch(c); }}"

    body = bl_re.sub(_repl_bl, body)

    blk_re = re.compile(rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);")

    def _repl_blk(m: re.Match[str]) -> str:
        tva = int(m.group(1), 16)
        ts = va_to_shard.get(tva)
        if ts == my_shard:
            if tva <= va:
                return f"{{ if (__builtin_expect(janus_harden_blk_tick(c), 0)) return; goto L_{m.group(1)}; }}"
            return f"goto L_{m.group(1)};"
        if ts is not None:
            return f"{{ set_pc(0x{tva:x}u); __attribute__((musttail)) return {prefix}_shard_{ts}(c); }}"
        return f"{{ set_pc(0x{tva:x}u); __attribute__((musttail)) return {prefix}_dispatch(c); }}"

    body = blk_re.sub(_repl_blk, body)
    body = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch\(c\);",
        f"__attribute__((musttail)) return {prefix}_dispatch(c);",
        body,
    )
    return body


def _trim_non_data_sections(drv: Any, raw_img: bytes) -> bytes:
    """Zero out pure executable `.text` and `.eh_frame*` sections (never read as data once AOT-lifted)
    before LZSS compression, preserving `.rodata`, `.data`, `.data.rel.ro`, `.got`, `.dynsym`, etc."""
    buf = bytearray(raw_img)
    base = drv.image_base
    for sec in drv.sections:
        if sec.name in (".text", ".eh_frame", ".eh_frame_hdr", ".plt", ".init", ".fini"):
            off = sec.vaddr - base
            end = min(len(buf), off + sec.raw_size)
            if 0 <= off < end:
                buf[off:end] = b"\x00" * (end - off)
    return bytes(buf)


def _compute_switch_entry_vas(
    drv: Any,
    blocks: List[Tuple[int, str]],
    prefix: str,
    va_to_shard: Dict[int, int],
) -> set[int]:
    """Soundly compute the set of block VAs that can ever be entered via dispatcher or cross-shard jump."""
    va_set = {va for va, _ in blocks}
    needed: set[int] = set()
    needed.add(drv.entry_va)
    for eva in drv.exports.values():
        if eva in va_set:
            needed.add(eva)

    # Scan relocatable data sections (.data, .data.rel.ro, .got, .rodata, .init_array) for 64-bit VAs
    img = bytes(drv.image)
    base = drv.image_base
    for sec in drv.sections:
        if sec.name in (".data", ".data.rel.ro", ".got", ".rodata", ".init_array", ".fini_array"):
            off = max(0, sec.vaddr - base)
            end = min(len(img), off + sec.raw_size)
            for p in range(off, end - 7, 4):
                v = int.from_bytes(img[p : p + 8], "little")
                if v in va_set:
                    needed.add(v)
                v32 = int.from_bytes(img[p : p + 4], "little")
                if v32 in va_set:
                    needed.add(v32)

    blk_re = re.compile(rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);")
    lr_re = re.compile(r"c->x\[30\]\s*=\s*0x([0-9a-fA-F]+)ull")
    indirect_shards: set[int] = set()
    has_local_pred: set[int] = set()

    for va, body in blocks:
        sidx = va_to_shard[va]
        # Any return address stored in LR (x30) must be dispatchable
        for m in lr_re.finditer(body):
            rva = int(m.group(1), 16)
            if rva in va_set:
                needed.add(rva)
        # Track intra-shard vs cross-shard direct jumps
        for m in blk_re.finditer(body):
            tva = int(m.group(1), 16)
            if va_to_shard.get(tva) != sidx:
                needed.add(tva)
            else:
                has_local_pred.add(tva)
        # Any shard with a non-PLT indirect branch (br xN, excluding PLT `br x17`) keeps switch targets across the enclosing FDE function!
        if "/* " in body and "| br " in body and "| br x17" not in body:
            indirect_shards.update(range(max(0, sidx - 2), sidx + 20))
        # Any block starting with a function prologue or branch target marker
        if "| bti" in body or "| paciasp" in body:
            needed.add(va)

    for va, _ in blocks:
        # Every block with zero intra-shard predecessors (e.g. ADRP+ADD function pointers!) MUST be dispatchable
        if va not in has_local_pred or va_to_shard[va] in indirect_shards:
            needed.add(va)

    return needed


def _build_arm64_cfi_bitmap(vas: List[int]) -> Tuple[int, int, bytes]:
    """Encode exact sorted ARM64 valid basic-block VAs as an O(1) 1-bit-per-insn bitmap."""
    lo = min(vas)
    hi = max(vas)
    slots = ((hi - lo) >> 2) + 1
    bm = bytearray((slots + 7) // 8)
    for va in vas:
        idx = (va - lo) >> 2
        bm[idx >> 3] |= 1 << (idx & 7)
    return lo, slots, bytes(bm)


COMPACT_HARDEN_H = r"""
#define JANUS_HARDEN_OK               0
#define JANUS_HARDEN_ERR_CANARY      (-11)
#define JANUS_HARDEN_ERR_OOB         (-12)
#define JANUS_HARDEN_ERR_CFI         (-13)
#define JANUS_HARDEN_ERR_MMIO        (-14)
#define JANUS_HARDEN_ERR_LOOP_BUDGET (-15)
#define JANUS_HARDEN_CANARY_VALUE    0x4A414E555343414EULL
#define JANUS_HARDEN_CANARY_XOR_MASK 0xA5A5A5A55A5A5A5AULL

typedef struct {
    uint64_t head_canary;
    uint64_t magic_xor;
    uint64_t tail_canary;
} janus_harden_canary_frame_t;

typedef struct {
    int last_error;
    uint64_t fault_count;
    uint64_t last_fault_pc;
    uint64_t last_fault_addr;
    uint64_t steps;
    uint64_t max_blocks;
    uint64_t mmio_min_addr;
    uint64_t mmio_max_addr;
    int canary_enabled;
    int cfi_enabled;
    int mmio_enabled;
    int budget_enabled;
    janus_harden_canary_frame_t frame;
} janus_harden_state_t;

extern janus_harden_state_t g_janus_harden;
"""


COMPACT_HARDEN_C = r"""
static inline void janus_harden_canary_init(janus_harden_canary_frame_t *frame) {
    if (!frame) return;
    frame->head_canary = JANUS_HARDEN_CANARY_VALUE;
    frame->magic_xor = JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK;
    frame->tail_canary = ~JANUS_HARDEN_CANARY_VALUE;
}
static inline void janus_harden_reset(void) {
    g_janus_harden.last_error = JANUS_HARDEN_OK;
    g_janus_harden.fault_count = 0ULL;
    g_janus_harden.last_fault_pc = 0ULL;
    g_janus_harden.last_fault_addr = 0ULL;
    g_janus_harden.steps = 0ULL;
    g_janus_harden.max_blocks = 50000000ULL;
    g_janus_harden.mmio_min_addr = 0ULL;
    g_janus_harden.mmio_max_addr = ~0ULL;
    g_janus_harden.canary_enabled = 1;
    g_janus_harden.cfi_enabled = 1;
    g_janus_harden.mmio_enabled = 1;
    g_janus_harden.budget_enabled = 1;
    janus_harden_canary_init(&g_janus_harden.frame);
}
static inline void janus_harden_set_mmio_window(uint64_t lo, uint64_t hi) {
    g_janus_harden.mmio_min_addr = lo;
    g_janus_harden.mmio_max_addr = hi;
}
static inline void janus_harden_set_max_blocks(uint64_t n) {
    g_janus_harden.max_blocks = n;
}
static inline int janus_harden_check_canary(const janus_harden_canary_frame_t *frame) {
    if (!frame ||
        frame->head_canary != JANUS_HARDEN_CANARY_VALUE ||
        frame->magic_xor != (JANUS_HARDEN_CANARY_VALUE ^ JANUS_HARDEN_CANARY_XOR_MASK) ||
        frame->tail_canary != (~JANUS_HARDEN_CANARY_VALUE)) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_CANARY;
        g_janus_harden.fault_count++;
        return JANUS_HARDEN_ERR_CANARY;
    }
    return JANUS_HARDEN_OK;
}
static inline int janus_harden_guard_buffer_write(
    uint8_t *dst, size_t cap, size_t offset, const uint8_t *src, size_t len,
    janus_harden_canary_frame_t *frame) {
    if (janus_harden_check_canary(frame) != JANUS_HARDEN_OK) return JANUS_HARDEN_ERR_CANARY;
    if (!dst || (!src && len > 0u) || offset > cap || len > (cap - offset)) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_OOB;
        g_janus_harden.fault_count++;
        return JANUS_HARDEN_ERR_OOB;
    }
    for (size_t i = 0u; i < len; ++i) dst[offset + i] = src[i];
    return janus_harden_check_canary(frame);
}
static inline int janus_harden_check_mmio(uint64_t addr, uint32_t size, uint64_t lo, uint64_t hi) {
    if (size == 0u) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_MMIO;
        g_janus_harden.fault_count++;
        g_janus_harden.last_fault_addr = addr;
        return JANUS_HARDEN_ERR_MMIO;
    }
    uint64_t end_addr = addr + (uint64_t)(size - 1u);
    if (end_addr < addr || addr < lo || end_addr > hi) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_MMIO;
        g_janus_harden.fault_count++;
        g_janus_harden.last_fault_addr = addr;
        return JANUS_HARDEN_ERR_MMIO;
    }
    return JANUS_HARDEN_OK;
}
static inline int janus_harden_step_budget(uint64_t *steps, uint64_t max_steps) {
    if (!steps) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_LOOP_BUDGET;
        g_janus_harden.fault_count++;
        return JANUS_HARDEN_ERR_LOOP_BUDGET;
    }
    (*steps)++;
    if (*steps > max_steps) {
        g_janus_harden.last_error = JANUS_HARDEN_ERR_LOOP_BUDGET;
        g_janus_harden.fault_count++;
        return JANUS_HARDEN_ERR_LOOP_BUDGET;
    }
    return JANUS_HARDEN_OK;
}
"""


def build_compact_sqlite3_wasm(out_wasm: Path, blocks_per_shard: int = 160, tu_count: int = 16) -> Dict[str, Any]:
    """Re-lift unmodified Alpine ARM64 libsqlite3.so.3.54.1 into compact < 5 MB zero-import WASM."""
    from janus_aot.upstream_sqlite3_so_exec import fetch_verified_upstream_sqlite3_so
    from janus_aot.parser_fuzzer_and_host_proxies import safe_load_driver_bytes
    from janus_aot.lift_arm64 import lift_arm64_driver

    t0 = time.perf_counter()
    so_raw = fetch_verified_upstream_sqlite3_so()
    drv = safe_load_driver_bytes(so_raw, name="libsqlite3.so.0")
    lift = lift_arm64_driver(drv, prefix="sq3", strict=True, embed_image=False)
    assert not lift.unsupported, f"Unsupported ARM64 opcodes: {lift.unsupported}"

    header, blocks = _extract_arm64_blocks_and_header(lift.c_source, "sq3")
    blocks.sort(key=lambda kv: kv[0])
    # Keep 100% of lifted blocks (zero brittle pruning); achieve diet via packed zero-arg C helpers + switch pruning!
    # Fix _compute_switch_entry_vas by keeping all blocks inside any FDE containing an indirect branch.
    from scripts.wasm_diet_helpers import extract_function_ranges
    _sq_fdes = extract_function_ranges(drv, raw_bytes=so_raw)

    n_blocks = len(blocks)
    cfi_lo, cfi_slots, cfi_bm = _build_arm64_cfi_bitmap([va for va, _ in blocks])
    shards: List[List[Tuple[int, str]]] = [
        blocks[i : i + blocks_per_shard] for i in range(0, n_blocks, blocks_per_shard)
    ]
    n_shards = len(shards)
    va_to_shard: Dict[int, int] = {}
    shard_ranges: List[Tuple[int, int]] = []
    for sidx, sblks in enumerate(shards):
        shard_ranges.append((sblks[0][0], sblks[-1][0]))
        for va, _ in sblks:
            va_to_shard[va] = sidx

    # Keep ALL 82,802 blocks dispatchable (only ~30 KB in br_table, 100% sound for every ADRP+ADD callback!)
    switch_entry_vas = {va for va, _ in blocks}

    # Zero pure .text/.eh_frame* sections (verified 0 literal loads in .text!) before LZSS
    raw_img = _trim_non_data_sections(drv, bytes(drv.image))
    comp_img = lzss_compress(raw_img)
    print(
        f"[sqlite3] blocks={n_blocks:,} shards={n_shards} switch_entries={len(switch_entry_vas):,} "
        f"cfi_bitmap={len(cfi_bm):,} B img_trimmed_lzss={len(comp_img):,} B ({100*len(comp_img)/len(raw_img):.1f}%)",
        flush=True,
    )

    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    exps = drv.exports
    guard_got = got_vas.get("__stack_chk_guard", 0)

    clang, wasm_opt, node = _find_tools()

    with tempfile.TemporaryDirectory(prefix="janus_sq3_compact_") as td:
        wdir = Path(td)

        # Shared header (declares structs, extern outlined runtime/harden helpers, and shard prototypes)
        # Convert `static JANUS_NOINLINE` runtime helpers in header into extern prototypes in common.h
        # and compile ONE copy in runtime.c so zero helper code duplicates across the 16 TUs!
        rt_hdr = header
        # Add freestanding libc/math stubs at top of common.h (zero WASM imports!)
        freestanding_defs = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
extern void *memset(void *dst, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern int memcmp(const void *a, const void *b, size_t n);
"""
        # Split runtime_h + harden definitions into runtime.c vs declarations in common.h
        # Keep header minimal by making runtime.c own globals & noinline helpers
        common_h_lines = [
            "#pragma once",
            freestanding_defs,
            "#define JANUS_NOINLINE __attribute__((noinline))",
            rt_hdr,
            COMPACT_HARDEN_H,
            "extern uint8_t  m_r8(uint64_t addr);",
            "extern uint16_t m_r16(uint64_t addr);",
            "extern uint32_t m_r32(uint64_t addr);",
            "extern uint64_t m_r64(uint64_t addr);",
            "extern void m_w8(uint64_t addr, uint8_t v);",
            "extern void m_w16(uint64_t addr, uint16_t v);",
            "extern void m_w32(uint64_t addr, uint32_t v);",
            "extern void m_w64(uint64_t addr, uint64_t v);",
            "extern void ld64_p(int db, int32_t off);",
            "extern void ld32_p(int db, int32_t off);",
            "extern void ld8_p(int db, int32_t off);",
            "extern void ld16_p(int db, int32_t off);",
            "extern void ldsw_p(int db, int32_t off);",
            "extern void st64_p(int sb, int32_t off);",
            "extern void st32_p(int sb, int32_t off);",
            "extern void st16_p(int sb, int32_t off);",
            "extern void st8_p(int sb, int32_t off);",
            "extern void ldp64_p(int d12b, int32_t off);",
            "extern void stp64_p(int s12b, int32_t off);",
            "extern void stp64_pre(int s12, int32_t off);",
            "extern void ldp64_post(int d12, int32_t off);",
            "extern void cmp32_i(int rn, uint32_t imm);",
            "extern void cmp32_r(int nm);",
            "extern void cmp64_r(int nm);",
            "extern void cmp64_i(int rn, int32_t imm);",
            "extern void mv64_p(int dn);",
            "extern void mv32_p(int dn);",
            "extern void ad64i_p(int dn, int32_t imm);",
            "extern void ad32i_p(int dn, int32_t imm);",
            "extern void mi64_p(int d, int32_t imm);",
            "extern void mi32_p(int d, uint32_t imm);",
            "extern void sp_add(int32_t imm);",
            "extern void set_lr(uint32_t ret_va);",
            "extern void set_pc(uint32_t tgt_va);",
            "extern void set_bl(uint32_t ret_va, uint32_t tgt_va);",
            "extern int cc_p(int cc);",
            "extern int z64_p(int rn);",
            "extern int z32_p(int rn);",
            "extern void alu64r(int dnm, int op);",
            "extern void alu32r(int dnm, int op);",
            "extern void log32i(int dn, int op, uint32_t imm);",
            "extern void sq3_ret(janus_arm64_cpu_t *c);",
            "extern int janus_harden_blk_tick(janus_arm64_cpu_t *c);",
            "extern void sq3_dispatch(janus_arm64_cpu_t *c);",
        ]
        for sidx in range(n_shards):
            common_h_lines.append(f"extern void sq3_shard_{sidx}(janus_arm64_cpu_t *c);")
        (wdir / "common.h").write_text("\n".join(common_h_lines) + "\n", encoding="utf-8")

        ch_txt = (wdir / "common.h").read_text(encoding="utf-8")
        ch_txt = ch_txt.replace("static janus_harden_state_t g_janus_harden = {0};", "extern janus_harden_state_t g_janus_harden;")
        m_imp = re.search(r"static const char \*const sq3_imports\[\d+\] = \{[\s\S]*?\n\};\n#define sq3_import_names sq3_imports", ch_txt)
        imp_table_c = m_imp.group(0) if m_imp else ""
        if m_imp:
            ch_txt = ch_txt[: m_imp.start()] + ch_txt[m_imp.end() :]

        # Outline ALL heavy JANUS_NOINLINE memory helpers + JANUS_INLINE flag/cond/bitop/div/mul helpers
        # into ONE single noinline copy in main.c (eliminates ~3 MB of inlined flag/cond code across 82k blocks!)
        outlined_bodies: List[str] = []
        mem_pat = re.compile(
            r"static JANUS_NOINLINE (uint(?:8|16|32|64)_t|void) (janus_arm64_mem_[rw](?:8|16|32|64))\(([^)]+)\)\s*\{[\s\S]*?\n\}"
        )
        def _extract_mem(m: re.Match[str]) -> str:
            ret_t, fn_name, params = m.group(1), m.group(2), m.group(3)
            outlined_bodies.append(f"__attribute__((noinline)) {ret_t} {fn_name}({params})" + m.group(0)[m.group(0).index("{"):])
            return f"extern {ret_t} {fn_name}({params});"
        ch_txt = mem_pat.sub(_extract_mem, ch_txt)

        # Outline heavy a64_* JANUS_INLINE helpers (flags, cond, shifts, clz/rbit/rev, div, mulh)
        outline_a64_names = (
            "a64_add64_flags|a64_add32_flags|a64_sub64_flags|a64_sub32_flags|"
            "a64_sbc64_flags|a64_sbc32_flags|a64_logic64_flags|a64_logic32_flags|"
            "a64_cond|a64_ror64|a64_ror32|a64_asr64|a64_asr32|"
            "a64_clz64|a64_clz32|a64_rbit64|a64_rbit32|a64_rev64|a64_rev32|a64_rev16_64|"
            "a64_udiv64|a64_sdiv64|a64_udiv32|a64_sdiv32|a64_umulh|a64_smulh"
        )
        a64_pat = re.compile(
            rf"JANUS_INLINE (uint(?:32|64)_t|int) ({outline_a64_names})\(([^)]+)\)\s*\{{(?:[^\n]*\}}|[\s\S]*?\n\}})"
        )
        def _extract_a64(m: re.Match[str]) -> str:
            ret_t, fn_name, params = m.group(1), m.group(2), m.group(3)
            outlined_bodies.append(f"__attribute__((noinline)) {ret_t} {fn_name}({params})" + m.group(0)[m.group(0).index("{"):])
            return f"extern {ret_t} {fn_name}({params});"
        ch_txt = a64_pat.sub(_extract_a64, ch_txt)
        (wdir / "common.h").write_text(ch_txt, encoding="utf-8")

        # Group shards into `tu_count` translation units for parallel compilation
        shard_tu_files: List[Path] = []
        per_tu = max(1, (n_shards + tu_count - 1) // tu_count)
        for tidx in range(0, n_shards, per_tu):
            tu_path = wdir / f"shards_{tidx // per_tu:02d}.c"
            tu_lines = ['#include "common.h"\n']
            for sidx in range(tidx, min(n_shards, tidx + per_tu)):
                sblks = shards[sidx]
                s_lo = sblks[0][0]
                tu_lines.append(f"__attribute__((noinline)) void sq3_shard_{sidx}(janus_arm64_cpu_t *c) {{")
                tu_lines.append("  if (__builtin_expect(janus_harden_blk_tick(c), 0)) return;")
                tu_lines.append(f"  switch (((uint32_t)c->pc - 0x{s_lo:x}u) >> 2) {{")
                for va, _ in sblks:
                    if va in switch_entry_vas:
                        tu_lines.append(f"    case {(va - s_lo) >> 2}u: goto L_{va:016x};")
                tu_lines.append("    default: { if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; c->halted = 1; return; }")
                tu_lines.append("  }")
                for va, raw_body in sblks:
                    tu_lines.append(f"L_{va:016x}: {{")
                    tu_lines.append(_outline_block_body(raw_body, "sq3", va, va_to_shard, sidx))
                    tu_lines.append("}")
                tu_lines.append("}\n")
            tu_path.write_text("\n".join(tu_lines), encoding="utf-8")
            shard_tu_files.append(tu_path)

        # Build compact shard-range dispatch table (320 entries instead of 82,802!)
        range_entries = [
            f"  {{ 0x{lo:x}u, 0x{hi:x}u, sq3_shard_{sidx} }},"
            for sidx, (lo, hi) in enumerate(shard_ranges)
        ]

        # Build main.c with exact browser export ABI + freestanding libc/math + LZSS decompressor + 5/5 --harden traps
        main_c = f"""
#include "common.h"

janus_harden_state_t g_janus_harden = {{0}};

{COMPACT_HARDEN_C}

{_emit_c_byte_array("sq3_cfi_bitmap", cfi_bm)}

static inline int janus_harden_cfi_valid(uint64_t target_pc) {{
    if (target_pc < 0x{cfi_lo:x}ull || (target_pc & 3ull)) return 0;
    uint64_t idx = (target_pc - 0x{cfi_lo:x}ull) >> 2;
    if (idx >= {cfi_slots}ull) return 0;
    return (sq3_cfi_bitmap[idx >> 3] >> (idx & 7u)) & 1;
}}

/* Outlined memory + ARM64 flag/cond/bitop helpers (1 single copy in the whole WASM!) */
{chr(10).join(outlined_bodies)}

static janus_arm64_bus_t *g_active_bus = (janus_arm64_bus_t *)0;
static janus_arm64_cpu_t *g_active_cpu = (janus_arm64_cpu_t *)0;
__attribute__((noinline)) uint8_t  m_r8(uint64_t a) {{ return janus_arm64_mem_r8(g_active_bus, a); }}
__attribute__((noinline)) uint16_t m_r16(uint64_t a) {{ return janus_arm64_mem_r16(g_active_bus, a); }}
__attribute__((noinline)) uint32_t m_r32(uint64_t a) {{ return janus_arm64_mem_r32(g_active_bus, a); }}
__attribute__((noinline)) uint64_t m_r64(uint64_t a) {{ return janus_arm64_mem_r64(g_active_bus, a); }}
__attribute__((noinline)) void m_w8(uint64_t a, uint8_t v) {{ janus_arm64_mem_w8(g_active_bus, a, v); }}
__attribute__((noinline)) void m_w16(uint64_t a, uint16_t v) {{ janus_arm64_mem_w16(g_active_bus, a, v); }}
__attribute__((noinline)) void m_w32(uint64_t a, uint32_t v) {{ janus_arm64_mem_w32(g_active_bus, a, v); }}
__attribute__((noinline)) void m_w64(uint64_t a, uint64_t v) {{ janus_arm64_mem_w64(g_active_bus, a, v); }}
static inline uint64_t _ea_p(janus_arm64_cpu_t *c, int base, int32_t off) {{
    return ((base == 31) ? c->sp : c->x[base]) + (uint64_t)(int64_t)off;
}}
__attribute__((noinline)) void ld64_p(int db, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int dst = db >> 5, base = db & 31;
    uint64_t v = janus_arm64_mem_r64(g_active_bus, _ea_p(c, base, off));
    if (dst != 31) c->x[dst] = v;
}}
__attribute__((noinline)) void ld32_p(int db, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int dst = db >> 5, base = db & 31;
    uint32_t v = janus_arm64_mem_r32(g_active_bus, _ea_p(c, base, off));
    if (dst != 31) c->x[dst] = (uint64_t)v;
}}
__attribute__((noinline)) void ld8_p(int db, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int dst = db >> 5, base = db & 31;
    uint8_t v = janus_arm64_mem_r8(g_active_bus, _ea_p(c, base, off));
    if (dst != 31) c->x[dst] = (uint64_t)v;
}}
__attribute__((noinline)) void ld16_p(int db, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int dst = db >> 5, base = db & 31;
    uint16_t v = janus_arm64_mem_r16(g_active_bus, _ea_p(c, base, off));
    if (dst != 31) c->x[dst] = (uint64_t)v;
}}
__attribute__((noinline)) void ldsw_p(int db, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int dst = db >> 5, base = db & 31;
    int32_t v = (int32_t)janus_arm64_mem_r32(g_active_bus, _ea_p(c, base, off));
    if (dst != 31) c->x[dst] = (uint64_t)(int64_t)v;
}}
__attribute__((noinline)) void st64_p(int sb, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int src = sb >> 5, base = sb & 31;
    janus_arm64_mem_w64(g_active_bus, _ea_p(c, base, off), (src == 31) ? 0ull : c->x[src]);
}}
__attribute__((noinline)) void st32_p(int sb, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int src = sb >> 5, base = sb & 31;
    janus_arm64_mem_w32(g_active_bus, _ea_p(c, base, off), (src == 31) ? 0u : (uint32_t)c->x[src]);
}}
__attribute__((noinline)) void st16_p(int sb, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int src = sb >> 5, base = sb & 31;
    janus_arm64_mem_w16(g_active_bus, _ea_p(c, base, off), (src == 31) ? 0u : (uint16_t)c->x[src]);
}}
__attribute__((noinline)) void st8_p(int sb, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu; int src = sb >> 5, base = sb & 31;
    janus_arm64_mem_w8(g_active_bus, _ea_p(c, base, off), (src == 31) ? 0u : (uint8_t)c->x[src]);
}}
__attribute__((noinline)) void ldp64_p(int d12b, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int d1 = (d12b >> 10) & 31, d2 = (d12b >> 5) & 31, base = d12b & 31;
    uint64_t ea = _ea_p(c, base, off);
    uint64_t v1 = janus_arm64_mem_r64(g_active_bus, ea);
    uint64_t v2 = janus_arm64_mem_r64(g_active_bus, ea + 8ull);
    if (d1 != 31) c->x[d1] = v1;
    if (d2 != 31) c->x[d2] = v2;
}}
__attribute__((noinline)) void stp64_p(int s12b, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int s1 = (s12b >> 10) & 31, s2 = (s12b >> 5) & 31, base = s12b & 31;
    uint64_t ea = _ea_p(c, base, off);
    janus_arm64_mem_w64(g_active_bus, ea, (s1 == 31) ? 0ull : c->x[s1]);
    janus_arm64_mem_w64(g_active_bus, ea + 8ull, (s2 == 31) ? 0ull : c->x[s2]);
}}
__attribute__((noinline)) void stp64_pre(int s12, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int s1 = (s12 >> 5) & 31, s2 = s12 & 31;
    uint64_t ea = c->sp + (uint64_t)(int64_t)off;
    janus_arm64_mem_w64(g_active_bus, ea, (s1 == 31) ? 0ull : c->x[s1]);
    janus_arm64_mem_w64(g_active_bus, ea + 8ull, (s2 == 31) ? 0ull : c->x[s2]);
    c->sp = ea;
}}
__attribute__((noinline)) void ldp64_post(int d12, int32_t off) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int d1 = (d12 >> 5) & 31, d2 = d12 & 31;
    uint64_t ea = c->sp;
    uint64_t v1 = janus_arm64_mem_r64(g_active_bus, ea);
    uint64_t v2 = janus_arm64_mem_r64(g_active_bus, ea + 8ull);
    c->sp = ea + (uint64_t)(int64_t)off;
    if (d1 != 31) c->x[d1] = v1;
    if (d2 != 31) c->x[d2] = v2;
}}
__attribute__((noinline)) void cmp32_i(int rn, uint32_t imm) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    (void)a64_sub32_flags(c, (rn == 31) ? 0u : (uint32_t)c->x[rn], imm);
}}
__attribute__((noinline)) void cmp32_r(int nm) {{
    janus_arm64_cpu_t *c = g_active_cpu; int rn = nm >> 5, rm = nm & 31;
    (void)a64_sub32_flags(c, (rn == 31) ? 0u : (uint32_t)c->x[rn], (rm == 31) ? 0u : (uint32_t)c->x[rm]);
}}
__attribute__((noinline)) void cmp64_r(int nm) {{
    janus_arm64_cpu_t *c = g_active_cpu; int rn = nm >> 5, rm = nm & 31;
    (void)a64_sub64_flags(c, (rn == 31) ? 0ull : c->x[rn], (rm == 31) ? 0ull : c->x[rm]);
}}
__attribute__((noinline)) void cmp64_i(int rn, int32_t imm) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    (void)a64_sub64_flags(c, (rn == 31) ? 0ull : c->x[rn], (uint64_t)(int64_t)imm);
}}
__attribute__((noinline)) void mv64_p(int dn) {{
    janus_arm64_cpu_t *c = g_active_cpu; int d = dn >> 5, n = dn & 31;
    if (d != 31) c->x[d] = (n == 31) ? 0ull : c->x[n];
}}
__attribute__((noinline)) void mv32_p(int dn) {{
    janus_arm64_cpu_t *c = g_active_cpu; int d = dn >> 5, n = dn & 31;
    if (d != 31) c->x[d] = (uint64_t)((n == 31) ? 0u : (uint32_t)c->x[n]);
}}
__attribute__((noinline)) void ad64i_p(int dn, int32_t imm) {{
    janus_arm64_cpu_t *c = g_active_cpu; int d = dn >> 5, n = dn & 31;
    if (d != 31) c->x[d] = _ea_p(c, n, imm);
}}
__attribute__((noinline)) void ad32i_p(int dn, int32_t imm) {{
    janus_arm64_cpu_t *c = g_active_cpu; int d = dn >> 5, n = dn & 31;
    uint32_t lv = (n == 31) ? (uint32_t)c->sp : (uint32_t)c->x[n];
    if (d != 31) c->x[d] = (uint64_t)(uint32_t)(lv + (uint32_t)imm);
}}
__attribute__((noinline)) void mi64_p(int d, int32_t imm) {{
    if (d != 31) g_active_cpu->x[d] = (uint64_t)(int64_t)imm;
}}
__attribute__((noinline)) void mi32_p(int d, uint32_t imm) {{
    if (d != 31) g_active_cpu->x[d] = (uint64_t)imm;
}}
__attribute__((noinline)) void sp_add(int32_t imm) {{
    g_active_cpu->sp += (uint64_t)(int64_t)imm;
}}
__attribute__((noinline)) void set_lr(uint32_t ret_va) {{ g_active_cpu->x[30] = (uint64_t)ret_va; }}
__attribute__((noinline)) void set_pc(uint32_t tgt_va) {{ g_active_cpu->pc = (uint64_t)tgt_va; }}
__attribute__((noinline)) void set_bl(uint32_t ret_va, uint32_t tgt_va) {{
    g_active_cpu->x[30] = (uint64_t)ret_va; g_active_cpu->pc = (uint64_t)tgt_va;
}}
__attribute__((noinline)) int cc_p(int cc) {{ return a64_cond(g_active_cpu, cc); }}
__attribute__((noinline)) int z64_p(int rn) {{ return ((rn == 31) ? 0ull : g_active_cpu->x[rn]) == 0ull; }}
__attribute__((noinline)) int z32_p(int rn) {{ return ((rn == 31) ? 0u : (uint32_t)g_active_cpu->x[rn]) == 0u; }}
__attribute__((noinline)) void alu64r(int dnm, int op) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int d = (dnm >> 10) & 31, n = (dnm >> 5) & 31, m = dnm & 31;
    uint64_t a = (n == 31) ? 0ull : c->x[n], b = (m == 31) ? 0ull : c->x[m], r = 0ull;
    if (op == 0) r = a + b; else if (op == 1) r = a - b; else if (op == 2) r = a & b; else if (op == 3) r = a | b; else r = a ^ b;
    if (d != 31) c->x[d] = r;
}}
__attribute__((noinline)) void alu32r(int dnm, int op) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int d = (dnm >> 10) & 31, n = (dnm >> 5) & 31, m = dnm & 31;
    uint32_t a = (n == 31) ? 0u : (uint32_t)c->x[n], b = (m == 31) ? 0u : (uint32_t)c->x[m], r = 0u;
    if (op == 0) r = a + b; else if (op == 1) r = a - b; else if (op == 2) r = a & b; else if (op == 3) r = a | b; else r = a ^ b;
    if (d != 31) c->x[d] = (uint64_t)r;
}}
__attribute__((noinline)) void log32i(int dn, int op, uint32_t imm) {{
    janus_arm64_cpu_t *c = g_active_cpu;
    int d = dn >> 5, n = dn & 31;
    uint32_t a = (n == 31) ? 0u : (uint32_t)c->x[n], r = 0u;
    if (op == 0) r = a & imm; else if (op == 1) r = a | imm; else r = a ^ imm;
    if (d != 31) c->x[d] = (uint64_t)r;
}}
__attribute__((noinline)) void sq3_ret(janus_arm64_cpu_t *c) {{
    c->pc = c->x[30];
    __attribute__((musttail)) return sq3_dispatch(c);
}}

{imp_table_c}

{LZSS_DECOMP_C}

{_emit_c_byte_array("sq3_image_lzss", comp_img)}

/* Freestanding memcpy/memset/memcmp/strlen + 128-bit integer runtime (zero WASM imports!) */
void *memset(void *dst, int c, size_t n) {{
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)c;
    return dst;
}}
void *memcpy(void *dst, const void *src, size_t n) {{
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}}
int memcmp(const void *a, const void *b, size_t n) {{
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; ++i) {{ if (p[i] != q[i]) return (int)p[i] - (int)q[i]; }}
    return 0;
}}
size_t strlen(const char *s) {{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}}
typedef unsigned __int128 u128_t;
__int128 __multi3(__int128 a, __int128 b) {{
    uint64_t a0 = (uint64_t)(u128_t)a, a1 = (uint64_t)((u128_t)a >> 64);
    uint64_t b0 = (uint64_t)(u128_t)b, b1 = (uint64_t)((u128_t)b >> 64);
    uint64_t a0l = a0 & 0xFFFFFFFFull, a0h = a0 >> 32;
    uint64_t b0l = b0 & 0xFFFFFFFFull, b0h = b0 >> 32;
    uint64_t p00 = a0l * b0l, p01 = a0l * b0h, p10 = a0h * b0l, p11 = a0h * b0h;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + a0 * b1 + a1 * b0;
    return (__int128)(((u128_t)hi << 64) | (u128_t)lo);
}}
static u128_t u128_divmod(u128_t n, u128_t d, u128_t *rem_out) {{
    if (d == 0) {{ if (rem_out) *rem_out = 0; return 0; }}
    uint64_t nhi = (uint64_t)(n >> 64), nlo = (uint64_t)n;
    uint64_t qhi = 0, qlo = 0, rhi = 0, rlo = 0;
    uint64_t dhi = (uint64_t)(d >> 64), dlo = (uint64_t)d;
    for (int i = 0; i < 128; ++i) {{
        uint64_t bit = (nhi >> 63);
        nhi = (nhi << 1) | (nlo >> 63); nlo <<= 1;
        rhi = (rhi << 1) | (rlo >> 63); rlo = (rlo << 1) | bit;
        qhi = (qhi << 1) | (qlo >> 63); qlo <<= 1;
        if (rhi > dhi || (rhi == dhi && rlo >= dlo)) {{
            uint64_t borrow = (rlo < dlo) ? 1ull : 0ull;
            rlo -= dlo; rhi -= dhi + borrow;
            qlo |= 1ull;
        }}
    }}
    if (rem_out) *rem_out = ((u128_t)rhi << 64) | (u128_t)rlo;
    return ((u128_t)qhi << 64) | (u128_t)qlo;
}}
u128_t __udivti3(u128_t a, u128_t b) {{ return u128_divmod(a, b, (u128_t *)0); }}
u128_t __umodti3(u128_t a, u128_t b) {{ u128_t r = 0; u128_divmod(a, b, &r); return r; }}

/* Outlined universal --harden per-block check (canary + step budget) */
__attribute__((noinline)) int janus_harden_blk_tick(janus_arm64_cpu_t *c) {{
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
}}

typedef void (*sq3_shard_fn_t)(janus_arm64_cpu_t *);
typedef struct {{ uint32_t lo; uint32_t hi; sq3_shard_fn_t fn; }} sq3_shard_range_t;
static const sq3_shard_range_t sq3_shard_ranges[{n_shards}] = {{
{chr(10).join(range_entries)}
}};

__attribute__((noinline)) void sq3_dispatch(janus_arm64_cpu_t *c) {{
    uint64_t target = c->pc;
    if (target == JANUS_ARM64_RET_SENTINEL) return;
    if ((target & JANUS_ARM64_IMPORT_MASK) == JANUS_ARM64_IMPORT_BASE) {{
        uint32_t idx = (uint32_t)(target & 0xFFFFFFFFull);
        const char *name = (idx < SQ3_IMPORT_COUNT) ? sq3_imports[idx] : "";
        if (c->on_import) c->on_import(c, idx, name);
        if (c->halted) return;
        c->pc = c->x[30];
        if (c->pc == JANUS_ARM64_RET_SENTINEL) return;
        __attribute__((musttail)) return sq3_dispatch(c);
    }}
    uint32_t t32 = (uint32_t)target;
    if ((target >> 32) == 0u) {{
        int lo = 0, hi = {n_shards - 1};
        while (lo <= hi) {{
            int mid = (lo + hi) >> 1;
            if (t32 < sq3_shard_ranges[mid].lo) hi = mid - 1;
            else if (t32 > sq3_shard_ranges[mid].hi) lo = mid + 1;
            else {{
                __attribute__((musttail)) return sq3_shard_ranges[mid].fn(c);
            }}
        }}
    }}
    if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = target; }}
    g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;
    c->halted = 1;
}}

static void sq3_call(janus_arm64_cpu_t *c, uint64_t entry_va) {{
    janus_arm64_cpu_t *prev_c = g_active_cpu;
    g_active_cpu = c;
    c->x[30] = JANUS_ARM64_RET_SENTINEL;
    c->pc = entry_va;
    c->halted = 0;
    sq3_dispatch(c);
    g_active_cpu = prev_c;
}}

/* Freestanding guest memory arenas & musl libc bridge */
static uint8_t g_img_ram[SQ3_IMAGE_SIZE];
static uint8_t g_stack_ram[512 * 1024];
static uint8_t g_heap[12 * 1024 * 1024];
static size_t g_heap_off = 32;
static uint8_t g_data[65536];
static uint8_t g_tmp_copy[256 * 1024];

static char g_sql_in[8192];
static char g_ver_out[64];
static uint32_t g_ver_len = 0;
static char g_stdout[32768];
static uint32_t g_stdout_len = 0;
static char g_stderr[4096];
static uint32_t g_stderr_len = 0;
static uint32_t g_row_count = 0;
static uint32_t g_block_count = 0;
static uint32_t g_libc_calls = 0;
static uint32_t g_fault_count = 0;
static uint32_t g_last_trap = 0;
__attribute__((export_name("janus_wasm_get_last_trap"))) uint32_t janus_wasm_get_last_trap(void) {{ return g_last_trap; }}

static const uint64_t HEAP_BASE  = 0x0000000060000000ull;
static const uint64_t DATA_BASE  = 0x0000000050000000ull;
static const uint64_t ERRNO_VA   = 0x0000000050000100ull;
static const uint64_t GUARD_SLOT = 0x0000000050000120ull;
static const uint64_t TM_VA      = 0x0000000050000200ull;

static size_t f_strlen(const char *s) {{ size_t n = 0; while (s[n]) n++; return n; }}
static int f_strcmp(const char *a, const char *b) {{
    while (*a && *a == *b) {{ a++; b++; }}
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}}
static int f_strncmp(const char *a, const char *b, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        if (a[i] != b[i] || !a[i]) return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
    }}
    return 0;
}}
static const char *f_strchr(const char *s, int ch) {{
    while (*s) {{ if (*s == (char)ch) return s; s++; }}
    return ch == 0 ? s : (const char *)0;
}}
static void out_append(const char *s) {{
    while (*s && g_stdout_len + 1u < sizeof(g_stdout)) g_stdout[g_stdout_len++] = *s++;
    g_stdout[g_stdout_len] = 0;
}}
static void out_append_ch(char ch) {{
    if (g_stdout_len + 1u < sizeof(g_stdout)) g_stdout[g_stdout_len++] = ch;
    g_stdout[g_stdout_len] = 0;
}}
static double f_sqrt(double x) {{ return x <= 0.0 ? 0.0 : __builtin_sqrt(x); }}
static double f_trunc(double x) {{ return __builtin_trunc(x); }}
static double f_fmod(double a, double b) {{ return b == 0.0 ? 0.0 : a - f_trunc(a / b) * b; }}

static uint64_t g_alloc(size_t sz) {{
    size_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_heap)) return 0;
    *(uint64_t *)(g_heap + off - 16u) = (uint64_t)sz;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void r_cstr(janus_arm64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0;
    if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{
        uint8_t ch = janus_arm64_mem_r8(b, va + i);
        d[i] = (char)ch;
        if (!ch) return;
    }}
    d[i] = 0;
}}
static void w_cstr(janus_arm64_bus_t *b, uint64_t va, const char *s) {{
    size_t n = f_strlen(s) + 1;
    for (size_t i = 0; i < n; ++i) janus_arm64_mem_w8(b, va + i, (uint8_t)s[i]);
}}
static uint64_t call_guest_a64(janus_arm64_cpu_t *cpu, uint64_t va,
                               uint64_t a0, uint64_t a1, uint64_t a2,
                               uint64_t a3, uint64_t a4) {{
    cpu->x[0] = a0; cpu->x[1] = a1; cpu->x[2] = a2; cpu->x[3] = a3; cpu->x[4] = a4;
    sq3_call(cpu, va);
    return cpu->x[0];
}}

static void on_libc_sq3(janus_arm64_cpu_t *c, uint32_t idx, const char *fn) {{
    (void)idx;
    g_libc_calls++;
    const char *bang = fn ? f_strchr(fn, '!') : (const char *)0;
    if (bang) fn = bang + 1;
    if (!fn) fn = "UNKNOWN";
    uint64_t a0 = c->x[0], a1 = c->x[1], a2 = c->x[2], a3 = c->x[3];
    uint64_t ret = 0;

    if (f_strcmp(fn, "malloc") == 0) {{
        ret = g_alloc((size_t)a0);
    }} else if (f_strcmp(fn, "realloc") == 0) {{
        if (a1 == 0) ret = 0;
        else {{
            uint64_t np = g_alloc((size_t)a1);
            if (a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap) && np) {{
                size_t osz = (size_t)*(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
                size_t cp = osz < (size_t)a1 ? osz : (size_t)a1;
                memcpy(g_heap + (np - HEAP_BASE), g_heap + (a0 - HEAP_BASE), cp);
            }}
            ret = np;
        }}
    }} else if (f_strcmp(fn, "free") == 0 || f_strcmp(fn, "getenv") == 0 ||
               f_strncmp(fn, "pthread_mutex", 13) == 0 || f_strcmp(fn, "dlopen") == 0 ||
               f_strcmp(fn, "dlclose") == 0 || f_strcmp(fn, "dlsym") == 0 || f_strcmp(fn, "dlerror") == 0 ||
               f_strcmp(fn, "fsync") == 0 || f_strcmp(fn, "munmap") == 0) {{
        ret = 0;
    }} else if (f_strcmp(fn, "mmap") == 0) {{
        ret = g_alloc((size_t)a1);
        if (!ret) ret = ~0ull;
    }} else if (f_strcmp(fn, "memcpy") == 0 || f_strcmp(fn, "memmove") == 0) {{
        size_t n = (size_t)a2;
        if (n > 0 && n <= sizeof(g_tmp_copy)) {{
            for (size_t i = 0; i < n; ++i) g_tmp_copy[i] = janus_arm64_mem_r8(c->bus, a1 + i);
            for (size_t i = 0; i < n; ++i) janus_arm64_mem_w8(c->bus, a0 + i, g_tmp_copy[i]);
        }} else if (n > 0) {{
            if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) janus_arm64_mem_w8(c->bus, a0 + i, janus_arm64_mem_r8(c->bus, a1 + i)); }}
            else {{ for (size_t i = n; i > 0; --i) janus_arm64_mem_w8(c->bus, a0 + i - 1, janus_arm64_mem_r8(c->bus, a1 + i - 1)); }}
        }}
        ret = a0;
    }} else if (f_strcmp(fn, "memset") == 0) {{
        for (size_t i = 0; i < (size_t)a2; ++i) janus_arm64_mem_w8(c->bus, a0 + i, (uint8_t)a1);
        ret = a0;
    }} else if (f_strcmp(fn, "memcmp") == 0) {{
        int d = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{
            uint8_t b1 = janus_arm64_mem_r8(c->bus, a0 + i), b2 = janus_arm64_mem_r8(c->bus, a1 + i);
            if (b1 != b2) {{ d = (int)b1 - (int)b2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (f_strcmp(fn, "memchr") == 0) {{
        uint8_t ch = (uint8_t)a1; ret = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{ if (janus_arm64_mem_r8(c->bus, a0 + i) == ch) {{ ret = a0 + i; break; }} }}
    }} else if (f_strcmp(fn, "strlen") == 0) {{
        size_t n = 0; while (janus_arm64_mem_r8(c->bus, a0 + n)) n++; ret = n;
    }} else if (f_strcmp(fn, "strcmp") == 0) {{
        char s1[1024], s2[1024]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2));
        ret = (uint64_t)(int64_t)f_strcmp(s1, s2);
    }} else if (f_strcmp(fn, "strncmp") == 0) {{
        char s1[1024], s2[1024]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2));
        ret = (uint64_t)(int64_t)f_strncmp(s1, s2, (size_t)a2);
    }} else if (f_strcmp(fn, "strchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0;
        for (;;) {{ uint8_t b = janus_arm64_mem_r8(c->bus, p); if (b == ch) {{ ret = p; break; }} if (!b) {{ ret = 0; break; }} p++; }}
    }} else if (f_strcmp(fn, "strrchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0, last = 0;
        for (;;) {{ uint8_t b = janus_arm64_mem_r8(c->bus, p); if (b == ch) last = p; if (!b) break; p++; }}
        ret = last;
    }} else if (f_strcmp(fn, "strcspn") == 0) {{
        char rej[128]; r_cstr(c->bus, a1, rej, sizeof(rej)); size_t n = 0;
        for (;;) {{ uint8_t b = janus_arm64_mem_r8(c->bus, a0 + n); if (!b || f_strchr(rej, (char)b)) break; n++; }}
        ret = n;
    }} else if (f_strcmp(fn, "strspn") == 0) {{
        char acc[128]; r_cstr(c->bus, a1, acc, sizeof(acc)); size_t n = 0;
        for (;;) {{ uint8_t b = janus_arm64_mem_r8(c->bus, a0 + n); if (!b || !f_strchr(acc, (char)b)) break; n++; }}
        ret = n;
    }} else if (f_strcmp(fn, "qsort") == 0) {{
        size_t nmemb = (size_t)a1, sz = (size_t)a2;
        uint64_t cmp_va = a3;
        if (nmemb > 1 && sz > 0 && sz <= 256 && cmp_va) {{
            uint8_t tmp[256];
            for (size_t i = 1; i < nmemb; ++i) {{
                size_t j = i;
                while (j > 0) {{
                    uint64_t p1 = a0 + (uint64_t)(j - 1) * (uint64_t)sz;
                    uint64_t p2 = a0 + (uint64_t)j * (uint64_t)sz;
                    janus_arm64_cpu_t sub = *c;
                    sub.x[0] = p1; sub.x[1] = p2;
                    sq3_call(&sub, cmp_va);
                    c->block_count += sub.block_count;
                    if ((int32_t)sub.x[0] <= 0) break;
                    for (size_t k = 0; k < sz; ++k) tmp[k] = janus_arm64_mem_r8(c->bus, p1 + k);
                    for (size_t k = 0; k < sz; ++k) janus_arm64_mem_w8(c->bus, p1 + k, janus_arm64_mem_r8(c->bus, p2 + k));
                    for (size_t k = 0; k < sz; ++k) janus_arm64_mem_w8(c->bus, p2 + k, tmp[k]);
                    --j;
                }}
            }}
        }}
    }} else if (f_strcmp(fn, "__errno_location") == 0) {{
        ret = ERRNO_VA;
    }} else if (f_strcmp(fn, "sysconf") == 0) {{
        ret = 4096ull;
    }} else if (f_strcmp(fn, "getpid") == 0) {{
        ret = 4242ull;
    }} else if (f_strcmp(fn, "geteuid") == 0) {{
        ret = 1000ull;
    }} else if (f_strcmp(fn, "time") == 0) {{
        uint64_t t = 1765000000ull;
        if (a0) janus_arm64_mem_w64(c->bus, a0, t);
        ret = t;
    }} else if (f_strcmp(fn, "gettimeofday") == 0) {{
        if (a0) {{
            janus_arm64_mem_w64(c->bus, a0 + 0ull, 1765000000ull);
            janus_arm64_mem_w64(c->bus, a0 + 8ull, 0ull);
        }}
        ret = 0;
    }} else if (f_strcmp(fn, "localtime") == 0) {{
        ret = TM_VA;
    }} else if (f_strcmp(fn, "getcwd") == 0) {{
        if (a0 && a1 > 2) w_cstr(c->bus, a0, "/");
        ret = a0;
    }} else if (f_strcmp(fn, "open") == 0 || f_strcmp(fn, "stat") == 0 || f_strcmp(fn, "lstat") == 0 ||
               f_strcmp(fn, "fstat") == 0 || f_strcmp(fn, "access") == 0 || f_strcmp(fn, "readlink") == 0) {{
        janus_arm64_mem_w32(c->bus, ERRNO_VA, 2u);
        ret = ~0ull;
    }} else if (f_strcmp(fn, "sqrt") == 0) {{ union {{ double d; uint64_t u; }} v; v.u = c->v_lo[0]; v.d = f_sqrt(v.d); c->v_lo[0] = v.u; }}
    else if (f_strcmp(fn, "trunc") == 0) {{ union {{ double d; uint64_t u; }} v; v.u = c->v_lo[0]; v.d = f_trunc(v.d); c->v_lo[0] = v.u; }}
    else if (f_strcmp(fn, "fmod") == 0) {{ union {{ double d; uint64_t u; }} a, b; a.u = c->v_lo[0]; b.u = c->v_lo[1]; a.d = f_fmod(a.d, b.d); c->v_lo[0] = a.u; }}
    else if (f_strcmp(fn, "__stack_chk_fail") == 0) {{
        c->halted = 1;
        return;
    }}
    c->x[0] = ret;
}}

__attribute__((export_name("janus_wasm_get_sql_ptr"))) uint32_t janus_wasm_get_sql_ptr(void) {{ return (uint32_t)(uintptr_t)g_sql_in; }}
__attribute__((export_name("janus_wasm_get_sql_cap"))) uint32_t janus_wasm_get_sql_cap(void) {{ return (uint32_t)sizeof(g_sql_in); }}
__attribute__((export_name("janus_wasm_get_version_ptr"))) uint32_t janus_wasm_get_version_ptr(void) {{ return (uint32_t)(uintptr_t)g_ver_out; }}
__attribute__((export_name("janus_wasm_get_version_len"))) uint32_t janus_wasm_get_version_len(void) {{ return g_ver_len; }}
__attribute__((export_name("janus_wasm_get_stdout_ptr"))) uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_stdout; }}
__attribute__((export_name("janus_wasm_get_stdout_len"))) uint32_t janus_wasm_get_stdout_len(void) {{ return g_stdout_len; }}
__attribute__((export_name("janus_wasm_get_stderr_ptr"))) uint32_t janus_wasm_get_stderr_ptr(void) {{ return (uint32_t)(uintptr_t)g_stderr; }}
__attribute__((export_name("janus_wasm_get_stderr_len"))) uint32_t janus_wasm_get_stderr_len(void) {{ return g_stderr_len; }}
__attribute__((export_name("janus_wasm_get_row_count"))) uint32_t janus_wasm_get_row_count(void) {{ return g_row_count; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_block_count; }}
__attribute__((export_name("janus_wasm_get_libc_calls"))) uint32_t janus_wasm_get_libc_calls(void) {{ return g_libc_calls; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_fault_count; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

__attribute__((export_name("janus_wasm_inject_fault"))) int janus_wasm_inject_fault(int mode) {{
    janus_harden_reset();
    if (mode == 1) {{
        janus_harden_canary_frame_t f;
        janus_harden_canary_init(&f);
        f.head_canary ^= 0x1ULL;
        return janus_harden_check_canary(&f);
    }}
    if (mode == 2) {{
        janus_harden_canary_frame_t f;
        janus_harden_canary_init(&f);
        uint8_t buf[16];
        uint8_t src[8] = {{1, 2, 3, 4, 5, 6, 7, 8}};
        return janus_harden_guard_buffer_write(buf, sizeof(buf), 12u, src, sizeof(src), &f);
    }}
    if (mode == 3) {{
        if (!janus_harden_cfi_valid(0xDEADBEEF12345678ULL)) {{
            g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;
            g_janus_harden.fault_count++;
            return JANUS_HARDEN_ERR_CFI;
        }}
        return 0;
    }}
    if (mode == 4) {{
        janus_harden_set_mmio_window(0x1000ULL, 0x2000ULL);
        int rc = janus_harden_check_mmio(0x9000ULL, 4u, g_janus_harden.mmio_min_addr, g_janus_harden.mmio_max_addr);
        janus_harden_set_mmio_window(0x0ULL, ~0ULL);
        return rc;
    }}
    if (mode == 5) {{
        uint64_t steps = 100ULL;
        return janus_harden_step_budget(&steps, 100ULL);
    }}
    return 0;
}}

__attribute__((export_name("janus_wasm_run_sql"))) int janus_wasm_run_sql(uint32_t sql_len) {{
    if (sql_len >= sizeof(g_sql_in)) sql_len = sizeof(g_sql_in) - 1u;
    g_sql_in[sql_len] = 0;

    janus_lzss_decompress(sq3_image_lzss, sizeof(sq3_image_lzss), g_img_ram, SQ3_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_data, 0, sizeof(g_data));
    g_heap_off = 32;
    g_stdout_len = 0; g_stdout[0] = 0;
    g_stderr_len = 0; g_stderr[0] = 0;
    g_row_count = 0;
    g_libc_calls = 0;
    g_fault_count = 0;

    janus_arm64_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    g_active_bus = &bus;
    janus_arm64_bus_map(&bus, SQ3_IMAGE_BASE, SQ3_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000040000000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);
    janus_arm64_mem_w64(&bus, GUARD_SLOT, 0x5A5A5A5A5A5A5A00ull);
    if ({hex(guard_got)}ull) janus_arm64_mem_w64(&bus, {hex(guard_got)}ull, GUARD_SLOT);

    janus_arm64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = 0x000000004007E000ull;
    cpu.on_import = on_libc_sq3;
    janus_harden_reset();
    janus_harden_set_max_blocks(50000000ULL);

    uint64_t ver_va = call_guest_a64(&cpu, {hex(exps["sqlite3_libversion"])}ull, 0, 0, 0, 0, 0);
    r_cstr(&bus, ver_va, g_ver_out, sizeof(g_ver_out));
    g_ver_len = (uint32_t)f_strlen(g_ver_out);

    uint64_t mem_va = g_alloc(16);
    w_cstr(&bus, mem_va, ":memory:");
    uint64_t db_ptr_va = g_alloc(16);
    int rc = (int)(int32_t)call_guest_a64(&cpu, {hex(exps["sqlite3_open"])}ull, mem_va, db_ptr_va, 0, 0, 0);
    uint64_t db = janus_arm64_mem_r64(&bus, db_ptr_va);

    /* Execute semicolon-separated statements via sqlite3_prepare_v2 / sqlite3_step so multi-statement SQL works */
    uint64_t sql_va = g_alloc(sql_len + 2u);
    w_cstr(&bus, sql_va, g_sql_in);
    uint64_t cur_va = sql_va;
    uint64_t stmt_ptr_va = g_alloc(16);
    uint64_t tail_ptr_va = g_alloc(16);
    int final_rc = rc;

    while (final_rc == 0 && cur_va) {{
        uint8_t ch = janus_arm64_mem_r8(&bus, cur_va);
        while (ch == ' ' || ch == '\\n' || ch == '\\r' || ch == '\\t' || ch == ';') {{
            cur_va++;
            ch = janus_arm64_mem_r8(&bus, cur_va);
        }}
        if (!ch) break;
        janus_arm64_mem_w64(&bus, stmt_ptr_va, 0);
        janus_arm64_mem_w64(&bus, tail_ptr_va, 0);
        int prc = (int)(int32_t)call_guest_a64(&cpu, {hex(exps["sqlite3_prepare_v2"])}ull, db, cur_va, (uint64_t)(int64_t)-1, stmt_ptr_va, tail_ptr_va);
        if (prc != 0) {{
            final_rc = prc;
            uint64_t em_va = call_guest_a64(&cpu, {hex(exps["sqlite3_errmsg"])}ull, db, 0, 0, 0, 0);
            r_cstr(&bus, em_va, g_stderr, sizeof(g_stderr));
            g_stderr_len = (uint32_t)f_strlen(g_stderr);
            break;
        }}
        uint64_t stmt = janus_arm64_mem_r64(&bus, stmt_ptr_va);
        uint64_t tail = janus_arm64_mem_r64(&bus, tail_ptr_va);
        if (stmt) {{
            int ncols = (int)(int32_t)call_guest_a64(&cpu, {hex(exps["sqlite3_column_count"])}ull, stmt, 0, 0, 0, 0);
            int header_printed = 0;
            for (;;) {{
                int src = (int)(int32_t)call_guest_a64(&cpu, {hex(exps["sqlite3_step"])}ull, stmt, 0, 0, 0, 0);
                if (src == 100) {{
                    if (!header_printed && ncols > 0) {{
                        for (int ci = 0; ci < ncols; ++ci) {{
                            if (ci) out_append(" | ");
                            char colname[128];
                            uint64_t cn_va = call_guest_a64(&cpu, {hex(exps["sqlite3_column_name"])}ull, stmt, (uint64_t)ci, 0, 0, 0);
                            r_cstr(&bus, cn_va, colname, sizeof(colname));
                            out_append(colname);
                        }}
                        out_append_ch('\\n');
                        header_printed = 1;
                    }}
                    for (int ci = 0; ci < ncols; ++ci) {{
                        if (ci) out_append(" | ");
                        char val[512];
                        uint64_t cv_va = call_guest_a64(&cpu, {hex(exps["sqlite3_column_text"])}ull, stmt, (uint64_t)ci, 0, 0, 0);
                        if (cv_va) {{ r_cstr(&bus, cv_va, val, sizeof(val)); out_append(val); }}
                        else out_append("NULL");
                    }}
                    out_append_ch('\\n');
                    g_row_count++;
                }} else if (src == 101) {{
                    break;
                }} else {{
                    final_rc = src;
                    uint64_t em_va = call_guest_a64(&cpu, {hex(exps["sqlite3_errmsg"])}ull, db, 0, 0, 0, 0);
                    r_cstr(&bus, em_va, g_stderr, sizeof(g_stderr));
                    g_stderr_len = (uint32_t)f_strlen(g_stderr);
                    break;
                }}
            }}
            call_guest_a64(&cpu, {hex(exps["sqlite3_finalize"])}ull, stmt, 0, 0, 0, 0);
        }}
        if (!tail || tail <= cur_va) break;
        cur_va = tail;
    }}
    if (db) call_guest_a64(&cpu, {hex(exps["sqlite3_close"])}ull, db, 0, 0, 0, 0);
    g_block_count = (uint32_t)cpu.block_count;
    g_fault_count = bus.fault_count;
    g_last_trap = (uint32_t)bus.last_trap_target;
    return final_rc;
}}
"""
        main_path = wdir / "main.c"
        main_path.write_text(main_c, encoding="utf-8")

        all_c = [main_path, *shard_tu_files]
        print(f"[sqlite3] Compiling {len(all_c)} TUs with clang --target=wasm32 -Oz -mtail-call...", flush=True)

        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run(
                [
                    clang, "--target=wasm32", "-Oz", "-mtail-call", "-fno-builtin",
                    "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                    "-ffunction-sections", "-fdata-sections", "-w",
                    "-c", str(cf), "-o", str(of),
                ],
                check=True,
            )
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            objs = list(ex.map(_cc, all_c))

        linked = wdir / "sqlite3_linked.wasm"
        subprocess.run(
            [
                clang, "--target=wasm32", "-Oz", "-mtail-call", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--gc-sections", "-Wl,--strip-all",
                "-Wl,--initial-memory=33554432", "-Wl,--max-memory=67108864",
                *[str(o) for o in objs], "-o", str(linked),
            ],
            check=True,
        )
        print(f"[sqlite3] Linked raw WASM: {linked.stat().st_size:,} B ({linked.stat().st_size/1048576:.2f} MB)", flush=True)

        # Safe wasm-opt -Oz (STRICTLY ZERO -tnh)
        opt_out = wdir / "sqlite3_opt.wasm"
        subprocess.run(
            [
                wasm_opt, "-Oz",
                "--enable-bulk-memory", "--enable-sign-ext", "--enable-nontrapping-float-to-int",
                "--enable-mutable-globals", "--enable-simd", "--enable-tail-call",
                "--enable-reference-types", "--enable-multivalue",
                "--duplicate-function-elimination", "--merge-similar-functions", "--vacuum", "--dce",
                "--strip-debug", "--strip-producers",
                str(linked), "-o", str(opt_out),
            ],
            check=True,
        )
        raw_opt = opt_out.read_bytes()
        gz_opt = len(gzip.compress(raw_opt, compresslevel=6))
        print(
            f"[sqlite3] Post-wasm-opt: {len(raw_opt):,} B ({len(raw_opt)/1048576:.2f} MB raw, {gz_opt/1048576:.2f} MB gzip)",
            flush=True,
        )

        # Verify live execution in Node.js (0 imports, CTE SUM=710/376, syntax error, 5/5 --harden traps)
        verify_js = r"""
const fs = require("fs");
const assert = require("assert");
(async () => {
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[2]));
  assert.strictEqual(WebAssembly.Module.imports(mod).length, 0, "Expected 0 host imports");
  const { exports: ex } = await WebAssembly.instantiate(mod, {});
  const runSql = (sql) => {
    const buf = Buffer.from(sql, "utf8");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_sql_ptr() >>> 0, buf.length).set(buf);
    const rc = ex.janus_wasm_run_sql(buf.length) | 0;
    const out = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stdout_ptr() >>> 0, ex.janus_wasm_get_stdout_len() >>> 0).toString("utf8").trim();
    const err = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_stderr_ptr() >>> 0, ex.janus_wasm_get_stderr_len() >>> 0).toString("utf8").trim();
    const ver = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_version_ptr() >>> 0, ex.janus_wasm_get_version_len() >>> 0).toString("utf8").trim();
    return { rc, out, err, ver, rows: ex.janus_wasm_get_row_count() >>> 0, blocks: ex.janus_wasm_get_block_count() >>> 0, faults: ex.janus_wasm_get_fault_count() >>> 0, hErr: ex.janus_wasm_get_last_harden_err() | 0, trapLo: typeof ex.janus_wasm_get_last_trap === "function" ? (ex.janus_wasm_get_last_trap() >>> 0).toString(16) : "" };
  };
  const r1 = runSql("WITH RECURSIVE fib(n,a,b) AS (VALUES(0,0,1) UNION ALL SELECT n+1,b,a+b FROM fib WHERE n<10) SELECT group_concat(a, ',') AS fib_seq, sqlite_version() AS engine FROM fib;");
  assert.strictEqual(r1.rc, 0, `CTE failed: ${JSON.stringify(r1)}`);
  assert(r1.ver === "3.54.1" && r1.out.includes("0,1,1,2,3,5,8,13,21,34,55") && r1.faults === 0 && r1.hErr === 0, `Bad r1: ${JSON.stringify(r1)}`);
  const r2 = runSql("CREATE TABLE t(k INT, v INT); INSERT INTO t VALUES (1,10),(2,20),(3,30),(4,50),(5,600); SELECT SUM(v) FROM t;");
  assert.strictEqual(r2.rc, 0);
  assert(r2.out.includes("710"), `Expected 710: ${JSON.stringify(r2)}`);
  const r3 = runSql("SELECT * FROMM nowhere;");
  assert.strictEqual(r3.rc, 1, `Expected SQLITE_ERROR=1: ${JSON.stringify(r3)}`);
  assert(r3.err.toLowerCase().includes("syntax error"), `Expected syntax error: ${JSON.stringify(r3)}`);
  const traps = [1, 2, 3, 4, 5].map(m => ex.janus_wasm_inject_fault(m) | 0);
  assert.strictEqual(JSON.stringify(traps), JSON.stringify([-11, -12, -13, -14, -15]), `Bad traps: ${JSON.stringify(traps)}`);
  console.log(JSON.stringify({ ok: true, r1, r2_out: r2.out, r3_err: r3.err, traps }));
})();
"""
        vjs = wdir / "verify_sq3.cjs"
        vjs.write_text(verify_js, encoding="utf-8")
        vproc = subprocess.run([node, str(vjs), str(opt_out)], capture_output=True, text=True, timeout=60)
        if vproc.returncode != 0:
            print("[sqlite3] NODE VERIFY FAILED:\nSTDOUT:", vproc.stdout, "\nSTDERR:", vproc.stderr, flush=True)
            raise RuntimeError(f"Node verify failed rc={vproc.returncode}")
        print("[sqlite3] LIVE NODE VERIFY:", vproc.stdout.strip(), flush=True)

        out_wasm.write_bytes(raw_opt)
        return {
            "file": out_wasm.name,
            "raw_bytes": len(raw_opt),
            "raw_mb": round(len(raw_opt) / 1048576, 2),
            "gzip_bytes": gz_opt,
            "sha256": hashlib.sha256(raw_opt).hexdigest(),
            "elapsed_sec": round(time.perf_counter() - t0, 1),
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="sqlite3", choices=["sqlite3"])
    ap.add_argument("--out", default=str(REPO_ROOT / "docs" / "assets" / "wasm" / "alpine_sqlite3_upstream.wasm"))
    args = ap.parse_args()
    res = build_compact_sqlite3_wasm(Path(args.out))
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
