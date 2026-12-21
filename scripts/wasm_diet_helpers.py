#!/usr/bin/env python3
"""JANUS v2.0.0 Track B.2: Sound Function-Granularity Reachability Pruning Helpers.

Extracts exact function boundaries from ELF (.eh_frame FDEs + .dynsym/.symtab),
PE32+ x86-64/ARM64 (.pdata), and Mach-O (LC_FUNCTION_STARTS), then performs an
O(N) function-granularity BFS from the exercised binary entry points so every
kept function retains 100% of its internal basic blocks, jump tables, and
cross-block ADRP+ADD computations while eliminating unreachable modules (such
as FTS5/R-Tree/Session in SQLite, ZDICT/ZSTDMT/legacy in Zstd, gz*/inflateBack*
in zlib, and keygen/scrypt/signing in Minisign verify builds).

License: Apache-2.0
"""
from __future__ import annotations

import bisect
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

LLVM_OBJDUMP = "/opt/homebrew/opt/llvm/bin/llvm-objdump"
LLVM_READOBJ = "/opt/homebrew/opt/llvm/bin/llvm-readobj"


def extract_function_ranges(drv: Any, raw_bytes: Optional[bytes] = None) -> List[Tuple[int, int]]:
    """Return sorted non-overlapping (start_va, end_va) function ranges for ELF/PE/Mach-O."""
    raw = raw_bytes if raw_bytes is not None else getattr(drv, "raw_bytes", None)
    if not raw:
        raw = bytes(drv.image)
    base = int(drv.image_base)
    raw_ranges: List[Tuple[int, int]] = []

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=True) as tf:
        tf.write(raw)
        tf.flush()
        if raw[:4] == b"\x7fELF":
            e_endian = "<" if raw[5] == 1 else ">"
            e_type = struct.unpack_from(e_endian + "H", raw, 16)[0]
            delta = base if e_type == 3 else 0
            # 1. Exact .eh_frame FDE ranges
            p = subprocess.run([LLVM_OBJDUMP, "--dwarf=frames", tf.name], capture_output=True, text=True)
            for m in re.finditer(r"pc=([0-9a-fA-F]+)\.\.\.([0-9a-fA-F]+)", p.stdout):
                lo, hi = int(m.group(1), 16), int(m.group(2), 16)
                if hi > lo:
                    if lo < base and delta:
                        lo += delta
                        hi += delta
                    raw_ranges.append((lo, hi))
            # 2. .dynsym + .symtab function symbols (critical when .eh_frame has 0-1 FDEs)
            for flag in ("--dyn-symbols", "--symbols"):
                ps = subprocess.run([LLVM_READOBJ, flag, tf.name], capture_output=True, text=True)
                val: Optional[int] = None
                sz: Optional[int] = None
                is_fn = False
                for line in ps.stdout.splitlines():
                    s = line.strip()
                    if s.startswith("Symbol {"):
                        val = sz = None
                        is_fn = False
                    elif s.startswith("Value:"):
                        val = int(s.split()[1], 0)
                    elif s.startswith("Size:"):
                        sz = int(s.split()[1], 0)
                    elif "Type: Function" in s:
                        is_fn = True
                    elif s == "}" and is_fn and val and sz and sz > 0:
                        lo = val + delta if (val < base and delta) else val
                        raw_ranges.append((lo, lo + sz))
        elif raw[:2] == b"MZ":
            pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
            mach = struct.unpack_from("<H", raw, pe_off + 4)[0]
            for sec in drv.sections:
                if sec.name == ".pdata":
                    off = sec.vaddr - base
                    pdata = bytes(drv.image[off : off + sec.raw_size])
                    if mach == 0x8664:
                        for i in range(0, len(pdata) - 11, 12):
                            b_rva, e_rva, _ = struct.unpack_from("<III", pdata, i)
                            if b_rva and e_rva > b_rva:
                                raw_ranges.append((base + b_rva, base + e_rva))
                    elif mach == 0xAA64:
                        for i in range(0, len(pdata) - 7, 8):
                            b_rva, w1 = struct.unpack_from("<II", pdata, i)
                            if not b_rva:
                                continue
                            if (w1 & 3) != 0:
                                flen = ((w1 >> 2) & 0x7FF) * 4
                            else:
                                xoff = w1 & ~3
                                if 0 <= xoff <= len(drv.image) - 4:
                                    x0 = struct.unpack_from("<I", drv.image, xoff)[0]
                                    flen = (x0 & 0x3FFFF) * 4
                                else:
                                    flen = 0
                            if flen > 0:
                                raw_ranges.append((base + b_rva, base + b_rva + flen))
        else:
            p = subprocess.run([LLVM_OBJDUMP, "--macho", "--function-starts", tf.name], capture_output=True, text=True)
            starts = sorted({int(m.group(1), 16) for m in re.finditer(r"0x([0-9a-fA-F]+)", p.stdout)})
            text_end = max((int(s.vaddr) + int(max(s.raw_size, s.vsize)) for s in drv.sections if "text" in s.name.lower()), default=0)
            for i, lo in enumerate(starts):
                hi = starts[i + 1] if i + 1 < len(starts) else max(lo + 4096, text_end)
                if hi > lo:
                    raw_ranges.append((lo, hi))

    if not raw_ranges:
        return []
    # Deduplicate identical starts (keep largest end for same start), avoid merging distinct adjacent functions
    by_start: Dict[int, int] = {}
    for lo, hi in raw_ranges:
        if lo not in by_start or hi > by_start[lo]:
            by_start[lo] = hi
    sorted_starts = sorted(by_start.keys())
    clean: List[Tuple[int, int]] = []
    for i, lo in enumerate(sorted_starts):
        hi = by_start[lo]
        if i + 1 < len(sorted_starts) and hi > sorted_starts[i + 1]:
            hi = sorted_starts[i + 1]
        if hi > lo:
            clean.append((lo, hi))
    return clean


def prune_blocks_by_function_reachability(
    drv: Any,
    blocks: Sequence[Tuple[Any, ...]],
    blk_pfx: str,
    arch: str,
    reachable_roots: Sequence[int],
    *,
    raw_bytes: Optional[bytes] = None,
    embedded_img_bytes: Optional[bytes] = None,
    va_index: int = 0,
    body_index: int = -1,
    data_scan_bytes: int = 256,
    seed_pe_crt: bool = True,
    seed_relro_tables: bool = False,
) -> Set[int]:
    """Compute sound set of reachable block VAs at function granularity.

    - Every block inside a known function range `[lo, hi)` shares a single unit ID,
      so keeping any block keeps the entire function (all internal switch cases,
      fallthroughs, and cross-block ADRP+ADD sequences stay intact).
    - Scans referenced data-section addresses non-recursively (depth <= 1 for
      struct-to-vtable pointers) matching ONLY known function entry VAs (or
      within-section jump-table entries for functions without FDEs).
    """
    if not reachable_roots or not blocks:
        return {int(b[va_index]) for b in blocks}

    blk_bodies: Dict[int, str] = {int(b[va_index]): str(b[body_index]) for b in blocks}
    all_vas: Set[int] = set(blk_bodies.keys())
    img_bytes = embedded_img_bytes if embedded_img_bytes is not None else bytes(drv.image)
    img_base = int(drv.image_base)
    endian = "big" if arch in ("m68k", "ppc_be", "ppc", "mips_be", "s390x", "sparc", "sparc64") else "little"
    is_64 = arch in ("x86_64", "arm64", "sparc64", "s390x", "riscv64", "alpha", "alpha_le")
    ptr_sz = 8 if is_64 else 4

    fn_ranges = extract_function_ranges(drv, raw_bytes=raw_bytes)
    starts = [lo for lo, _ in fn_ranges]

    # Map every block VA to a unit ID (either its enclosing function index, or its own singleton unit)
    va_to_unit: Dict[int, int] = {}
    unit_vas: Dict[int, List[int]] = {}
    fn_start_vas: Set[int] = set()
    next_uid = len(fn_ranges)

    for va in sorted(all_vas):
        idx = bisect.bisect_right(starts, va) - 1
        if idx >= 0 and fn_ranges[idx][0] <= va < fn_ranges[idx][1]:
            uid = idx
            if va == fn_ranges[idx][0]:
                fn_start_vas.add(va)
        else:
            uid = next_uid
            next_uid += 1
        va_to_unit[va] = uid
        unit_vas.setdefault(uid, []).append(va)

    # First block of each FDE function is always a valid fn_start (handles alignment padding)
    for uid in range(len(fn_ranges)):
        if uid in unit_vas:
            fn_start_vas.add(unit_vas[uid][0])
    for eva in drv.exports.values():
        ev = (int(eva) & ~1) if arch == "arm32" else int(eva)
        if ev in all_vas:
            fn_start_vas.add(ev)

    text_min_va = min(all_vas) if all_vas else 0x1000

    # Identify readable data sections (excluding .text/.eh_frame)
    data_secs: List[Tuple[int, int, str]] = []
    for sec in drv.sections:
        nm = sec.name or ""
        if nm in (".rodata", ".rdata", ".data", ".data.rel.ro", ".got", ".got.plt", ".init_array", ".fini_array", ".plt", ".plt.got") or nm.startswith(".CRT") or nm.startswith("__DATA") or nm.startswith("__CONST"):
            s0 = int(sec.vaddr)
            s1 = s0 + int(max(sec.raw_size, sec.vsize))
            if s1 > s0:
                data_secs.append((s0, s1, nm))

    def _find_data_sec(addr: int) -> Optional[Tuple[int, int, str]]:
        for s0, s1, nm in data_secs:
            if s0 <= addr < s1:
                return (s0, s1, nm)
        return None

    visited_units: Set[int] = set()
    scanned_data: Set[Tuple[int, int]] = set()  # (aligned_va, depth)
    worklist: List[int] = []

    def _mark_va(va: int) -> None:
        if arch == "arm32":
            va = va & ~1
        uid = va_to_unit.get(va)
        if uid is not None and uid not in visited_units:
            visited_units.add(uid)
            worklist.append(uid)

    for rv in reachable_roots:
        _mark_va(int(rv))

    # For PE32+ binaries (MinGW/MSVC), seed small CRT initializer pointer arrays (.CRT$XCA..XCZ / .init_array)
    if seed_pe_crt and (raw_bytes or b"")[:2] == b"MZ":
        for s0, s1, nm in data_secs:
            if nm.startswith(".CRT") or nm == ".init_array":
                off0 = max(0, s0 - img_base)
                off1 = min(len(img_bytes), s1 - img_base)
                for p in range(off0, max(off0, off1 - ptr_sz + 1), ptr_sz):
                    v = int.from_bytes(img_bytes[p : p + ptr_sz], endian)
                    if v in fn_start_vas:
                        _mark_va(v)

    if seed_relro_tables:
        for s0, s1, nm in data_secs:
            if nm in (".init_array", ".data.rel.ro"):
                off0 = max(0, s0 - img_base)
                off1 = min(len(img_bytes), s1 - img_base)
                for p in range(off0, max(off0, off1 - ptr_sz + 1), ptr_sz):
                    v = int.from_bytes(img_bytes[p : p + ptr_sz], endian)
                    if v in fn_start_vas:
                        _mark_va(v)

    def _is_plausible_va(val: int) -> bool:
        if val < 0x100:
            return False
        # Exclude common bitmasks and power-of-two sizes (0x1000, 0x7fff, 0xffff, 0x10000, ...)
        if (val & (val - 1)) == 0 or ((val + 1) & val) == 0:
            return False
        return True

    def _is_code_va(val: int) -> bool:
        v = (val & ~1) if arch == "arm32" else val
        return v >= text_min_va and v in all_vas and _is_plausible_va(v)

    def _scan_data_ptr(tva: int, depth: int, allow_jtab: bool = False) -> None:
        if not _is_plausible_va(tva):
            return
        sec_info = _find_data_sec(tva)
        if sec_info is None:
            return
        s0, s1, _ = sec_info
        aligned = tva & ~(ptr_sz - 1) if not allow_jtab else (tva & ~3)
        key = (aligned, depth)
        if key in scanned_data:
            return
        scanned_data.add(key)
        off0 = aligned - img_base
        sec_end_off = min(len(img_bytes), s1 - img_base)
        if off0 < 0 or off0 >= sec_end_off:
            return
        window = data_scan_bytes if depth == 0 else min(96, data_scan_bytes)
        lim = min(sec_end_off, off0 + window)
        step = 4 if (not is_64 or allow_jtab) else 8
        for p in range(off0, max(off0, lim - step + 1), step):
            if allow_jtab and p + 4 <= lim:
                s32 = int.from_bytes(img_bytes[p : p + 4], endian, signed=True)
                for cand in (tva + s32, (img_base + p) + s32):
                    if _is_code_va(cand):
                        _mark_va(cand)
            if p + ptr_sz <= lim:
                u = int.from_bytes(img_bytes[p : p + ptr_sz], endian, signed=False)
                if _is_code_va(u):
                    _mark_va(u)
                elif not is_64 and _is_code_va(u + img_base):
                    _mark_va(u + img_base)
                elif depth < 0 and _find_data_sec(u) is not None:
                    _scan_data_ptr(u, depth + 1, allow_jtab=False)

    jmp_re = re.compile(rf"\b{re.escape(blk_pfx)}([0-9a-fA-F]+)\s*\(")
    hex_re = re.compile(r"0x([0-9a-fA-F]{3,16})(?:ull|u)?\b")
    adrp_re = re.compile(r"0x([0-9a-fA-F]+000)ull")
    add_lo_re = re.compile(r"0x([0-9a-fA-F]{1,3})(?:ull|u)?\b")

    while worklist:
        uid = worklist.pop()
        is_singleton = uid >= len(fn_ranges)
        vas_in_fn = unit_vas.get(uid, [])
        for cva in vas_in_fn:
            body = blk_bodies[cva]
            for jm in jmp_re.finditer(body):
                tva = int(jm.group(1), 16)
                if tva in va_to_unit:
                    _mark_va(tva)
            if arch == "arm64":
                # Only pair ADRP page with ADD low-12 offset within the SAME basic block
                blk_pages = [int(pm.group(1), 16) for pm in adrp_re.finditer(body)]
                if blk_pages:
                    blk_los = [int(lm.group(1), 16) for lm in add_lo_re.finditer(body)]
                    for pg in blk_pages:
                        for lo in blk_los:
                            comb = pg + lo
                            if _is_code_va(comb):
                                _mark_va(comb)
                            elif _find_data_sec(comb) is not None:
                                _scan_data_ptr(comb, 0, allow_jtab=is_singleton)
            for hm in hex_re.finditer(body):
                val = int(hm.group(1), 16)
                if _is_code_va(val):
                    _mark_va(val)
                elif _find_data_sec(val) is not None:
                    _scan_data_ptr(val, 0, allow_jtab=is_singleton)

    kept_vas: Set[int] = set()
    for uid in visited_units:
        kept_vas.update(unit_vas.get(uid, []))
    return kept_vas
