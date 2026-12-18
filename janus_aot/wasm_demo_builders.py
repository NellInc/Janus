"""Reproducible zero-import WebAssembly demo builders for JANUS-AOT.

Provides clean-room, deterministic builders that lift and compile unmodified
third-party x86-64 binaries and open-source/public-domain engines into hardened
(`--harden`), zero-import browser WebAssembly (`.wasm`) modules using an
O(1)-stack trampoline and an O(log N) binary-search block dispatcher:

  - `doomgeneric_freedoom`: Pure-C `ozkl/doomgeneric` (320x200 playable Doom)
    + BSD-3-Clause Freedoom E1M1 trimmed IWAD (`trim_freedoom_wad_for_e1m1`).
  - `alpine_libpng16`: Unmodified Alpine Linux v3.21 `libpng16.so.16.59.0`
    (30,572 x86-64 instructions, 276 exports) + freestanding `madler/zlib 1.3.1`.
  - `second_reality`: Public-domain 1993 Future Crew *Second Reality* 7-scene
    coroutine engine (including `PLZ::vect` 3D cube, `PLZ::plz` 2D plasma,
    Water `demo_blit()` music-sync closure, and O(1) heap reset).
  - `farbrausch_ktg_v2`: Public-domain Farbrausch OpenKTG 3D procedural engine
    + stateful streaming V2 synthesizer (`janus_wasm_fr_audio_start`/`step`).

Clean-room Apache-2.0 software. Zero proprietary binaries or SDKs bundled.
"""
from __future__ import annotations

import concurrent.futures
from dataclasses import dataclass
import gzip
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.request

from .formats import load_driver
from .lift_x64 import lift_x64_driver
from .universal_hardening_and_raw_flash import harden_lifted_c


WASM_DEMO_NAMES = (
    "doomgeneric_freedoom",
    "alpine_libpng16",
    "second_reality",
    "farbrausch_ktg_v2",
    "tobu_gameboy_sm83",
    "neogeo_skylance_m68k",
    "directx_9_10_11_12_webgl2",
    "gba_arkanoid_arm32",
    "ps2_cubes_r5900",
    "ps3_rsxkit_ppc64",
    "ps4_orbis_gnm_3d",
    "ps5_prospero_rdna2_3d",
)

ZLIB_131_URL = "https://github.com/madler/zlib/archive/refs/tags/v1.3.1.tar.gz"


@dataclass
class WasmShardPlan:
    """Sharded O(log N) binary-search C layout ready for parallel wasm32 compilation."""

    prefix: str
    prologue: str
    harden_def: str
    cfi_def: str
    tail_src: str
    shard_bodies: List[str]
    block_count: int


def find_wasm_clang() -> Tuple[str, Dict[str, str]]:
    """Locate an LLVM clang capable of `--target=wasm32` plus wasm-ld on PATH."""
    candidates = [
        "/opt/homebrew/opt/llvm/bin/clang",
        "/usr/local/opt/llvm/bin/clang",
        shutil.which("clang") or "",
    ]
    clang = next((c for c in candidates if c and Path(c).is_file()), "")
    if not clang:
        raise FileNotFoundError("LLVM clang with wasm32 target support not found")
    env = os.environ.copy()
    extra_bins = [
        "/opt/homebrew/opt/lld/bin",
        "/opt/homebrew/opt/llvm/bin",
        "/usr/local/opt/lld/bin",
        "/usr/local/opt/llvm/bin",
    ]
    env["PATH"] = ":".join([b for b in extra_bins if Path(b).is_dir()] + [env.get("PATH", "")])
    return clang, env


def split_lifted_x64_for_wasm(
    c_source: str,
    prefix: str,
    n_shards: int = 8,
    use_tail_calls: bool = False,
) -> WasmShardPlan:
    """Transform hardened x86-64 lifted C into an O(1)-stack, O(log N)-dispatch sharded wasm32 plan.

    Replacing a multi-thousand-case `switch` with a sorted `{va, fn}` binary-search
    table cuts `clang --target=wasm32 -O2` compile time on the dispatcher TU by
    ~200x while keeping zero host imports and full `--harden` CFI/canary/loop checks.
    When `use_tail_calls=True` (requires `-mtail-call`), direct block-to-block edges
    emit WebAssembly `return_call` (`__attribute__((musttail))`) instead of bouncing
    through the indirect dispatch loop, preserving O(1) stack depth and `--harden`
    loop-budget traps while accelerating hot loops dramatically.
    """
    if n_shards < 1:
        raise ValueError("n_shards must be >= 1")

    src = re.sub(
        r"^\s*#include\s*<(?:stdint|stddef|string|stdlib|stdio|math|stdbool|limits)\.h>\s*$",
        "",
        c_source,
        flags=re.M,
    )
    src = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch\(c\);", "return;", src)
    if use_tail_calls:
        src = re.sub(
            r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);",
            r"__attribute__((musttail)) return B64_\1(c);",
            src,
        )
    else:
        src = re.sub(
            r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);",
            lambda m: f"{{ c->rip = 0x{m.group(1)}ull; return; }}",
            src,
        )

    first_blk = re.search(r"^static JANUS_NOINLINE void B64_[0-9a-fA-F]+\(janus_x64_cpu_t \*c\)\s*\{", src, re.M)
    disp_m = re.search(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_dispatch\(janus_x64_cpu_t \*c\)\s*\{{",
        src,
        re.M,
    )
    if not first_blk or not disp_m:
        raise ValueError(f"Could not locate B64 blocks or {prefix}_dispatch in lifted C")

    prologue = src[: first_blk.start()]
    blocks_src = src[first_blk.start() : disp_m.start()]
    tail_src = src[disp_m.start() :]

    blocks_src = blocks_src.replace("static JANUS_NOINLINE void B64_", "JANUS_NOINLINE void B64_")
    prologue = re.sub(
        r"^static JANUS_NOINLINE void (B64_[0-9a-fA-F]+\(janus_x64_cpu_t \*c\));",
        r"extern void \1;",
        prologue,
        flags=re.M,
    )
    prologue = re.sub(
        rf"^static JANUS_NOINLINE void {re.escape(prefix)}_dispatch\(janus_x64_cpu_t \*c\);",
        f"extern void {prefix}_dispatch(janus_x64_cpu_t *c);",
        prologue,
        flags=re.M,
    )
    prologue = re.sub(
        r"^static\s+.*?(uint64_t\s+janus_x64_xmm_(?:lo|hi)\[16\]).*?;",
        r"extern \1;",
        prologue,
        flags=re.M,
    )

    harden_def_m = re.search(
        r"#ifdef JANUS_X64_THREAD_LOCAL\nstatic _Thread_local janus_harden_state_t g_janus_harden = \{\n"
        r"#else\nstatic janus_harden_state_t g_janus_harden = \{\n#endif\n.*?\n\};",
        prologue,
        re.S,
    )
    harden_def = ""
    if harden_def_m:
        harden_def = harden_def_m.group(0).replace("static _Thread_local ", "").replace("static ", "")
        prologue = (
            prologue[: harden_def_m.start()]
            + "extern janus_harden_state_t g_janus_harden;"
            + prologue[harden_def_m.end() :]
        )

    cfi_def_m = re.search(
        r"^static\s+(const\s+uint64_t\s+janus_harden_cfi_targets\[\]\s*=\s*\{[^}]*\};)",
        src,
        re.M | re.S,
    )
    cfi_def = cfi_def_m.group(1) if cfi_def_m else ""
    if cfi_def:
        prologue = re.sub(
            r"^static\s+const\s+uint64_t\s+(janus_harden_cfi_targets\[\])\s*=\s*\{[^}]*\};",
            r"extern const uint64_t \1;",
            prologue,
            flags=re.M | re.S,
        )

    m_disp_full = re.search(
        rf"static JANUS_NOINLINE void {re.escape(prefix)}_dispatch\(janus_x64_cpu_t \*c\) \{{.*?^\}}",
        tail_src,
        re.M | re.S,
    )
    if not m_disp_full:
        raise ValueError(f"Could not extract full {prefix}_dispatch function body")

    disp_text = m_disp_full.group(0)
    pairs = re.findall(r"case 0x([0-9a-fA-F]+)ull:.*?B64_([0-9a-fA-F]+)", disp_text)
    if not pairs:
        pairs = re.findall(r"case 0x([0-9a-fA-F]+)ull:\s*\{\s*c->rip\s*=\s*0x([0-9a-fA-F]+)ull;", disp_text)
    if not pairs:
        raise ValueError(f"No dispatch block cases found in {prefix}_dispatch")
    pairs.sort(key=lambda t: int(t[0], 16))

    tbl_entries = ",\n".join(f"    {{ 0x{va}ull, B64_{fn} }}" for va, fn in pairs)
    n_ent = len(pairs)
    fast_disp = (
        f"typedef void (*{prefix}_blk_fn)(janus_x64_cpu_t *);\n"
        f"typedef struct {{ uint64_t va; {prefix}_blk_fn fn; }} {prefix}_ent_t;\n"
        f"static const {prefix}_ent_t {prefix}_tbl[{n_ent}] = {{\n"
        f"{tbl_entries}\n"
        f"}};\n"
        f"static uint64_t {prefix}_cva[4096];\n"
        f"static {prefix}_blk_fn {prefix}_cfn[4096];\n"
        f"JANUS_NOINLINE void {prefix}_dispatch(janus_x64_cpu_t *c) {{\n"
        f"    while (!c->halted) {{\n"
        f"        uint64_t rip = c->rip;\n"
        f"        if (__builtin_expect(rip == JANUS_X64_RET_SENTINEL, 0)) return;\n"
        f"        uint32_t slot = ((uint32_t)rip ^ ((uint32_t)rip >> 5) ^ ((uint32_t)rip >> 12)) & 4095u;\n"
        f"        if (__builtin_expect({prefix}_cva[slot] == rip, 1)) {{\n"
        f"            {prefix}_cfn[slot](c);\n"
        f"            continue;\n"
        f"        }}\n"
        f"        uint32_t lo = 0u, hi = {n_ent}u;\n"
        f"        while (lo < hi) {{\n"
        f"            uint32_t mid = (lo + hi) >> 1;\n"
        f"            uint64_t mv = {prefix}_tbl[mid].va;\n"
        f"            if (mv < rip) lo = mid + 1u;\n"
        f"            else hi = mid;\n"
        f"        }}\n"
        f"        if (lo < {n_ent}u && {prefix}_tbl[lo].va == rip) {{\n"
        f"            {prefix}_blk_fn fn = {prefix}_tbl[lo].fn;\n"
        f"            {prefix}_cva[slot] = rip;\n"
        f"            {prefix}_cfn[slot] = fn;\n"
        f"            fn(c);\n"
        f"            continue;\n"
        f"        }}\n"
        f"        if (c->on_import && (rip >> 32) == 0xFFFF0000ull) {{\n"
        f"            c->on_import(c, (uint32_t)rip);\n"
        f"            if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) return;\n"
        f"            continue;\n"
        f"        }}\n"
        f"        if (c->bus) c->bus->fault_count++;\n"
        f"        c->halted = 1;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
    )
    tail_src = tail_src[: m_disp_full.start()] + fast_disp + tail_src[m_disp_full.end() :]

    blk_matches = list(re.finditer(r"^JANUS_NOINLINE void B64_[0-9a-fA-F]+\(janus_x64_cpu_t \*c\)\s*\{", blocks_src, re.M))
    blk_chunks = [
        blocks_src[m.start() : (blk_matches[idx + 1].start() if idx + 1 < len(blk_matches) else len(blocks_src))]
        for idx, m in enumerate(blk_matches)
    ]
    shard_sz = max(1, (len(blk_chunks) + n_shards - 1) // n_shards)
    shard_bodies = [
        "".join(blk_chunks[i : i + shard_sz])
        for i in range(0, len(blk_chunks), shard_sz)
        if blk_chunks[i : i + shard_sz]
    ]

    return WasmShardPlan(
        prefix=prefix,
        prologue=prologue,
        harden_def=harden_def,
        cfi_def=cfi_def,
        tail_src=tail_src,
        shard_bodies=shard_bodies,
        block_count=len(pairs),
    )


def _make_dummy_doom_patch_8x8(color_idx: int = 80) -> bytes:
    """Build a valid 8x8 opaque Doom picture-format patch."""
    w, h = 8, 8
    header = struct.pack("<HHhh", w, h, 0, 0)
    col_data_start = 8 + 4 * w
    col_bytes = bytes([0, h, 0] + [color_idx] * h + [0, 0xFF])
    offsets = struct.pack("<" + "I" * w, *[col_data_start + i * len(col_bytes) for i in range(w)])
    return header + offsets + col_bytes * w


def _rewrite_texture_lump(data: bytes, keep_names: set[str], fallback_patch_idx: int) -> bytes:
    """Keep needed textures intact and replace unused textures with valid 8x8 1-patch entries."""
    if len(data) < 4:
        return data
    num_tex = struct.unpack_from("<I", data, 0)[0]
    if num_tex == 0 or 4 + 4 * num_tex > len(data):
        return data
    offsets = struct.unpack_from(f"<{num_tex}I", data, 4)
    new_entries: List[bytes] = []
    for off in offsets:
        if off + 22 > len(data):
            continue
        name_raw = data[off : off + 8]
        tname = name_raw.split(b"\x00", 1)[0].decode("ascii", "ignore").upper()
        patch_count = struct.unpack_from("<H", data, off + 20)[0]
        entry_len = 22 + 10 * patch_count
        if tname in keep_names and off + entry_len <= len(data):
            new_entries.append(data[off : off + entry_len])
        else:
            new_entries.append(
                struct.pack("<8sIHH4sH", name_raw, 0, 8, 8, b"\x00\x00\x00\x00", 1)
                + struct.pack("<hhHHH", 0, 0, fallback_patch_idx, 1, 0)
            )
    base_off = 4 + 4 * len(new_entries)
    out_offsets: List[int] = []
    cur = base_off
    for ent in new_entries:
        out_offsets.append(cur)
        cur += len(ent)
    return struct.pack("<I", len(new_entries)) + struct.pack(f"<{len(out_offsets)}I", *out_offsets) + b"".join(new_entries)


def trim_freedoom_wad_for_e1m1(src_wad: bytes) -> Tuple[bytes, Dict[str, Any]]:
    """Trim a Doom/Freedoom IWAD down to E1M1 + sprites + HUD + flats + valid texture stubs.

    Drops E1M2-E4M9 map geometry, keeps 16-byte placeholder stubs for `D_*`/`DS*`/`DP*`
    sound/music lumps (so `W_GetNumForName` succeeds under `-nomusic -nosfx`), and
    replaces unused E2-E4 wall patches with valid 8x8 opaque Doom patches while
    rewriting unused `TEXTURE1`/`TEXTURE2` definitions to 8x8 1-patch entries so
    `R_GenerateLookup` never fails with "column without a patch".
    """
    if len(src_wad) < 12 or src_wad[:4] not in (b"IWAD", b"PWAD"):
        raise ValueError("Invalid Doom WAD header (expected IWAD or PWAD)")
    magic = src_wad[:4]
    num_lumps, dir_off = struct.unpack_from("<II", src_wad, 4)
    if dir_off + num_lumps * 16 > len(src_wad):
        raise ValueError("Truncated WAD directory")

    lumps: List[Tuple[str, bytes]] = []
    for i in range(num_lumps):
        fpos, fsz, raw_name = struct.unpack_from("<II8s", src_wad, dir_off + i * 16)
        if fpos + fsz > len(src_wad):
            raise ValueError(f"Lump {i} out of bounds")
        lname = raw_name.split(b"\x00", 1)[0].decode("ascii", "ignore").upper()
        lumps.append((lname, src_wad[fpos : fpos + fsz]))

    # Collect texture names referenced by E1M1 sidedefs + animated defaults
    e1m1_tex: set[str] = {
        "AASTINKY", "AASHITTY", "SKY1", "BIGDOOR1", "BIGDOOR2", "BIGDOOR3", "BIGDOOR4",
        "SW1BRCOM", "SW2BRCOM", "SW1STRTN", "SW2STRTN", "SW1COMP", "SW2COMP",
        "SW1COMM", "SW2COMM", "SW1DIRT", "SW2DIRT", "SW1SLAD", "SW2SLAD",
        "SW1STONE", "SW2STONE", "SW1STON1", "SW2STON1", "SW1STON2", "SW2STON2",
        "BLODGR1", "BLODGR2", "BLODGR3", "BLODGR4", "SLADRIP1", "SLADRIP2", "SLADRIP3",
        "FIREBLU1", "FIREBLU2", "FIRELAV3", "FIRELAVA", "FIREMAG1", "FIREMAG2", "FIREMAG3",
        "FIREWALA", "FIREWALB", "FIREWALL", "GSTFONT1", "GSTFONT2", "GSTFONT3",
        "ROCKRED1", "ROCKRED2", "ROCKRED3", "WFALL1", "WFALL2", "WFALL3", "WFALL4",
        "BFALL1", "BFALL2", "BFALL3", "BFALL4", "SFALL1", "SFALL2", "SFALL3", "SFALL4",
    }
    in_e1m1 = False
    for lname, ldata in lumps:
        if re.fullmatch(r"E\dM\d", lname):
            in_e1m1 = (lname == "E1M1")
            continue
        if in_e1m1 and lname == "SIDEDEFS":
            for off in range(0, len(ldata) - 29, 30):
                for toff in (4, 12, 20):
                    tn = ldata[off + toff : off + toff + 8].split(b"\x00", 1)[0].decode("ascii", "ignore").upper()
                    if tn and tn != "-":
                        e1m1_tex.add(tn)

    # Parse PNAMES to find which patch names are referenced by kept textures
    pnames: List[str] = []
    for lname, ldata in lumps:
        if lname == "PNAMES" and len(ldata) >= 4:
            cnt = struct.unpack_from("<I", ldata, 0)[0]
            for j in range(cnt):
                if 4 + (j + 1) * 8 <= len(ldata):
                    pnames.append(ldata[4 + j * 8 : 4 + (j + 1) * 8].split(b"\x00", 1)[0].decode("ascii", "ignore").upper())
            break

    keep_patches: set[str] = set()
    for lname, ldata in lumps:
        if lname in ("TEXTURE1", "TEXTURE2") and len(ldata) >= 4:
            nt = struct.unpack_from("<I", ldata, 0)[0]
            if 4 + 4 * nt <= len(ldata):
                offs = struct.unpack_from(f"<{nt}I", ldata, 4)
                for off in offs:
                    if off + 22 > len(ldata):
                        continue
                    tname = ldata[off : off + 8].split(b"\x00", 1)[0].decode("ascii", "ignore").upper()
                    if tname in e1m1_tex:
                        pcnt = struct.unpack_from("<H", ldata, off + 20)[0]
                        for pj in range(pcnt):
                            po = off + 22 + pj * 10
                            if po + 10 <= len(ldata):
                                pidx = struct.unpack_from("<H", ldata, po + 4)[0]
                                if pidx < len(pnames):
                                    keep_patches.add(pnames[pidx])

    dummy_patch = _make_dummy_doom_patch_8x8()
    fallback_patch_idx = 0
    for idx, pname in enumerate(pnames):
        if pname in keep_patches:
            fallback_patch_idx = idx
            break

    map_sublumps = {
        "THINGS", "LINEDEFS", "SIDEDEFS", "VERTEXES", "SEGS", "SSECTORS",
        "NODES", "SECTORS", "REJECT", "BLOCKMAP",
    }
    out_lumps: List[Tuple[str, bytes]] = []
    skip_map = False
    in_patches = False
    stubbed_audio = 0
    stubbed_patches = 0
    dropped_maps = 0

    for lname, ldata in lumps:
        if re.fullmatch(r"E\dM\d", lname):
            if lname == "E1M1":
                skip_map = False
                out_lumps.append((lname, ldata))
            else:
                skip_map = True
                dropped_maps += 1
            continue
        if skip_map:
            if lname in map_sublumps:
                continue
            skip_map = False

        if lname in ("P_START", "PP_START"):
            in_patches = True
            out_lumps.append((lname, ldata))
            continue
        if lname in ("P_END", "PP_END"):
            in_patches = False
            out_lumps.append((lname, ldata))
            continue

        keep_core_sfx = {
            "DSPISTOL", "DSSHOTGN", "DSPUNCH", "DSPLPAIN", "DSPLDETH",
            "DSITEMUP", "DSWPNUP", "DSGETPOW", "DSDOROPN", "DSDORCLS",
            "DSSWTCHN", "DSSWTCHX", "DSBAREXP", "DSNOWAY", "DSOOF",
            "DSPSTART", "DSPSTOP", "DSSTNMOV", "DSPOSIT1", "DSPOSIT2",
            "DSPOPAIN", "DSPODTH1", "DSBGSIT1", "DSBGACT", "DSFIRSHT",
            "DSFIRXPL", "DSSGCOCK", "DSCHGUN", "DSSAWIDL", "DSSAWUP",
            "DSSAWHIT", "DSTINK", "DSSLOP", "DSCLAW", "DSBGDT1", "DSBGDTH1",
        }
        if lname.startswith(("D_", "DS", "DP")) and len(ldata) > 16 and lname not in keep_core_sfx:
            out_lumps.append((lname, b"\x00" * 16))
            stubbed_audio += 1
            continue

        if lname in ("TEXTURE1", "TEXTURE2"):
            out_lumps.append((lname, _rewrite_texture_lump(ldata, e1m1_tex, fallback_patch_idx)))
            continue

        if in_patches and len(ldata) > 0 and lname not in keep_patches and not lname.startswith(("P1_", "P2_", "P3_")):
            out_lumps.append((lname, dummy_patch))
            stubbed_patches += 1
            continue

        out_lumps.append((lname, ldata))

    payload = bytearray()
    directory = bytearray()
    cur_off = 12
    for lname, ldata in out_lumps:
        raw_nm = lname.encode("ascii", "ignore")[:8].ljust(8, b"\x00")
        directory.extend(struct.pack("<II8s", cur_off, len(ldata), raw_nm))
        payload.extend(ldata)
        cur_off += len(ldata)

    header = struct.pack("<4sII", magic, len(out_lumps), cur_off)
    trimmed = bytes(header) + bytes(payload) + bytes(directory)
    stats = {
        "src_bytes": len(src_wad),
        "trimmed_bytes": len(trimmed),
        "src_lumps": len(lumps),
        "trimmed_lumps": len(out_lumps),
        "kept_e1m1_textures": len(e1m1_tex),
        "kept_patches": len(keep_patches),
        "dropped_maps": dropped_maps,
        "stubbed_audio": stubbed_audio,
        "stubbed_patches": stubbed_patches,
        "trimmed_sha256": hashlib.sha256(trimmed).hexdigest(),
    }
    return trimmed, stats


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

_DOOMGENERIC_BRIDGE_C = r'''
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "doomgeneric.h"
#include "doomkeys.h"
#include "i_sound.h"
#include "i_video.h"
#include "w_wad.h"
#include "z_zone.h"

extern void janus_doom_host_present(const uint8_t *fb_idx, const uint32_t *pal_bgra, int32_t w, int32_t h);
extern uint32_t janus_doom_host_ticks(void);
extern int32_t janus_doom_host_pop_key(int32_t *pressed, uint8_t *key);
extern void janus_doom_host_sfx(const uint8_t *dmx_data, uint32_t dmx_len, int32_t channel, int32_t vol, int32_t sep);
extern void janus_doom_host_sfx_stop(int32_t channel);
extern int32_t janus_doom_host_sfx_playing(int32_t channel);

static boolean g_sfx_prefix = true;
static snddevice_t g_dg_snd_devs[] = {
    SNDDEVICE_SB, SNDDEVICE_PAS, SNDDEVICE_GUS, SNDDEVICE_WAVEBLASTER,
    SNDDEVICE_SOUNDCANVAS, SNDDEVICE_AWE32, SNDDEVICE_PCSPEAKER,
};
static boolean dg_snd_init(boolean use_sfx_prefix) { g_sfx_prefix = use_sfx_prefix; return true; }
static void dg_snd_shutdown(void) {}
static int dg_snd_lumpnum(sfxinfo_t *sfx) {
    char nm[16];
    if (!sfx || !sfx->name[0]) return -1;
    if (g_sfx_prefix) snprintf(nm, sizeof(nm), "ds%s", sfx->name);
    else snprintf(nm, sizeof(nm), "%s", sfx->name);
    return W_CheckNumForName(nm);
}
static void dg_snd_update(void) {}
static void dg_snd_update_params(int ch, int vol, int sep) { (void)ch; (void)vol; (void)sep; }
static int dg_snd_start(sfxinfo_t *sfx, int ch, int vol, int sep) {
    if (!sfx) return -1;
    int lnum = sfx->lumpnum;
    if (lnum < 0) lnum = dg_snd_lumpnum(sfx);
    if (lnum < 0) return -1;
    int llen = W_LumpLength(lnum);
    if (llen <= 8) return -1;
    const uint8_t *data = (const uint8_t *)W_CacheLumpNum(lnum, PU_STATIC);
    if (!data) return -1;
    janus_doom_host_sfx(data, (uint32_t)llen, (int32_t)ch, (int32_t)vol, (int32_t)sep);
    return ch;
}
static void dg_snd_stop(int ch) { janus_doom_host_sfx_stop((int32_t)ch); }
static boolean dg_snd_playing(int ch) { return janus_doom_host_sfx_playing((int32_t)ch) ? true : false; }

sound_module_t DG_sound_module = {
    g_dg_snd_devs, (int)(sizeof(g_dg_snd_devs) / sizeof(g_dg_snd_devs[0])),
    dg_snd_init, dg_snd_shutdown, dg_snd_lumpnum, dg_snd_update,
    dg_snd_update_params, dg_snd_start, dg_snd_stop, dg_snd_playing, NULL
};

static snddevice_t g_dg_mus_devs[] = { SNDDEVICE_SB };
static boolean dg_mus_init(void) { return false; }
static void dg_mus_shutdown(void) {}
static void dg_mus_vol(int v) { (void)v; }
static void dg_mus_pause(void) {}
static void dg_mus_resume(void) {}
static void *dg_mus_reg(void *d, int l) { (void)d; (void)l; return NULL; }
static void dg_mus_unreg(void *h) { (void)h; }
static void dg_mus_play(void *h, boolean loop) { (void)h; (void)loop; }
static void dg_mus_stop(void) {}
static boolean dg_mus_playing(void) { return false; }
static void dg_mus_poll(void) {}
music_module_t DG_music_module = {
    g_dg_mus_devs, 1, dg_mus_init, dg_mus_shutdown, dg_mus_vol,
    dg_mus_pause, dg_mus_resume, dg_mus_reg, dg_mus_unreg,
    dg_mus_play, dg_mus_stop, dg_mus_playing, dg_mus_poll
};

void DG_Init(void) {}
void DG_DrawFrame(void) {
    if (DG_ScreenBuffer) {
        janus_doom_host_present((const uint8_t *)DG_ScreenBuffer, (const uint32_t *)colors, DOOMGENERIC_RESX, DOOMGENERIC_RESY);
    }
}
void DG_SleepMs(uint32_t ms) { (void)ms; }
uint32_t DG_GetTicksMs(void) { return janus_doom_host_ticks(); }
int DG_GetKey(int *pressed, unsigned char *key) {
    int32_t p = 0; uint8_t k = 0;
    if (!janus_doom_host_pop_key(&p, &k)) return 0;
    if (pressed) *pressed = (int)p;
    if (key) *key = k;
    return 1;
}
void DG_SetWindowTitle(const char *title) { (void)title; }

__attribute__((visibility("default")))
void janus_doom_boot(int warp_e1m1) {
    static char arg0[] = "doom";
    static char arg1[] = "-iwad";
    static char arg2[] = "/freedoom.wad";
    static char arg3[] = "-warp";
    static char arg4[] = "1";
    static char arg5[] = "1";
    static char arg6[] = "-nomusic";
    if (warp_e1m1) {
        char *argv[] = { arg0, arg1, arg2, arg3, arg4, arg5, arg6, NULL };
        doomgeneric_Create(7, argv);
    } else {
        char *argv[] = { arg0, arg1, arg2, arg6, NULL };
        doomgeneric_Create(4, argv);
    }
}

__attribute__((visibility("default")))
void janus_doom_tick(void) {
    doomgeneric_Tick();
}
'''


def build_doomgeneric_freedoom_wasm(
    out_wasm: str | Path,
    out_wad_gz: Optional[str | Path] = None,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 8,
    cache_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build zero-import playable 320x200 Freedoom (`ozkl/doomgeneric`) WebAssembly module."""
    t0 = time.monotonic()
    from .mega_scale_and_doom_rescue import _fetch_doom_sources_and_wad
    out_wasm_p = Path(out_wasm)
    out_wasm_p.parent.mkdir(parents=True, exist_ok=True)
    dg_src_dir, wad_path = _fetch_doom_sources_and_wad(cache_dir=cache_dir)

    wad_stats: Dict[str, Any] = {}
    if out_wad_gz is not None:
        trimmed, wad_stats = trim_freedoom_wad_for_e1m1(wad_path.read_bytes())
        out_wad_p = Path(out_wad_gz)
        out_wad_p.parent.mkdir(parents=True, exist_ok=True)
        gz = gzip.compress(trimmed, compresslevel=9)
        out_wad_p.write_bytes(gz)
        wad_stats["gz_bytes"] = len(gz)
        wad_stats["gz_path"] = str(out_wad_p)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_doom_wasm_") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)
    try:
        bridge_c = wdir / "doomgeneric_janus.c"
        bridge_c.write_text(_DOOMGENERIC_BRIDGE_C, encoding="utf-8")
        # Freestanding stub for i_sound.c's unused `#include <SDL_mixer.h>` under FEATURE_SOUND=1
        (wdir / "SDL_mixer.h").write_text("/* clean-room stub for freestanding doomgeneric */\n", encoding="utf-8")

        skip_names = {
            "doomgeneric_sdl.c", "doomgeneric_xlib.c", "doomgeneric_win.c",
            "doomgeneric_allegro.c", "doomgeneric_emscripten.c", "doomgeneric_linuxvt.c",
            "doomgeneric_soso.c", "doomgeneric_sosox.c", "doomgeneric_ascii.c",
            "i_sdlmusic.c", "i_sdlsound.c", "i_allegromusic.c", "i_allegrosound.c",
            "w_file_win32.c", "mus2mid.c",
        }
        c_files = sorted(
            str(p) for p in dg_src_dir.glob("*.c")
            if p.name not in skip_names and not p.name.startswith("doomgeneric_") and p.name != "doomgeneric.c"
        )
        c_files.append(str(dg_src_dir / "doomgeneric.c"))
        c_files.append(str(bridge_c))

        hot_render_names = {"r_draw.c", "r_segs.c", "r_plane.c", "r_things.c", "v_video.c"}
        hot_render_objs: List[str] = []
        c_files_rest: List[str] = []
        for p in c_files:
            if Path(p).name in hot_render_names:
                obj = wdir / (Path(p).stem + "_unrolled.o")
                subprocess.run(
                    [
                        "clang", "-arch", "x86_64", "-O2", "-funroll-loops", "-c",
                        "-DDOOMGENERIC_RESX=320", "-DDOOMGENERIC_RESY=200",
                        "-DCMAP256", "-DFEATURE_SOUND=1", "-Wno-everything",
                        f"-I{wdir}", f"-I{dg_src_dir}",
                        p, "-o", str(obj),
                    ],
                    check=True,
                )
                hot_render_objs.append(str(obj))
            else:
                c_files_rest.append(p)

        x64_dylib = wdir / "libdoom_x64.dylib"
        subprocess.run(
            [
                "clang", "-arch", "x86_64", "-O2", "-dynamiclib",
                "-DDOOMGENERIC_RESX=320", "-DDOOMGENERIC_RESY=200",
                "-DCMAP256", "-DFEATURE_SOUND=1", "-Wno-everything",
                f"-I{wdir}", f"-I{dg_src_dir}",
                "-Wl,-undefined,dynamic_lookup",
                *c_files_rest, *hot_render_objs, "-o", str(x64_dylib),
            ],
            check=True,
        )

        drv = load_driver(str(x64_dylib))
        seeds = [drv.exports[k] for k in ("janus_doom_boot", "janus_doom_tick") if k in drv.exports]
        seeds.extend(drv.init_funcs)
        lift = lift_x64_driver(drv, prefix="dm93", strict=True, extra_seeds=seeds, embed_image=False)
        if lift.unsupported:
            raise RuntimeError(f"Unsupported x86-64 opcodes in doomgeneric: {lift.unsupported}")
        h_res = harden_lifted_c(lift)
        plan = split_lifted_x64_for_wasm(h_res.lift.c_source, prefix="dm93", n_shards=n_shards, use_tail_calls=True)

        slot_inits: List[str] = []
        case_blocks: List[str] = []
        seen_ids: set[int] = set()
        for slot_va, entry in sorted(drv.iat_by_va.items()):
            if slot_va >= 0xFFFF000000000000:
                continue
            name = entry.name.lstrip("_")
            if name == "stack_chk_guard":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, CANARY_VA);")
                continue
            if name == "stdoutp":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, STDOUT_PTR_VA);")
                continue
            if name == "stderrp":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, STDERR_PTR_VA);")
                continue
            if name == "DefaultRuneLocale":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, RUNE_LOCALE_VA);")
                continue
            if name == "dyld_stub_binder":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0ull);")
                continue
            raw_h = int.from_bytes(drv.image[slot_va - drv.image_base : slot_va - drv.image_base + 8], "little")
            imp_id = raw_h & 0xFFFFFFFF
            slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0x{raw_h:x}ull);")
            if imp_id in seen_ids:
                continue
            seen_ids.add(imp_id)

            if name == "janus_doom_host_present":
                body = "host_present_doom(rdi, rsi, (int32_t)rdx, (int32_t)rcx);"
            elif name == "janus_doom_host_ticks":
                body = "if (++g_doom_tick_polls > 32u) { g_doom_ticks += 1u; g_doom_tick_polls = 0u; } c->r[X64_RAX] = (uint64_t)g_doom_ticks;"
            elif name == "janus_doom_host_pop_key":
                body = "c->r[X64_RAX] = (uint64_t)host_pop_key(rdi, rsi);"
            elif name == "janus_doom_host_sfx":
                body = "host_sfx_start(rdi, (uint32_t)rsi, (int32_t)rdx, (int32_t)rcx, (int32_t)c->r[X64_R8]);"
            elif name == "janus_doom_host_sfx_stop":
                body = "host_sfx_stop((int32_t)rdi);"
            elif name == "janus_doom_host_sfx_playing":
                body = "c->r[X64_RAX] = (uint64_t)host_sfx_playing((int32_t)rdi);"
            elif name == "malloc":
                body = "c->r[X64_RAX] = wasm_guest_alloc((uint32_t)rdi);"
            elif name == "calloc":
                body = "uint32_t _sz = (uint32_t)(rdi * rsi); uint64_t _p = wasm_guest_alloc(_sz); if (_p) w_memset(_p, 0, _sz); c->r[X64_RAX] = _p;"
            elif name == "realloc":
                body = "c->r[X64_RAX] = wasm_guest_realloc(rdi, (uint32_t)rsi);"
            elif name == "free":
                body = "wasm_guest_free(rdi);"
            elif name in ("memcpy", "memmove"):
                body = "w_memmove(rdi, rsi, (uint32_t)rdx); c->r[X64_RAX] = rdi;"
            elif name == "memset":
                body = "w_memset(rdi, (int)(uint8_t)rsi, (uint32_t)rdx); c->r[X64_RAX] = rdi;"
            elif name == "bzero":
                body = "w_memset(rdi, 0, (uint32_t)rsi);"
            elif name == "memset_pattern16":
                body = "for (uint32_t _i = 0; _i < (uint32_t)rdx; ++_i) janus_x64_mem_w8(&g_bus, rdi + _i, janus_x64_mem_r8(&g_bus, rsi + (_i & 15u)));"
            elif name == "memchr":
                body = "uint64_t _res = 0ull; uint8_t _t = (uint8_t)rsi; for (uint32_t _i = 0; _i < (uint32_t)rdx; ++_i) { if (janus_x64_mem_r8(&g_bus, rdi + _i) == _t) { _res = rdi + _i; break; } } c->r[X64_RAX] = _res;"
            elif name == "strlen":
                body = "c->r[X64_RAX] = w_strlen(rdi);"
            elif name == "strcmp":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strcmp(rdi, rsi);"
            elif name == "strncmp":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strncmp(rdi, rsi, (uint32_t)rdx);"
            elif name == "strcasecmp":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strcasecmp(rdi, rsi);"
            elif name == "strncasecmp":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strncasecmp(rdi, rsi, (uint32_t)rdx);"
            elif name == "strchr":
                body = "c->r[X64_RAX] = w_strchr(rdi, (int)(uint8_t)rsi);"
            elif name == "strrchr":
                body = "c->r[X64_RAX] = w_strrchr(rdi, (int)(uint8_t)rsi);"
            elif name == "strstr":
                body = "c->r[X64_RAX] = w_strstr(rdi, rsi);"
            elif name == "strncpy":
                body = "w_strncpy(rdi, rsi, (uint32_t)rdx); c->r[X64_RAX] = rdi;"
            elif name == "strdup":
                body = "uint32_t _n = w_strlen(rdi) + 1u; uint64_t _p = wasm_guest_alloc(_n); if (_p) w_memmove(_p, rdi, _n); c->r[X64_RAX] = _p;"
            elif name == "toupper":
                body = "int _ch = (int)(uint8_t)rdi; c->r[X64_RAX] = (uint64_t)((_ch >= 'a' && _ch <= 'z') ? (_ch - 32) : _ch);"
            elif name == "maskrune":
                body = "c->r[X64_RAX] = (uint64_t)w_maskrune((int32_t)rdi, (uint32_t)rsi);"
            elif name == "atoi":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_atoi(rdi);"
            elif name == "atof":
                body = "janus_x64_xmm_lo[0] = f64_to_u64((double)w_atoi(rdi));"
            elif name == "fopen":
                body = "c->r[X64_RAX] = vfs_fopen(rdi, rsi);"
            elif name == "fclose":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)vfs_fclose(rdi);"
            elif name == "fread":
                body = "c->r[X64_RAX] = vfs_fread(rdi, (uint32_t)rsi, (uint32_t)rdx, rcx);"
            elif name == "fwrite":
                body = "c->r[X64_RAX] = rdx;"
            elif name == "fseek":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)vfs_fseek(rdi, (int64_t)rsi, (int32_t)rdx);"
            elif name == "ftell":
                body = "c->r[X64_RAX] = (uint64_t)vfs_ftell(rdi);"
            elif name == "fflush":
                body = "c->r[X64_RAX] = 0ull;"
            elif name == "snprintf":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_snprintf_regs(c, rdi, (uint32_t)rsi, rdx, 3);"
            elif name == "vsnprintf":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_vsnprintf_va(rdi, (uint32_t)rsi, rdx, rcx);"
            elif name == "sscanf":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_sscanf(c, rdi, rsi, rdx, rcx, c->r[X64_R8]);"
            elif name in ("printf", "fprintf", "vfprintf", "puts", "putchar", "fputc"):
                body = "c->r[X64_RAX] = 0ull;"
            elif name in ("mkdir", "remove", "rename", "system"):
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)-1;"
            elif name == "error":
                body = "c->r[X64_RAX] = ERRNO_VA;"
            elif name in ("exit", "stack_chk_fail", "abort"):
                body = "g_doom_exited = 1; c->halted = 1; return;"
            else:
                body = f"/* unhandled {name} */ g_bus.fault_count++;"
            case_blocks.append(f"        case 0x{imp_id:x}u: /* {name} */ {{ {body} }} break;")

        raw_img = bytes(drv.image)
        nz_end = len(raw_img)
        while nz_end > 0 and raw_img[nz_end - 1] == 0:
            nz_end -= 1
        img_trim = raw_img[:nz_end]
        max_va = max(
            max(((s.vaddr - drv.image_base) + s.vsize for s in drv.sections if s.vsize > 0), default=0),
            len(drv.image),
        )
        img_buf_size = ((max_va + 0x20000) + 0xFFFF) & ~0xFFFF
        ctor_calls = "\n".join(f"    run_ctor(0x{va:x}ull);" for va in drv.init_funcs)
        img_trim_c = f"static const uint8_t dm93_image_trim[{len(img_trim)}] = {{{','.join(str(b) for b in img_trim)}}};"

        # Declare compact shared fast-path RAM helpers in doom_common.h (defined ONCE in doom_main.c -> small WASM + fast L1 I-cache!)
        fast_x64_decls = (
            "extern uint8_t  janus_x64_mem_r8(janus_x64_bus_t *bus, uint64_t addr);\n"
            "extern uint16_t janus_x64_mem_r16(janus_x64_bus_t *bus, uint64_t addr);\n"
            "extern uint32_t janus_x64_mem_r32(janus_x64_bus_t *bus, uint64_t addr);\n"
            "extern uint64_t janus_x64_mem_r64(janus_x64_bus_t *bus, uint64_t addr);\n"
            "extern void     janus_x64_mem_w8(janus_x64_bus_t *bus, uint64_t addr, uint8_t val);\n"
            "extern void     janus_x64_mem_w16(janus_x64_bus_t *bus, uint64_t addr, uint16_t val);\n"
            "extern void     janus_x64_mem_w32(janus_x64_bus_t *bus, uint64_t addr, uint32_t val);\n"
            "extern void     janus_x64_mem_w64(janus_x64_bus_t *bus, uint64_t addr, uint64_t val);\n"
        )
        fast_prologue = re.sub(
            r"\bstatic\s+JANUS_NOINLINE\s+(uint(?:8|16|32|64)_t)\s+(janus_x64_mem_r(?:8|16|32|64))\(",
            r"static JANUS_NOINLINE \1 \2_slow(",
            plan.prologue,
        )
        fast_prologue = re.sub(
            r"\bstatic\s+JANUS_NOINLINE\s+(void)\s+(janus_x64_mem_w(?:8|16|32|64))\(",
            r"static JANUS_NOINLINE \1 \2_slow(",
            fast_prologue,
        )
        m_w64 = re.search(r"static JANUS_NOINLINE void janus_x64_mem_w64_slow\(.*?\n\}", fast_prologue, re.S)
        if m_w64:
            fast_prologue = fast_prologue[: m_w64.end()] + "\n" + fast_x64_decls + fast_prologue[m_w64.end() :]

        shard_dir = wdir / "shards"
        shard_dir.mkdir(exist_ok=True)
        (shard_dir / "doom_common.h").write_text(
            "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
            "#define JANUS_NO_MUSTTAIL 1\n#define JANUS_WASM_BUILD 1\n"
            "void *memcpy(void *dst, const void *src, size_t n);\n"
            "void *memset(void *dst, int v, size_t n);\n"
            "void *memmove(void *dst, const void *src, size_t n);\n"
            + fast_prologue,
            encoding="utf-8",
        )
        shard_c_files: List[Path] = []
        for idx, sbody in enumerate(plan.shard_bodies):
            sf = shard_dir / f"shard_{idx}.c"
            sf.write_text('#include "doom_common.h"\n' + sbody, encoding="utf-8")
            shard_c_files.append(sf)

        main_c = shard_dir / "doom_main.c"
        main_c.write_text(
            f'''#include "doom_common.h"
uint64_t janus_x64_xmm_lo[16];
uint64_t janus_x64_xmm_hi[16];
{plan.harden_def}
{plan.cfi_def}
{_FREESTANDING_U128_C}
void *memcpy(void *dst, const void *src, size_t n) {{ uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src; for (size_t i = 0; i < n; ++i) d[i] = s[i]; return dst; }}
void *memset(void *dst, int v, size_t n) {{ uint8_t *d = (uint8_t *)dst; for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)v; return dst; }}
void *memmove(void *dst, const void *src, size_t n) {{ uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src; if (d < s) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }} else if (d > s) {{ for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }} return dst; }}
static inline uint64_t f64_to_u64(double d) {{ uint64_t u; memcpy(&u, &d, 8); return u; }}
{plan.tail_src}
#define IMG_BUF_SIZE   {img_buf_size}u
#define HEAP_BASE      0x04000000ull
#define HEAP_SIZE      (24u * 1024u * 1024u)
#define STACK_BASE     0x08000000ull
#define STACK_SIZE     (1024u * 1024u)
#define MISC_VA        0x10000000ull
#define CANARY_VA      (MISC_VA + 0x0000ull)
#define STDOUT_PTR_VA  (MISC_VA + 0x0010ull)
#define STDERR_PTR_VA  (MISC_VA + 0x0018ull)
#define ERRNO_VA       (MISC_VA + 0x0020ull)
#define RUNE_LOCALE_VA (MISC_VA + 0x0100ull)
#define WAD_CAP        (16u * 1024u * 1024u)
#define KEYQ_CAP       128u
{img_trim_c}
static uint8_t g_img[IMG_BUF_SIZE], g_heap[HEAP_SIZE], g_stack[STACK_SIZE], g_misc[4096], g_wad_buf[WAD_CAP];
static inline uint8_t *doom_fast_ptr(uint64_t addr, uint64_t len) {{
    uint64_t o1 = addr - HEAP_BASE;
    if (__builtin_expect(o1 <= (uint64_t)HEAP_SIZE - len, 1)) return g_heap + (uint32_t)o1;
    uint64_t o2 = addr - STACK_BASE;
    if (__builtin_expect(o2 <= (uint64_t)STACK_SIZE - len, 1)) return g_stack + (uint32_t)o2;
    uint64_t o0 = addr - 0x{drv.image_base:x}ull;
    if (__builtin_expect(o0 <= (uint64_t)IMG_BUF_SIZE - len, 1)) return g_img + (uint32_t)o0;
    return (uint8_t *)0;
}}
static inline uint8_t *doom_fast_ptr_stk(uint64_t addr, uint64_t len) {{
    uint64_t o2 = addr - STACK_BASE;
    if (__builtin_expect(o2 <= (uint64_t)STACK_SIZE - len, 1)) return g_stack + (uint32_t)o2;
    uint64_t o1 = addr - HEAP_BASE;
    if (__builtin_expect(o1 <= (uint64_t)HEAP_SIZE - len, 1)) return g_heap + (uint32_t)o1;
    uint64_t o0 = addr - 0x{drv.image_base:x}ull;
    if (__builtin_expect(o0 <= (uint64_t)IMG_BUF_SIZE - len, 1)) return g_img + (uint32_t)o0;
    return (uint8_t *)0;
}}
uint8_t janus_x64_mem_r8(janus_x64_bus_t *bus, uint64_t addr) {{
    uint8_t *p = doom_fast_ptr(addr, 1ull);
    return __builtin_expect(p != (uint8_t *)0, 1) ? *p : janus_x64_mem_r8_slow(bus, addr);
}}
uint16_t janus_x64_mem_r16(janus_x64_bus_t *bus, uint64_t addr) {{
    uint8_t *p = doom_fast_ptr(addr, 2ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ uint16_t v; __builtin_memcpy(&v, p, 2); return v; }}
    return janus_x64_mem_r16_slow(bus, addr);
}}
uint32_t janus_x64_mem_r32(janus_x64_bus_t *bus, uint64_t addr) {{
    uint8_t *p = doom_fast_ptr(addr, 4ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ uint32_t v; __builtin_memcpy(&v, p, 4); return v; }}
    return janus_x64_mem_r32_slow(bus, addr);
}}
uint64_t janus_x64_mem_r64(janus_x64_bus_t *bus, uint64_t addr) {{
    uint8_t *p = doom_fast_ptr_stk(addr, 8ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ uint64_t v; __builtin_memcpy(&v, p, 8); return v; }}
    return janus_x64_mem_r64_slow(bus, addr);
}}
void janus_x64_mem_w8(janus_x64_bus_t *bus, uint64_t addr, uint8_t val) {{
    uint8_t *p = doom_fast_ptr(addr, 1ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ *p = val; return; }}
    janus_x64_mem_w8_slow(bus, addr, val);
}}
void janus_x64_mem_w16(janus_x64_bus_t *bus, uint64_t addr, uint16_t val) {{
    uint8_t *p = doom_fast_ptr(addr, 2ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ __builtin_memcpy(p, &val, 2); return; }}
    janus_x64_mem_w16_slow(bus, addr, val);
}}
void janus_x64_mem_w32(janus_x64_bus_t *bus, uint64_t addr, uint32_t val) {{
    uint8_t *p = doom_fast_ptr(addr, 4ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ __builtin_memcpy(p, &val, 4); return; }}
    janus_x64_mem_w32_slow(bus, addr, val);
}}
void janus_x64_mem_w64(janus_x64_bus_t *bus, uint64_t addr, uint64_t val) {{
    uint8_t *p = doom_fast_ptr_stk(addr, 8ull);
    if (__builtin_expect(p != (uint8_t *)0, 1)) {{ __builtin_memcpy(p, &val, 8); return; }}
    janus_x64_mem_w64_slow(bus, addr, val);
}}
static uint32_t g_wad_size = 0u, g_fb_rgba[320 * 200];
#define DOOM_AUDIO_FRAMES 1260u /* 44100 Hz / 35 Hz Doom tic = 1260 stereo frames/tic */
static int16_t  g_audio_pcm[DOOM_AUDIO_FRAMES * 2u];
static uint32_t g_sfx_started = 0u;
typedef struct {{
    uint8_t  active;
    uint64_t pcm_va;
    uint32_t pcm_len;
    uint32_t pos_q16;
    uint32_t step_q16;
    int32_t  vol_l;
    int32_t  vol_r;
}} DoomSfxCh;
static DoomSfxCh g_sfx_ch[8];
static janus_x64_bus_t g_bus;
static uint32_t g_heap_bump = 16u, g_free_head = 0u, g_import_calls = 0u, g_last_blocks = 0u, g_doom_ticks = 0u, g_doom_tic_count = 0u, g_doom_tick_polls = 0u, g_frame_num = 0u, g_fb_fnv_lo = 0u, g_fb_fnv_hi = 0u;
static int32_t g_last_harden_err = 0;
static int g_doom_exited = 0, g_doom_booted = 0;
static uint16_t g_keyq[KEYQ_CAP];
static uint32_t g_keyq_r = 0u, g_keyq_w = 0u;
typedef struct {{ int active; uint32_t pos; uint32_t size; }} VFile;
static VFile g_vfiles[16];
typedef struct FreeBlk {{ uint32_t sz; uint32_t next; }} FreeBlk;
static uint64_t wasm_guest_alloc(uint32_t req) {{
    uint32_t sz = (req + 15u) & ~15u; if (sz < 16u) sz = 16u;
    uint32_t prev = 0u, cur = g_free_head;
    while (cur) {{
        FreeBlk *fb = (FreeBlk *)(g_heap + cur);
        if (fb->sz >= sz && fb->sz <= sz + 8192u) {{
            if (prev) ((FreeBlk *)(g_heap + prev))->next = fb->next; else g_free_head = fb->next;
            return HEAP_BASE + (uint64_t)(cur + 16u);
        }}
        prev = cur; cur = fb->next;
    }}
    if (g_heap_bump + sz + 16u > HEAP_SIZE) {{ g_bus.fault_count++; return 0ull; }}
    uint32_t off = g_heap_bump; *(uint32_t *)(g_heap + off) = sz; g_heap_bump += sz + 16u;
    return HEAP_BASE + (uint64_t)(off + 16u);
}}
static void wasm_guest_free(uint64_t ptr) {{
    if (ptr < HEAP_BASE + 16ull || ptr >= HEAP_BASE + HEAP_SIZE) return;
    uint32_t off = (uint32_t)(ptr - HEAP_BASE) - 16u;
    ((FreeBlk *)(g_heap + off))->next = g_free_head; g_free_head = off;
}}
static uint64_t wasm_guest_realloc(uint64_t ptr, uint32_t req) {{
    if (!ptr) return wasm_guest_alloc(req);
    if (req == 0u) {{ wasm_guest_free(ptr); return 0ull; }}
    uint32_t off = (uint32_t)(ptr - HEAP_BASE) - 16u;
    uint32_t old_sz = *(uint32_t *)(g_heap + off);
    if (old_sz >= req) return ptr;
    uint64_t np = wasm_guest_alloc(req); if (!np) return 0ull;
    memcpy(g_heap + (uint32_t)(np - HEAP_BASE), g_heap + (uint32_t)(ptr - HEAP_BASE), old_sz < req ? old_sz : req);
    wasm_guest_free(ptr); return np;
}}
static void w_memset(uint64_t dst, int v, uint32_t n) {{ uint32_t fl = 0u; uint8_t *p = janus_x64_bus_translate(&g_bus, dst, n, &fl); if (p) memset(p, v, n); }}
static void w_memmove(uint64_t dst, uint64_t src, uint32_t n) {{ uint32_t f1 = 0u, f2 = 0u; uint8_t *d = janus_x64_bus_translate(&g_bus, dst, n, &f1), *s = janus_x64_bus_translate(&g_bus, src, n, &f2); if (d && s) memmove(d, s, n); }}
static uint32_t w_strlen(uint64_t s) {{ if (!s) return 0u; uint32_t n = 0u; while (janus_x64_mem_r8(&g_bus, s + n)) n++; return n; }}
static int w_tolower(int c) {{ return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }}
static int w_strcmp(uint64_t a, uint64_t b) {{ for (uint32_t i = 0;; ++i) {{ int ca = janus_x64_mem_r8(&g_bus, a + i), cb = janus_x64_mem_r8(&g_bus, b + i); if (ca != cb || !ca) return ca - cb; }} }}
static int w_strncmp(uint64_t a, uint64_t b, uint32_t n) {{ for (uint32_t i = 0; i < n; ++i) {{ int ca = janus_x64_mem_r8(&g_bus, a + i), cb = janus_x64_mem_r8(&g_bus, b + i); if (ca != cb || !ca) return ca - cb; }} return 0; }}
static int w_strcasecmp(uint64_t a, uint64_t b) {{ for (uint32_t i = 0;; ++i) {{ int ca = w_tolower(janus_x64_mem_r8(&g_bus, a + i)), cb = w_tolower(janus_x64_mem_r8(&g_bus, b + i)); if (ca != cb || !ca) return ca - cb; }} }}
static int w_strncasecmp(uint64_t a, uint64_t b, uint32_t n) {{ for (uint32_t i = 0; i < n; ++i) {{ int ca = w_tolower(janus_x64_mem_r8(&g_bus, a + i)), cb = w_tolower(janus_x64_mem_r8(&g_bus, b + i)); if (ca != cb || !ca) return ca - cb; }} return 0; }}
static uint64_t w_strchr(uint64_t s, int c) {{ for (uint32_t i = 0;; ++i) {{ uint8_t ch = janus_x64_mem_r8(&g_bus, s + i); if (ch == (uint8_t)c) return s + i; if (!ch) return 0ull; }} }}
static uint64_t w_strrchr(uint64_t s, int c) {{ uint64_t last = 0ull; for (uint32_t i = 0;; ++i) {{ uint8_t ch = janus_x64_mem_r8(&g_bus, s + i); if (ch == (uint8_t)c) last = s + i; if (!ch) return last; }} }}
static uint64_t w_strstr(uint64_t hay, uint64_t ndl) {{ uint32_t nl = w_strlen(ndl); if (!nl) return hay; for (uint32_t i = 0;; ++i) {{ if (!janus_x64_mem_r8(&g_bus, hay + i)) return 0ull; if (!w_strncmp(hay + i, ndl, nl)) return hay + i; }} }}
static void w_strncpy(uint64_t d, uint64_t s, uint32_t n) {{ uint32_t i = 0u; for (; i < n; ++i) {{ uint8_t ch = janus_x64_mem_r8(&g_bus, s + i); janus_x64_mem_w8(&g_bus, d + i, ch); if (!ch) {{ i++; break; }} }} for (; i < n; ++i) janus_x64_mem_w8(&g_bus, d + i, 0); }}
static int32_t w_atoi(uint64_t s) {{ uint32_t i = 0u; while (1) {{ uint8_t ch = janus_x64_mem_r8(&g_bus, s + i); if (ch == ' ' || ch == '\\t' || ch == '\\n' || ch == '\\r') i++; else break; }} int neg = 0; uint8_t ch = janus_x64_mem_r8(&g_bus, s + i); if (ch == '-') {{ neg = 1; i++; }} else if (ch == '+') i++; int32_t v = 0; while (1) {{ ch = janus_x64_mem_r8(&g_bus, s + i); if (ch >= '0' && ch <= '9') {{ v = v * 10 + (int32_t)(ch - '0'); i++; }} else break; }} return neg ? -v : v; }}
static int32_t w_maskrune(int32_t ch, uint32_t mask) {{ if (ch < 0 || ch > 127) return 0; uint32_t f = 0u; if (ch >= 'A' && ch <= 'Z') f |= 0x00048100u; if (ch >= 'a' && ch <= 'z') f |= 0x00041100u; if (ch >= '0' && ch <= '9') f |= 0x00050400u; if ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) f |= 0x00010000u; if (ch == ' ' || ch == '\\t' || ch == '\\n' || ch == '\\r' || ch == '\\v' || ch == '\\f') f |= 0x00004000u; if (ch >= 0x20 && ch <= 0x7e) f |= 0x00040000u; if (ch < 0x20 || ch == 0x7f) f |= 0x00000200u; return (f & mask) ? 1 : 0; }}
static int32_t w_format_core(uint64_t dst, uint32_t cap, uint64_t fmt, uint64_t *args, int nargs) {{
    uint32_t out = 0u, fi = 0u; int ai = 0;
    #define EMIT(ch) do {{ if (cap > 0u && out + 1u < cap) janus_x64_mem_w8(&g_bus, dst + out, (uint8_t)(ch)); out++; }} while(0)
    while (1) {{
        uint8_t c = janus_x64_mem_r8(&g_bus, fmt + fi++); if (!c) break;
        if (c != '%') {{ EMIT(c); continue; }}
        int zero_pad = 0, width = 0; c = janus_x64_mem_r8(&g_bus, fmt + fi);
        if (c == '-') {{ fi++; c = janus_x64_mem_r8(&g_bus, fmt + fi); }}
        if (c == '0') {{ zero_pad = 1; fi++; c = janus_x64_mem_r8(&g_bus, fmt + fi); }}
        while (c >= '0' && c <= '9') {{ width = width * 10 + (c - '0'); fi++; c = janus_x64_mem_r8(&g_bus, fmt + fi); }}
        if (c == '.') {{ fi++; c = janus_x64_mem_r8(&g_bus, fmt + fi); int prec = 0; while (c >= '0' && c <= '9') {{ prec = prec * 10 + (c - '0'); fi++; c = janus_x64_mem_r8(&g_bus, fmt + fi); }} if (prec > width) {{ width = prec; zero_pad = 1; }} }}
        while (c == 'l' || c == 'z' || c == 'h') {{ fi++; c = janus_x64_mem_r8(&g_bus, fmt + fi); }}
        if (!c) break; fi++;
        if (c == '%') {{ EMIT('%'); continue; }}
        uint64_t val = (ai < nargs) ? args[ai++] : 0ull;
        if (c == 's') {{ if (!val) {{ const char *nl = "(null)"; for (int k = 0; nl[k]; ++k) EMIT(nl[k]); }} else {{ for (uint32_t k = 0;; ++k) {{ uint8_t sc = janus_x64_mem_r8(&g_bus, val + k); if (!sc) break; EMIT(sc); }} }} }}
        else if (c == 'c') {{ EMIT((uint8_t)val); }}
        else if (c == 'd' || c == 'i' || c == 'u' || c == 'x' || c == 'X' || c == 'p') {{
            char tmp[32]; int tn = 0, neg = 0; uint64_t uv = val;
            if (c == 'd' || c == 'i') {{ int64_t sv = (int32_t)val; if (sv < 0) {{ neg = 1; uv = (uint64_t)(-sv); }} else uv = (uint64_t)sv; }}
            else if (c == 'u' || c == 'x' || c == 'X') uv = (uint32_t)val;
            uint32_t base = (c == 'x' || c == 'X' || c == 'p') ? 16u : 10u;
            const char *digs = (c == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            if (!uv) tmp[tn++] = '0'; else while (uv > 0u) {{ tmp[tn++] = digs[uv % base]; uv /= base; }}
            if (neg) tmp[tn++] = '-';
            while (tn < width && tn < 30) tmp[tn++] = zero_pad ? '0' : ' ';
            while (tn > 0) EMIT(tmp[--tn]);
        }}
    }}
    #undef EMIT
    if (cap > 0u) janus_x64_mem_w8(&g_bus, dst + (out < cap ? out : cap - 1u), 0);
    return (int32_t)out;
}}
static int32_t w_snprintf_regs(janus_x64_cpu_t *c, uint64_t dst, uint32_t cap, uint64_t fmt, int first_reg) {{
    uint64_t args[8]; int n = 0;
    if (first_reg <= 3) args[n++] = c->r[X64_RCX];
    if (first_reg <= 4) args[n++] = c->r[X64_R8];
    if (first_reg <= 5) args[n++] = c->r[X64_R9];
    for (int k = 0; k < 4; ++k) args[n++] = janus_x64_mem_r64(&g_bus, c->r[X64_RSP] + 8ull + (uint64_t)k * 8ull);
    return w_format_core(dst, cap, fmt, args, n);
}}
static int32_t w_vsnprintf_va(uint64_t dst, uint32_t cap, uint64_t fmt, uint64_t ap) {{
    uint32_t gp_off = janus_x64_mem_r32(&g_bus, ap);
    uint64_t ovf = janus_x64_mem_r64(&g_bus, ap + 8ull), rsa = janus_x64_mem_r64(&g_bus, ap + 16ull);
    uint64_t args[8];
    for (int k = 0; k < 8; ++k) {{
        if (gp_off <= 40u) {{ args[k] = janus_x64_mem_r64(&g_bus, rsa + gp_off); gp_off += 8u; }}
        else {{ args[k] = janus_x64_mem_r64(&g_bus, ovf); ovf += 8ull; }}
    }}
    return w_format_core(dst, cap, fmt, args, 8);
}}
static int32_t w_sscanf(janus_x64_cpu_t *c, uint64_t str, uint64_t fmt, uint64_t a0, uint64_t a1, uint64_t a2) {{
    (void)c; (void)a1; (void)a2;
    if (janus_x64_mem_r8(&g_bus, fmt) == '%' && (janus_x64_mem_r8(&g_bus, fmt + 1) == 'd' || janus_x64_mem_r8(&g_bus, fmt + 1) == 'i' || janus_x64_mem_r8(&g_bus, fmt + 1) == 'u')) {{
        if (a0) janus_x64_mem_w32(&g_bus, a0, (uint32_t)w_atoi(str));
        return 1;
    }}
    return 0;
}}
static uint64_t vfs_fopen(uint64_t path_va, uint64_t mode_va) {{
    char path[128], mode[16];
    for (int i = 0; i < 127; ++i) {{ path[i] = (char)janus_x64_mem_r8(&g_bus, path_va + i); if (!path[i]) break; }} path[127] = 0;
    for (int i = 0; i < 15; ++i) {{ mode[i] = (char)janus_x64_mem_r8(&g_bus, mode_va + i); if (!mode[i]) break; }} mode[15] = 0;
    if (mode[0] == 'w' || mode[0] == 'a') return 0ull;
    const char *p = path; while (*p == '/') p++;
    const char *w = "freedoom.wad";
    for (int i = 0; w[i] || p[i]; ++i) if (w_tolower(p[i]) != w[i]) return 0ull;
    if (g_wad_size == 0u) return 0ull;
    for (int i = 1; i < 16; ++i) if (!g_vfiles[i].active) {{ g_vfiles[i].active = 1; g_vfiles[i].pos = 0u; g_vfiles[i].size = g_wad_size; return 0x20000000ull + (uint64_t)i * 64ull; }}
    return 0ull;
}}
static VFile *vfs_lookup(uint64_t fp) {{ if (fp < 0x20000040ull || fp >= 0x20000400ull) return NULL; int idx = (int)((fp - 0x20000000ull) / 64ull); return (idx >= 1 && idx < 16 && g_vfiles[idx].active) ? &g_vfiles[idx] : NULL; }}
static int32_t vfs_fclose(uint64_t fp) {{ VFile *f = vfs_lookup(fp); if (!f) return -1; f->active = 0; return 0; }}
static uint64_t vfs_fread(uint64_t dst_va, uint32_t sz, uint32_t nmemb, uint64_t fp) {{
    VFile *f = vfs_lookup(fp); if (!f || !sz || !nmemb) return 0ull;
    uint32_t total = sz * nmemb, rem = (f->pos < f->size) ? (f->size - f->pos) : 0u;
    if (total > rem) total = (rem / sz) * sz; if (!total) return 0ull;
    uint32_t fl = 0u; uint8_t *d = janus_x64_bus_translate(&g_bus, dst_va, total, &fl); if (!d) return 0ull;
    memcpy(d, g_wad_buf + f->pos, total); f->pos += total; return (uint64_t)(total / sz);
}}
static int32_t vfs_fseek(uint64_t fp, int64_t off, int32_t whence) {{
    VFile *f = vfs_lookup(fp); if (!f) return -1;
    int64_t np = (whence == 0) ? off : (whence == 1 ? (int64_t)f->pos + off : (whence == 2 ? (int64_t)f->size + off : -1));
    if (whence < 0 || whence > 2) return -1;
    if (np < 0) np = 0; if (np > (int64_t)f->size) np = (int64_t)f->size;
    f->pos = (uint32_t)np; return 0;
}}
static int64_t vfs_ftell(uint64_t fp) {{ VFile *f = vfs_lookup(fp); return f ? (int64_t)f->pos : -1ll; }}
static void host_present_doom(uint64_t fb_va, uint64_t pal_va, int32_t w, int32_t h) {{
    if (w != 320 || h != 200) return;
    uint32_t fl1 = 0u, fl2 = 0u;
    const uint8_t *src = (const uint8_t *)janus_x64_bus_translate(&g_bus, fb_va, 320u * 200u, &fl1);
    const uint32_t *pal_raw = (const uint32_t *)janus_x64_bus_translate(&g_bus, pal_va, 256u * 4u, &fl2);
    if (!src || !pal_raw) return;
    uint32_t pal32[256];
    for (int k = 0; k < 256; ++k) {{
        uint32_t c = pal_raw[k];
        pal32[k] = 0xFF000000u | ((c & 0xFFu) << 16) | (c & 0xFF00u) | ((c >> 16) & 0xFFu);
    }}
    uint64_t fnv = 14695981039346656037ull;
    for (int i = 0; i < 320 * 200; ++i) {{
        uint32_t rgba = pal32[src[i]];
        g_fb_rgba[i] = rgba; fnv ^= (uint64_t)rgba; fnv *= 1099511628211ull;
    }}
    g_fb_fnv_lo = (uint32_t)(fnv & 0xFFFFFFFFull); g_fb_fnv_hi = (uint32_t)(fnv >> 32); g_frame_num++;
}}
static int32_t host_pop_key(uint64_t pressed_va, uint64_t key_va) {{
    if (g_keyq_r == g_keyq_w) return 0;
    uint16_t ev = g_keyq[g_keyq_r % KEYQ_CAP]; g_keyq_r++;
    if (pressed_va) janus_x64_mem_w32(&g_bus, pressed_va, (uint32_t)((ev >> 8) & 1u));
    if (key_va) janus_x64_mem_w8(&g_bus, key_va, (uint8_t)(ev & 0xFFu));
    return 1;
}}
static void host_sfx_start(uint64_t dmx_va, uint32_t dmx_len, int32_t ch, int32_t vol, int32_t sep) {{
    if (dmx_len <= 8u || ch < 0 || ch >= 8) return;
    uint32_t fl = 0u;
    const uint8_t *hdr = janus_x64_bus_translate(&g_bus, dmx_va, 8u, &fl);
    if (!hdr) return;
    uint16_t fmt = (uint16_t)hdr[0] | ((uint16_t)hdr[1] << 8);
    uint16_t rate = (uint16_t)hdr[2] | ((uint16_t)hdr[3] << 8);
    uint32_t cnt = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8) | ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 24);
    if (fmt != 3u || rate < 4000u || rate > 48000u || cnt == 0u) return;
    uint32_t avail = dmx_len - 8u;
    if (cnt > avail) cnt = avail;
    if (cnt > 32u) {{ dmx_va += 16u; cnt -= 32u; }} /* skip 16-byte DMX pad head/tail */
    else dmx_va += 8u;
    if (vol < 0) vol = 0;
    if (vol > 127) vol = 127;
    if (sep < 0) sep = 0;
    if (sep > 254) sep = 254;
    g_sfx_ch[ch].active = 1u;
    g_sfx_ch[ch].pcm_va = dmx_va;
    g_sfx_ch[ch].pcm_len = cnt;
    g_sfx_ch[ch].pos_q16 = 0u;
    g_sfx_ch[ch].step_q16 = (uint32_t)(((uint64_t)rate << 16) / 44100ull);
    g_sfx_ch[ch].vol_l = (vol * (255 - sep)) >> 7;
    g_sfx_ch[ch].vol_r = (vol * (sep + 1)) >> 7;
    g_sfx_started++;
}}
static void host_sfx_stop(int32_t ch) {{
    if (ch >= 0 && ch < 8) g_sfx_ch[ch].active = 0u;
}}
static int32_t host_sfx_playing(int32_t ch) {{
    return (ch >= 0 && ch < 8 && g_sfx_ch[ch].active) ? 1 : 0;
}}
static void mix_doom_audio_tic(void) {{
    int any_act = 0;
    for (int ch = 0; ch < 8; ++ch) if (g_sfx_ch[ch].active) {{ any_act = 1; break; }}
    if (!any_act) {{ memset(g_audio_pcm, 0, sizeof(g_audio_pcm)); return; }}
    for (uint32_t i = 0u; i < DOOM_AUDIO_FRAMES; ++i) {{
        int32_t ml = 0, mr = 0;
        for (int ch = 0; ch < 8; ++ch) {{
            DoomSfxCh *s = &g_sfx_ch[ch];
            if (!s->active) continue;
            uint32_t idx = s->pos_q16 >> 16;
            if (idx >= s->pcm_len) {{ s->active = 0u; continue; }}
            uint32_t fl = 0u;
            const uint8_t *p = janus_x64_bus_translate(&g_bus, s->pcm_va + idx, 1u, &fl);
            int32_t smp = p ? ((int32_t)(*p) - 128) : 0;
            ml += smp * s->vol_l;
            mr += smp * s->vol_r;
            s->pos_q16 += s->step_q16;
        }}
        if (ml > 32767) ml = 32767; else if (ml < -32768) ml = -32768;
        if (mr > 32767) mr = 32767; else if (mr < -32768) mr = -32768;
        g_audio_pcm[i * 2u] = (int16_t)ml;
        g_audio_pcm[i * 2u + 1u] = (int16_t)mr;
    }}
}}
static void on_wasm_import(janus_x64_cpu_t *c, uint32_t imp_id) {{
    g_import_calls++;
    uint64_t rdi = c->r[X64_RDI], rsi = c->r[X64_RSI], rdx = c->r[X64_RDX], rcx = c->r[X64_RCX];
    (void)rdi; (void)rsi; (void)rdx; (void)rcx;
    switch (imp_id) {{
{chr(10).join(case_blocks)}
        default: g_bus.fault_count++; break;
    }}
    c->rip = x64_pop64(c);
}}
static void run_ctor(uint64_t va) {{
    janus_x64_cpu_t st; memset(&st, 0, sizeof(st)); st.bus = &g_bus; st.on_import = on_wasm_import;
    st.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull;
    janus_harden_reset(); janus_harden_set_max_blocks(500000000ull);
    dm93_call(&st, va);
}}
static void reset_guest_vm(void) {{
    memset(&g_bus, 0, sizeof(g_bus)); memset(g_img, 0, sizeof(g_img)); memcpy(g_img, dm93_image_trim, sizeof(dm93_image_trim));
    memset(g_misc, 0, sizeof(g_misc)); memset(g_vfiles, 0, sizeof(g_vfiles));
    memset(g_sfx_ch, 0, sizeof(g_sfx_ch)); memset(g_audio_pcm, 0, sizeof(g_audio_pcm)); g_sfx_started = 0u;
    g_heap_bump = 16u; g_free_head = 0u; g_keyq_r = 0u; g_keyq_w = 0u; g_doom_ticks = 0u; g_doom_tic_count = 0u; g_doom_tick_polls = 0u; g_frame_num = 0u; g_doom_exited = 0;
    *(uint64_t *)(g_misc + 0x00) = 0x5A5A3C3C99887766ull;
    *(uint64_t *)(g_misc + 0x10) = 0x20000001ull; *(uint64_t *)(g_misc + 0x18) = 0x20000002ull;
    janus_x64_bus_map(&g_bus, 0x{drv.image_base:x}ull, IMG_BUF_SIZE, g_img, 0u);
    janus_x64_bus_map(&g_bus, HEAP_BASE, HEAP_SIZE, g_heap, 0u);
    janus_x64_bus_map(&g_bus, STACK_BASE, STACK_SIZE, g_stack, 0u);
    janus_x64_bus_map(&g_bus, MISC_VA, sizeof(g_misc), g_misc, 0u);
{chr(10).join(slot_inits)}
{ctor_calls}
}}
__attribute__((export_name("janus_wasm_get_wad_ptr"))) uint32_t janus_wasm_get_wad_ptr(void) {{ return (uint32_t)(uintptr_t)g_wad_buf; }}
__attribute__((export_name("janus_wasm_get_wad_cap"))) uint32_t janus_wasm_get_wad_cap(void) {{ return WAD_CAP; }}
__attribute__((export_name("janus_wasm_doom_start"))) int janus_wasm_doom_start(int wad_size, int warp_e1m1) {{
    if (wad_size <= 12 || (uint32_t)wad_size > WAD_CAP) return -1;
    g_wad_size = (uint32_t)wad_size; reset_guest_vm(); g_import_calls = 0u;
    janus_x64_cpu_t st; memset(&st, 0, sizeof(st)); st.bus = &g_bus; st.on_import = on_wasm_import;
    st.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull; st.r[X64_RDI] = (uint64_t)(warp_e1m1 ? 1 : 0);
    janus_harden_reset(); janus_harden_set_max_blocks(500000000ull);
    dm93_call(&st, 0x{drv.exports["janus_doom_boot"]:x}ull);
    g_last_harden_err = g_janus_harden.last_error; g_last_blocks = (uint32_t)g_janus_harden.steps;
    if (g_doom_exited || g_bus.fault_count != 0u || g_last_harden_err != 0) {{ g_doom_booted = 0; return 0; }}
    g_doom_booted = 1; return 1;
}}
__attribute__((export_name("janus_wasm_doom_push_key"))) int janus_wasm_doom_push_key(int pressed, int doom_key) {{
    if ((g_keyq_w - g_keyq_r) >= KEYQ_CAP) return 0;
    g_keyq[g_keyq_w % KEYQ_CAP] = (uint16_t)(((pressed ? 1u : 0u) << 8) | ((uint32_t)doom_key & 0xFFu)); g_keyq_w++; return 1;
}}
__attribute__((export_name("janus_wasm_doom_step"))) int janus_wasm_doom_step(void) {{
    if (!g_doom_booted || g_doom_exited) return 0;
    /* Exact 35.000 Hz Doom tic clock: ceil(k * 1000 / 35) so (ticks * 35) / 1000 == k */
    g_doom_tic_count++;
    g_doom_ticks = (uint32_t)((((uint64_t)g_doom_tic_count * 1000ull) + 34ull) / 35ull);
    g_doom_tick_polls = 0u;
    janus_x64_cpu_t st; memset(&st, 0, sizeof(st)); st.bus = &g_bus; st.on_import = on_wasm_import;
    st.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull;
    janus_harden_reset(); janus_harden_set_max_blocks(500000000ull);
    dm93_call(&st, 0x{drv.exports["janus_doom_tick"]:x}ull);
    mix_doom_audio_tic();
    g_last_harden_err = g_janus_harden.last_error; g_last_blocks = (uint32_t)g_janus_harden.steps;
    return (!g_doom_exited && g_bus.fault_count == 0u && g_last_harden_err == 0) ? 1 : 0;
}}
__attribute__((export_name("janus_wasm_get_fb_ptr"))) uint32_t janus_wasm_get_fb_ptr(void) {{ return (uint32_t)(uintptr_t)g_fb_rgba; }}
__attribute__((export_name("janus_wasm_get_audio_ptr"))) uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_len"))) uint32_t janus_wasm_get_audio_len(void) {{ return DOOM_AUDIO_FRAMES; }}
__attribute__((export_name("janus_wasm_doom_get_sfx_count"))) uint32_t janus_wasm_doom_get_sfx_count(void) {{ return g_sfx_started; }}
__attribute__((export_name("janus_wasm_get_w"))) uint32_t janus_wasm_get_w(void) {{ return 320u; }}
__attribute__((export_name("janus_wasm_get_h"))) uint32_t janus_wasm_get_h(void) {{ return 200u; }}
__attribute__((export_name("janus_wasm_get_frame_num"))) uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_fnv_lo"))) uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fb_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi"))) uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fb_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_last_blocks; }}
__attribute__((export_name("janus_wasm_get_import_calls"))) uint32_t janus_wasm_get_import_calls(void) {{ return g_import_calls; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_bus.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int32_t janus_wasm_get_last_harden_err(void) {{ return g_last_harden_err; }}
__attribute__((export_name("janus_wasm_inject_fault"))) int janus_wasm_inject_fault(int mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return janus_harden_cfi_valid(0xDEADBEEF12345678ull) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x100000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )

        clang, env = find_wasm_clang()
        # Hybrid profile (T031): -O2 + -mtail-call + dead-section GC/ICF + safe wasm-opt -Oz (zero -tnh)
        def _cc(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run(
                [
                    clang, "--target=wasm32", "-O2", "-mtail-call",
                    "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                    "-ffunction-sections", "-fdata-sections",
                    "-c", str(cf), "-o", str(of),
                ],
                check=True,
                env=env,
            )
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            objs = list(ex.map(_cc, [main_c, *shard_c_files]))
        raw_linked = wdir / "doom_linked.wasm"
        subprocess.run(
            [
                clang, "--target=wasm32", "-O2", "-mtail-call",
                "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--gc-sections", "-Wl,--strip-all",
                "-Wl,--initial-memory=50331648", "-Wl,--max-memory=67108864",
                *[str(o) for o in objs], "-o", str(raw_linked),
            ],
            check=True,
            env=env,
        )
        wasm_opt = shutil.which("wasm-opt") or ("/opt/homebrew/bin/wasm-opt" if Path("/opt/homebrew/bin/wasm-opt").is_file() else None)
        if wasm_opt:
            subprocess.run(
                [
                    wasm_opt, "-Oz",
                    "--enable-bulk-memory", "--enable-sign-ext", "--enable-nontrapping-float-to-int",
                    "--enable-mutable-globals", "--enable-simd", "--enable-tail-call",
                    "--enable-reference-types", "--enable-multivalue",
                    "--duplicate-function-elimination", "--vacuum", "--dce",
                    "--strip-debug", "--strip-producers",
                    str(raw_linked), "-o", str(out_wasm_p),
                ],
                check=True,
            )
        else:
            shutil.copyfile(raw_linked, out_wasm_p)
        raw = out_wasm_p.read_bytes()
        return {
            "demo": "doomgeneric_freedoom",
            "out_wasm": str(out_wasm_p),
            "wasm_bytes": len(raw),
            "wasm_gzip_bytes": len(gzip.compress(raw, compresslevel=9)),
            "wasm_sha256": hashlib.sha256(raw).hexdigest(),
            "blocks": lift.block_count,
            "insns": lift.insn_count,
            "shards": len(shard_c_files),
            "wad": wad_stats,
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def build_alpine_libpng16_wasm(
    out_wasm: str | Path,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 4,
    cache_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build zero-import WebAssembly module from unmodified Alpine x86-64 `libpng16.so.16.59.0`."""
    t0 = time.monotonic()
    from .mega_scale_and_doom_rescue import ALPINE_LIBPNG16_X64_SPEC, _fetch_verified_alpine_so
    out_wasm_p = Path(out_wasm)
    out_wasm_p.parent.mkdir(parents=True, exist_ok=True)
    so_raw = _fetch_verified_alpine_so(ALPINE_LIBPNG16_X64_SPEC, cache_dir=cache_dir)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_libpng_wasm_") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)
    try:
        so_path = wdir / "libpng16.so.16.59.0"
        so_path.write_bytes(so_raw)

        zlib_dir = wdir / "zlib-1.3.1"
        if not (zlib_dir / "inflate.c").is_file():
            tgz = wdir / "zlib-1.3.1.tar.gz"
            req = urllib.request.Request(ZLIB_131_URL, headers={"User-Agent": "janus-aot/0.46.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                tgz.write_bytes(r.read())
            with tarfile.open(tgz, "r:gz") as tf:
                tf.extractall(wdir)

        drv = load_driver(str(so_path))
        seeds = list(drv.exports.values()) + list(drv.init_funcs)
        lift = lift_x64_driver(drv, prefix="png16", strict=True, extra_seeds=seeds, embed_image=False)
        if lift.unsupported:
            raise RuntimeError(f"Unsupported x86-64 opcodes in libpng16: {lift.unsupported}")
        h_res = harden_lifted_c(lift)
        plan = split_lifted_x64_for_wasm(h_res.lift.c_source, prefix="png16", n_shards=n_shards)

        zinc = wdir / "zinc"
        (zinc / "sys").mkdir(parents=True, exist_ok=True)
        (zinc / "stddef.h").write_text("#pragma once\ntypedef __SIZE_TYPE__ size_t;\ntypedef __PTRDIFF_TYPE__ ptrdiff_t;\n#define NULL ((void*)0)\n")
        (zinc / "stdint.h").write_text("#pragma once\ntypedef signed char int8_t; typedef unsigned char uint8_t;\ntypedef short int16_t; typedef unsigned short uint16_t;\ntypedef int int32_t; typedef unsigned int uint32_t;\ntypedef long long int64_t; typedef unsigned long long uint64_t;\ntypedef unsigned long uintptr_t; typedef long intptr_t;\n")
        (zinc / "limits.h").write_text("#pragma once\n#define CHAR_BIT 8\n#define INT_MAX 2147483647\n#define INT_MIN (-2147483647-1)\n#define UINT_MAX 4294967295U\n#define LONG_MAX 2147483647L\n#define ULONG_MAX 4294967295UL\n")
        (zinc / "string.h").write_text("#pragma once\n#include <stddef.h>\nvoid *memcpy(void*, const void*, size_t);\nvoid *memset(void*, int, size_t);\nvoid *memmove(void*, const void*, size_t);\nint memcmp(const void*, const void*, size_t);\nsize_t strlen(const char*);\n")
        (zinc / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\nvoid *z_host_calloc(size_t n, size_t sz);\nvoid z_host_free(void *p);\n#define malloc(x) z_host_calloc(1, (x))\n#define calloc(n, s) z_host_calloc((n), (s))\n#define free(p) z_host_free((p))\n")
        (zinc / "stdio.h").write_text("#pragma once\n#include <stddef.h>\n")
        (zinc / "errno.h").write_text("#pragma once\nstatic int errno = 0;\n")
        (zinc / "sys" / "types.h").write_text("#pragma once\ntypedef long long off_t;\n")
        (zinc / "stdarg.h").write_text("#pragma once\ntypedef __builtin_va_list va_list;\n")

        slot_inits: List[str] = []
        case_blocks: List[str] = []
        seen_ids: set[int] = set()
        for slot_va, entry in sorted(drv.iat_by_va.items()):
            if slot_va >= 0xFFFF000000000000:
                continue
            name = entry.name.lstrip("_")
            if name == "stack_chk_guard":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, CANARY_VA);")
                continue
            if name == "stderr":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, STDERR_PTR_VA);")
                continue
            if name in ("ITM_deregisterTMCloneTable", "ITM_registerTMCloneTable", "cxa_finalize", "register_frame_info", "deregister_frame_info"):
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0ull);")
                continue
            raw_h = int.from_bytes(drv.image[slot_va - drv.image_base : slot_va - drv.image_base + 8], "little")
            imp_id = raw_h & 0xFFFFFFFF
            slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0x{raw_h:x}ull);")
            if imp_id in seen_ids:
                continue
            seen_ids.add(imp_id)

            if name == "malloc":
                body = "c->r[X64_RAX] = wasm_guest_alloc((uint32_t)rdi);"
            elif name == "free":
                body = "wasm_guest_free(rdi);"
            elif name == "memcmp":
                body = "int _d = 0; for (uint32_t _i = 0; _i < (uint32_t)rdx; ++_i) { int _a = janus_x64_mem_r8(&g_bus, rdi + _i), _b = janus_x64_mem_r8(&g_bus, rsi + _i); if (_a != _b) { _d = _a - _b; break; } } c->r[X64_RAX] = (uint64_t)(int64_t)_d;"
            elif name == "strlen":
                body = "uint32_t _n = 0; while (janus_x64_mem_r8(&g_bus, rdi + _n)) _n++; c->r[X64_RAX] = _n;"
            elif name == "setjmp":
                body = "w_save_jmpbuf(c, rdi); c->r[X64_RAX] = 0ull;"
            elif name == "longjmp":
                body = "w_restore_jmpbuf(c, rdi, (int32_t)rsi); return;"
            elif name == "crc32":
                body = "c->r[X64_RAX] = (uint64_t)bridge_crc32((uint32_t)rdi, rsi, (uint32_t)rdx);"
            elif name == "inflateInit2_":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_init2(rdi, (int32_t)rsi);"
            elif name == "inflate":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate(rdi, (int32_t)rsi);"
            elif name == "inflateReset":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_reset(rdi);"
            elif name == "inflateReset2":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_reset2(rdi, (int32_t)rsi);"
            elif name == "inflateEnd":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_end(rdi);"
            elif name == "deflateInit2_":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate_init2(rdi, (int32_t)rsi, (int32_t)rdx, (int32_t)rcx, (int32_t)c->r[X64_R8], (int32_t)c->r[X64_R9]);"
            elif name == "deflate":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate(rdi, (int32_t)rsi);"
            elif name == "deflateReset":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate_reset(rdi);"
            elif name == "deflateEnd":
                body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate_end(rdi);"
            elif name == "floor":
                body = "janus_x64_xmm_lo[0] = f64_to_u64(w_floor(u64_to_f64(janus_x64_xmm_lo[0])));"
            elif name == "pow":
                body = "janus_x64_xmm_lo[0] = f64_to_u64(w_pow(u64_to_f64(janus_x64_xmm_lo[0]), u64_to_f64(janus_x64_xmm_lo[1])));"
            elif name == "frexp":
                body = "int32_t _e = 0; double _m = w_frexp(u64_to_f64(janus_x64_xmm_lo[0]), &_e); if (rdi) janus_x64_mem_w32(&g_bus, rdi, (uint32_t)_e); janus_x64_xmm_lo[0] = f64_to_u64(_m);"
            elif name == "modf":
                body = "double _x = u64_to_f64(janus_x64_xmm_lo[0]); double _ip = (double)(int64_t)_x; if (rdi) janus_x64_mem_w64(&g_bus, rdi, f64_to_u64(_ip)); janus_x64_xmm_lo[0] = f64_to_u64(_x - _ip);"
            elif name == "atof":
                body = "janus_x64_xmm_lo[0] = 0ull;"
            elif name == "errno_location":
                body = "c->r[X64_RAX] = ERRNO_VA;"
            elif name == "strerror":
                body = "c->r[X64_RAX] = ERRSTR_VA;"
            elif name in ("fprintf", "fputc", "fflush", "ferror", "fclose", "fwrite", "fread", "fopen", "remove", "gmtime"):
                body = "c->r[X64_RAX] = 0ull;"
            elif name in ("abort", "stack_chk_fail"):
                body = "g_bus.fault_count++; c->halted = 1; return;"
            else:
                body = f"/* unhandled {name} */ g_bus.fault_count++;"
            case_blocks.append(f"        case 0x{imp_id:x}u: /* {name} */ {{ {body} }} break;")

        raw_img = bytes(drv.image)
        nz_end = len(raw_img)
        while nz_end > 0 and raw_img[nz_end - 1] == 0:
            nz_end -= 1
        img_trim = raw_img[:nz_end]
        max_va = max(
            max(((s.vaddr - drv.image_base) + s.vsize for s in drv.sections if s.vsize > 0), default=0),
            len(drv.image),
        )
        img_buf_size = ((max_va + 0x20000) + 0xFFFF) & ~0xFFFF
        img_trim_c = f"static const uint8_t png16_image_trim[{len(img_trim)}] = {{{','.join(str(b) for b in img_trim)}}};"

        shard_dir = wdir / "shards"
        shard_dir.mkdir(exist_ok=True)
        (shard_dir / "png_common.h").write_text(
            "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
            "#define JANUS_NO_MUSTTAIL 1\n#define JANUS_WASM_BUILD 1\n"
            "void *memcpy(void *dst, const void *src, size_t n);\n"
            "void *memset(void *dst, int v, size_t n);\n"
            "void *memmove(void *dst, const void *src, size_t n);\n"
            + plan.prologue,
            encoding="utf-8",
        )
        shard_c_files: List[Path] = []
        for idx, sbody in enumerate(plan.shard_bodies):
            sf = shard_dir / f"shard_{idx}.c"
            sf.write_text('#include "png_common.h"\n' + sbody, encoding="utf-8")
            shard_c_files.append(sf)

        main_c = shard_dir / "png_main.c"
        main_c.write_text(
            f'''#include "png_common.h"
#include "{zlib_dir}/zlib.h"
uint64_t janus_x64_xmm_lo[16];
uint64_t janus_x64_xmm_hi[16];
{_FREESTANDING_U128_C}
{plan.harden_def}
{plan.cfi_def}
static uint8_t g_zheap[4u * 1024u * 1024u]; static uint32_t g_zheap_bump = 16u;
void *z_host_calloc(size_t n, size_t sz) {{ uint32_t tot = (uint32_t)((n * sz + 15u) & ~15u); if (tot < 16u) tot = 16u; if (g_zheap_bump + tot > sizeof(g_zheap)) return NULL; void *p = g_zheap + g_zheap_bump; memset(p, 0, tot); g_zheap_bump += tot; return p; }}
void z_host_free(void *p) {{ (void)p; }}
void *memcpy(void *dst, const void *src, size_t n) {{ uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src; for (size_t i = 0; i < n; ++i) d[i] = s[i]; return dst; }}
void *memset(void *dst, int v, size_t n) {{ uint8_t *d = (uint8_t *)dst; for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)v; return dst; }}
void *memmove(void *dst, const void *src, size_t n) {{ uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src; if (d < s) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }} else if (d > s) {{ for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1]; }} return dst; }}
int memcmp(const void *a, const void *b, size_t n) {{ const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b; for (size_t i = 0; i < n; ++i) if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i]; return 0; }}
size_t strlen(const char *s) {{ size_t n = 0; while (s[n]) n++; return n; }}
static inline double u64_to_f64(uint64_t u) {{ double d; memcpy(&d, &u, 8); return d; }}
static inline uint64_t f64_to_u64(double d) {{ uint64_t u; memcpy(&u, &d, 8); return u; }}
static double w_floor(double x) {{ if (x != x) return x; int64_t i = (int64_t)x; return (x < (double)i) ? (double)(i - 1) : (double)i; }}
static double w_exp(double x) {{ if (x > 700.0) return 1e304; if (x < -700.0) return 0.0; const double INV_LN2 = 1.44269504088896340736, LN2 = 0.69314718055994530942; int k = (int)w_floor(x * INV_LN2 + 0.5); double r = x - (double)k * LN2; double p = 1.0 + r * (1.0 + r * (0.5 + r * (1.0/6.0 + r * (1.0/24.0 + r * (1.0/120.0 + r * (1.0/720.0 + r / 5040.0)))))); return p * u64_to_f64((uint64_t)(k + 1023) << 52); }}
static double w_log(double x) {{ if (x <= 0.0) return -1e300; uint64_t bits = f64_to_u64(x); int e = (int)((bits >> 52) & 0x7FFu) - 1023; double m = u64_to_f64((bits & 0x000FFFFFFFFFFFFFull) | 0x3FF0000000000000ull); double y = (m - 1.0) / (m + 1.0), y2 = y * y; double ln_m = 2.0 * y * (1.0 + y2 * (1.0/3.0 + y2 * (1.0/5.0 + y2 * (1.0/7.0 + y2 * (1.0/9.0 + y2 / 11.0))))); return ln_m + (double)e * 0.69314718055994530942; }}
static double w_pow(double a, double b) {{ if (b == 0.0) return 1.0; if (a <= 0.0) return 0.0; return w_exp(b * w_log(a)); }}
static double w_frexp(double x, int32_t *exp_out) {{ if (x == 0.0) {{ *exp_out = 0; return 0.0; }} uint64_t bits = f64_to_u64(x); *exp_out = (int)((bits >> 52) & 0x7FFu) - 1022; return u64_to_f64((bits & 0x800FFFFFFFFFFFFFull) | 0x3FE0000000000000ull); }}
{plan.tail_src}
#define IMG_BUF_SIZE {img_buf_size}u
#define HEAP_BASE 0x04000000ull
#define HEAP_SIZE (12u * 1024u * 1024u)
#define STACK_BASE 0x06000000ull
#define STACK_SIZE (512u * 1024u)
#define PNG_IN_VA 0x08000000ull
#define PNG_IN_CAP (2u * 1024u * 1024u)
#define PNG_OUT_VA 0x09000000ull
#define PNG_OUT_CAP (2u * 1024u * 1024u)
#define RGBA_VA 0x0A000000ull
#define RGBA_CAP (4u * 1024u * 1024u)
#define WORK_VA 0x0C000000ull
#define CANARY_VA (WORK_VA + 0x0000ull)
#define STDERR_PTR_VA (WORK_VA + 0x0010ull)
#define ERRNO_VA (WORK_VA + 0x0020ull)
#define ERRSTR_VA (WORK_VA + 0x0040ull)
#define PNGIMG_VA (WORK_VA + 0x0100ull)
#define OUTSZ_VA (WORK_VA + 0x0200ull)
{img_trim_c}
static uint8_t g_img[IMG_BUF_SIZE], g_heap[HEAP_SIZE], g_stack[STACK_SIZE], g_png_in[PNG_IN_CAP], g_png_out[PNG_OUT_CAP], g_rgba[RGBA_CAP], g_work[4096];
static char g_err_msg[128]; static uint32_t g_err_len = 0u;
static janus_x64_bus_t g_bus;
static uint32_t g_heap_bump = 16u, g_free_head = 0u, g_libc_calls = 0u, g_last_blocks = 0u, g_cur_w = 0u, g_cur_h = 0u, g_png_out_len = 0u, g_rgba_fnv_lo = 0u, g_rgba_fnv_hi = 0u;
static int32_t g_last_harden_err = 0; static int g_initialized = 0;
typedef struct {{ uint64_t guest_va; int active; z_stream zs; }} ZSlot;
static ZSlot g_zslots[8];
static ZSlot *zslot_get(uint64_t gva, int create) {{
    for (int i = 0; i < 8; ++i) if (g_zslots[i].active && g_zslots[i].guest_va == gva) return &g_zslots[i];
    if (!create) return NULL;
    for (int i = 0; i < 8; ++i) if (!g_zslots[i].active) {{ memset(&g_zslots[i], 0, sizeof(ZSlot)); g_zslots[i].active = 1; g_zslots[i].guest_va = gva; return &g_zslots[i]; }}
    return NULL;
}}
static uint32_t bridge_crc32(uint32_t crc, uint64_t buf_va, uint32_t len) {{
    if (!buf_va || !len) return (uint32_t)crc32((uLong)crc, Z_NULL, 0u);
    uint32_t fl = 0u; const Bytef *p = (const Bytef *)janus_x64_bus_translate(&g_bus, buf_va, len, &fl);
    return p ? (uint32_t)crc32((uLong)crc, p, len) : crc;
}}
static void zsync_in(uint64_t gva, ZSlot *sl, uint64_t *in_va_out, uint64_t *out_va_out) {{
    uint64_t in_va = janus_x64_mem_r64(&g_bus, gva), out_va = janus_x64_mem_r64(&g_bus, gva + 24ull);
    uint32_t av_in = janus_x64_mem_r32(&g_bus, gva + 8ull), av_out = janus_x64_mem_r32(&g_bus, gva + 32ull), f1 = 0u, f2 = 0u;
    sl->zs.next_in = (in_va && av_in) ? (Bytef *)janus_x64_bus_translate(&g_bus, in_va, av_in, &f1) : NULL;
    sl->zs.avail_in = av_in;
    sl->zs.next_out = (out_va && av_out) ? (Bytef *)janus_x64_bus_translate(&g_bus, out_va, av_out, &f2) : NULL;
    sl->zs.avail_out = av_out; *in_va_out = in_va; *out_va_out = out_va;
}}
static void zsync_out(uint64_t gva, ZSlot *sl, uint64_t in_va, uint32_t old_av_in, uint64_t out_va, uint32_t old_av_out) {{
    janus_x64_mem_w64(&g_bus, gva + 0ull, in_va + (old_av_in - sl->zs.avail_in));
    janus_x64_mem_w32(&g_bus, gva + 8ull, sl->zs.avail_in);
    janus_x64_mem_w64(&g_bus, gva + 16ull, (uint64_t)sl->zs.total_in);
    janus_x64_mem_w64(&g_bus, gva + 24ull, out_va + (old_av_out - sl->zs.avail_out));
    janus_x64_mem_w32(&g_bus, gva + 32ull, sl->zs.avail_out);
    janus_x64_mem_w64(&g_bus, gva + 40ull, (uint64_t)sl->zs.total_out);
    janus_x64_mem_w64(&g_bus, gva + 48ull, 0ull);
    janus_x64_mem_w32(&g_bus, gva + 88ull, (uint32_t)sl->zs.data_type);
    janus_x64_mem_w64(&g_bus, gva + 96ull, (uint64_t)sl->zs.adler);
}}
static voidpf z_alloc_cb(voidpf op, uInt items, uInt size) {{ (void)op; return z_host_calloc((size_t)items, (size_t)size); }}
static void z_free_cb(voidpf op, voidpf addr) {{ (void)op; z_host_free(addr); }}
static int32_t bridge_inflate_init2(uint64_t gva, int32_t wbits) {{ ZSlot *sl = zslot_get(gva, 1); if (!sl) return Z_MEM_ERROR; sl->zs.zalloc = z_alloc_cb; sl->zs.zfree = z_free_cb; int rc = inflateInit2(&sl->zs, wbits); if (rc == Z_OK) janus_x64_mem_w64(&g_bus, gva + 56ull, 1ull); return rc; }}
static int32_t bridge_inflate(uint64_t gva, int32_t flush) {{ ZSlot *sl = zslot_get(gva, 0); if (!sl) return Z_STREAM_ERROR; uint64_t iv = 0, ov = 0; uint32_t oi = janus_x64_mem_r32(&g_bus, gva + 8ull), oo = janus_x64_mem_r32(&g_bus, gva + 32ull); zsync_in(gva, sl, &iv, &ov); int rc = inflate(&sl->zs, flush); zsync_out(gva, sl, iv, oi, ov, oo); return rc; }}
static int32_t bridge_inflate_reset(uint64_t gva) {{ ZSlot *sl = zslot_get(gva, 0); return sl ? inflateReset(&sl->zs) : Z_STREAM_ERROR; }}
static int32_t bridge_inflate_reset2(uint64_t gva, int32_t wbits) {{ ZSlot *sl = zslot_get(gva, 0); return sl ? inflateReset2(&sl->zs, wbits) : Z_STREAM_ERROR; }}
static int32_t bridge_inflate_end(uint64_t gva) {{ ZSlot *sl = zslot_get(gva, 0); if (!sl) return Z_OK; int rc = inflateEnd(&sl->zs); sl->active = 0; janus_x64_mem_w64(&g_bus, gva + 56ull, 0ull); return rc; }}
static int32_t bridge_deflate_init2(uint64_t gva, int32_t l, int32_t m, int32_t w, int32_t ml, int32_t st) {{ ZSlot *sl = zslot_get(gva, 1); if (!sl) return Z_MEM_ERROR; sl->zs.zalloc = z_alloc_cb; sl->zs.zfree = z_free_cb; int rc = deflateInit2(&sl->zs, l, m, w, ml, st); if (rc == Z_OK) janus_x64_mem_w64(&g_bus, gva + 56ull, 1ull); return rc; }}
static int32_t bridge_deflate(uint64_t gva, int32_t flush) {{ ZSlot *sl = zslot_get(gva, 0); if (!sl) return Z_STREAM_ERROR; uint64_t iv = 0, ov = 0; uint32_t oi = janus_x64_mem_r32(&g_bus, gva + 8ull), oo = janus_x64_mem_r32(&g_bus, gva + 32ull); zsync_in(gva, sl, &iv, &ov); int rc = deflate(&sl->zs, flush); zsync_out(gva, sl, iv, oi, ov, oo); return rc; }}
static int32_t bridge_deflate_reset(uint64_t gva) {{ ZSlot *sl = zslot_get(gva, 0); return sl ? deflateReset(&sl->zs) : Z_STREAM_ERROR; }}
static int32_t bridge_deflate_end(uint64_t gva) {{ ZSlot *sl = zslot_get(gva, 0); if (!sl) return Z_OK; int rc = deflateEnd(&sl->zs); sl->active = 0; janus_x64_mem_w64(&g_bus, gva + 56ull, 0ull); return rc; }}
typedef struct FreeBlk {{ uint32_t sz; uint32_t next; }} FreeBlk;
static uint64_t wasm_guest_alloc(uint32_t req) {{
    uint32_t sz = (req + 15u) & ~15u; if (sz < 16u) sz = 16u;
    uint32_t prev = 0u, cur = g_free_head;
    while (cur) {{ FreeBlk *fb = (FreeBlk *)(g_heap + cur); if (fb->sz >= sz && fb->sz <= sz + 4096u) {{ if (prev) ((FreeBlk *)(g_heap + prev))->next = fb->next; else g_free_head = fb->next; return HEAP_BASE + (uint64_t)(cur + 16u); }} prev = cur; cur = fb->next; }}
    if (g_heap_bump + sz + 16u > HEAP_SIZE) {{ g_bus.fault_count++; return 0ull; }}
    uint32_t off = g_heap_bump; *(uint32_t *)(g_heap + off) = sz; g_heap_bump += sz + 16u; return HEAP_BASE + (uint64_t)(off + 16u);
}}
static void wasm_guest_free(uint64_t ptr) {{ if (ptr < HEAP_BASE + 16ull || ptr >= HEAP_BASE + HEAP_SIZE) return; uint32_t off = (uint32_t)(ptr - HEAP_BASE) - 16u; ((FreeBlk *)(g_heap + off))->next = g_free_head; g_free_head = off; }}
static void w_save_jmpbuf(janus_x64_cpu_t *c, uint64_t jb) {{
    uint64_t ret_rip = janus_x64_mem_r64(&g_bus, c->r[X64_RSP]);
    janus_x64_mem_w64(&g_bus, jb + 0, c->r[X64_RBX]); janus_x64_mem_w64(&g_bus, jb + 8, c->r[X64_RBP]);
    janus_x64_mem_w64(&g_bus, jb + 16, c->r[X64_RSP] + 8ull); janus_x64_mem_w64(&g_bus, jb + 24, c->r[X64_R12]);
    janus_x64_mem_w64(&g_bus, jb + 32, c->r[X64_R13]); janus_x64_mem_w64(&g_bus, jb + 40, c->r[X64_R14]);
    janus_x64_mem_w64(&g_bus, jb + 48, c->r[X64_R15]); janus_x64_mem_w64(&g_bus, jb + 56, ret_rip);
}}
static void w_restore_jmpbuf(janus_x64_cpu_t *c, uint64_t jb, int32_t val) {{
    c->r[X64_RBX] = janus_x64_mem_r64(&g_bus, jb + 0); c->r[X64_RBP] = janus_x64_mem_r64(&g_bus, jb + 8);
    c->r[X64_RSP] = janus_x64_mem_r64(&g_bus, jb + 16); c->r[X64_R12] = janus_x64_mem_r64(&g_bus, jb + 24);
    c->r[X64_R13] = janus_x64_mem_r64(&g_bus, jb + 32); c->r[X64_R14] = janus_x64_mem_r64(&g_bus, jb + 40);
    c->r[X64_R15] = janus_x64_mem_r64(&g_bus, jb + 48); c->rip = janus_x64_mem_r64(&g_bus, jb + 56);
    c->r[X64_RAX] = (uint64_t)(val ? val : 1);
}}
static void on_wasm_import(janus_x64_cpu_t *c, uint32_t imp_id) {{
    g_libc_calls++;
    uint64_t rdi = c->r[X64_RDI], rsi = c->r[X64_RSI], rdx = c->r[X64_RDX], rcx = c->r[X64_RCX];
    (void)rdi; (void)rsi; (void)rdx; (void)rcx;
    switch (imp_id) {{
{chr(10).join(case_blocks)}
        default: g_bus.fault_count++; break;
    }}
    c->rip = x64_pop64(c);
}}
static void ensure_init(void) {{
    if (g_initialized) return;
    memset(&g_bus, 0, sizeof(g_bus)); memset(g_img, 0, sizeof(g_img)); memcpy(g_img, png16_image_trim, sizeof(png16_image_trim));
    memset(g_work, 0, sizeof(g_work)); *(uint64_t *)(g_work + 0x00) = 0x5A5A3C3C99887766ull; *(uint64_t *)(g_work + 0x10) = 0x20000001ull; memcpy(g_work + 0x40, "error", 6);
    janus_x64_bus_map(&g_bus, 0x{drv.image_base:x}ull, IMG_BUF_SIZE, g_img, 0u);
    janus_x64_bus_map(&g_bus, HEAP_BASE, HEAP_SIZE, g_heap, 0u);
    janus_x64_bus_map(&g_bus, STACK_BASE, STACK_SIZE, g_stack, 0u);
    janus_x64_bus_map(&g_bus, PNG_IN_VA, PNG_IN_CAP, g_png_in, 0u);
    janus_x64_bus_map(&g_bus, PNG_OUT_VA, PNG_OUT_CAP, g_png_out, 0u);
    janus_x64_bus_map(&g_bus, RGBA_VA, RGBA_CAP, g_rgba, 0u);
    janus_x64_bus_map(&g_bus, WORK_VA, sizeof(g_work), g_work, 0u);
{chr(10).join(slot_inits)}
    g_initialized = 1;
}}
static uint64_t call_png(uint64_t va, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {{
    ensure_init(); janus_x64_cpu_t st; memset(&st, 0, sizeof(st)); st.bus = &g_bus; st.on_import = on_wasm_import;
    st.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull - 16ull; janus_x64_mem_w64(&g_bus, st.r[X64_RSP], a6);
    st.r[X64_RDI] = a0; st.r[X64_RSI] = a1; st.r[X64_RDX] = a2; st.r[X64_RCX] = a3; st.r[X64_R8] = a4; st.r[X64_R9] = a5;
    janus_harden_reset(); janus_harden_set_max_blocks(500000000ull);
    png16_call(&st, va); g_last_harden_err = g_janus_harden.last_error; g_last_blocks += (uint32_t)g_janus_harden.steps;
    return st.r[X64_RAX];
}}
static void copy_png_err(void) {{ g_err_len = 0u; for (int i = 0; i < 64; ++i) {{ uint8_t c = janus_x64_mem_r8(&g_bus, PNGIMG_VA + 36ull + (uint64_t)i); if (!c) break; g_err_msg[g_err_len++] = (char)c; }} g_err_msg[g_err_len] = 0; }}
__attribute__((export_name("janus_wasm_get_png_in_ptr"))) uint32_t janus_wasm_get_png_in_ptr(void) {{ return (uint32_t)(uintptr_t)g_png_in; }}
__attribute__((export_name("janus_wasm_get_png_in_cap"))) uint32_t janus_wasm_get_png_in_cap(void) {{ return PNG_IN_CAP; }}
__attribute__((export_name("janus_wasm_get_png_out_ptr"))) uint32_t janus_wasm_get_png_out_ptr(void) {{ return (uint32_t)(uintptr_t)g_png_out; }}
__attribute__((export_name("janus_wasm_get_png_out_len"))) uint32_t janus_wasm_get_png_out_len(void) {{ return g_png_out_len; }}
__attribute__((export_name("janus_wasm_get_rgba_ptr"))) uint32_t janus_wasm_get_rgba_ptr(void) {{ return (uint32_t)(uintptr_t)g_rgba; }}
__attribute__((export_name("janus_wasm_get_w"))) uint32_t janus_wasm_get_w(void) {{ return g_cur_w; }}
__attribute__((export_name("janus_wasm_get_h"))) uint32_t janus_wasm_get_h(void) {{ return g_cur_h; }}
__attribute__((export_name("janus_wasm_get_err_ptr"))) uint32_t janus_wasm_get_err_ptr(void) {{ return (uint32_t)(uintptr_t)g_err_msg; }}
__attribute__((export_name("janus_wasm_get_err_len"))) uint32_t janus_wasm_get_err_len(void) {{ return g_err_len; }}
__attribute__((export_name("janus_wasm_get_fnv_lo"))) uint32_t janus_wasm_get_fnv_lo(void) {{ return g_rgba_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi"))) uint32_t janus_wasm_get_fnv_hi(void) {{ return g_rgba_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_last_blocks; }}
__attribute__((export_name("janus_wasm_get_libc_calls"))) uint32_t janus_wasm_get_libc_calls(void) {{ return g_libc_calls; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_bus.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int32_t janus_wasm_get_last_harden_err(void) {{ return g_last_harden_err; }}
__attribute__((export_name("janus_wasm_get_version"))) uint32_t janus_wasm_get_version(void) {{ g_last_blocks = 0u; return (uint32_t)call_png(0x{drv.exports["png_access_version_number"]:x}ull, 0,0,0,0,0,0,0); }}
__attribute__((export_name("janus_wasm_run_png"))) int janus_wasm_run_png(int in_len, int do_reencode) {{
    ensure_init(); g_heap_bump = 16u; g_free_head = 0u; g_zheap_bump = 16u; memset(g_zslots, 0, sizeof(g_zslots));
    g_bus.fault_count = 0u; g_bus.trap_count = 0u; g_libc_calls = 0u; g_last_blocks = 0u;
    g_cur_w = 0u; g_cur_h = 0u; g_png_out_len = 0u; g_err_len = 0u; g_err_msg[0] = 0;
    if (in_len <= 8 || (uint32_t)in_len > PNG_IN_CAP) return -1;
    memset(g_work + 0x100, 0, 128); janus_x64_mem_w32(&g_bus, PNGIMG_VA + 8ull, 1u);
    if (!(int)call_png(0x{drv.exports["png_image_begin_read_from_memory"]:x}ull, PNGIMG_VA, PNG_IN_VA, (uint64_t)(uint32_t)in_len, 0,0,0,0)) {{ copy_png_err(); return -2; }}
    uint32_t w = janus_x64_mem_r32(&g_bus, PNGIMG_VA + 12ull), h = janus_x64_mem_r32(&g_bus, PNGIMG_VA + 16ull);
    if (!w || !h || (uint64_t)w * (uint64_t)h * 4ull > RGBA_CAP) {{ call_png(0x{drv.exports["png_image_free"]:x}ull, PNGIMG_VA, 0,0,0,0,0,0); memcpy(g_err_msg, "Image exceeds 4 MB RGBA buffer", 31); g_err_len = 30u; return -3; }}
    janus_x64_mem_w32(&g_bus, PNGIMG_VA + 20ull, 3u);
    if (!(int)call_png(0x{drv.exports["png_image_finish_read"]:x}ull, PNGIMG_VA, 0ull, RGBA_VA, 0ull, 0ull, 0,0)) {{ copy_png_err(); return -4; }}
    g_cur_w = w; g_cur_h = h;
    uint64_t fnv = 14695981039346656037ull; uint32_t nbytes = w * h * 4u;
    for (uint32_t i = 0; i < nbytes; ++i) {{ fnv ^= (uint64_t)g_rgba[i]; fnv *= 1099511628211ull; }}
    g_rgba_fnv_lo = (uint32_t)(fnv & 0xFFFFFFFFull); g_rgba_fnv_hi = (uint32_t)(fnv >> 32);
    if (do_reencode) {{
        memset(g_work + 0x100, 0, 128); janus_x64_mem_w32(&g_bus, PNGIMG_VA + 8ull, 1u);
        janus_x64_mem_w32(&g_bus, PNGIMG_VA + 12ull, w); janus_x64_mem_w32(&g_bus, PNGIMG_VA + 16ull, h);
        janus_x64_mem_w32(&g_bus, PNGIMG_VA + 20ull, 3u); janus_x64_mem_w64(&g_bus, OUTSZ_VA, PNG_OUT_CAP);
        if (!(int)call_png(0x{drv.exports["png_image_write_to_memory"]:x}ull, PNGIMG_VA, PNG_OUT_VA, OUTSZ_VA, 0ull, RGBA_VA, 0ull, 0ull)) {{ copy_png_err(); return -5; }}
        g_png_out_len = (uint32_t)janus_x64_mem_r64(&g_bus, OUTSZ_VA);
    }}
    return 0;
}}
__attribute__((export_name("janus_wasm_inject_fault"))) int janus_wasm_inject_fault(int mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return janus_harden_cfi_valid(0xDEADBEEF12345678ull) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x100000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )

        zlib_srcs = [zlib_dir / f for f in ("adler32.c", "crc32.c", "deflate.c", "inffast.c", "inflate.c", "inftrees.c", "trees.c", "zutil.c")]
        clang, env = find_wasm_clang()

        def _cc_sh(cf: Path) -> Path:
            of = cf.with_suffix(".o")
            subprocess.run([clang, "--target=wasm32", "-O2", "-DZ_SOLO", f"-I{zinc}", f"-I{zlib_dir}", "-c", str(cf), "-o", str(of)], check=True, env=env)
            return of

        def _cc_z(zf: Path) -> Path:
            of = shard_dir / f"z_{zf.stem}.o"
            subprocess.run([clang, "--target=wasm32", "-O2", "-DZ_SOLO", "-DNO_GZIP", "-DNO_GZCOMPRESS", f"-I{zinc}", f"-I{zlib_dir}", "-Wno-everything", "-c", str(zf), "-o", str(of)], check=True, env=env)
            return of

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            f_sh = [ex.submit(_cc_sh, cf) for cf in [main_c, *shard_c_files]]
            f_z = [ex.submit(_cc_z, zf) for zf in zlib_srcs]
            objs = [f.result() for f in f_sh + f_z]

        subprocess.run(
            [
                clang, "--target=wasm32", "-O2", "-nostdlib",
                "-Wl,--no-entry", "-Wl,--export-dynamic",
                "-Wl,--initial-memory=33554432", "-Wl,--max-memory=67108864",
                "-Wl,--strip-debug",
                *[str(o) for o in objs], "-o", str(out_wasm_p),
            ],
            check=True,
            env=env,
        )
        raw = out_wasm_p.read_bytes()
        return {
            "demo": "alpine_libpng16",
            "out_wasm": str(out_wasm_p),
            "wasm_bytes": len(raw),
            "wasm_gzip_bytes": len(gzip.compress(raw, compresslevel=9)),
            "wasm_sha256": hashlib.sha256(raw).hexdigest(),
            "blocks": lift.block_count,
            "insns": lift.insn_count,
            "exports": len(drv.exports),
            "shards": len(shard_c_files),
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# The Pass 50/51 host verifiers do not compile WASM. Only export an
# already-built, digest-pinned module. Never contact a download host here.
_PINNED_DEMOS = {
    "second_reality": ("x64_second_reality_1993.wasm",
                       "f376425ff85c7a4b9a218704f07d2550723e4e7474d20479cbaaa52aa383ad45"),
    "farbrausch_ktg_v2": ("x64_farbrausch_ktg_v2.wasm",
                          "5f45571cca3ec50f6365ec8082af29ad245e45f87c37a9710e5c86ce9ea95258"),
}


def _materialize_verified_demo(name: str, dest: Path, supplied, cache_dir) -> Dict[str, Any]:
    filename, digest = _PINNED_DEMOS[name]
    root = Path(cache_dir) if cache_dir else Path(__file__).resolve().parent.parent / "docs/assets/wasm"
    source = Path(supplied) if supplied else root / filename
    if not source.is_file():
        raise FileNotFoundError(f"{name} requires --rom-path pointing to the verified {filename}")
    if source.resolve() == dest.resolve():
        raise ValueError("The output must be distinct from the input module")
    blob = source.read_bytes()
    if not blob.startswith(b"\0asm\x01\0\0\0") or hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f"{name}: incorrect WASM format or SHA-256")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as stage:
        tmp = Path(stage) / "verified.wasm"
        tmp.write_bytes(blob)
        os.link(tmp, dest)  # Fail atomically if an output already exists.
    return {"demo": name, "out_wasm": str(dest), "wasm_bytes": len(blob),
            "wasm_sha256": digest, "artifact_origin": "verified_prebuilt",
            "compiled_from_source": False, "runtime_verified": False}


def build_wasm_demo(
    name: str,
    out_wasm: str | Path,
    *,
    out_wad_gz: Optional[str | Path] = None,
    rom_path: Optional[str | Path] = None,
    out_gfx_gz: Optional[str | Path] = None,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 8,
    cache_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Dispatch a reproducible zero-import WebAssembly demo build by name."""
    if name == "doomgeneric_freedoom":
        return build_doomgeneric_freedoom_wasm(
            out_wasm, out_wad_gz=out_wad_gz, work_dir=work_dir, n_shards=n_shards, cache_dir=cache_dir
        )
    if name == "alpine_libpng16":
        return build_alpine_libpng16_wasm(
            out_wasm, work_dir=work_dir, n_shards=min(n_shards, 4), cache_dir=cache_dir
        )
    if name in _PINNED_DEMOS:
        return _materialize_verified_demo(name, Path(out_wasm), rom_path, cache_dir)
    if name == "tobu_gameboy_sm83":
        if not rom_path:
            raise ValueError("tobu_gameboy_sm83 requires --rom-path pointing to tobu.gb")
        from .console_and_directx_wasm_rescue import build_tobu_gameboy_sm83_wasm
        return build_tobu_gameboy_sm83_wasm(rom_path, out_wasm, n_shards=min(n_shards, 4), work_dir=work_dir)
    if name == "neogeo_skylance_m68k":
        if not rom_path:
            raise ValueError("neogeo_skylance_m68k requires --rom-path pointing to extracted neogeosdk roms/ directory")
        from .console_and_directx_wasm_rescue import build_neogeo_skylance_wasm
        return build_neogeo_skylance_wasm(
            rom_path, out_wasm, out_gfx_gz=out_gfx_gz, n_shards=min(n_shards, 6), work_dir=work_dir
        )
    if name == "directx_9_10_11_12_webgl2":
        from .console_and_directx_wasm_rescue import build_directx_9_10_11_12_wasm
        return build_directx_9_10_11_12_wasm(out_wasm, n_shards=min(n_shards, 4), work_dir=work_dir)
    if name == "gba_arkanoid_arm32":
        if not rom_path:
            raise ValueError("gba_arkanoid_arm32 requires --rom-path pointing to arkanoid_modern.gba")
        from .ps_and_gba_wasm_rescue import build_gba_arkanoid_arm32_wasm
        return build_gba_arkanoid_arm32_wasm(rom_path, out_wasm, n_shards=min(n_shards, 4), work_dir=work_dir)
    if name == "ps2_cubes_r5900":
        if not rom_path:
            raise ValueError("ps2_cubes_r5900 requires --rom-path pointing to cubes_demo.elf")
        from .ps_and_gba_wasm_rescue import build_ps2_cubes_r5900_wasm
        return build_ps2_cubes_r5900_wasm(rom_path, out_wasm, n_shards=min(n_shards, 8), work_dir=work_dir)
    if name == "ps3_rsxkit_ppc64":
        if not rom_path:
            raise ValueError("ps3_rsxkit_ppc64 requires --rom-path pointing to linked PS3 Cell PPU ELF64")
        from .ps_and_gba_wasm_rescue import build_ps3_rsxkit_ppc64_wasm
        return build_ps3_rsxkit_ppc64_wasm(rom_path, out_wasm, n_shards=min(n_shards, 6), work_dir=work_dir)
    if name == "ps4_orbis_gnm_3d":
        if not rom_path:
            raise ValueError("ps4_orbis_gnm_3d requires --rom-path pointing to MIT PS4-OpenGNM/opengnm repo dir")
        from .ps4_ps5_wasm_rescue import build_ps4_orbis_gnm_wasm
        return build_ps4_orbis_gnm_wasm(rom_path, out_wasm, n_shards=min(n_shards, 4), work_dir=work_dir)
    if name == "ps5_prospero_rdna2_3d":
        if not rom_path:
            raise ValueError("ps5_prospero_rdna2_3d requires --rom-path pointing to MIT interactive_homebrew_demo.elf")
        from .ps4_ps5_wasm_rescue import build_ps5_prospero_rdna2_wasm
        return build_ps5_prospero_rdna2_wasm(rom_path, out_wasm, n_shards=min(n_shards, 4), work_dir=work_dir)
    raise ValueError(f"Unknown WASM demo '{name}'. Expected one of: {', '.join(WASM_DEMO_NAMES)}")
