#!/usr/bin/env python3
"""JANUS v2.0.0 Track B.2: Bit-Exact LZSS ROM + `-Oz` Compactor for Neo Geo & Game Boy WASMs.

Compresses large embedded read-only ROM arrays (`g_prom` + `g_bios` in `m68k_neogeo_skylance.wasm`,
and `g_rom` in `sm83_tobudx.wasm` / `sm83_tobu_tobu_girl.wasm`) using freestanding LZSS (zero host
imports), compiles all shards with Clang `-Oz -mbulk-memory -msign-ext -mnontrapping-fptoint`,
applies safe `wasm-opt -Oz` (strictly ZERO `-tnh`), and verifies BIT-EXACT framebuffer + export
parity + 5/5 `--harden` traps in Node.js before replacing any `.wasm`.

License: Apache-2.0
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.relift_top_upstream_wasms import LZSS_DECOMP_C, _emit_c_byte_array, _find_tools, lzss_compress
from scripts.relift_heavy_consoles import _run_safe_wasm_opt

WASM_DIR = REPO_ROOT / "docs" / "assets" / "wasm"
ROM_CACHE = Path.home() / ".cache" / "janus_upstream_bins" / "retro_roms"


def _reconstruct_wasm_linear_mem(wasm_bytes: bytes) -> bytes:
    """Reconstruct zero-filled WASM linear memory from all active data segments."""
    def _uleb(b: bytes, p: int) -> Tuple[int, int]:
        v = sh = 0
        while True:
            c = b[p]; p += 1
            v |= (c & 0x7F) << sh
            if not (c & 0x80):
                return v, p
            sh += 7

    def _sleb(b: bytes, p: int) -> Tuple[int, int]:
        v = sh = 0
        while True:
            c = b[p]; p += 1
            v |= (c & 0x7F) << sh
            sh += 7
            if not (c & 0x80):
                if c & 0x40:
                    v |= -(1 << sh)
                return v, p

    pos = 8
    segs = []
    while pos < len(wasm_bytes):
        sid = wasm_bytes[pos]; pos += 1
        sz, pos = _uleb(wasm_bytes, pos)
        sec_end = pos + sz
        if sid == 11:
            cnt, p = _uleb(wasm_bytes, pos)
            for _ in range(cnt):
                fl, p = _uleb(wasm_bytes, p)
                off = 0
                if fl == 0:
                    op = wasm_bytes[p]; p += 1
                    assert op == 0x41, f"Unexpected init expr opcode 0x{op:02x}"
                    off, p = _sleb(wasm_bytes, p)
                    assert wasm_bytes[p] == 0x0B
                    p += 1
                dsz, p = _uleb(wasm_bytes, p)
                segs.append((off, wasm_bytes[p : p + dsz]))
                p += dsz
        pos = sec_end
    if not segs:
        raise RuntimeError("No data section found in WASM")
    max_end = max(off + len(s) for off, s in segs) + 65536
    mem = bytearray(max_end)
    for off, s in segs:
        mem[off : off + len(s)] = s
    return bytes(mem)


def _extract_gb_rom_from_wasm(wasm_path: Path, expected_len: int) -> bytes:
    """Extract Nintendo Game Boy ROM (identified by Nintendo logo header at offset 0x104) from WASM linear memory."""
    mem = _reconstruct_wasm_linear_mem(wasm_path.read_bytes())
    nintendo_sig = bytes([0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B, 0x03, 0x73, 0x00, 0x83, 0x00, 0x0C])
    idx = mem.find(nintendo_sig)
    if idx < 0x104:
        raise RuntimeError(f"Could not locate Game Boy Nintendo logo in {wasm_path.name}")
    rom_start = idx - 0x104
    rom = mem[rom_start : rom_start + expected_len]
    assert len(rom) == expected_len, f"Short ROM extract: {len(rom)} != {expected_len}"
    return rom


def _probe_neogeo_node(wasm_path: Path) -> Dict[str, Any]:
    _, _, node = _find_tools()
    gfx_gz = str(REPO_ROOT / "docs" / "assets" / "wasm" / "skylance_gfx.bin.gz")
    js = f"""
const fs = require("fs"), zlib = require("zlib"), crypto = require("crypto");
(async () => {{
  const m = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const imps = WebAssembly.Module.imports(m).length;
  const exps = WebAssembly.Module.exports(m).map(e => e.name).sort();
  const {{ exports: ex }} = await WebAssembly.instantiate(m, {{}});
  const gfx = zlib.gunzipSync(fs.readFileSync({json.dumps(gfx_gz)}));
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_gfx_ptr() >>> 0, gfx.length).set(gfx);
  const rc = ex.janus_wasm_neogeo_start(gfx.length, 1) | 0;
  for (let i = 0; i < 4; i++) ex.janus_wasm_neogeo_step();
  const fb = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, 320 * 224 * 4);
  const fbSha = crypto.createHash("sha256").update(fb).digest("hex");
  const faults = ex.janus_wasm_get_fault_count() >>> 0;
  const harden = [1,2,3,4,5].map(i => ex.janus_wasm_inject_fault(i) | 0);
  console.log(JSON.stringify({{ imps, exps, rc, fbSha, faults, harden }}));
}})();
"""
    p = subprocess.run([node, "-e", js, "--", str(wasm_path)], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f"NeoGeo probe failed: {p.stdout}\n{p.stderr}")
    return json.loads(p.stdout.strip())


def _probe_tobu_node(wasm_path: Path) -> Dict[str, Any]:
    _, _, node = _find_tools()
    js = r"""
const fs = require("fs"), crypto = require("crypto");
(async () => {
  const m = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const imps = WebAssembly.Module.imports(m).length;
  const exps = WebAssembly.Module.exports(m).map(e => e.name).sort();
  const { exports: ex } = await WebAssembly.instantiate(m, {});
  const rc = ex.janus_wasm_tobu_start(1) | 0;
  for (let i = 0; i < 6; i++) ex.janus_wasm_tobu_step();
  const fb = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, 160 * 144 * 4);
  const fbSha = crypto.createHash("sha256").update(fb).digest("hex");
  const faults = ex.janus_wasm_get_fault_count() >>> 0;
  const harden = [1,2,3,4,5].map(i => ex.janus_wasm_inject_fault(i) | 0);
  console.log(JSON.stringify({ imps, exps, rc, fbSha, faults, harden }));
})();
"""
    p = subprocess.run([node, "-e", js, "--", str(wasm_path)], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f"Tobu probe failed: {p.stdout}\n{p.stderr}")
    return json.loads(p.stdout.strip())


def compact_neogeo() -> Dict[str, Any]:
    from janus_aot import console_and_directx_wasm_rescue as cdr
    out_wasm = WASM_DIR / "m68k_neogeo_skylance.wasm"
    old_bytes = out_wasm.stat().st_size
    base = _probe_neogeo_node(out_wasm)

    # Cache verified raw Neo Geo ROMs before rebuilding with LZSS
    ROM_CACHE.mkdir(parents=True, exist_ok=True)
    p1_cache = ROM_CACHE / "skylance" / "779-p1.p1"
    bios_cache = ROM_CACHE / "neogeo" / "sp-s2.sp1"
    if not (p1_cache.is_file() and bios_cache.is_file()):
        mem = _reconstruct_wasm_linear_mem(out_wasm.read_bytes())
        bios_exp = "aae26373b3e393782bd3aaf58c6de16df3f52b9142d28838be28692d1621d21d"
        p1_exp = "cca64350c7393d0e817e5af61c0b730df248cd052b7da00fcb9c1d6c829d1e0f"
        bios_raw = p1_raw = None
        for base_off in range(0x10000, min(len(mem) - 655360, 0x20000), 16):
            cand_b = cdr._swap16_bytes(mem[base_off : base_off + 131072])
            if hashlib.sha256(cand_b).hexdigest() == bios_exp:
                cand_p = cdr._swap16_bytes(mem[base_off + 131072 : base_off + 655360])
                if hashlib.sha256(cand_p).hexdigest() == p1_exp:
                    bios_raw, p1_raw = cand_b, cand_p
                    break
        assert bios_raw is not None and p1_raw is not None, "Could not locate verified Neo Geo ROMs in WASM linear memory"
        p1_cache.parent.mkdir(parents=True, exist_ok=True)
        bios_cache.parent.mkdir(parents=True, exist_ok=True)
        p1_cache.write_bytes(p1_raw)
        bios_cache.write_bytes(bios_raw)

    cand = out_wasm.with_suffix(".wasm.cand")
    orig_run = cdr.subprocess.run
    with tempfile.TemporaryDirectory(prefix="janus_ng_cmp_") as td:
        wd = Path(td)
        linked_p = wd / "neogeo_linked.wasm"
        patched_once = [False]

        def _patch_main(w: Path) -> None:
            mc = w / "neogeo_main.c"
            s = mc.read_text(encoding="utf-8")
            m_p1 = re.search(r"static const uint8_t g_prom\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", s)
            m_bs = re.search(r"static const uint8_t g_bios\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", s)
            assert m_p1 and m_bs, "Could not locate g_prom / g_bios"
            p1_len, bs_len = int(m_p1.group(1)), int(m_bs.group(1))
            p1_b = bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m_p1.group(2)))
            bs_b = bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m_bs.group(2)))
            p1_cmp = lzss_compress(p1_b)
            bs_cmp = lzss_compress(bs_b)
            print(f"  [LZSS neogeo] g_prom: {p1_len:,} -> {len(p1_cmp):,} B, g_bios: {bs_len:,} -> {len(bs_cmp):,} B", flush=True)
            repl = (
                LZSS_DECOMP_C
                + "\n"
                + _emit_c_byte_array("g_prom_lzss", p1_cmp) + "\n"
                + _emit_c_byte_array("g_bios_lzss", bs_cmp) + "\n"
                + f"static uint8_t g_prom[{p1_len}];\n"
                + f"static uint8_t g_bios[{bs_len}];\n"
                + "static int g_ng_roms_ready = 0;\n"
            )
            s = s[: m_p1.start()] + repl + s[m_bs.end() :]
            s = s.replace(
                "if (gfx_size != (int)NG_GFX_CAP) return -1;",
                "if (gfx_size != (int)NG_GFX_CAP) return -1;\n"
                "    if (!g_ng_roms_ready) {\n"
                "        janus_lzss_decompress(g_prom_lzss, sizeof(g_prom_lzss), g_prom, sizeof(g_prom));\n"
                "        janus_lzss_decompress(g_bios_lzss, sizeof(g_bios_lzss), g_bios, sizeof(g_bios));\n"
                "        g_ng_roms_ready = 1;\n"
                "    }",
                1,
            )
            mc.write_text(s, encoding="utf-8")

        orig_tpe = cdr.concurrent.futures.ThreadPoolExecutor
        cdr.concurrent.futures.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
        def patched_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-c" in cmd:
                    if not patched_once[0] and (wd / "neogeo_main.c").is_file():
                        _patch_main(wd)
                        patched_once[0] = True
                    nc = [("-Oz" if x == "-O2" else x) for x in cmd]
                    idx = nc.index("-Oz") + 1
                    nc[idx:idx] = ["-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                    return orig_run(nc, *args, **kwargs)
                if exe.startswith("clang") and "-nostdlib" in cmd:
                    nc = [("-Oz" if x == "-O2" else (str(linked_p) if str(x) == str(cand.resolve()) else x)) for x in cmd]
                    nc.insert(nc.index("-Wl,--strip-debug"), "-Wl,--gc-sections")
                    nc = [("-Wl,--strip-all" if x == "-Wl,--strip-debug" else x) for x in nc]
                    r = orig_run(nc, *args, **kwargs)
                    _run_safe_wasm_opt(linked_p, cand)
                    return r
            return orig_run(cmd, *args, **kwargs)

        cdr.subprocess.run = patched_run
        try:
            cdr.build_neogeo_skylance_wasm(ROM_CACHE, cand, work_dir=wd)
        finally:
            cdr.subprocess.run = orig_run
            cdr.concurrent.futures.ThreadPoolExecutor = orig_tpe

    got = _probe_neogeo_node(cand)
    assert got["imps"] == 0 and got["exps"] == base["exps"], "Export/import mismatch"
    assert got["rc"] == base["rc"] and got["fbSha"] == base["fbSha"], f"FB mismatch: {got} vs {base}"
    assert got["faults"] == 0 and got["harden"] == [-11, -12, -13, -14, -15]
    new_bytes = cand.stat().st_size
    if new_bytes < old_bytes:
        cand.replace(out_wasm)
        status = "replaced"
    else:
        cand.unlink(missing_ok=True)
        status = "kept"
    print(f"[COMMIT neogeo] {old_bytes/1e6:.3f} -> {new_bytes/1e6:.3f} MB (saved {(old_bytes-new_bytes)/1e6:.3f} MB, BIT-EXACT FB={got['fbSha'][:16]})", flush=True)
    return {"file": out_wasm.name, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status}


def compact_tobu(fname: str, rom_len: int, extra_kwargs: Dict[str, Any]) -> Dict[str, Any]:
    from janus_aot import console_and_directx_wasm_rescue as cdr
    out_wasm = WASM_DIR / fname
    old_bytes = out_wasm.stat().st_size
    base = _probe_tobu_node(out_wasm)

    ROM_CACHE.mkdir(parents=True, exist_ok=True)
    rom_cache = ROM_CACHE / (fname.replace(".wasm", ".gb"))
    if not rom_cache.is_file():
        rom_cache.write_bytes(_extract_gb_rom_from_wasm(out_wasm, rom_len))

    cand = out_wasm.with_suffix(".wasm.cand")
    orig_run = cdr.subprocess.run
    with tempfile.TemporaryDirectory(prefix=f"janus_tb_cmp_") as td:
        wd = Path(td)
        linked_p = wd / "tobu_linked.wasm"
        patched_once = [False]

        def _patch_tobu_main(w: Path) -> None:
            mc = w / "tobu_main.c"
            s = mc.read_text(encoding="utf-8")
            m_r = re.search(r"static const uint8_t g_rom\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", s)
            assert m_r, "Could not locate g_rom"
            rlen = int(m_r.group(1))
            rb = bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m_r.group(2)))
            rcmp = lzss_compress(rb)
            print(f"  [LZSS {fname}] g_rom: {rlen:,} -> {len(rcmp):,} B (saves {(rlen-len(rcmp))/1e6:.3f} MB)", flush=True)
            repl = (
                LZSS_DECOMP_C + "\n"
                + _emit_c_byte_array("g_rom_lzss", rcmp) + "\n"
                + f"static uint8_t g_rom[{rlen}];\n"
                + "static int g_rom_ready = 0;\n"
            )
            s = s[: m_r.start()] + repl + s[m_r.end() :]
            s = s.replace(
                '__attribute__((export_name("janus_wasm_tobu_start"))) int janus_wasm_tobu_start(int skip_intro) {',
                '__attribute__((export_name("janus_wasm_tobu_start"))) int janus_wasm_tobu_start(int skip_intro) {\n'
                '    if (!g_rom_ready) { janus_lzss_decompress(g_rom_lzss, sizeof(g_rom_lzss), g_rom, sizeof(g_rom)); g_rom_ready = 1; }',
                1,
            )
            mc.write_text(s, encoding="utf-8")

        orig_tpe = cdr.concurrent.futures.ThreadPoolExecutor
        cdr.concurrent.futures.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
        def patched_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-c" in cmd:
                    if not patched_once[0] and (wd / "tobu_main.c").is_file():
                        _patch_tobu_main(wd)
                        patched_once[0] = True
                    nc = [("-Oz" if x == "-O2" else x) for x in cmd]
                    idx = nc.index("-Oz") + 1
                    nc[idx:idx] = ["-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                    return orig_run(nc, *args, **kwargs)
                if exe.startswith("clang") and "-nostdlib" in cmd:
                    nc = [("-Oz" if x == "-O2" else (str(linked_p) if str(x) == str(cand.resolve()) else x)) for x in cmd]
                    nc.insert(nc.index("-Wl,--strip-debug"), "-Wl,--gc-sections")
                    nc = [("-Wl,--strip-all" if x == "-Wl,--strip-debug" else x) for x in nc]
                    r = orig_run(nc, *args, **kwargs)
                    _run_safe_wasm_opt(linked_p, cand)
                    return r
            return orig_run(cmd, *args, **kwargs)

        cdr.subprocess.run = patched_run
        try:
            cdr.build_tobu_gameboy_sm83_wasm(rom_cache, cand, work_dir=wd, **extra_kwargs)
        finally:
            cdr.subprocess.run = orig_run
            cdr.concurrent.futures.ThreadPoolExecutor = orig_tpe

    got = _probe_tobu_node(cand)
    assert got["imps"] == 0 and got["exps"] == base["exps"], "Export/import mismatch"
    assert got["rc"] == base["rc"] and got["fbSha"] == base["fbSha"], f"FB mismatch: {got} vs {base}"
    assert got["faults"] == 0 and got["harden"] == [-11, -12, -13, -14, -15]
    new_bytes = cand.stat().st_size
    if new_bytes < old_bytes:
        cand.replace(out_wasm)
        status = "replaced"
    else:
        cand.unlink(missing_ok=True)
        status = "kept"
    print(f"[COMMIT {fname}] {old_bytes/1e6:.3f} -> {new_bytes/1e6:.3f} MB (saved {(old_bytes-new_bytes)/1e6:.3f} MB, BIT-EXACT FB={got['fbSha'][:16]})", flush=True)
    return {"file": fname, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status}


def main() -> int:
    res = []
    res.append(compact_neogeo())
    res.append(compact_tobu(
        "sm83_tobudx.wasm", 262144,
        {"gbdk_dma": 0x3BE8, "fixed_call_banks": {0x021B: 10, 0x0221: 10}, "extra_roots": [(0, pc) for pc in (0x200, 0xB72, 0x3BA9, 0x3BBA, 0x3BF2)]},
    ))
    res.append(compact_tobu("sm83_tobu_tobu_girl.wasm", 262144, {}))
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
