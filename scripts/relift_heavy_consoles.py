#!/usr/bin/env python3
"""JANUS Sprint 86 (T030): Bit-Exact Compact Re-Lifter for Heavy Console WASMs
(PS2 R5900 Cubes, PowerPC Mac TinyGL, 3DO ARM60 small3dlib, GameCube GX, Original Xbox NV2A).

Applies Clang `-Oz -mbulk-memory -msign-ext -mnontrapping-fptoint`, freestanding LZSS
compression on large embedded guest ROM/ELF/XBE/LUT arrays, and safe `wasm-opt -Oz`
(STRICTLY ZERO Binaryen `--traps-never-happen` / `-tnh`), then verifies BIT-EXACT
320x180 RGBA framebuffer SHA-256 parity + export parity + 5/5 `--harden` traps against
the existing on-disk `.wasm` BEFORE replacing it.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.relift_top_upstream_wasms import (
    LZSS_DECOMP_C,
    _emit_c_byte_array,
    _find_tools,
    lzss_compress,
)

WASM_DIR = REPO_ROOT / "docs" / "assets" / "wasm"


def _run_safe_wasm_opt(in_wasm: Path, out_wasm: Path) -> bytes:
    _, wasm_opt, _ = _find_tools()
    opt_cmd = [
        wasm_opt, "-Oz",
        "--enable-bulk-memory", "--enable-sign-ext", "--enable-nontrapping-float-to-int",
        "--enable-mutable-globals", "--enable-simd", "--enable-tail-call",
        "--enable-reference-types", "--enable-multivalue",
        "--low-memory-unused", "--duplicate-function-elimination",
        "--merge-similar-functions",
        "--vacuum", "--dce",
        "--strip-debug", "--strip-producers",
    ]
    for fl in opt_cmd:
        assert fl not in ("-tnh", "--traps-never-happen"), f"Forbidden flag {fl}"
    opt_cmd.extend([str(in_wasm), "-o", str(out_wasm)])
    subprocess.run(opt_cmd, check=True)
    return out_wasm.read_bytes()


def _lzss_compress_embedded_image_arrays(full_c: str) -> str:
    """Find any large static const uint8_t <arr>[N] (>= 32 KB) copied by memcpy/loop and LZSS-compress it."""
    arr_re = re.compile(
        r"static\s+const\s+uint8_t\s+([A-Za-z0-9_]+)\[(\d+)\]\s*=\s*\{([0-9a-fA-Fx,\s]+)\};"
    )
    need_lzss_fn = False
    offset_shift = 0
    out_c = full_c

    matches = list(arr_re.finditer(full_c))
    for m in matches:
        arr_name = m.group(1)
        arr_len = int(m.group(2))
        if arr_len < 32768:
            continue
        # Only compress arrays whose sole runtime usage is a copy into a RAM buffer!
        # Check for `memcpy(dst, arr_name, ...)` or byte loop `dst[i] = arr_name[i]`
        uses = [u.start() for u in re.finditer(rf"\b{re.escape(arr_name)}\b", out_c)]
        if len(uses) > 4:
            continue
        # Match memcpy(dst, arr_name, len_expr);
        cp_re = re.compile(
            rf"memcpy\(\s*([^,]+?)\s*,\s*{re.escape(arr_name)}\s*,\s*([^;]+?)\s*\)\s*;"
        )
        lp_re = re.compile(
            rf"for\s*\(\s*(?:uint32_t|size_t|int)\s+([A-Za-z0-9_]+)\s*=\s*0u?\s*;\s*\1\s*<\s*([^;]+?)\s*;\s*(?:\+\+\1|\1\+\+)\s*\)\s*([A-Za-z0-9_\[\]\+\-\s]+?)\s*=\s*{re.escape(arr_name)}\[\1\]\s*;"
        )
        has_cp = bool(cp_re.search(out_c))
        has_lp = bool(lp_re.search(out_c))
        if not (has_cp or has_lp):
            continue
        raw_bytes = bytes(int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(3)))
        if len(raw_bytes) != arr_len:
            continue
        comp = lzss_compress(raw_bytes)
        if len(comp) + 512 >= len(raw_bytes):
            continue
        print(f"    [LZSS] {arr_name}: {len(raw_bytes):,} -> {len(comp):,} B (saves {(len(raw_bytes)-len(comp))/1048576:.2f} MB)", flush=True)
        lzss_arr_c = _emit_c_byte_array(f"{arr_name}_lzss", comp)
        # Replace definition
        def_re = re.compile(
            rf"static\s+const\s+uint8_t\s+{re.escape(arr_name)}\[{arr_len}\]\s*=\s*\{{[0-9a-fA-Fx,\s]+\}};"
        )
        out_c, n_def = def_re.subn(lzss_arr_c, out_c, count=1)
        assert n_def == 1
        # Replace sizeof(arr_name) with arr_len
        out_c = re.sub(rf"sizeof\(\s*{re.escape(arr_name)}\s*\)", f"{arr_len}u", out_c)
        # Replace memcpy or loop
        if has_cp:
            out_c = cp_re.sub(
                rf"janus_lzss_decompress({arr_name}_lzss, sizeof({arr_name}_lzss), (uint8_t *)(\1), (size_t)(\2));",
                out_c,
            )
        if has_lp:
            # Handle `g_ram[base + i] = arr[i];` or `g_ram[i] = arr[i];`
            def _repl_lp(lm: re.Match[str]) -> str:
                ivar, lim, lhs = lm.group(1), lm.group(2), lm.group(3).strip()
                # Convert `buf[i]` -> `buf`, `buf[off + i]` -> `(buf) + (off)`
                m_idx = re.match(rf"^([A-Za-z0-9_]+)\[(.*)\]$", lhs)
                if not m_idx:
                    return lm.group(0)
                buf_nm, idx_expr = m_idx.group(1), m_idx.group(2).strip()
                if idx_expr == ivar:
                    dst_ptr = buf_nm
                elif idx_expr.endswith(f"+ {ivar}") or idx_expr.endswith(f"+{ivar}"):
                    base_e = idx_expr[: idx_expr.rfind("+")].strip()
                    dst_ptr = f"({buf_nm} + ({base_e}))"
                else:
                    return lm.group(0)
                return f"janus_lzss_decompress({arr_name}_lzss, sizeof({arr_name}_lzss), (uint8_t *)({dst_ptr}), (size_t)({lim}));"
            out_c = lp_re.sub(_repl_lp, out_c)
        # Strip any `(void)arr_name;` silence statements
        out_c = out_c.replace(f"(void){arr_name};", "")
        need_lzss_fn = True

    if need_lzss_fn:
        # Insert LZSS_DECOMP_C right after stdint/stddef prologue (before first static const)
        ins_pos = out_c.find("static ")
        if ins_pos < 0:
            ins_pos = 0
        out_c = out_c[:ins_pos] + "\n" + LZSS_DECOMP_C + "\n" + out_c[ins_pos:]
    return out_c


def _probe_console_wasm_node(wasm_path: Path) -> Dict[str, Any]:
    _, _, node = _find_tools()
    js = r"""
const fs = require("fs"), crypto = require("crypto");
(async () => {
  const buf = fs.readFileSync(process.argv[1]);
  const m = await WebAssembly.compile(buf);
  const imps = WebAssembly.Module.imports(m);
  const exps = WebAssembly.Module.exports(m).map(e => e.name).sort();
  const { exports: ex } = await WebAssembly.instantiate(m, {});
  const initRc = ex.janus_wasm_init() | 0;
  const t0 = performance.now();
  for (let i = 0; i < 5; i++) ex.janus_wasm_step_frame(0);
  const dt = performance.now() - t0;
  const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
  const fb = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
  const fbSha = crypto.createHash("sha256").update(fb).digest("hex");
  const faults = ex.janus_wasm_get_fault_count ? (ex.janus_wasm_get_fault_count() >>> 0) : 0;
  const traps = ex.janus_wasm_get_trap_count ? (ex.janus_wasm_get_trap_count() >>> 0) : 0;
  let harden = null;
  if (ex.janus_wasm_inject_fault) {
    harden = [1, 2, 3, 4, 5].map(i => ex.janus_wasm_inject_fault(i) | 0);
  }
  console.log(JSON.stringify({
    imports: imps.length,
    exports: exps,
    initRc,
    ms5: Number(dt.toFixed(2)),
    w, h, fbSha, faults, traps, harden
  }));
})();
"""
    p = subprocess.run([node, "-e", js, "--", str(wasm_path)], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(f"Node probe failed for {wasm_path.name}:\n{p.stdout}\n{p.stderr}")
    return json.loads(p.stdout.strip())


def _compact_compile_wasm_sized(
    out_wasm: str | Path,
    pfx: str,
    full_c: str,
    initial_mem: int,
    max_mem: int,
    work_dir: Optional[str | Path] = None,
) -> Tuple[int, str]:
    from janus_aot.pass64_real_software_wave2 import _find_clang, _find_wasm_ld, _wasm_multi3_c

    clang = _find_clang(False)
    wasm_ld = _find_wasm_ld()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix=f"janus_cmp_con_{pfx}_"))
    td.mkdir(parents=True, exist_ok=True)
    c_p = td / f"{pfx}_wasm.c"
    o_p = td / f"{pfx}_wasm.o"
    linked_p = td / f"{pfx}_linked.wasm"
    limits_hdr = (
        "#ifndef INT32_MIN\n"
        "#define INT32_MIN (-2147483647 - 1)\n"
        "#define INT32_MAX 2147483647\n"
        "#define UINT32_MAX 0xFFFFFFFFu\n"
        "#define INT64_MIN (-9223372036854775807LL - 1)\n"
        "#define INT64_MAX 9223372036854775807LL\n"
        "#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL\n"
        "#endif\n"
    )
    comp_c = _lzss_compress_embedded_image_arrays(full_c)
    c_p.write_text(limits_hdr + comp_c + _wasm_multi3_c(), encoding="utf-8")
    out_wasm = Path(out_wasm)
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding",
            "-fno-builtin", "-fno-stack-protector",
            "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
            "-ffunction-sections", "-fdata-sections", "-w",
            "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    subprocess.run(
        [
            wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections",
            f"--initial-memory={initial_mem}", f"--max-memory={max_mem}",
            str(o_p), "-o", str(linked_p),
        ],
        check=True,
    )
    raw = _run_safe_wasm_opt(linked_p, out_wasm)
    return len(raw), hashlib.sha256(raw).hexdigest()


def _build_ps2_compact(out_cand: Path) -> None:
    """Build compact PS2 R5900 Cubes WASM with -Oz, LZSS image+LUT, and safe wasm-opt -Oz."""
    from janus_aot import pass69_consoles_upgrades as p69
    from concurrent.futures import ThreadPoolExecutor

    with tempfile.TemporaryDirectory(prefix="janus_cmp_ps2_") as td:
        wd = Path(td)
        # First let build_ps2_cubes_showcase_wasm generate all shard C files into wd!
        # We intercept subprocess.run only for clang/wasm-ld to substitute -Oz + LZSS ps2_img.c + wasm-opt!
        orig_run = p69.subprocess.run
        ps2_linked = wd / "ps2_linked.wasm"

        def patched_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-O2" in cmd:
                    # Check if ps2_img.c and ps2_main.c are ready; patch once right before compiling ps2_img.c
                    if str(wd / "ps2_img.c") in [str(x) for x in cmd]:
                        _patch_ps2_lzss(wd)
                    new_cmd = [
                        ("-Oz" if x == "-O2" else x) for x in cmd
                    ]
                    if "-msign-ext" not in new_cmd:
                        idx = new_cmd.index("-Oz") + 1
                        new_cmd[idx:idx] = ["-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                    return orig_run(new_cmd, *args, **kwargs)
                if exe.startswith("wasm-ld"):
                    new_cmd = [str(ps2_linked) if str(x) == str(out_cand) else x for x in cmd]
                    return orig_run(new_cmd, *args, **kwargs)
            return orig_run(cmd, *args, **kwargs)

        def _patch_ps2_lzss(w: Path) -> None:
            img_p = w / "ps2_img.c"
            main_p = w / "ps2_main.c"
            img_s = img_p.read_text(encoding="utf-8")
            main_s = main_p.read_text(encoding="utf-8")
            m_seg = re.search(r"const uint8_t g_ps2_seg_bytes\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", img_s)
            m_lut = re.search(r"const uint16_t g_ps2_lut\[(\d+)\]\s*=\s*\{([\s\S]*?)\};", img_s)
            assert m_seg and m_lut
            seg_len = int(m_seg.group(1))
            lut_len = int(m_lut.group(1))
            seg_raw = bytes(int(x) for x in re.findall(r"\d+", m_seg.group(2)))
            lut_vals = [int(x) for x in re.findall(r"\d+", m_lut.group(2))]
            lut_raw = b"".join(v.to_bytes(2, "little") for v in lut_vals)
            seg_cmp = lzss_compress(seg_raw)
            lut_cmp = lzss_compress(lut_raw)
            print(f"    [LZSS ps2] seg: {len(seg_raw):,} -> {len(seg_cmp):,} B, lut: {len(lut_raw):,} -> {len(lut_cmp):,} B", flush=True)
            new_img = (
                '#include "ps2_common.h"\n'
                + re.search(r"const uint32_t g_ps2_seg_va = .*?;", img_s).group(0) + "\n"
                + re.search(r"const uint32_t g_ps2_seg_filesz = .*?;", img_s).group(0) + "\n"
                + re.search(r"const uint32_t g_ps2_seg_memsz = .*?;", img_s).group(0) + "\n"
                + f"const uint32_t g_ps2_seg_lzss_len = {len(seg_cmp)}u;\n"
                + f"const uint32_t g_ps2_lut_lzss_len = {len(lut_cmp)}u;\n"
                + _emit_c_byte_array("g_ps2_seg_lzss", seg_cmp).replace("static ", "") + "\n"
                + _emit_c_byte_array("g_ps2_lut_lzss", lut_cmp).replace("static ", "") + "\n"
                + f"uint16_t g_ps2_lut[{lut_len}];\n"
            )
            img_p.write_text(new_img, encoding="utf-8")
            main_s = main_s.replace(
                "extern const uint8_t  g_ps2_seg_bytes[];",
                "extern const uint32_t g_ps2_seg_lzss_len;\n"
                "extern const uint32_t g_ps2_lut_lzss_len;\n"
                "extern const uint8_t  g_ps2_seg_lzss[];\n"
                "extern const uint8_t  g_ps2_lut_lzss[];\n"
                + LZSS_DECOMP_C,
            )
            main_s = main_s.replace(
                f"extern const uint16_t g_ps2_lut[{lut_len}];",
                f"extern uint16_t g_ps2_lut[{lut_len}];\nstatic uint8_t g_ps2_seg_tmp[{seg_len}];",
            )
            main_s = main_s.replace(
                "for (uint32_t i = 0u; i < g_ps2_seg_filesz; i++) g_ee_ram[ee_mask(g_ps2_seg_va + i)] = g_ps2_seg_bytes[i];",
                f"janus_lzss_decompress(g_ps2_lut_lzss, g_ps2_lut_lzss_len, (uint8_t *)g_ps2_lut, {len(lut_raw)}u);\n"
                f"    janus_lzss_decompress(g_ps2_seg_lzss, g_ps2_seg_lzss_len, g_ps2_seg_tmp, g_ps2_seg_filesz);\n"
                f"    for (uint32_t i = 0u; i < g_ps2_seg_filesz; i++) g_ee_ram[ee_mask(g_ps2_seg_va + i)] = g_ps2_seg_tmp[i];",
            )
            main_p.write_text(main_s, encoding="utf-8")

        p69.subprocess.run = patched_run
        try:
            # Force sequential execution of _cc? No, ps2_main.c might compile in parallel with ps2_img.c,
            # so patch ps2_img.c/ps2_main.c deterministically by capping ThreadPoolExecutor to 1 worker!
            orig_tpe = p69.ThreadPoolExecutor
            p69.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
            try:
                # Let's wrap patched_run so _patch_ps2_lzss runs ONCE on the first clang invocation AFTER ps2_main.c is written
                patched_once = [False]
                def patched_run_seq(cmd, *args, **kwargs):
                    if isinstance(cmd, list) and cmd:
                        exe = Path(str(cmd[0])).name
                        if exe.startswith("clang") and "-O2" in cmd:
                            if not patched_once[0] and (wd / "ps2_img.c").is_file() and (wd / "ps2_main.c").is_file():
                                _patch_ps2_lzss(wd)
                                patched_once[0] = True
                            new_cmd = [("-Oz" if x == "-O2" else x) for x in cmd]
                            if "-msign-ext" not in new_cmd:
                                idx = new_cmd.index("-Oz") + 1
                                new_cmd[idx:idx] = ["-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                            return orig_run(new_cmd, *args, **kwargs)
                        if exe.startswith("wasm-ld"):
                            new_cmd = [str(ps2_linked) if str(x) == str(out_cand) else x for x in cmd]
                            r = orig_run(new_cmd, *args, **kwargs)
                            _run_safe_wasm_opt(ps2_linked, out_cand)
                            return r
                    return orig_run(cmd, *args, **kwargs)
                p69.subprocess.run = patched_run_seq
                p69.build_ps2_cubes_showcase_wasm(out_cand, work_dir=wd)
            finally:
                p69.ThreadPoolExecutor = orig_tpe
        finally:
            p69.subprocess.run = orig_run


def run_consoles(targets: List[str]) -> List[Dict[str, Any]]:
    from janus_aot import pass68_consoles_upgrades as p68
    from janus_aot import pass71_consoles_games as p71

    BUILDERS = {
        "ps2": ("mips_ps2_cubes_3d.wasm", _build_ps2_compact),
        "xbox_nv2a": ("x86_xbox_nv2a_3d.wasm", lambda out: p68.build_xbox_duke_nv2a_wasm(out)),
        "ppcmac": ("ppc_mac_6100_g3_g4_g5.wasm", lambda out: p68.build_ppcmac_tinygl_openfw_wasm(out)),
        "3do": ("arm32_3do_madam_cel_3d.wasm", lambda out: p68.build_3do_small3dlib_arm60_wasm(out)),
        "gamecube": ("ppc32_gamecube_wii_gx_3d.wasm", lambda out: p68.build_gamecube_crater_rover_wasm(out)),
        "dreamcast": ("sh4_dreamcast_pvr2_3d.wasm", lambda out: p68.build_dreamcast_chroma_circuit_wasm(out)),
        "pippin": ("ppc32_apple_pippin_qd3d.wasm", lambda out: p68.build_apple_pippin_small3dlib_wasm(out)),
        "pce": ("huc6280_pce_vdc_psg.wasm", lambda out: p68.build_pce_huc6280_real_rom_wasm(out)),
        "jaguar": ("m68k_jaguar_tom_jerry_3d.wasm", lambda out: p68.build_jaguar_jagball_wasm(out)),
        "superfx": ("snes_superfx_gsu2_3d.wasm", lambda out: p68.build_snes_superfx_navier_stokes_wasm(out)),
        "switch1": ("arm64_switch_tegra_maxwell_3d.wasm", lambda out: p71.build_p71_switch1_tinygl_wasm(out)),
        "n64": ("mips_n64_r4300i_rdp_3d.wasm", lambda out: p71.build_p71_n64_tinygl_wasm(out)),
        "switch2": ("arm64_switch2_ampere_3d.wasm", lambda out: p71.build_p71_switch2_drako3d_wasm(out)),
    }

    orig_compile68 = p68._compile_wasm_sized
    orig_compile71 = p71._compile_wasm_sized
    p68._compile_wasm_sized = _compact_compile_wasm_sized
    p71._compile_wasm_sized = _compact_compile_wasm_sized
    results: List[Dict[str, Any]] = []
    try:
        for name in targets:
            t0 = time.perf_counter()
            fname, fn = BUILDERS[name]
            out_wasm = WASM_DIR / fname
            cand = out_wasm.with_suffix(".wasm.cand")
            old_bytes = out_wasm.stat().st_size
            base = _probe_console_wasm_node(out_wasm)
            try:
                print(f"[{name}] Building compact {fname} (current {old_bytes/1048576:.2f} MB, fbSha={base['fbSha'][:16]})...", flush=True)
                fn(cand)
                new_bytes = cand.stat().st_size
                got = _probe_console_wasm_node(cand)
                assert got["imports"] == 0, f"Non-zero imports: {got['imports']}"
                assert got["exports"] == base["exports"], f"Export mismatch: {set(got['exports']) ^ set(base['exports'])}"
                assert got["initRc"] == base["initRc"], f"initRc mismatch: {got['initRc']} != {base['initRc']}"
                assert got["fbSha"] == base["fbSha"], f"FB SHA-256 mismatch: {got['fbSha'][:16]} != {base['fbSha'][:16]}"
                assert got["faults"] == 0 and got["traps"] == 0, f"Faults/traps: {got['faults']}/{got['traps']}"
                if base["harden"] is not None:
                    assert got["harden"] == base["harden"], f"Harden mismatch: {got['harden']} != {base['harden']}"
                saved_mb = round((old_bytes - new_bytes) / 1048576, 2)
                gz_kb = round(len(gzip.compress(cand.read_bytes(), compresslevel=6)) / 1024, 1)
                sha = hashlib.sha256(cand.read_bytes()).hexdigest()
                if new_bytes < old_bytes:
                    cand.replace(out_wasm)
                    status = "replaced"
                    print(
                        f"  [COMMIT] {fname}: {old_bytes/1048576:.2f} -> {new_bytes/1048576:.2f} MB "
                        f"(saved {saved_mb:.2f} MB, {gz_kb} KB gz, 5fr={got['ms5']}ms vs {base['ms5']}ms, BIT-EXACT FB SHA={got['fbSha'][:16]}) in {time.perf_counter()-t0:.1f}s",
                        flush=True,
                    )
                else:
                    cand.unlink(missing_ok=True)
                    status = "kept_smaller_existing"
                    print(f"  [KEEP] {fname}: existing {old_bytes/1048576:.2f} <= new {new_bytes/1048576:.2f} MB", flush=True)
                results.append({
                    "tag": name, "file": fname, "old_bytes": old_bytes, "new_bytes": new_bytes,
                    "saved_mb": saved_mb, "gzip_kb": gz_kb, "sha256": sha, "ms5": got["ms5"],
                    "fb_exact": True, "status": status,
                })
            except Exception as exc:
                cand.unlink(missing_ok=True)
                print(f"  [ERROR] {name}: {exc}", flush=True)
                results.append({"tag": name, "file": fname, "status": "error", "error": str(exc)})
    finally:
        p68._compile_wasm_sized = orig_compile68
        p71._compile_wasm_sized = orig_compile71
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", nargs="*", default=["ps2", "xbox_nv2a", "ppcmac", "3do", "gamecube"])
    args = ap.parse_args()
    res = run_consoles(args.targets)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
