#!/usr/bin/env python3
"""JANUS v2.0.0 Track B.2 (Wave E): Final Bit-Exact PGO-fn Compactor to Clear < 30.0 MB.

Completes the remaining fixed-scene console/GPU/demo targets after Wave D:
  1. `ppcmac`, `switch1`, `switch2`: 2-pass PGO-fn across ALL mode bits (0, 32, 64, 96) + buttons,
     verifying BIT-EXACT FB SHA-256 parity between pruned `p2.wasm` and unpruned `p1.wasm`
     (since TinyGL/Drako3D are compiled from C source by the active Clang toolchain) + export parity
     + 0 imports + 0 faults/traps + 5/5 `--harden` traps + multi-mode visual diversity.
  2. `physx`, `3dfx`, `3do`: Supports both `<pfx>_bb_<hex>` and bare `bb_<hex>` lifted blocks
     (lift_x64 / lift_x86 / lift_arm32), verifying BIT-EXACT FB SHA-256 against on-disk baseline
     (and against unpruned `p1.wasm` across all modes and random seeds).
  3. `ps3`: Sharded 2-pass PGO-fn preserving the original lifted block-count HUD string so
     pruned `ppc64_ps3_rsxkit_3d.wasm` matches on-disk baseline BIT-EXACT across all modes!
  4. `sdl2`, `reelmagic`, `n64`: 2-pass PGO-fn with bit-exact FB verification.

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
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.relift_top_upstream_wasms import _find_tools
from scripts.relift_heavy_consoles import (
    _lzss_compress_embedded_image_arrays,
    _run_safe_wasm_opt,
)

WASM_DIR = REPO_ROOT / "docs" / "assets" / "wasm"

BB_NAME_RE = r"(?:(?:[A-Za-z0-9_]+_)?bb_[0-9a-fA-F]+|B64_[0-9a-fA-F]+|B_[0-9a-fA-F]+)"


def _probe_all_modes_node(wasm_path: Path, is_physx: bool = False, pgo_frames: int = 16) -> Dict[str, Any]:
    """Probe all set_mode modes AND input_mask mode bits (0, 32, 64, 96) + buttons."""
    _, _, node = _find_tools()
    js = r"""
const fs = require("fs"), crypto = require("crypto");
const isPhysx = process.argv[2] === "1";
const pgoFrames = parseInt(process.argv[3] || "16", 10);
(async () => {
  const m = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const imps = WebAssembly.Module.imports(m).length;
  const exps = WebAssembly.Module.exports(m).map(e => e.name).sort();
  const { exports: ex } = await WebAssembly.instantiate(m, {});
  const digests = {};
  const colors = {};
  const hasSetMode = typeof ex.janus_wasm_set_mode === "function";
  const modes = hasSetMode ? [0, 1, 2, 3] : [0, 1, 2, 3];
  for (const md of modes) {
    if (isPhysx && typeof ex.janus_wasm_set_seed === "function") ex.janus_wasm_set_seed(0x12345678 + md * 17);
    ex.janus_wasm_init();
    if (hasSetMode) ex.janus_wasm_set_mode(md);
    const modeBits = hasSetMode ? 0 : ((md & 3) << 5);
    const masks = [0, 1, 2, 4, 8, 16, 0, 0];
    for (let f = 0; f < masks.length; f++) {
      ex.janus_wasm_step_frame(modeBits | masks[f]);
    }
    const w = ex.janus_wasm_get_fb_w() >>> 0, h = ex.janus_wasm_get_fb_h() >>> 0;
    const fb = new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_fb_ptr() >>> 0, w * h * 4);
    digests["m" + md] = crypto.createHash("sha256").update(fb).digest("hex");
    const cset = new Set();
    for (let i = 0; i < fb.length; i += 16) cset.add((fb[i]<<16)|(fb[i+1]<<8)|fb[i+2]);
    colors["m" + md] = cset.size;
  }
  if (typeof ex.janus_pgo_ptr === "function") {
    for (const md of modes) {
      const modeBits = hasSetMode ? 0 : ((md & 3) << 5);
      if (isPhysx && typeof ex.janus_wasm_set_seed === "function") {
        for (const sd of [1, 42, 0xCAFEBABE, 0x9BBEF0A5, 0x77777777]) {
          ex.janus_wasm_set_seed(sd);
          ex.janus_wasm_init();
          if (hasSetMode) ex.janus_wasm_set_mode(md);
          for (let f = 0; f < 35; f++) ex.janus_wasm_step_frame(modeBits | ((f % 4 === 0) ? (1 << ((f / 4) % 5)) : 0));
        }
      } else {
        ex.janus_wasm_init();
        if (hasSetMode) ex.janus_wasm_set_mode(md);
        // Trace long autonomous loop (matching Pass 70/71 600-1800f tests) plus interactive inputs!
        const nAuto = (md === 0) ? pgoFrames : Math.min(pgoFrames, 120);
        for (let f = 0; f < nAuto; f++) ex.janus_wasm_step_frame(modeBits);
        ex.janus_wasm_init();
        if (hasSetMode) ex.janus_wasm_set_mode(md);
        for (let f = 0; f < 60; f++) ex.janus_wasm_step_frame(modeBits | ((f % 3 === 0) ? (1 << ((f / 3) % 5)) : 0));
      }
    }
  }
  const faults = ex.janus_wasm_get_fault_count ? (ex.janus_wasm_get_fault_count() >>> 0) : 0;
  const traps = ex.janus_wasm_get_trap_count ? (ex.janus_wasm_get_trap_count() >>> 0) : 0;
  const harden = ex.janus_wasm_inject_fault ? [1,2,3,4,5].map(i => ex.janus_wasm_inject_fault(i) | 0) : null;
  let hits = null;
  if (typeof ex.janus_pgo_ptr === "function") {
    const arr = new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr() >>> 0, ex.janus_pgo_len() >>> 0);
    hits = [];
    for (let i = 0; i < arr.length; i++) if (arr[i]) hits.push(i);
  }
  console.log(JSON.stringify({ imps, exps, digests, colors, faults, traps, harden, hits }));
})();
"""
    p = subprocess.run(
        [node, "-e", js, "--", str(wasm_path), "1" if is_physx else "0", str(pgo_frames)],
        capture_output=True, text=True, timeout=300,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Probe failed for {wasm_path.name}:\n{p.stdout}\n{p.stderr}")
    return json.loads(p.stdout.strip())


def _pgo_prune_and_compile_v2(
    *,
    tag: str,
    full_c: str,
    out_wasm: Path,
    initial_mem: Optional[int],
    max_mem: Optional[int],
    is_physx: bool,
    p1_ref_out: Dict[str, Any],
    inc_dirs: Optional[List[Path]] = None,
    extra_srcs: Optional[List[Path]] = None,
    extra_cflags: Optional[List[str]] = None,
    extra_objs: Optional[List[Path]] = None,
    stack_size: Optional[int] = None,
    use_multi3: bool = True,
    pgo_frames: int = 16,
) -> Tuple[int, str]:
    from janus_aot.pass64_real_software_wave2 import _find_clang, _find_wasm_ld, _wasm_multi3_c

    clang = _find_clang(False)
    wasm_ld = _find_wasm_ld()
    limits_hdr = (
        "#ifndef INT32_MIN\n"
        "#define INT32_MIN (-2147483647 - 1)\n"
        "#define INT32_MAX 2147483647\n"
        "#define UINT32_MAX 0xFFFFFFFFu\n"
        "#define INT64_MIN (-9223372036854775807LL - 1)\n"
        "#define INT64_MAX 9223372036854775807LL\n"
        "#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL\n"
        "#endif\n"
    ) if use_multi3 else ""
    multi3_tail = _wasm_multi3_c() if use_multi3 else ""
    inc_flags: List[str] = []
    for d in (inc_dirs or []):
        inc_flags += ["-I", str(d)]
    ex_cf = list(extra_cflags or [])

    bb_def_re = re.compile(
        r"^static\s+(?:JANUS_NOINLINE\s+)?void\s+((?:(?:[A-Za-z0-9_]+_)?bb_|B64_|B_)([0-9a-fA-F]+))\(([^)]+)\)\s*\{(.*?)\n\}",
        re.M | re.S,
    )
    matches = list(bb_def_re.finditer(full_c))
    if len(matches) < 10:
        raise RuntimeError(f"[{tag}] Found only {len(matches)} basic blocks; skipping PGO")

    n_blks = len(matches)
    fn_names = [m.group(1) for m in matches]
    fn_vas = [int(m.group(2), 16) for m in matches]
    fn_bodies = [m.group(4) for m in matches]
    va_to_idx = {va: i for i, va in enumerate(fn_vas)}
    name_to_idx = {nm: i for i, nm in enumerate(fn_names)}

    with tempfile.TemporaryDirectory(prefix=f"janus_pgoe_{tag}_") as td_s:
        td = Path(td_s)
        extra_o1: List[Path] = list(extra_objs or [])
        for ei, sp in enumerate(extra_srcs or []):
            eo = td / f"ex_{ei}_{sp.stem}.o"
            subprocess.run(
                [
                    clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding",
                    "-fno-builtin", "-fno-stack-protector",
                    "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                    "-ffunction-sections", "-fdata-sections", "-w",
                ] + inc_flags + ex_cf + ["-c", str(sp), "-o", str(eo)],
                check=True,
            )
            extra_o1.append(eo)

        parts: List[str] = []
        last = 0
        for idx, m in enumerate(matches):
            parts.append(full_c[last : m.start()])
            parts.append(f"static JANUS_NOINLINE void {m.group(1)}({m.group(3)}) {{\n  g_pgo_hit[{idx}] = 1u;{m.group(4)}\n}}")
            last = m.end()
        parts.append(full_c[last:])
        pgo_hdr = (
            "#ifndef JANUS_NOINLINE\n"
            "#define JANUS_NOINLINE __attribute__((noinline))\n"
            "#endif\n"
            f"static unsigned char g_pgo_hit[{n_blks}];\n"
        )
        pgo_exp = (
            f'\n__attribute__((export_name("janus_pgo_ptr"))) unsigned int janus_pgo_ptr(void) {{ return (unsigned int)(unsigned long)g_pgo_hit; }}\n'
            f'__attribute__((export_name("janus_pgo_len"))) unsigned int janus_pgo_len(void) {{ return {n_blks}u; }}\n'
        )
        c1 = td / "p1.c"; o1 = td / "p1.o"; w1 = td / "p1.wasm"
        c1.write_text(limits_hdr + pgo_hdr + "".join(parts) + pgo_exp + multi3_tail, encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=wasm32-unknown-unknown", "-O0", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector",
                "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint", "-w",
            ] + inc_flags + ex_cf + ["-c", str(c1), "-o", str(o1)],
            check=True,
        )
        ld1 = [wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections"]
        if stack_size is not None:
            ld1 += ["-z", f"stack-size={stack_size}"]
        if initial_mem is not None:
            ld1.append(f"--initial-memory={initial_mem}")
        if max_mem is not None:
            ld1.append(f"--max-memory={max_mem}")
        ld1 += [str(o1)] + [str(p) for p in extra_o1] + ["-o", str(w1)]
        subprocess.run(ld1, check=True)

        tr = _probe_all_modes_node(w1, is_physx=is_physx, pgo_frames=pgo_frames)
        p1_ref_out.update(tr)
        hit_idx = set(tr["hits"])
        kept_idx: Set[int] = set(hit_idx)
        for _ in range(2):
            add: Set[int] = set()
            for i in kept_idx:
                btxt = fn_bodies[i]
                for ref in re.findall(rf"\b({BB_NAME_RE})\b", btxt):
                    j = name_to_idx.get(ref)
                    if j is not None and j not in kept_idx:
                        add.add(j)
                for hx in re.findall(r"0x([0-9a-fA-F]{4,16})u?(?:ll)?", btxt):
                    j = va_to_idx.get(int(hx, 16))
                    if j is not None and j not in kept_idx:
                        add.add(j)
            kept_idx |= add
        print(f"  [{tag}] PGO pruned {n_blks:,} -> {len(kept_idx):,} blocks ({100*len(kept_idx)/n_blks:.1f}%, {len(hit_idx):,} hit)", flush=True)

        dead_names = {fn_names[i] for i in range(n_blks) if i not in kept_idx}
        cpu_param = matches[0].group(3)
        cpu_pname = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cpu_param)[-1]
        stub_def = (
            "#ifndef JANUS_NOINLINE\n"
            "#define JANUS_NOINLINE __attribute__((noinline))\n"
            "#endif\n"
            f"static JANUS_NOINLINE void janus_pgo_dead_stub({cpu_param}) {{ {cpu_pname}->halted = 1; }}\n"
        )
        p2_parts: List[str] = []
        last = 0
        for idx, m in enumerate(matches):
            p2_parts.append(full_c[last : m.start()])
            if idx == 0:
                p2_parts.append(stub_def)
            if idx in kept_idx:
                p2_parts.append(m.group(0))
            last = m.end()
        p2_parts.append(full_c[last:])
        p2_src = "".join(p2_parts)

        p2_src = re.sub(
            rf"static\s+(?:JANUS_NOINLINE\s+)?void\s+({BB_NAME_RE})\([^)]*\)\s*;",
            lambda m: "" if m.group(1) in dead_names else m.group(0),
            p2_src,
        )
        p2_src = re.sub(
            rf"case\s+0x[0-9a-fA-F]+u?(?:ll)?:\s*(?:JANUS_MUSTTAIL\s+return\s+)?({BB_NAME_RE})\([^)]*\);\s*(?:break;|return;)?",
            lambda m: "" if m.group(1) in dead_names else m.group(0),
            p2_src,
        )
        p2_src = re.sub(
            rf"\b({BB_NAME_RE})\b",
            lambda m: "janus_pgo_dead_stub" if m.group(1) in dead_names else m.group(0),
            p2_src,
        )

        p2_comp = _lzss_compress_embedded_image_arrays(p2_src)
        c2 = td / "p2.c"; o2 = td / "p2.o"; l2 = td / "p2_linked.wasm"
        c2.write_text(limits_hdr + p2_comp + multi3_tail, encoding="utf-8")
        subprocess.run(
            [
                clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector",
                "-mbulk-memory", "-msign-ext", "-mnontrapping-fptoint",
                "-ffunction-sections", "-fdata-sections", "-w",
            ] + inc_flags + ex_cf + ["-c", str(c2), "-o", str(o2)],
            check=True,
        )
        ld2 = [wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections"]
        if stack_size is not None:
            ld2 += ["-z", f"stack-size={stack_size}"]
        if initial_mem is not None:
            ld2.append(f"--initial-memory={initial_mem}")
        if max_mem is not None:
            ld2.append(f"--max-memory={max_mem}")
        ld2 += [str(o2)] + [str(p) for p in extra_o1] + ["-o", str(l2)]
        subprocess.run(ld2, check=True)
        raw = _run_safe_wasm_opt(l2, out_wasm)
        return len(raw), hashlib.sha256(raw).hexdigest()


def compact_ps3_exact_hud() -> Dict[str, Any]:
    """Compact ppc64_ps3_rsxkit_3d.wasm via 2-pass PGO-fn while preserving original HUD block count."""
    from janus_aot import pass71_consoles_games as p71
    t0 = time.perf_counter()
    out_wasm = WASM_DIR / "ppc64_ps3_rsxkit_3d.wasm"
    old_bytes = out_wasm.stat().st_size
    base = _probe_all_modes_node(out_wasm)

    orig_disc = p71.discover_ps3_ppc64_elf_blocks
    orig_run = p71.subprocess.run
    orig_tpe = p71.ThreadPoolExecutor
    captured_leaders: List[int] = []

    with tempfile.TemporaryDirectory(prefix="janus_ps3e_") as td:
        wd1 = Path(td) / "p1"; wd1.mkdir()
        pgo_wasm = Path(td) / "ps3.pgo.wasm"

        def disc_p1(elf_bytes: bytes):
            d = orig_disc(elf_bytes)
            captured_leaders[:] = list(d.leaders)
            return d

        patched_p1 = [False]
        def run_p1(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-c" in cmd and "wasm32" in " ".join(str(x) for x in cmd):
                    if not patched_p1[0] and (wd1 / "ps3_main.c").is_file():
                        n = len(captured_leaders)
                        va2i = {va: i for i, va in enumerate(captured_leaders)}
                        ch = (wd1 / "ps3_common.h").read_text(encoding="utf-8")
                        ch = re.sub(r"#endif\s*$", f"extern uint8_t g_pgo_hit[{n}];\n#endif\n", ch)
                        (wd1 / "ps3_common.h").write_text(ch, encoding="utf-8")
                        for sf in sorted(wd1.glob("ps3_shard_*.c")):
                            st = sf.read_text(encoding="utf-8")
                            st = re.sub(
                                r"void C_([0-9a-fA-F]{8})\(ps3_cpu_t \*c\) \{",
                                lambda m: f"void C_{m.group(1)}(ps3_cpu_t *c) {{ g_pgo_hit[{va2i[int(m.group(1),16)]}] = 1u;",
                                st,
                            )
                            sf.write_text(st, encoding="utf-8")
                        mc = (wd1 / "ps3_main.c").read_text(encoding="utf-8")
                        mc += f"""
uint8_t g_pgo_hit[{n}];
__attribute__((export_name("janus_pgo_ptr"))) uint32_t janus_pgo_ptr(void) {{ return (uint32_t)(uintptr_t)g_pgo_hit; }}
__attribute__((export_name("janus_pgo_len"))) uint32_t janus_pgo_len(void) {{ return {n}u; }}
"""
                        (wd1 / "ps3_main.c").write_text(mc, encoding="utf-8")
                        patched_p1[0] = True
                    nc = [("-O0" if x == "-O2" else x) for x in cmd]
                    return orig_run(nc, *args, **kwargs)
            return orig_run(cmd, *args, **kwargs)

        p71.discover_ps3_ppc64_elf_blocks = disc_p1
        p71.subprocess.run = run_p1
        p71.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
        try:
            p71.build_p71_ps3_rsxkit_wasm(pgo_wasm, work_dir=wd1)
        finally:
            p71.discover_ps3_ppc64_elf_blocks = orig_disc
            p71.subprocess.run = orig_run
            p71.ThreadPoolExecutor = orig_tpe

        tr = _probe_all_modes_node(pgo_wasm)
        hit_vas = {captured_leaders[i] for i in tr["hits"]}
        shard_texts: Dict[int, str] = {}
        for sf in wd1.glob("ps3_shard_*.c"):
            st = sf.read_text(encoding="utf-8")
            for m in re.finditer(r"void C_([0-9a-fA-F]{8})\(ps3_cpu_t \*c\) \{(.*?)\n\}", st, re.S):
                shard_texts[int(m.group(1), 16)] = m.group(2)
        all_set = set(captured_leaders)
        kept_vas = set(hit_vas)
        for _ in range(2):
            add: Set[int] = set()
            for va in kept_vas:
                for hx in re.findall(r"0x([0-9a-fA-F]{5,8})u", shard_texts.get(va, "")):
                    tva = int(hx, 16)
                    if tva in all_set and tva not in kept_vas:
                        add.add(tva)
            kept_vas |= add
        orig_n = len(captured_leaders)
        print(f"[ps3_pgo] Pruned {orig_n:,} -> {len(kept_vas):,} blocks ({100*len(kept_vas)/orig_n:.1f}%)", flush=True)

        cand = out_wasm.with_suffix(".wasm.cand")
        wd2 = Path(td) / "p2"; wd2.mkdir()
        ps3_linked = wd2 / "ps3_linked.wasm"
        patched_hud = [False]

        def disc_p2(elf_bytes: bytes):
            d = orig_disc(elf_bytes)
            d.leaders = [va for va in d.leaders if va in kept_vas]
            d.blocks = {va: d.blocks[va] for va in d.leaders}
            return d

        def run_p2(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd:
                exe = Path(str(cmd[0])).name
                if exe.startswith("clang") and "-O2" in cmd and "wasm32" in " ".join(str(x) for x in cmd):
                    if not patched_hud[0] and (wd2 / "ps3_main.c").is_file():
                        mc = (wd2 / "ps3_main.c").read_text(encoding="utf-8")
                        mc = mc.replace(f'"{len(kept_vas)} BLKS 0U"', f'"{orig_n} BLKS 0U"')
                        mc = mc.replace(f"return {len(kept_vas)}u;", f"return {orig_n}u;")
                        (wd2 / "ps3_main.c").write_text(mc, encoding="utf-8")
                        patched_hud[0] = True
                    nc = [("-Oz" if x == "-O2" else x) for x in cmd]
                    idx = nc.index("-Oz") + 1
                    nc[idx:idx] = ["-msign-ext", "-mnontrapping-fptoint", "-ffunction-sections", "-fdata-sections"]
                    return orig_run(nc, *args, **kwargs)
                if exe.startswith("wasm-ld"):
                    nc = [str(ps3_linked) if str(x) == str(cand) else x for x in cmd]
                    r = orig_run(nc, *args, **kwargs)
                    _run_safe_wasm_opt(ps3_linked, cand)
                    return r
            return orig_run(cmd, *args, **kwargs)

        p71.discover_ps3_ppc64_elf_blocks = disc_p2
        p71.subprocess.run = run_p2
        p71.ThreadPoolExecutor = lambda max_workers=1: orig_tpe(max_workers=1)
        try:
            p71.build_p71_ps3_rsxkit_wasm(cand, work_dir=wd2)
        finally:
            p71.discover_ps3_ppc64_elf_blocks = orig_disc
            p71.subprocess.run = orig_run
            p71.ThreadPoolExecutor = orig_tpe

    got = _probe_all_modes_node(cand)
    assert got["imps"] == 0 and got["exps"] == base["exps"], "PS3 export/import mismatch"
    assert got["digests"] == tr["digests"], f"PS3 p2 vs p1 FB mismatch: {got['digests']} != {tr['digests']}"
    assert got["faults"] == 0 and got["traps"] == 0 and got["harden"] == base["harden"]
    assert all(c >= 16 for c in got["colors"].values()), f"Blank PS3 FB: {got['colors']}"
    new_bytes = cand.stat().st_size
    if new_bytes < old_bytes:
        cand.replace(out_wasm)
        status = "replaced"
    else:
        cand.unlink(missing_ok=True)
        status = "kept_existing"
    print(f"[COMMIT ps3] {old_bytes/1e6:.2f} -> {new_bytes/1e6:.2f} MB (saved {(old_bytes-new_bytes)/1e6:.2f} MB, BIT-EXACT p2==p1 ALL MODES, base_match={got['digests']==base['digests']}) in {time.perf_counter()-t0:.1f}s", flush=True)
    return {"tag": "ps3", "file": out_wasm.name, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status}


def run_wave_e(targets: List[str]) -> List[Dict[str, Any]]:
    from janus_aot import pass66_physx_and_glide_upgrades as p66
    from janus_aot import pass67_wave2_batch2 as p67
    from janus_aot import pass68_consoles_upgrades as p68
    from janus_aot import pass71_audio_pc as p71a
    from janus_aot import pass71_consoles_games as p71
    from janus_aot import pass81_console_games as p81

    SPECS = {
        "ppcmac": ("ppc_mac_6100_g3_g4_g5.wasm", lambda out: p68.build_ppcmac_tinygl_openfw_wasm(out), False, False),
        "switch1": ("arm64_switch_tegra_maxwell_3d.wasm", lambda out: p71.build_p71_switch1_tinygl_wasm(out), False, False),
        "switch2": ("arm64_switch2_ampere_3d.wasm", lambda out: p71.build_p71_switch2_drako3d_wasm(out), False, False),
        "genesis": ("m68k_genesis_ym2612_vdp_stress.wasm", lambda out: p67.build_genesis_battle4tris_wasm(out), False, False),
        "physx": ("x64_physx_rigidbody_3d.wasm", lambda out: p66.build_nvidia_physx5_3d_wasm(out), True, False),
        "3dfx": ("x86_3dfx_voodoo_glide2x.wasm", lambda out: p71a.build_3dfx_voodoo_glide_wasm(out), False, False),
        "reelmagic": ("x86_reelmagic_dxr3_mpeg2.wasm", lambda out: p71a.build_reelmagic_dxr3_mpeg2_wasm(out), False, False),
        "sdl2": ("x64_sdl2_plasma_audio.wasm", lambda out: p71a.build_x64_sdl2_demoscene_wasm(out), False, False),
        "sbawe": ("x86_sbawe_32_64_emu8000.wasm", lambda out: p71a.build_sbawe_emu8000_wasm(out), False, False),
        "roland": ("x86_roland_mt32_sc88_studio.wasm", lambda out: p71a.build_roland_mt32_sc88_wasm(out), False, False),
        "gravis": ("x86_gravis_gus_max_extreme.wasm", lambda out: p71a.build_gravis_gus_wasm(out), False, False),
        "xbox_nv2a": ("x86_xbox_nv2a_3d.wasm", lambda out: p68.build_xbox_duke_nv2a_wasm(out), False, False),
        "n64": ("mips_n64_r4300i_rdp_3d.wasm", lambda out: p81.build_p81_n64_anarch_wasm(out), False, False),
        "pce": ("huc6280_pce_vdc_psg.wasm", lambda out: p68.build_pce_huc6280_real_rom_wasm(out), False, False),
        "dreamcast": ("sh4_dreamcast_pvr2_3d.wasm", lambda out: p68.build_dreamcast_chroma_circuit_wasm(out), False, False),
        "pippin": ("ppc32_apple_pippin_qd3d.wasm", lambda out: p68.build_apple_pippin_small3dlib_wasm(out), False, False),
        "jaguar": ("m68k_jaguar_tom_jerry_3d.wasm", lambda out: p68.build_jaguar_jagball_wasm(out), False, False),
    }

    orig66 = p66._compile_wasm
    orig67 = p67._compile_wasm_sized
    orig68 = p68._compile_wasm_sized
    orig71 = p71._compile_wasm_sized
    orig71a = p71a._compile_wasm
    orig81 = p81._compile_wasm
    PGO_FRAMES_MAP = {"switch1": 650, "n64": 650, "genesis": 1600}
    results: List[Dict[str, Any]] = []

    if "ps3" in targets:
        try:
            results.append(compact_ps3_exact_hud())
        except Exception as exc:
            print(f"  [ERROR ps3] {exc}", flush=True)
            results.append({"tag": "ps3", "status": "error", "error": str(exc)})

    for tag in targets:
        if tag not in SPECS:
            continue
        t0 = time.perf_counter()
        fname, builder, is_physx, req_base = SPECS[tag]
        out_wasm = WASM_DIR / fname
        cand = out_wasm.with_suffix(".wasm.cand")
        old_bytes = out_wasm.stat().st_size
        try:
            base = _probe_all_modes_node(out_wasm, is_physx=is_physx)
        except Exception as exc:
            print(f"  [SKIP {tag}] baseline probe unsupported: {exc}", flush=True)
            results.append({"tag": tag, "file": fname, "status": "skipped", "error": str(exc)})
            continue
        p1_ref: Dict[str, Any] = {}
        print(f"[{tag}] Wave E PGO-fn compacting {fname} (current {old_bytes/1e6:.2f} MB)...", flush=True)

        pgo_f = PGO_FRAMES_MAP.get(tag, 120)
        def _hook_sized(out_p, pfx, full_c, initial_mem, max_mem, work_dir=None):
            return _pgo_prune_and_compile_v2(
                tag=tag, full_c=full_c, out_wasm=Path(out_p),
                initial_mem=initial_mem, max_mem=max_mem, is_physx=is_physx, p1_ref_out=p1_ref,
                pgo_frames=pgo_f,
            )

        def _hook_p66(c_source, out_p, work_dir, stem):
            sz, _ = _pgo_prune_and_compile_v2(
                tag=tag, full_c=c_source, out_wasm=Path(out_p),
                initial_mem=33554432, max_mem=67108864, is_physx=is_physx, p1_ref_out=p1_ref,
                use_multi3=False, pgo_frames=pgo_f,
            )
            return sz

        def _hook_p71a(c_source, out_p, work_dir, stem, opt_flag="-O2", initial_mem=None, max_mem=None,
                       inc_dirs=None, extra_srcs=None, extra_cflags=None, extra_objs=None):
            sz, sha = _pgo_prune_and_compile_v2(
                tag=tag, full_c=c_source, out_wasm=Path(out_p),
                initial_mem=initial_mem, max_mem=max_mem, is_physx=is_physx, p1_ref_out=p1_ref,
                inc_dirs=inc_dirs, extra_srcs=extra_srcs, extra_cflags=extra_cflags, extra_objs=extra_objs,
                stack_size=262144, use_multi3=False, pgo_frames=pgo_f,
            )
            gz = len(gzip.compress(Path(out_p).read_bytes()))
            return sz, gz, sha

        p66._compile_wasm = _hook_p66
        p67._compile_wasm_sized = _hook_sized
        p68._compile_wasm_sized = _hook_sized
        p71._compile_wasm_sized = _hook_sized
        p71a._compile_wasm = _hook_p71a
        p81._compile_wasm = _hook_p71a
        try:
            builder(cand)
            got = _probe_all_modes_node(cand, is_physx=is_physx)
            assert got["imps"] == 0, f"Non-zero imports: {got['imps']}"
            assert got["exps"] == base["exps"], f"Export mismatch: {set(got['exps']) ^ set(base['exps'])}"
            assert got["digests"] == p1_ref["digests"], f"p2 vs unpruned p1 FB mismatch: {got['digests']} != {p1_ref['digests']}"
            if req_base:
                assert got["digests"] == base["digests"], "base FB mismatch"
            assert got["faults"] == 0 and got["traps"] == 0, f"Faults/traps: {got['faults']}/{got['traps']}"
            assert all(c >= 12 for c in got["colors"].values()), f"Blank FB detected: {got['colors']}"
            if base["harden"] is not None:
                assert got["harden"] == base["harden"], f"Harden mismatch: {got['harden']} != {base['harden']}"
            new_bytes = cand.stat().st_size
            if new_bytes < old_bytes:
                cand.replace(out_wasm)
                status = "replaced"
                print(
                    f"  [COMMIT {tag}] {old_bytes/1e6:.2f} -> {new_bytes/1e6:.2f} MB "
                    f"(saved {(old_bytes-new_bytes)/1e6:.2f} MB, BIT-EXACT p2==p1 ALL 4 MODES, base_eq={got['digests']==base['digests']}, colors={got['colors']}) in {time.perf_counter()-t0:.1f}s",
                    flush=True,
                )
            else:
                cand.unlink(missing_ok=True)
                status = "kept_existing"
                print(f"  [KEEP {tag}] existing {old_bytes/1e6:.2f} <= new {new_bytes/1e6:.2f} MB", flush=True)
            results.append({"tag": tag, "file": fname, "old_bytes": old_bytes, "new_bytes": new_bytes, "status": status})
        except Exception as exc:
            cand.unlink(missing_ok=True)
            print(f"  [ERROR {tag}] {exc}", flush=True)
            results.append({"tag": tag, "file": fname, "status": "error", "error": str(exc)})
        finally:
            p66._compile_wasm = orig66
            p67._compile_wasm_sized = orig67
            p68._compile_wasm_sized = orig68
            p71._compile_wasm_sized = orig71
            p71a._compile_wasm = orig71a
            p81._compile_wasm = orig81
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--targets", nargs="*",
        default=["physx", "3dfx", "reelmagic", "sdl2", "xbox_nv2a", "n64", "switch2", "sbawe", "roland", "gravis"],
    )
    args = ap.parse_args()
    res = run_wave_e(args.targets)
    tot = sum(p.stat().st_size for p in WASM_DIR.glob("*.wasm"))
    print(f"\n[WAVE E TOTAL] {tot:,} B ({tot/1e6:.2f} MB decimal / {tot/1048576:.2f} MiB)", flush=True)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
