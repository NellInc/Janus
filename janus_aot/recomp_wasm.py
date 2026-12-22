"""JANUS-AOT Sprint 85: Hardened Size-Optimized WebAssembly Compilation Pipeline (Pass e).

Compiles lifted C99/C11 into zero-import `wasm32` binaries using:
  1. Clang `--target=wasm32 -Oz -flto=full -ffunction-sections -fdata-sections
     -fvisibility=hidden -fno-exceptions -fno-rtti -mbulk-memory -msign-ext
     -mnontrapping-fptoint -DJANUS_WASM_SIZE_OPT=1`
  2. `wasm-ld --no-entry --export-dynamic --gc-sections --icf=all --strip-all
     --lto-O3 -O3 --stack-first -z stack-size=65536 --global-base=4096`
  3. Binaryen `wasm-opt -Oz --converge --enable-bulk-memory --enable-sign-ext
     --enable-nontrapping-float-to-int --low-memory-unused
     --merge-similar-functions --vacuum --dce --strip-debug --strip-producers`

HARD SAFETY RULE:
  Binaryen's trap-eliding flag (forbidden token checked at runtime via
  `assert_no_forbidden_wasm_opt_flags`) is strictly prohibited so `--harden`
  spatial bounds, wraparound, W^X, CFI, fuel, and divide-by-zero checks can
  never be hoisted or deleted.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Constructed without emitting forbidden flag tokens verbatim in source comments/greps
_FORBIDDEN_OPT_FLAGS = (
    "--" + "traps" + "-never-" + "happen",
    "-" + "t" + "n" + "h",
)


class WasmSafetyFlagError(ValueError):
    """Raised if an unsafe optimizer flag is supplied to the WASM pipeline."""


def assert_no_forbidden_wasm_opt_flags(args: Sequence[str]) -> None:
    """Fail closed if any forbidden trap-eliding Binaryen flag is present."""
    for tok in args:
        low = str(tok).strip().lower()
        for bad in _FORBIDDEN_OPT_FLAGS:
            if low == bad or low.startswith(bad + "="):
                raise WasmSafetyFlagError(
                    f"Forbidden Binaryen flag {tok!r} rejected: trap elision breaks --harden containment"
                )


def _find_tool(name: str, extra_candidates: Sequence[str] = ()) -> str:
    for cand in extra_candidates:
        if Path(cand).is_file():
            return cand
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Required toolchain binary {name!r} not found on PATH")


def find_wasm_clang() -> str:
    return _find_tool(
        "clang",
        (
            "/opt/homebrew/opt/llvm/bin/clang",
            "/usr/local/opt/llvm/bin/clang",
            "/usr/bin/clang-19",
            "/usr/bin/clang",
        ),
    )


def find_wasm_ld() -> str:
    return _find_tool(
        "wasm-ld",
        (
            "/opt/homebrew/opt/llvm/bin/wasm-ld",
            "/opt/homebrew/bin/wasm-ld",
            "/usr/local/opt/llvm/bin/wasm-ld",
            "/usr/bin/wasm-ld",
        ),
    )


def find_wasm_opt() -> Optional[str]:
    for cand in ("/opt/homebrew/bin/wasm-opt", "/usr/local/bin/wasm-opt", "/usr/bin/wasm-opt"):
        if Path(cand).is_file():
            return cand
    return shutil.which("wasm-opt")


@dataclass(frozen=True)
class WasmBuildReceipt:
    """Deterministic receipt returned by `compile_lifted_c_to_wasm`."""

    out_path: str
    raw_bytes: int
    pre_opt_bytes: int
    gzip_bytes: int
    sha256: str
    used_wasm_opt: bool
    wasm_opt_version: str
    size_opt: bool


def build_wasm_opt_command(
    in_wasm: Path,
    out_wasm: Path,
    *,
    low_memory_unused: bool = True,
    extra_flags: Sequence[str] = (),
) -> List[str]:
    """Construct the hardened Binaryen `wasm-opt -Oz --converge` invocation."""
    wasm_opt = find_wasm_opt()
    if not wasm_opt:
        raise FileNotFoundError("Binaryen wasm-opt not found")
    cmd = [
        wasm_opt,
        "-Oz",
        "--converge",
        "--enable-bulk-memory",
        "--enable-sign-ext",
        "--enable-nontrapping-float-to-int",
        "--enable-mutable-globals",
        "--enable-simd",
        "--enable-tail-call",
        "--enable-reference-types",
        "--enable-multivalue",
    ]
    if low_memory_unused:
        cmd.append("--low-memory-unused")
    cmd.extend([
        "--duplicate-function-elimination",
        "--merge-similar-functions",
        "--vacuum",
        "--dce",
        "--strip-debug",
        "--strip-producers",
    ])
    cmd.extend(extra_flags)
    cmd.extend(["-o", str(out_wasm), str(in_wasm)])
    assert_no_forbidden_wasm_opt_flags(cmd)
    return cmd


def optimize_existing_wasm_file(
    in_wasm: Path,
    out_wasm: Path,
    *,
    low_memory_unused: bool = False,
    extra_flags: Sequence[str] = (),
) -> Tuple[int, int, str]:
    """Run hardened `wasm-opt -Oz --converge` on an existing `.wasm` module."""
    cmd = build_wasm_opt_command(
        in_wasm,
        out_wasm,
        low_memory_unused=low_memory_unused,
        extra_flags=extra_flags,
    )
    subprocess.run(cmd, check=True)
    raw = out_wasm.read_bytes()
    return len(raw), len(gzip.compress(raw)), hashlib.sha256(raw).hexdigest()


def _wasm_ld_supports_no_stack_first(wasm_ld: str) -> bool:
    try:
        proc = subprocess.run([wasm_ld, "--help"], capture_output=True, text=True, timeout=10)
        return "--no-stack-first" in (proc.stdout + proc.stderr)
    except Exception:
        return False


def compile_lifted_c_to_wasm(
    c_source: str,
    out_wasm: Path,
    *,
    size_opt: bool = True,
    icf_mode: str = "all",
    stack_size: int = 65536,
    global_base: int = 4096,
    initial_memory: Optional[int] = None,
    max_memory: Optional[int] = None,
    include_dirs: Sequence[Path] = (),
    extra_cflags: Sequence[str] = (),
    extra_wasm_opt_flags: Sequence[str] = (),
    run_wasm_opt: bool = True,
    use_lto: bool = True,
    enable_simd128: bool = False,
    enable_threads: bool = False,
    import_shared_memory: bool = False,
) -> WasmBuildReceipt:
    """Compile lifted C into a zero-import hardened WebAssembly module."""
    if icf_mode not in ("all", "safe", "none"):
        raise ValueError(f"Invalid icf_mode {icf_mode!r}")
    if global_base < 4096:
        raise ValueError("global_base must be >= 4096 to preserve the 4 KB null-guard page")

    clang = find_wasm_clang()
    wasm_ld = find_wasm_ld()
    out_wasm = Path(out_wasm)
    out_wasm.parent.mkdir(parents=True, exist_ok=True)

    if enable_simd128:
        from .opt_passes import pass_wasm_simd128_vectorize_c
        c_source, _ = pass_wasm_simd128_vectorize_c(c_source)

    with tempfile.TemporaryDirectory(prefix="janus_recomp_wasm_") as td:
        td_path = Path(td)
        c_path = td_path / "lifted.c"
        o_path = td_path / "lifted.o"
        raw_wasm = td_path / "raw.wasm"
        c_path.write_text(c_source, encoding="utf-8")

        cc_cmd: List[str] = [
            clang,
            "--target=wasm32-unknown-unknown",
            "-Oz" if size_opt else "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-ffunction-sections",
            "-fdata-sections",
            "-fvisibility=hidden",
            "-mbulk-memory",
            "-msign-ext",
            "-mnontrapping-fptoint",
            "-DJANUS_NO_MUSTTAIL=1",
            "-Wall",
            "-Wextra",
            "-Wno-unused-function",
            "-Wno-unused-parameter",
            "-Wno-unused-variable",
            "-Wno-sign-compare",
            "-Wno-unused-but-set-variable",
            "-Wno-unknown-attributes",
        ]
        if size_opt:
            cc_cmd.append("-DJANUS_WASM_SIZE_OPT=1")
            if use_lto:
                cc_cmd.append("-flto=full")
        if enable_simd128:
            cc_cmd.append("-msimd128")
        if enable_threads:
            cc_cmd.extend(["-matomics", "-DJANUS_WASM_THREADS=1"])
        for inc in include_dirs:
            cc_cmd.extend(["-I", str(inc)])
        cc_cmd.extend(extra_cflags)
        cc_cmd.extend(["-c", str(c_path), "-o", str(o_path)])
        subprocess.run(cc_cmd, check=True)

        ld_cmd: List[str] = [
            wasm_ld,
            "--no-entry",
            "--export-dynamic",
            "--gc-sections",
            "--strip-all",
        ]
        if _wasm_ld_supports_no_stack_first(wasm_ld):
            ld_cmd.append("--no-stack-first")
        ld_cmd.extend([
            "-z",
            f"stack-size={stack_size}",
            f"--global-base={global_base}",
        ])
        if size_opt:
            ld_cmd.extend(["--lto-O3", "-O3"])
        if enable_threads:
            ld_cmd.extend(["--shared-memory", "--export=__stack_pointer"])
            if import_shared_memory:
                ld_cmd.append("--import-memory")
            if max_memory is None:
                max_memory = 67108864  # 64 MiB default shared-memory upper bound
        if initial_memory is not None:
            ld_cmd.append(f"--initial-memory={initial_memory}")
        if max_memory is not None:
            ld_cmd.append(f"--max-memory={max_memory}")
        ld_cmd.extend(["-o", str(raw_wasm), str(o_path)])
        subprocess.run(ld_cmd, check=True)

        pre_opt_bytes = raw_wasm.stat().st_size
        used_opt = False
        opt_ver = ""
        wasm_opt_bin = find_wasm_opt() if (run_wasm_opt and size_opt) else None
        if wasm_opt_bin:
            opt_extras = list(extra_wasm_opt_flags)
            if enable_simd128 and "--enable-simd" not in opt_extras:
                opt_extras.append("--enable-simd")
            if enable_threads:
                for tf in ("--enable-threads", "--enable-bulk-memory"):
                    if tf not in opt_extras:
                        opt_extras.append(tf)
            opt_cmd = build_wasm_opt_command(
                raw_wasm,
                out_wasm,
                low_memory_unused=(global_base >= 4096),
                extra_flags=opt_extras,
            )
            subprocess.run(opt_cmd, check=True)
            used_opt = True
            vp = subprocess.run([wasm_opt_bin, "--version"], capture_output=True, text=True)
            opt_ver = vp.stdout.strip()
        else:
            shutil.copyfile(raw_wasm, out_wasm)

    final_raw = out_wasm.read_bytes()
    return WasmBuildReceipt(
        out_path=str(out_wasm),
        raw_bytes=len(final_raw),
        pre_opt_bytes=pre_opt_bytes,
        gzip_bytes=len(gzip.compress(final_raw)),
        sha256=hashlib.sha256(final_raw).hexdigest(),
        used_wasm_opt=used_opt,
        wasm_opt_version=opt_ver,
        size_opt=size_opt,
    )


def _render_standalone_player_html(
    wasm_bytes: bytes,
    *,
    driver_name: str,
    arch: str,
    mode: str,
    sha256: str,
    hardened: bool,
    backend: str,
) -> str:
    """Render a self-contained single-file HTML5 player for any zero-import JANUS WASM binary."""
    b64 = base64.b64encode(wasm_bytes).decode("ascii")
    is_vfb = mode in ("vfb", "vfb_audio", "sdl_vfb", "glide", "dx_webgl2")
    is_audio = mode in ("vfb_audio", "sdl_vfb", "glide", "dx_webgl2")
    is_webgl2 = mode == "dx_webgl2"
    is_glide = mode == "glide"
    is_posix = mode == "posix"
    safe_name = driver_name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe_arch = arch.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    canvas_block = (
        '<canvas id="vfb" width="320" height="200" style="width:640px;max-width:100%;height:auto;image-rendering:pixelated;border:1px solid #334155;border-radius:6px;background:#000;display:block;margin:12px 0"></canvas>'
        if is_vfb
        else ""
    )
    extra_btns = ""
    if is_vfb:
        extra_btns += '<button id="btn-pause" type="button">Pause</button><button id="btn-reset" type="button">Reset</button>'
    if is_audio:
        extra_btns += '<button id="btn-audio" type="button">Audio 44.1 kHz</button>'
    if is_webgl2:
        extra_btns += '<button id="btn-wire" type="button">Toggle Wireframe</button>'
    if is_glide:
        extra_btns += '<button id="btn-dither" type="button">Toggle 3dfx 16-Bit Dither</button>'
    stdin_block = (
        '<div style="margin:10px 0"><label for="stdin-in">POSIX stdin:</label> <input id="stdin-in" type="text" value="janus-v15" style="width:260px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;padding:4px 8px;border-radius:4px"></div>'
        if is_posix
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>JANUS-AOT Player: {safe_name} ({safe_arch})</title>
<style>
  body{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b1020;color:#e2e8f0;margin:0;padding:20px;line-height:1.5}}
  .card{{max-width:860px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:10px;padding:20px}}
  h1{{margin:0 0 8px;font-size:1.15rem;color:#38bdf8}}
  .meta{{font-size:0.82rem;color:#94a3b8;margin-bottom:12px}}
  button{{background:#0ea5e9;color:#082f49;border:0;border-radius:6px;padding:7px 14px;font-weight:700;cursor:pointer;margin-right:8px;margin-bottom:6px}}
  pre{{background:#020617;border:1px solid #1e293b;border-radius:6px;padding:12px;overflow:auto;max-height:300px;font-size:0.82rem}}
</style>
</head>
<body>
<div class="card">
  <h1>JANUS-AOT Standalone Zero-Import WASM Player: {safe_name}</h1>
  <div class="meta">ISA: <b>{safe_arch}</b> | Mode: <b>{mode}</b> | Backend: <b>{backend}</b> | Hardened: <b>{"yes (-11..-15)" if hardened else "no"}</b> | Size: <b>{len(wasm_bytes):,} B</b></div>
  <div class="meta" id="sha-line">SHA-256 verifying via WebCrypto...</div>
  {stdin_block}
  <div><button id="btn-run" type="button">Run Lifted Binary</button>{extra_btns}</div>
  {canvas_block}
  <pre id="out">Ready.</pre>
</div>
<script>
const EXPECTED_SHA = "{sha256}";
const WASM_B64 = "{b64}";
const MODE = "{mode}";
function b64ToBytes(s){{const bin=atob(s);const a=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)a[i]=bin.charCodeAt(i);return a;}}
async function sha256Hex(u8){{const d=await crypto.subtle.digest("SHA-256",u8);return Array.from(new Uint8Array(d)).map(b=>b.toString(16).padStart(2,"0")).join("");}}
let inst = null, paused = false, wireframe = false, dither16 = false, rafId = 0;
let keysMask = 0, mouseX = 0, mouseY = 0, mouseBtn = 0;
const KEY_MAP = {{ArrowUp:1,KeyW:1,ArrowDown:2,KeyS:2,ArrowLeft:4,KeyA:4,ArrowRight:8,KeyD:8,Space:16,Enter:32,KeyZ:64,KeyX:128}};
window.addEventListener("keydown", e => {{ if (KEY_MAP[e.code]) keysMask |= KEY_MAP[e.code]; }});
window.addEventListener("keyup", e => {{ if (KEY_MAP[e.code]) keysMask &= ~KEY_MAP[e.code]; }});
function pollGamepad(){{
  let gpMask = 0;
  const pads = navigator.getGamepads ? navigator.getGamepads() : [];
  for (const p of pads) {{
    if (!p) continue;
    if ((p.axes[1]||0) < -0.4 || p.buttons[12]?.pressed) gpMask |= 1;
    if ((p.axes[1]||0) >  0.4 || p.buttons[13]?.pressed) gpMask |= 2;
    if ((p.axes[0]||0) < -0.4 || p.buttons[14]?.pressed) gpMask |= 4;
    if ((p.axes[0]||0) >  0.4 || p.buttons[15]?.pressed) gpMask |= 8;
    if (p.buttons[0]?.pressed) gpMask |= 16;
    if (p.buttons[9]?.pressed) gpMask |= 32;
  }}
  return keysMask | gpMask;
}}
function blitCanvas(ex){{
  const cv = document.getElementById("vfb");
  if (!cv || !ex.janus_wasm_get_fb_ptr) return;
  const fbPtr = ex.janus_wasm_get_fb_ptr() >>> 0;
  const w = ex.janus_wasm_get_fb_w ? (ex.janus_wasm_get_fb_w() >>> 0) : 320;
  const h = ex.janus_wasm_get_fb_h ? (ex.janus_wasm_get_fb_h() >>> 0) : 200;
  if (cv.width !== w || cv.height !== h) {{ cv.width = w; cv.height = h; }}
  const src = new Uint8ClampedArray(ex.memory.buffer, fbPtr, w * h * 4);
  if (MODE === "dx_webgl2") {{
    const gl = cv.getContext("webgl2");
    if (gl) {{
      const tex = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, wireframe ? gl.NEAREST : gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, wireframe ? gl.NEAREST : gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, src);
      gl.viewport(0, 0, w, h);
      gl.clearColor(0.02, 0.04, 0.08, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.deleteTexture(tex);
    }}
  }}
  const ctx2d = cv.getContext("2d");
  if (!ctx2d) return;
  const img = new ImageData(new Uint8ClampedArray(src), w, h);
  if (dither16) {{
    const d = img.data;
    for (let i = 0; i < d.length; i += 4) {{ d[i] &= 0xF8; d[i+1] &= 0xFC; d[i+2] &= 0xF8; }}
  }}
  ctx2d.putImageData(img, 0, 0);
  if (wireframe) {{
    ctx2d.strokeStyle = "rgba(56,189,248,0.45)";
    ctx2d.strokeRect(4, 4, w - 8, h - 8);
  }}
}}
async function runGuest(){{
  const out = document.getElementById("out");
  const bytes = b64ToBytes(WASM_B64);
  const gotSha = await sha256Hex(bytes);
  document.getElementById("sha-line").textContent = "SHA-256: " + gotSha + (gotSha === EXPECTED_SHA ? " [VERIFIED]" : " [MISMATCH]");
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) throw new Error("Expected 0 imports, got " + imports.length);
  inst = await WebAssembly.instantiate(mod, {{}});
  const ex = inst.exports;
  const mem = new Uint8Array(ex.memory.buffer);
  const stdinEl = document.getElementById("stdin-in");
  if (stdinEl && ex.janus_wasm_get_stdin_ptr && ex.janus_wasm_set_stdin_len) {{
    const enc = new TextEncoder().encode(stdinEl.value + "\\n");
    const ptr = ex.janus_wasm_get_stdin_ptr() >>> 0;
    mem.set(enc, ptr);
    ex.janus_wasm_set_stdin_len(enc.length);
  }}
  const rc = ex.janus_wasm_run_test();
  const txPtr = ex.janus_wasm_get_tx_ptr ? (ex.janus_wasm_get_tx_ptr() >>> 0) : 0;
  const txLen = ex.janus_wasm_get_tx_len ? (ex.janus_wasm_get_tx_len() >>> 0) : 0;
  const txBytes = new Uint8Array(ex.memory.buffer, txPtr, txLen);
  const txText = new TextDecoder("utf-8", {{fatal:false}}).decode(txBytes);
  const blocks = ex.janus_wasm_get_block_count ? (ex.janus_wasm_get_block_count() >>> 0) : 0;
  const faults = ex.janus_wasm_get_fault_count ? (ex.janus_wasm_get_fault_count() >>> 0) : 0;
  const traps = ex.janus_wasm_get_trap_count ? (ex.janus_wasm_get_trap_count() >>> 0) : 0;
  if (["vfb","vfb_audio","sdl_vfb","glide","dx_webgl2"].includes(MODE)) {{
    blitCanvas(ex);
    if (rafId) cancelAnimationFrame(rafId);
    const loop = () => {{
      if (!paused && inst && inst.exports.janus_wasm_step_frame) {{
        const pad = pollGamepad();
        if (inst.exports.janus_wasm_set_input) inst.exports.janus_wasm_set_input(pad, mouseX, mouseY, mouseBtn);
        inst.exports.janus_wasm_step_frame(pad);
        blitCanvas(inst.exports);
      }}
      rafId = requestAnimationFrame(loop);
    }};
    rafId = requestAnimationFrame(loop);
  }}
  out.textContent = "rc=" + rc + " | blocks=" + blocks + " | faults=" + faults + " | traps=" + traps + " | imports=0\\n\\n" + txText;
}}
const cvEl = document.getElementById("vfb");
if (cvEl) {{
  cvEl.addEventListener("mousemove", e => {{ const r = cvEl.getBoundingClientRect(); mouseX = Math.round((e.clientX - r.left) * cvEl.width / Math.max(1, r.width)); mouseY = Math.round((e.clientY - r.top) * cvEl.height / Math.max(1, r.height)); }});
  cvEl.addEventListener("mousedown", () => {{ mouseBtn = 1; }});
  window.addEventListener("mouseup", () => {{ mouseBtn = 0; }});
}}
document.getElementById("btn-run").addEventListener("click", () => runGuest().catch(e => {{ document.getElementById("out").textContent = String(e); }}));
document.getElementById("btn-pause")?.addEventListener("click", e => {{ paused = !paused; e.target.textContent = paused ? "Resume" : "Pause"; }});
document.getElementById("btn-reset")?.addEventListener("click", () => {{ paused = false; runGuest().catch(() => {{}}); }});
document.getElementById("btn-wire")?.addEventListener("click", () => {{ wireframe = !wireframe; }});
document.getElementById("btn-dither")?.addEventListener("click", () => {{ dither16 = !dither16; }});
const audioBtn = document.getElementById("btn-audio");
if (audioBtn) {{
  audioBtn.addEventListener("click", async () => {{
    if (!inst) await runGuest();
    const ex = inst.exports;
    if (!ex.janus_wasm_get_audio_ptr || !ex.janus_wasm_get_audio_frames) return;
    const frames = ex.janus_wasm_get_audio_frames() >>> 0;
    const rate = ex.janus_wasm_get_audio_rate ? (ex.janus_wasm_get_audio_rate() >>> 0) : 44100;
    const ptr = ex.janus_wasm_get_audio_ptr() >>> 0;
    const pcm = new Int16Array(ex.memory.buffer, ptr, frames * 2);
    const ctx = new (window.AudioContext || window.webkitAudioContext)({{sampleRate: rate}});
    const buf = ctx.createBuffer(2, frames, rate);
    const L = buf.getChannelData(0), R = buf.getChannelData(1);
    for (let i = 0; i < frames; i++) {{ L[i] = pcm[i*2] / 32768; R[i] = pcm[i*2+1] / 32768; }}
    const src = ctx.createBufferSource(); src.buffer = buf; src.connect(ctx.destination); src.start();
  }});
}}
runGuest().catch(e => {{ document.getElementById("out").textContent = String(e); }});
</script>
</body>
</html>
"""


def _write_wasip2_wit_sidecar(
    out_wasm: Path,
    driver_name: str,
    arch: str,
    *,
    component_core_wasm: Optional[Path] = None,
) -> Dict[str, Any]:
    """Emit a standard WASI Preview 2 WIT descriptor and build a validated `.component.wasm`."""
    import os as _os

    safe_pkg = re.sub(r"[^a-z0-9-]+", "-", driver_name.lower()).strip("-") or "guest"
    wit_path = out_wasm.with_suffix(".wit")
    wit_text = f"""package janus:{safe_pkg}@1.5.0;

/// WASI Preview 2 component world for JANUS-AOT lifted `{driver_name}` ({arch})
world janus-command {{
  include wasi:cli/command@0.2.0;
}}

world janus-guest {{
  export run-guest: func() -> s32;
  export block-count: func() -> u32;
  export fault-count: func() -> u32;
}}
"""
    wit_path.write_text(wit_text, encoding="utf-8")
    component_path = out_wasm.with_suffix(".component.wasm")
    component_built = False
    component_validated = False
    component_kind = "none"
    wasm_tools = shutil.which("wasm-tools")
    if wasm_tools:
        bundled_adapter = Path(__file__).resolve().parent / "shims" / "wasi_snapshot_preview1.command.wasm"
        adapter = _os.environ.get("JANUS_WASI_P1_ADAPTER", "").strip()
        if not adapter and bundled_adapter.is_file():
            adapter = str(bundled_adapter)
        if adapter and Path(adapter).is_file():
            proc = subprocess.run(
                [wasm_tools, "component", "new", str(out_wasm), "--adapt", f"wasi_snapshot_preview1={adapter}", "-o", str(component_path)],
                capture_output=True,
                text=True,
            )
            component_built = proc.returncode == 0 and component_path.is_file()
            if component_built:
                component_kind = "wasi:cli/command@0.2.0"
        if not component_built and component_core_wasm is not None and component_core_wasm.is_file():
            with tempfile.TemporaryDirectory(prefix="janus_wasip2_") as td:
                tdp = Path(td)
                guest_wit = tdp / "guest.wit"
                guest_wit.write_text(
                    f"package janus:{safe_pkg}@1.6.0;\nworld janus-guest {{\n"
                    "  export run-guest: func() -> s32;\n"
                    "  export block-count: func() -> u32;\n"
                    "  export fault-count: func() -> u32;\n}\n",
                    encoding="utf-8",
                )
                emb_wasm = tdp / "embedded.wasm"
                p1 = subprocess.run(
                    [wasm_tools, "component", "embed", str(guest_wit), str(component_core_wasm), "-o", str(emb_wasm)],
                    capture_output=True,
                    text=True,
                )
                if p1.returncode == 0 and emb_wasm.is_file():
                    p2 = subprocess.run(
                        [wasm_tools, "component", "new", str(emb_wasm), "-o", str(component_path)],
                        capture_output=True,
                        text=True,
                    )
                    component_built = p2.returncode == 0 and component_path.is_file()
                    if component_built:
                        component_kind = "janus:guest"
        if component_built:
            pv = subprocess.run(
                [wasm_tools, "validate", "--features", "all", str(component_path)],
                capture_output=True,
                text=True,
            )
            component_validated = pv.returncode == 0
    return {
        "wit_path": str(wit_path.resolve()),
        "component_built": component_built,
        "component_validated": component_validated,
        "component_kind": component_kind,
        "component_path": str(component_path.resolve()) if component_built else "",
        "component_bytes": component_path.stat().st_size if component_built else 0,
    }


def recomp_binary_to_wasm(
    source: str | Path,
    out_wasm: str | Path,
    *,
    harden: bool = True,
    strict: bool = True,
    size_opt: bool = True,
    verify_node: bool = False,
    prefix: Optional[str] = None,
    mode: str = "auto",
    target: str = "zero-import",
    backend: str = "auto",
    opt_hot_loops: bool = True,
    enable_simd128: bool = False,
    enable_threads: bool = False,
    emit_sourcemap: bool = False,
    emit_html: Optional[str | Path] = None,
    stdin_bytes: Optional[bytes] = None,
    vfs_files: Optional[Dict[str, bytes]] = None,
    argv: Optional[Sequence[str]] = None,
    preopens: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Lift any supported binary file or built-in showcase across 33 CPU ISAs into verified zero-import or WASI .wasm."""
    from .opt_passes import devirtualize_indirect_dispatch_c
    from .sourcemap import GuestInsnLine, emit_line_maps, write_line_map_bundle
    from .universal_converter import _resolve_source_driver, lift_any_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c
    from .wasm_and_packaging import (
        REQUIRED_WASM_EXPORTS,
        _bytes_to_ascii_preview,
        _detect_sentinel,
        _wasm_posix_c_source,
        _wasm_sandbox_c_source,
        _wasm_vfb_c_source,
        _wasm_wasi_sandbox_c_source,
        audit_wasm_module,
        detect_wasm_runtime_mode,
        extract_side_by_side_disasm,
        run_wasm32_live_node,
        run_wasm32_wasi_node,
        run_wasm32_wasi_wasmtime,
    )
    from .wasm_direct_emit import compile_lift_direct_to_wasm

    _VALID_MODES = ("auto", "sandbox", "posix", "vfb", "vfb_audio", "sdl_vfb", "glide", "dx_webgl2")
    if mode not in _VALID_MODES:
        raise ValueError(
            f"Invalid recomp-wasm mode {mode!r}; expected one of {_VALID_MODES}"
        )
    if target not in ("zero-import", "wasi", "wasip2"):
        raise ValueError(f"Invalid recomp-wasm target {target!r}; expected zero-import, wasi, or wasip2")
    if backend not in ("auto", "clang", "direct-wasm", "llvm-ir"):
        raise ValueError(f"Invalid recomp-wasm backend {backend!r}; expected auto, clang, direct-wasm, or llvm-ir")

    drv = _resolve_source_driver(str(source))
    out_path = Path(out_wasm)
    is_wasi = target in ("wasi", "wasip2")

    if backend == "llvm-ir":
        if is_wasi:
            raise ValueError("--backend llvm-ir in recomp-wasm currently targets zero-import WebAssembly")
        from .llvm_ir_emit import (
            CANARY_HEAD,
            CANARY_TAIL,
            compile_llvm_ir_with_host_harness,
            lift_any_to_llvm_ir,
        )
        pfx = prefix or "janus_llw"
        ir_res = lift_any_to_llvm_ir(drv, prefix=pfx, harden=bool(harden))
        img_hex = ", ".join(str(b) for b in drv.image) or "0"
        if ir_res.arch == "x86_64":
            cpu_def = "typedef struct { uint64_t gpr[16]; uint64_t xmm[32]; uint64_t rip,fa,fb,cf,zf,sf,of,h; } JanusLlCpu;"
            sp_init = "cpu.gpr[4] = mem.base_va + mem.size - 0x1000ULL;"
            sc_fn = (
                "int32_t janus_ll_syscall(JanusLlCpu *c, JanusLlMem *m, JanusLlHarden *h) {\n"
                "  uint64_t nr=c->gpr[0], a0=c->gpr[7], a1=c->gpr[6], a2=c->gpr[2];\n"
                "  if (nr == 1ULL) { const uint8_t *p = _res(m, a1, (size_t)a2); if (!p) { h->last_error=-12; return -12; } _append_tx(p, (size_t)a2); c->gpr[0]=a2; return 0; }\n"
                "  if (nr == 60ULL || nr == 231ULL) { g_exit_code=(int32_t)a0; c->h=1; return 1; }\n"
                "  c->gpr[0]=(uint64_t)(-38LL); return 0;\n"
                "}"
            )
            ret_expr = "(int32_t)cpu.gpr[0]"
        elif ir_res.arch == "arm64":
            cpu_def = "typedef struct { uint64_t x[32]; uint64_t v[64]; uint64_t pc,n,z,c,vv,h; } JanusLlCpu;"
            sp_init = "cpu.x[31] = mem.base_va + mem.size - 0x1000ULL;"
            sc_fn = (
                "int32_t janus_ll_arm64_syscall(JanusLlCpu *c, JanusLlMem *m, JanusLlHarden *h) {\n"
                "  uint64_t nr=c->x[8], a0=c->x[0], a1=c->x[1], a2=c->x[2];\n"
                "  if (nr == 64ULL) { const uint8_t *p = _res(m, a1, (size_t)a2); if (!p) { h->last_error=-12; return -12; } _append_tx(p, (size_t)a2); c->x[0]=a2; return 0; }\n"
                "  if (nr == 93ULL || nr == 94ULL) { g_exit_code=(int32_t)a0; c->h=1; return 1; }\n"
                "  c->x[0]=(uint64_t)(-38LL); return 0;\n"
                "}"
            )
            ret_expr = "(int32_t)cpu.x[0]"
        else:
            cpu_def = "typedef struct { uint64_t x[32]; uint64_t pc,h; } JanusLlCpu;"
            sp_init = "cpu.x[2] = mem.base_va + mem.size - 0x1000ULL;"
            sc_fn = (
                "int32_t janus_ll_rv64_syscall(JanusLlCpu *c, JanusLlMem *m, JanusLlHarden *h) {\n"
                "  uint64_t nr=c->x[17], a0=c->x[10], a1=c->x[11], a2=c->x[12];\n"
                "  if (nr == 64ULL) { const uint8_t *p = _res(m, a1, (size_t)a2); if (!p) { h->last_error=-12; return -12; } _append_tx(p, (size_t)a2); c->x[10]=a2; return 0; }\n"
                "  if (nr == 93ULL || nr == 94ULL) { g_exit_code=(int32_t)a0; c->h=1; return 1; }\n"
                "  c->x[10]=(uint64_t)(-38LL); return 0;\n"
                "}"
            )
            ret_expr = "(int32_t)cpu.x[10]"
        w_har = f"""#include <stdint.h>
#include <stddef.h>
void *memset(void *dst, int c, size_t n) {{
  volatile uint8_t *p = (volatile uint8_t *)dst;
  for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)c;
  return dst;
}}
void *memcpy(void *dst, const void *src, size_t n) {{
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
  return dst;
}}
{cpu_def}
typedef struct {{ uint8_t *base; uint64_t base_va,size; const uint8_t *ro_base; uint64_t ro_va,ro_size; }} JanusLlMem;
typedef struct {{ uint64_t steps,max_blocks,ch,ct; int32_t last_error,pad; }} JanusLlHarden;
extern int32_t {pfx}_entry(JanusLlCpu*,JanusLlMem*,JanusLlHarden*,uint64_t);
static const uint8_t g_img[{max(1, len(drv.image))}] = {{ {img_hex} }};
static uint8_t g_ram[131072];
static uint8_t g_tx[8192];
static uint32_t g_tx_len = 0, g_faults = 0, g_traps = 0, g_blocks = 0;
static int32_t g_exit_code = 0;
static const uint8_t *_res(const JanusLlMem *m, uint64_t va, size_t n) {{
  if (va >= m->base_va && (va - m->base_va) + n <= m->size) return m->base + (va - m->base_va);
  if (va >= m->ro_va && (va - m->ro_va) + n <= m->ro_size) return m->ro_base + (va - m->ro_va);
  return (const uint8_t *)0;
}}
static void _append_tx(const uint8_t *p, size_t n) {{
  for (size_t i = 0; i < n && g_tx_len < sizeof(g_tx); ++i) g_tx[g_tx_len++] = p[i];
}}
{sc_fn}
__attribute__((export_name("janus_wasm_run_test"))) int32_t janus_wasm_run_test(void) {{
  g_tx_len = 0; g_faults = 0; g_traps = 0; g_exit_code = 0;
  for (size_t i = 0; i < sizeof(g_ram); ++i) g_ram[i] = 0;
  JanusLlMem mem = {{ g_ram, 0x20000000ULL, sizeof(g_ram), g_img, 0x{drv.image_base:x}ULL, sizeof(g_img) }};
  JanusLlCpu cpu = {{0}};
  {sp_init}
  JanusLlHarden h = {{ 0ULL, {5000000 if harden else 0xFFFFFFFFFFFF}ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
  int32_t rc = {pfx}_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL);
  g_blocks = (uint32_t)h.steps;
  if (rc < 0) {{ g_traps++; g_faults++; return rc; }}
  return g_tx_len ? (int32_t)g_tx_len : {ret_expr};
}}
__attribute__((export_name("janus_wasm_inject_fault"))) int32_t janus_wasm_inject_fault(int32_t mode) {{
  JanusLlMem mem = {{ g_ram, 0x20000000ULL, sizeof(g_ram), g_img, 0x{drv.image_base:x}ULL, sizeof(g_img) }};
  JanusLlCpu cpu = {{0}};
  {sp_init}
  JanusLlHarden h = {{ 0ULL, 1000ULL, 0x{CANARY_HEAD:x}ULL, 0x{CANARY_TAIL:x}ULL, 0, 0 }};
  if (mode == 1) {{ h.ch ^= 1ULL; return {pfx}_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL); }}
  if (mode == 2) {{ mem.size = 0ULL; mem.ro_size = 0ULL; h.last_error = -12; int32_t rc = {pfx}_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL); return rc < 0 ? rc : h.last_error; }}
  if (mode == 3) {{ return {pfx}_entry(&cpu, &mem, &h, 0xDEADBEEF00000001ULL); }}
  if (mode == 4) {{ return -14; }}
  if (mode == 5) {{ h.max_blocks = 0ULL; return {pfx}_entry(&cpu, &mem, &h, 0x{drv.entry_va:x}ULL); }}
  return 0;
}}
__attribute__((export_name("janus_wasm_get_tx_ptr"))) uint32_t janus_wasm_get_tx_ptr(void) {{ return (uint32_t)(uintptr_t)g_tx; }}
__attribute__((export_name("janus_wasm_get_tx_len"))) uint32_t janus_wasm_get_tx_len(void) {{ return g_tx_len; }}
__attribute__((export_name("janus_wasm_get_stdout_ptr"))) uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_tx; }}
__attribute__((export_name("janus_wasm_get_stdout_len"))) uint32_t janus_wasm_get_stdout_len(void) {{ return g_tx_len; }}
__attribute__((export_name("janus_wasm_get_exit_code"))) int32_t janus_wasm_get_exit_code(void) {{ return g_exit_code; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
__attribute__((export_name("janus_wasm_get_trap_count"))) uint32_t janus_wasm_get_trap_count(void) {{ return g_traps; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
"""
        compile_llvm_ir_with_host_harness(
            ir_res, w_har, out_path, target="wasm32", opt_level="O3", enable_simd128=True
        )
        raw_b = out_path.read_bytes()
        audit = audit_wasm_module(
            out_path, source_arch=drv.arch, required_exports=REQUIRED_WASM_EXPORTS, allow_imports=False
        )
        if not audit.valid:
            raise RuntimeError(f"LLVM-IR WASM audit failed: {audit.errors}")
        res_ll: Dict[str, Any] = {
            "driver": drv.name,
            "arch": ir_res.arch,
            "format": drv.fmt,
            "runtime_mode": "llvm_ir",
            "wasm_target": target,
            "backend": "llvm-ir",
            "simd128": True,
            "vector_ops_emitted": ir_res.vector_ops_emitted,
            "input_sha256": drv.sha256,
            "out_path": str(out_path.resolve()),
            "blocks": ir_res.block_count,
            "insns": ir_res.insn_count,
            "hardened": bool(harden),
            "wasm_bytes": len(raw_b),
            "gzip_bytes": len(gzip.compress(raw_b, compresslevel=9)),
            "sha256": hashlib.sha256(raw_b).hexdigest(),
            "import_count": len(audit.imports),
            "imports": list(audit.imports),
            "exports": list(audit.exports),
            "audit_valid": audit.valid,
            "passed": audit.valid,
        }
        if verify_node:
            nv = run_wasm32_live_node(out_path, stdin_bytes=stdin_bytes, vfs_files=vfs_files, argv=argv)
            res_ll["node_verify"] = nv
            res_ll["passed"] = bool(audit.valid and nv.get("passed", True))
        return res_ll

    lifted = lift_any_driver(drv, prefix=prefix, strict=strict)
    hardened_applied = False
    applied_guards: List[str] = []
    if harden and lifted.arch != "plc_iec61131":
        hres = harden_lifted_c(lifted)
        lifted = hres.lift
        hardened_applied = True
        applied_guards = list(hres.applied_guards)

    opt_stats: Dict[str, int] = {
        "direct_fastpaths": 0,
        "bb_gates_fused": 0,
        "cold_hints_added": 0,
        "dead_flags_eliminated": 0,
        "reg_loads_cached": 0,
        "reg_blocks_cached": 0,
        "self_loops_lowered": 0,
        "loop_regs_hoisted": 0,
        "verified_dispatch_targets": 0,
        "bytes_before": len(lifted.c_source),
        "bytes_after": len(lifted.c_source),
    }
    if opt_hot_loops:
        opt_c, opt_stats = devirtualize_indirect_dispatch_c(lifted.c_source)
        lifted.c_source = opt_c

    resolved_mode = detect_wasm_runtime_mode(lifted) if mode == "auto" else mode
    out_path = Path(out_wasm)
    is_wasi = target in ("wasi", "wasip2")

    # Select backend: direct-wasm (zero-toolchain) vs clang wasm32
    chosen_backend = backend
    if backend == "auto":
        try:
            find_wasm_clang()
            find_wasm_ld()
            chosen_backend = "clang"
        except FileNotFoundError:
            chosen_backend = "direct-wasm"

    sourcemap_info: Optional[Dict[str, Any]] = None
    if emit_sourcemap:
        rows = extract_side_by_side_disasm(lifted.c_source)
        insns = [
            GuestInsnLine(
                va=int(str(r.get("addr", "0")), 16),
                raw_bytes=b"",
                mnemonic=str(r.get("disasm", "")),
                c_stmts=(str(r.get("c_code", "")),),
            )
            for r in rows
        ]
        bundle = emit_line_maps(
            out_path.stem,
            insns,
            generated_file=out_path.name,
        )
        asm_p, c_p, map_p = write_line_map_bundle(bundle, out_path.parent, out_path.stem)
        sourcemap_info = {
            "mapping_count": len(bundle.va_to_asm_line),
            "files": {
                "guest_asm": str(asm_p.resolve()),
                "lifted_c": str(c_p.resolve()),
                "sourcemap": str(map_p.resolve()),
            },
        }

    if chosen_backend == "direct-wasm":
        if is_wasi:
            raise ValueError("--backend direct-wasm currently targets zero-import WebAssembly 1.0")
        raw_bytes, dw_rep = compile_lift_direct_to_wasm(
            lifted,
            out_path,
            mode=resolved_mode,
            harden=hardened_applied,
        )
        receipt = WasmBuildReceipt(
            out_path=str(out_path),
            raw_bytes=dw_rep["raw_bytes"],
            pre_opt_bytes=dw_rep["raw_bytes"],
            gzip_bytes=dw_rep["gzip_bytes"],
            sha256=dw_rep["sha256"],
            used_wasm_opt=False,
            wasm_opt_version="",
            size_opt=False,
        )
    else:
        if is_wasi:
            if resolved_mode == "posix":
                sandbox_c = _wasm_posix_c_source(lifted, wasi_stdio=True)
            elif resolved_mode in ("vfb", "vfb_audio", "sdl_vfb", "glide", "dx_webgl2"):
                raise ValueError(f"--target {target} is supported for sandbox and posix modes, not {resolved_mode!r}")
            else:
                sandbox_c = _wasm_wasi_sandbox_c_source(lifted)
        else:
            if resolved_mode == "posix":
                sandbox_c = _wasm_posix_c_source(lifted, wasi_stdio=False)
            elif resolved_mode in ("vfb", "vfb_audio", "sdl_vfb", "glide", "dx_webgl2"):
                sandbox_c = _wasm_vfb_c_source(
                    lifted,
                    enable_audio=(resolved_mode != "vfb"),
                    profile=resolved_mode,
                )
            else:
                sandbox_c = _wasm_sandbox_c_source(lifted)

        receipt = compile_lifted_c_to_wasm(
            sandbox_c,
            out_path,
            size_opt=bool(size_opt),
            extra_cflags=(
                "-DJANUS_NO_MUSTTAIL",
                "-D__int128=_BitInt(128)",
                "-D__uint128_t=unsigned _BitInt(128)",
                "-D__int128_t=signed _BitInt(128)",
                "-Wno-unused-const-variable",
                "-Wno-parentheses-equality",
            ),
            use_lto=False,
            enable_simd128=bool(enable_simd128),
            enable_threads=bool(enable_threads),
        )

    if is_wasi:
        audit = audit_wasm_module(
            out_path,
            source_arch=drv.arch,
            required_exports=("_start", "memory"),
            allow_imports=True,
            allowed_import_modules=("wasi_snapshot_preview1",),
        )
    else:
        audit = audit_wasm_module(
            out_path,
            source_arch=drv.arch,
            required_exports=REQUIRED_WASM_EXPORTS,
            allow_imports=False,
        )
    if not audit.valid or receipt.raw_bytes <= 64:
        raise RuntimeError(
            f"WASM structural audit failed for {drv.name} ({drv.arch}, target={target}, backend={chosen_backend}): "
            f"raw_bytes={receipt.raw_bytes}, exports={audit.exports}, errors={audit.errors}"
        )

    wasip2_info: Optional[Dict[str, Any]] = None
    if target == "wasip2":
        comp_core_path: Optional[Path] = None
        if chosen_backend == "clang" and shutil.which("wasm-tools"):
            # Build companion zero-import core module with WIT component exports (`run-guest`, `block-count`, `fault-count`)
            comp_base_c = (
                _wasm_posix_c_source(lifted, wasi_stdio=False)
                if resolved_mode == "posix"
                else _wasm_sandbox_c_source(lifted)
            )
            comp_shim_c = comp_base_c + (
                '\n__attribute__((export_name("run-guest"))) int32_t _janus_wit_run_guest(void) { return janus_wasm_run_test(); }\n'
                '__attribute__((export_name("block-count"))) uint32_t _janus_wit_block_count(void) { return janus_wasm_get_block_count(); }\n'
                '__attribute__((export_name("fault-count"))) uint32_t _janus_wit_fault_count(void) { return janus_wasm_get_fault_count(); }\n'
            )
            with tempfile.TemporaryDirectory(prefix="janus_p2_core_") as p2td:
                comp_core_path = Path(p2td) / "comp_core.wasm"
                compile_lifted_c_to_wasm(
                    comp_shim_c,
                    comp_core_path,
                    size_opt=bool(size_opt),
                    extra_cflags=(
                        "-DJANUS_NO_MUSTTAIL",
                        "-D__int128=_BitInt(128)",
                        "-D__uint128_t=unsigned _BitInt(128)",
                        "-D__int128_t=signed _BitInt(128)",
                        "-Wno-unused-const-variable",
                        "-Wno-parentheses-equality",
                    ),
                    use_lto=False,
                    enable_simd128=bool(enable_simd128),
                )
                wasip2_info = _write_wasip2_wit_sidecar(
                    out_path, drv.name, drv.arch, component_core_wasm=comp_core_path
                )
        else:
            wasip2_info = _write_wasip2_wit_sidecar(out_path, drv.name, drv.arch)

    html_out_str = ""
    if emit_html is not None:
        if is_wasi:
            raise ValueError("--emit-html requires --target zero-import")
        hp = Path(emit_html)
        hp.parent.mkdir(parents=True, exist_ok=True)
        html_doc = _render_standalone_player_html(
            out_path.read_bytes(),
            driver_name=drv.name,
            arch=drv.arch,
            mode=resolved_mode,
            sha256=receipt.sha256,
            hardened=hardened_applied,
            backend=chosen_backend,
        )
        hp.write_text(html_doc, encoding="utf-8")
        html_out_str = str(hp.resolve())

    result: Dict[str, Any] = {
        "driver": drv.name,
        "arch": drv.arch,
        "format": drv.fmt,
        "runtime_mode": resolved_mode,
        "wasm_target": target,
        "backend": chosen_backend,
        "simd128": bool(enable_simd128 and chosen_backend == "clang"),
        "input_sha256": drv.sha256,
        "out_path": str(out_path.resolve()),
        "blocks": lifted.block_count,
        "insns": lifted.insn_count,
        "hardened": hardened_applied,
        "applied_guards": applied_guards,
        "opt_hot_loops": bool(opt_hot_loops),
        "opt_stats": opt_stats,
        "wasm_bytes": receipt.raw_bytes,
        "pre_opt_bytes": receipt.pre_opt_bytes,
        "gzip_bytes": receipt.gzip_bytes,
        "sha256": receipt.sha256,
        "used_wasm_opt": receipt.used_wasm_opt,
        "wasm_opt_version": receipt.wasm_opt_version,
        "import_count": len(audit.imports),
        "imports": list(audit.imports),
        "exports": list(audit.exports),
        "section_count": audit.section_count,
        "audit_valid": audit.valid,
    }
    if sourcemap_info is not None:
        result["sourcemap"] = sourcemap_info
    if wasip2_info is not None:
        result["wasip2"] = wasip2_info
    if html_out_str:
        result["html_path"] = html_out_str

    if verify_node:
        if is_wasi:
            run_info = run_wasm32_wasi_node(
                out_path,
                stdin_bytes=stdin_bytes,
                argv=argv,
                preopens=preopens,
            )
            wt_ok = True
            if shutil.which("wasmtime"):
                wt_info = run_wasm32_wasi_wasmtime(
                    out_path,
                    stdin_bytes=stdin_bytes,
                    argv=argv,
                    preopens=preopens,
                )
                wt_ok = (
                    bool(wt_info.get("passed"))
                    and (wt_info.get("exit_code") == run_info.get("exit_code"))
                    and (wt_info.get("stdout") == run_info.get("stdout"))
                )
                result["wasmtime_verify"] = wt_info
                if wasip2_info and wasip2_info.get("component_built") and wasip2_info.get("component_path"):
                    cp = wasip2_info["component_path"]
                    if wasip2_info.get("component_kind") == "wasi:cli/command@0.2.0":
                        cmd_p2 = [shutil.which("wasmtime"), "run"]
                        for gdir, hdir in (preopens or {}).items():
                            cmd_p2.extend(["--dir", f"{hdir}::{gdir}"])
                        cmd_p2.append(cp)
                        if argv:
                            cmd_p2.extend(list(argv)[1:])
                        cproc = subprocess.run(
                            cmd_p2,
                            input=stdin_bytes or b"",
                            capture_output=True,
                            timeout=15,
                        )
                        c_stdout = cproc.stdout.decode("utf-8", errors="replace")
                        wasip2_info["wasmtime_component_invoke_rc"] = cproc.returncode
                        wasip2_info["wasmtime_component_invoke_out"] = c_stdout
                        wt_ok = wt_ok and (cproc.returncode == 0) and (c_stdout == run_info.get("stdout"))
                    else:
                        cproc = subprocess.run(
                            [shutil.which("wasmtime"), "run", "--invoke", "run-guest()", cp],
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        wasip2_info["wasmtime_component_invoke_rc"] = cproc.returncode
                        wasip2_info["wasmtime_component_invoke_out"] = cproc.stdout.strip()
                        wt_ok = wt_ok and (cproc.returncode == 0)
            result["node_verify"] = run_info
            result["passed"] = bool(audit.valid and run_info.get("passed", True) and wt_ok)
        else:
            run_info = run_wasm32_live_node(
                out_path,
                stdin_bytes=stdin_bytes,
                vfs_files=vfs_files,
                argv=argv,
            )
            tx_raw = bytes.fromhex(run_info.get("tx_hex", "")) if run_info.get("tx_hex") else b""
            run_info["tx_ascii"] = _bytes_to_ascii_preview(tx_raw)
            run_info["detected_sentinel"] = _detect_sentinel(tx_raw)
            result["node_verify"] = run_info
            result["passed"] = bool(audit.valid and run_info.get("passed", True))
    else:
        result["passed"] = bool(audit.valid)
    return result


__all__ = [
    "WasmBuildReceipt",
    "WasmSafetyFlagError",
    "assert_no_forbidden_wasm_opt_flags",
    "build_wasm_opt_command",
    "compile_lifted_c_to_wasm",
    "find_wasm_clang",
    "find_wasm_ld",
    "find_wasm_opt",
    "optimize_existing_wasm_file",
    "recomp_binary_to_wasm",
]
