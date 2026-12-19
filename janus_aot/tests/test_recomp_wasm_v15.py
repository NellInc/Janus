"""JANUS-AOT v1.5.0 Compiler, Wasmtime/WASIP2 Component, and Interactive C4 Mode Tests."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld, recomp_binary_to_wasm

_PKG_DIR = Path(__file__).resolve().parents[1]
_W1_DIR = _PKG_DIR / "fixtures_p84_wave1"


def _has_wasm_toolchain() -> bool:
    try:
        find_wasm_clang()
        find_wasm_ld()
    except FileNotFoundError:
        return False
    return shutil.which("node") is not None


def _has_x64_elf_toolchain() -> bool:
    return shutil.which("ld.lld") is not None


def _compile_freestanding_x64_elf(c_src: str, out_elf: Path, *, opt: str = "-O2", extra_objs: list[Path] | None = None, inc_dirs: list[Path] | None = None) -> Path:
    clang = find_wasm_clang()
    lld = shutil.which("ld.lld")
    assert lld, "ld.lld required"
    c_path = out_elf.with_suffix(".c")
    obj_path = out_elf.with_suffix(".o")
    c_path.write_text(c_src, encoding="utf-8")
    cc = [
        clang,
        "--target=x86_64-unknown-linux-gnu",
        opt,
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-pie",
        "-mno-sse",
        "-mno-sse2",
        "-mno-mmx",
        "-mno-red-zone",
    ]
    for d in (inc_dirs or []):
        cc.extend(["-I", str(d)])
    cc.extend(["-c", str(c_path), "-o", str(obj_path)])
    subprocess.run(cc, check=True)
    ld_cmd = [
        lld,
        "-m", "elf_x86_64",
        "--no-pie",
        "--image-base=0x400000",
        "-Ttext=0x401000",
        "-e", "_start",
        "-o", str(out_elf),
        str(obj_path),
    ]
    for o in (extra_objs or []):
        ld_cmd.append(str(o))
    subprocess.run(ld_cmd, check=True)
    return out_elf


@pytest.mark.fast
def test_v15_wasip2_component_build_validate_and_wasmtime_parity(tmp_path: Path) -> None:
    if not (_has_wasm_toolchain() and _has_x64_elf_toolchain()):
        pytest.skip("clang/wasm-ld/ld.lld/node required")
    if not (shutil.which("wasm-tools") and shutil.which("wasmtime")):
        pytest.skip("wasm-tools and wasmtime required for WASIP2 component test")

    src = r"""
#include <stdint.h>
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    int64_t fd = sc4(257, -100, (int64_t)(uintptr_t)"msg.txt", 0, 0);
    char buf[64];
    int64_t n = (fd >= 0) ? sc4(0, fd, (int64_t)(uintptr_t)buf, 60, 0) : 0;
    if (fd >= 0) sc4(3, fd, 0, 0, 0);
    const char *pfx = "WASIP2-OK:";
    sc4(1, 1, (int64_t)(uintptr_t)pfx, 10, 0);
    if (n > 0) sc4(1, 1, (int64_t)(uintptr_t)buf, n, 0);
    sc4(1, 1, (int64_t)(uintptr_t)"\n", 1, 0);
    sc4(60, 0, 0, 0, 0);
}
"""
    elf_p = _compile_freestanding_x64_elf(src, tmp_path / "wasip2_guest.elf")
    host_dir = tmp_path / "host_preopen"
    host_dir.mkdir()
    (host_dir / "msg.txt").write_text("hello-wasmtime-v15", encoding="utf-8")

    out_wasm = tmp_path / "wasip2_guest.wasm"
    rep = recomp_binary_to_wasm(
        elf_p,
        out_wasm,
        mode="posix",
        target="wasip2",
        harden=True,
        size_opt=True,
        verify_node=True,
        preopens={"/": str(host_dir)},
    )
    assert rep["passed"] is True
    assert rep["node_verify"]["stdout"] == "WASIP2-OK:hello-wasmtime-v15\n"
    assert "wasmtime_verify" in rep
    assert rep["wasmtime_verify"]["passed"] is True
    assert rep["wasmtime_verify"]["stdout"] == rep["node_verify"]["stdout"]
    w2 = rep["wasip2"]
    assert w2["component_built"] is True
    assert w2["component_validated"] is True
    assert w2["component_bytes"] > 200
    assert w2["wasmtime_component_invoke_rc"] == 0
    assert Path(w2["component_path"]).is_file()


@pytest.mark.fast
def test_v15_upstream_xxhash_and_zlib_zero_import_vs_wasi_wasmtime(tmp_path: Path) -> None:
    if not (_has_wasm_toolchain() and _has_x64_elf_toolchain()):
        pytest.skip("clang/wasm-ld/ld.lld/node required")
    xxh_h = _W1_DIR / "xxhash" / "xxhash.h"
    if not xxh_h.is_file():
        pytest.skip("vendored xxhash fixture absent")

    # Minimal freestanding headers for unmodified upstream BSD-2 xxhash.h
    inc = tmp_path / "inc"
    inc.mkdir()
    shutil.copyfile(xxh_h, inc / "xxhash.h")
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void *memcpy(void *d, const void *s, size_t n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;for(size_t i=0;i<n;++i)a[i]=b[i];return d;}\n"
        "static inline void *memset(void *d, int c, size_t n){unsigned char *a=(unsigned char*)d;for(size_t i=0;i<n;++i)a[i]=(unsigned char)c;return d;}\n"
        "static inline int memcmp(const void *p, const void *q, size_t n){const unsigned char *a=(const unsigned char*)p,*b=(const unsigned char*)q;for(size_t i=0;i<n;++i){if(a[i]!=b[i])return a[i]-b[i];}return 0;}\n",
        encoding="utf-8",
    )
    src = r"""
#include <stdint.h>
#include <stddef.h>
#define XXH_INLINE_ALL
#define XXH_NO_STDLIB
#include "xxhash.h"
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    int64_t fd = sc4(257, -100, (int64_t)(uintptr_t)"input.dat", 0, 0);
    unsigned char buf[128];
    int64_t n = (fd >= 0) ? sc4(0, fd, (int64_t)(uintptr_t)buf, sizeof(buf), 0) : 0;
    if (fd >= 0) sc4(3, fd, 0, 0, 0);
    uint32_t h = XXH32(buf, (size_t)(n > 0 ? n : 0), 0x15002026u);
    char out[24];
    const char *pfx = "XXH32:";
    int k = 0;
    for (int i = 0; pfx[i]; ++i) out[k++] = pfx[i];
    const char *hex = "0123456789abcdef";
    for (int sh = 28; sh >= 0; sh -= 4) out[k++] = hex[(h >> sh) & 0xFu];
    out[k++] = '\n';
    sc4(1, 1, (int64_t)(uintptr_t)out, k, 0);
    sc4(60, 0, 0, 0, 0);
}
"""
    elf_p = _compile_freestanding_x64_elf(src, tmp_path / "xxh_cli.elf", opt="-O1", inc_dirs=[inc])
    payload = b"JANUS-AOT v1.5.0 upstream xxHash32 cross-runtime verification!"

    w_zi = tmp_path / "xxh_zi.wasm"
    r_zi = recomp_binary_to_wasm(
        elf_p, w_zi, mode="posix", target="zero-import", harden=True, size_opt=True, verify_node=True,
        vfs_files={"input.dat": payload},
    )
    assert r_zi["passed"] is True and r_zi["import_count"] == 0
    assert r_zi["node_verify"]["stdout"].startswith("XXH32:")

    hdir = tmp_path / "xxh_host"
    hdir.mkdir()
    (hdir / "input.dat").write_bytes(payload)
    w_wasi = tmp_path / "xxh_wasi.wasm"
    r_wasi = recomp_binary_to_wasm(
        elf_p, w_wasi, mode="posix", target="wasi", harden=True, size_opt=True, verify_node=True,
        preopens={"/": str(hdir)},
    )
    assert r_wasi["passed"] is True
    assert r_wasi["node_verify"]["stdout"] == r_zi["node_verify"]["stdout"]
    if shutil.which("wasmtime"):
        assert r_wasi["wasmtime_verify"]["stdout"] == r_zi["node_verify"]["stdout"]


@pytest.mark.fast
def test_v15_c4_interactive_modes_sdl_vfb_glide_and_dx_webgl2(tmp_path: Path) -> None:
    if not (_has_wasm_toolchain() and _has_x64_elf_toolchain()):
        pytest.skip("clang/wasm-ld/ld.lld/node required")

    # Compile a real x86-64 guest ELF64 that renders live RGBA32 pixels (0xF0000000),
    # reads input/tick MMIO (0xF0040000), and synthesizes 44.1 kHz stereo PCM audio (0xF0050000).
    gfx_src = r"""
#include <stdint.h>
void _start(void) {
    volatile uint32_t *fb = (volatile uint32_t *)(uintptr_t)0xF0000000ull;
    volatile uint32_t *ctrl = (volatile uint32_t *)(uintptr_t)0xF0040000ull;
    volatile int16_t *pcm = (volatile int16_t *)(uintptr_t)0xF0050000ull;
    uint32_t frame = ctrl[0];
    uint32_t keys = ctrl[1];
    for (uint32_t y = 0; y < 32u; ++y) {
        for (uint32_t x = 0; x < 64u; ++x) {
            uint32_t r = (x * 4u + frame * 7u + keys * 13u) & 255u;
            uint32_t g = (y * 8u) & 255u;
            uint32_t b = 180u;
            fb[y * 320u + x] = 0xFF000000u | (b << 16) | (g << 8) | r;
        }
    }
    for (uint32_t i = 0; i < 735u; ++i) {
        int16_t s = ((i & 31u) < 16u) ? 6000 : -6000;
        pcm[i * 2u] = s;
        pcm[i * 2u + 1u] = s;
    }
}
"""
    gfx_elf = _compile_freestanding_x64_elf(gfx_src, tmp_path / "c4_gfx_guest.elf", opt="-O2")

    for mode, expected_id, extra_export, html_marker in (
        ("sdl_vfb", 2, "janus_wasm_set_input", "navigator.getGamepads"),
        ("glide", 3, "janus_wasm_get_glide_fifo_ptr", "btn-dither"),
        ("dx_webgl2", 4, "janus_wasm_get_dx_cmd_ptr", "webgl2"),
    ):
        out_w = tmp_path / f"gfx_{mode}.wasm"
        out_h = tmp_path / f"gfx_{mode}.html"
        rep = recomp_binary_to_wasm(
            gfx_elf,
            out_w,
            mode=mode,
            harden=True,
            size_opt=True,
            emit_html=out_h,
            verify_node=True,
        )
        assert rep["passed"] is True, f"Mode {mode} failed: {rep}"
        assert rep["import_count"] == 0
        assert rep["runtime_mode"] == mode
        assert rep["node_verify"]["fb_nonzero_pixels"] >= 2048
        assert rep["node_verify"]["audio_rms_x1000"] > 0
        assert extra_export in rep["exports"], f"Missing {extra_export} in {mode} exports"
        assert "janus_wasm_get_audio_ptr" in rep["exports"]
        assert "janus_wasm_set_input" in rep["exports"]
        chk = subprocess.check_output(
            [
                "node",
                "-e",
                f"const fs=require('fs');(async()=>{{const {{instance}}=await WebAssembly.instantiate(fs.readFileSync({json.dumps(str(out_w))}),{{}});const e=instance.exports;e.janus_wasm_set_input(5,120,80,1);console.log(e.janus_wasm_get_profile_id());}})();",
            ],
            text=True,
        ).strip()
        assert int(chk) == expected_id
        html_txt = out_h.read_text(encoding="utf-8")
        assert rep["sha256"] in html_txt
        assert html_marker in html_txt
        m_b64 = re.search(r'const WASM_B64 = "([A-Za-z0-9+/=]+)";', html_txt)
        assert m_b64 and hashlib.sha256(base64.b64decode(m_b64.group(1))).hexdigest() == rep["sha256"]
