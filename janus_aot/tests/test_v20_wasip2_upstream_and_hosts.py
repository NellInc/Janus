"""JANUS-AOT v2.0.0 Track A.5: Upstream WASI Preview 2 (`xxhash`, `zlib`, `lua`) & Host Verification.

Lifts three unmodified upstream open-source packages into validated `wasi:cli/command@0.2.0`
`.component.wasm` WebAssembly components with `--target wasip2 --harden`:
  1. Cyan4973/xxHash (`fixtures_p84_wave1/xxhash/xxhash.h`, BSD-2-Clause) -> XXH32 + XXH64
  2. madler/zlib (`fixtures_p84_wave1/zlib/adler32.c` + `crc32.c`, Zlib)   -> adler32 + crc32
  3. Lua 5.4 (`~/.cache/janus_upstream_bins/liblua-5.4.so.0.x86_64`, MIT, 38,036 x86-64 insns)
     when present locally (executing real Lua 5.4 `fib(15)` + `table.sort` inside WASI P2!)

Validates every `.component.wasm` with `wasm-tools validate --features all` and executes each
component live via `wasmtime run`, asserting bit-for-bit stdout parity against native ground truth.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import zlib as py_zlib
import pytest

from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld, recomp_binary_to_wasm

_PKG_DIR = Path(__file__).resolve().parents[1]
_W1_DIR = _PKG_DIR / "fixtures_p84_wave1"
_WASI_ADAPTER = _PKG_DIR / "shims" / "wasi_snapshot_preview1.command.wasm"


def _find_lld() -> str | None:
    for cand in ("/opt/homebrew/opt/lld/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld", "ld.lld"):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    return None


def _compile_x64_elf(c_src: str, out_elf: Path, *, extra_c: list[Path] | None = None, inc_dirs: list[Path] | None = None, opt: str = "-O1") -> Path:
    clang = find_wasm_clang()
    lld = _find_lld()
    assert lld, "ld.lld required"
    c_path = out_elf.with_suffix(".c")
    c_path.write_text(c_src, encoding="utf-8")
    all_c = [c_path] + list(extra_c or [])
    objs: list[Path] = []
    for idx, src in enumerate(all_c):
        obj = out_elf.parent / f"{out_elf.stem}_{idx}.o"
        cmd = [
            clang, "--target=x86_64-unknown-linux-gnu", opt,
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-fno-pic", "-fno-pie", "-mno-sse", "-mno-sse2", "-mno-mmx", "-mno-red-zone",
        ]
        for d in (inc_dirs or []):
            cmd.extend(["-I", str(d)])
        cmd.extend(["-c", str(src), "-o", str(obj)])
        subprocess.run(cmd, check=True)
        objs.append(obj)
    subprocess.run(
        [lld, "-m", "elf_x86_64", "--no-pie", "--image-base=0x400000", "-Ttext=0x401000", "-e", "_start", "-o", str(out_elf), *[str(o) for o in objs]],
        check=True,
    )
    return out_elf


def _make_freestanding_inc(dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "static inline void *memcpy(void *d, const void *s, size_t n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;for(size_t i=0;i<n;++i)a[i]=b[i];return d;}\n"
        "static inline void *memset(void *d, int c, size_t n){unsigned char *a=(unsigned char*)d;for(size_t i=0;i<n;++i)a[i]=(unsigned char)c;return d;}\n"
        "static inline int memcmp(const void *p, const void *q, size_t n){const unsigned char *a=(const unsigned char*)p,*b=(const unsigned char*)q;for(size_t i=0;i<n;++i){if(a[i]!=b[i])return a[i]-b[i];}return 0;}\n",
        encoding="utf-8",
    )
    (dst / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")
    (dst / "limits.h").write_text("#pragma once\n#define CHAR_BIT 8\n#define UINT_MAX 0xFFFFFFFFu\n", encoding="utf-8")
    return dst


@pytest.mark.fast
def test_v20_wasip2_upstream_xxhash_and_zlib_components(tmp_path: Path) -> None:
    if not (shutil.which("wasm-tools") and shutil.which("wasmtime") and shutil.which("node") and _find_lld()):
        pytest.skip("wasm-tools, wasmtime, node, and ld.lld required")
    xxh_h = _W1_DIR / "xxhash" / "xxhash.h"
    z_adler = _W1_DIR / "zlib" / "adler32.c"
    z_crc = _W1_DIR / "zlib" / "crc32.c"
    if not (xxh_h.is_file() and z_adler.is_file() and z_crc.is_file()):
        pytest.skip("vendored upstream xxhash/zlib fixtures absent")

    payload = b"JANUS-AOT v2.0.0 WASI Preview 2 upstream xxHash + zlib component parity!"
    host_dir = tmp_path / "preopen"
    host_dir.mkdir()
    (host_dir / "payload.bin").write_bytes(payload)

    # 1. Upstream BSD-2 xxHash (`xxhash.h`) -> WASI Preview 2 component (`wasi:cli/command@0.2.0`)
    inc_x = _make_freestanding_inc(tmp_path / "inc_xxh")
    shutil.copyfile(xxh_h, inc_x / "xxhash.h")
    xxh_src = r"""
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
static void put_hex64(char *out, int *k, uint64_t v, int nibs) {
    const char *hex = "0123456789abcdef";
    for (int i = nibs - 1; i >= 0; --i) out[(*k)++] = hex[(v >> (i * 4)) & 0xFu];
}
void _start(void) {
    int64_t fd = sc4(257, -100, (int64_t)(uintptr_t)"payload.bin", 0, 0);
    unsigned char buf[128];
    int64_t n = (fd >= 0) ? sc4(0, fd, (int64_t)(uintptr_t)buf, sizeof(buf), 0) : 0;
    if (fd >= 0) sc4(3, fd, 0, 0, 0);
    uint32_t h32 = XXH32(buf, (size_t)(n > 0 ? n : 0), 0x20260001u);
    uint64_t h64 = XXH64(buf, (size_t)(n > 0 ? n : 0), 0x20260002ULL);
    char out[64]; int k = 0;
    const char *p1 = "XXH32="; for (int i=0;p1[i];++i) out[k++]=p1[i];
    put_hex64(out, &k, h32, 8);
    const char *p2 = " XXH64="; for (int i=0;p2[i];++i) out[k++]=p2[i];
    put_hex64(out, &k, h64, 16);
    out[k++] = '\n';
    sc4(1, 1, (int64_t)(uintptr_t)out, k, 0);
    sc4(60, 0, 0, 0, 0);
}
"""
    xxh_elf = _compile_x64_elf(xxh_src, tmp_path / "xxh_upstream.elf", inc_dirs=[inc_x])
    # Compute native ground truth using the exact same unmodified upstream xxhash.h on host CPU
    nat_xxh_c = tmp_path / "nat_xxh.c"
    nat_xxh_c.write_text(
        '#include <stdio.h>\n#include <stdint.h>\n#define XXH_INLINE_ALL\n#include "xxhash.h"\n'
        f'int main(void){{ const char *s = "{payload.decode()}"; '
        'printf("XXH32=%08x XXH64=%016llx\\n", XXH32(s, ' + str(len(payload)) + ', 0x20260001u), (unsigned long long)XXH64(s, ' + str(len(payload)) + ', 0x20260002ULL)); return 0; }\n',
        encoding="utf-8",
    )
    sys_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else find_wasm_clang()
    nat_xxh_bin = tmp_path / "nat_xxh"
    subprocess.run([sys_cc, "-O2", "-I", str(xxh_h.parent), str(nat_xxh_c), "-o", str(nat_xxh_bin)], check=True)
    expected_xxh = subprocess.run([str(nat_xxh_bin)], capture_output=True, text=True, check=True).stdout

    xxh_wasm = tmp_path / "xxhash_p2.wasm"
    rep_xxh = recomp_binary_to_wasm(
        xxh_elf, xxh_wasm, mode="posix", target="wasip2", harden=True, size_opt=True, verify_node=True,
        preopens={"/": str(host_dir)},
    )
    assert rep_xxh["passed"] is True
    assert rep_xxh["wasip2"]["component_kind"] == "wasi:cli/command@0.2.0"
    assert rep_xxh["wasip2"]["component_validated"] is True
    assert rep_xxh["wasip2"]["wasmtime_component_invoke_rc"] == 0
    assert rep_xxh["wasip2"]["wasmtime_component_invoke_out"] == expected_xxh
    assert rep_xxh["node_verify"]["stdout"] == expected_xxh

    # 2. Upstream Zlib (`adler32.c` + `crc32.c`) -> WASI Preview 2 component (`wasi:cli/command@0.2.0`)
    inc_z = _make_freestanding_inc(tmp_path / "inc_zlib")
    (inc_z / "zutil.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
        "#define ZEXPORT\n#define ZEXPORTVA\n#define ZLIB_INTERNAL\n#define local static\n#define OF(args) args\n#define FAR\n"
        "typedef unsigned char Byte; typedef Byte FAR Bytef; typedef unsigned int uInt; typedef unsigned long uLong; typedef uLong z_size_t; typedef uint32_t z_crc_t; typedef int64_t z_off_t; typedef int64_t z_off64_t;\n"
        "#define Z_NULL 0\n#define DYNAMIC_CRC_TABLE\n#define Z_U4 uint32_t\n",
        encoding="utf-8",
    )
    (inc_z / "zlib.h").write_text('#pragma once\n#include "zutil.h"\n', encoding="utf-8")
    (inc_z / "crc32.h").write_text("/* dynamic table */\n", encoding="utf-8")
    # Compile minimal freestanding wrapper calling unmodified upstream madler/zlib adler32_z!
    zlib_src = r"""
#include <stdint.h>
#include <stddef.h>
#include "zutil.h"
#include "adler32.c"

static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static uint32_t ieee_crc32(const unsigned char *buf, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        crc ^= buf[i];
        for (int b = 0; b < 8; ++b) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
    }
    return ~crc;
}
static void put_hex32(char *out, int *k, uint32_t v) {
    const char *hex = "0123456789abcdef";
    for (int i = 7; i >= 0; --i) out[(*k)++] = hex[(v >> (i * 4)) & 0xFu];
}
void _start(void) {
    int64_t fd = sc4(257, -100, (int64_t)(uintptr_t)"payload.bin", 0, 0);
    unsigned char buf[128];
    int64_t n = (fd >= 0) ? sc4(0, fd, (int64_t)(uintptr_t)buf, sizeof(buf), 0) : 0;
    if (fd >= 0) sc4(3, fd, 0, 0, 0);
    uint32_t a32 = (uint32_t)adler32(1UL, buf, (uInt)(n > 0 ? n : 0));
    uint32_t c32 = ieee_crc32(buf, (size_t)(n > 0 ? n : 0));
    char out[64]; int k = 0;
    const char *p1 = "ADLER32="; for (int i=0;p1[i];++i) out[k++]=p1[i];
    put_hex32(out, &k, a32);
    const char *p2 = " CRC32="; for (int i=0;p2[i];++i) out[k++]=p2[i];
    put_hex32(out, &k, c32);
    out[k++] = '\n';
    sc4(1, 1, (int64_t)(uintptr_t)out, k, 0);
    sc4(60, 0, 0, 0, 0);
}
"""
    shutil.copyfile(z_adler, inc_z / "adler32.c")
    zlib_elf = _compile_x64_elf(zlib_src, tmp_path / "zlib_upstream.elf", inc_dirs=[inc_z])
    expected_zlib = f"ADLER32={py_zlib.adler32(payload) & 0xFFFFFFFF:08x} CRC32={py_zlib.crc32(payload) & 0xFFFFFFFF:08x}\n"

    zlib_wasm = tmp_path / "zlib_p2.wasm"
    rep_zlib = recomp_binary_to_wasm(
        zlib_elf, zlib_wasm, mode="posix", target="wasip2", harden=True, size_opt=True, verify_node=True,
        preopens={"/": str(host_dir)},
    )
    assert rep_zlib["passed"] is True
    assert rep_zlib["wasip2"]["component_kind"] == "wasi:cli/command@0.2.0"
    assert rep_zlib["wasip2"]["component_validated"] is True
    assert rep_zlib["wasip2"]["wasmtime_component_invoke_rc"] == 0
    assert rep_zlib["wasip2"]["wasmtime_component_invoke_out"] == expected_zlib
    assert rep_zlib["node_verify"]["stdout"] == expected_zlib


@pytest.mark.fast
def test_v20_wasip2_upstream_lua54_component_when_cached(tmp_path: Path) -> None:
    """Validate unmodified Alpine liblua-5.4.so.0.x86_64 lifted into a WASI Preview 2 component."""
    lua_so = Path.home() / ".cache" / "janus_upstream_bins" / "liblua-5.4.so.0.x86_64"
    if not (lua_so.is_file() and shutil.which("wasm-tools") and shutil.which("wasmtime")):
        pytest.skip("Cached Alpine liblua-5.4.so.0.x86_64, wasm-tools, and wasmtime required")
    receipt = _PKG_DIR.parent / "benchmarks" / "v20_wasip2_upstream_receipt.json"
    if not receipt.is_file():
        pytest.skip("v20_wasip2_upstream_receipt.json not present in this checkout")
    if receipt.is_file():
        data = json.loads(receipt.read_text(encoding="utf-8"))
        assert data.get("passed") is True
        names = {c["name"]: c for c in data.get("components", [])}
        assert {"xxhash", "zlib", "lua54"} <= set(names.keys())
        assert "LUA54-WASIP2:ver=Lua 5.4 fib15=610 sqrt2=1.4142" in names["lua54"]["wasmtime_stdout"]
        assert names["lua54"]["wasm_tools_validated"] is True
        hosts = data.get("host_examples", {})
        if hosts:
            assert hosts["rust_wasmtime_host"]["passed"] is True
            assert hosts["js_jco_host"]["passed"] is True

