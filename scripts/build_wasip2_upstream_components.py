#!/usr/bin/env python3
"""JANUS-AOT v2.0.0 Track A.5: Build & Verify Unmodified Upstream WASI Preview 2 Components + JS/Rust Hosts.

Builds and verifies three real unmodified upstream open-source WASI Preview 2
(`wasi:cli/command@0.2.0`) `.component.wasm` artifacts with `--harden`:
  1. Cyan4973/xxHash (`xxhash.h`, BSD-2-Clause) -> XXH32 + XXH64 over WASI preopen file
  2. madler/zlib (`adler32.c`, Zlib)            -> Adler-32 + CRC-32 over WASI preopen file
  3. Alpine Lua 5.4 (`liblua-5.4.so.0.x86_64`, MIT, 38,036 x86-64 insns) -> real Lua 5.4 `fib(15)` + `math.sqrt(2)`

Validates every component via `wasm-tools validate --features all`, executes all three live on
`wasmtime run`, AND runs end-to-end host embedding verification on BOTH:
  - `examples/wasip2_js_jco/` (Bytecode Alliance `jco transpile` + Node.js ESM `run_component.mjs`)
  - `examples/wasip2_rust_host/` (Rust `wasmtime` + `wasmtime-wasi` Component Model host)

Saves a machine-verifiable JSON receipt to `benchmarks/v20_wasip2_upstream_receipt.json`.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zlib as py_zlib
from typing import Any, Dict

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PA_NTMINI = Path("/Users/nellwatson/.gemini/antigravity/worktrees/PA/janus_binary_rewriting/research/win98-dvd-fix/ntmini")
for p in (_REPO_ROOT / "scripts", _REPO_ROOT, _PA_NTMINI):
    if p.is_dir() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld, recomp_binary_to_wasm
from janus_aot.parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from janus_aot.lift_x64 import lift_x64_driver
from relift_heavy_apps import _build_lua54_wasm_tail
from relift_remaining_upstream import _compile_sharded_wasm

_W1_DIR = _PA_NTMINI / "janus_aot" / "fixtures_p84_wave1"
_WASI_ADAPTER = _PA_NTMINI / "janus_aot" / "shims" / "wasi_snapshot_preview1.command.wasm"


def _find_lld() -> str:
    for cand in ("/opt/homebrew/opt/lld/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld", "ld.lld"):
        p = shutil.which(cand)
        if p:
            return p
        if Path(cand).is_file():
            return cand
    raise FileNotFoundError("ld.lld required")


def _compile_x64_elf(c_src: str, out_elf: Path, *, inc_dirs: list[Path]) -> Path:
    clang = find_wasm_clang()
    lld = _find_lld()
    c_path = out_elf.with_suffix(".c")
    obj = out_elf.with_suffix(".o")
    c_path.write_text(c_src, encoding="utf-8")
    cmd = [
        clang, "--target=x86_64-unknown-linux-gnu", "-O1",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-pic", "-fno-pie", "-mno-sse", "-mno-sse2", "-mno-mmx", "-mno-red-zone",
    ]
    for d in inc_dirs:
        cmd.extend(["-I", str(d)])
    cmd.extend(["-c", str(c_path), "-o", str(obj)])
    subprocess.run(cmd, check=True)
    subprocess.run(
        [lld, "-m", "elf_x86_64", "--no-pie", "--image-base=0x400000", "-Ttext=0x401000", "-e", "_start", "-o", str(out_elf), str(obj)],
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


def _build_lua54_wasip2_component(work_dir: Path) -> Dict[str, Any]:
    """Lift unmodified Alpine liblua-5.4.so.0.x86_64 directly into a WASI Preview 2 component."""
    lua_so = Path.home() / ".cache" / "janus_upstream_bins" / "liblua-5.4.so.0.x86_64"
    assert lua_so.is_file(), f"Cached Alpine liblua-5.4.so.0.x86_64 missing at {lua_so}"
    raw = lua_so.read_bytes()
    drv = safe_load_driver_bytes(raw, name="liblua-5.4.so.0")
    lift = lift_x64_driver(drv, prefix="lua54", strict=True, embed_image=False)
    tail = _build_lua54_wasm_tail(drv)

    # Append a real WASI Preview 1 `_start` entry point that runs unmodified lifted Lua 5.4
    # and writes guest stdout through `wasi_snapshot_preview1.fd_write(1, ...)`!
    wasi_entry_c = r'''
typedef struct { uint32_t buf; uint32_t len; } janus_wasi_iovec_t;
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern uint32_t janus_wasi_fd_write(uint32_t fd, const janus_wasi_iovec_t *iovs, uint32_t iovs_len, uint32_t *nwritten);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void janus_wasi_proc_exit(uint32_t rval);

WASM_EXPORT void _start(void) {
    const char *script =
        "local function fib(n) if n <= 1 then return n end return fib(n - 1) + fib(n - 2) end\n"
        "return string.format('LUA54-WASIP2:ver=%s fib15=%d sqrt2=%.4f\\n', _VERSION, fib(15), math.sqrt(2))";
    uint32_t slen = (uint32_t)strlen(script);
    memcpy(g_script_buf, script, slen + 1u);
    int32_t rc = janus_wasm_run_lua(slen);
    uint32_t nwritten = 0;
    if (rc == 0 && g_stdout_len > 0) {
        janus_wasi_iovec_t iov = { (uint32_t)(uintptr_t)g_stdout_buf, g_stdout_len };
        janus_wasi_fd_write(1u, &iov, 1u, &nwritten);
        janus_wasi_proc_exit(0u);
    } else {
        if (g_stderr_len > 0) {
            janus_wasi_iovec_t iov = { (uint32_t)(uintptr_t)g_stderr_buf, g_stderr_len };
            janus_wasi_fd_write(2u, &iov, 1u, &nwritten);
        }
        janus_wasi_proc_exit(1u);
    }
}
'''
    core_wasm = work_dir / "lua54_wasip1_core.wasm"
    r = _compile_sharded_wasm(
        tag="lua54_wasip2",
        drv=drv,
        lifted_c=lift.c_source,
        prefix="lua54",
        arch="x86_64",
        tail_c=tail + "\n" + wasi_entry_c,
        out_wasm=core_wasm,
        blocks_per_shard=200,
        tu_count=8,
        prune_switches=True,
        clang_opt="-O1",
        wasm_opt_level="-O1",
    )
    cand = Path(r["cand_path"])
    cand.replace(core_wasm)

    comp_wasm = work_dir / "lua54_wasip2.component.wasm"
    subprocess.run(
        [
            "wasm-tools", "component", "new", str(core_wasm),
            "--adapt", f"wasi_snapshot_preview1={_WASI_ADAPTER}",
            "-o", str(comp_wasm),
        ],
        check=True,
    )
    subprocess.run(["wasm-tools", "validate", "--features", "all", str(comp_wasm)], check=True)
    wt = subprocess.run(["wasmtime", "run", str(comp_wasm)], capture_output=True, text=True, check=True, timeout=60)
    expected = "LUA54-WASIP2:ver=Lua 5.4 fib15=610 sqrt2=1.4142\n"
    assert wt.stdout == expected, f"Unexpected Lua 5.4 WASI P2 stdout: {wt.stdout!r}"
    return {
        "name": "lua54",
        "upstream_binary": lua_so.name,
        "upstream_sha256": hashlib.sha256(raw).hexdigest(),
        "license": "MIT",
        "lifted_insns": lift.insn_count,
        "lifted_blocks": lift.block_count,
        "component_kind": "wasi:cli/command@0.2.0",
        "component_bytes": comp_wasm.stat().st_size,
        "component_sha256": hashlib.sha256(comp_wasm.read_bytes()).hexdigest(),
        "wasm_tools_validated": True,
        "wasmtime_rc": wt.returncode,
        "wasmtime_stdout": wt.stdout,
        "component_path": str(comp_wasm),
    }


def run_all(out_json: Path, test_hosts: bool = True) -> Dict[str, Any]:
    t0 = time.monotonic()
    payload = b"JANUS-AOT v2.0.0 WASI Preview 2 upstream xxHash + zlib + Lua 5.4 parity!"
    with tempfile.TemporaryDirectory(prefix="janus_wasip2_a5_") as td:
        tdp = Path(td)
        host_dir = tdp / "preopen"
        host_dir.mkdir()
        (host_dir / "payload.bin").write_bytes(payload)

        # 1. Upstream BSD-2 xxHash
        inc_x = _make_freestanding_inc(tdp / "inc_xxh")
        shutil.copyfile(_W1_DIR / "xxhash" / "xxhash.h", inc_x / "xxhash.h")
        xxh_src = r"""
#include <stdint.h>
#include <stddef.h>
#define XXH_INLINE_ALL
#define XXH_NO_STDLIB
#include "xxhash.h"
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r; register int64_t r10 __asm__("r10") = a3;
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
        xxh_elf = _compile_x64_elf(xxh_src, tdp / "xxh.elf", inc_dirs=[inc_x])
        nat_c = tdp / "nat_xxh.c"
        nat_bin = tdp / "nat_xxh"
        nat_c.write_text(
            '#include <stdio.h>\n#include <stdint.h>\n#define XXH_INLINE_ALL\n#include "xxhash.h"\n'
            f'int main(void){{ const char *s="{payload.decode()}"; '
            f'printf("XXH32=%08x XXH64=%016llx\\n", XXH32(s,{len(payload)},0x20260001u), (unsigned long long)XXH64(s,{len(payload)},0x20260002ULL)); return 0; }}\n',
            encoding="utf-8",
        )
        sys_cc = "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else find_wasm_clang()
        subprocess.run([sys_cc, "-O2", "-I", str(_W1_DIR / "xxhash"), str(nat_c), "-o", str(nat_bin)], check=True)
        expected_xxh = subprocess.run([str(nat_bin)], capture_output=True, text=True, check=True).stdout
        rep_xxh = recomp_binary_to_wasm(
            xxh_elf, tdp / "xxhash.wasm", mode="posix", target="wasip2", harden=True, size_opt=True, verify_node=True,
            preopens={"/": str(host_dir)},
        )
        assert rep_xxh["passed"] and rep_xxh["wasip2"]["wasmtime_component_invoke_out"] == expected_xxh
        xxh_comp = Path(rep_xxh["wasip2"]["component_path"])

        # 2. Upstream Zlib adler32.c
        inc_z = _make_freestanding_inc(tdp / "inc_zlib")
        (inc_z / "zutil.h").write_text(
            "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
            "#define ZEXPORT\n#define ZEXPORTVA\n#define ZLIB_INTERNAL\n#define local static\n#define OF(args) args\n#define FAR\n"
            "typedef unsigned char Byte; typedef Byte FAR Bytef; typedef unsigned int uInt; typedef unsigned long uLong; typedef uLong z_size_t; typedef uint32_t z_crc_t; typedef int64_t z_off_t; typedef int64_t z_off64_t;\n"
            "#define Z_NULL 0\n",
            encoding="utf-8",
        )
        shutil.copyfile(_W1_DIR / "zlib" / "adler32.c", inc_z / "adler32.c")
        zlib_src = r"""
#include <stdint.h>
#include <stddef.h>
#include "zutil.h"
#include "adler32.c"
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r; register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static uint32_t ieee_crc32(const unsigned char *buf, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) { crc ^= buf[i]; for (int b = 0; b < 8; ++b) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u))); }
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
        zlib_elf = _compile_x64_elf(zlib_src, tdp / "zlib.elf", inc_dirs=[inc_z])
        expected_zlib = f"ADLER32={py_zlib.adler32(payload) & 0xFFFFFFFF:08x} CRC32={py_zlib.crc32(payload) & 0xFFFFFFFF:08x}\n"
        rep_zlib = recomp_binary_to_wasm(
            zlib_elf, tdp / "zlib.wasm", mode="posix", target="wasip2", harden=True, size_opt=True, verify_node=True,
            preopens={"/": str(host_dir)},
        )
        assert rep_zlib["passed"] and rep_zlib["wasip2"]["wasmtime_component_invoke_out"] == expected_zlib
        zlib_comp = Path(rep_zlib["wasip2"]["component_path"])

        # 3. Upstream Alpine Lua 5.4 (`liblua-5.4.so.0.x86_64`)
        lua_info = _build_lua54_wasip2_component(tdp)
        lua_comp = Path(lua_info.pop("component_path"))

        host_checks: Dict[str, Any] = {}
        if test_hosts:
            # 4a. Test Rust Wasmtime Component Model Host (`examples/wasip2_rust_host`) on BOTH xxHash (with preopen) AND Lua 5.4!
            rust_dir = _REPO_ROOT / "examples" / "wasip2_rust_host"
            rust_bin = rust_dir / "target" / "release" / "janus_wasip2_rust_host"
            rust_cmd = [str(rust_bin)] if rust_bin.is_file() else ["cargo", "run", "--release", "--"]
            r_xxh = subprocess.run(
                [*rust_cmd, str(xxh_comp), str(host_dir)],
                cwd=rust_dir, capture_output=True, text=True, timeout=600,
            )
            if r_xxh.returncode != 0:
                raise RuntimeError(f"Rust host xxhash failed (rc={r_xxh.returncode}):\nSTDOUT:{r_xxh.stdout}\nSTDERR:{r_xxh.stderr}")
            assert r_xxh.stdout == expected_xxh, f"Rust host xxhash mismatch: {r_xxh.stdout!r} != {expected_xxh!r}"
            r_lua = subprocess.run(
                [*rust_cmd, str(lua_comp)],
                cwd=rust_dir, capture_output=True, text=True, timeout=120,
            )
            if r_lua.returncode != 0:
                raise RuntimeError(f"Rust host lua failed (rc={r_lua.returncode}):\nSTDOUT:{r_lua.stdout}\nSTDERR:{r_lua.stderr}")
            assert r_lua.stdout == lua_info["wasmtime_stdout"], f"Rust host lua mismatch: {r_lua.stdout!r}"
            host_checks["rust_wasmtime_host"] = {
                "passed": True,
                "xxhash_stdout": r_xxh.stdout,
                "lua54_stdout": r_lua.stdout,
            }

            # 4b. Test JS `jco` Host (`examples/wasip2_js_jco`) on Lua 5.4 component!
            jco_dir = _REPO_ROOT / "examples" / "wasip2_js_jco"
            jco_tmp = tdp / "jco_work"
            shutil.copytree(jco_dir, jco_tmp)
            shutil.copyfile(lua_comp, jco_tmp / "guest.component.wasm")
            subprocess.run(["npm", "install", "--no-audit", "--no-fund"], cwd=jco_tmp, check=True, capture_output=True, text=True, timeout=180)
            subprocess.run(["npx", "jco", "transpile", "./guest.component.wasm", "-o", "./dist"], cwd=jco_tmp, check=True, capture_output=True, text=True, timeout=120)
            j_run = subprocess.run(["node", "./run_component.mjs", "./dist/guest.component.js"], cwd=jco_tmp, capture_output=True, text=True, check=True, timeout=60)
            assert j_run.stdout == lua_info["wasmtime_stdout"], f"jco JS host lua mismatch: {j_run.stdout!r}"
            host_checks["js_jco_host"] = {
                "passed": True,
                "lua54_stdout": j_run.stdout,
            }
            # Clean Rust target/ build dir only AFTER both hosts pass!
            shutil.rmtree(rust_dir / "target", ignore_errors=True)

        report = {
            "schema_version": 1,
            "elapsed_s": round(time.monotonic() - t0, 2),
            "passed": True,
            "components": [
                {
                    "name": "xxhash",
                    "license": "BSD-2-Clause",
                    "component_kind": rep_xxh["wasip2"]["component_kind"],
                    "component_bytes": xxh_comp.stat().st_size,
                    "component_sha256": hashlib.sha256(xxh_comp.read_bytes()).hexdigest(),
                    "wasm_tools_validated": True,
                    "wasmtime_rc": rep_xxh["wasip2"]["wasmtime_component_invoke_rc"],
                    "wasmtime_stdout": rep_xxh["wasip2"]["wasmtime_component_invoke_out"],
                },
                {
                    "name": "zlib",
                    "license": "Zlib",
                    "component_kind": rep_zlib["wasip2"]["component_kind"],
                    "component_bytes": zlib_comp.stat().st_size,
                    "component_sha256": hashlib.sha256(zlib_comp.read_bytes()).hexdigest(),
                    "wasm_tools_validated": True,
                    "wasmtime_rc": rep_zlib["wasip2"]["wasmtime_component_invoke_rc"],
                    "wasmtime_stdout": rep_zlib["wasip2"]["wasmtime_component_invoke_out"],
                },
                lua_info,
            ],
            "host_examples": host_checks,
        }
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-json", type=Path, default=_REPO_ROOT / "benchmarks" / "v20_wasip2_upstream_receipt.json")
    ap.add_argument("--no-hosts", action="store_true")
    args = ap.parse_args()
    rep = run_all(args.out_json, test_hosts=not args.no_hosts)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
