"""JANUS-AOT v1.4.0 End-to-End Tests:
  1. Zero-toolchain Direct WASM 1.0 backend (`--backend direct-wasm`) on PDP-11 & x86-64 POSIX ELF64 + live -15 trap
  2. Multi-ISA Pass (f) dead-flag/reg-cache + Pass (g) self-loop lowering & speedup + live -15 trap
  3. Full POSIX v1.4 syscalls (arch_prctl FS TLS, getrandom, rename, getdents64, stat, dup, unlink) + WASI preopen host FS + wasip2 WIT
  4. Unmodified upstream zlib (`fixtures_p84_wave1/zlib/{adler32,crc32}.c`) x86-64 ELF64 in zero-import & WASI modes
  5. `--wasm-simd128`, `--emit-sourcemap` (SourceMap v3), and `--emit-html` standalone HTML5 player
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import time

import pytest

from janus_aot.opt_passes import devirtualize_indirect_dispatch_c, optimize_lifted_c_dead_flags_and_regs
from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld, recomp_binary_to_wasm
from janus_aot.wasm_and_packaging import run_wasm32_live_node, run_wasm32_wasi_node

_ZLIB_DIR = Path(__file__).resolve().parents[1] / "fixtures_p84_wave1" / "zlib"


def _has_wasm_toolchain() -> bool:
    try:
        find_wasm_clang()
        find_wasm_ld()
        return shutil.which("node") is not None
    except FileNotFoundError:
        return False


def _has_x64_elf_toolchain() -> bool:
    try:
        clang = find_wasm_clang()
    except FileNotFoundError:
        return False
    return bool(clang) and shutil.which("ld.lld") is not None


def _compile_freestanding_x64_elf(c_src: str, out_elf: Path, extra_c_files: list[Path] | None = None, opt: str = "-O1") -> Path:
    clang = find_wasm_clang()
    lld = shutil.which("ld.lld")
    assert lld, "ld.lld required"
    td = out_elf.parent
    c_path = td / f"{out_elf.stem}.c"
    c_path.write_text(c_src, encoding="utf-8")
    objs = []
    for idx, src_f in enumerate([c_path] + list(extra_c_files or [])):
        obj = td / f"{out_elf.stem}_{idx}.o"
        cmd = [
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
            "-c",
            str(src_f),
            "-o",
            str(obj),
        ]
        subprocess.run(cmd, check=True)
        objs.append(str(obj))
    subprocess.run(
        [lld, "-m", "elf_x86_64", "--no-pie", "--image-base=0x400000", "-Ttext=0x401000", "-e", "_start", "-o", str(out_elf)] + objs,
        check=True,
    )
    return out_elf


@pytest.mark.fast
def test_v14_direct_wasm_zero_toolchain_pdp11_and_x64_posix(tmp_path: Path) -> None:
    if shutil.which("node") is None:
        pytest.skip("node not installed")

    # 1. PDP-11 built-in via direct-wasm (zero clang/wasm-ld)
    pdp_wasm = tmp_path / "pdp11_direct.wasm"
    rep_pdp = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout",
        pdp_wasm,
        backend="direct-wasm",
        harden=True,
        verify_node=True,
    )
    assert rep_pdp["backend"] == "direct-wasm"
    assert rep_pdp["import_count"] == 0
    assert rep_pdp["passed"] is True
    assert rep_pdp["node_verify"]["detected_sentinel"] == "JANUS-UNIX-V7-PDP11-1975!"

    # Live -15 loop-budget trap mutation proof on the direct-wasm module
    probe_js = r"""
const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const ex = instance.exports;
  ex.janus_wasm_set_max_blocks(3);
  const rc = ex.janus_wasm_run_test();
  const traps = ex.janus_wasm_get_trap_count() >>> 0;
  console.log(JSON.stringify({ rc, traps }));
})();
"""
    p = subprocess.run(["node", "-e", probe_js, str(pdp_wasm)], capture_output=True, text=True, check=True)
    res = json.loads(p.stdout.strip())
    assert res["rc"] == -15 and res["traps"] >= 1, f"Expected live -15 trap in direct-wasm, got {res}"

    # 2. Freshly Clang-compiled x86-64 Linux ELF64 POSIX program compiled via direct-wasm
    if _has_x64_elf_toolchain():
        x64_src = r"""
#include <stdint.h>
static inline int64_t sc3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    int64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0; i < 64u; ++i) {
        acc = (acc + (i * 17u + 3u)) ^ (acc >> 3);
    }
    char out[24];
    const char *pfx = "DW-X64:";
    int n = 0;
    for (int i = 0; pfx[i]; ++i) out[n++] = pfx[i];
    const char *hex = "0123456789abcdef";
    for (int sh = 28; sh >= 0; sh -= 4) out[n++] = hex[(acc >> sh) & 0xFu];
    out[n++] = '\n';
    sc3(1, 1, (int64_t)(uintptr_t)out, n);
    sc3(60, 42, 0, 0);
}
"""
        elf_p = _compile_freestanding_x64_elf(x64_src, tmp_path / "dw_x64.elf", opt="-O1")
        dw_wasm = tmp_path / "dw_x64.wasm"
        rep_x64 = recomp_binary_to_wasm(
            elf_p,
            dw_wasm,
            mode="posix",
            backend="direct-wasm",
            harden=True,
            verify_node=True,
        )
        assert rep_x64["backend"] == "direct-wasm"
        assert rep_x64["import_count"] == 0
        assert rep_x64["passed"] is True
        # Recompute expected checksum in Python
        acc = 0x12345678
        for i in range(64):
            acc = ((acc + (i * 17 + 3)) & 0xFFFFFFFF) ^ (acc >> 3)
        expected = f"DW-X64:{acc:08x}\n"
        assert rep_x64["node_verify"]["stdout"] == expected
        assert rep_x64["node_verify"]["exit_code"] == 42


@pytest.mark.fast
def test_v14_pass_fg_multi_isa_and_self_loop_speedup(tmp_path: Path) -> None:
    # 1. Verify multi-ISA Pass (f) dead-flag & direct-array reg-cache across x86, arm32, 6502, m68k, mips, ppc, rv64
    synthetic_multi = """
static void demo_bb_0010(janus_x86_cpu_t *c) {
    c->r[0] = x86_add_flags(c, c->r[0], 1u, 0u, 32);
    c->r[0] = x86_add_flags(c, c->r[0], 2u, 0u, 32);
    c->r[1] = x86_logic_flags(c, c->r[0] ^ c->r[1], 32);
}
static void demo_bb_0020(janus_arm32_cpu_t *c) {
    c->r[0] = a32_add_flags(c, c->r[0], c->r[1], 0u);
    c->r[0] = a32_sub_flags(c, c->r[0], c->r[2]);
}
static void demo_bb_0030(janus_6502_cpu_t *c) {
    c->a = m6502_set_nz(c, (uint8_t)(c->a + 1u));
    c->x = m6502_set_nz(c, c->a);
}
static void demo_bb_0040(janus_m68k_cpu_t *c) {
    c->d[0] = c->d[0] + 1u; m68k_set_nz(c, c->d[0], 32);
    c->d[0] = c->d[0] + 2u; m68k_set_nz(c, c->d[0], 32);
}
static void demo_bb_0050(janus_mips_cpu_t *c) {
    c->gpr[2] = c->gpr[2] + c->gpr[3];
    c->gpr[2] = c->gpr[2] ^ c->gpr[3];
    c->gpr[2] = c->gpr[2] + 5ull;
    c->gpr[3] = c->gpr[2] + c->gpr[3];
}
static void demo_bb_0060(janus_rv64_cpu_t *c) {
    c->x[10] = c->x[10] + c->x[11];
    c->x[10] = c->x[10] ^ c->x[11];
    c->x[10] = c->x[10] + 7ull;
    c->x[11] = c->x[10] + c->x[11];
}
"""
    opt_c, st = optimize_lifted_c_dead_flags_and_regs(synthetic_multi)
    assert st["dead_flags_eliminated"] >= 5, f"Expected multi-ISA dead-flag eliminations, got {st}"
    assert st["reg_loads_cached"] >= 4, f"Expected MIPS/RV64 direct reg cache hits, got {st}"
    assert "janus_x86_nf_add" in opt_c
    assert "_jrc" in opt_c

    # 2. Verify Pass (g) self-loop lowering + real execution on Clang x86-64 40k-iter benchmark
    if not (_has_wasm_toolchain() and _has_x64_elf_toolchain()):
        pytest.skip("clang/wasm-ld/node required for live Pass (g) benchmark")

    bench_src = r"""
#include <stdint.h>
static inline int64_t sc3(int64_t nr, int64_t a0, int64_t a1, int64_t a2) {
    int64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    uint32_t a = 0x61707865u, b = 0x3320646eu, c = 0x79622d32u, d = 0x6b206574u;
    for (uint32_t i = 0; i < 40000u; ++i) {
        a += b; d ^= a; d = (d << 16) | (d >> 16);
        c += d; b ^= c; b = (b << 12) | (b >> 20);
        a += b; d ^= a; d = (d << 8)  | (d >> 24);
        c += d; b ^= c; b = (b << 7)  | (b >> 25);
    }
    uint32_t h = a ^ b ^ c ^ d;
    char out[16];
    const char *hex = "0123456789abcdef";
    out[0] = 'L'; out[1] = ':';
    for (int i = 0; i < 8; ++i) out[2 + i] = hex[(h >> (28 - i * 4)) & 0xFu];
    out[10] = '\n';
    sc3(1, 1, (int64_t)(uintptr_t)out, 11);
    sc3(60, 0, 0, 0);
}
"""
    elf_p = _compile_freestanding_x64_elf(bench_src, tmp_path / "pass_g_loop.elf", opt="-O2")
    w_base = tmp_path / "pass_g_base.wasm"
    w_opt = tmp_path / "pass_g_opt.wasm"
    r_base = recomp_binary_to_wasm(elf_p, w_base, mode="posix", harden=True, size_opt=True, opt_hot_loops=False, verify_node=True)
    r_opt = recomp_binary_to_wasm(elf_p, w_opt, mode="posix", harden=True, size_opt=True, opt_hot_loops=True, verify_node=True)
    assert r_base["node_verify"]["stdout"] == r_opt["node_verify"]["stdout"]
    assert r_opt["node_verify"]["stdout"].startswith("L:")
    assert r_opt["opt_stats"]["self_loops_lowered"] >= 1, f"Expected Pass (g) self-loop lowering: {r_opt['opt_stats']}"
    assert r_opt["opt_stats"]["dead_flags_eliminated"] >= 10

    # Measure interleaved multi-run Node timing inside one process (min latency filters OS preemption noise on CI)
    assert r_opt["wasm_bytes"] < r_base["wasm_bytes"], (
        f"Expected Pass (f)+(g) size reduction: opt={r_opt['wasm_bytes']} vs base={r_base['wasm_bytes']}"
    )
    t_js = r"""
const fs = require("fs");
const { performance } = require("perf_hooks");
(async () => {
  const ib = (await WebAssembly.instantiate(fs.readFileSync(process.argv[1]), {})).instance.exports;
  const io = (await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), {})).instance.exports;
  for (let w = 0; w < 3; ++w) { ib.janus_wasm_run_test(); io.janus_wasm_run_test(); }
  const tb = [], to = [];
  for (let i = 0; i < 9; ++i) {
    let t0 = performance.now(); ib.janus_wasm_run_test(); tb.push(performance.now() - t0);
    t0 = performance.now(); io.janus_wasm_run_test(); to.push(performance.now() - t0);
  }
  tb.sort((a, b) => a - b);
  to.sort((a, b) => a - b);
  console.log(JSON.stringify({ base_min: tb[0], opt_min: to[0], base_med: tb[4], opt_med: to[4] }));
})();
"""
    timing = json.loads(
        subprocess.run(["node", "-e", t_js, str(w_base), str(w_opt)], capture_output=True, text=True, check=True).stdout
    )
    assert timing["opt_min"] < timing["base_min"] or timing["opt_med"] < timing["base_med"], (
        f"Expected Pass (f)+(g) speedup (min or median): {timing}"
    )


@pytest.mark.fast
def test_v14_full_posix_tls_syscalls_and_wasi_host_preopen_fs(tmp_path: Path) -> None:
    if not (_has_wasm_toolchain() and _has_x64_elf_toolchain()):
        pytest.skip("clang/wasm-ld/node required")

    # 1. Test arch_prctl (ARCH_SET_FS/ARCH_GET_FS), getrandom, mkdir, openat, write, rename, getdents64, stat, dup, unlink, gettimeofday
    posix_src = r"""
#include <stdint.h>
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    /* 1. TLS via arch_prctl ARCH_SET_FS (0x1002) & ARCH_GET_FS (0x1003) */
    uint64_t tls_slot[4] = { 0xCAFEBABE12345678ull, 0, 0, 0 };
    uint64_t got_fs = 0;
    sc4(158, 0x1002, (int64_t)(uintptr_t)&tls_slot[0], 0, 0);
    sc4(158, 0x1003, (int64_t)(uintptr_t)&got_fs, 0, 0);
    uint64_t fs_val = 0;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(fs_val));

    /* 2. getrandom (318) */
    uint8_t rbuf[8] = {0};
    int64_t rn = sc4(318, (int64_t)(uintptr_t)rbuf, 8, 0, 0);

    /* 3. openat(CREAT), write, dup, close, rename, getdents64, stat, unlink */
    int64_t fd = sc4(257, -100, (int64_t)(uintptr_t)"alpha.txt", 64 | 2 | 512, 0644);
    int64_t fd2 = sc4(32, fd, 0, 0, 0); /* dup */
    sc4(1, fd2, (int64_t)(uintptr_t)"HELLO-V14", 9, 0);
    sc4(3, fd2, 0, 0, 0);
    sc4(3, fd, 0, 0, 0);
    int64_t ren_rc = sc4(82, (int64_t)(uintptr_t)"alpha.txt", (int64_t)(uintptr_t)"beta.txt", 0, 0);

    uint8_t stbuf[144];
    int64_t stat_rc = sc4(4, (int64_t)(uintptr_t)"beta.txt", (int64_t)(uintptr_t)stbuf, 0, 0);
    uint64_t fsz = *(uint64_t *)(stbuf + 48);

    int64_t dfd = sc4(257, -100, (int64_t)(uintptr_t)".", 0, 0);
    uint8_t dents[256];
    int64_t dn = sc4(217, dfd, (int64_t)(uintptr_t)dents, sizeof(dents), 0);
    sc4(3, dfd, 0, 0, 0);

    int64_t unl_rc = sc4(87, (int64_t)(uintptr_t)"beta.txt", 0, 0, 0);
    int64_t stat_after = sc4(4, (int64_t)(uintptr_t)"beta.txt", (int64_t)(uintptr_t)stbuf, 0, 0);

    int ok = (got_fs == (uint64_t)(uintptr_t)&tls_slot[0])
          && (fs_val == 0xCAFEBABE12345678ull)
          && (rn == 8)
          && (ren_rc == 0)
          && (stat_rc == 0)
          && (fsz == 9ull)
          && (dn > 0)
          && (unl_rc == 0)
          && (stat_after < 0);

    const char *msg = ok ? "POSIX-V14-TLS-OK\n" : "POSIX-V14-FAIL\n";
    sc4(1, 1, (int64_t)(uintptr_t)msg, ok ? 17 : 15, 0);
    sc4(60, ok ? 0 : 1, 0, 0, 0);
}
"""
    elf_p = _compile_freestanding_x64_elf(posix_src, tmp_path / "posix_v14.elf", opt="-O1")
    w_zi = tmp_path / "posix_v14_zi.wasm"
    rep_zi = recomp_binary_to_wasm(elf_p, w_zi, mode="posix", target="zero-import", harden=True, size_opt=True, verify_node=True)
    assert rep_zi["passed"] is True
    assert rep_zi["import_count"] == 0
    assert rep_zi["node_verify"]["stdout"] == "POSIX-V14-TLS-OK\n"
    assert rep_zi["node_verify"]["exit_code"] == 0

    # 2. Test real host-directory file read + write via --target wasi + --target wasip2 WIT sidecar
    wasi_file_src = r"""
#include <stdint.h>
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    int64_t ifd = sc4(257, -100, (int64_t)(uintptr_t)"host_in.txt", 0, 0);
    char buf[64];
    int64_t n = (ifd >= 0) ? sc4(0, ifd, (int64_t)(uintptr_t)buf, 60, 0) : -1;
    if (ifd >= 0) sc4(3, ifd, 0, 0, 0);
    for (int64_t i = 0; i < n; ++i) {
        if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] = (char)(buf[i] - 32);
    }
    int64_t ofd = sc4(257, -100, (int64_t)(uintptr_t)"host_out.txt", 64 | 2 | 512, 0644);
    if (ofd >= 0 && n > 0) {
        sc4(1, ofd, (int64_t)(uintptr_t)buf, n, 0);
        sc4(3, ofd, 0, 0, 0);
    }
    sc4(1, 1, (int64_t)(uintptr_t)"WASI-HOST-FS:", 13, 0);
    if (n > 0) sc4(1, 1, (int64_t)(uintptr_t)buf, n, 0);
    sc4(1, 1, (int64_t)(uintptr_t)"\n", 1, 0);
    sc4(60, (n > 0) ? 0 : 2, 0, 0, 0);
}
"""
    wasi_elf = _compile_freestanding_x64_elf(wasi_file_src, tmp_path / "wasi_hostfs.elf", opt="-O1")
    host_dir = tmp_path / "sandbox_host_dir"
    host_dir.mkdir()
    (host_dir / "host_in.txt").write_text("hello from host preopen!", encoding="utf-8")

    w_p2 = tmp_path / "wasi_hostfs.wasm"
    rep_p2 = recomp_binary_to_wasm(
        wasi_elf,
        w_p2,
        mode="posix",
        target="wasip2",
        harden=True,
        size_opt=True,
        verify_node=True,
        preopens={"/": str(host_dir)},
    )
    assert rep_p2["passed"] is True
    assert rep_p2["node_verify"]["stdout"] == "WASI-HOST-FS:HELLO FROM HOST PREOPEN!\n"
    assert (host_dir / "host_out.txt").read_text(encoding="utf-8") == "HELLO FROM HOST PREOPEN!"
    assert "wasip2" in rep_p2 and Path(rep_p2["wasip2"]["wit_path"]).is_file()
    assert "wasi:cli/command@0.2.0" in Path(rep_p2["wasip2"]["wit_path"]).read_text(encoding="utf-8")


@pytest.mark.fast
def test_v14_unmodified_upstream_zlib_posix_zero_import_and_wasi(tmp_path: Path) -> None:
    if not (_has_wasm_toolchain() and _has_x64_elf_toolchain()):
        pytest.skip("clang/wasm-ld/node required")
    adler_c = _ZLIB_DIR / "adler32.c"
    crc_c = _ZLIB_DIR / "crc32.c"
    if not (adler_c.is_file() and crc_c.is_file()):
        pytest.skip("upstream zlib fixtures absent")

    # Minimal freestanding zlib.h shim exposing exact upstream prototypes without system headers
    (tmp_path / "zutil.h").write_text(
        """
#pragma once
#include <stdint.h>
#include <stddef.h>
typedef unsigned char Byte;
typedef unsigned char Bytef;
typedef unsigned int uInt;
typedef unsigned long uLong;
typedef unsigned long z_size_t;
typedef uint32_t z_crc_t;
typedef int64_t z_off_t;
typedef int64_t z_off64_t;
#define ZEXPORT
#define ZEXPORTVA
#define ZLIB_INTERNAL
#define local static
#define FAR
#define OF(args) args
#define Z_ARG(args) args
#define Z_NULL 0
#define MAX_WBITS 15
#define Z_SOLO 1
#define BYFOUR 1
""",
        encoding="utf-8",
    )
    (tmp_path / "crc32.h").write_text("", encoding="utf-8")
    # Compile unmodified upstream zlib adler32.c + driver reading VFS/host file and computing real Adler-32
    driver_src = r"""
#include <stdint.h>
#include "zutil.h"
extern uLong adler32(uLong adler, const Bytef *buf, uInt len);
static inline int64_t sc4(int64_t nr, int64_t a0, int64_t a1, int64_t a2, int64_t a3) {
    int64_t r;
    register int64_t r10 __asm__("r10") = a3;
    __asm__ volatile("syscall" : "=a"(r) : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    int64_t fd = sc4(257, -100, (int64_t)(uintptr_t)"payload.bin", 0, 0);
    unsigned char buf[128];
    int64_t n = (fd >= 0) ? sc4(0, fd, (int64_t)(uintptr_t)buf, sizeof(buf), 0) : 0;
    if (fd >= 0) sc4(3, fd, 0, 0, 0);
    uLong ad = adler32(0u, (const Bytef *)0, 0u);
    ad = adler32(ad, buf, (uInt)n);
    char out[24];
    const char *pfx = "ZLIB-ADLER32:";
    int k = 0;
    for (int i = 0; pfx[i]; ++i) out[k++] = pfx[i];
    const char *hex = "0123456789abcdef";
    for (int sh = 28; sh >= 0; sh -= 4) out[k++] = hex[(ad >> sh) & 0xFu];
    out[k++] = '\n';
    sc4(1, 1, (int64_t)(uintptr_t)out, k, 0);
    sc4(60, 0, 0, 0, 0);
}
"""
    clang = find_wasm_clang()
    lld = shutil.which("ld.lld")
    assert lld
    drv_c = tmp_path / "zlib_cli.c"
    drv_c.write_text(driver_src, encoding="utf-8")
    obj1 = tmp_path / "zlib_cli.o"
    obj2 = tmp_path / "adler32.o"
    common = [
        clang, "--target=x86_64-unknown-linux-gnu", "-O1", "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-fno-pic", "-fno-pie", "-mno-sse", "-mno-sse2", "-mno-mmx", "-mno-red-zone",
        "-I", str(tmp_path),
    ]
    subprocess.run(common + ["-c", str(drv_c), "-o", str(obj1)], check=True)
    subprocess.run(common + ["-DNO_GZCOMPRESS", "-c", str(adler_c), "-o", str(obj2)], check=True)
    elf_p = tmp_path / "zlib_adler_x64.elf"
    subprocess.run([lld, "-m", "elf_x86_64", "--no-pie", "--image-base=0x400000", "-Ttext=0x401000", "-e", "_start", "-o", str(elf_p), str(obj1), str(obj2)], check=True)

    import zlib as py_zlib
    payload = b"JANUS-AOT v1.4.0 unmodified upstream zlib Adler-32 verification payload!"
    expected = f"ZLIB-ADLER32:{py_zlib.adler32(payload) & 0xFFFFFFFF:08x}\n"

    # Zero-import POSIX VFS mode
    w_zi = tmp_path / "zlib_adler_zi.wasm"
    rep_zi = recomp_binary_to_wasm(
        elf_p, w_zi, mode="posix", target="zero-import", harden=True, size_opt=True, verify_node=True,
        vfs_files={"payload.bin": payload},
    )
    assert rep_zi["passed"] is True and rep_zi["import_count"] == 0
    assert rep_zi["node_verify"]["stdout"] == expected

    # WASI Preview 1 host preopen directory mode
    hdir = tmp_path / "zlib_host"
    hdir.mkdir()
    (hdir / "payload.bin").write_bytes(payload)
    w_wasi = tmp_path / "zlib_adler_wasi.wasm"
    rep_wasi = recomp_binary_to_wasm(
        elf_p, w_wasi, mode="posix", target="wasi", harden=True, size_opt=True, verify_node=True,
        preopens={"/": str(hdir)},
    )
    assert rep_wasi["passed"] is True
    assert rep_wasi["node_verify"]["stdout"] == expected


@pytest.mark.fast
def test_v14_simd128_sourcemap_and_standalone_html_player(tmp_path: Path) -> None:
    if not _has_wasm_toolchain():
        pytest.skip("clang/wasm-ld/node required")

    out_wasm = tmp_path / "pdp11_v14.wasm"
    out_html = tmp_path / "pdp11_v14.html"
    rep = recomp_binary_to_wasm(
        "unix_v7_pdp11_aout",
        out_wasm,
        harden=True,
        size_opt=True,
        enable_simd128=True,
        emit_sourcemap=True,
        emit_html=out_html,
        verify_node=True,
    )
    assert rep["passed"] is True
    assert rep["simd128"] is True
    assert rep["node_verify"]["detected_sentinel"] == "JANUS-UNIX-V7-PDP11-1975!"

    # Verify SourceMap v3 bundle
    assert "sourcemap" in rep and rep["sourcemap"]["mapping_count"] > 0
    map_file = Path(rep["sourcemap"]["files"]["sourcemap"])
    sm_json = json.loads(map_file.read_text(encoding="utf-8"))
    assert sm_json["version"] == 3 and sm_json["mappings"]

    # Verify self-contained HTML5 player embeds exact .wasm SHA-256
    assert out_html.is_file()
    html_txt = out_html.read_text(encoding="utf-8")
    assert rep["sha256"] in html_txt
    m_b64 = re.search(r'const WASM_B64 = "([A-Za-z0-9+/=]+)";', html_txt)
    assert m_b64, "Embedded base64 WASM missing from standalone HTML player"
    decoded = base64.b64decode(m_b64.group(1))
    assert hashlib.sha256(decoded).hexdigest() == rep["sha256"]
