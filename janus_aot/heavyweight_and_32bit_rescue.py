"""Pass 47 & Pass 47B: Heavyweight Shared-Library Engines (liblua 5.4 + libjq 1.8), Full-CRT MinGW UCRT Windows PE32+/PE32, and Wild 32-Bit Alpine i386 ELF32 Rescue.

Pass 47 (`verify_pass47_heavyweight_and_win64_crt_rescue`):
  1. Part A: Real unmodified Alpine Linux 3.21 x86_64 heavyweight shared-library engines:
     - `liblua-5.4.so.0` (`~38K` insns, `~10.2K` blocks, `154` exports): complete Lua 5.4 VM
       recompiled with `--harden --sharded` to native Linux AArch64 ELF64 `.so` (`e_machine=183`),
       executing recursive Fibonacci, `table.sort`, `math.pow`/`log`/`exp`, `pcall(error)` via
       `_setjmp`/`_longjmp`, and `string.gsub` closure callbacks live on ARM64 + mutation control.
     - `libjq.so.1` (`~53.3K` insns, `~13.9K` blocks, `181` exports): complete JQ 1.8 JSON query
       engine recompiled with `--harden --sharded` to native Linux AArch64 ELF64 `.so`
       (`e_machine=183`), executing live JSON parsing, filtering, transformation, and sorting via
       `jq_init`/`jq_compile`/`jv_parse`/`jq_start`/`jq_next`/`jv_dump_string` matching native
       `linux/amd64` `jq -c` byte-exact + mutation control.
  2. Part B: Full-CRT Windows PE32+ (`x86_64`) CLI Rescue:
     - Compiles a real C program with `x86_64-w64-mingw32-gcc -O2 -s` (40+ real `KERNEL32.dll`
       and Windows 10/11 UCRT `api-ms-win-crt-*` imports, `mainCRTStartup`, `argc`/`argv`,
       `qsort` callback, `FILE*` I/O, and `__stdio_common_vfprintf`), recompiles with `--harden`
       to native Apple Silicon ARM64 (`JANUS_NO_ROSETTA=1`), verifies bit-exact execution plus a
       recompiled constant mutation control (`0x5A5A -> 0x5B5A`), and audits W^X-clean `win_arm64` PE32+ `.exe`.

Pass 47B (`verify_pass47b_wild_32bit_userland_rescue`):
  1. Part A: 5/5 Real Unmodified 32-Bit Alpine Linux `linux/386` ELF32 -> Native 64-Bit Linux
     `AArch64` ELF64 (`e_machine=183`) Userland Rescue (`xxd`, `dos2unix`, `cmp`, `ed`, `bzip2`,
     `~39.3K` insns total, `0` unsupported, all `--harden`), matching native `linux/386` reference
     byte-exact + live `bzip2` compressed-stream tamper control + `xxd` input mutation control.
  2. Part B: Full-CRT Win32 `x86` PE32 CLI Rescue via `i686-w64-mingw32-gcc -O2 -s` (40+ real
     `KERNEL32.dll` + UCRT imports, 32-to-64 arena, 32-bit `qsort` callback, `__stdio_common_vfprintf`),
     recompiled with `--harden` to native Apple Silicon ARM64 (`JANUS_NO_ROSETTA=1`), verified
     bit-exact + live recompiled constant mutation control (`0x5A5A -> 0x5B5A`).

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from typing import Any, Dict, List

from .elf32_userland_recompiler import recompile_userland_elf32
from .stock_linux_ko_and_io_bridges import KBUILD_DOCKER_IMAGE, _ensure_kbuild_docker_image
from .userland_lib_and_linux_rescue import recompile_userland_library
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang
from .win_userland_recompiler import recompile_windows_userland_pe


WILD_ALPINE_HEAVY_X64_IMAGE = "janus-wild-alpine-heavy-x64:3.21"
WILD_ALPINE_I386_IMAGE = "janus-wild-alpine-i386:3.21"

FULL_CRT_MINGW_CLI_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp_u32(const void *a, const void *b) {
    unsigned int x = *(const unsigned int *)a;
    unsigned int y = *(const unsigned int *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    unsigned int arr[16];
    for (int i = 0; i < 16; ++i) {
        arr[i] = (unsigned int)((i * 2654435761u) ^ 0x5A5Au) % 4096u;
    }
    qsort(arr, 16, sizeof(unsigned int), cmp_u32);
    char buf[128];
    snprintf(buf, sizeof(buf), "MINGW_OK argc=%d a0=%u a15=%u", argc, arr[0], arr[15]);
    puts(buf);
    if (argc > 2 && strcmp(argv[1], "check") == 0) {
        printf("ARG=%s LEN=%u\n", argv[2], (unsigned int)strlen(argv[2]));
    }
    return 0;
}
'''


def _ensure_docker_image(tag: str, platform: str, apk_pkgs: str) -> bool:
    chk = subprocess.run(["docker", "image", "inspect", tag], capture_output=True, text=True, timeout=15)
    if chk.returncode == 0:
        return True
    df = f"FROM --platform={platform} alpine:3.21\nRUN apk add --no-cache {apk_pkgs}\n"
    with tempfile.TemporaryDirectory(prefix="janus_dk_img_") as td:
        (Path(td) / "Dockerfile").write_text(df, encoding="utf-8")
        bp = subprocess.run(
            ["docker", "build", "--platform", platform, "-t", tag, td],
            capture_output=True, text=True, timeout=240,
        )
        return bp.returncode == 0


def _read_elf64_machine(path: Path) -> int:
    hdr = path.read_bytes()[:20]
    if hdr[:4] != b"\x7fELF" or hdr[4] != 2:
        return -1
    return struct.unpack_from("<H", hdr, 18)[0]


def _find_mingw(tool: str) -> str:
    p = shutil.which(tool)
    if p:
        return p
    cand = Path("/opt/homebrew/bin") / tool
    if cand.is_file():
        return str(cand)
    raise RuntimeError(f"Required MinGW-w64 cross-compiler not found: {tool}")


def verify_pass47_heavyweight_and_win64_crt_rescue() -> Dict[str, Any]:
    """Pass 47: Wild Alpine liblua 5.4 + libjq 1.8 (~91K insns) + full-CRT MinGW PE32+ x64 rescue."""
    if not _ensure_kbuild_docker_image():
        raise RuntimeError(f"Docker image {KBUILD_DOCKER_IMAGE} unavailable")
    if not _ensure_docker_image(WILD_ALPINE_HEAVY_X64_IMAGE, "linux/amd64", "lua5.4 lua5.4-libs jq"):
        raise RuntimeError(f"Docker image {WILD_ALPINE_HEAVY_X64_IMAGE} unavailable")

    out: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="janus_p47_") as td:
        td_p = Path(td)
        ext = td_p / "extracted"
        ext.mkdir()
        cp = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/amd64",
                "-v", f"{ext.resolve()}:/out",
                WILD_ALPINE_HEAVY_X64_IMAGE,
                "sh", "-c", "cp -L /usr/lib/liblua-5.4.so.0 /usr/lib/libjq.so.1 /out/",
            ],
            capture_output=True, text=True, timeout=60,
        )
        if cp.returncode != 0:
            raise RuntimeError(f"Failed extracting wild libraries: {cp.stderr}")

        # --- Part A1: Wild liblua-5.4.so.0 (Lua 5.4 VM, ~38K insns, --harden --sharded) ---
        lua_raw = (ext / "liblua-5.4.so.0").read_bytes()
        lua_dir = td_p / "lua54"
        lua_res = recompile_userland_library(
            lua_raw, name="lua54", target_os="linux_arm64",
            out_dir=lua_dir, harden=True, sharded=True, blocks_per_shard=512,
        )
        lua_so = Path(lua_res.output_library)
        lua_mach = _read_elf64_machine(lua_so)
        lua_harness = r'''
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>
int main(int argc, char **argv) {
    int fib_n = (argc > 1) ? atoi(argv[1]) : 15;
    void *h = dlopen("/work/liblua54_arm64.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 99; }
    void *(*Lnew)(void) = dlsym(h, "luaL_newstate");
    void (*Lopen)(void *) = dlsym(h, "luaL_openlibs");
    void (*Lsettop)(void *, int) = dlsym(h, "lua_settop");
    int (*Lload)(void *, const char *) = dlsym(h, "luaL_loadstring");
    int (*Lpcall)(void *, int, int, int, intptr_t, void *) = dlsym(h, "lua_pcallk");
    const char *(*Lstr)(void *, int, size_t *) = dlsym(h, "lua_tolstring");
    void (*Lclose)(void *) = dlsym(h, "lua_close");
    void *L = Lnew();
    Lopen(L);
    char fib_src[160];
    snprintf(fib_src, sizeof(fib_src),
             "local function fib(n) if n < 2 then return n else return fib(n-1)+fib(n-2) end end; return tostring(fib(%d))",
             fib_n);
    const char *tests[] = {
        fib_src,
        "local t = {42,7,99,3,18}; table.sort(t); return table.concat(t, ',')",
        "return tostring(math.floor(math.pow(2,10) + math.log(math.exp(7)) + 0.5))",
        "local ok, err = pcall(function() error('BOOM') end); return tostring(ok) .. ':' .. (err:match('BOOM') or 'MISS')",
        "return string.gsub('janus-aot-47', '%d+', function(x) return tostring(tonumber(x)*2) end)",
        NULL
    };
    for (int i = 0; tests[i]; ++i) {
        int r1 = Lload(L, tests[i]);
        int r2 = Lpcall(L, 0, 1, 0, 0, NULL);
        printf("T%d:%d,%d:%s\n", i, r1, r2, Lstr(L, -1, NULL));
        Lsettop(L, 0);
    }
    Lclose(L);
    return 0;
}
'''
        (lua_dir / "run_lua.c").write_text(lua_harness, encoding="utf-8")
        lp = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "-v", f"{lua_dir.resolve()}:/work", KBUILD_DOCKER_IMAGE,
                "sh", "-c", "gcc -O2 /work/run_lua.c -ldl -o /work/run_lua && /work/run_lua 15",
            ],
            capture_output=True, text=True, timeout=60,
        )
        lp_mut = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "-v", f"{lua_dir.resolve()}:/work", KBUILD_DOCKER_IMAGE,
                "sh", "-c", "/work/run_lua 14",
            ],
            capture_output=True, text=True, timeout=60,
        )
        lua_expected = "\n".join([
            "T0:0,0:610",
            "T1:0,0:3,7,18,42,99",
            "T2:0,0:1031",
            "T3:0,0:false:BOOM",
            "T4:0,0:janus-aot-94",
        ])
        lua_ok = (
            lua_mach == 183
            and lp.returncode == 0
            and lp.stdout.strip() == lua_expected
            and lp.stderr.strip() == ""
        )
        lua_mut_caught = (lp_mut.returncode == 0 and "T0:0,0:377" in lp_mut.stdout and lp_mut.stdout != lp.stdout)
        out["liblua54"] = {
            "source_bytes": len(lua_raw),
            "blocks": lua_res.block_count,
            "insns": lua_res.insn_count,
            "exports": len(lua_res.exported_symbols),
            "output_elf_machine": lua_mach,
            "hardened": True,
            "sharded": True,
            "stdout": lp.stdout.strip(),
            "mutation_caught": lua_mut_caught,
            "passed": bool(lua_ok and lua_mut_caught),
        }

        # --- Part A2: Wild libjq.so.1 (JQ 1.8 JSON engine, ~53.3K insns, --harden --sharded) ---
        jq_raw = (ext / "libjq.so.1").read_bytes()
        jq_dir = td_p / "jq1"
        jq_res = recompile_userland_library(
            jq_raw, name="jq1", target_os="linux_arm64",
            out_dir=jq_dir, harden=True, sharded=True, blocks_per_shard=512,
        )
        jq_so = Path(jq_res.output_library)
        jq_mach = _read_elf64_machine(jq_so)
        jq_prog = "[.items[] | select(.score >= 10) | {n: .name, s: (.score * 2)}] | sort_by(-.s)"
        jq_doc = '{"items":[{"name":"alpha","score":7},{"name":"beta","score":15},{"name":"gamma","score":42},{"name":"delta","score":10}]}'
        jq_doc_mut = '{"items":[{"name":"alpha","score":7},{"name":"beta","score":15},{"name":"gamma","score":43},{"name":"delta","score":10}]}'
        ref_jq = subprocess.run(
            ["docker", "run", "--rm", "--platform", "linux/amd64", "-i", WILD_ALPINE_HEAVY_X64_IMAGE, "jq", "-c", jq_prog],
            input=jq_doc, capture_output=True, text=True, timeout=30,
        )
        jq_harness = r'''
#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
typedef uint64_t (*fn6_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    void *h = dlopen("/work/libjq1_arm64.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 99; }
    fn6_t jq_init        = (fn6_t)dlsym(h, "jq_init");
    fn6_t jq_compile     = (fn6_t)dlsym(h, "jq_compile");
    fn6_t jq_start       = (fn6_t)dlsym(h, "jq_start");
    fn6_t jq_next        = (fn6_t)dlsym(h, "jq_next");
    fn6_t jq_teardown    = (fn6_t)dlsym(h, "jq_teardown");
    fn6_t jv_parse       = (fn6_t)dlsym(h, "jv_parse");
    fn6_t jv_dump_string = (fn6_t)dlsym(h, "jv_dump_string");
    fn6_t jv_string_val  = (fn6_t)dlsym(h, "jv_string_value");
    fn6_t jv_free        = (fn6_t)dlsym(h, "jv_free");
    uint64_t (*last_rdx)(void) = dlsym(h, "janus_lib_last_rdx");
    uint64_t jq = jq_init(0,0,0,0,0,0);
    uint64_t ok = jq_compile(jq, (uint64_t)(uintptr_t)argv[1], 0, 0, 0, 0);
    uint64_t v_lo = jv_parse((uint64_t)(uintptr_t)argv[2], 0, 0, 0, 0, 0);
    uint64_t v_hi = last_rdx();
    jq_start(jq, v_lo, v_hi, 0, 0, 0);
    uint64_t r_lo = jq_next(jq, 0, 0, 0, 0, 0);
    uint64_t r_hi = last_rdx();
    uint64_t s_lo = jv_dump_string(r_lo, r_hi, 0, 0, 0, 0);
    uint64_t s_hi = last_rdx();
    const char *res_s = (const char *)(uintptr_t)jv_string_val(s_lo, s_hi, 0, 0, 0, 0);
    if (ok == 1 && res_s) printf("%s\n", res_s);
    jv_free(s_lo, s_hi, 0, 0, 0, 0);
    jq_teardown((uint64_t)(uintptr_t)&jq, 0, 0, 0, 0, 0);
    return (ok == 1 && res_s != NULL) ? 0 : 1;
}
'''
        (jq_dir / "run_jq.c").write_text(jq_harness, encoding="utf-8")
        jp = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "-v", f"{jq_dir.resolve()}:/work", KBUILD_DOCKER_IMAGE,
                "sh", "-c", "gcc -O2 /work/run_jq.c -ldl -o /work/run_jq && /work/run_jq \"$1\" \"$2\"",
                "_", jq_prog, jq_doc,
            ],
            capture_output=True, text=True, timeout=60,
        )
        jp_mut = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/arm64",
                "-v", f"{jq_dir.resolve()}:/work", KBUILD_DOCKER_IMAGE,
                "/work/run_jq", jq_prog, jq_doc_mut,
            ],
            capture_output=True, text=True, timeout=60,
        )
        jq_ok = (
            jq_mach == 183
            and ref_jq.returncode == 0
            and jp.returncode == 0
            and jp.stdout.strip() == ref_jq.stdout.strip()
            and jp.stderr.strip() == ""
        )
        jq_mut_caught = (jp_mut.returncode == 0 and '"s":86' in jp_mut.stdout and jp_mut.stdout != jp.stdout)
        out["libjq"] = {
            "source_bytes": len(jq_raw),
            "blocks": jq_res.block_count,
            "insns": jq_res.insn_count,
            "exports": len(jq_res.exported_symbols),
            "output_elf_machine": jq_mach,
            "hardened": True,
            "sharded": True,
            "stdout": jp.stdout.strip(),
            "native_x64_stdout": ref_jq.stdout.strip(),
            "mutation_caught": jq_mut_caught,
            "passed": bool(jq_ok and jq_mut_caught),
        }

        # --- Part B: Full-CRT MinGW-w64 PE32+ x86_64 .exe Rescue (KERNEL32 + UCRT) ---
        mingw64 = _find_mingw("x86_64-w64-mingw32-gcc")
        host_cc = _find_host_arm64_clang()
        src_c = td_p / "mingw_cli.c"
        src_c.write_text(FULL_CRT_MINGW_CLI_C, encoding="utf-8")
        native_bin = td_p / "native_cli_arm64"
        subprocess.run([host_cc, "-arch", "arm64", "-O2", str(src_c), "-o", str(native_bin)], check=True, capture_output=True, timeout=60)
        ref64 = subprocess.run([str(native_bin), "check", "janus47"], capture_output=True, text=True, timeout=30)
        exp64 = ref64.stdout.strip()
        exe64 = td_p / "mingw64_cli.exe"
        cp64 = subprocess.run([mingw64, "-O2", "-s", str(src_c), "-o", str(exe64)], capture_output=True, text=True, timeout=60)
        if cp64.returncode != 0:
            raise RuntimeError(f"mingw64 compile failed: {cp64.stderr}")
        pe64_raw = exe64.read_bytes()
        w64_dir = td_p / "w64_arm64"
        w64_res = recompile_windows_userland_pe(
            pe64_raw, name="mingw64_cli", target_os="macos_arm64", out_dir=w64_dir, harden=True,
        )
        run64 = subprocess.run([w64_res.output_binary, "check", "janus47"], capture_output=True, text=True, timeout=30)
        # Source constant mutation (0x5A5A -> 0x5B5A) recompiled to PE32+
        mut_src_c = td_p / "mingw_cli_mut.c"
        mut_src_c.write_text(FULL_CRT_MINGW_CLI_C.replace("0x5A5Au", "0x5B5Au"), encoding="utf-8")
        exe64_mut = td_p / "mingw64_cli_mut.exe"
        subprocess.run([mingw64, "-O2", "-s", str(mut_src_c), "-o", str(exe64_mut)], check=True, capture_output=True, timeout=60)
        w64_mut_res = recompile_windows_userland_pe(
            exe64_mut.read_bytes(), name="mingw64_cli_mut", target_os="macos_arm64", out_dir=td_p / "w64_mut", harden=True,
        )
        run64_mut = subprocess.run([w64_mut_res.output_binary, "check", "janus47"], capture_output=True, text=True, timeout=30)
        w64_win_res = recompile_windows_userland_pe(
            pe64_raw, name="mingw64_winarm64", target_os="win_arm64", out_dir=td_p / "w64_win", harden=True,
        )
        w64_ok = (
            w64_res.import_count >= 30
            and ref64.returncode == 0
            and run64.returncode == 0
            and run64.stdout.strip() == exp64
            and run64_mut.returncode == 0
            and run64_mut.stdout.strip() != exp64
            and w64_win_res.passed
            and w64_win_res.pe_audit.get("machine") == "0xaa64"
            and w64_win_res.pe_audit.get("wx_clean") is True
        )
        out["full_crt_win64_pe"] = {
            "source_bytes": len(pe64_raw),
            "blocks": w64_res.block_count,
            "insns": w64_res.insn_count,
            "imports": w64_res.import_count,
            "hardened": True,
            "stdout": run64.stdout.strip(),
            "mutation_caught": (run64_mut.returncode == 0 and run64_mut.stdout.strip() != exp64),
            "win_arm64_wx_clean": bool(w64_win_res.pe_audit.get("wx_clean")),
            "passed": bool(w64_ok),
        }

    out["total_heavyweight_insns"] = out["liblua54"]["insns"] + out["libjq"]["insns"]
    out["passed"] = bool(out["liblua54"]["passed"] and out["libjq"]["passed"] and out["full_crt_win64_pe"]["passed"])
    return out


def verify_pass47b_wild_32bit_userland_rescue() -> Dict[str, Any]:
    """Pass 47B: 5/5 Wild Alpine Linux i386 ELF32 -> 64-bit ARM64 ELF64 + Full-CRT Win32 x86 PE32 rescue."""
    if not _ensure_kbuild_docker_image():
        raise RuntimeError(f"Docker image {KBUILD_DOCKER_IMAGE} unavailable")
    if not _ensure_docker_image(WILD_ALPINE_I386_IMAGE, "linux/386", "xxd dos2unix diffutils ed bzip2"):
        raise RuntimeError(f"Docker image {WILD_ALPINE_I386_IMAGE} unavailable")

    out: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="janus_p47b_") as td:
        td_p = Path(td)
        ext = td_p / "i386_bins"
        ext.mkdir()
        cp = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", "linux/386",
                "-v", f"{ext.resolve()}:/out",
                WILD_ALPINE_I386_IMAGE,
                "sh", "-c", "cp -L /usr/bin/xxd /usr/bin/dos2unix /usr/bin/cmp /bin/ed /usr/bin/bzip2 /out/",
            ],
            capture_output=True, text=True, timeout=60,
        )
        if cp.returncode != 0:
            raise RuntimeError(f"Failed extracting i386 binaries: {cp.stderr}")

        work_io = td_p / "io"
        work_io.mkdir()
        (work_io / "f1.bin").write_bytes(b"JANUS-AOT-i386-Alpha-0123456789\n")
        (work_io / "f2.bin").write_bytes(b"JANUS-AOT-i386-Beta--0123456789\n")
        (work_io / "ed_in.txt").write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
        (work_io / "bz_in.bin").write_bytes(b"JANUS-32BIT-TO-64BIT-BZIP2-RESCUE! " * 80)

        cases: List[Dict[str, Any]] = [
            {"name": "xxd", "args": [], "stdin": b"JANUS-i386-ELF32-TO-ARM64!"},
            {"name": "dos2unix", "args": [], "stdin": b"line1\r\nline2\r\nline3\r\n"},
            {"name": "cmp", "args": ["-l", "/io/f1.bin", "/io/f2.bin"], "stdin": b""},
            {"name": "ed", "args": ["-s", "/io/ed_in.txt"], "stdin": b"1,2p\nq\n"},
            {"name": "bzip2", "args": ["-1", "-c"], "stdin": (work_io / "bz_in.bin").read_bytes()},
        ]

        i386_results: Dict[str, Any] = {}
        total_i386_insns = 0
        bz2_recomp_dir: Path | None = None
        xxd_recomp_dir: Path | None = None

        for c in cases:
            nm = c["name"]
            raw = (ext / nm).read_bytes()
            bdir = td_p / f"recomp_{nm}"
            res = recompile_userland_elf32(raw, name=f"i386_{nm}", target_os="linux_arm64", out_dir=bdir, harden=True)
            out_bin = Path(res.output_binary)
            mach = _read_elf64_machine(out_bin)
            if nm == "bzip2":
                bz2_recomp_dir = bdir
            if nm == "xxd":
                xxd_recomp_dir = bdir

            ref = subprocess.run(
                [
                    "docker", "run", "--rm", "--platform", "linux/386", "-i",
                    "-v", f"{work_io.resolve()}:/io:ro",
                    WILD_ALPINE_I386_IMAGE,
                    nm, *c["args"],
                ],
                input=c["stdin"], capture_output=True, timeout=30,
            )
            got = subprocess.run(
                [
                    "docker", "run", "--rm", "--platform", "linux/arm64", "-i",
                    "-v", f"{bdir.resolve()}:/work:ro",
                    "-v", f"{work_io.resolve()}:/io:ro",
                    KBUILD_DOCKER_IMAGE,
                    f"/work/{out_bin.name}", *c["args"],
                ],
                input=c["stdin"], capture_output=True, timeout=30,
            )
            ok = (mach == 183 and ref.returncode == got.returncode and ref.stdout == got.stdout)
            total_i386_insns += res.insn_count
            i386_results[nm] = {
                "source_bytes": len(raw),
                "blocks": res.block_count,
                "insns": res.insn_count,
                "imports": res.import_count,
                "output_elf_machine": mach,
                "hardened": True,
                "rc": got.returncode,
                "ref_rc": ref.returncode,
                "stdout_bytes": len(got.stdout),
                "byte_exact": (ref.stdout == got.stdout),
                "passed": bool(ok),
            }

            # Extra live decompress round-trip + 1-byte tamper control on i386 bzip2
            if nm == "bzip2" and ok and bz2_recomp_dir is not None:
                dec = subprocess.run(
                    [
                        "docker", "run", "--rm", "--platform", "linux/arm64", "-i",
                        "-v", f"{bz2_recomp_dir.resolve()}:/work:ro", KBUILD_DOCKER_IMAGE,
                        f"/work/{out_bin.name}", "-dc",
                    ],
                    input=got.stdout, capture_output=True, timeout=30,
                )
                tampered = bytearray(got.stdout)
                tampered[len(tampered) // 2] ^= 0x55
                dec_bad = subprocess.run(
                    [
                        "docker", "run", "--rm", "--platform", "linux/arm64", "-i",
                        "-v", f"{bz2_recomp_dir.resolve()}:/work:ro", KBUILD_DOCKER_IMAGE,
                        f"/work/{out_bin.name}", "-dc",
                    ],
                    input=bytes(tampered), capture_output=True, timeout=30,
                )
                i386_results[nm]["roundtrip_exact"] = (dec.returncode == 0 and dec.stdout == c["stdin"])
                i386_results[nm]["tamper_caught"] = (dec_bad.returncode != 0)
                i386_results[nm]["passed"] = bool(
                    i386_results[nm]["passed"]
                    and i386_results[nm]["roundtrip_exact"]
                    and i386_results[nm]["tamper_caught"]
                )

            # Live 1-byte input mutation control on i386 xxd
            if nm == "xxd" and ok and xxd_recomp_dir is not None:
                mut_in = bytearray(c["stdin"])
                mut_in[0] ^= 0x01
                got_mut = subprocess.run(
                    [
                        "docker", "run", "--rm", "--platform", "linux/arm64", "-i",
                        "-v", f"{xxd_recomp_dir.resolve()}:/work:ro", KBUILD_DOCKER_IMAGE,
                        f"/work/{out_bin.name}",
                    ],
                    input=bytes(mut_in), capture_output=True, timeout=30,
                )
                i386_results[nm]["mutation_caught"] = (got_mut.returncode == 0 and got_mut.stdout != got.stdout)
                i386_results[nm]["passed"] = bool(i386_results[nm]["passed"] and i386_results[nm]["mutation_caught"])

        out["wild_linux_i386"] = i386_results
        out["wild_linux_i386_passed"] = sum(1 for v in i386_results.values() if v["passed"])
        out["wild_linux_i386_total"] = len(i386_results)
        out["wild_linux_i386_total_insns"] = total_i386_insns
        out["bzip2_tamper_caught"] = bool(i386_results["bzip2"].get("tamper_caught"))
        out["xxd_mutation_caught"] = bool(i386_results["xxd"].get("mutation_caught"))

        # --- Part B: Full-CRT Win32 x86 PE32 .exe Rescue (i686-w64-mingw32-gcc, KERNEL32 + UCRT) ---
        mingw32 = _find_mingw("i686-w64-mingw32-gcc")
        host_cc = _find_host_arm64_clang()
        src_c = td_p / "mingw32_cli.c"
        src_c.write_text(FULL_CRT_MINGW_CLI_C, encoding="utf-8")
        native32 = td_p / "native32_cli_arm64"
        subprocess.run([host_cc, "-arch", "arm64", "-O2", str(src_c), "-o", str(native32)], check=True, capture_output=True, timeout=60)
        ref32 = subprocess.run([str(native32), "check", "win32ok"], capture_output=True, text=True, timeout=30)
        exp32 = ref32.stdout.strip()
        exe32 = td_p / "mingw32_cli.exe"
        cp32 = subprocess.run([mingw32, "-O2", "-s", str(src_c), "-o", str(exe32)], capture_output=True, text=True, timeout=60)
        if cp32.returncode != 0:
            raise RuntimeError(f"mingw32 compile failed: {cp32.stderr}")
        pe32_raw = exe32.read_bytes()
        w32_res = recompile_windows_userland_pe(
            pe32_raw, name="mingw32_cli", target_os="macos_arm64", out_dir=td_p / "w32_arm64", harden=True,
        )
        run32 = subprocess.run([w32_res.output_binary, "check", "win32ok"], capture_output=True, text=True, timeout=30)

        mut32_c = td_p / "mingw32_cli_mut.c"
        mut32_c.write_text(FULL_CRT_MINGW_CLI_C.replace("0x5A5Au", "0x5B5Au"), encoding="utf-8")
        exe32_mut = td_p / "mingw32_cli_mut.exe"
        subprocess.run([mingw32, "-O2", "-s", str(mut32_c), "-o", str(exe32_mut)], check=True, capture_output=True, timeout=60)
        w32_mut_res = recompile_windows_userland_pe(
            exe32_mut.read_bytes(), name="mingw32_cli_mut", target_os="macos_arm64", out_dir=td_p / "w32_mut", harden=True,
        )
        run32_mut = subprocess.run([w32_mut_res.output_binary, "check", "win32ok"], capture_output=True, text=True, timeout=30)
        w32_ok = (
            w32_res.import_count >= 30
            and ref32.returncode == 0
            and run32.returncode == 0
            and run32.stdout.strip() == exp32
            and run32_mut.returncode == 0
            and run32_mut.stdout.strip() != exp32
        )
        out["full_crt_win32_pe"] = {
            "source_bytes": len(pe32_raw),
            "blocks": w32_res.block_count,
            "insns": w32_res.insn_count,
            "imports": w32_res.import_count,
            "hardened": True,
            "stdout": run32.stdout.strip(),
            "mutation_caught": (run32_mut.returncode == 0 and run32_mut.stdout.strip() != exp32),
            "passed": bool(w32_ok),
        }

    out["passed"] = bool(
        out["wild_linux_i386_passed"] == out["wild_linux_i386_total"]
        and out["bzip2_tamper_caught"]
        and out["xxd_mutation_caught"]
        and out["full_crt_win32_pe"]["passed"]
    )
    return out
