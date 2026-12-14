"""Clean-room Unmodified Upstream Classic Multi-ISA Shared Library (`.so`) Proof Suite.

Verifies FIVE unmodified upstream third-party `libz.so` ELF32 shared libraries
across five distinct CPU architectures (never compiled by JANUS, zero Rosetta,
zero QEMU), downloading pinned official distribution packages, verifying exact
SHA-256 digests of both archives and extracted `.so` binaries, lifting 100% of
reachable instructions (`strict=True`, `0` unsupported), hardening idempotently
with `--harden`, compiling to host native code (and freestanding zero-import
WebAssembly `wasm32`), and driving each lifted library directly through its
exported C API (`zlibVersion`, `compress2`, `uncompress`, `crc32`, `adler32`):

  1. `arm32`   — Alpine Linux v3.25 `armv7` `libz.so.1.4` (Thumb-2 + ARM PLT, LE, 66,892 B)
  2. `ppc_be`  — Debian Ports `powerpc` `libz.so.1.3.2` (32-bit Big-Endian PowerPC Secure-PLT, 132,760 B)
  3. `m68k`    — Debian Ports `m68k` `libz.so.1.3.2` (Motorola 68020+ Big-Endian, 92,080 B)
  4. `mips_be` — Debian 10 Archive `mips` `libz.so.1.2.11` (MIPS32 Big-Endian O32 PIC, 112,208 B)
  5. `mips_le` — Debian 12 `mipsel` `libz.so.1.2.13` (MIPS32 Little-Endian O32 PIC, 136,860 B)

Every architecture proves:
  1. Positive RFC 1950 `compress2()` round-trip inflated byte-for-byte by host `zlib.decompress()`.
  2. Positive RFC 1950 `uncompress()` round-trip inflating host `zlib.compress()` byte-for-byte.
  3. Positive IEEE `crc32("123456789") == 0xCBF43926` & `adler32("Wikipedia") == 0x11E60398`.
  4. Negative corruption control: 1-bit flip in compressed stream returns `Z_DATA_ERROR` (`-3`).
  5. Executable image mutation control: mutates version bytes in lifted `.so` RAM and confirms
     `zlibVersion()` fails closed (`!= expected_version`).

Clean-room Apache-2.0 implementation. 100% Rosetta-free, pure-Python `.apk`/`.deb` extraction.
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Optional, Tuple
import urllib.request
import zlib

from .parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c

CLASSIC_ISA_ZLIB_SPECS: Dict[str, Dict[str, Any]] = {
    "arm32": {
        "title": "Alpine Linux v3.25 ARMv7 Thumb-2 libz.so.1.4",
        "package": "zlib-1.4-r0 (armv7)",
        "pkg_kind": "apk",
        "pkg_cache": "zlib-1.4-r0-armv7.apk",
        "so_cache": "libz.so.1.4.armv7",
        "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/armv7/zlib-1.4-r0.apk",
        "pkg_sha256": "68c1d2f14a43ed2984ed7fc9917e3a965b718b8256ffe3f63a0fdd66a0606309",
        "member": "usr/lib/libz.so.1.4",
        "so_sha256": "da5dd062f7bb2334452e6da0fffccdd691a4a478a502c4bdadbb3c29bca0bca1",
        "so_size": 66892,
        "arch": "arm32",
        "endian": "le",
        "expected_ver": "1.4",
        "mutated_ver": "9.9",
        "prefix": "zlib_arm32",
        "lib": "libc.musl-armv7.so.1",
        "wasm_name": "alpine_armv7_libz_upstream.wasm",
    },
    "ppc_be": {
        "title": "Debian Ports PowerPC 32-bit Big-Endian libz.so.1.3.2",
        "package": "zlib1g 1.3.dfsg+really1.3.2-4 (powerpc)",
        "pkg_kind": "deb",
        "pkg_cache": "zlib1g_1.3.2_powerpc.deb",
        "so_cache": "libz.so.1.3.2.powerpc",
        "url": "https://deb.debian.org/debian-ports/pool-powerpc/main/z/zlib/zlib1g_1.3.dfsg+really1.3.2-4_powerpc.deb",
        "pkg_sha256": "d60a9caf2c24017290665146531541ad42d2978870de777705eb8f6201166459",
        "member": "usr/lib/powerpc-linux-gnu/libz.so.1.3.2",
        "so_sha256": "64cf07aa2501f62c6ab6cfc2a0b77d8ca8ee986dd220cec42ae23afecd33e6b3",
        "so_size": 132760,
        "arch": "ppc_be",
        "endian": "be",
        "expected_ver": "1.3.2",
        "mutated_ver": "9.9.9",
        "prefix": "zlib_ppc_be",
        "lib": "libc.so.6 (powerpc)",
        "wasm_name": "debian_ppc_be_libz_upstream.wasm",
    },
    "m68k": {
        "title": "Debian Ports Motorola 68k Big-Endian libz.so.1.3.2",
        "package": "zlib1g 1.3.dfsg+really1.3.2-4 (m68k)",
        "pkg_kind": "deb",
        "pkg_cache": "zlib1g_1.3.2_m68k.deb",
        "so_cache": "libz.so.1.3.2.m68k",
        "url": "https://deb.debian.org/debian-ports/pool-m68k/main/z/zlib/zlib1g_1.3.dfsg+really1.3.2-4_m68k.deb",
        "pkg_sha256": "570b7aa624700708489651684f4b677ac47f557d54cac2343554ddf8d8190b6a",
        "member": "usr/lib/m68k-linux-gnu/libz.so.1.3.2",
        "so_sha256": "cb342fb5e810445bf764c05f284d9d1d43aeaa7540fc9ddef9b3461e669da5c2",
        "so_size": 92080,
        "arch": "m68k",
        "endian": "be",
        "expected_ver": "1.3.2",
        "mutated_ver": "9.9.9",
        "prefix": "zlib_m68k",
        "lib": "libc.so.6 (m68k)",
        "wasm_name": "debian_m68k_libz_upstream.wasm",
    },
    "mips_be": {
        "title": "Debian 10 Archive MIPS32 Big-Endian libz.so.1.2.11",
        "package": "zlib1g 1.2.11.dfsg-1+deb10u1 (mips)",
        "pkg_kind": "deb",
        "pkg_cache": "zlib1g_1.2.11_mips_be.deb",
        "so_cache": "libz.so.1.2.11.mips_be",
        "url": "https://archive.debian.org/debian/pool/main/z/zlib/zlib1g_1.2.11.dfsg-1+deb10u1_mips.deb",
        "pkg_sha256": "4bdbfeb78156057d54c9a5c1b82197251fcff97f99cd1441c99e5e8572612204",
        "member": "lib/mips-linux-gnu/libz.so.1.2.11",
        "so_sha256": "edc1634f99faae31c08e13b11595afd0a4f06599c25a87ca653aba47b0bfcaac",
        "so_size": 112208,
        "arch": "mips_be",
        "endian": "be",
        "expected_ver": "1.2.11",
        "mutated_ver": "9.9.99",
        "prefix": "zlib_mips_be",
        "lib": "libc.so.6 (mips)",
        "wasm_name": "debian_mips_be_libz_upstream.wasm",
    },
    "mips_le": {
        "title": "Debian 12 MIPS32 Little-Endian libz.so.1.2.13",
        "package": "zlib1g 1.2.13.dfsg-1 (mipsel)",
        "pkg_kind": "deb",
        "pkg_cache": "zlib1g_1.2.13_mipsel.deb",
        "so_cache": "libz.so.1.2.13.mips_le",
        "url": "https://deb.debian.org/debian/pool/main/z/zlib/zlib1g_1.2.13.dfsg-1_mipsel.deb",
        "pkg_sha256": "f00f85c33e27d954d4659463852e0fd60d473d6eb5a5dba639652b26ae35f25a",
        "member": "lib/mipsel-linux-gnu/libz.so.1.2.13",
        "so_sha256": "49da5f1f94c7fc39334eeb91a76999afb2e41fd074e2f73057278d99b32df1b6",
        "so_size": 136860,
        "arch": "mips_le",
        "endian": "le",
        "expected_ver": "1.2.13",
        "mutated_ver": "9.9.99",
        "prefix": "zlib_mips_le",
        "lib": "libc.so.6 (mipsel)",
        "wasm_name": "debian_mips_le_libz_upstream.wasm",
    },
}

TEST_PAYLOAD = (
    b"JANUS-AOT lifts unmodified upstream classic-ISA ELF32 shared libraries "
    b"(ARMv7 Thumb-2, PowerPC 32 BE, Motorola 68k, MIPS32 BE & LE) into portable C & zero-import WASM! "
    b"Repeated RFC 1950 DEFLATE payload: JANUS-CLASSIC-ISA-ZLIB-PROOF " * 6
)


def _cache_dir(cache_dir: Optional[Path] = None) -> Path:
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        return cache_dir
    env_dir = os.environ.get("JANUS_UPSTREAM_CACHE_DIR")
    p = Path(env_dir) if env_dir else (Path.home() / ".cache" / "janus_upstream_bins")
    p.mkdir(parents=True, exist_ok=True)
    return p


def _find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "/opt/homebrew/opt/llvm/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("Host clang compiler not found")


def _extract_apk_member(apk_bytes: bytes, member_name: str) -> bytes:
    gz_magic = b"\x1f\x8b\x08"
    starts: List[int] = []
    pos = 0
    while True:
        idx = apk_bytes.find(gz_magic, pos)
        if idx == -1:
            break
        starts.append(idx)
        pos = idx + 1
    for st in reversed(starts):
        try:
            with tarfile.open(fileobj=io.BytesIO(apk_bytes[st:]), mode="r:gz") as tf:
                for m in tf.getmembers():
                    if m.name.lstrip("./") == member_name and m.isfile():
                        f = tf.extractfile(m)
                        if f is not None:
                            return f.read()
        except Exception:
            continue
    raise FileNotFoundError(f"Member {member_name} not found in APK")


def _extract_deb_member_pure_py(deb_bytes: bytes, member_name: str) -> bytes:
    """Pure-Python Debian .deb (ar archive) extractor (portable across Linux/macOS/Windows)."""
    if not deb_bytes.startswith(b"!<arch>\n"):
        raise ValueError("Not a valid Debian ar archive")
    pos = 8
    want = member_name.lstrip("./")
    while pos + 60 <= len(deb_bytes):
        hdr = deb_bytes[pos : pos + 60]
        pos += 60
        name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        data = deb_bytes[pos : pos + size]
        pos += size + (size & 1)
        if name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers():
                    if m.name.lstrip("./") == want and m.isfile():
                        f = tf.extractfile(m)
                        if f is not None:
                            return f.read()
    raise FileNotFoundError(f"Member {member_name} not found in .deb archive")


def fetch_verified_classic_zlib_so(arch: str, cache_dir: Optional[Path] = None) -> bytes:
    if arch not in CLASSIC_ISA_ZLIB_SPECS:
        raise ValueError(f"Unknown classic ISA spec: {arch}")
    spec = CLASSIC_ISA_ZLIB_SPECS[arch]
    cdir = _cache_dir(cache_dir)
    so_path = cdir / spec["so_cache"]
    pkg_path = cdir / spec["pkg_cache"]

    if so_path.is_file():
        raw = so_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() == spec["so_sha256"] and len(raw) == spec["so_size"]:
            return raw

    if pkg_path.is_file() and hashlib.sha256(pkg_path.read_bytes()).hexdigest() == spec["pkg_sha256"]:
        pkg_raw = pkg_path.read_bytes()
    else:
        req = urllib.request.Request(spec["url"], headers={"User-Agent": "janus-aot-verifier/0.44"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            pkg_raw = resp.read()
        if hashlib.sha256(pkg_raw).hexdigest() != spec["pkg_sha256"]:
            raise ValueError(f"Package SHA-256 mismatch for {arch}")
        pkg_path.write_bytes(pkg_raw)

    if spec["pkg_kind"] == "apk":
        so_raw = _extract_apk_member(pkg_raw, spec["member"])
    else:
        so_raw = _extract_deb_member_pure_py(pkg_raw, spec["member"])
    if hashlib.sha256(so_raw).hexdigest() != spec["so_sha256"] or len(so_raw) != spec["so_size"]:
        raise ValueError(f"Extracted .so SHA-256 mismatch for {arch}")
    so_path.write_bytes(so_raw)
    return so_raw


def _c_hex_array(name: str, data: bytes) -> str:
    body = ", ".join(f"0x{b:02x}" for b in data)
    return f"static const uint8_t {name}[{len(data)}] = {{ {body} }};"


def _arch_abi_glue(arch: str, pfx: str, drv: Any) -> Dict[str, str]:
    """Return C code snippets for bus read/write, calling convention, and libc import handler."""
    up = pfx.upper()
    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    guard_got = got_vas.get("__stack_chk_guard", 0)
    is_be = CLASSIC_ISA_ZLIB_SPECS[arch]["endian"] == "be"

    w32_fn = (
        "static void w_u32(janus_bus_t *b, uint32_t va, uint32_t v) {\n"
        "    janus_mem_w8(b, va, (uint8_t)(v >> 24)); janus_mem_w8(b, va + 1u, (uint8_t)(v >> 16));\n"
        "    janus_mem_w8(b, va + 2u, (uint8_t)(v >> 8)); janus_mem_w8(b, va + 3u, (uint8_t)v);\n"
        "}\n"
        "static uint32_t r_u32(janus_bus_t *b, uint32_t va) {\n"
        "    return ((uint32_t)janus_mem_r8(b, va) << 24) | ((uint32_t)janus_mem_r8(b, va + 1u) << 16)\n"
        "         | ((uint32_t)janus_mem_r8(b, va + 2u) << 8) | (uint32_t)janus_mem_r8(b, va + 3u);\n"
        "}\n"
        if is_be
        else "static void w_u32(janus_bus_t *b, uint32_t va, uint32_t v) { janus_mem_w32(b, va, v); }\n"
        "static uint32_t r_u32(janus_bus_t *b, uint32_t va) { return janus_mem_r32(b, va); }\n"
    )

    libc_core = """
    uint32_t ret = 0u;
    if (str_eq(fn, "malloc")) {
        ret = g_alloc(a0);
    } else if (str_eq(fn, "calloc")) {
        ret = g_alloc(a0 * a1);
    } else if (str_eq(fn, "free")) {
        ret = 0u;
    } else if (str_eq(fn, "memcpy") || str_eq(fn, "memmove")) {
        if (a0 < a1) {
            for (uint32_t i = 0u; i < a2; ++i) janus_mem_w8(bus, a0 + i, janus_mem_r8(bus, a1 + i));
        } else if (a0 > a1) {
            for (uint32_t i = a2; i > 0u; --i) janus_mem_w8(bus, a0 + i - 1u, janus_mem_r8(bus, a1 + i - 1u));
        }
        ret = a0;
    } else if (str_eq(fn, "memset")) {
        for (uint32_t i = 0u; i < a2; ++i) janus_mem_w8(bus, a0 + i, (uint8_t)a1);
        ret = a0;
    } else if (str_eq(fn, "memchr")) {
        uint8_t ch = (uint8_t)a1; ret = 0u;
        for (uint32_t i = 0u; i < a2; ++i) {
            if (janus_mem_r8(bus, a0 + i) == ch) { ret = a0 + i; break; }
        }
    } else if (str_eq(fn, "strlen")) {
        uint32_t n = 0u; while (janus_mem_r8(bus, a0 + n)) n++; ret = n;
    } else if (str_eq(fn, "__errno_location")) {
        ret = ERRNO_VA;
    } else if (str_eq(fn, "__stack_chk_fail")) {
        c->halted = 1;
        return;
    }
"""

    if arch == "arm32":
        cpu_t = "janus_arm32_cpu_t"
        init_cpu = f"""
    cpu.bus = &bus;
    cpu.r[13] = STACK_TOP;
    cpu.tpidruro = TLS_BASE;
    cpu.tpidrurw = TLS_BASE;
    w_u32(&bus, TLS_BASE + 0x14u, 0x5A5A5A00u);
    w_u32(&bus, GUARD_SLOT, 0x5A5A5A00u);
    if ({hex(guard_got)}u) w_u32(&bus, {hex(guard_got)}u, GUARD_SLOT);
    cpu.on_import = on_libc;
"""
        on_imp = f"""
static void on_libc(janus_arm32_cpu_t *c, uint32_t idx, const char *fn) {{
    (void)idx;
    g_imp_calls++;
    fn = strip_bang(fn);
    janus_bus_t *bus = c->bus;
    uint32_t a0 = c->r[0], a1 = c->r[1], a2 = c->r[2];
{libc_core}
    c->r[0] = ret;
}}
static uint32_t call_guest(janus_arm32_cpu_t *cpu, uint32_t va, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4) {{
    cpu->r[13] = STACK_TOP - 32u;
    w_u32(cpu->bus, cpu->r[13], a4);
    cpu->r[0] = a0; cpu->r[1] = a1; cpu->r[2] = a2; cpu->r[3] = a3;
    {pfx}_call(cpu, va & ~1u);
    return cpu->r[0];
}}
"""
    elif arch == "ppc_be":
        cpu_t = "janus_ppc_be_cpu_t"
        init_cpu = f"""
    cpu.bus = &bus;
    cpu.gpr[1] = STACK_TOP;
    cpu.gpr[2] = TLS_BASE;
    w_u32(&bus, TLS_BASE - 0x7008u, 0x5A5A5A00u);
    w_u32(&bus, GUARD_SLOT, 0x5A5A5A00u);
    if ({hex(guard_got)}u) w_u32(&bus, {hex(guard_got)}u, GUARD_SLOT);
    cpu.on_import = on_libc;
"""
        on_imp = f"""
static void on_libc(janus_ppc_be_cpu_t *c, uint32_t idx, const char *fn) {{
    (void)idx;
    g_imp_calls++;
    fn = strip_bang(fn);
    janus_bus_t *bus = c->bus;
    uint32_t a0 = c->gpr[3], a1 = c->gpr[4], a2 = c->gpr[5];
{libc_core}
    c->gpr[3] = ret;
}}
static uint32_t call_guest(janus_ppc_be_cpu_t *cpu, uint32_t va, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4) {{
    cpu->gpr[1] = STACK_TOP - 64u;
    w_u32(cpu->bus, cpu->gpr[1], 0u);
    cpu->gpr[3] = a0; cpu->gpr[4] = a1; cpu->gpr[5] = a2; cpu->gpr[6] = a3; cpu->gpr[7] = a4;
    {pfx}_call(cpu, va);
    return cpu->gpr[3];
}}
"""
    elif arch == "m68k":
        cpu_t = "janus_m68k_cpu_t"
        init_cpu = f"""
    cpu.bus = &bus;
    cpu.a[7] = STACK_TOP;
    w_u32(&bus, GUARD_SLOT, 0x5A5A5A00u);
    if ({hex(guard_got)}u) w_u32(&bus, {hex(guard_got)}u, GUARD_SLOT);
    cpu.on_import = on_libc;
"""
        on_imp = f"""
static void on_libc(janus_m68k_cpu_t *c, uint32_t idx, const char *fn) {{
    (void)idx;
    g_imp_calls++;
    fn = strip_bang(fn);
    janus_bus_t *bus = c->bus;
    uint32_t sp = c->a[7];
    uint32_t a0 = r_u32(bus, sp + 4u), a1 = r_u32(bus, sp + 8u), a2 = r_u32(bus, sp + 12u);
{libc_core}
    c->d[0] = ret;
    c->a[0] = ret;
}}
static uint32_t call_guest(janus_m68k_cpu_t *cpu, uint32_t va, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4) {{
    uint32_t sp = STACK_TOP - 64u;
    w_u32(cpu->bus, sp + 0u, a0);
    w_u32(cpu->bus, sp + 4u, a1);
    w_u32(cpu->bus, sp + 8u, a2);
    w_u32(cpu->bus, sp + 12u, a3);
    w_u32(cpu->bus, sp + 16u, a4);
    cpu->a[7] = sp;
    cpu->d[0] = 0u;
    cpu->a[0] = 0u;
    {pfx}_call(cpu, va);
    return cpu->d[0] ? cpu->d[0] : cpu->a[0];
}}
"""
    else:  # mips_be / mips_le
        cpu_t = "janus_mips_cpu_t"
        imp_arr = f"{pfx}_import_names"
        init_cpu = f"""
    cpu.bus = &bus;
    cpu.gpr[29] = STACK_TOP;
    w_u32(&bus, GUARD_SLOT, 0x5A5A5A00u);
    if ({hex(guard_got)}u) w_u32(&bus, {hex(guard_got)}u, GUARD_SLOT);
    cpu.on_import = on_libc;
"""
        on_imp = f"""
static void on_libc(janus_mips_cpu_t *c, uint32_t idx) {{
    g_imp_calls++;
    const char *fn = (idx < {up}_IMPORT_COUNT) ? {imp_arr}[idx] : "";
    fn = strip_bang(fn);
    janus_bus_t *bus = c->bus;
    uint32_t a0 = (uint32_t)c->gpr[4], a1 = (uint32_t)c->gpr[5], a2 = (uint32_t)c->gpr[6];
{libc_core}
    c->gpr[2] = (uint64_t)(int64_t)(int32_t)ret;
}}
static uint32_t call_guest(janus_mips_cpu_t *cpu, uint32_t va, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4) {{
    uint32_t sp = STACK_TOP - 64u;
    cpu->gpr[29] = (uint64_t)sp;
    w_u32(cpu->bus, sp + 16u, a4);
    cpu->gpr[4] = (uint64_t)(int64_t)(int32_t)a0;
    cpu->gpr[5] = (uint64_t)(int64_t)(int32_t)a1;
    cpu->gpr[6] = (uint64_t)(int64_t)(int32_t)a2;
    cpu->gpr[7] = (uint64_t)(int64_t)(int32_t)a3;
    cpu->gpr[25] = (uint64_t)va; /* MIPS O32 PIC: $t9 == target fn VA */
    {pfx}_call(cpu, va);
    return (uint32_t)cpu->gpr[2];
}}
"""

    return {
        "cpu_t": cpu_t,
        "w32_fn": w32_fn,
        "init_cpu": init_cpu,
        "on_imp": on_imp,
        "up": up,
        "pfx": pfx,
    }


def _build_native_harness_c(arch: str, drv: Any, py_compressed: bytes) -> str:
    spec = CLASSIC_ISA_ZLIB_SPECS[arch]
    pfx = spec["prefix"]
    glue = _arch_abi_glue(arch, pfx, drv)
    exps = drv.exports
    exp_ver = spec["expected_ver"]
    mut_ver = spec["mutated_ver"]
    vlen = len(exp_ver) + 1
    return f'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

{_c_hex_array("g_plain_in", TEST_PAYLOAD)}
{_c_hex_array("g_py_z_in", py_compressed)}

static uint8_t g_heap[4 * 1024 * 1024];
static uint32_t g_heap_off = 32u;
static uint8_t g_data[65536];
static uint32_t g_imp_calls = 0u;

static const uint32_t STACK_BASE  = 0x40000000u;
static const uint32_t STACK_TOP   = 0x4007E000u;
static const uint32_t DATA_BASE   = 0x50000000u;
static const uint32_t TLS_BASE    = 0x50008000u;
static const uint32_t ERRNO_VA    = 0x50000100u;
static const uint32_t GUARD_SLOT  = 0x50000120u;
static const uint32_t HEAP_BASE   = 0x60000000u;

static int str_eq(const char *a, const char *b) {{ return strcmp(a, b) == 0; }}
static const char *strip_bang(const char *fn) {{
    if (!fn) return "UNKNOWN";
    const char *p = strchr(fn, '!');
    return p ? (p + 1) : fn;
}}
static uint32_t g_alloc(uint32_t sz) {{
    uint32_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16u;
    if (off + sz > (uint32_t)sizeof(g_heap)) return 0u;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void r_cstr(janus_bus_t *b, uint32_t va, char *d, size_t m) {{
    size_t i = 0;
    if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{
        uint8_t ch = janus_mem_r8(b, va + (uint32_t)i);
        d[i] = (char)ch;
        if (!ch) return;
    }}
    d[i] = 0;
}}
static void w_bytes(janus_bus_t *b, uint32_t va, const uint8_t *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) janus_mem_w8(b, va + (uint32_t)i, s[i]);
}}
{glue["w32_fn"]}
{glue["on_imp"]}

int main(int argc, char **argv) {{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    static uint8_t img_ram[{glue["up"]}_IMAGE_SIZE];
    memcpy(img_ram, {pfx}_image_bytes, {glue["up"]}_IMAGE_SIZE);
    static uint8_t stack_ram[512 * 1024];
    memset(stack_ram, 0, sizeof(stack_ram));

    int mode = 0;
    if (argc > 1 && strcmp(argv[1], "--corrupt") == 0) mode = 1;
    else if (argc > 1 && strcmp(argv[1], "--mutate-version") == 0) {{
        mode = 2;
        for (size_t i = 0; i + {vlen} <= {glue["up"]}_IMAGE_SIZE; ++i) {{
            if (memcmp(img_ram + i, "{exp_ver}\\0", {vlen}) == 0) memcpy(img_ram + i, "{mut_ver}\\0", {vlen});
        }}
    }}

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    janus_bus_map(&bus, {glue["up"]}_IMAGE_BASE, {glue["up"]}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, STACK_BASE, sizeof(stack_ram), stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    {glue["cpu_t"]} cpu;
    memset(&cpu, 0, sizeof(cpu));
{glue["init_cpu"]}
    janus_harden_reset();

    uint32_t ver_va = call_guest(&cpu, {hex(exps["zlibVersion"])}u, 0, 0, 0, 0, 0);
    char ver[64];
    r_cstr(&bus, ver_va, ver, sizeof(ver));
    if (mode == 2) {{
        fprintf(stderr, "META 0 0 %d %u %u %llu\\n",
                g_janus_harden.last_error, (unsigned)bus.fault_count, g_imp_calls, (unsigned long long)cpu.block_count);
        fputs(ver, stdout);
        return 0;
    }}

    if (mode == 1) {{
        uint32_t z_va = g_alloc((uint32_t)sizeof(g_py_z_in) + 16u);
        w_bytes(&bus, z_va, g_py_z_in, sizeof(g_py_z_in));
        uint8_t cur = janus_mem_r8(&bus, z_va + (uint32_t)(sizeof(g_py_z_in) / 2));
        janus_mem_w8(&bus, z_va + (uint32_t)(sizeof(g_py_z_in) / 2), (uint8_t)(cur ^ 0xFFu));
        uint32_t out_va = g_alloc((uint32_t)sizeof(g_plain_in) + 64u);
        uint32_t out_len_va = g_alloc(16u);
        w_u32(&bus, out_len_va, (uint32_t)(sizeof(g_plain_in) + 64u));
        int unc_rc = (int)(int32_t)call_guest(&cpu, {hex(exps["uncompress"])}u, out_va, out_len_va, z_va, (uint32_t)sizeof(g_py_z_in), 0);
        fprintf(stderr, "META %d 0 %d %u %u %llu\\n",
                unc_rc, g_janus_harden.last_error, (unsigned)bus.fault_count, g_imp_calls, (unsigned long long)cpu.block_count);
        printf("rc=%d", unc_rc);
        return 0;
    }}

    uint32_t s_crc_va = g_alloc(16u);
    w_bytes(&bus, s_crc_va, (const uint8_t *)"123456789", 9);
    uint32_t crc_v = call_guest(&cpu, {hex(exps["crc32"])}u, 0u, s_crc_va, 9u, 0u, 0u);

    uint32_t s_adl_va = g_alloc(16u);
    w_bytes(&bus, s_adl_va, (const uint8_t *)"Wikipedia", 9);
    uint32_t adl_v = call_guest(&cpu, {hex(exps["adler32"])}u, 1u, s_adl_va, 9u, 0u, 0u);

    uint32_t src_va = g_alloc((uint32_t)sizeof(g_plain_in) + 16u);
    w_bytes(&bus, src_va, g_plain_in, sizeof(g_plain_in));
    uint32_t cmp_va = g_alloc((uint32_t)sizeof(g_plain_in) + 512u);
    uint32_t cmp_len_va = g_alloc(16u);
    w_u32(&bus, cmp_len_va, (uint32_t)(sizeof(g_plain_in) + 512u));
    int cmp_rc = (int)(int32_t)call_guest(&cpu, {hex(exps["compress2"])}u, cmp_va, cmp_len_va, src_va, (uint32_t)sizeof(g_plain_in), 6u);
    uint32_t cmp_len = r_u32(&bus, cmp_len_va);

    uint32_t pyz_va = g_alloc((uint32_t)sizeof(g_py_z_in) + 16u);
    w_bytes(&bus, pyz_va, g_py_z_in, sizeof(g_py_z_in));
    uint32_t unc_va = g_alloc((uint32_t)sizeof(g_plain_in) + 64u);
    uint32_t unc_len_va = g_alloc(16u);
    w_u32(&bus, unc_len_va, (uint32_t)(sizeof(g_plain_in) + 64u));
    int unc_rc = (int)(int32_t)call_guest(&cpu, {hex(exps["uncompress"])}u, unc_va, unc_len_va, pyz_va, (uint32_t)sizeof(g_py_z_in), 0u);
    uint32_t unc_len = r_u32(&bus, unc_len_va);
    int unc_match = (unc_len == (uint32_t)sizeof(g_plain_in));
    if (unc_match) {{
        for (size_t i = 0; i < sizeof(g_plain_in); ++i) {{
            if (janus_mem_r8(&bus, unc_va + (uint32_t)i) != g_plain_in[i]) {{ unc_match = 0; break; }}
        }}
    }}

    fprintf(stderr, "META %d %d %d %u %u %llu\\n",
            cmp_rc, unc_rc, g_janus_harden.last_error, (unsigned)bus.fault_count,
            g_imp_calls, (unsigned long long)cpu.block_count);
    printf("ver=%s crc32=0x%08x adler32=0x%08x unc_match=%d cmp_hex=", ver, crc_v, adl_v, unc_match);
    for (uint32_t i = 0; i < cmp_len; ++i) printf("%02x", (unsigned)janus_mem_r8(&bus, cmp_va + i));
    return 0;
}}
'''


def build_classic_zlib_wasm_c(arch: str, drv: Any, hardened_c: str) -> str:
    """Emit freestanding zero-import wasm32 C source matching site/app.js `alpine_zlib_so` ABI."""
    spec = CLASSIC_ISA_ZLIB_SPECS[arch]
    pfx = spec["prefix"]
    glue = _arch_abi_glue(arch, pfx, drv)
    exps = drv.exports
    return hardened_c + f'''
#define WASM_EXPORT __attribute__((visibility("default")))

static uint8_t g_img_ram[{glue["up"]}_IMAGE_SIZE];
static uint8_t g_stack_ram[256 * 1024];
static uint8_t g_data[65536];
static uint8_t g_heap[3 * 1024 * 1024];
static uint32_t g_heap_off = 32u;

static uint8_t g_in_buf[65536];
static uint8_t g_cmp_buf[70000];
static uint8_t g_out_buf[65536];
static char g_ver_buf[64];
static uint32_t g_ver_len = 0u, g_cmp_len = 0u, g_out_len = 0u;
static uint32_t g_crc32 = 0u, g_adler32 = 0u, g_imp_calls = 0u, g_blocks = 0u;

static const uint32_t STACK_BASE  = 0x40000000u;
static const uint32_t STACK_TOP   = 0x4003E000u;
static const uint32_t DATA_BASE   = 0x50000000u;
static const uint32_t TLS_BASE    = 0x50008000u;
static const uint32_t ERRNO_VA    = 0x50000100u;
static const uint32_t GUARD_SLOT  = 0x50000120u;
static const uint32_t HEAP_BASE   = 0x60000000u;

static void z_memset(uint8_t *p, uint8_t v, size_t n) {{ for (size_t i = 0; i < n; ++i) p[i] = v; }}
static void z_memcpy(uint8_t *d, const uint8_t *s, size_t n) {{ for (size_t i = 0; i < n; ++i) d[i] = s[i]; }}
static int str_eq(const char *a, const char *b) {{
    while (*a && *b) {{ if (*a != *b) return 0; ++a; ++b; }}
    return *a == *b;
}}
static const char *strip_bang(const char *fn) {{
    if (!fn) return "UNKNOWN";
    for (const char *p = fn; *p; ++p) if (*p == '!') return p + 1;
    return fn;
}}
static uint32_t g_alloc(uint32_t sz) {{
    uint32_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16u;
    if (off + sz > (uint32_t)sizeof(g_heap)) return 0u;
    z_memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void w_bytes(janus_bus_t *b, uint32_t va, const uint8_t *s, uint32_t n) {{
    for (uint32_t i = 0; i < n; ++i) janus_mem_w8(b, va + i, s[i]);
}}
{glue["w32_fn"]}
{glue["on_imp"]}

WASM_EXPORT uint32_t janus_wasm_get_input_ptr(void) {{ return (uint32_t)(uintptr_t)g_in_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_version_ptr(void) {{ return (uint32_t)(uintptr_t)g_ver_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_version_len(void) {{ return g_ver_len; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_ptr(void) {{ return (uint32_t)(uintptr_t)g_cmp_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_len(void) {{ return g_cmp_len; }}
WASM_EXPORT uint32_t janus_wasm_get_out_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_out_len(void) {{ return g_out_len; }}
WASM_EXPORT uint32_t janus_wasm_get_crc32(void) {{ return g_crc32; }}
WASM_EXPORT uint32_t janus_wasm_get_adler32(void) {{ return g_adler32; }}
WASM_EXPORT uint32_t janus_wasm_get_blocks(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_imports(void) {{ return g_imp_calls; }}

WASM_EXPORT int32_t janus_wasm_run_zlib(uint32_t in_len, int32_t level, int32_t corrupt_flag) {{
    if (in_len > 60000u) in_len = 60000u;
    if (level < 0 || level > 9) level = 6;
    z_memcpy(g_img_ram, {pfx}_image_bytes, {glue["up"]}_IMAGE_SIZE);
    z_memset(g_stack_ram, 0, sizeof(g_stack_ram));
    z_memset(g_data, 0, sizeof(g_data));
    g_heap_off = 32u;
    g_imp_calls = 0u;
    g_ver_len = 0u; g_cmp_len = 0u; g_out_len = 0u; g_crc32 = 0u; g_adler32 = 0u;

    janus_bus_t bus;
    z_memset((uint8_t *)&bus, 0, sizeof(bus));
    janus_bus_map(&bus, {glue["up"]}_IMAGE_BASE, {glue["up"]}_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, STACK_BASE, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    {glue["cpu_t"]} cpu;
    z_memset((uint8_t *)&cpu, 0, sizeof(cpu));
{glue["init_cpu"]}
    janus_harden_reset();

    uint32_t ver_va = call_guest(&cpu, {hex(exps["zlibVersion"])}u, 0, 0, 0, 0, 0);
    for (uint32_t i = 0; i + 1 < sizeof(g_ver_buf); ++i) {{
        uint8_t ch = janus_mem_r8(&bus, ver_va + i);
        g_ver_buf[i] = (char)ch;
        if (!ch) {{ g_ver_len = i; break; }}
    }}

    uint32_t src_va = g_alloc(in_len + 16u);
    w_bytes(&bus, src_va, g_in_buf, in_len);
    g_crc32 = call_guest(&cpu, {hex(exps["crc32"])}u, 0u, src_va, in_len, 0u, 0u);
    g_adler32 = call_guest(&cpu, {hex(exps["adler32"])}u, 1u, src_va, in_len, 0u, 0u);

    uint32_t cmp_cap = in_len + 1024u;
    if (cmp_cap > sizeof(g_cmp_buf)) cmp_cap = (uint32_t)sizeof(g_cmp_buf);
    uint32_t cmp_va = g_alloc(cmp_cap);
    uint32_t cmp_len_va = g_alloc(16u);
    w_u32(&bus, cmp_len_va, cmp_cap);
    int32_t cmp_rc = (int32_t)call_guest(&cpu, {hex(exps["compress2"])}u, cmp_va, cmp_len_va, src_va, in_len, (uint32_t)level);
    g_cmp_len = r_u32(&bus, cmp_len_va);
    if (g_cmp_len > sizeof(g_cmp_buf)) g_cmp_len = (uint32_t)sizeof(g_cmp_buf);
    for (uint32_t i = 0; i < g_cmp_len; ++i) g_cmp_buf[i] = janus_mem_r8(&bus, cmp_va + i);

    if (cmp_rc != 0) {{ g_blocks = (uint32_t)cpu.block_count; return cmp_rc; }}

    if (corrupt_flag && g_cmp_len > 4u) {{
        uint32_t mid = g_cmp_len / 2u;
        janus_mem_w8(&bus, cmp_va + mid, (uint8_t)(janus_mem_r8(&bus, cmp_va + mid) ^ 0xFFu));
    }}
    uint32_t out_va = g_alloc(sizeof(g_out_buf));
    uint32_t out_len_va = g_alloc(16u);
    w_u32(&bus, out_len_va, (uint32_t)sizeof(g_out_buf));
    int32_t unc_rc = (int32_t)call_guest(&cpu, {hex(exps["uncompress"])}u, out_va, out_len_va, cmp_va, g_cmp_len, 0u);
    g_out_len = r_u32(&bus, out_len_va);
    if (g_out_len > sizeof(g_out_buf)) g_out_len = (uint32_t)sizeof(g_out_buf);
    for (uint32_t i = 0; i < g_out_len; ++i) g_out_buf[i] = janus_mem_r8(&bus, out_va + i);
    g_blocks = (uint32_t)cpu.block_count;
    if (bus.fault_count || g_janus_harden.last_error) return -99;
    return unc_rc;
}}

WASM_EXPORT int32_t janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{
        janus_harden_canary_frame_t cf;
        janus_harden_canary_init(&cf);
        cf.tail_canary ^= 1ull;
        return janus_harden_check_canary(&cf);
    }} else if (mode == 2) {{
        uint8_t b[8] = {{0}}, s[16] = {{0}};
        return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame);
    }} else if (mode == 3) {{
        if (!janus_harden_cfi_valid(0xBAD00001ull)) {{
            g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;
            return JANUS_HARDEN_ERR_CFI;
        }}
    }} else if (mode == 4) {{
        return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u);
    }} else if (mode == 5) {{
        uint64_t st = 3u;
        return janus_harden_step_budget(&st, 3u);
    }}
    return 0;
}}
'''


def _compile_and_run(
    host_clang: str,
    c_src: str,
    td: Path,
    stem: str,
    run_args: Tuple[str, ...],
) -> Tuple[Dict[str, Any], str]:
    c_path = td / f"{stem}.c"
    exe_name = f"{stem}.exe" if sys.platform == "win32" else stem
    b_path = td / exe_name
    if not b_path.is_file():
        c_path.write_text(c_src, encoding="utf-8")
        cc = subprocess.run(
            [host_clang, "-O0", "-fno-stack-protector", "-w", str(c_path), "-o", str(b_path)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if cc.returncode != 0:
            raise RuntimeError(f"Host compile failed ({stem}):\n{cc.stderr[:1200]}")
    run = subprocess.run([str(b_path), *run_args], capture_output=True, timeout=60, check=True)
    nl = run.stderr.index(b"\n")
    parts = run.stderr[:nl].decode("ascii").split()
    meta = {
        "rc0": int(parts[1]),
        "rc1": int(parts[2]),
        "harden_error": int(parts[3]),
        "fault_count": int(parts[4]),
        "import_calls": int(parts[5]),
        "executed_blocks": int(parts[6]),
    }
    return meta, run.stdout.decode("utf-8", errors="replace")


def verify_upstream_classic_zlib_so(arch: str, cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    spec = CLASSIC_ISA_ZLIB_SPECS[arch]
    host_clang = _find_host_clang()
    so_raw = fetch_verified_classic_zlib_so(arch, cache_dir=cache_dir)
    drv = safe_load_driver_bytes(so_raw, name=f"libz_{arch}.so")
    lift = lift_any_driver(drv, prefix=spec["prefix"], strict=True)
    assert len(lift.unsupported) == 0, lift.unsupported
    h1 = harden_lifted_c(lift)
    h2 = harden_lifted_c(h1.lift)
    assert h1.lift.c_source == h2.lift.c_source

    py_compressed = zlib.compress(TEST_PAYLOAD, level=6)
    with tempfile.TemporaryDirectory(prefix=f"janus_{arch}_zlib_") as td_str:
        td = Path(td_str)
        runner_src = h1.lift.c_source + _build_native_harness_c(arch, drv, py_compressed)

        meta_ok, out_ok = _compile_and_run(host_clang, runner_src, td, f"zlib_{arch}_runner", ())
        kv = dict(tok.split("=", 1) for tok in out_ok.strip().split())
        lifted_compressed = bytes.fromhex(kv["cmp_hex"])
        roundtrip_inflated = zlib.decompress(lifted_compressed)
        positive_ok = (
            meta_ok["rc0"] == 0
            and meta_ok["rc1"] == 0
            and meta_ok["harden_error"] == 0
            and meta_ok["fault_count"] == 0
            and kv["ver"] == spec["expected_ver"]
            and kv["crc32"] == "0xcbf43926"
            and kv["adler32"] == "0x11e60398"
            and kv["unc_match"] == "1"
            and len(lifted_compressed) < len(TEST_PAYLOAD)
            and roundtrip_inflated == TEST_PAYLOAD
        )

        meta_bad, _out_bad = _compile_and_run(host_clang, runner_src, td, f"zlib_{arch}_runner", ("--corrupt",))
        corrupt_rejected = meta_bad["rc0"] == -3 and meta_bad["fault_count"] == 0

        _m_mut, out_mut = _compile_and_run(host_clang, runner_src, td, f"zlib_{arch}_runner", ("--mutate-version",))
        mut_caught = out_mut == spec["mutated_ver"] and out_mut != spec["expected_ver"]

    return {
        "name": spec["title"],
        "package": spec["package"],
        "arch": arch,
        "format": "ELF32-SO",
        "lib": spec["lib"],
        "so_size": len(so_raw),
        "so_sha256": spec["so_sha256"],
        "export_count": len(drv.exports),
        "import_count": len(drv.imports),
        "block_count": lift.block_count,
        "insn_count": lift.insn_count,
        "unsupported_count": len(lift.unsupported),
        "zlib_version": kv["ver"],
        "crc32": kv["crc32"],
        "adler32": kv["adler32"],
        "plain_bytes": len(TEST_PAYLOAD),
        "compressed_bytes": len(lifted_compressed),
        "import_calls": meta_ok["import_calls"],
        "executed_blocks": meta_ok["executed_blocks"],
        "positive_ok": positive_ok,
        "controls": {
            "corrupt_rejected_z_data_error": corrupt_rejected,
            "corrupt_rc": meta_bad["rc0"],
            "mutation_caught": mut_caught,
            "mutated_version": out_mut,
        },
        "all_passed": all([positive_ok, corrupt_rejected, mut_caught]),
    }
