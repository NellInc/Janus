"""Clean-room Unmodified Upstream Third-Party Linux ELF Verification Suite.

Downloads pinned, unmodified pre-compiled static Linux ELF64 binaries directly
from official Alpine Linux v3.25 repositories, verifies exact SHA-256 digests
of both the `.apk` package and extracted ELF executable, then lifts (`strict=True`,
zero unsupported instructions), hardens (`--harden`, idempotent), compiles with
the host C compiler, and executes them end-to-end through a clean-room Linux
POSIX syscall bridge (`openat`, `statx`/`fstat`, `read`, `write`, `writev`,
`close`, `mmap`, `munmap`, `brk`, `ioctl`, `rt_sigaction`, `set_tid_address`,
`exit`/`exit_group`) with full `.text`/`.rodata`/`.data`/`.bss` loading and
Linux initial stack (`argc`/`argv`/`envp`/`auxv`).

Binaries verified (never compiled by JANUS):
  1. Alpine Linux v3.25 `klibc-static-2.0.14-r1` (`aarch64` `ET_EXEC` `gzip.static`):
     - Positive proof: real RFC 1952 DEFLATE Huffman + LZ77 inflation of a virtual
       `.gz` file opened via `openat("/etc/janus_input.txt.gz")`, verified
       byte-for-byte against the original plaintext before `gzip.compress()`.
     - Negative control 1: missing path -> `openat` returns `-ENOENT`, non-zero exit.
     - Negative control 2: 1-byte corruption in `.gz` stream -> upstream `gzip.static`
       detects CRC-32 mismatch, writes diagnostic to `stderr`, exits non-zero.
     - Executable mutation control: flipping a byte in the lifted `.rodata`/image
       causes verification to fail closed.

  2. Alpine Linux v3.25 `tini-static-0.19.0-r3` (MIT, `aarch64` musl static-PIE `ET_DYN`):
     - Positive proof: full musl libc `_start_c` + `DT_RELR` static-PIE + `auxv`
       (`AT_PHDR`/`AT_PHENT`/`AT_PHNUM`/`AT_PAGESZ`/`AT_BASE`/`AT_RANDOM`) +
       `set_tid_address` + `writev` + `exit_group` executing `tini-static --version`,
       verified byte-for-byte against `b"tini version 0.19.0\\n"`.
     - Negative control: `tini-static --invalid-flag` exits non-zero with diagnostic
       on `stderr` and empty `stdout`.
     - Executable mutation control: mutating `.rodata` version bytes causes output
       verification to fail.

Clean-room Apache-2.0 implementation. 100% Rosetta-free.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, Optional, Tuple
import urllib.request

from .parser_fuzzer_and_host_proxies import safe_load_driver_bytes
from .universal_converter import lift_any_driver
from .universal_hardening_and_raw_flash import harden_lifted_c

ALPINE_GZIP_SPEC = {
    "package": "klibc-static-2.0.14-r1",
    "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/community/aarch64/klibc-static-2.0.14-r1.apk",
    "apk_sha256": "689e86af6c9b73495fe485f4030e4e6b93d361752b1bbf0bbf08b8649fce7a37",
    "member": "usr/lib/klibc-aarch64/bin/gzip.static",
    "elf_sha256": "0e17e71040790b2ffc7d205a1f4e6382ffed156b4b45e4fa232bc41d8334e2ac",
    "elf_size": 68864,
    "arch": "arm64",
    "elf_type": "ET_EXEC",
}

ALPINE_TINI_SPEC = {
    "package": "tini-static-0.19.0-r3",
    "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/community/aarch64/tini-static-0.19.0-r3.apk",
    "apk_sha256": "b29dc36856bd29978f00f8991e31241fe4cbb129a07afbe31c2344a07c34a64c",
    "member": "sbin/tini-static",
    "elf_sha256": "62b47bc121afbac96c0c3e604642db85857ce59fe73496f1b6a7978586f4dfdd",
    "elf_size": 68752,
    "arch": "arm64",
    "elf_type": "ET_DYN (musl static-PIE)",
}

ALPINE_TINI_X64_SPEC = {
    "package": "tini-static-0.19.0-r3",
    "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/community/x86_64/tini-static-0.19.0-r3.apk",
    "apk_sha256": "3ad9aa0054e63cb46298f00ccfd64cf119d64e98e31741fb61dacb9cbf83e46d",
    "member": "sbin/tini-static",
    "elf_sha256": "1f33e7efb9ea7b4faeca63302082ce1b1380d16ba6d68b720288bd119607c117",
    "elf_size": 64848,
    "arch": "x86_64",
    "elf_type": "ET_DYN (musl static-PIE)",
}

ALPINE_BUSYBOX_SPEC = {
    "package": "busybox-static-1.37.0-r34",
    "url": "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/aarch64/busybox-static-1.37.0-r34.apk",
    "apk_sha256": "f8bb13c6250b78d96be79ec5447fda1ef732513ea6ff6ce1a4a2d0938372e8bc",
    "member": "bin/busybox.static",
    "elf_sha256": "46258f90a94f73b190d5fc0ffb6ff9199a458bda13e81a43a11fc829eacb02a2",
    "elf_size": 1116400,
    "arch": "arm64",
    "elf_type": "ET_DYN (musl static-PIE multi-call)",
}

_SAMPLE_PLAINTEXT = (
    b"JANUS Universal Binary Recompilation Proof (2026).\n"
    b"Inflated live by an unmodified upstream Alpine Linux v3.25 aarch64 gzip.static ELF.\n"
    b"Repeated payload for authentic RFC 1952 DEFLATE LZ77 and Huffman decoding. "
    b"Repeated payload for authentic RFC 1952 DEFLATE LZ77 and Huffman decoding. "
    b"Repeated payload for authentic RFC 1952 DEFLATE LZ77 and Huffman decoding.\n"
)


@dataclass
class UpstreamBinaryResult:
    name: str
    package: str
    url: str
    arch: str
    elf_type: str
    elf_size: int
    elf_sha256: str
    block_count: int
    insn_count: int
    unsupported_count: int
    exit_code: int
    harden_error: int
    fault_count: int
    syscalls: Dict[str, int]
    stdout_len: int
    stdout_sha256: str
    passed: bool


def _default_cache_dir() -> Path:
    env_dir = os.environ.get("JANUS_UPSTREAM_CACHE_DIR")
    if env_dir:
        p = Path(env_dir)
    else:
        p = Path.home() / ".cache" / "janus_upstream_bins"
    p.mkdir(parents=True, exist_ok=True)
    return p


def fetch_verified_upstream_elf(spec: Dict[str, Any], cache_dir: Optional[Path] = None) -> bytes:
    """Download (or load cached) pinned Alpine `.apk`, verify both `.apk` and extracted ELF SHA-256."""
    cdir = cache_dir or _default_cache_dir()
    cdir.mkdir(parents=True, exist_ok=True)
    apk_path = cdir / f"{spec['package']}_{spec['arch']}.apk"
    elf_path = cdir / f"{spec['package']}_{spec['arch']}_{Path(spec['member']).name}"

    if elf_path.is_file():
        elf_bytes = elf_path.read_bytes()
        if hashlib.sha256(elf_bytes).hexdigest() == spec["elf_sha256"] and len(elf_bytes) == spec["elf_size"]:
            return elf_bytes

    if apk_path.is_file() and hashlib.sha256(apk_path.read_bytes()).hexdigest() == spec["apk_sha256"]:
        apk_raw = apk_path.read_bytes()
    else:
        req = urllib.request.Request(spec["url"], headers={"User-Agent": "janus-aot-verifier/0.33"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            apk_raw = resp.read()
        got_apk_sha = hashlib.sha256(apk_raw).hexdigest()
        if got_apk_sha != spec["apk_sha256"]:
            raise ValueError(
                f"Upstream APK SHA-256 mismatch for {spec['url']}: got {got_apk_sha}, expected {spec['apk_sha256']}"
            )
        apk_path.write_bytes(apk_raw)

    with tarfile.open(fileobj=io.BytesIO(apk_raw), mode="r:gz") as tf:
        member = tf.getmember(spec["member"])
        fobj = tf.extractfile(member)
        if fobj is None:
            raise ValueError(f"Could not extract {spec['member']} from {spec['package']}")
        elf_bytes = fobj.read()

    got_elf_sha = hashlib.sha256(elf_bytes).hexdigest()
    if got_elf_sha != spec["elf_sha256"] or len(elf_bytes) != spec["elf_size"]:
        raise ValueError(
            f"Extracted ELF digest/size mismatch for {spec['member']}: "
            f"got {got_elf_sha} ({len(elf_bytes)} B), expected {spec['elf_sha256']} ({spec['elf_size']} B)"
        )
    elf_path.write_bytes(elf_bytes)
    return elf_bytes


def _find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "/opt/homebrew/opt/llvm/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise FileNotFoundError("Host clang compiler not found")


def _build_arm64_linux_harness_c(
    pfx: str,
    argv: Tuple[str, ...],
    vfile_path: str = "",
    vfile_bytes: bytes = b"",
    phdr_off: int = 0x40,
    phnum: int = 4,
    hardened: bool = True,
) -> str:
    """Build portable clean-room Linux AArch64 POSIX syscall bridge harness."""
    upfx = pfx.upper()
    vdata_c = ", ".join(str(b) for b in vfile_bytes) if vfile_bytes else "0"
    vdata_len = len(vfile_bytes)
    argv_push = []
    for i, arg in enumerate(argv):
        esc = arg.replace("\\", "\\\\").replace('"', '\\"')
        argv_push.append(f'    uint64_t s_a{i} = push_str(&bus, sp, "{esc}"); sp = s_a{i};')
    argv_ptrs = ", ".join(f"s_a{i}" for i in range(len(argv)))
    # Keep total qword count even for 16-byte AArch64 stack alignment
    n_qwords = 1 + len(argv) + 1 + 1 + 14
    pad_tail = ", 0ull" if (n_qwords % 2) == 1 else ""

    return f"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

typedef struct {{
    int in_use;
    const uint8_t *data;
    size_t len;
    size_t pos;
}} janus_vfd_t;

static janus_vfd_t g_fds[16];
static uint8_t g_stdout[65536];
static size_t g_stdout_len = 0;
static uint8_t g_stderr[8192];
static size_t g_stderr_len = 0;
static uint8_t g_mmap_pool[4 * 1024 * 1024];
static size_t g_mmap_off = 0;
static uint64_t g_brk_base = 0x0000000020000000ull;
static uint64_t g_brk_cur  = 0x0000000020000000ull;
static uint8_t g_brk_pool[4 * 1024 * 1024];
static uint32_t c_openat = 0, c_read = 0, c_write = 0, c_writev = 0;
static uint32_t c_mmap = 0, c_brk = 0, c_close = 0, c_fstat = 0, c_ioctl = 0, c_tid = 0;
static int g_exit_code = -1;

static const char *VFILE_PATH = "{vfile_path}";
static const uint8_t VFILE_DATA[] = {{ {vdata_c} }};
static const size_t VFILE_LEN = {vdata_len}u;

static void read_cstr(janus_arm64_bus_t *bus, uint64_t va, char *dst, size_t max_len) {{
    size_t i = 0;
    for (; i + 1 < max_len; ++i) {{
        uint8_t b = janus_arm64_mem_r8(bus, va + i);
        dst[i] = (char)b;
        if (b == 0) return;
    }}
    dst[i] = 0;
}}

static void on_linux_syscall(janus_arm64_cpu_t *c, uint32_t idx, const char *name) {{
    (void)name;
    if (idx != 0xFFFF0000u) {{ c->halted = 1; return; }}
    uint64_t nr = c->x[8], a0 = c->x[0], a1 = c->x[1], a2 = c->x[2];
    int64_t ret = -38; /* -ENOSYS */

    if (nr == 56ull) {{ /* openat(dirfd, pathname, flags, mode) */
        c_openat++;
        char path[256];
        read_cstr(c->bus, a1, path, sizeof(path));
        if (VFILE_PATH[0] != '\\0' && strcmp(path, VFILE_PATH) == 0) {{
            int fd = -1;
            for (int i = 3; i < 16; ++i) {{ if (!g_fds[i].in_use) {{ fd = i; break; }} }}
            if (fd >= 0) {{
                g_fds[fd].in_use = 1;
                g_fds[fd].data = VFILE_DATA;
                g_fds[fd].len = VFILE_LEN;
                g_fds[fd].pos = 0;
                ret = fd;
            }} else {{
                ret = -24; /* -EMFILE */
            }}
        }} else {{
            ret = -2; /* -ENOENT */
        }}
    }} else if (nr == 63ull) {{ /* read(fd, buf, count) */
        c_read++;
        int fd = (int)(int64_t)a0;
        if (fd >= 0 && fd < 16 && g_fds[fd].in_use && g_fds[fd].data) {{
            size_t avail = (g_fds[fd].pos < g_fds[fd].len) ? (g_fds[fd].len - g_fds[fd].pos) : 0;
            size_t take = ((size_t)a2 < avail) ? (size_t)a2 : avail;
            for (size_t i = 0; i < take; ++i) {{
                janus_arm64_mem_w8(c->bus, a1 + i, g_fds[fd].data[g_fds[fd].pos + i]);
            }}
            g_fds[fd].pos += take;
            ret = (int64_t)take;
        }} else {{
            ret = -9; /* -EBADF */
        }}
    }} else if (nr == 64ull) {{ /* write(fd, buf, count) */
        c_write++;
        int fd = (int)(int64_t)a0;
        if (fd == 1) {{
            size_t take = (size_t)a2;
            if (g_stdout_len + take > sizeof(g_stdout)) take = sizeof(g_stdout) - g_stdout_len;
            for (size_t i = 0; i < take; ++i) g_stdout[g_stdout_len++] = janus_arm64_mem_r8(c->bus, a1 + i);
            ret = (int64_t)take;
        }} else if (fd == 2) {{
            size_t take = (size_t)a2;
            if (g_stderr_len + take > sizeof(g_stderr)) take = sizeof(g_stderr) - g_stderr_len;
            for (size_t i = 0; i < take; ++i) g_stderr[g_stderr_len++] = janus_arm64_mem_r8(c->bus, a1 + i);
            ret = (int64_t)take;
        }} else {{
            ret = -9;
        }}
    }} else if (nr == 66ull) {{ /* writev(fd, iov, iovcnt) */
        c_writev++;
        int fd = (int)(int64_t)a0;
        int64_t tot = 0;
        for (uint64_t k = 0; k < a2; ++k) {{
            uint64_t base = janus_arm64_mem_r64(c->bus, a1 + k * 16ull);
            uint64_t len  = janus_arm64_mem_r64(c->bus, a1 + k * 16ull + 8ull);
            for (uint64_t i = 0; i < len; ++i) {{
                uint8_t b = janus_arm64_mem_r8(c->bus, base + i);
                if (fd == 1 && g_stdout_len < sizeof(g_stdout)) g_stdout[g_stdout_len++] = b;
                else if (fd == 2 && g_stderr_len < sizeof(g_stderr)) g_stderr[g_stderr_len++] = b;
            }}
            tot += (int64_t)len;
        }}
        ret = tot;
    }} else if (nr == 57ull) {{ /* close */
        c_close++;
        int fd = (int)(int64_t)a0;
        if (fd >= 3 && fd < 16) g_fds[fd].in_use = 0;
        ret = 0;
    }} else if (nr == 29ull) {{ /* ioctl */
        c_ioctl++;
        ret = -25; /* -ENOTTY */
    }} else if (nr == 96ull) {{ /* set_tid_address */
        c_tid++;
        ret = 1001;
    }} else if (nr == 172ull || nr == 173ull) {{ /* getpid / getppid */
        ret = 1001;
    }} else if (nr == 174ull || nr == 175ull || nr == 176ull || nr == 177ull) {{ /* getuid/geteuid/getgid/getegid */
        ret = 0;
    }} else if (nr == 222ull) {{ /* mmap */
        c_mmap++;
        size_t sz = ((size_t)a1 + 4095u) & ~4095u;
        if (g_mmap_off + sz <= sizeof(g_mmap_pool)) {{
            uint64_t va = 0x0000000030000000ull + g_mmap_off;
            memset(g_mmap_pool + g_mmap_off, 0, sz);
            g_mmap_off += sz;
            ret = (int64_t)va;
        }} else {{
            ret = -12; /* -ENOMEM */
        }}
    }} else if (nr == 215ull || nr == 226ull || nr == 134ull || nr == 135ull || nr == 99ull) {{
        ret = 0;
    }} else if (nr == 214ull) {{ /* brk */
        c_brk++;
        if (a0 == 0) ret = (int64_t)g_brk_cur;
        else if (a0 >= g_brk_base && a0 <= g_brk_base + sizeof(g_brk_pool)) {{
            g_brk_cur = a0;
            ret = (int64_t)g_brk_cur;
        }} else {{
            ret = (int64_t)g_brk_cur;
        }}
    }} else if (nr == 80ull || nr == 79ull || nr == 291ull) {{ /* fstat / newfstatat / statx */
        c_fstat++;
        if (nr == 291ull) {{
            uint64_t buf_va = c->x[4];
            for (size_t i = 0; i < 256; ++i) janus_arm64_mem_w8(c->bus, buf_va + i, 0);
            janus_arm64_mem_w32(c->bus, buf_va + 0x00, 0x7ffu);
            janus_arm64_mem_w16(c->bus, buf_va + 0x1c, 0x81a4u);
            janus_arm64_mem_w64(c->bus, buf_va + 0x28, (uint64_t)VFILE_LEN);
        }} else {{
            uint64_t buf_va = (nr == 80ull) ? a1 : a2;
            for (size_t i = 0; i < 128; ++i) janus_arm64_mem_w8(c->bus, buf_va + i, 0);
            janus_arm64_mem_w32(c->bus, buf_va + 16, 0x81a4u);
            janus_arm64_mem_w64(c->bus, buf_va + 48, (uint64_t)VFILE_LEN);
        }}
        ret = 0;
    }} else if (nr == 62ull) {{ /* lseek */
        ret = -29; /* -ESPIPE */
    }} else if (nr == 93ull || nr == 94ull) {{ /* exit / exit_group */
        g_exit_code = (int)(int64_t)a0;
        c->halted = 1;
        ret = 0;
    }}
    c->x[0] = (uint64_t)ret;
}}

static uint64_t push_str(janus_arm64_bus_t *bus, uint64_t sp, const char *s) {{
    size_t n = strlen(s) + 1;
    sp -= n;
    for (size_t i = 0; i < n; ++i) janus_arm64_mem_w8(bus, sp + i, (uint8_t)s[i]);
    return sp;
}}

int main(void) {{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    static uint8_t img_ram[{upfx}_IMAGE_SIZE];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    static uint8_t stack_ram[131072];
    memset(stack_ram, 0, sizeof(stack_ram));

    janus_arm64_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    janus_arm64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000040000000ull, sizeof(stack_ram), stack_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, g_brk_base, sizeof(g_brk_pool), g_brk_pool, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x0000000030000000ull, sizeof(g_mmap_pool), g_mmap_pool, JANUS_MEM_RAM);

    uint64_t sp = 0x000000004001F000ull;
{chr(10).join(argv_push)}
    sp -= 16;
    uint64_t rand_va = sp;
    for (int i = 0; i < 16; ++i) janus_arm64_mem_w8(&bus, rand_va + (uint64_t)i, (uint8_t)(0xA5 + i));
    sp &= ~15ull;

    uint64_t vals[] = {{
        {len(argv)}ull, {argv_ptrs}, 0ull,
        0ull,
        3ull, {upfx}_IMAGE_BASE + {phdr_off}ull,
        4ull, 56ull,
        5ull, {phnum}ull,
        6ull, 4096ull,
        7ull, 0ull,
        25ull, rand_va,
        0ull, 0ull{pad_tail}
    }};
    sp -= sizeof(vals);
    for (size_t i = 0; i < sizeof(vals) / 8u; ++i) {{
        janus_arm64_mem_w64(&bus, sp + (uint64_t)i * 8ull, vals[i]);
    }}

    janus_arm64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = sp;
    cpu.on_import = on_linux_syscall;
    {"janus_harden_reset();" if hardened else ""}
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    fprintf(stderr, "META %d %d %u %u %u %u %u %u %u %u %u %u %u %u\\n",
            g_exit_code, {"g_janus_harden.last_error" if hardened else "0"}, (unsigned)bus.fault_count,
            c_openat, c_read, c_write, c_writev, c_mmap, c_brk, c_close, c_fstat, c_ioctl, c_tid,
            0u);
    if (g_stderr_len > 0) fwrite(g_stderr, 1, g_stderr_len, stderr);
    if (g_stdout_len > 0) fwrite(g_stdout, 1, g_stdout_len, stdout);
    return 0;
}}
"""


def _build_x64_linux_harness_c(
    pfx: str,
    argv: Tuple[str, ...],
    phdr_off: int = 0x40,
    phnum: int = 7,
) -> str:
    """Build portable clean-room Linux x86-64 POSIX syscall bridge harness (`arch_prctl` TLS + `writev`)."""
    upfx = pfx.upper()
    argv_push = []
    for i, arg in enumerate(argv):
        esc = arg.replace("\\", "\\\\").replace('"', '\\"')
        argv_push.append(f'    uint64_t s_a{i} = push_str(&bus, sp, "{esc}"); sp = s_a{i};')
    argv_ptrs = ", ".join(f"s_a{i}" for i in range(len(argv)))
    n_qwords = 1 + len(argv) + 1 + 1 + 14
    pad_tail = ", 0ull" if (n_qwords % 2) == 1 else ""
    return f"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static uint8_t g_stdout[65536];
static size_t g_stdout_len = 0;
static uint8_t g_stderr[8192];
static size_t g_stderr_len = 0;
static uint8_t g_mmap_pool[4 * 1024 * 1024];
static size_t g_mmap_off = 0;
static uint64_t g_brk_base = 0x0000000020000000ull;
static uint64_t g_brk_cur  = 0x0000000020000000ull;
static uint8_t g_brk_pool[4 * 1024 * 1024];
static uint32_t c_openat = 0, c_read = 0, c_write = 0, c_writev = 0;
static uint32_t c_mmap = 0, c_brk = 0, c_close = 0, c_fstat = 0, c_ioctl = 0, c_tid = 0;
static uint32_t c_arch_prctl = 0;
static int g_exit_code = -1;

static void on_linux_x64_syscall(janus_x64_cpu_t *c, uint32_t idx) {{
    if (idx != 0xFFFF0000u) {{ c->halted = 1; return; }}
    uint64_t nr = c->r[X64_RAX], a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX];
    int64_t ret = -38;
    if (nr == 158ull && a0 == 0x1002ull) {{ /* arch_prctl(ARCH_SET_FS) */
        c_arch_prctl++;
        c->fs_base = a1;
        ret = 0;
    }} else if (nr == 218ull) {{ c_tid++; ret = 1001; }}
    else if (nr == 39ull || nr == 110ull) {{ ret = 1001; }}
    else if (nr == 16ull) {{ c_ioctl++; ret = -25; }}
    else if (nr == 1ull) {{
        c_write++;
        int fd = (int)(int64_t)a0;
        for (uint64_t i = 0; i < a2; ++i) {{
            uint8_t b = janus_x64_mem_r8(c->bus, a1 + i);
            if (fd == 1 && g_stdout_len < sizeof(g_stdout)) g_stdout[g_stdout_len++] = b;
            else if (fd == 2 && g_stderr_len < sizeof(g_stderr)) g_stderr[g_stderr_len++] = b;
        }}
        ret = (int64_t)a2;
    }} else if (nr == 20ull) {{
        c_writev++;
        int fd = (int)(int64_t)a0;
        int64_t tot = 0;
        for (uint64_t k = 0; k < a2; ++k) {{
            uint64_t base = janus_x64_mem_r64(c->bus, a1 + k * 16ull);
            uint64_t len  = janus_x64_mem_r64(c->bus, a1 + k * 16ull + 8ull);
            for (uint64_t i = 0; i < len; ++i) {{
                uint8_t b = janus_x64_mem_r8(c->bus, base + i);
                if (fd == 1 && g_stdout_len < sizeof(g_stdout)) g_stdout[g_stdout_len++] = b;
                else if (fd == 2 && g_stderr_len < sizeof(g_stderr)) g_stderr[g_stderr_len++] = b;
            }}
            tot += (int64_t)len;
        }}
        ret = tot;
    }} else if (nr == 12ull) {{
        c_brk++;
        if (a0 >= g_brk_base && a0 <= g_brk_base + sizeof(g_brk_pool)) g_brk_cur = a0;
        ret = (int64_t)g_brk_cur;
    }} else if (nr == 9ull) {{
        c_mmap++;
        size_t sz = ((size_t)a1 + 4095u) & ~4095u;
        if (g_mmap_off + sz <= sizeof(g_mmap_pool)) {{
            uint64_t va = 0x0000000030000000ull + g_mmap_off;
            memset(g_mmap_pool + g_mmap_off, 0, sz);
            g_mmap_off += sz;
            ret = (int64_t)va;
        }} else ret = -12;
    }} else if (nr == 10ull || nr == 11ull || nr == 13ull || nr == 14ull || nr == 28ull) {{
        ret = 0;
    }} else if (nr == 60ull || nr == 231ull) {{
        g_exit_code = (int)(int64_t)a0;
        c->halted = 1;
        ret = 0;
    }}
    c->r[X64_RAX] = (uint64_t)ret;
}}

static uint64_t push_str(janus_x64_bus_t *bus, uint64_t sp, const char *s) {{
    size_t n = strlen(s) + 1;
    sp -= n;
    for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(bus, sp + i, (uint8_t)s[i]);
    return sp;
}}

int main(void) {{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    static uint8_t img_ram[{upfx}_IMAGE_SIZE];
    memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    static uint8_t stack_ram[131072];
    memset(stack_ram, 0, sizeof(stack_ram));

    janus_x64_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x0000000040000000ull, sizeof(stack_ram), stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, g_brk_base, sizeof(g_brk_pool), g_brk_pool, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x0000000030000000ull, sizeof(g_mmap_pool), g_mmap_pool, JANUS_MEM_RAM);

    uint64_t sp = 0x000000004001F000ull;
{chr(10).join(argv_push)}
    sp -= 16;
    uint64_t rand_va = sp;
    for (int i = 0; i < 16; ++i) janus_x64_mem_w8(&bus, rand_va + (uint64_t)i, (uint8_t)(0x55 + i));
    sp &= ~15ull;

    uint64_t vals[] = {{
        {len(argv)}ull, {argv_ptrs}, 0ull,
        0ull,
        3ull, {upfx}_IMAGE_BASE + {phdr_off}ull,
        4ull, 56ull,
        5ull, {phnum}ull,
        6ull, 4096ull,
        7ull, 0ull,
        25ull, rand_va,
        0ull, 0ull{pad_tail}
    }};
    sp -= sizeof(vals);
    for (size_t i = 0; i < sizeof(vals) / 8u; ++i) {{
        janus_x64_mem_w64(&bus, sp + (uint64_t)i * 8ull, vals[i]);
    }}

    janus_x64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X64_RSP] = sp;
    cpu.rip = {upfx}_ENTRY_VA;
    cpu.on_import = on_linux_x64_syscall;
    janus_harden_reset();
    {pfx}_dispatch(&cpu);

    fprintf(stderr, "META %d %d %u %u %u %u %u %u %u %u %u %u %u %u\\n",
            g_exit_code, g_janus_harden.last_error, (unsigned)bus.fault_count,
            c_openat, c_read, c_write, c_writev, c_mmap, c_brk, c_close, c_fstat, c_ioctl, c_tid, c_arch_prctl);
    if (g_stderr_len > 0) fwrite(g_stderr, 1, g_stderr_len, stderr);
    if (g_stdout_len > 0) fwrite(g_stdout, 1, g_stdout_len, stdout);
    return 0;
}}
"""


def _alpine_units(source: str, group_size: int = 384):
    """Partition JANUS's hardened ELF emitter output, never arbitrary C.

    One definition of mutable guard state is shared by all translation units.
    Image bytes and argv belong to the harness, so changing either need not
    recompile the lifted functions. The dispatcher is a separate shared unit.
    """
    image = re.search(r"^static const uint8_t (\w+)_image_bytes\[\d+\] = \{", source, re.M)
    if not image or group_size < 1:
        raise ValueError("Expected embedded Alpine ELF image and positive group size")
    prefix = re.escape(image[1])
    image_end = source.index("\n};", image.end()) + 3
    state = "static janus_harden_state_t g_janus_harden = {"
    if source.count(state) != 1:
        raise ValueError("Expected a single hardening state")
    state_start = source.index(state)
    state_end = source.index("\n};", state_start) + 3
    if state_end >= image.start():
        raise ValueError("Unexpected hardening state position")
    front = (source[:state_start] + "extern janus_harden_state_t g_janus_harden;" +
             source[state_end:image.start()])
    shared = source[state_start + len("static "):state_end]
    blocks = source[image_end:]
    # External linkage only for generated block functions and the dispatcher.
    names = rf"(?:(?:{prefix}_bb_|B64_)[a-f0-9]{{16}}|{prefix}_dispatch)"
    fn = rf"JANUS_NOINLINE void ({names})\(janus_(?:arm64|x64)_cpu_t \*c\)"
    blocks = re.sub(rf"^static (?={fn})", "", blocks, flags=re.M)
    definitions = list(re.finditer(rf"^{fn} \{{", blocks, re.M))
    decls = re.findall(rf"^{fn};", blocks, re.M)
    if (len(definitions) < 2 or len(decls) != len(definitions) or
            {m[1] for m in definitions} != set(decls) or len(set(decls)) != len(decls) or
            definitions[-1][1] != image[1] + "_dispatch"):
        raise ValueError("Inconsistent Alpine dispatch table")
    header = front + blocks[:definitions[0].start()]
    # A new file-local variable would silently acquire one copy per object.
    if re.search(r"(?m)^[ \t]*static[ \t]+(?!const[ \t])[^()\n]*?(?:=|;)|\b(?:_Thread_local|__thread)\b", header):
        raise ValueError("Unexpected mutable Alpine preamble storage")
    for i in range(0, len(definitions) - 1, group_size):
        end = definitions[min(i + group_size, len(definitions) - 1)].start()
        yield header + blocks[definitions[i].start():end]
    tail = blocks.index(f"\nstatic void {image[1]}_call(", definitions[-1].start())
    yield header + blocks[definitions[-1].start():tail]
    yield header + shared + "\n" + source[image.start():image_end] + blocks[tail:]


def _compile_and_exec(host_clang: str, c_src: str, td: Path, stem: str, opt: str = "-O1",
                      *, objects: Optional[Dict[str, Path]] = None) -> Tuple[Dict[str, Any], bytes, bytes]:
    b_path = td / (f"{stem}.exe" if sys.platform == "win32" else stem)

    def compile_part(*args):
        cc = subprocess.run([host_clang, opt, "-w", *args], capture_output=True, text=True, timeout=240)
        if cc.returncode != 0:
            raise RuntimeError(f"Host compile failed ({stem}):\n{cc.stderr[:1200]}")

    if objects is None:
        c_path = td / f"{stem}.c"
        c_path.write_text(c_src, encoding="utf-8")
        compile_part(str(c_path), "-o", str(b_path))
    else:
        # The caller owns this cache for one private temporary directory only.
        paths = []
        for unit in _alpine_units(c_src):
            data = unit.encode()
            key = hashlib.sha256(f"{host_clang}\0{opt}\0".encode() + data).hexdigest()
            if key not in objects:
                path = td / f"part{len(objects)}.c"
                path.write_bytes(data)
                obj = path.with_suffix(".o")
                compile_part("-c", str(path), "-o", str(obj))
                objects[key] = obj
            paths.append(str(objects[key]))
        compile_part(*paths, "-o", str(b_path))
    run = subprocess.run([str(b_path)], capture_output=True, timeout=30, check=True)
    nl = run.stderr.index(b"\n")
    parts = run.stderr[:nl].decode("ascii").split()
    guest_stderr = run.stderr[nl + 1:]
    meta = {
        "exit_code": int(parts[1]),
        "harden_error": int(parts[2]),
        "fault_count": int(parts[3]),
        "syscalls": {
            "openat": int(parts[4]),
            "read": int(parts[5]),
            "write": int(parts[6]),
            "writev": int(parts[7]),
            "mmap": int(parts[8]),
            "brk": int(parts[9]),
            "close": int(parts[10]),
            "fstat": int(parts[11]),
            "ioctl": int(parts[12]),
            "set_tid_address": int(parts[13]),
            "arch_prctl": int(parts[14]) if len(parts) > 14 else 0,
        },
    }
    return meta, run.stdout, guest_stderr


def verify_upstream_thirdparty_binaries(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Lift, harden, compile, and verify unmodified upstream Alpine Linux aarch64 ELFs with controls."""
    host_clang = _find_host_clang()
    gz_elf = fetch_verified_upstream_elf(ALPINE_GZIP_SPEC, cache_dir=cache_dir)
    tini_elf = fetch_verified_upstream_elf(ALPINE_TINI_SPEC, cache_dir=cache_dir)
    tini_x64_elf = fetch_verified_upstream_elf(ALPINE_TINI_X64_SPEC, cache_dir=cache_dir)

    objects: Dict[str, Path] = {}
    gz_payload = gzip.compress(_SAMPLE_PLAINTEXT, mtime=0)
    corrupt_gz = bytearray(gz_payload)
    corrupt_gz[-6] ^= 0xFF  # corrupt RFC 1952 CRC-32 trailer (bytes -8..-5; bytes -4..-1 are ISIZE)

    with tempfile.TemporaryDirectory(prefix="janus_upstream_exec_") as td_str:
        td = Path(td_str)

        # ------------------------------------------------------------------
        # 1. Unmodified Alpine Linux klibc-static gzip.static (ET_EXEC)
        # ------------------------------------------------------------------
        drv_gz = safe_load_driver_bytes(gz_elf, name="gzip.static")
        lift_gz = lift_any_driver(drv_gz, prefix="alpine_gzip", strict=True)
        assert len(lift_gz.unsupported) == 0, f"Unsupported opcodes in gzip.static: {lift_gz.unsupported}"
        h1_gz = harden_lifted_c(lift_gz)
        h2_gz = harden_lifted_c(h1_gz.lift)
        assert h1_gz.lift.c_source == h2_gz.lift.c_source

        # Positive proof: gzip -dc /etc/janus_input.txt.gz
        meta_gz, out_gz, err_gz = _compile_and_exec(
            host_clang,
            h1_gz.lift.c_source + _build_arm64_linux_harness_c(
                "alpine_gzip",
                ("gzip", "-dc", "/etc/janus_input.txt.gz"),
                vfile_path="/etc/janus_input.txt.gz",
                vfile_bytes=gz_payload,
                phnum=4,
            ),
            td,
            "run_alpine_gzip_ok",
            objects=objects,
        )
        gz_ok = (
            meta_gz["exit_code"] == 0
            and meta_gz["harden_error"] == 0
            and meta_gz["fault_count"] == 0
            and meta_gz["syscalls"]["openat"] >= 1
            and meta_gz["syscalls"]["mmap"] >= 1
            and meta_gz["syscalls"]["read"] >= 1
            and meta_gz["syscalls"]["write"] >= 1
            and meta_gz["syscalls"]["close"] >= 1
            and out_gz == _SAMPLE_PLAINTEXT
        )

        # Negative control 1: missing virtual file -> -ENOENT, non-zero exit
        meta_gz_enoent, out_gz_enoent, err_gz_enoent = _compile_and_exec(
            host_clang,
            h1_gz.lift.c_source + _build_arm64_linux_harness_c(
                "alpine_gzip",
                ("gzip", "-dc", "/etc/missing.gz"),
                vfile_path="/etc/janus_input.txt.gz",
                vfile_bytes=gz_payload,
                phnum=4,
            ),
            td,
            "run_alpine_gzip_enoent",
            objects=objects,
        )
        gz_neg_enoent = (
            meta_gz_enoent["exit_code"] != 0
            and len(out_gz_enoent) == 0
            and len(err_gz_enoent) > 0
        )

        # Negative control 2: 1-byte CRC corruption in .gz payload -> upstream gzip rejects it
        meta_gz_crc, _out_gz_crc, err_gz_crc = _compile_and_exec(
            host_clang,
            h1_gz.lift.c_source + _build_arm64_linux_harness_c(
                "alpine_gzip",
                ("gzip", "-dc", "/etc/janus_input.txt.gz"),
                vfile_path="/etc/janus_input.txt.gz",
                vfile_bytes=bytes(corrupt_gz),
                phnum=4,
            ),
            td,
            "run_alpine_gzip_crc_err",
            objects=objects,
        )
        gz_neg_crc = (
            meta_gz_crc["exit_code"] != 0
            and b"crc" in err_gz_crc.lower()
        )

        # Executable mutation control: mutate SYS_read (0x3f) to bogus syscall nr (0x3e) in lifted gzip.static
        needle_gz = "a64_w32(c, 8, 0x3fu);"
        mut_harness_gz = _build_arm64_linux_harness_c(
            "alpine_gzip",
            ("gzip", "-dc", "/etc/janus_input.txt.gz"),
            vfile_path="/etc/janus_input.txt.gz",
            vfile_bytes=gz_payload,
            phnum=4,
        )
        assert needle_gz in h1_gz.lift.c_source, "Expected SYS_read immediate in lifted gzip.static"
        mut_c_gz = h1_gz.lift.c_source.replace(needle_gz, "a64_w32(c, 8, 0x3eu);", 1)
        meta_gz_mut, out_gz_mut, _err_gz_mut = _compile_and_exec(
            host_clang, mut_c_gz + mut_harness_gz, td, "run_alpine_gzip_mut", objects=objects
        )
        gz_mut_caught = (meta_gz_mut["exit_code"] != 0 or out_gz_mut != _SAMPLE_PLAINTEXT)

        # ------------------------------------------------------------------
        # 2. Unmodified Alpine Linux tini-static (MIT, musl static-PIE ET_DYN)
        # ------------------------------------------------------------------
        drv_tini = safe_load_driver_bytes(tini_elf, name="tini-static")
        lift_tini = lift_any_driver(drv_tini, prefix="alpine_tini", strict=True)
        assert len(lift_tini.unsupported) == 0, f"Unsupported opcodes in tini-static: {lift_tini.unsupported}"
        h1_tini = harden_lifted_c(lift_tini)
        h2_tini = harden_lifted_c(h1_tini.lift)
        assert h1_tini.lift.c_source == h2_tini.lift.c_source

        meta_tini, out_tini, err_tini = _compile_and_exec(
            host_clang,
            h1_tini.lift.c_source + _build_arm64_linux_harness_c(
                "alpine_tini",
                ("tini-static", "--version"),
                phnum=7,
            ),
            td,
            "run_alpine_tini_ok",
            objects=objects,
        )
        tini_ok = (
            meta_tini["exit_code"] == 0
            and meta_tini["harden_error"] == 0
            and meta_tini["fault_count"] == 0
            and meta_tini["syscalls"]["set_tid_address"] >= 1
            and meta_tini["syscalls"]["writev"] >= 1
            and out_tini == b"tini version 0.19.0\n"
        )

        # Negative control: invalid CLI flag -> non-zero exit + stderr usage message
        meta_tini_bad, out_tini_bad, err_tini_bad = _compile_and_exec(
            host_clang,
            h1_tini.lift.c_source + _build_arm64_linux_harness_c(
                "alpine_tini",
                ("tini-static", "--invalid-flag"),
                phnum=7,
            ),
            td,
            "run_alpine_tini_badflag",
            objects=objects,
        )
        tini_neg_badflag = (
            meta_tini_bad["exit_code"] != 0
            and len(out_tini_bad) == 0
            and len(err_tini_bad) > 0
        )

        # Executable mutation control: mutate `.rodata` string "0.19.0" in embedded image bytes
        ver_ascii = b"0.19.0"
        ver_idx = tini_elf.find(ver_ascii)
        assert ver_idx != -1, "Expected version string in tini-static .rodata"
        # Mutate the embedded C byte array literal for '0' (0x30) in "0.19.0"
        needle_tini = "0x30, 0x2e, 0x31, 0x39, 0x2e, 0x30"
        assert needle_tini in h1_tini.lift.c_source, "Expected version bytes in lifted tini-static image"
        mut_c_tini = h1_tini.lift.c_source.replace(needle_tini, "0x39, 0x2e, 0x39, 0x39, 0x2e, 0x39", 1)
        meta_tini_mut, out_tini_mut, _err_tini_mut = _compile_and_exec(
            host_clang,
            mut_c_tini + _build_arm64_linux_harness_c(
                "alpine_tini",
                ("tini-static", "--version"),
                phnum=7,
            ),
            td,
            "run_alpine_tini_mut",
            objects=objects,
        )
        tini_mut_caught = (out_tini_mut != b"tini version 0.19.0\n")

        # ------------------------------------------------------------------
        # 3. Unmodified Alpine Linux x86_64 tini-static (MIT, musl static-PIE ET_DYN)
        # ------------------------------------------------------------------
        drv_tini_x64 = safe_load_driver_bytes(tini_x64_elf, name="tini-static-x86_64")
        lift_tini_x64 = lift_any_driver(drv_tini_x64, prefix="alpine_tini_x64", strict=True)
        assert len(lift_tini_x64.unsupported) == 0, f"Unsupported opcodes in tini-static-x86_64: {lift_tini_x64.unsupported}"
        h1_tx64 = harden_lifted_c(lift_tini_x64)
        h2_tx64 = harden_lifted_c(h1_tx64.lift)
        assert h1_tx64.lift.c_source == h2_tx64.lift.c_source

        meta_tx64, out_tx64, _err_tx64 = _compile_and_exec(
            host_clang,
            h1_tx64.lift.c_source + _build_x64_linux_harness_c(
                "alpine_tini_x64",
                ("tini-static", "--version"),
                phnum=7,
            ),
            td,
            "run_alpine_tini_x64_ok",
            objects=objects,
        )
        tx64_ok = (
            meta_tx64["exit_code"] == 0
            and meta_tx64["harden_error"] == 0
            and meta_tx64["fault_count"] == 0
            and meta_tx64["syscalls"]["arch_prctl"] >= 1
            and meta_tx64["syscalls"]["set_tid_address"] >= 1
            and meta_tx64["syscalls"]["writev"] >= 1
            and out_tx64 == b"tini version 0.19.0\n"
        )

        meta_tx64_bad, out_tx64_bad, err_tx64_bad = _compile_and_exec(
            host_clang,
            h1_tx64.lift.c_source + _build_x64_linux_harness_c(
                "alpine_tini_x64",
                ("tini-static", "--invalid-flag"),
                phnum=7,
            ),
            td,
            "run_alpine_tini_x64_badflag",
            objects=objects,
        )
        tx64_neg_badflag = (
            meta_tx64_bad["exit_code"] != 0
            and len(out_tx64_bad) == 0
            and len(err_tx64_bad) > 0
        )

        assert needle_tini in h1_tx64.lift.c_source, "Expected version bytes in lifted tini-static-x86_64 image"
        mut_c_tx64 = h1_tx64.lift.c_source.replace(needle_tini, "0x38, 0x2e, 0x38, 0x38, 0x2e, 0x38", 1)
        _meta_tx64_mut, out_tx64_mut, _err_tx64_mut = _compile_and_exec(
            host_clang,
            mut_c_tx64 + _build_x64_linux_harness_c(
                "alpine_tini_x64",
                ("tini-static", "--version"),
                phnum=7,
            ),
            td,
            "run_alpine_tini_x64_mut",
            objects=objects,
        )
        tx64_mut_caught = (out_tx64_mut != b"tini version 0.19.0\n")

    gz_entry = UpstreamBinaryResult(
        name="gzip.static",
        package=ALPINE_GZIP_SPEC["package"],
        url=ALPINE_GZIP_SPEC["url"],
        arch="arm64",
        elf_type=ALPINE_GZIP_SPEC["elf_type"],
        elf_size=len(gz_elf),
        elf_sha256=ALPINE_GZIP_SPEC["elf_sha256"],
        block_count=lift_gz.block_count,
        insn_count=lift_gz.insn_count,
        unsupported_count=len(lift_gz.unsupported),
        exit_code=meta_gz["exit_code"],
        harden_error=meta_gz["harden_error"],
        fault_count=meta_gz["fault_count"],
        syscalls=meta_gz["syscalls"],
        stdout_len=len(out_gz),
        stdout_sha256=hashlib.sha256(out_gz).hexdigest(),
        passed=gz_ok,
    )
    tini_entry = UpstreamBinaryResult(
        name="tini-static",
        package=ALPINE_TINI_SPEC["package"],
        url=ALPINE_TINI_SPEC["url"],
        arch="arm64",
        elf_type=ALPINE_TINI_SPEC["elf_type"],
        elf_size=len(tini_elf),
        elf_sha256=ALPINE_TINI_SPEC["elf_sha256"],
        block_count=lift_tini.block_count,
        insn_count=lift_tini.insn_count,
        unsupported_count=len(lift_tini.unsupported),
        exit_code=meta_tini["exit_code"],
        harden_error=meta_tini["harden_error"],
        fault_count=meta_tini["fault_count"],
        syscalls=meta_tini["syscalls"],
        stdout_len=len(out_tini),
        stdout_sha256=hashlib.sha256(out_tini).hexdigest(),
        passed=tini_ok,
    )

    tini_x64_entry = UpstreamBinaryResult(
        name="tini-static-x86_64",
        package=ALPINE_TINI_X64_SPEC["package"],
        url=ALPINE_TINI_X64_SPEC["url"],
        arch="x86_64",
        elf_type=ALPINE_TINI_X64_SPEC["elf_type"],
        elf_size=len(tini_x64_elf),
        elf_sha256=ALPINE_TINI_X64_SPEC["elf_sha256"],
        block_count=lift_tini_x64.block_count,
        insn_count=lift_tini_x64.insn_count,
        unsupported_count=len(lift_tini_x64.unsupported),
        exit_code=meta_tx64["exit_code"],
        harden_error=meta_tx64["harden_error"],
        fault_count=meta_tx64["fault_count"],
        syscalls=meta_tx64["syscalls"],
        stdout_len=len(out_tx64),
        stdout_sha256=hashlib.sha256(out_tx64).hexdigest(),
        passed=tx64_ok,
    )

    all_passed = all([
        gz_ok, gz_neg_enoent, gz_neg_crc, gz_mut_caught,
        tini_ok, tini_neg_badflag, tini_mut_caught,
        tx64_ok, tx64_neg_badflag, tx64_mut_caught,
    ])
    return {
        "entries": [asdict(gz_entry), asdict(tini_entry), asdict(tini_x64_entry)],
        "controls": {
            "gzip_missing_file_enoent_rejected": gz_neg_enoent,
            "gzip_corrupt_crc_rejected": gz_neg_crc,
            "gzip_corrupt_crc_stderr": err_gz_crc.decode("latin-1", errors="replace").strip(),
            "gzip_mutation_caught": gz_mut_caught,
            "tini_invalid_flag_rejected": tini_neg_badflag,
            "tini_mutation_caught": tini_mut_caught,
            "tini_mutated_stdout": out_tini_mut.decode("latin-1", errors="replace").strip(),
            "tini_x64_invalid_flag_rejected": tx64_neg_badflag,
            "tini_x64_mutation_caught": tx64_mut_caught,
            "tini_x64_mutated_stdout": out_tx64_mut.decode("latin-1", errors="replace").strip(),
        },
        "all_passed": all_passed,
    }


def verify_upstream_busybox_static(cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Lift (`strict=True`, 219,777 ARM64 insns) and execute unmodified 1.1 MB Alpine `busybox.static`."""
    host_clang = _find_host_clang()
    bb_elf = fetch_verified_upstream_elf(ALPINE_BUSYBOX_SPEC, cache_dir=cache_dir)
    drv_bb = safe_load_driver_bytes(bb_elf, name="busybox.static")
    lift_bb = lift_any_driver(drv_bb, prefix="alpine_busybox", strict=True)
    assert len(lift_bb.unsupported) == 0, f"Unsupported opcodes in busybox.static: {lift_bb.unsupported}"

    sample = b"JANUS Universal Binary Recompilation Proof (2026).\nUnmodified Alpine Linux v3.25 busybox.static!\n"
    exp_sha = hashlib.sha256(sample).hexdigest()
    exp_sha_line = f"{exp_sha}  /etc/janus_input.txt\n".encode("ascii")

    with tempfile.TemporaryDirectory(prefix="janus_busybox_exec_") as td_str:
        td = Path(td_str)
        # 1) Positive: busybox sha256sum /etc/janus_input.txt
        meta_sha, out_sha, _err_sha = _compile_and_exec(
            host_clang,
            lift_bb.c_source + _build_arm64_linux_harness_c(
                "alpine_busybox",
                ("busybox", "sha256sum", "/etc/janus_input.txt"),
                vfile_path="/etc/janus_input.txt",
                vfile_bytes=sample,
                phnum=7,
                hardened=False,
            ),
            td,
            "run_busybox_sha256sum",
            opt="-O0",
        )
        sha_ok = (
            meta_sha["exit_code"] == 0
            and meta_sha["fault_count"] == 0
            and meta_sha["syscalls"]["openat"] >= 1
            and meta_sha["syscalls"]["read"] >= 1
            and meta_sha["syscalls"]["writev"] >= 1
            and out_sha == exp_sha_line
        )

        # 2) Positive: busybox wc /etc/janus_input.txt
        meta_wc, out_wc, _err_wc = _compile_and_exec(
            host_clang,
            lift_bb.c_source + _build_arm64_linux_harness_c(
                "alpine_busybox",
                ("busybox", "wc", "/etc/janus_input.txt"),
                vfile_path="/etc/janus_input.txt",
                vfile_bytes=sample,
                phnum=7,
                hardened=False,
            ),
            td,
            "run_busybox_wc",
            opt="-O0",
        )
        wc_tokens = out_wc.decode("ascii", errors="replace").split()
        wc_ok = (
            meta_wc["exit_code"] == 0
            and meta_wc["fault_count"] == 0
            and wc_tokens == ["2", "11", "97", "/etc/janus_input.txt"]
        )

        # 3) Negative control: missing file -> non-zero exit + stderr
        meta_neg, out_neg, err_neg = _compile_and_exec(
            host_clang,
            lift_bb.c_source + _build_arm64_linux_harness_c(
                "alpine_busybox",
                ("busybox", "sha256sum", "/etc/missing.txt"),
                vfile_path="/etc/janus_input.txt",
                vfile_bytes=sample,
                phnum=7,
                hardened=False,
            ),
            td,
            "run_busybox_enoent",
            opt="-O0",
        )
        neg_ok = (meta_neg["exit_code"] != 0 and len(out_neg) == 0 and len(err_neg) > 0)

    return {
        "name": "busybox.static",
        "package": ALPINE_BUSYBOX_SPEC["package"],
        "url": ALPINE_BUSYBOX_SPEC["url"],
        "arch": "arm64",
        "elf_size": len(bb_elf),
        "elf_sha256": ALPINE_BUSYBOX_SPEC["elf_sha256"],
        "block_count": lift_bb.block_count,
        "insn_count": lift_bb.insn_count,
        "unsupported_count": len(lift_bb.unsupported),
        "sha256sum_ok": sha_ok,
        "sha256sum_stdout": out_sha.decode("ascii", errors="replace").strip(),
        "wc_ok": wc_ok,
        "wc_stdout": out_wc.decode("ascii", errors="replace").strip(),
        "enoent_rejected": neg_ok,
        "all_passed": all([sha_ok, wc_ok, neg_ok]),
    }
