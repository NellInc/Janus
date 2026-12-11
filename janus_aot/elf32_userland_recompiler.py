"""Pass 47B: Wild 32-Bit Legacy Linux i386 ELF32 -> Native 64-Bit ARM64 ELF64 Recompiler.

Recompiles unmodified 32-bit x86 (i386) ELF32 dynamically linked PIE/ET_EXEC userland
binaries into native 64-bit ARM64 binaries (`linux_arm64` ELF64 `e_machine=183` or
`macos_arm64` Mach-O) with full 32-to-64 pointer-arena marshaling:
  - Maps the rebased 32-bit guest image (`0x00100000`), a 32 MiB 32-bit heap arena
    (`0x20000000`, size-prefixed allocations for exact `realloc`), a 512 KiB 32-bit
    stack (`0x30000000`) carrying the authentic Linux i386 initial stack layout, and
    a 64 KiB callback stack (`0x31000000`).
  - Translates 32-bit `FILE*` handles (`0x1F000001..`), `R_386_GLOB_DAT` `stdin`/
    `stdout`/`stderr` bindings, 32-bit `cdecl` stack-argument `libc` thunks, UB-free
    32-bit variadic `printf`/`fprintf`/`snprintf` formatting, `setjmp`/`longjmp`,
    `signal`/`sigaction` stubs, and optional `--harden` auto-hardening guards.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import subprocess
import time
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, load_driver_bytes
from .lift_x86 import lift_x86_driver
from .stock_linux_ko_and_io_bridges import KBUILD_DOCKER_IMAGE, _ensure_kbuild_docker_image
from .universal_hardening_and_raw_flash import harden_lifted_c
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang


_E32_DATA_IMPORTS: Dict[str, str] = {
    "stdin": "stdin",
    "stdout": "stdout",
    "stderr": "stderr",
    "optarg": "optarg",
    "optind": "optind",
    "opterr": "opterr",
    "optopt": "optopt",
    "__stack_chk_guard": "stack_chk_guard",
    "__progname": "progname",
    "__progname_full": "progname",
    "program_invocation_name": "progname",
    "program_invocation_short_name": "progname",
    "rl_readline_name": "progname",
    "rl_instream": "stdin",
}


def _emit_e32_thunk_case(raw_name: str, pfx: str) -> str:
    """Emit C99 32-bit cdecl stack-argument thunk for a Linux i386 ELF32 `libc` import."""
    norm = raw_name.split("@", 1)[0]
    if norm in ("__libc_start_main",):
        return "janus_e32_run_main(a0, c->bus, c->on_import); exit(0);"
    if norm in ("__cxa_finalize", "__register_frame_info", "__register_frame_info_bases",
                "__deregister_frame_info", "__deregister_frame_info_bases",
                "_ITM_registerTMCloneTable", "_ITM_deregisterTMCloneTable",
                "__cxa_atexit", "atexit", "setlocale", "bindtextdomain", "textdomain"):
        if norm == "setlocale":
            return "c->r[X86_EAX] = g_e32_c_locale_va;"
        return "c->r[X86_EAX] = 0u;"
    if norm in ("__stack_chk_fail", "__stack_chk_fail_local", "abort"):
        return 'fprintf(stderr, "JANUS_E32_ABORT\\n"); exit(134);'
    if norm in ("exit", "_exit", "_Exit"):
        return "fflush(NULL); exit((int)a0);"
    if norm == "__errno_location":
        return "uint32_t _ev = (uint32_t)errno; memcpy(e32_ptr(g_e32_errno_va), &_ev, 4u); c->r[X86_EAX] = g_e32_errno_va;"
    if norm == "malloc":
        return "c->r[X86_EAX] = e32_alloc(a0, 0);"
    if norm == "calloc":
        return "c->r[X86_EAX] = e32_alloc(a0 * a1, 1);"
    if norm == "realloc":
        return "c->r[X86_EAX] = e32_realloc(a0, a1);"
    if norm == "free":
        return "c->r[X86_EAX] = 0u;"
    if norm == "memcpy":
        return "if (a0 && a1 && a2) memcpy(e32_ptr(a0), e32_ptr(a1), a2); c->r[X86_EAX] = a0;"
    if norm == "memmove":
        return "if (a0 && a1 && a2) memmove(e32_ptr(a0), e32_ptr(a1), a2); c->r[X86_EAX] = a0;"
    if norm == "memset":
        return "if (a0 && a2) memset(e32_ptr(a0), (int)(unsigned char)a1, a2); c->r[X86_EAX] = a0;"
    if norm == "memcmp":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)memcmp(e32_ptr(a0), e32_ptr(a1), a2);"
    if norm == "memchr":
        return "void *_p = memchr(e32_ptr(a0), (int)(unsigned char)a1, a2); c->r[X86_EAX] = _p ? e32_host_to_va(_p) : 0u;"
    if norm == "strlen":
        return "const char *_s = (const char *)e32_ptr(a0); c->r[X86_EAX] = _s ? (uint32_t)strlen(_s) : 0u;"
    if norm == "strnlen":
        return "const char *_s = (const char *)e32_ptr(a0); c->r[X86_EAX] = _s ? (uint32_t)strnlen(_s, a1) : 0u;"
    if norm == "strcmp":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)strcmp((const char *)e32_ptr(a0), (const char *)e32_ptr(a1));"
    if norm == "strncmp":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)strncmp((const char *)e32_ptr(a0), (const char *)e32_ptr(a1), a2);"
    if norm == "strcasecmp":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)strcasecmp((const char *)e32_ptr(a0), (const char *)e32_ptr(a1));"
    if norm == "strncasecmp":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)strncasecmp((const char *)e32_ptr(a0), (const char *)e32_ptr(a1), a2);"
    if norm == "strcpy":
        return "strcpy((char *)e32_ptr(a0), (const char *)e32_ptr(a1)); c->r[X86_EAX] = a0;"
    if norm == "strncpy":
        return "strncpy((char *)e32_ptr(a0), (const char *)e32_ptr(a1), a2); c->r[X86_EAX] = a0;"
    if norm == "strcat":
        return "strcat((char *)e32_ptr(a0), (const char *)e32_ptr(a1)); c->r[X86_EAX] = a0;"
    if norm == "strncat":
        return "strncat((char *)e32_ptr(a0), (const char *)e32_ptr(a1), a2); c->r[X86_EAX] = a0;"
    if norm == "strchr":
        return "char *_p = strchr((const char *)e32_ptr(a0), (int)(int32_t)a1); c->r[X86_EAX] = _p ? e32_host_to_va(_p) : 0u;"
    if norm == "strrchr":
        return "char *_p = strrchr((const char *)e32_ptr(a0), (int)(int32_t)a1); c->r[X86_EAX] = _p ? e32_host_to_va(_p) : 0u;"
    if norm == "strstr":
        return "char *_p = strstr((const char *)e32_ptr(a0), (const char *)e32_ptr(a1)); c->r[X86_EAX] = _p ? e32_host_to_va(_p) : 0u;"
    if norm == "strcspn":
        return "c->r[X86_EAX] = (uint32_t)strcspn((const char *)e32_ptr(a0), (const char *)e32_ptr(a1));"
    if norm == "strspn":
        return "c->r[X86_EAX] = (uint32_t)strspn((const char *)e32_ptr(a0), (const char *)e32_ptr(a1));"
    if norm == "strpbrk":
        return "char *_p = strpbrk((const char *)e32_ptr(a0), (const char *)e32_ptr(a1)); c->r[X86_EAX] = _p ? e32_host_to_va(_p) : 0u;"
    if norm == "strdup":
        return "const char *_s = (const char *)e32_ptr(a0); c->r[X86_EAX] = _s ? e32_strdup(_s) : 0u;"
    if norm == "strndup":
        return "const char *_s = (const char *)e32_ptr(a0); size_t _n = _s ? strnlen(_s, a1) : 0u; uint32_t _v = e32_alloc((uint32_t)(_n + 1u), 1); if (_s && _v) memcpy(e32_ptr(_v), _s, _n); c->r[X86_EAX] = _v;"
    if norm in ("strtol", "strtoul"):
        fn = norm
        return (
            f"const char *_s = (const char *)e32_ptr(a0); char *_ep = NULL; "
            f"unsigned long _r = (unsigned long){fn}(_s ? _s : \"\", a1 ? &_ep : NULL, (int)a2); "
            f"if (a1 && _ep) {{ uint32_t _ev = e32_host_to_va(_ep); memcpy(e32_ptr(a1), &_ev, 4u); }} "
            f"c->r[X86_EAX] = (uint32_t)_r;"
        )
    if norm in ("strtoll", "strtoull"):
        return (
            f"const char *_s = (const char *)e32_ptr(a0); char *_ep = NULL; "
            f"unsigned long long _r = (unsigned long long){norm}(_s ? _s : \"\", a1 ? &_ep : NULL, (int)a2); "
            f"if (a1 && _ep) {{ uint32_t _ev = e32_host_to_va(_ep); memcpy(e32_ptr(a1), &_ev, 4u); }} "
            f"c->r[X86_EAX] = (uint32_t)_r; c->r[X86_EDX] = (uint32_t)(_r >> 32);"
        )
    if norm in ("atoi", "atol"):
        return "const char *_s = (const char *)e32_ptr(a0); c->r[X86_EAX] = (uint32_t)(int32_t)(_s ? atoi(_s) : 0);"
    if norm == "strerror":
        return "const char *_s = strerror((int)a0); c->r[X86_EAX] = e32_strdup(_s ? _s : \"error\");"
    if norm == "getenv":
        return "const char *_g = getenv((const char *)e32_ptr(a0)); c->r[X86_EAX] = _g ? e32_strdup(_g) : 0u;"
    if norm == "perror":
        return "perror((const char *)e32_ptr(a0)); c->r[X86_EAX] = 0u;"
    if norm in ("isalnum", "isalpha", "isdigit", "isspace", "isxdigit", "isprint", "isgraph", "iscntrl", "ispunct", "isupper", "islower", "toupper", "tolower"):
        return f"c->r[X86_EAX] = (uint32_t)(int32_t){norm}((int)(unsigned char)a0);"
    if norm in ("fopen", "fopen64"):
        return "FILE *_f = fopen((const char *)e32_ptr(a0), (const char *)e32_ptr(a1)); c->r[X86_EAX] = e32_reg_file(_f);"
    if norm == "fdopen":
        return "FILE *_f = fdopen((int)a0, (const char *)e32_ptr(a1)); c->r[X86_EAX] = e32_reg_file(_f);"
    if norm == "freopen":
        return "FILE *_f = freopen((const char *)e32_ptr(a0), (const char *)e32_ptr(a1), e32_file(a2)); c->r[X86_EAX] = e32_reg_file(_f);"
    if norm == "fclose":
        return "FILE *_f = e32_file(a0); c->r[X86_EAX] = (uint32_t)(int32_t)((_f && _f != stdin && _f != stdout && _f != stderr) ? fclose(_f) : 0);"
    if norm == "fflush":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)fflush(a0 ? e32_file(a0) : NULL);"
    if norm == "fread":
        return "c->r[X86_EAX] = (uint32_t)fread(e32_ptr(a0), a1, a2, e32_file(a3));"
    if norm == "fwrite":
        return "c->r[X86_EAX] = (uint32_t)fwrite(e32_ptr(a0), a1, a2, e32_file(a3));"
    if norm in ("getc", "fgetc", "getc_unlocked", "fgetc_unlocked"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)getc(e32_file(a0));"
    if norm in ("getchar", "getchar_unlocked"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)getchar();"
    if norm == "ungetc":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)ungetc((int)a0, e32_file(a1));"
    if norm in ("putc", "fputc", "putc_unlocked", "fputc_unlocked"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)putc((int)(unsigned char)a0, e32_file(a1));"
    if norm in ("putchar", "putchar_unlocked"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)putchar((int)(unsigned char)a0);"
    if norm == "puts":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)puts((const char *)e32_ptr(a0));"
    if norm == "fputs":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)fputs((const char *)e32_ptr(a0), e32_file(a1));"
    if norm == "fgets":
        return "char *_r = fgets((char *)e32_ptr(a0), (int)a1, e32_file(a2)); c->r[X86_EAX] = _r ? a0 : 0u;"
    if norm == "fseek":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)fseek(e32_file(a0), (long)(int32_t)a1, (int)a2);"
    if norm == "fseeko":
        return "int64_t _off = (int64_t)((uint64_t)a1 | ((uint64_t)a2 << 32)); c->r[X86_EAX] = (uint32_t)(int32_t)fseeko(e32_file(a0), (off_t)_off, (int)a3);"
    if norm == "ftell":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)ftell(e32_file(a0));"
    if norm == "ftello":
        return "int64_t _r = (int64_t)ftello(e32_file(a0)); c->r[X86_EAX] = (uint32_t)_r; c->r[X86_EDX] = (uint32_t)((uint64_t)_r >> 32);"
    if norm == "rewind":
        return "rewind(e32_file(a0)); c->r[X86_EAX] = 0u;"
    if norm == "ferror":
        return "c->r[X86_EAX] = (uint32_t)ferror(e32_file(a0));"
    if norm == "feof":
        return "c->r[X86_EAX] = (uint32_t)feof(e32_file(a0));"
    if norm == "clearerr":
        return "clearerr(e32_file(a0)); c->r[X86_EAX] = 0u;"
    if norm == "fileno":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)fileno(e32_file(a0));"
    if norm == "setvbuf":
        return "c->r[X86_EAX] = 0u;"
    if norm == "printf":
        return (
            "char _buf[4096]; int _n = e32_vformat(_buf, sizeof(_buf), (const char *)e32_ptr(a0), c->bus, c->r[X86_ESP] + 8u); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), stdout); c->r[X86_EAX] = (uint32_t)_n;"
        )
    if norm == "fprintf":
        return (
            "char _buf[4096]; int _n = e32_vformat(_buf, sizeof(_buf), (const char *)e32_ptr(a1), c->bus, c->r[X86_ESP] + 12u); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), e32_file(a0)); c->r[X86_EAX] = (uint32_t)_n;"
        )
    if norm == "sprintf":
        return "c->r[X86_EAX] = (uint32_t)e32_vformat((char *)e32_ptr(a0), 65536u, (const char *)e32_ptr(a1), c->bus, c->r[X86_ESP] + 12u);"
    if norm == "snprintf":
        return "c->r[X86_EAX] = (uint32_t)e32_vformat((char *)e32_ptr(a0), a1, (const char *)e32_ptr(a2), c->bus, c->r[X86_ESP] + 16u);"
    if norm == "vfprintf":
        return (
            "char _buf[4096]; int _n = e32_vformat(_buf, sizeof(_buf), (const char *)e32_ptr(a1), c->bus, a2); "
            "fwrite(_buf, 1u, (size_t)((_n < (int)sizeof(_buf)) ? _n : (int)sizeof(_buf) - 1), e32_file(a0)); c->r[X86_EAX] = (uint32_t)_n;"
        )
    if norm == "vsnprintf":
        return "c->r[X86_EAX] = (uint32_t)e32_vformat((char *)e32_ptr(a0), a1, (const char *)e32_ptr(a2), c->bus, a3);"
    if norm in ("open", "open64"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)open((const char *)e32_ptr(a0), (int)a1, (mode_t)a2);"
    if norm == "read":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)read((int)a0, e32_ptr(a1), a2);"
    if norm == "write":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)write((int)a0, e32_ptr(a1), a2);"
    if norm == "close":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)close((int)a0);"
    if norm in ("lseek", "lseek64"):
        return "int64_t _off = (int64_t)((uint64_t)a1 | ((uint64_t)a2 << 32)); int64_t _r = (int64_t)lseek((int)a0, (off_t)_off, (int)a3); c->r[X86_EAX] = (uint32_t)_r; c->r[X86_EDX] = (uint32_t)((uint64_t)_r >> 32);"
    if norm == "isatty":
        return "c->r[X86_EAX] = (uint32_t)isatty((int)a0);"
    if norm in ("unlink", "remove"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)unlink((const char *)e32_ptr(a0));"
    if norm == "rename":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)rename((const char *)e32_ptr(a0), (const char *)e32_ptr(a1));"
    if norm == "chmod":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)chmod((const char *)e32_ptr(a0), (mode_t)a1);"
    if norm in ("chown", "fchown", "fchmod", "utime", "utimensat", "umask", "signal", "sigaction", "sigemptyset", "sigaddset", "sigprocmask"):
        return "c->r[X86_EAX] = 0u;"
    if norm == "mkstemp":
        return "c->r[X86_EAX] = (uint32_t)(int32_t)mkstemp((char *)e32_ptr(a0));"
    if norm in ("stat", "lstat", "fstat", "__stat_time64", "__lstat_time64", "__fstat_time64"):
        if norm in ("fstat", "__fstat_time64"):
            return "struct stat _st; int _rc = fstat((int)a0, &_st); if (_rc == 0 && a1) e32_write_stat(a1, &_st); c->r[X86_EAX] = (uint32_t)(int32_t)_rc;"
        fn = "lstat" if "lstat" in norm else "stat"
        return f"struct stat _st; int _rc = {fn}((const char *)e32_ptr(a0), &_st); if (_rc == 0 && a1) e32_write_stat(a1, &_st); c->r[X86_EAX] = (uint32_t)(int32_t)_rc;"
    if norm in ("__utime64", "__utimensat_time64"):
        return "c->r[X86_EAX] = 0u;"
    if norm in ("__time64", "time"):
        return "int64_t _t = (int64_t)time(NULL); if (a0) memcpy(e32_ptr(a0), &_t, (norm_is_64_placeholder)); c->r[X86_EAX] = (uint32_t)_t; c->r[X86_EDX] = (uint32_t)((uint64_t)_t >> 32);".replace("(norm_is_64_placeholder)", "8u" if norm == "__time64" else "4u")
    if norm in ("getpagesize",):
        return "c->r[X86_EAX] = 4096u;"
    if norm == "tmpfile":
        return "c->r[X86_EAX] = e32_reg_file(tmpfile());"
    if norm in ("fputs_unlocked",):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)fputs((const char *)e32_ptr(a0), e32_file(a1));"
    if norm in ("fflush_unlocked",):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)fflush(a0 ? e32_file(a0) : NULL);"
    if norm in ("ferror_unlocked",):
        return "c->r[X86_EAX] = (uint32_t)ferror(e32_file(a0));"
    if norm in ("flockfile", "funlockfile", "sigaltstack", "ioctl", "using_history", "stifle_history", "unstifle_history", "add_history"):
        return "c->r[X86_EAX] = 0u;"
    if norm == "mempcpy":
        return "if (a0 && a1 && a2) memcpy(e32_ptr(a0), e32_ptr(a1), a2); c->r[X86_EAX] = a0 + a2;"
    if norm == "strtoimax":
        return (
            "const char *_s = (const char *)e32_ptr(a0); char *_ep = NULL; "
            "int64_t _r = (int64_t)strtoll(_s ? _s : \"\", a1 ? &_ep : NULL, (int)a2); "
            "if (a1 && _ep) { uint32_t _ev = e32_host_to_va(_ep); memcpy(e32_ptr(a1), &_ev, 4u); } "
            "c->r[X86_EAX] = (uint32_t)_r; c->r[X86_EDX] = (uint32_t)((uint64_t)_r >> 32);"
        )
    if norm == "mmap":
        return "uint32_t _v = e32_alloc(a1, 1); if (_v && (int)a4 >= 0) { off_t _o = lseek((int)a4, 0, SEEK_CUR); lseek((int)a4, (off_t)a5, SEEK_SET); (void)read((int)a4, e32_ptr(_v), a1); lseek((int)a4, _o, SEEK_SET); } c->r[X86_EAX] = _v ? _v : 0xFFFFFFFFu;"
    if norm in ("munmap", "mincore"):
        return "c->r[X86_EAX] = 0u;"
    if norm == "fcntl":
        return "c->r[X86_EAX] = 0u;"
    if norm == "pathconf":
        return "c->r[X86_EAX] = 4096u;"
    if norm == "realpath":
        return "char _rp[4096]; char *_r = realpath((const char *)e32_ptr(a0), _rp); if (_r) { if (a1) { strcpy((char *)e32_ptr(a1), _r); c->r[X86_EAX] = a1; } else { c->r[X86_EAX] = e32_strdup(_r); } } else { c->r[X86_EAX] = 0u; }"
    if norm == "wcstombs":
        return "c->r[X86_EAX] = 0u;"
    if norm == "strerror_r":
        return "const char *_s = strerror((int)a0); if (a1 && a2) { strncpy((char *)e32_ptr(a1), _s ? _s : \"err\", a2 - 1u); ((char *)e32_ptr(a1))[a2 - 1u] = 0; } c->r[X86_EAX] = 0u;"
    if norm in ("iconv_open", "iconv", "iconv_close"):
        return "c->r[X86_EAX] = 0xFFFFFFFFu;" if norm == "iconv_open" else "c->r[X86_EAX] = 0u;"
    if norm == "raise":
        return "c->r[X86_EAX] = 0u;"
    if norm == "random":
        return "c->r[X86_EAX] = (uint32_t)random();"
    if norm == "readline":
        return "c->r[X86_EAX] = 0u;"
    if norm == "__assert_fail":
        return "abort();"
    if norm in ("popen", "pclose", "system"):
        return "c->r[X86_EAX] = 0u;"
    if norm == "regcomp":
        return "regex_t *_rx = (regex_t *)calloc(1u, sizeof(regex_t)); int _rc = regcomp(_rx, (const char *)e32_ptr(a1), (int)a2); uint32_t _id = e32_reg_regex(_rx); if (a0) memcpy(e32_ptr(a0), &_id, 4u); c->r[X86_EAX] = (uint32_t)(int32_t)_rc;"
    if norm == "regexec":
        return "uint32_t _id = 0u; if (a0) memcpy(&_id, e32_ptr(a0), 4u); regex_t *_rx = e32_get_regex(_id); regmatch_t _pm[16]; size_t _nm = (a2 < 16u) ? a2 : 16u; int _rc = _rx ? regexec(_rx, (const char *)e32_ptr(a1), _nm, _pm, (int)a4) : 1; if (_rc == 0 && a3) { for (size_t _i = 0u; _i < _nm; ++_i) { int32_t _pair[2] = { (int32_t)_pm[_i].rm_so, (int32_t)_pm[_i].rm_eo }; memcpy(e32_ptr(a3 + (uint32_t)_i * 8u), _pair, 8u); } } c->r[X86_EAX] = (uint32_t)(int32_t)_rc;"
    if norm == "regerror":
        return "const char *_m = \"regex error\"; if (a2 && a3) { strncpy((char *)e32_ptr(a2), _m, a3 - 1u); ((char *)e32_ptr(a2))[a3 - 1u] = 0; } c->r[X86_EAX] = (uint32_t)strlen(_m) + 1u;"
    if norm == "regfree":
        return "c->r[X86_EAX] = 0u;"
    if norm in ("setjmp", "_setjmp", "sigsetjmp"):
        return (
            "uint32_t _ra = janus_mem_r32(c->bus, c->r[X86_ESP]); "
            "uint32_t _jb[6] = { c->r[X86_EBX], c->r[X86_ESI], c->r[X86_EDI], c->r[X86_EBP], c->r[X86_ESP] + 4u, _ra }; "
            "if (a0) memcpy(e32_ptr(a0), _jb, sizeof(_jb)); c->r[X86_EAX] = 0u;"
        )
    if norm in ("longjmp", "_longjmp", "siglongjmp"):
        return (
            "uint32_t _jb[6]; memset(_jb, 0, sizeof(_jb)); "
            "if (a0) memcpy(_jb, e32_ptr(a0), sizeof(_jb)); "
            "c->r[X86_EBX] = _jb[0]; c->r[X86_ESI] = _jb[1]; c->r[X86_EDI] = _jb[2]; "
            "c->r[X86_EBP] = _jb[3]; c->r[X86_ESP] = _jb[4]; "
            "c->r[X86_EAX] = (a1 == 0u) ? 1u : a1; c->eip = _jb[5]; return;"
        )
    if norm in ("getopt", "getopt_long"):
        return "c->r[X86_EAX] = (uint32_t)(int32_t)e32_getopt_long((int)a0, a1, (const char *)e32_ptr(a2), a3, a4);"
    if norm == "nl_langinfo":
        return "c->r[X86_EAX] = e32_strdup(\"UTF-8\");"
    if norm == "qsort":
        return f"uint32_t _pr = g_e32_cb_va; g_e32_cb_va = a3; qsort(e32_ptr(a0), a1, a2, e32_qsort_tramp); g_e32_cb_va = _pr; c->r[X86_EAX] = 0u;"
    if norm == "sysconf":
        return "c->r[X86_EAX] = 4096u;"
    if norm in ("strrchr", "basename", "dirname"):
        return "c->r[X86_EAX] = a0;"
    if norm in ("getline", "getdelim"):
        delim = "'\\n'" if norm == "getline" else "(int)(unsigned char)a2"
        f_arg = "a2" if norm == "getline" else "a3"
        return (
            f"char *_hb = NULL; size_t _hc = 0u; ssize_t _nr = getdelim(&_hb, &_hc, {delim}, e32_file({f_arg})); "
            "if (_nr >= 0 && _hb) { uint32_t _gv = e32_alloc((uint32_t)(_nr + 1), 1); memcpy(e32_ptr(_gv), _hb, (size_t)_nr + 1u); "
            "if (a0) memcpy(e32_ptr(a0), &_gv, 4u); if (a1) { uint32_t _gn = (uint32_t)(_nr + 1); memcpy(e32_ptr(a1), &_gn, 4u); } } "
            "free(_hb); c->r[X86_EAX] = (uint32_t)(int32_t)_nr;"
        )
    if norm in _E32_DATA_IMPORTS:
        return "c->r[X86_EAX] = 0u;"
    return f'fprintf(stderr, "JANUS_E32_UNBOUND {norm}\\n"); c->halted = 1; return;'


def _build_elf32_harness_c(driver: LoadedDriver, *, pfx: str, harden: bool = False) -> str:
    upfx = pfx.upper()
    data_slots: List[Tuple[int, str]] = []
    seen_slots: set[int] = set()
    for ie in driver.imports:
        va = ie.iat_va
        if driver.image_base <= va < driver.image_base + len(driver.image):
            nm = ie.name.split("@", 1)[0]
            if nm in _E32_DATA_IMPORTS and va not in seen_slots:
                seen_slots.add(va)
                data_slots.append((va, _E32_DATA_IMPORTS[nm]))

    lines: List[str] = [
        "/* JANUS-AOT 32-bit Linux i386 ELF32 -> 64-bit ARM64 Userland Runner */",
        "#define _GNU_SOURCE 1",
        "#include <ctype.h>",
        "#include <errno.h>",
        "#include <fcntl.h>",
        "#include <getopt.h>",
        "#include <regex.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "#include <string.h>",
        "#include <strings.h>",
        "#include <sys/stat.h>",
        "#include <time.h>",
        "#include <unistd.h>",
        f'#include "{pfx}_lifted.c"',
        "",
        "#define E32_ARENA_BASE  0x20000000u",
        "#define E32_ARENA_SIZE  (32u * 1024u * 1024u)",
        "#define E32_STACK_BASE  0x30000000u",
        "#define E32_STACK_SIZE  (512u * 1024u)",
        "#define E32_CBSTK_BASE  0x31000000u",
        "#define E32_CBSTK_SIZE  (64u * 1024u)",
        "static uint8_t *g_e32_img = NULL;",
        "static uint8_t *g_e32_arena = NULL;",
        "static uint8_t g_e32_stack[E32_STACK_SIZE];",
        "static uint8_t g_e32_cbstk[E32_CBSTK_SIZE];",
        "static uint32_t g_e32_bump = 0x1000u;",
        "static uint32_t g_e32_stdin_va  = E32_ARENA_BASE + 0x100u;",
        "static uint32_t g_e32_stdout_va = E32_ARENA_BASE + 0x104u;",
        "static uint32_t g_e32_stderr_va = E32_ARENA_BASE + 0x108u;",
        "static uint32_t g_e32_errno_va  = E32_ARENA_BASE + 0x10Cu;",
        "static uint32_t g_e32_optarg_va = E32_ARENA_BASE + 0x110u;",
        "static uint32_t g_e32_optind_va = E32_ARENA_BASE + 0x114u;",
        "static uint32_t g_e32_opterr_va = E32_ARENA_BASE + 0x118u;",
        "static uint32_t g_e32_optopt_va = E32_ARENA_BASE + 0x11Cu;",
        "static uint32_t g_e32_guard_va  = E32_ARENA_BASE + 0x120u;",
        "static uint32_t g_e32_progname_va = E32_ARENA_BASE + 0x124u;",
        "static uint32_t g_e32_c_locale_va = E32_ARENA_BASE + 0x140u;",
        "static regex_t *g_e32_regexes[64];",
        "static uint32_t g_e32_regex_cnt = 1u;",
        "static uint32_t e32_reg_regex(regex_t *r) { if (!r || g_e32_regex_cnt >= 64u) return 0u; uint32_t id = g_e32_regex_cnt++; g_e32_regexes[id] = r; return id; }",
        "static regex_t *e32_get_regex(uint32_t id) { return (id < 64u) ? g_e32_regexes[id] : NULL; }",
        "static FILE *g_e32_files[256];",
        "static uint32_t g_e32_file_cnt = 4u;",
        "static int g_e32_argc = 0;",
        "static char **g_e32_host_argv = NULL;",
        "static uint32_t g_e32_guest_argv = 0u;",
        "static uint32_t g_e32_guest_envp = 0u;",
        "static janus_bus_t *g_e32_cb_bus = NULL;",
        "static void (*g_e32_cb_on_import)(janus_x86_cpu_t *, uint32_t) = NULL;",
        "static uint32_t g_e32_cb_va = 0u;",
        "static int g_e32_trace = 0;",
        "static int g_e32_trace_n = 0;",
        "",
        "static void *e32_ptr(uint32_t va) {",
        "    if (va == 0u) return NULL;",
        f"    if (va >= {upfx}_IMAGE_BASE && va < ({upfx}_IMAGE_BASE + {upfx}_IMAGE_SIZE)) return g_e32_img + (va - {upfx}_IMAGE_BASE);",
        "    if (va >= E32_ARENA_BASE && va < (E32_ARENA_BASE + E32_ARENA_SIZE)) return g_e32_arena + (va - E32_ARENA_BASE);",
        "    if (va >= E32_STACK_BASE && va < (E32_STACK_BASE + E32_STACK_SIZE)) return g_e32_stack + (va - E32_STACK_BASE);",
        "    if (va >= E32_CBSTK_BASE && va < (E32_CBSTK_BASE + E32_CBSTK_SIZE)) return g_e32_cbstk + (va - E32_CBSTK_BASE);",
        "    return NULL;",
        "}",
        "static uint32_t e32_host_to_va(const void *p) {",
        "    const uint8_t *b = (const uint8_t *)p;",
        "    if (!b) return 0u;",
        "    if (b >= g_e32_arena && b < g_e32_arena + E32_ARENA_SIZE) return E32_ARENA_BASE + (uint32_t)(b - g_e32_arena);",
        f"    if (b >= g_e32_img && b < g_e32_img + {upfx}_IMAGE_SIZE) return {upfx}_IMAGE_BASE + (uint32_t)(b - g_e32_img);",
        "    if (b >= g_e32_stack && b < g_e32_stack + E32_STACK_SIZE) return E32_STACK_BASE + (uint32_t)(b - g_e32_stack);",
        "    return 0u;",
        "}",
        "static uint32_t e32_alloc(uint32_t sz, int zero) {",
        "    uint32_t n = (sz + 15u) & ~15u; if (n == 0u) n = 16u;",
        "    if (g_e32_bump + n + 16u > E32_ARENA_SIZE) return 0u;",
        "    uint32_t hdr = E32_ARENA_BASE + g_e32_bump;",
        "    memcpy(e32_ptr(hdr), &sz, 4u);",
        "    uint32_t va = hdr + 16u;",
        "    g_e32_bump += n + 16u;",
        "    if (zero) memset(e32_ptr(va), 0, n);",
        "    return va;",
        "}",
        "static uint32_t e32_realloc(uint32_t old_va, uint32_t new_sz) {",
        "    if (old_va == 0u) return e32_alloc(new_sz, 0);",
        "    uint32_t old_sz = 0u;",
        "    if (old_va >= E32_ARENA_BASE + 16u && old_va < E32_ARENA_BASE + E32_ARENA_SIZE) memcpy(&old_sz, e32_ptr(old_va - 16u), 4u);",
        "    uint32_t nv = e32_alloc(new_sz, 1);",
        "    if (nv && old_sz) memcpy(e32_ptr(nv), e32_ptr(old_va), (old_sz < new_sz) ? old_sz : new_sz);",
        "    return nv;",
        "}",
        "static uint32_t e32_strdup(const char *s) {",
        "    size_t l = strlen(s) + 1u; uint32_t v = e32_alloc((uint32_t)l, 1);",
        "    if (v) memcpy(e32_ptr(v), s, l); return v;",
        "}",
        "static uint32_t e32_reg_file(FILE *f) {",
        "    if (!f) return 0u;",
        "    if (f == stdin) return 0x1F000001u;",
        "    if (f == stdout) return 0x1F000002u;",
        "    if (f == stderr) return 0x1F000003u;",
        "    if (g_e32_file_cnt >= 256u) return 0u;",
        "    uint32_t idx = g_e32_file_cnt++; g_e32_files[idx] = f; return 0x1F000000u | idx;",
        "}",
        "static FILE *e32_file(uint32_t h) {",
        "    if (h == 0x1F000001u) return stdin;",
        "    if (h == 0x1F000002u) return stdout;",
        "    if (h == 0x1F000003u) return stderr;",
        "    if ((h & 0xFFFF0000u) == 0x1F000000u) { uint32_t i = h & 0xFFFFu; if (i < 256u) return g_e32_files[i]; }",
        "    return stdout;",
        "}",
        "static void e32_write_stat(uint32_t va, const struct stat *st) {",
        "    /* musl 1.2 i386 time64 struct stat (144 bytes): dev@0(8), mode@16(4), nlink@20(4), uid@24(4), gid@28(4), size@44(8), blksize@52(4), ino@88(8) */",
        "    uint8_t buf[144]; memset(buf, 0, sizeof(buf));",
        "    uint64_t dev = (uint64_t)st->st_dev, ino = (uint64_t)st->st_ino; int64_t sz = (int64_t)st->st_size;",
        "    uint32_t mode = (uint32_t)st->st_mode, nlink = (uint32_t)st->st_nlink, uid = (uint32_t)st->st_uid, gid = (uint32_t)st->st_gid, blksz = (uint32_t)st->st_blksize;",
        "    memcpy(buf + 0, &dev, 8u); memcpy(buf + 16, &mode, 4u); memcpy(buf + 20, &nlink, 4u);",
        "    memcpy(buf + 24, &uid, 4u); memcpy(buf + 28, &gid, 4u); memcpy(buf + 44, &sz, 8u);",
        "    memcpy(buf + 52, &blksz, 4u); memcpy(buf + 88, &ino, 8u);",
        "    memcpy(e32_ptr(va), buf, 144u);",
        "}",
        "static int e32_getopt_long(int argc, uint32_t argv_va, const char *optstring, uint32_t longopts_va, uint32_t longidx_va) {",
        "    char *av[64]; int ac = (argc < 63) ? argc : 63;",
        "    for (int i = 0; i < ac; ++i) { uint32_t sv = 0u; memcpy(&sv, e32_ptr(argv_va + (uint32_t)i * 4u), 4u); av[i] = (char *)e32_ptr(sv); }",
        "    av[ac] = NULL;",
        "    uint32_t g_oi = 1u; memcpy(&g_oi, e32_ptr(g_e32_optind_va), 4u); optind = (int)g_oi;",
        "    struct option lopts[64]; int lo_n = 0;",
        "    if (longopts_va) {",
        "        for (; lo_n < 63; ++lo_n) {",
        "            uint32_t ent[4]; memcpy(ent, e32_ptr(longopts_va + (uint32_t)lo_n * 16u), 16u);",
        "            if (ent[0] == 0u && ent[1] == 0u && ent[2] == 0u && ent[3] == 0u) break;",
        "            lopts[lo_n].name = (const char *)e32_ptr(ent[0]); lopts[lo_n].has_arg = (int)ent[1];",
        "            lopts[lo_n].flag = (int *)e32_ptr(ent[2]); lopts[lo_n].val = (int)ent[3];",
        "        }",
        "        memset(&lopts[lo_n], 0, sizeof(lopts[lo_n]));",
        "    }",
        "    int lidx = 0;",
        "    int r = longopts_va ? getopt_long(ac, av, optstring ? optstring : \"\", lopts, longidx_va ? &lidx : NULL) : getopt(ac, av, optstring ? optstring : \"\");",
        "    uint32_t n_oi = (uint32_t)optind; memcpy(e32_ptr(g_e32_optind_va), &n_oi, 4u);",
        "    uint32_t n_oa = optarg ? e32_strdup(optarg) : 0u; memcpy(e32_ptr(g_e32_optarg_va), &n_oa, 4u);",
        "    uint32_t n_oo = (uint32_t)optopt; memcpy(e32_ptr(g_e32_optopt_va), &n_oo, 4u);",
        "    if (longidx_va) { uint32_t _li = (uint32_t)lidx; memcpy(e32_ptr(longidx_va), &_li, 4u); }",
        "    return r;",
        "}",
        "static int e32_qsort_tramp(const void *pa, const void *pb) {",
        "    janus_x86_cpu_t sub; memset(&sub, 0, sizeof(sub));",
        "    sub.bus = g_e32_cb_bus; sub.on_import = g_e32_cb_on_import;",
        "    sub.r[X86_ESP] = E32_CBSTK_BASE + E32_CBSTK_SIZE - 64u;",
        "    x86_push32(&sub, e32_host_to_va(pb)); x86_push32(&sub, e32_host_to_va(pa));",
        f"    {pfx}_call(&sub, g_e32_cb_va); return (int)(int32_t)sub.r[X86_EAX];",
        "}",
        "static int e32_vformat(char *dst, size_t cap, const char *fmt, janus_bus_t *bus, uint32_t cur) {",
        "    size_t pos = 0u; if (!fmt) return 0; const char *p = fmt;",
        "    while (*p) {",
        "        if (*p != '%') { if (dst && pos + 1u < cap) dst[pos] = *p; pos++; p++; continue; }",
        "        const char *st = p++; if (*p == '%') { if (dst && pos + 1u < cap) dst[pos] = '%'; pos++; p++; continue; }",
        '        char sp[64]; size_t sp_pos = 0u; sp[sp_pos++] = \'%\';',
        '        while (*p && strchr("-+ #0", *p)) { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; p++; }',
        "        if (*p == '*') { p++; int _w = (int32_t)janus_mem_r32(bus, cur); cur += 4u; sp_pos += (size_t)snprintf(sp + sp_pos, sizeof(sp) - sp_pos, \"%d\", _w); }",
        "        else { while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; p++; } }",
        "        if (*p == '.') { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = '.'; p++; if (*p == '*') { p++; int _pr = (int32_t)janus_mem_r32(bus, cur); cur += 4u; sp_pos += (size_t)snprintf(sp + sp_pos, sizeof(sp) - sp_pos, \"%d\", _pr); } else { while (*p && isdigit((unsigned char)*p)) { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; p++; } } }",
        "        int lcnt = 0; while (*p == 'l') { if (sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = *p; lcnt++; p++; }",
        "        if (*p == 'z' || *p == 't') { p++; }",
        "        else if (*p == 'j' || *p == 'q') { if (sp_pos + 2u < sizeof(sp)) { sp[sp_pos++] = 'l'; sp[sp_pos++] = 'l'; } lcnt = 2; p++; }",
        "        char conv = *p ? *p++ : '\\0';",
        "        if (conv && sp_pos + 1u < sizeof(sp)) sp[sp_pos++] = conv; sp[sp_pos] = '\\0';",
        "        char tmp[512]; int n = 0;",
        "        if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {",
        "            uint64_t b = (uint64_t)janus_mem_r32(bus, cur) | ((uint64_t)janus_mem_r32(bus, cur + 4u) << 32); cur += 8u;",
        "            double dv; memcpy(&dv, &b, 8u); n = snprintf(tmp, sizeof(tmp), sp, dv);",
        "        } else if (lcnt >= 2) {",
        "            uint64_t v = (uint64_t)janus_mem_r32(bus, cur) | ((uint64_t)janus_mem_r32(bus, cur + 4u) << 32); cur += 8u;",
        "            if (conv == 'd' || conv == 'i') n = snprintf(tmp, sizeof(tmp), sp, (long long)v);",
        "            else n = snprintf(tmp, sizeof(tmp), sp, (unsigned long long)v);",
        "        } else {",
        "            uint32_t v = janus_mem_r32(bus, cur); cur += 4u;",
        "            if (conv == 'd' || conv == 'i') n = snprintf(tmp, sizeof(tmp), sp, (int32_t)v);",
        "            else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') n = snprintf(tmp, sizeof(tmp), sp, v);",
        "            else if (conv == 'c') n = snprintf(tmp, sizeof(tmp), sp, (int)(unsigned char)v);",
        "            else if (conv == 'p') n = snprintf(tmp, sizeof(tmp), sp, (void *)(uintptr_t)v);",
        '            else if (conv == \'s\') { const char *s = (const char *)e32_ptr(v); n = snprintf(tmp, sizeof(tmp), sp, s ? s : "(null)"); }',
        "            else { tmp[0] = conv; tmp[1] = '\\0'; n = conv ? 1 : 0; }",
        "        }",
        "        for (int i = 0; i < n; ++i) { if (dst && pos + 1u < cap) dst[pos] = tmp[i]; pos++; }",
        "    }",
        "    if (dst && cap > 0u) dst[(pos < cap) ? pos : (cap - 1u)] = '\\0';",
        "    return (int)pos;",
        "}",
        "static void janus_e32_run_main(uint32_t main_va, janus_bus_t *bus, void (*on_imp)(janus_x86_cpu_t *, uint32_t)) {",
        "    janus_x86_cpu_t mc; memset(&mc, 0, sizeof(mc));",
        "    mc.bus = bus; mc.on_import = on_imp;",
        "    mc.r[X86_ESP] = E32_STACK_BASE + E32_STACK_SIZE - 256u;",
        "    x86_push32(&mc, g_e32_guest_envp); x86_push32(&mc, g_e32_guest_argv); x86_push32(&mc, (uint32_t)g_e32_argc);",
        f"    {pfx}_call(&mc, main_va);",
        "    fflush(NULL);",
        "    int rc = (mc.halted || bus->trap_count > 0u) ? 124 : (int)(int32_t)mc.r[X86_EAX];",
        '    if (rc == 124 && getenv("JANUS_E32_DEBUG")) fprintf(stderr, "E32_TRAP halted=%d traps=%llu last=0x%08x eip=0x%08x\\n", mc.halted, (unsigned long long)bus->trap_count, (unsigned)bus->last_trap_target, (unsigned)mc.eip);',
        "    exit(rc);",
        "}",
        "static uint32_t e32_arg(const janus_x86_cpu_t *c, uint32_t idx) {",
        "    return janus_mem_r32(c->bus, c->r[X86_ESP] + 4u + idx * 4u);",
        "}",
        "static void janus_e32_on_import(janus_x86_cpu_t *c, uint32_t idx) {",
        "    uint32_t a0 = e32_arg(c, 0u), a1 = e32_arg(c, 1u), a2 = e32_arg(c, 2u), a3 = e32_arg(c, 3u), a4 = e32_arg(c, 4u), a5 = e32_arg(c, 5u);",
        "    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;",
        "    switch (idx) {",
    ]
    for ie in driver.imports:
        body = _emit_e32_thunk_case(ie.name, pfx)
        lines.append(f'        case {ie.index}u: /* {ie.name} */ {{ if (g_e32_trace && g_e32_trace_n++ < 40) fprintf(stderr, "IMP {ie.name}(0x%x,0x%x,0x%x)\\n", a0, a1, a2); {body} break; }}')
    lines.extend([
        "        default: c->halted = 1; return;",
        "    }",
        "    c->eip = x86_pop32(c);",
        "}",
        "",
        "int main(int argc, char **argv) {",
        '    g_e32_trace = (getenv("JANUS_E32_TRACE") != NULL);',
        "    g_e32_argc = argc; g_e32_host_argv = argv;",
        f"    g_e32_img = (uint8_t *)calloc(1u, {upfx}_IMAGE_SIZE);",
        f"    memcpy(g_e32_img, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);",
        "    g_e32_arena = (uint8_t *)calloc(1u, E32_ARENA_SIZE);",
        "    uint32_t _h_in = 0x1F000001u, _h_out = 0x1F000002u, _h_err = 0x1F000003u, _oi = 1u, _oe = 1u, _gd = 0x5A17C0DEu;",
        "    memcpy(e32_ptr(g_e32_stdin_va), &_h_in, 4u); memcpy(e32_ptr(g_e32_stdout_va), &_h_out, 4u); memcpy(e32_ptr(g_e32_stderr_va), &_h_err, 4u);",
        "    memcpy(e32_ptr(g_e32_optind_va), &_oi, 4u); memcpy(e32_ptr(g_e32_opterr_va), &_oe, 4u); memcpy(e32_ptr(g_e32_guard_va), &_gd, 4u);",
        '    memcpy(e32_ptr(g_e32_c_locale_va), "C", 2u);',
        "    uint32_t _pn = e32_strdup(argc > 0 && argv[0] ? argv[0] : \"janus32\"); memcpy(e32_ptr(g_e32_progname_va), &_pn, 4u);",
    ])
    for slot_va, kind in data_slots:
        off = slot_va - driver.image_base
        va_sym = {
            "stdin": "g_e32_stdin_va",
            "stdout": "g_e32_stdout_va",
            "stderr": "g_e32_stderr_va",
            "optarg": "g_e32_optarg_va",
            "optind": "g_e32_optind_va",
            "opterr": "g_e32_opterr_va",
            "optopt": "g_e32_optopt_va",
            "stack_chk_guard": "g_e32_guard_va",
            "progname": "g_e32_progname_va",
        }[kind]
        lines.append(f"    memcpy(g_e32_img + 0x{off:x}u, &{va_sym}, 4u);")
    lines.extend([
        "    g_e32_guest_argv = e32_alloc((uint32_t)(argc + 1) * 4u, 1);",
        "    for (int _i = 0; _i < argc; ++_i) {",
        "        uint32_t _sv = e32_strdup(argv[_i]); memcpy(e32_ptr(g_e32_guest_argv + (uint32_t)_i * 4u), &_sv, 4u);",
        "    }",
        "    g_e32_guest_envp = e32_alloc(8u, 1);",
    ])
    if harden:
        lines.append("    janus_harden_reset();")
        lines.append("    janus_harden_set_mmio_window(0ull, 0xFFFFFFFFFFFFFFFFull);")
        lines.append("    janus_harden_set_max_blocks(200000000ull);")
    lines.extend([
        "    janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        f"    janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_e32_img, JANUS_MEM_RAM);",
        "    janus_bus_map(&bus, E32_ARENA_BASE, E32_ARENA_SIZE, g_e32_arena, JANUS_MEM_RAM);",
        "    janus_bus_map(&bus, E32_STACK_BASE, E32_STACK_SIZE, g_e32_stack, JANUS_MEM_RAM);",
        "    janus_bus_map(&bus, E32_CBSTK_BASE, E32_CBSTK_SIZE, g_e32_cbstk, JANUS_MEM_RAM);",
        "    g_e32_cb_bus = &bus; g_e32_cb_on_import = janus_e32_on_import;",
        "    janus_x86_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "    cpu.bus = &bus; cpu.on_import = janus_e32_on_import;",
        "    /* Build authentic Linux i386 _start initial stack: [ESP]=argc, [ESP+4]=argv[0]..NULL, envp..NULL */",
        "    uint32_t sp = E32_STACK_BASE + E32_STACK_SIZE - 4096u;",
        "    uint32_t cur = sp;",
        "    uint32_t _ac = (uint32_t)argc; memcpy(e32_ptr(cur), &_ac, 4u); cur += 4u;",
        "    for (int _i = 0; _i < argc; ++_i) {",
        "        uint32_t _sv = 0u; memcpy(&_sv, e32_ptr(g_e32_guest_argv + (uint32_t)_i * 4u), 4u);",
        "        memcpy(e32_ptr(cur), &_sv, 4u); cur += 4u;",
        "    }",
        "    uint32_t _z = 0u; memcpy(e32_ptr(cur), &_z, 4u); cur += 4u; memcpy(e32_ptr(cur), &_z, 4u);",
        "    cpu.r[X86_ESP] = sp;",
        f"    cpu.eip = {upfx}_ENTRY_VA;",
        "    janus_x86_dispatch(&cpu);",
        "    int rc = (cpu.halted || bus.trap_count > 0u) ? 124 : (int)(int32_t)cpu.r[X86_EAX];",
        "    free(g_e32_img); free(g_e32_arena);",
        "    return rc;",
        "}",
    ])
    return "\n".join(lines) + "\n"


@dataclass
class Elf32UserlandRecompResult:
    source_format: str
    source_arch: str
    target_os: str
    output_binary: str
    output_size: int
    output_sha256: str
    block_count: int
    insn_count: int
    import_count: int
    hardened: bool
    lift_seconds: float
    compile_seconds: float
    passed: bool


def recompile_userland_elf32(
    raw_bytes: bytes,
    *,
    name: str = "i386_app",
    target_os: str = "linux_arm64",
    out_dir: str | Path,
    harden: bool = False,
) -> Elf32UserlandRecompResult:
    """Recompile a 32-bit x86 ELF32 executable to native 64-bit ARM64 (`linux_arm64` or `macos_arm64`)."""
    if target_os not in ("linux_arm64", "macos_arm64"):
        raise ValueError(f"Unsupported target_os={target_os!r}; use 'linux_arm64' or 'macos_arm64'")
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name.lower())
    if not pfx or pfx[0].isdigit():
        pfx = "i386_" + pfx

    t0 = time.monotonic()
    drv = load_driver_bytes(raw_bytes, name=name)
    if drv.arch != "x86_32" or drv.fmt != "ELF32":
        raise ValueError(f"recompile_userland_elf32 requires ELF32 x86_32, got {drv.fmt}/{drv.arch}")

    lift = lift_x86_driver(drv, prefix=pfx, strict=True)
    if harden:
        lift = harden_lifted_c(lift).lift
    (out_p / f"{pfx}_lifted.c").write_text(lift.c_source, encoding="utf-8")
    harness_c = _build_elf32_harness_c(drv, pfx=pfx, harden=harden)
    hpath = out_p / f"{pfx}_e32_main.c"
    hpath.write_text(harness_c, encoding="utf-8")
    lift_s = round(time.monotonic() - t0, 3)

    t1 = time.monotonic()
    out_bin = out_p / f"{pfx}_{target_os}"
    if target_os == "macos_arm64":
        cc = _find_host_arm64_clang()
        cp = subprocess.run(
            [cc, "-arch", "arm64", "-O2", "-I", str(out_p),
             "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-const-variable",
             str(hpath), "-lm", "-o", str(out_bin)],
            capture_output=True, text=True, timeout=180,
        )
        if cp.returncode != 0:
            raise RuntimeError(f"ELF32 macOS arm64 compile failed:\n{cp.stderr[-1200:]}")
    else:
        if not _ensure_kbuild_docker_image():
            raise RuntimeError(f"Docker image {KBUILD_DOCKER_IMAGE} unavailable for linux_arm64 compile")
        cmd = (
            f"cd /work && gcc -O2 -I/work -Wno-unused-function -Wno-unused-variable "
            f"-Wno-unused-const-variable {hpath.name} -lm -o /work/{out_bin.name}"
        )
        dp = subprocess.run(
            ["docker", "run", "--rm", "--platform", "linux/arm64",
             "-v", f"{out_p.resolve()}:/work", KBUILD_DOCKER_IMAGE, "sh", "-c", cmd],
            capture_output=True, text=True, timeout=240,
        )
        if dp.returncode != 0:
            raise RuntimeError(f"ELF32 Linux arm64 compile failed:\n{dp.stderr[-1200:]}")
    comp_s = round(time.monotonic() - t1, 3)
    raw_out = out_bin.read_bytes()
    return Elf32UserlandRecompResult(
        source_format=drv.fmt,
        source_arch=drv.arch,
        target_os=target_os,
        output_binary=str(out_bin),
        output_size=len(raw_out),
        output_sha256=hashlib.sha256(raw_out).hexdigest(),
        block_count=lift.block_count,
        insn_count=lift.insn_count,
        import_count=len(drv.imports),
        hardened=harden,
        lift_seconds=lift_s,
        compile_seconds=comp_s,
        passed=True,
    )
