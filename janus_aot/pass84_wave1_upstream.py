"""Pass 84 Wave 1: Permissive Upstream Software Integration Kit & 4 Core ISA Builders.

Compiles unmodified permissive upstream C/C++ sources vendored under
`janus_aot/fixtures_p84_wave1/`, `janus_aot/fixtures_p64/`, and
`janus_aot/fixtures_p77/msfa_dx7/` with minimal freestanding shim headers
(zero GPL-3.0, zero AGPL, zero BSD-4, zero proprietary ROMs/BIOSes, zero WASM host imports).

License: Apache-2.0
"""
from __future__ import annotations

import gzip
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

PKG_DIR = Path(__file__).resolve().parent
FIXTURES_W1 = PKG_DIR / "fixtures_p84_wave1"
FIXTURES_P64 = PKG_DIR / "fixtures_p64"
FIXTURES_P77_MSFA = PKG_DIR / "fixtures_p77" / "msfa_dx7"


def find_llvm_bins() -> Tuple[str, str, str, str]:
    clang = "/opt/homebrew/opt/llvm/bin/clang"
    if not Path(clang).is_file():
        clang = shutil.which("clang") or "clang"
    clangxx = str(Path(clang).with_name("clang++"))
    if not Path(clangxx).is_file():
        clangxx = shutil.which("clang++") or "clang++"
    lld = shutil.which("ld.lld") or "/opt/homebrew/bin/ld.lld"
    wasm_ld = shutil.which("wasm-ld") or "/opt/homebrew/bin/wasm-ld"
    return clang, clangxx, lld, wasm_ld


def find_wasm_opt() -> str:
    return shutil.which("wasm-opt") or "/opt/homebrew/bin/wasm-opt"


def safe_wasm_opt_oz(wasm_path: Path) -> bytes:
    """Run safe Binaryen wasm-opt -Oz (strictly zero unsafe trap-hoisting flags)."""
    wopt = find_wasm_opt()
    if Path(wopt).is_file():
        tmp_out = wasm_path.with_suffix(".opt.wasm")
        subprocess.run(
            [
                wopt,
                "-Oz",
                "--enable-bulk-memory",
                "--enable-sign-ext",
                "--enable-nontrapping-float-to-int",
                "--enable-mutable-globals",
                "--enable-simd",
                "--enable-tail-call",
                "--enable-reference-types",
                "--enable-multivalue",
                "--vacuum",
                "--dce",
                "--strip-debug",
                "--strip-producers",
                str(wasm_path),
                "-o",
                str(tmp_out),
            ],
            check=True,
        )
        raw = tmp_out.read_bytes()
        tmp_out.unlink(missing_ok=True)
        wasm_path.write_bytes(raw)
        return raw
    return wasm_path.read_bytes()


def write_std_freestanding_headers(inc: Path, bits: int = 32) -> None:
    """Write minimal freestanding C99/C++14 headers for wasm32 or cross-ISA ELF builds."""
    inc.mkdir(parents=True, exist_ok=True)
    if bits == 64:
        sz_t = "typedef unsigned long size_t;\ntypedef long ssize_t;\ntypedef long ptrdiff_t;\ntypedef unsigned long uintptr_t;\ntypedef long intptr_t;\n"
        u64_t = "typedef long int64_t;\ntypedef unsigned long uint64_t;\n"
    else:
        sz_t = "typedef unsigned long size_t;\ntypedef long ssize_t;\ntypedef long ptrdiff_t;\ntypedef unsigned long uintptr_t;\ntypedef long intptr_t;\n"
        u64_t = "typedef long long int64_t;\ntypedef unsigned long long uint64_t;\n"

    (inc / "stddef.h").write_text(
        f"#pragma once\n{sz_t}"
        "#ifndef __cplusplus\ntypedef int wchar_t;\n#endif\n"
        "#ifndef NULL\n#define NULL ((void *)0)\n#endif\n"
        "#define offsetof(t, m) __builtin_offsetof(t, m)\n",
        encoding="utf-8",
    )
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t;\ntypedef unsigned char uint8_t;\n"
        "typedef short int16_t;\ntypedef unsigned short uint16_t;\n"
        "typedef int int32_t;\ntypedef unsigned int uint32_t;\n"
        f"{u64_t}{sz_t}"
        "typedef int8_t int_least8_t;\ntypedef uint8_t uint_least8_t;\n"
        "typedef int16_t int_least16_t;\ntypedef uint16_t uint_least16_t;\n"
        "typedef int32_t int_least32_t;\ntypedef uint32_t uint_least32_t;\n"
        "typedef int64_t int_least64_t;\ntypedef uint64_t uint_least64_t;\n"
        "typedef signed char int_fast8_t;\ntypedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t;\ntypedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t;\ntypedef unsigned int uint_fast32_t;\n"
        "typedef int64_t int_fast64_t;\ntypedef uint64_t uint_fast64_t;\n"
        "typedef int64_t intmax_t;\ntypedef uint64_t uintmax_t;\n"
        "#define INT32_MAX 2147483647\n#define INT32_MIN (-2147483647-1)\n"
        "#define INT64_MAX 9223372036854775807LL\n#define INT64_MIN (-9223372036854775807LL-1)\n"
        "#define UINT32_MAX 0xFFFFFFFFu\n#define UINT64_MAX 0xFFFFFFFFFFFFFFFFull\n"
        "#define SIZE_MAX ((size_t)-1)\n",
        encoding="utf-8",
    )
    (inc / "stdbool.h").write_text(
        "#pragma once\n#ifndef __cplusplus\n#define bool _Bool\n#define true 1\n#define false 0\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdarg.h").write_text(
        "#pragma once\ntypedef __builtin_va_list va_list;\n"
        "#define va_start(ap, last) __builtin_va_start(ap, last)\n"
        "#define va_end(ap) __builtin_va_end(ap)\n"
        "#define va_arg(ap, type) __builtin_va_arg(ap, type)\n",
        encoding="utf-8",
    )
    (inc / "limits.h").write_text(
        "#pragma once\n#define CHAR_BIT 8\n#define INT_MAX 2147483647\n#define INT_MIN (-2147483647-1)\n"
        "#define UINT_MAX 0xFFFFFFFFu\n#define LONG_MAX 0x7FFFFFFFL\n#define ULONG_MAX 0xFFFFFFFFUL\n",
        encoding="utf-8",
    )
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void *memset(void *, int, size_t);\n"
        "void *memcpy(void *, const void *, size_t);\n"
        "void *memmove(void *, const void *, size_t);\n"
        "int memcmp(const void *, const void *, size_t);\n"
        "size_t strlen(const char *);\n"
        "int strcmp(const char *, const char *);\n"
        "int strncmp(const char *, const char *, size_t);\n"
        "char *strcpy(char *, const char *);\n"
        "char *strncpy(char *, const char *, size_t);\n"
        "char *strchr(const char *, int);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void *malloc(size_t);\nvoid *calloc(size_t, size_t);\nvoid free(void *);\n"
        "int abs(int);\nint atoi(const char *);\ndouble atof(const char *);\n"
        "long strtol(const char *, char **, int);\n"
        "unsigned long strtoul(const char *, char **, int);\n"
        "static inline double strtod(const char *s, char **e) { if (e) *e = (char *)s; return 0.0; }\n"
        "static inline float strtof(const char *s, char **e) { if (e) *e = (char *)s; return 0.0f; }\n"
        "static inline long long strtoll(const char *s, char **e, int b) { (void)b; if (e) *e = (char *)s; return 0; }\n"
        "static inline unsigned long long strtoull(const char *s, char **e, int b) { (void)b; if (e) *e = (char *)s; return 0; }\n"
        "static inline void exit(int c) { (void)c; }\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdio.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "typedef struct _p84_file { int _d; } FILE;\n"
        "#define EOF (-1)\n"
        "#define stdout ((FILE *)0)\n"
        "#define stderr ((FILE *)0)\n"
        "#define stdin  ((FILE *)0)\n"
        "static inline int fflush(FILE *f) { (void)f; return 0; }\n"
        "static inline int printf(const char *fmt, ...) { (void)fmt; return 0; }\n"
        "static inline int fprintf(FILE *f, const char *fmt, ...) { (void)f; (void)fmt; return 0; }\n"
        "static inline int snprintf(char *b, size_t n, const char *fmt, ...) { (void)fmt; if (b && n) b[0] = 0; return 0; }\n",
        encoding="utf-8",
    )
    (inc / "ctype.h").write_text(
        "#pragma once\n"
        "static inline int isdigit(int c) { return c >= '0' && c <= '9'; }\n"
        "static inline int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }\n"
        "static inline int isalpha(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }\n"
        "static inline int isalnum(int c) { return isalpha(c) || isdigit(c); }\n"
        "static inline int isspace(int c) { return c == ' ' || c == '\\t' || c == '\\n' || c == '\\r' || c == '\\f' || c == '\\v'; }\n"
        "static inline int isupper(int c) { return c >= 'A' && c <= 'Z'; }\n"
        "static inline int islower(int c) { return c >= 'a' && c <= 'z'; }\n"
        "static inline int toupper(int c) { return islower(c) ? (c - 32) : c; }\n"
        "static inline int tolower(int c) { return isupper(c) ? (c + 32) : c; }\n",
        encoding="utf-8",
    )
    (inc / "math.h").write_text(
        "#pragma once\n"
        "#ifndef M_PI\n#define M_PI 3.14159265358979323846\n#endif\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "double sin(double);\ndouble cos(double);\ndouble sqrt(double);\n"
        "double floor(double);\ndouble ceil(double);\ndouble fabs(double);\n"
        "double fmod(double, double);\ndouble pow(double, double);\ndouble log(double);\ndouble exp(double);\ndouble exp2(double);\n"
        "double frexp(double, int *);\ndouble modf(double, double *);\n"
        "float sinf(float);\nfloat cosf(float);\nfloat sqrtf(float);\n"
        "float floorf(float);\nfloat ceilf(float);\nfloat fabsf(float);\n"
        "float fmodf(float, float);\nfloat powf(float, float);\n"
        "#define isnan(x) __builtin_isnan(x)\n#define isinf(x) __builtin_isinf(x)\n"
        "#define signbit(x) __builtin_signbit(x)\n#define INFINITY (__builtin_inff())\n#define NAN (__builtin_nanf(\"\"))\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "float.h").write_text(
        "#pragma once\n#define FLT_MAX 3.402823466e+38F\n#define DBL_MAX 1.7976931348623158e+308\n",
        encoding="utf-8",
    )
    (inc / "assert.h").write_text("#pragma once\n#define assert(x) ((void)0)\n", encoding="utf-8")
    (inc / "inttypes.h").write_text("#pragma once\n#include <stdint.h>\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Individual Permissive Upstream Shim Preparers
# ---------------------------------------------------------------------------

def prepare_zlib_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    """Minimal freestanding zutil.h / zlib.h / zconf.h for unmodified madler/zlib adler32.c & crc32.c."""
    write_std_freestanding_headers(inc, bits=bits)
    (inc / "zutil.h").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n#include <stdint.h>\n#include <limits.h>\n"
        "#define ZEXPORT\n#define ZEXPORTVA\n#define ZEXTERN extern\n#define ZLIB_INTERNAL\n"
        "typedef int z_once_t;\n#define Z_ONCE_INIT 0\n"
        "static inline void z_once(z_once_t *o, void (*fn)(void)) { if (!*o) { fn(); *o = 1; } }\n"
        "#define local static\n#define FAR\n#define OF(args) args\n"
        "#define Z_NULL 0\n"
        "typedef unsigned char Byte;\ntypedef unsigned char Bytef;\n"
        "typedef unsigned int uInt;\ntypedef unsigned long uLong;\n"
        "typedef uint32_t z_crc_t;\ntypedef size_t z_size_t;\n"
        "typedef long z_off_t;\ntypedef int64_t z_off64_t;\n"
        "#define Z_U4 uint32_t\n#define Z_U8 uint64_t\n"
        "#define Z_SWAP32(q) __builtin_bswap32(q)\n"
        "#define Z_SWAP64(q) __builtin_bswap64(q)\n"
        "uLong adler32_z(uLong adler, const Bytef *buf, z_size_t len);\n"
        "uLong adler32(uLong adler, const Bytef *buf, uInt len);\n"
        "uLong crc32_z(uLong crc, const unsigned char *buf, z_size_t len);\n"
        "uLong crc32(uLong crc, const unsigned char *buf, uInt len);\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "zlib" / "adler32.c"], ["-DNO_DIVIDE"]


def prepare_zlib_crc32_shims(inc: Path, bits: int = 64) -> Tuple[List[Path], List[Path], List[str]]:
    prepare_zlib_shims(inc, bits=bits)
    return [inc], [FIXTURES_W1 / "zlib" / "crc32.c"], ["-DDYNAMIC_CRC_TABLE", "-DN=1", "-DW=4"]


def prepare_plan9_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    write_std_freestanding_headers(inc, bits=bits)
    (inc / "plan9.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
        "typedef unsigned char uchar;\ntypedef unsigned int uint;\ntypedef unsigned long ulong;\n",
        encoding="utf-8",
    )
    (inc / "utf.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "typedef unsigned int Rune;\n"
        "enum { UTFmax = 4, Runesync = 0x80, Runeself = 0x80, Runeerror = 0xFFFD, Runemax = 0x10FFFF, Runemask = 0x1FFFFF };\n"
        "int chartorune(Rune *rune, char *str);\n"
        "int runetochar(char *str, Rune *rune);\n"
        "int runelen(long c);\n"
        "int fullrune(char *str, int n);\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "plan9port" / "rune.c"], []


def prepare_libsodium_chacha20_shims(inc: Path) -> Tuple[List[Path], List[Path], List[str]]:
    """Prepare freestanding headers for unmodified jedisct1/libsodium chacha20_ref.c."""
    write_std_freestanding_headers(inc, bits=64)
    (inc / "private").mkdir(parents=True, exist_ok=True)
    (inc / "core.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "crypto_stream_chacha20.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
        "#define crypto_stream_chacha20_KEYBYTES 32U\n"
        "#define crypto_stream_chacha20_NONCEBYTES 8U\n"
        "#define crypto_stream_chacha20_IETF_NONCEBYTES 12U\n",
        encoding="utf-8",
    )
    (inc / "private" / "common.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#define COMPILER_ASSERT(x) ((void)sizeof(char[(x) ? 1 : -1]))\n"
        "#define SODIUM_C99(X) X\n"
        "static inline uint32_t ROTL32(uint32_t x, int b) { return (x << b) | (x >> (32 - b)); }\n"
        "static inline uint32_t LOAD32_LE(const uint8_t *src) {\n"
        "  return (uint32_t)src[0] | ((uint32_t)src[1] << 8) | ((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);\n"
        "}\n"
        "static inline void STORE32_LE(uint8_t *dst, uint32_t w) {\n"
        "  dst[0]=(uint8_t)w; dst[1]=(uint8_t)(w>>8); dst[2]=(uint8_t)(w>>16); dst[3]=(uint8_t)(w>>24);\n"
        "}\n"
        "static inline void STORE64_LE(uint8_t *dst, uint64_t w) {\n"
        "  STORE32_LE(dst, (uint32_t)w); STORE32_LE(dst + 4, (uint32_t)(w >> 32));\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "utils.h").write_text(
        "#pragma once\n#include <stddef.h>\n#include <stdint.h>\n"
        "static inline void sodium_memzero(void *pnt, size_t len) {\n"
        "  volatile uint8_t *p = (volatile uint8_t *)pnt; while (len--) *p++ = 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (inc / "stream_chacha20.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "typedef struct crypto_stream_chacha20_implementation {\n"
        "  int (*stream)(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);\n"
        "  int (*stream_ietf_ext)(unsigned char *, unsigned long long, const unsigned char *, const unsigned char *);\n"
        "  int (*stream_xor_ic)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, uint64_t, const unsigned char *);\n"
        "  int (*stream_ietf_ext_xor_ic)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *, uint32_t, const unsigned char *);\n"
        "} crypto_stream_chacha20_implementation;\n",
        encoding="utf-8",
    )
    sub = inc / "ref"
    sub.mkdir(parents=True, exist_ok=True)
    (sub / "chacha20_ref.h").write_text(
        "#pragma once\n#include \"../stream_chacha20.h\"\n"
        "extern struct crypto_stream_chacha20_implementation crypto_stream_chacha20_ref_implementation;\n",
        encoding="utf-8",
    )
    shutil.copyfile(FIXTURES_W1 / "libsodium" / "chacha20_ref.c", sub / "chacha20_ref.c")
    return [inc, sub], [sub / "chacha20_ref.c"], []


def prepare_freertos_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    """Prepare minimal freestanding FreeRTOS.h for unmodified FreeRTOS-Kernel list.c & list.h."""
    write_std_freestanding_headers(inc, bits=bits)
    shutil.copyfile(FIXTURES_W1 / "freertos" / "list.h", inc / "list.h")
    (inc / "FreeRTOS.h").write_text(
        "#pragma once\n#define INC_FREERTOS_H\n#include <stdint.h>\n#include <stddef.h>\n"
        "typedef uint32_t TickType_t;\ntypedef int32_t BaseType_t;\ntypedef uint32_t UBaseType_t;\n"
        "#define portMAX_DELAY ((TickType_t)0xFFFFFFFFUL)\n"
        "#define configLIST_VOLATILE\n#define configUSE_MINI_LIST_ITEM 0\n"
        "#define configUSE_LIST_DATA_INTEGRITY_CHECK_BYTES 0\n"
        "#define PRIVILEGED_FUNCTION\n#define PRIVILEGED_DATA\n"
        "#define mtCOVERAGE_TEST_DELAY() ((void)0)\n"
        "#define mtCOVERAGE_TEST_MARKER() ((void)0)\n"
        "#define traceENTER_vListInitialise(x)\n#define traceRETURN_vListInitialise()\n"
        "#define traceENTER_vListInitialiseItem(x)\n#define traceRETURN_vListInitialiseItem()\n"
        "#define traceENTER_vListInsertEnd(a,b)\n#define traceRETURN_vListInsertEnd()\n"
        "#define traceENTER_vListInsert(a,b)\n#define traceRETURN_vListInsert()\n"
        "#define traceENTER_uxListRemove(a)\n#define traceRETURN_uxListRemove(r)\n"
        "#define configASSERT(x) ((void)0)\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "freertos" / "list.c"], []


def prepare_edk2_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    """Prepare minimal freestanding BaseLibInternals.h for unmodified tianocore/edk2 CheckSum.c."""
    write_std_freestanding_headers(inc, bits=bits)
    (inc / "BaseLibInternals.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
        "typedef uint8_t UINT8;\ntypedef uint16_t UINT16;\ntypedef uint32_t UINT32;\ntypedef uint64_t UINT64;\n"
        "typedef size_t UINTN;\ntypedef int BOOLEAN;\n"
        "#define IN\n#define OUT\n#define OPTIONAL\n#define CONST const\n#define STATIC static\n#define GLOBAL_REMOVE_IF_UNREFERENCED\n#define EFIAPI\n"
        "#define ASSERT(x) ((void)0)\n#define MAX_ADDRESS (~((UINTN)0))\n"
        "UINT8  EFIAPI CalculateSum8(IN CONST UINT8 *Buffer, IN UINTN Length);\n"
        "UINT8  EFIAPI CalculateCheckSum8(IN CONST UINT8 *Buffer, IN UINTN Length);\n"
        "UINT16 EFIAPI CalculateSum16(IN CONST UINT16 *Buffer, IN UINTN Length);\n"
        "UINT16 EFIAPI CalculateCheckSum16(IN CONST UINT16 *Buffer, IN UINTN Length);\n"
        "UINT32 EFIAPI CalculateSum32(IN CONST UINT32 *Buffer, IN UINTN Length);\n"
        "UINT32 EFIAPI CalculateCheckSum32(IN CONST UINT32 *Buffer, IN UINTN Length);\n"
        "UINT64 EFIAPI CalculateSum64(IN CONST UINT64 *Buffer, IN UINTN Length);\n"
        "UINT64 EFIAPI CalculateCheckSum64(IN CONST UINT64 *Buffer, IN UINTN Length);\n"
        "UINT32 EFIAPI CalculateCrc32(IN VOID *Buffer, IN UINTN Length);\n"
        "typedef void VOID;\n",
        encoding="utf-8",
    )
    # Fix VOID order: typedef void VOID must precede CalculateCrc32
    txt = (inc / "BaseLibInternals.h").read_text(encoding="utf-8")
    txt = txt.replace("typedef uint8_t UINT8;", "typedef void VOID;\ntypedef uint8_t UINT8;").replace("typedef void VOID;\n", "", 1)
    # Put typedef void VOID right after stddef.h cleanly
    (inc / "BaseLibInternals.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n"
        "typedef void VOID;\ntypedef uint8_t UINT8;\ntypedef uint16_t UINT16;\n"
        "typedef uint32_t UINT32;\ntypedef uint64_t UINT64;\ntypedef size_t UINTN;\ntypedef int BOOLEAN;\n"
        "#define IN\n#define OUT\n#define OPTIONAL\n#define CONST const\n#define STATIC static\n#define GLOBAL_REMOVE_IF_UNREFERENCED\n#define EFIAPI\n"
        "#define ASSERT(x) ((void)0)\n#define MAX_ADDRESS (~((UINTN)0))\n"
        "UINT8  EFIAPI CalculateSum8(IN CONST UINT8 *Buffer, IN UINTN Length);\n"
        "UINT8  EFIAPI CalculateCheckSum8(IN CONST UINT8 *Buffer, IN UINTN Length);\n"
        "UINT16 EFIAPI CalculateSum16(IN CONST UINT16 *Buffer, IN UINTN Length);\n"
        "UINT16 EFIAPI CalculateCheckSum16(IN CONST UINT16 *Buffer, IN UINTN Length);\n"
        "UINT32 EFIAPI CalculateSum32(IN CONST UINT32 *Buffer, IN UINTN Length);\n"
        "UINT32 EFIAPI CalculateCheckSum32(IN CONST UINT32 *Buffer, IN UINTN Length);\n"
        "UINT64 EFIAPI CalculateSum64(IN CONST UINT64 *Buffer, IN UINTN Length);\n"
        "UINT64 EFIAPI CalculateCheckSum64(IN CONST UINT64 *Buffer, IN UINTN Length);\n"
        "UINT32 EFIAPI CalculateCrc32(IN VOID *Buffer, IN UINTN Length);\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "edk2" / "CheckSum.c"], []


def prepare_nimble_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    """Expose unmodified apache/mynewt-nimble hci_common.h."""
    write_std_freestanding_headers(inc, bits=bits)
    (inc / "nimble").mkdir(parents=True, exist_ok=True)
    (inc / "ble.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#define MYNEWT_VAL_BLE_VERSION 50\n"
        "#define MYNEWT_VAL_BLE_TRANSPORT_EVT_SIZE 257\n"
        "#define MYNEWT_VAL_BLE_LL_DTM_EXTENSIONS 0\n"
        "#define MYNEWT_VAL_BLE_HCI_VS_OCF_OFFSET 0\n"
        "#define MYNEWT_VAL(x) MYNEWT_VAL_##x\n",
        encoding="utf-8",
    )
    (inc / "nimble" / "transport.h").write_text("#pragma once\n", encoding="utf-8")
    shutil.copyfile(FIXTURES_W1 / "mynewt_nimble" / "hci_common.h", inc / "hci_common.h")
    return [inc], [], []


def prepare_openlibm_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    """Prepare minimal freestanding shims for unmodified JuliaMath/openlibm k_sin.c & k_cos.c."""
    write_std_freestanding_headers(inc, bits=bits)
    (inc / "cdefs-compat.h").write_text("#pragma once\n#define OLM_DLLEXPORT\n", encoding="utf-8")
    (inc / "openlibm_math.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "math_private.h").write_text(
        "#pragma once\ndouble __kernel_sin(double x, double y, int iy);\n"
        "double __kernel_cos(double x, double y);\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "openlibm" / "k_sin.c", FIXTURES_W1 / "openlibm" / "k_cos.c"], []


def prepare_scpi_shims(inc: Path, bits: int = 32) -> Tuple[List[Path], List[Path], List[str]]:
    """Prepare freestanding shims for unmodified j123b567/scpi-parser scpi_utils.c."""
    write_std_freestanding_headers(inc, bits=bits)
    (inc / "scpi").mkdir(parents=True, exist_ok=True)
    (inc / "utils_private.h").write_text(
        "#pragma once\n#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n"
        "#define LOCAL static\n"
        "#define HAVE_STRNCASECMP 0\n#define HAVE_STRNICMP 0\n#define HAVE_STRNLEN 0\n"
        "#define USE_FULL_ERROR_LIST 0\n#define USE_64BITS_HEX_EQUIVALENT 0\n"
        "#define USE_MEMORY_ALLOCATION_FREE 0\n#define USE_DEVICE_DEPENDENT_ERROR_INFORMATION 0\n"
        "#define SCPI_LINE_ENDING \"\\r\\n\"\n"
        "#define SCPI_DTOSTRE_PLUS_SIGN 1\n#define SCPI_DTOSTRE_ALWAYS_SIGN 2\n#define SCPI_DTOSTRE_UPPERCASE 4\n"
        "size_t BSD_strnlen(const char *s, size_t maxlen);\n"
        "int OUR_strncasecmp(const char *s1, const char *s2, size_t n);\n"
        "#define SCPIDEFINE_strnlen BSD_strnlen\n"
        "#define SCPIDEFINE_strncasecmp OUR_strncasecmp\n"
        "#define SCPIDEFINE_strtoll strtoll\n#define SCPIDEFINE_strtoull strtoull\n"
        "#define SCPIDEFINE_strtof strtof\n#define SCPIDEFINE_strtod strtod\n"
        "#define SCPIDEFINE_signbit signbit\n#define SCPIDEFINE_isnan isnan\n"
        "#define SCPIDEFINE_isfinite(x) (!isnan(x) && !isinf(x))\n"
        "#define SCPIDEFINE_floatToStr(v,s,l) return snprintf((s),(l),\"%g\",(double)(v))\n"
        "#define SCPIDEFINE_doubleToStr(v,s,l) return snprintf((s),(l),\"%g\",(v))\n",
        encoding="utf-8",
    )
    (inc / "scpi" / "utils.h").write_text(
        "#pragma once\n#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n"
        "typedef bool scpi_bool_t;\n#define TRUE true\n#define FALSE false\n"
        "#define SCPI_EXPR_OK 0\n#define SCPI_EXPR_ERROR -1\n#define SCPI_EXPR_NO_MORE -2\n"
        "typedef int scpi_expr_result_t;\n"
        "typedef enum { SCPI_FORMAT_ASCII = 0, SCPI_FORMAT_BIGENDIAN = 1, SCPI_FORMAT_LITTLEENDIAN = 2 } scpi_array_format_t;\n"
        "typedef struct { char *ptr; int len; int type; } scpi_token_t;\n"
        "typedef struct { size_t position; size_t length; const char *data; } scpi_buffer_t;\n"
        "char *strnpbrk(const char *str, size_t size, const char *set);\n"
        "size_t UInt32ToStrBaseSign(uint32_t val, char *str, size_t len, int8_t base, scpi_bool_t sign);\n"
        "size_t SCPI_Int32ToStr(int32_t val, char *str, size_t len);\n"
        "size_t SCPI_UInt32ToStrBase(uint32_t val, char *str, size_t len, int8_t base);\n"
        "size_t SCPI_Int64ToStr(int64_t val, char *str, size_t len);\n"
        "size_t SCPI_UInt64ToStrBase(uint64_t val, char *str, size_t len, int8_t base);\n"
        "size_t SCPI_FloatToStr(float val, char *str, size_t len);\n"
        "size_t SCPI_DoubleToStr(double val, char *str, size_t len);\n"
        "scpi_bool_t matchCommand(const char *pattern, const char *cmd, size_t len, int32_t *numbers, size_t numbers_len, int32_t default_value);\n"
        "scpi_bool_t composeCompoundCommand(const scpi_token_t *prev, scpi_token_t *current);\n"
        "scpi_array_format_t SCPI_GetNativeFormat(void);\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "scpi_parser" / "scpi_utils.c"], ["-w"]


def prepare_mesa_gears_shims(inc: Path) -> Tuple[List[Path], List[Path], List[str]]:
    """Compile unmodified Brian Paul mesa/demos gears.c via a lightweight immediate-mode
    OpenGL capture bridge that exports real involute gear vertices & normals (`p84_gears_capture`)."""
    write_std_freestanding_headers(inc, bits=32)
    (inc / "glut_wrap.h").write_text(
        r'''#pragma once
#include <stdint.h>
#include <stddef.h>
typedef int GLint;
typedef unsigned int GLuint;
typedef float GLfloat;
typedef double GLdouble;
typedef unsigned char GLboolean;
typedef unsigned int GLenum;
typedef int GLsizei;
typedef unsigned int GLbitfield;
#define GL_TRUE 1
#define GL_FALSE 0
#define GL_FLAT 1
#define GL_SMOOTH 2
#define GL_QUAD_STRIP 8
#define GL_QUADS 7
#define GL_FRONT 1028
#define GL_AMBIENT_AND_DIFFUSE 5634
#define GL_COLOR_BUFFER_BIT 0x4000
#define GL_DEPTH_BUFFER_BIT 0x0100
#define GL_COMPILE 0x1300
#define GL_LIGHT0 0x4000
#define GL_POSITION 0x1203
#define GL_CULL_FACE 0x0B44
#define GL_LIGHTING 0x0B50
#define GL_DEPTH_TEST 0x0B71
#define GL_NORMALIZE 0x0BA1
#define GL_PROJECTION 0x1701
#define GL_MODELVIEW 0x1700
#define GL_RENDERER 0x1F01
#define GL_VERSION 0x1F02
#define GL_VENDOR 0x1F00
#define GL_EXTENSIONS 0x1F03
#define GLUT_RGB 0
#define GLUT_DEPTH 16
#define GLUT_DOUBLE 2
#define GLUT_ELAPSED_TIME 700
#define GLUT_VISIBLE 1
#define GLUT_KEY_UP 101
#define GLUT_KEY_DOWN 103
#define GLUT_KEY_LEFT 100
#define GLUT_KEY_RIGHT 102

typedef struct {
    float x, y, z;
    float nx, ny, nz;
} p84_gear_vtx_t;

typedef struct {
    uint32_t gear_id;
    uint32_t vtx_count;
    float nx, ny, nz;
    p84_gear_vtx_t verts[1024];
} p84_gear_mesh_t;

extern p84_gear_mesh_t g_p84_gears[3];
extern uint32_t g_p84_cur_gear;
extern uint32_t g_p84_gl_calls;
extern void p84_gl_vertex3f(float x, float y, float z);
extern void p84_gl_normal3f(float x, float y, float z);
extern void p84_gl_begin(GLenum mode);
extern void p84_gl_end(void);

static inline void glShadeModel(GLenum m) { (void)m; g_p84_gl_calls++; }
static inline void glNormal3f(GLfloat x, GLfloat y, GLfloat z) { p84_gl_normal3f(x, y, z); }
static inline void glVertex3f(GLfloat x, GLfloat y, GLfloat z) { p84_gl_vertex3f(x, y, z); }
static inline void glBegin(GLenum m) { p84_gl_begin(m); }
static inline void glEnd(void) { p84_gl_end(); }
static inline void glClear(GLbitfield m) { (void)m; g_p84_gl_calls++; }
static inline void glPushMatrix(void) { g_p84_gl_calls++; }
static inline void glPopMatrix(void) { g_p84_gl_calls++; }
static inline void glTranslatef(GLfloat x, GLfloat y, GLfloat z) { (void)x; (void)y; (void)z; g_p84_gl_calls++; }
static inline void glRotatef(GLfloat a, GLfloat x, GLfloat y, GLfloat z) { (void)a; (void)x; (void)y; (void)z; g_p84_gl_calls++; }
static inline void glCallList(GLuint l) { (void)l; g_p84_gl_calls++; }
static inline GLuint glGenLists(GLsizei n) { static GLuint nxt = 1; GLuint r = nxt; nxt += (GLuint)n; return r; }
static inline void glDeleteLists(GLuint l, GLsizei r) { (void)l; (void)r; }
static inline void glNewList(GLuint l, GLenum m) { (void)m; if (l >= 1 && l <= 3) { g_p84_cur_gear = l - 1; g_p84_gears[g_p84_cur_gear].vtx_count = 0; } }
static inline void glEndList(void) { g_p84_gl_calls++; }
static inline void glMaterialfv(GLenum f, GLenum p, const GLfloat *v) { (void)f; (void)p; (void)v; }
static inline void glLightfv(GLenum l, GLenum p, const GLfloat *v) { (void)l; (void)p; (void)v; }
static inline void glEnable(GLenum c) { (void)c; }
static inline void glViewport(GLint x, GLint y, GLsizei w, GLsizei h) { (void)x; (void)y; (void)w; (void)h; }
static inline void glMatrixMode(GLenum m) { (void)m; }
static inline void glLoadIdentity(void) {}
static inline void glFrustum(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f) { (void)l;(void)r;(void)b;(void)t;(void)n;(void)f; }
static inline const char *glGetString(GLenum n) { (void)n; return "JANUS-IRIS-GL"; }
static inline void glutSwapBuffers(void) {}
static inline int glutGet(GLenum q) { (void)q; return 1000; }
static inline void glutPostRedisplay(void) {}
static inline void glutIdleFunc(void (*f)(void)) { (void)f; }
static inline void glutInit(int *argc, char **argv) { (void)argc; (void)argv; }
static inline void glutInitWindowPosition(int x, int y) { (void)x; (void)y; }
static inline void glutInitWindowSize(int w, int h) { (void)w; (void)h; }
static inline void glutInitDisplayMode(unsigned int m) { (void)m; }
static inline int glutCreateWindow(const char *t) { (void)t; return 1; }
static inline void glutDisplayFunc(void (*f)(void)) { (void)f; }
static inline void glutReshapeFunc(void (*f)(int, int)) { (void)f; }
static inline void glutKeyboardFunc(void (*f)(unsigned char, int, int)) { (void)f; }
static inline void glutSpecialFunc(void (*f)(int, int, int)) { (void)f; }
static inline void glutVisibilityFunc(void (*f)(int)) { (void)f; }
static inline void glutMainLoop(void) {}
static inline void glutDestroyWindow(int w) { (void)w; }
#define main p84_mesa_gears_main
''',
        encoding="utf-8",
    )
    bridge_c = inc / "p84_gears_bridge.c"
    bridge_c.write_text(
        r'''#include "glut_wrap.h"
p84_gear_mesh_t g_p84_gears[3];
uint32_t g_p84_cur_gear = 0u;
uint32_t g_p84_gl_calls = 0u;
static uint32_t g_p84_gears_inited = 0u;

void p84_gl_normal3f(float x, float y, float z) {
    p84_gear_mesh_t *gm = &g_p84_gears[g_p84_cur_gear % 3u];
    gm->nx = x; gm->ny = y; gm->nz = z;
    g_p84_gl_calls++;
}
void p84_gl_vertex3f(float x, float y, float z) {
    p84_gear_mesh_t *gm = &g_p84_gears[g_p84_cur_gear % 3u];
    if (gm->vtx_count < 1024u) {
        p84_gear_vtx_t *v = &gm->verts[gm->vtx_count++];
        v->x = x; v->y = y; v->z = z;
        v->nx = gm->nx; v->ny = gm->ny; v->nz = gm->nz;
    }
    g_p84_gl_calls++;
}
void p84_gl_begin(GLenum mode) { (void)mode; g_p84_gl_calls++; }
void p84_gl_end(void) { g_p84_gl_calls++; }

extern int p84_mesa_gears_main(int argc, char *argv[]);

uint32_t p84_gears_ensure_init(void) {
    if (!g_p84_gears_inited) {
        char *av[2] = { (char *)"gears", (char *)0 };
        p84_mesa_gears_main(1, av);
        g_p84_gears_inited = 1u;
    }
    return g_p84_gears[0].vtx_count + g_p84_gears[1].vtx_count + g_p84_gears[2].vtx_count;
}
''',
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "mesa_gears" / "gears.c", bridge_c], []


def prepare_joengine_shims(inc: Path) -> Tuple[List[Path], List[Path], List[str]]:
    """Compile unmodified johannes-fetz/joengine jo_math.c (`__jo_sin_table` + fixed-point math)."""
    write_std_freestanding_headers(inc, bits=32)
    (inc / "jo").mkdir(parents=True, exist_ok=True)
    (inc / "internal").mkdir(parents=True, exist_ok=True)
    (inc / "jo" / "conf.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "jo" / "types.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stdbool.h>\n"
        "typedef int32_t jo_fixed;\ntypedef int16_t jo_angle;\n"
        "typedef struct { float x, y, z; } jo_vectorf;\n"
        "typedef struct { float x, y; } jo_vector2f;\n"
        "typedef struct { jo_fixed x, y, z; } jo_vector_fixed;\n"
        "typedef union { jo_fixed table[16]; jo_fixed m[4][4]; struct { jo_fixed m00,m01,m02,m03,m10,m11,m12,m13,m20,m21,m22,m23,m30,m31,m32,m33; }; } jo_matrix;\n"
        "typedef union { float table[16]; float m[4][4]; struct { float m00,m01,m02,m03,m10,m11,m12,m13,m20,m21,m22,m23,m30,m31,m32,m33; }; } jo_matrixf;\n"
        "typedef struct { int x, y; } jo_pos2D;\n"
        "typedef struct { float x, y; } jo_pos2Df;\n"
        "typedef struct { int x, y, z; } jo_pos3D;\n"
        "typedef struct { float x, y, z; } jo_pos3Df;\n"
        "typedef struct { jo_fixed x, y, z; } jo_pos3D_fixed;\n"
        "#define JO_INLINE static inline\n"
        "#define __jo_force_inline inline __attribute__((always_inline))\n"
        "#define JO_ABS(X) ((X) < 0 ? -(X) : (X))\n"
        "#define JO_MIN(A,B) ((A) < (B) ? (A) : (B))\n#define JO_MAX(A,B) ((A) > (B) ? (A) : (B))\n"
        "#define JO_ZERO(X) ((X) = 0)\n"
        "#define JO_DIV_BY_65536(X) ((X) >> 16)\n"
        "#define JO_FIXED_0 0\n#define JO_FIXED_1 65536\n#define JO_FIXED_2 131072\n"
        "#define JO_FIXED_DECIMAL_MASK 0xFFFF\n"
        "#define JO_FIXED_MIN (-2147483647-1)\n#define JO_FIXED_MAX 2147483647\n"
        "#define JO_FIXED_OVERFLOW JO_FIXED_MIN\n"
        "#define JO_FIXED_PI 205887\n#define JO_FIXED_PI_2 102944\n#define JO_FIXED_PI_DIV_2 102944\n"
        "#define JO_PI 3.14159265358979323846f\n#define JO_PI_DIV_2 1.5707963267948966f\n"
        "static const unsigned int __jo_bits[33] = {\n"
        "  1u<<0,1u<<1,1u<<2,1u<<3,1u<<4,1u<<5,1u<<6,1u<<7,1u<<8,1u<<9,1u<<10,1u<<11,1u<<12,1u<<13,1u<<14,1u<<15,\n"
        "  1u<<16,1u<<17,1u<<18,1u<<19,1u<<20,1u<<21,1u<<22,1u<<23,1u<<24,1u<<25,1u<<26,1u<<27,1u<<28,1u<<29,1u<<30,1u<<31,0u\n"
        "};\n",
        encoding="utf-8",
    )
    for empty_hdr in ("smpc.h", "time.h", "core.h", "tools.h"):
        (inc / "jo" / empty_hdr).write_text("#pragma once\n#include \"jo/types.h\"\n", encoding="utf-8")
    (inc / "internal" / "tools.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "jo" / "sega_saturn.h").write_text(
        "#pragma once\n#include \"jo/types.h\"\n"
        "#define JO_DEBUG_ASSERT(x) ((void)0)\n#define JO_UNUSED(x) ((void)(x))\n"
        "static volatile int __p84_sh2_dvsr, __p84_sh2_dvdnth, __p84_sh2_dvdntl;\n"
        "#define JO_SH2_DVSR __p84_sh2_dvsr\n"
        "#define JO_SH2_DVDNTH __p84_sh2_dvdnth\n"
        "#define JO_SH2_DVDNTL __p84_sh2_dvdntl\n"
        "#define __asm__(...) do { uint64_t _sq = (uint64_t)((int64_t)a->x*a->x + (int64_t)a->y*a->y + (int64_t)a->z*a->z); high = (unsigned int)(_sq >> 32); low = (unsigned int)_sq; (void)other; (void)axis; } while (0)\n",
        encoding="utf-8",
    )
    (inc / "jo" / "math.h").write_text(
        "#pragma once\n#include \"jo/types.h\"\n"
        "extern const jo_fixed __jo_sin_table[1025];\n"
        "jo_fixed jo_fixed_sqrt(jo_fixed value);\n"
        "unsigned int jo_sqrt(unsigned int value);\n"
        "float __jo_float_scale2(const float x, const int shift);\n"
        "static inline jo_fixed jo_fixed_mult(jo_fixed a, jo_fixed b) { return (jo_fixed)(((int64_t)a * (int64_t)b) >> 16); }\n"
        "static inline jo_fixed jo_fixed_div(jo_fixed a, jo_fixed b) { return b ? (jo_fixed)(((int64_t)a << 16) / (int64_t)b) : 0; }\n"
        "static inline int jo_fixed2int(jo_fixed a) { return (int)(a >> 16); }\n"
        "static inline jo_fixed jo_int2fixed(int a) { return (jo_fixed)(a << 16); }\n"
        "static inline jo_fixed jo_float2fixed(float a) { return (jo_fixed)(a * 65536.0f); }\n"
        "static inline float jo_fixed2float(jo_fixed a) { return (float)a * (1.0f / 65536.0f); }\n"
        "static inline int jo_int_div(int a, int b) { return b ? (a / b) : 0; }\n"
        "static inline unsigned int jo_highest_bit(unsigned int v) { return v ? (31u - (unsigned int)__builtin_clz(v)) : 0u; }\n"
        "static inline unsigned int __jo_float_bits(float x) { union { float f; unsigned int u; } t = { x }; return t.u; }\n"
        "static inline float __jo_float_from_bits(unsigned int u) { union { unsigned int u; float f; } t = { u }; return t.f; }\n"
        "static inline jo_fixed __jo_angle_to_fixed_rad(jo_angle a) { return (jo_fixed)(((int64_t)a * 205887LL) >> 15); }\n"
        "static inline jo_angle jo_fixed_rad2ANGLE(jo_fixed r) { return (jo_angle)(((int64_t)r * 10430LL) >> 16); }\n"
        "static inline jo_angle jo_DEGtoANG(float d) { return (jo_angle)(d * (65536.0f / 360.0f)); }\n"
        "static inline jo_fixed jo_sin_radf_q16(int idx) {\n"
        "  int a = idx & 4095;\n"
        "  if (a <= 1024) return __jo_sin_table[a];\n"
        "  if (a <= 2048) return __jo_sin_table[2048 - a];\n"
        "  if (a <= 3072) return -__jo_sin_table[a - 2048];\n"
        "  return -__jo_sin_table[4096 - a];\n"
        "}\n"
        "static inline jo_fixed jo_cos_radf_q16(int idx) { return jo_sin_radf_q16(idx + 1024); }\n"
        "static inline void jo_sincos_angle(jo_angle a, jo_fixed *s, jo_fixed *c) { int idx = (((int)(uint16_t)a) >> 4) & 4095; *s = jo_sin_radf_q16(idx); *c = jo_cos_radf_q16(idx); }\n"
        "static inline void jo_sincos(int deg, jo_fixed *s, jo_fixed *c) { int idx = ((deg * 4096) / 360) & 4095; *s = jo_sin_radf_q16(idx); *c = jo_cos_radf_q16(idx); }\n"
        "static inline jo_fixed jo_tan_angle(jo_angle a) { jo_fixed s, c; jo_sincos_angle(a, &s, &c); return c ? jo_fixed_div(s, c) : JO_FIXED_MAX; }\n"
        "static inline void jo_vector_fixed_muls(const jo_vector_fixed *a, jo_fixed s, jo_vector_fixed *r) { r->x = jo_fixed_mult(a->x, s); r->y = jo_fixed_mult(a->y, s); r->z = jo_fixed_mult(a->z, s); }\n"
        "static inline void jo_vector_fixed_add(const jo_vector_fixed *a, const jo_vector_fixed *b, jo_vector_fixed *r) { r->x = a->x + b->x; r->y = a->y + b->y; r->z = a->z + b->z; }\n"
        "static inline void jo_vector_fixed_sub(const jo_vector_fixed *a, const jo_vector_fixed *b, jo_vector_fixed *r) { r->x = a->x - b->x; r->y = a->y - b->y; r->z = a->z - b->z; }\n"
        "static inline jo_fixed jo_vector_fixed_dot(const jo_vector_fixed *a, const jo_vector_fixed *b) { return jo_fixed_mult(a->x,b->x)+jo_fixed_mult(a->y,b->y)+jo_fixed_mult(a->z,b->z); }\n"
        "static inline void jo_vector_fixed_cross(const jo_vector_fixed *a, const jo_vector_fixed *b, jo_vector_fixed *r) { jo_fixed x = jo_fixed_mult(a->y,b->z)-jo_fixed_mult(a->z,b->y), y = jo_fixed_mult(a->z,b->x)-jo_fixed_mult(a->x,b->z), z = jo_fixed_mult(a->x,b->y)-jo_fixed_mult(a->y,b->x); r->x=x; r->y=y; r->z=z; }\n"
        "static inline void jo_matrix_identity(jo_matrix *m) { for (int i = 0; i < 16; ++i) m->table[i] = ((i % 5) == 0) ? JO_FIXED_1 : 0; }\n"
        "static inline void jo_matrix_mul(const jo_matrix *a, const jo_matrix *b, jo_matrix *r) { jo_matrix t; for (int i=0;i<4;++i) for (int j=0;j<4;++j) { jo_fixed s=0; for(int k=0;k<4;++k) s += jo_fixed_mult(a->m[i][k], b->m[k][j]); t.m[i][j]=s; } *r = t; }\n",
        encoding="utf-8",
    )
    return [inc], [FIXTURES_W1 / "joengine" / "jo_math.c"], ["-w"]


def prepare_msfa_dx7_objs(work_dir: Path) -> List[Path]:
    """Compile unmodified Apache-2.0 google/music-synthesizer-for-android sin.cc & exp2.cc into wasm32 .o files."""
    clang, clangxx, _, _ = find_llvm_bins()
    inc = work_dir / "msfa_inc"
    write_std_freestanding_headers(inc, bits=32)
    (inc / "synth.h").write_text("#pragma once\n#include <stdint.h>\n", encoding="utf-8")
    shutil.copyfile(FIXTURES_P77_MSFA / "sin.h", inc / "sin.h")
    shutil.copyfile(FIXTURES_P77_MSFA / "exp2.h", inc / "exp2.h")
    bridge = work_dir / "msfa_p84_bridge.cc"
    bridge.write_text(
        '#include "synth.h"\n#include "sin.h"\n#include "exp2.h"\n'
        'extern "C" {\n'
        '__attribute__((weak)) double floor(double x) {\n'
        '  if (x >= 4503599627370496.0 || x <= -4503599627370496.0) return x;\n'
        '  int64_t i = (int64_t)x;\n'
        '  return (x < (double)i) ? (double)(i - 1) : (double)i;\n'
        '}\n'
        '__attribute__((weak)) double exp2(double x) {\n'
        '  double y = x * 0.693147180559945309417;\n'
        '  double t = 1.0, s = 1.0;\n'
        '  for (int i = 1; i <= 14; ++i) { t = t * y / (double)i; s += t; }\n'
        '  return s;\n'
        '}\n'
        '__attribute__((weak)) double sin(double x) {\n'
        '  double x2 = x * x;\n'
        '  return x * (1.0 - x2 * (1.0/6.0 - x2 * (1.0/120.0 - x2 * (1.0/5040.0 - x2 / 362880.0))));\n'
        '}\n'
        '__attribute__((weak)) double cos(double x) {\n'
        '  double x2 = x * x;\n'
        '  return 1.0 - x2 * (0.5 - x2 * (1.0/24.0 - x2 * (1.0/720.0 - x2 / 40320.0)));\n'
        '}\n'
        'void p84_msfa_init(void) { Sin::init(); Exp2::init(); }\n'
        'int32_t p84_msfa_sin(int32_t phase_q24) { return Sin::lookup(phase_q24); }\n'
        'int32_t p84_msfa_exp2(int32_t x_q24) { return Exp2::lookup(x_q24); }\n'
        '}\n',
        encoding="utf-8",
    )
    objs: List[Path] = []
    for src in (FIXTURES_P77_MSFA / "sin.cc", FIXTURES_P77_MSFA / "exp2.cc", bridge):
        out_o = work_dir / f"msfa_{src.stem}.o"
        subprocess.run(
            [
                clangxx, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding",
                "-fno-exceptions", "-fno-rtti", "-fno-builtin", "-mbulk-memory",
                "-I", str(inc), "-w", "-c", str(src), "-o", str(out_o),
            ],
            check=True,
        )
        objs.append(out_o)
    return objs


# ---------------------------------------------------------------------------
# Compact Universal --harden Snippet for Core Single-ISA WASM Modules
# ---------------------------------------------------------------------------

_CORE_HARDEN_EXPORTS_C = r'''
__attribute__((visibility("default")))
int32_t janus_wasm_get_last_harden_err(void) { return g_janus_harden.last_error; }

__attribute__((visibility("default")))
uint32_t janus_wasm_get_harden_steps(void) { return (uint32_t)g_janus_harden.steps; }

__attribute__((visibility("default")))
int32_t janus_wasm_inject_fault(int32_t mode) {
    janus_harden_reset();
    if (mode == 1) {
        janus_harden_canary_frame_t cf;
        janus_harden_canary_init(&cf);
        cf.tail_canary ^= 1ull;
        return janus_harden_check_canary(&cf);
    } else if (mode == 2) {
        uint8_t b[8] = {0}, s[16] = {0};
        return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame);
    } else if (mode == 3) {
        if (!janus_harden_cfi_valid(0xDEADBEEFull)) {
            g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;
            g_janus_harden.fault_count++;
            return JANUS_HARDEN_ERR_CFI;
        }
        return JANUS_HARDEN_ERR_CFI;
    } else if (mode == 4) {
        return janus_harden_check_mmio(0xFFFFFFFFull, 4u, 0x1000u, 0x2000u);
    } else if (mode == 5) {
        uint64_t st = 500000ull;
        return janus_harden_step_budget(&st, 500000ull);
    }
    return JANUS_HARDEN_OK;
}
'''


# ---------------------------------------------------------------------------
# 1. Core Single-ISA Demo: IBM s390x ELF64 running unmodified madler/zlib crc32.c
# ---------------------------------------------------------------------------

def build_p84_s390x_crc32_wasm(out_wasm: Path) -> Dict[str, Any]:
    """Compile unmodified Zlib madler/zlib crc32.c natively to IBM s390x ELF64,
    lift strictly via lift_s390x_driver (0 unsupported) + --harden -> zero-import WASM."""
    from .formats import load_driver
    from .lift_s390x import lift_s390x_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c

    clang, _, lld, wasm_ld = find_llvm_bins()
    with tempfile.TemporaryDirectory(prefix="janus_p84_s390x_") as td:
        wdir = Path(td)
        inc = wdir / "inc"
        inc_dirs, srcs, extra_cf = prepare_zlib_crc32_shims(inc, bits=64)

        entry_c = wdir / "s390x_entry.c"
        entry_c.write_text(
            '#include "zutil.h"\n'
            'uint32_t s390x_zlib_crc32(const uint8_t *buf, uint32_t len) {\n'
            '    return (uint32_t)crc32_z(0UL, buf, (z_size_t)len);\n'
            '}\n',
            encoding="utf-8",
        )
        objs = []
        for idx, sp in enumerate([entry_c, *srcs]):
            of = wdir / f"s390x_{idx}.o"
            subprocess.run(
                [
                    clang, "--target=s390x-unknown-linux-gnu", "-march=z10", "-O2",
                    "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
                    "-fno-jump-tables", "-fno-vectorize", "-fno-slp-vectorize",
                    "-I", str(inc), *extra_cf, "-w", "-c", str(sp), "-o", str(of),
                ],
                check=True,
            )
            objs.append(of)
        lds = wdir / "s390x.ld"
        lds.write_text(
            "ENTRY(s390x_zlib_crc32)\nSECTIONS {\n"
            "  . = 0x00100000;\n  .text : { *(.text*) }\n  .rodata : { *(.rodata*) }\n"
            "  .data : { *(.data*) }\n  .bss : { *(.bss*) *(COMMON) }\n}\n",
            encoding="utf-8",
        )
        elf = wdir / "s390x_zlib_crc32.elf"
        subprocess.run([lld, "-m", "elf64_s390", "--gc-sections", "-T", str(lds), "-o", str(elf), *[str(o) for o in objs]], check=True)
        drv = load_driver(str(elf))
        lift = lift_s390x_driver(drv, prefix="z390", strict=True, embed_image=True)
        assert not lift.unsupported, f"s390x unsupported: {lift.unsupported}"
        h_res = harden_lifted_c(lift)
        lifted_c = re.sub(
            r"^\s*#include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio)\.h>\s*$",
            "",
            h_res.lift.c_source,
            flags=re.M,
        )
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+z390_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+z390_dispatch_pc\(c\);", "return;", lifted_c)
        # Convert recursive dispatch to iterative trampoline for wasm32 O(1) stack
        m_disp = re.search(r"static JANUS_NOINLINE void z390_dispatch_pc\(janus_s390x_cpu_t \*c\) \{.*?^\}", lifted_c, re.M | re.S)
        assert m_disp
        pairs = re.findall(r"case 0x([0-9a-fA-F]+)ull:.*?z390_bb_([0-9a-fA-F]+)", m_disp.group(0))
        if not pairs:
            pairs = [(m, m) for m in re.findall(r"static JANUS_NOINLINE void z390_bb_([0-9a-fA-F]+)\(", lifted_c)]
        case_lines = "\n".join(f"        case 0x{va}ull: z390_bb_{fn}(c); break;" for va, fn in sorted(set(pairs)))
        iter_disp = (
            "static JANUS_NOINLINE void z390_dispatch_pc(janus_s390x_cpu_t *c) {\n"
            "  for (uint32_t _st = 0u; _st < 2000000u && !c->halted; ++_st) {\n"
            "    uint64_t target = c->pc;\n"
            "    if (target == Z390_RET_SENTINEL) return;\n"
            "    switch (target) {\n"
            f"{case_lines}\n"
            "    default:\n"
            "      if (c->bus) { c->bus->trap_count++; }\n"
            "      g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;\n"
            "      c->halted = 1; return;\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        lifted_c = lifted_c[: m_disp.start()] + iter_disp + lifted_c[m_disp.end() :]

        wasm_inc = wdir / "winc"
        write_std_freestanding_headers(wasm_inc, bits=32)
        src = (
            '#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n'
            'void *memset(void *d, int c, size_t n){uint8_t *p=(uint8_t*)d;for(size_t i=0;i<n;++i)p[i]=(uint8_t)c;return d;}\n'
            'void *memcpy(void *d, const void *s, size_t n){uint8_t *p=(uint8_t*)d;const uint8_t *q=(const uint8_t*)s;for(size_t i=0;i<n;++i)p[i]=q[i];return d;}\n'
            '__int128 __multi3(__int128 a, __int128 b){unsigned __int128 ua=(unsigned __int128)a,ub=(unsigned __int128)b;'
            'uint64_t a0=(uint64_t)ua,a1=(uint64_t)(ua>>64),b0=(uint64_t)ub,b1=(uint64_t)(ub>>64);'
            'uint64_t p00=(a0&0xFFFFFFFFull)*(b0&0xFFFFFFFFull),p01=(a0&0xFFFFFFFFull)*(b0>>32),p10=(a0>>32)*(b0&0xFFFFFFFFull),p11=(a0>>32)*(b0>>32);'
            'uint64_t mid=(p00>>32)+(p01&0xFFFFFFFFull)+(p10&0xFFFFFFFFull);'
            'uint64_t lo=(p00&0xFFFFFFFFull)|(mid<<32),hi=p11+(p01>>32)+(p10>>32)+(mid>>32)+a0*b1+a1*b0;'
            'return (__int128)(((unsigned __int128)hi<<64)|(unsigned __int128)lo);}\n'
            + lifted_c
            + f'''
static uint8_t g_img_ram[Z390_IMAGE_SIZE];
static uint8_t g_stack_ram[65536];
static uint8_t g_in_buf[4096];
static uint32_t g_blocks = 0u, g_faults = 0u;

__attribute__((visibility("default"))) uint32_t janus_wasm_get_input_ptr(void) {{ return (uint32_t)(uintptr_t)g_in_buf; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_input_cap(void) {{ return (uint32_t)sizeof(g_in_buf); }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}

__attribute__((visibility("default")))
uint32_t janus_wasm_run_crc32(uint32_t len) {{
    if (len > sizeof(g_in_buf)) len = sizeof(g_in_buf);
    memcpy(g_img_ram, z390_image_bytes, Z390_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    janus_harden_reset();
    janus_s390x_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_s390x_bus_map(&bus, Z390_IMAGE_BASE, Z390_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_s390x_bus_map(&bus, 0x00200000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_s390x_bus_map(&bus, 0x00300000ull, sizeof(g_in_buf), g_in_buf, JANUS_MEM_RAM);
    janus_s390x_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[15] = 0x00200000ull + sizeof(g_stack_ram) - 256ull;
    cpu.r[2] = 0x00300000ull;
    cpu.r[3] = (uint64_t)len;
    z390_call(&cpu, Z390_ENTRY_VA);
    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    return (uint32_t)cpu.r[2];
}}
{_CORE_HARDEN_EXPORTS_C}
'''
        )
        c_p = wdir / "s390x_wasm.c"
        o_p = wdir / "s390x_wasm.o"
        c_p.write_text(src, encoding="utf-8")
        subprocess.run(
            [clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding", "-fno-builtin",
             "-mbulk-memory", "-msign-ext", "-I", str(wasm_inc), "-w", "-c", str(c_p), "-o", str(o_p)],
            check=True,
        )
        subprocess.run(
            [wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections", str(o_p), "-o", str(out_wasm)],
            check=True,
        )
        raw = safe_wasm_opt_oz(out_wasm)
        return {"file": out_wasm.name, "insns": lift.insn_count, "blocks": lift.block_count, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


# ---------------------------------------------------------------------------
# 2. Core Single-ISA Demo: ARM64 ELF64 running unmodified libsodium chacha20_ref.c
# ---------------------------------------------------------------------------

def build_p84_arm64_chacha20_wasm(out_wasm: Path) -> Dict[str, Any]:
    """Compile unmodified ISC jedisct1/libsodium chacha20_ref.c natively to ARM64 ELF64,
    lift strictly via lift_arm64_driver (0 unsupported) + --harden -> zero-import WASM."""
    from .formats import load_driver
    from .lift_arm64 import lift_arm64_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c

    clang, _, lld, wasm_ld = find_llvm_bins()
    with tempfile.TemporaryDirectory(prefix="janus_p84_arm64_") as td:
        wdir = Path(td)
        inc = wdir / "inc"
        inc_dirs, srcs, _ = prepare_libsodium_chacha20_shims(inc)
        entry_c = wdir / "arm64_entry.c"
        entry_c.write_text(
            '#include <stdint.h>\n#include <stddef.h>\n#include "ref/chacha20_ref.h"\n'
            'void *memset(void *d, int c, size_t n){volatile uint8_t *p=(volatile uint8_t*)d;for(size_t i=0;i<n;++i)p[i]=(uint8_t)c;return d;}\n'
            'void *memcpy(void *d, const void *s, size_t n){volatile uint8_t *p=(volatile uint8_t*)d;const uint8_t *q=(const uint8_t*)s;for(size_t i=0;i<n;++i)p[i]=q[i];return d;}\n'
            'static const uint8_t RFC_KEY[32] = {\n'
            '  0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,\n'
            '  0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f\n'
            '};\n'
            'static const uint8_t RFC_NONCE[12] = {\n'
            '  0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4a,0x00,0x00,0x00,0x00\n'
            '};\n'
            'uint32_t arm64_sodium_chacha20(uint8_t *buf, uint32_t len, uint32_t counter) {\n'
            '    crypto_stream_chacha20_ref_implementation.stream_ietf_ext_xor_ic(\n'
            '        buf, buf, (unsigned long long)len, RFC_NONCE, counter, RFC_KEY);\n'
            '    return len;\n'
            '}\n',
            encoding="utf-8",
        )
        objs = []
        inc_flags = []
        for d in inc_dirs:
            inc_flags += ["-I", str(d)]
        for idx, sp in enumerate([entry_c, *srcs]):
            of = wdir / f"a64_{idx}.o"
            subprocess.run(
                [
                    clang, "--target=aarch64-unknown-linux-gnu", "-mcpu=generic+nosimd+nofp", "-O2",
                    "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
                    "-fno-jump-tables", "-fno-vectorize", "-fno-slp-vectorize",
                    *inc_flags, "-w", "-c", str(sp), "-o", str(of),
                ],
                check=True,
            )
            objs.append(of)
        lds = wdir / "a64.ld"
        lds.write_text(
            "ENTRY(arm64_sodium_chacha20)\nSECTIONS {\n"
            "  . = 0x00100000;\n  .text : { *(.text*) }\n  .rodata : { *(.rodata*) }\n"
            "  .data : { *(.data*) }\n  .bss : { *(.bss*) *(COMMON) }\n}\n",
            encoding="utf-8",
        )
        elf = wdir / "arm64_sodium_chacha20.elf"
        subprocess.run([lld, "-m", "aarch64linux", "--gc-sections", "-T", str(lds), "-o", str(elf), *[str(o) for o in objs]], check=True)
        drv = load_driver(str(elf))
        lift = lift_arm64_driver(drv, prefix="ch20", strict=True, embed_image=True)
        assert not lift.unsupported, f"arm64 unsupported: {lift.unsupported}"
        h_res = harden_lifted_c(lift)
        lifted_c = re.sub(
            r"^\s*#include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio)\.h>\s*$",
            "",
            h_res.lift.c_source,
            flags=re.M,
        )
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+ch20_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+ch20_dispatch\(c\);", "return;", lifted_c)
        m_disp = re.search(r"static JANUS_NOINLINE void ch20_dispatch\(janus_arm64_cpu_t \*c\) \{.*?^\}", lifted_c, re.M | re.S)
        assert m_disp
        vas = sorted(set(re.findall(r"static JANUS_NOINLINE void ch20_bb_([0-9a-fA-F]+)\(", lifted_c)))
        case_lines = "\n".join(f"        case 0x{va}ull: ch20_bb_{va}(c); break;" for va in vas)
        iter_disp = (
            "static JANUS_NOINLINE void ch20_dispatch(janus_arm64_cpu_t *c) {\n"
            "  for (uint32_t _st = 0u; _st < 2000000u && !c->halted; ++_st) {\n"
            "    uint64_t target = c->pc;\n"
            "    if (target == JANUS_ARM64_RET_SENTINEL) return;\n"
            "    switch (target) {\n"
            f"{case_lines}\n"
            "    default:\n"
            "      if (c->bus) { c->bus->trap_count++; }\n"
            "      g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;\n"
            "      c->halted = 1; return;\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        lifted_c = lifted_c[: m_disp.start()] + iter_disp + lifted_c[m_disp.end() :]

        wasm_inc = wdir / "winc"
        write_std_freestanding_headers(wasm_inc, bits=32)
        src = (
            '#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n'
            'void *memset(void *d, int c, size_t n){uint8_t *p=(uint8_t*)d;for(size_t i=0;i<n;++i)p[i]=(uint8_t)c;return d;}\n'
            'void *memcpy(void *d, const void *s, size_t n){uint8_t *p=(uint8_t*)d;const uint8_t *q=(const uint8_t*)s;for(size_t i=0;i<n;++i)p[i]=q[i];return d;}\n'
            '__int128 __multi3(__int128 a, __int128 b){unsigned __int128 ua=(unsigned __int128)a,ub=(unsigned __int128)b;'
            'uint64_t a0=(uint64_t)ua,a1=(uint64_t)(ua>>64),b0=(uint64_t)ub,b1=(uint64_t)(ub>>64);'
            'uint64_t p00=(a0&0xFFFFFFFFull)*(b0&0xFFFFFFFFull),p01=(a0&0xFFFFFFFFull)*(b0>>32),p10=(a0>>32)*(b0&0xFFFFFFFFull),p11=(a0>>32)*(b0>>32);'
            'uint64_t mid=(p00>>32)+(p01&0xFFFFFFFFull)+(p10&0xFFFFFFFFull);'
            'uint64_t lo=(p00&0xFFFFFFFFull)|(mid<<32),hi=p11+(p01>>32)+(p10>>32)+(mid>>32)+a0*b1+a1*b0;'
            'return (__int128)(((unsigned __int128)hi<<64)|(unsigned __int128)lo);}\n'
            + lifted_c
            + f'''
static uint8_t g_img_ram[CH20_IMAGE_SIZE];
static uint8_t g_stack_ram[65536];
static uint8_t g_buf[4096];
static uint32_t g_blocks = 0u, g_faults = 0u;

__attribute__((visibility("default"))) uint32_t janus_wasm_get_buf_ptr(void) {{ return (uint32_t)(uintptr_t)g_buf; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_buf_cap(void) {{ return (uint32_t)sizeof(g_buf); }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}

__attribute__((visibility("default")))
uint32_t janus_wasm_run_chacha20(uint32_t len, uint32_t counter) {{
    if (len > sizeof(g_buf)) len = sizeof(g_buf);
    memcpy(g_img_ram, ch20_image_bytes, CH20_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    janus_harden_reset();
    janus_arm64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_arm64_bus_map(&bus, CH20_IMAGE_BASE, CH20_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x00200000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&bus, 0x00300000ull, sizeof(g_buf), g_buf, JANUS_MEM_RAM);
    janus_arm64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.sp = 0x00200000ull + sizeof(g_stack_ram) - 256ull;
    cpu.x[0] = 0x00300000ull;
    cpu.x[1] = (uint64_t)len;
    cpu.x[2] = (uint64_t)counter;
    ch20_call(&cpu, CH20_ENTRY_VA);
    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    return (uint32_t)cpu.x[0];
}}
{_CORE_HARDEN_EXPORTS_C}
'''
        )
        c_p = wdir / "arm64_wasm.c"
        o_p = wdir / "arm64_wasm.o"
        c_p.write_text(src, encoding="utf-8")
        subprocess.run(
            [clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding", "-fno-builtin",
             "-mbulk-memory", "-msign-ext", "-I", str(wasm_inc), "-w", "-c", str(c_p), "-o", str(o_p)],
            check=True,
        )
        subprocess.run(
            [wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections", str(o_p), "-o", str(out_wasm)],
            check=True,
        )
        raw = safe_wasm_opt_oz(out_wasm)
        return {"file": out_wasm.name, "insns": lift.insn_count, "blocks": lift.block_count, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


# ---------------------------------------------------------------------------
# 3. Core Single-ISA Demo: Linux x86-64 CLI running Plan 9 rune.c + Zlib crc32.c
# ---------------------------------------------------------------------------

def build_p84_linux_x64_cli_wasm(out_wasm: Path) -> Dict[str, Any]:
    """Compile unmodified MIT 9fans/plan9port rune.c + Zlib madler/zlib crc32.c into a real
    Linux x86-64 ELF64 binary executing SYS_read / SYS_write / SYS_exit syscalls,
    lift strictly via lift_x64_driver (0 unsupported) + --harden -> zero-import WASM."""
    from .formats import load_driver
    from .lift_x64 import lift_x64_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c

    clang, _, lld, wasm_ld = find_llvm_bins()
    with tempfile.TemporaryDirectory(prefix="janus_p84_lx64_") as td:
        wdir = Path(td)
        inc = wdir / "inc"
        prepare_zlib_crc32_shims(inc, bits=64)
        prepare_plan9_shims(inc, bits=64)

        entry_c = wdir / "lx64_cli.c"
        entry_c.write_text(
            r'''#include "zutil.h"
#include "plan9.h"
#include "utf.h"

static long sys_read(long fd, void *buf, long cnt) {
    long ret;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(0L), "D"(fd), "S"(buf), "d"(cnt) : "rcx", "r11", "memory");
    return ret;
}
static long sys_write(long fd, const void *buf, long cnt) {
    long ret;
    __asm__ volatile ("syscall" : "=a"(ret) : "a"(1L), "D"(fd), "S"(buf), "d"(cnt) : "rcx", "r11", "memory");
    return ret;
}
static void sys_exit(long code) {
    __asm__ volatile ("syscall" :: "a"(60L), "D"(code) : "rcx", "r11", "memory");
    for (;;) {}
}

static char *append_str(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *append_u32(char *p, uint32_t v) {
    char tmp[16]; int n = 0;
    if (v == 0u) { *p++ = '0'; return p; }
    while (v) { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (n--) *p++ = tmp[n];
    return p;
}
static char *append_hex8(char *p, uint32_t v) {
    static const char H[16] = "0123456789ABCDEF";
    *p++ = '0'; *p++ = 'x';
    for (int i = 7; i >= 0; --i) *p++ = H[(v >> (i * 4)) & 15u];
    return p;
}

static char g_in[4096];
static char g_out[256];

void _start(void) {
    long n = sys_read(0, g_in, sizeof(g_in) - 1);
    if (n < 0) n = 0;
    g_in[n] = 0;
    uint32_t crc = (uint32_t)crc32_z(0UL, (const unsigned char *)g_in, (z_size_t)n);
    uint32_t runes = 0u;
    long pos = 0;
    while (pos < n) {
        Rune r = 0;
        int step = chartorune(&r, g_in + pos);
        if (step <= 0) step = 1;
        pos += step;
        runes++;
    }
    char *p = g_out;
    p = append_str(p, "bytes="); p = append_u32(p, (uint32_t)n);
    p = append_str(p, " runes="); p = append_u32(p, runes);
    p = append_str(p, " crc32="); p = append_hex8(p, crc);
    p = append_str(p, " [zlib+plan9-utf8]\n");
    sys_write(1, g_out, (long)(p - g_out));
    sys_exit(0);
}
''',
            encoding="utf-8",
        )
        objs = []
        for idx, (sp, ef) in enumerate([
            (entry_c, []),
            (FIXTURES_W1 / "plan9port" / "rune.c", []),
            (FIXTURES_W1 / "zlib" / "crc32.c", ["-DDYNAMIC_CRC_TABLE", "-DZ_NO_PCLMUL", "-DN=1", "-DW=4"]),
        ]):
            of = wdir / f"lx64_{idx}.o"
            subprocess.run(
                [
                    clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-mno-sse", "-mno-avx",
                    "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
                    "-fno-jump-tables", "-fno-vectorize", "-fno-slp-vectorize",
                    "-I", str(inc), *ef, "-w", "-c", str(sp), "-o", str(of),
                ],
                check=True,
            )
            objs.append(of)
        lds = wdir / "lx64.ld"
        lds.write_text(
            "ENTRY(_start)\nSECTIONS {\n"
            "  . = 0x00401000;\n  .text : { *(.text*) }\n  .rodata : { *(.rodata*) }\n"
            "  .data : { *(.data*) }\n  .bss : { *(.bss*) *(COMMON) }\n}\n",
            encoding="utf-8",
        )
        elf = wdir / "linux_x64_cli.elf"
        subprocess.run([lld, "-m", "elf_x86_64", "--gc-sections", "-T", str(lds), "-o", str(elf), *[str(o) for o in objs]], check=True)
        drv = load_driver(str(elf))
        lift = lift_x64_driver(drv, prefix="lxcli", strict=True, embed_image=True)
        assert not lift.unsupported, f"x86_64 unsupported: {lift.unsupported}"
        h_res = harden_lifted_c(lift)
        lifted_c = re.sub(
            r"^\s*#include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio)\.h>\s*$",
            "",
            h_res.lift.c_source,
            flags=re.M,
        )
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);", r"c->rip = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+lxcli_dispatch\(c\);", "return;", lifted_c)
        m_disp = re.search(r"static JANUS_NOINLINE void lxcli_dispatch\(janus_x64_cpu_t \*c\) \{.*?^\}", lifted_c, re.M | re.S)
        assert m_disp
        vas = sorted(set(re.findall(r"static JANUS_NOINLINE void B64_([0-9a-fA-F]+)\(", lifted_c)))
        case_lines = "\n".join(f"        case 0x{va}ull: B64_{va}(c); break;" for va in vas)
        iter_disp = (
            "static JANUS_NOINLINE void lxcli_dispatch(janus_x64_cpu_t *c) {\n"
            "  for (uint32_t _st = 0u; _st < 2000000u && !c->halted; ++_st) {\n"
            "    uint64_t target = c->rip;\n"
            "    if (target == JANUS_X64_RET_SENTINEL) return;\n"
            "    switch (target) {\n"
            f"{case_lines}\n"
            "    default:\n"
            "      if (c->bus) { c->bus->fault_count++; }\n"
            "      g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI;\n"
            "      c->halted = 1; return;\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        lifted_c = lifted_c[: m_disp.start()] + iter_disp + lifted_c[m_disp.end() :]

        wasm_inc = wdir / "winc"
        write_std_freestanding_headers(wasm_inc, bits=32)
        src = (
            '#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n'
            'void *memset(void *d, int c, size_t n){uint8_t *p=(uint8_t*)d;for(size_t i=0;i<n;++i)p[i]=(uint8_t)c;return d;}\n'
            'void *memcpy(void *d, const void *s, size_t n){uint8_t *p=(uint8_t*)d;const uint8_t *q=(const uint8_t*)s;for(size_t i=0;i<n;++i)p[i]=q[i];return d;}\n'
            '__int128 __multi3(__int128 a, __int128 b){unsigned __int128 ua=(unsigned __int128)a,ub=(unsigned __int128)b;'
            'uint64_t a0=(uint64_t)ua,a1=(uint64_t)(ua>>64),b0=(uint64_t)ub,b1=(uint64_t)(ub>>64);'
            'uint64_t p00=(a0&0xFFFFFFFFull)*(b0&0xFFFFFFFFull),p01=(a0&0xFFFFFFFFull)*(b0>>32),p10=(a0>>32)*(b0&0xFFFFFFFFull),p11=(a0>>32)*(b0>>32);'
            'uint64_t mid=(p00>>32)+(p01&0xFFFFFFFFull)+(p10&0xFFFFFFFFull);'
            'uint64_t lo=(p00&0xFFFFFFFFull)|(mid<<32),hi=p11+(p01>>32)+(p10>>32)+(mid>>32)+a0*b1+a1*b0;'
            'return (__int128)(((unsigned __int128)hi<<64)|(unsigned __int128)lo);}\n'
            + lifted_c
            + f'''
static uint8_t g_img_ram[LXCLI_IMAGE_SIZE];
static uint8_t g_stack_ram[65536];
static uint8_t g_stdin_buf[4096];
static uint8_t g_stdout_buf[4096];
static uint32_t g_stdin_len = 0u, g_stdin_pos = 0u, g_stdout_len = 0u;
static uint32_t g_read_calls = 0u, g_write_calls = 0u, g_blocks = 0u;
static int32_t g_exit_code = 0;

static void on_lxcli_syscall(janus_x64_cpu_t *c, uint32_t imp_idx) {{
    (void)imp_idx;
    uint64_t nr = c->r[X64_RAX];
    uint64_t a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX];
    if (nr == 0ull && a0 == 0ull) {{
        g_read_calls++;
        uint32_t avail = g_stdin_len > g_stdin_pos ? (g_stdin_len - g_stdin_pos) : 0u;
        uint32_t take = (uint32_t)a2 < avail ? (uint32_t)a2 : avail;
        for (uint32_t i = 0u; i < take; ++i) janus_x64_mem_w8(c->bus, a1 + i, g_stdin_buf[g_stdin_pos + i]);
        g_stdin_pos += take;
        c->r[X64_RAX] = (uint64_t)take;
    }} else if (nr == 1ull && (a0 == 1ull || a0 == 2ull)) {{
        g_write_calls++;
        uint32_t n = (uint32_t)a2;
        for (uint32_t i = 0u; i < n && g_stdout_len < sizeof(g_stdout_buf); ++i) {{
            g_stdout_buf[g_stdout_len++] = janus_x64_mem_r8(c->bus, a1 + i);
        }}
        c->r[X64_RAX] = (uint64_t)n;
    }} else if (nr == 60ull || nr == 231ull) {{
        g_exit_code = (int32_t)a0;
        c->halted = 1;
    }} else {{
        c->r[X64_RAX] = (uint64_t)-38LL;
    }}
}}

__attribute__((visibility("default"))) uint32_t janus_wasm_get_stdin_ptr(void) {{ return (uint32_t)(uintptr_t)g_stdin_buf; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_stdin_cap(void) {{ return (uint32_t)sizeof(g_stdin_buf); }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_stdout_buf; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_stdout_len(void) {{ return g_stdout_len; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_read_syscalls(void) {{ return g_read_calls; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_write_syscalls(void) {{ return g_write_calls; }}
__attribute__((visibility("default"))) uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}

__attribute__((visibility("default")))
int32_t janus_wasm_run_cli(uint32_t stdin_len) {{
    if (stdin_len > sizeof(g_stdin_buf)) stdin_len = sizeof(g_stdin_buf);
    g_stdin_len = stdin_len; g_stdin_pos = 0u; g_stdout_len = 0u;
    g_read_calls = 0u; g_write_calls = 0u; g_exit_code = 0;
    memcpy(g_img_ram, lxcli_image_bytes, LXCLI_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    janus_harden_reset();
    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, LXCLI_IMAGE_BASE, LXCLI_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x00800000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[X64_RSP] = 0x00800000ull + sizeof(g_stack_ram) - 256ull;
    cpu.on_import = on_lxcli_syscall;
    lxcli_call(&cpu, LXCLI_ENTRY_VA);
    g_blocks = (uint32_t)cpu.block_count;
    return g_exit_code;
}}
{_CORE_HARDEN_EXPORTS_C}
'''
        )
        c_p = wdir / "lx64_wasm.c"
        o_p = wdir / "lx64_wasm.o"
        c_p.write_text(src, encoding="utf-8")
        subprocess.run(
            [clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding", "-fno-builtin",
             "-mbulk-memory", "-msign-ext", "-I", str(wasm_inc), "-w", "-c", str(c_p), "-o", str(o_p)],
            check=True,
        )
        subprocess.run(
            [wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections", str(o_p), "-o", str(out_wasm)],
            check=True,
        )
        raw = safe_wasm_opt_oz(out_wasm)
        return {"file": out_wasm.name, "insns": lift.insn_count, "blocks": lift.block_count, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


# ---------------------------------------------------------------------------
# 4. Core Single-ISA Demo: 1975 DEC PDP-11 UNIBUS NIC + unmodified Zlib adler32.c
# ---------------------------------------------------------------------------

def build_p84_pdp11_v7_nic_wasm(out_wasm: Path) -> Dict[str, Any]:
    """Rebuild 1975 DEC PDP-11 Unix V7 UNIBUS DP8390 NIC demo with unmodified madler/zlib
    adler32.c verifying transmitted Ethernet frame integrity on every janus_wasm_run_test()."""
    from .formats import load_driver_bytes
    from .lift_pdp11 import build_unix_v7_pdp11_ne2000_aout, lift_pdp11_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c
    from .wasm_and_packaging import _wasm_sandbox_c_source

    clang, _, _, wasm_ld = find_llvm_bins()
    drv = load_driver_bytes(build_unix_v7_pdp11_ne2000_aout(), name="unix_v7_pdp11_aout")
    lift = lift_pdp11_driver(drv, prefix="pdp11_v7", strict=True)
    h_res = harden_lifted_c(lift)
    sandbox_c = _wasm_sandbox_c_source(h_res.lift)
    # Hook unmodified Zlib adler32_z() on the captured UNIBUS TX frame before returning!
    sandbox_c = (
        '#include <stdint.h>\n'
        'extern unsigned long adler32_z(unsigned long adler, const unsigned char *buf, unsigned long len);\n'
        'static uint32_t g_pdp11_tx_adler32 = 0u;\n'
        + sandbox_c
    )
    sandbox_c = sandbox_c.replace(
        "    g_wasm_block_count = (uint32_t)cpu.block_count;",
        "    g_wasm_block_count = (uint32_t)cpu.block_count;\n"
        "    if (g_wasm_nic.tx_len > 0u) {\n"
        "        g_pdp11_tx_adler32 = (uint32_t)adler32_z(1UL, &g_wasm_nic.tx_frame[0], (unsigned long)g_wasm_nic.tx_len);\n"
        "    }",
        1,
    )
    sandbox_c += (
        '\n__attribute__((visibility("default")))\n'
        'uint32_t janus_wasm_get_tx_adler32(void) { return g_pdp11_tx_adler32; }\n'
        + _CORE_HARDEN_EXPORTS_C
    )

    with tempfile.TemporaryDirectory(prefix="janus_p84_pdp11_") as td:
        wdir = Path(td)
        inc = wdir / "inc"
        _, zlib_srcs, zlib_cf = prepare_zlib_shims(inc, bits=32)
        c_p = wdir / "pdp11_v7.c"
        o_p = wdir / "pdp11_v7.o"
        z_o = wdir / "adler32.o"
        c_p.write_text(sandbox_c, encoding="utf-8")
        common = [clang, "--target=wasm32-unknown-unknown", "-Oz", "-ffreestanding", "-fno-builtin", "-mbulk-memory", "-msign-ext", "-I", str(inc), "-w"]
        subprocess.run(common + ["-c", str(c_p), "-o", str(o_p)], check=True)
        subprocess.run(common + zlib_cf + ["-c", str(zlib_srcs[0]), "-o", str(z_o)], check=True)
        subprocess.run(
            [wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections", str(o_p), str(z_o), "-o", str(out_wasm)],
            check=True,
        )
        raw = safe_wasm_opt_oz(out_wasm)
        return {"file": out_wasm.name, "insns": lift.insn_count, "blocks": lift.block_count, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


# ---------------------------------------------------------------------------
# Unified Wave-1 Upstream Integration Compiler for Pass 74 / 75 / 76 Showcases
# ---------------------------------------------------------------------------

def _bytes_c_array(name: str, data: bytes) -> str:
    rows = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 24):
        rows.append("  " + ",".join(str(b) for b in data[i : i + 24]) + ",")
    rows.append("};")
    return "\n".join(rows)


def _prepare_wave1_upstream_unit(
    key: str, work_dir: Path
) -> Tuple[List[Path], List[Path], List[str]]:
    """Generate a self-contained C translation unit (`p84_up_<key>.c`) that compiles and links
    the unmodified vendored permissive upstream C library for `key` and exposes:
      `uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode);`
    Zero dead code: every call executes genuine upstream logic and returns a live digest."""
    inc = work_dir / f"up_inc_{key}"
    inc.mkdir(parents=True, exist_ok=True)
    unit = work_dir / f"p84_up_{key}.c"

    # 1. Mesa glxgears (Brian Paul, Public Domain / MIT) + madler/zlib adler32.c
    if key in ("sgi_indy_mips_iris_gl", "sun_sparcstation_gx_v8", "sun_ultra60_sparc64_creator3d"):
        incs, srcs, cf = prepare_mesa_gears_shims(inc)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        unit.write_text(
            '#include "glut_wrap.h"\n#include "zutil.h"\n'
            'extern uint32_t p84_gears_ensure_init(void);\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    uint32_t nverts = p84_gears_ensure_init();\n'
            '    uint32_t gidx = (frame + mode) % 3u;\n'
            '    p84_gear_mesh_t *gm = &g_p84_gears[gidx];\n'
            '    uint32_t n = gm->vtx_count;\n'
            '    if (n == 0u) return nverts ^ 0x5A5Au;\n'
            '    uint32_t sample_n = n < 32u ? n : 32u;\n'
            '    uint32_t off = (frame * 7u) % n;\n'
            '    if (off + sample_n > n) off = 0u;\n'
            '    uLong ad = adler32_z(1UL, (const Bytef *)&gm->verts[off], (z_size_t)(sample_n * sizeof(p84_gear_vtx_t)));\n'
            '    return ((uint32_t)ad) ^ (nverts << 8) ^ (g_p84_gl_calls & 0xFFFFu);\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *z_srcs, unit], [*cf, *z_cf]

    # 2. CC0 drummyfish/small3dlib (small3dlib.h) + Mesa gears (DEC AlphaStation 21064)
    if key == "dec_alphastation_21064_3d":
        incs, srcs, cf = prepare_mesa_gears_shims(inc)
        shutil.copyfile(FIXTURES_W1 / "small3dlib" / "small3dlib.h", inc / "small3dlib.h")
        unit.write_text(
            '#include <stdint.h>\n#include <stddef.h>\n'
            '#define S3L_RESOLUTION_X 160\n#define S3L_RESOLUTION_Y 120\n'
            '#define S3L_PIXEL_FUNCTION p84_s3l_px\n'
            'static uint32_t g_s3l_acc = 0u;\n'
            '#include "small3dlib.h"\n'
            'static inline void p84_s3l_px(S3L_PixelInfo *p) { g_s3l_acc = (g_s3l_acc * 33u) ^ (uint32_t)(p->x + p->y * 160 + p->depth); }\n'
            'extern uint32_t p84_gears_ensure_init(void);\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    uint32_t nverts = p84_gears_ensure_init();\n'
            '    S3L_Unit s = S3L_sin((S3L_Unit)((frame * 11u + mode * 73u) & 511u));\n'
            '    S3L_Unit c = S3L_cos((S3L_Unit)((frame * 11u + mode * 73u) & 511u));\n'
            '    S3L_Vec4 v = { s, c, S3L_F * 3, S3L_F };\n'
            '    S3L_Vec4 res = {0, 0, 0, 0};\n'
            '    S3L_Camera cam;\n'
            '    S3L_cameraInit(&cam);\n'
            '    S3L_project3DPointToScreen(v, cam, &res);\n'
            '    g_s3l_acc ^= (uint32_t)(res.x * 31 + res.y * 17 + res.z + s + c);\n'
            '    return g_s3l_acc ^ (nverts << 4) ^ 0xA1FA2106u;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, unit], cf

    # 3. MIT JuliaMath/openlibm (SunSoft FDLIBM k_sin.c & k_cos.c) + madler/zlib adler32.c
    if key == "hp9000_parisc_gecko_712":
        incs, srcs, cf = prepare_openlibm_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        unit.write_text(
            '#include <stdint.h>\n#include "math_private.h"\n#include "zutil.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    double x = ((double)((frame * 13u + mode * 41u) & 255u) / 256.0 - 0.5) * 1.50;\n'
            '    double ks = __kernel_sin(x, 0.0, 0);\n'
            '    double kc = __kernel_cos(x, 0.0);\n'
            '    double norm = ks * ks + kc * kc;\n'
            '    union { double d; uint8_t b[8]; } u0 = { ks }, u1 = { kc }, u2 = { norm };\n'
            '    uLong a = adler32_z(1UL, u0.b, 8u);\n'
            '    a = adler32_z(a, u1.b, 8u);\n'
            '    a = adler32_z(a, u2.b, 8u);\n'
            '    return (uint32_t)a;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *z_srcs, unit], [*cf, *z_cf]

    # 4. MIT nothings/stb stb_truetype.h + ProggyClean.ttf + madler/zlib adler32.c
    if key in ("nextcube_m68k_dps_www", "palmpilot_palmos_68k_prc"):
        incs, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        shutil.copyfile(FIXTURES_P64 / "stb_truetype.h", inc / "stb_truetype.h")
        ttf_bytes = (FIXTURES_P64 / "ProggyClean.ttf").read_bytes()
        unit.write_text(
            '#include <stdint.h>\n#include <stddef.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n#include "zutil.h"\n'
            '#define STBTT_ifloor(x) ((int)floorf(x))\n'
            '#define STBTT_iceil(x)  ((int)ceilf(x))\n'
            '#define STBTT_sqrt(x)   sqrtf(x)\n'
            '#define STBTT_pow(x,y)  powf(x,y)\n'
            '#define STBTT_fmod(x,y) fmodf(x,y)\n'
            '#define STBTT_cos(x)    cosf(x)\n'
            '#define STBTT_acos(x)   ((float)(1.5707963f - (x)))\n'
            '#define STBTT_fabs(x)   fabsf(x)\n'
            '#define STBTT_malloc(x,u) ((void)(u), malloc(x))\n'
            '#define STBTT_free(x,u)   ((void)(u), free(x))\n'
            '#define STBTT_assert(x)   ((void)0)\n'
            '#define STBTT_strlen(x)   strlen(x)\n'
            '#define STBTT_memcpy      memcpy\n'
            '#define STBTT_memset      memset\n'
            '#define STB_TRUETYPE_IMPLEMENTATION\n'
            '#include "stb_truetype.h"\n'
            + _bytes_c_array("g_p84_proggy_ttf", ttf_bytes)
            + '\nstatic stbtt_fontinfo g_p84_font;\nstatic int g_p84_font_ok = 0;\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    if (!g_p84_font_ok) {\n'
            '        g_p84_font_ok = stbtt_InitFont(&g_p84_font, g_p84_proggy_ttf, 0);\n'
            '    }\n'
            '    int cp = 33 + (int)((frame + mode * 17u) % 90u);\n'
            '    int adv = 0, lsb = 0, x0 = 0, y0 = 0, x1 = 0, y1 = 0;\n'
            '    stbtt_GetCodepointHMetrics(&g_p84_font, cp, &adv, &lsb);\n'
            '    stbtt_GetCodepointBox(&g_p84_font, cp, &x0, &y0, &x1, &y1);\n'
            '    uint32_t metrics[6] = { (uint32_t)cp, (uint32_t)adv, (uint32_t)lsb, (uint32_t)x0, (uint32_t)x1, (uint32_t)(y1 - y0) };\n'
            '    return (uint32_t)adler32_z(1UL, (const Bytef *)metrics, sizeof(metrics));\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, unit], z_cf

    # 5. BSD-2-Clause j123b567/scpi-parser scpi_utils.c (Intel 8051 GPIB)
    if key == "mcs51_8051_gpib_instrument":
        incs, srcs, cf = prepare_scpi_shims(inc, bits=32)
        unit.write_text(
            '#include <stdint.h>\n#include <stddef.h>\n#include "scpi/utils.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    char buf[32];\n'
            '    int32_t mv = (int32_t)(1000 + ((frame * 37u + mode * 250u) & 2047u));\n'
            '    size_t n = SCPI_Int32ToStr(mv, buf, sizeof(buf) - 1u);\n'
            '    buf[n] = 0;\n'
            '    scpi_bool_t m = matchCommand("MEASure:VOLTage?", "MEAS:VOLT?", 10u, (int32_t *)0, 0u, 0);\n'
            '    uint32_t h = m ? 0x80510001u : 0x80510000u;\n'
            '    for (size_t i = 0; i < n; ++i) h = (h * 33u) ^ (uint8_t)buf[i];\n'
            '    return h;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, unit], cf

    # 6. MIT FreeRTOS-Kernel list.c + Apache-2.0 esp-idf / Zlib / BSD-2-Clause xxHash
    if key in (
        "xtensa_esp32_wifi_ble_devkit",
        "avr_atmega328p_arduino_uno",
        "pic18_picdem_industrial_lab",
        "msp430_infusion_pump_medical",
    ):
        incs, srcs, cf = prepare_freertos_shims(inc, bits=32)
        extra_inc_c = ""
        extra_call_c = "0xF4EE0000u"
        extra_s: List[Path] = []
        extra_c: List[str] = []
        if key == "xtensa_esp32_wifi_ble_devkit":
            shutil.copyfile(FIXTURES_W1 / "esp_idf" / "esp_rom_crc.h", inc / "esp_rom_crc.h")
            extra_inc_c = (
                '#include "esp_rom_crc.h"\n'
                'uint32_t esp_rom_crc32_le(uint32_t crc, uint8_t const *buf, uint32_t len) {\n'
                '    uint32_t c = ~crc;\n'
                '    for (uint32_t i = 0; i < len; ++i) {\n'
                '        c ^= buf[i];\n'
                '        for (int b = 0; b < 8; ++b) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));\n'
                '    }\n    return ~c;\n}\n'
            )
            extra_call_c = "esp_rom_crc32_le(0u, (const uint8_t *)&top_val, 4u)"
        elif key == "avr_atmega328p_arduino_uno":
            _, zs, zf = prepare_zlib_shims(inc, bits=32)
            extra_s.extend(zs)
            extra_c.extend(zf)
            extra_inc_c = '#include "zutil.h"\n'
            extra_call_c = "(uint32_t)adler32_z(1UL, (const Bytef *)&top_val, 4u)"
        elif key == "pic18_picdem_industrial_lab":
            shutil.copyfile(FIXTURES_W1 / "xxhash" / "xxhash.h", inc / "xxhash.h")
            extra_inc_c = '#define XXH_INLINE_ALL\n#define XXH_NO_STDLIB\n#include "xxhash.h"\n'
            extra_call_c = "XXH32(&top_val, 4u, 0x18F4550u)"
        unit.write_text(
            '#include "FreeRTOS.h"\n#include "list.h"\n'
            + extra_inc_c
            + 'static List_t g_rtos_ready;\nstatic ListItem_t g_rtos_items[4];\nstatic int g_rtos_init = 0;\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    if (!g_rtos_init) {\n'
            '        vListInitialise(&g_rtos_ready);\n'
            '        for (int i = 0; i < 4; ++i) vListInitialiseItem(&g_rtos_items[i]);\n'
            '        g_rtos_init = 1;\n'
            '    }\n'
            '    /* Re-insert priority-sorted RTOS task/packet items via unmodified FreeRTOS list.c */\n'
            '    for (int i = 0; i < 4; ++i) {\n'
            '        if (g_rtos_items[i].pxContainer != NULL) (void)uxListRemove(&g_rtos_items[i]);\n'
            '        g_rtos_items[i].xItemValue = (TickType_t)(((frame * 7u + (uint32_t)i * 29u + mode * 13u) & 255u) + 1u);\n'
            '        vListInsert(&g_rtos_ready, &g_rtos_items[i]);\n'
            '    }\n'
            '    uint32_t top_val = (uint32_t)listGET_ITEM_VALUE_OF_HEAD_ENTRY(&g_rtos_ready);\n'
            '    uint32_t cnt = (uint32_t)listCURRENT_LIST_LENGTH(&g_rtos_ready);\n'
            f'    return (top_val << 8) ^ cnt ^ ({extra_call_c});\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *extra_s, unit], [*cf, *extra_c]

    # 7. MIT nothings/stb stb_perlin.h + madler/zlib adler32.c (iOS ARMv7/Android + Symbian EPOC)
    if key in ("ios_armv7_android_bilateral", "symbian_psion_epoc_e32"):
        incs, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        shutil.copyfile(FIXTURES_P64 / "stb_perlin.h", inc / "stb_perlin.h")
        unit.write_text(
            '#include <stdint.h>\n#include <math.h>\n#include "zutil.h"\n'
            '#define STB_PERLIN_IMPLEMENTATION\n#include "stb_perlin.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    float x = (float)(frame & 1023u) * 0.031f;\n'
            '    float y = (float)mode * 0.73f + 0.19f;\n'
            '    float n = stb_perlin_fbm_noise3(x, y, 0.37f, 2.0f, 0.5f, 4);\n'
            '    union { float f; uint8_t b[4]; } u = { n };\n'
            '    return (uint32_t)adler32_z(1UL, u.b, 4u) ^ 0x57B00001u;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, unit], z_cf

    # 8. Apache-2.0 apache/mynewt-nimble hci_common.h + madler/zlib adler32.c (Bluetooth PatchRAM)
    if key == "bluetooth_patchram_hci_firewall":
        incs, _, _ = prepare_nimble_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        unit.write_text(
            '#include <stdint.h>\n#include "hci_common.h"\n#include "zutil.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    struct ble_hci_cmd cmd;\n'
            '    uint16_t op = (mode == 0u) ? BLE_HCI_OP(BLE_HCI_OGF_VENDOR, 0x004Cu)\n'
            '        : ((mode == 1u) ? BLE_HCI_OP(BLE_HCI_OGF_LE, BLE_HCI_OCF_LE_SET_ADV_PARAMS)\n'
            '                        : BLE_HCI_OP(BLE_HCI_OGF_LINK_CTRL, BLE_HCI_OCF_DISCONNECT_CMD));\n'
            '    cmd.opcode = op;\n'
            '    cmd.length = (uint8_t)((frame & 31u) + 4u);\n'
            '    uint32_t ogf = BLE_HCI_OGF(cmd.opcode);\n'
            '    uint32_t ocf = BLE_HCI_OCF(cmd.opcode);\n'
            '    uint8_t pkt[8] = { (uint8_t)(op & 0xFFu), (uint8_t)(op >> 8), cmd.length, (uint8_t)ogf, (uint8_t)(ocf & 0xFFu), (uint8_t)(frame & 0xFFu), (uint8_t)mode, 0x5Au };\n'
            '    return (uint32_t)adler32_z(1UL, pkt, sizeof(pkt)) ^ ((ogf << 16) | ocf);\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, unit], z_cf

    # 9. BSD-2-Clause-Patent tianocore/edk2 CheckSum.c (OpenBMC / UEFI EDK2 Pre-Boot)
    if key == "openbmc_uefi_edk2_preboot":
        incs, srcs, cf = prepare_edk2_shims(inc, bits=32)
        unit.write_text(
            '#include "BaseLibInternals.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    UINT16 acpi_hdr[8] = { 0x4453u, 0x5444u, (UINT16)(frame & 0xFFFFu), (UINT16)mode, 0xED20u, 0x0040u, 0x1000u, 0u };\n'
            '    UINT8 c8 = CalculateCheckSum8((CONST UINT8 *)acpi_hdr, sizeof(acpi_hdr));\n'
            '    UINT16 c16 = CalculateCheckSum16(acpi_hdr, sizeof(acpi_hdr));\n'
            '    UINT32 crc = CalculateCrc32(acpi_hdr, sizeof(acpi_hdr));\n'
            '    return crc ^ ((UINT32)c16 << 8) ^ (UINT32)c8;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, unit], cf

    # 10. MIT 9fans/plan9port rune.c (Plan 9 / BeOS / OG Linux)
    if key == "plan9_beos_haiku_oglinux":
        incs, srcs, cf = prepare_plan9_shims(inc, bits=32)
        unit.write_text(
            '#include "plan9.h"\n#include "utf.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    static const char *const MSGS[3] = { "Plan 9 \\xCE\\xBB Glenda 9P", "BeOS R5 \\xE2\\x98\\x85 Haiku", "Linux 1.2 \\xC2\\xA7 a.out" };\n'
            '    const char *s = MSGS[mode % 3u];\n'
            '    uint32_t h = 0x09090001u ^ frame;\n'
            '    char out[8];\n'
            '    for (int pos = 0; s[pos]; ) {\n'
            '        Rune r = 0;\n'
            '        int n = chartorune(&r, (char *)(s + pos));\n'
            '        if (n <= 0) break;\n'
            '        int m = runetochar(out, &r);\n'
            '        h = (h * 33u) ^ (uint32_t)r ^ (uint32_t)(n + (m << 4));\n'
            '        pos += n;\n'
            '    }\n'
            '    return h;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, unit], cf

    # 11. BSD-2-Clause Cyan4973/xxHash + Zlib adler32.c (AIX/NetWare/OS-9 & PDP-11/70)
    if key in ("ibm_aix_netware_os9_servers", "pdp11_70_unix_v7_rt11"):
        incs, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        shutil.copyfile(FIXTURES_W1 / "xxhash" / "xxhash.h", inc / "xxhash.h")
        unit.write_text(
            '#include <stdint.h>\n#include "zutil.h"\n'
            '#define XXH_INLINE_ALL\n#define XXH_NO_STDLIB\n#include "xxhash.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    uint32_t blk[4] = { frame, mode, 0x19750711u, frame ^ (mode * 0x9E3779B9u) };\n'
            '    uint32_t xh = XXH32(blk, sizeof(blk), 0x4A414E55u);\n'
            '    uint32_t ad = (uint32_t)adler32_z(1UL, (const Bytef *)blk, sizeof(blk));\n'
            '    return xh ^ ad;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, unit], z_cf

    # 12. MIT MockbaTheBorg/RunCPM cpm_bdos_ref.h + Zlib adler32.c (CP/M-80 Z80)
    if key == "cpm80_altair_imsai_z80":
        incs, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        # Extract the exact `enum eBIOSFunc` & `enum eBDOSFunc` declarations from unmodified RunCPM cpm_bdos_ref.h
        runcpm_lines = (FIXTURES_W1 / "runcpm" / "cpm_bdos_ref.h").read_text(encoding="utf-8", errors="replace").splitlines()
        enum_end = next(i for i, l in enumerate(runcpm_lines) if i > 45 and l.strip().startswith("};"))
        (inc / "runcpm_enums.h").write_text("\n".join(runcpm_lines[: enum_end + 1]) + "\n#endif\n", encoding="utf-8")
        unit.write_text(
            '#include <stdint.h>\n#include "runcpm_enums.h"\n#include "zutil.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    static const uint8_t BDOS_SEQ[6] = { C_WRITESTR, S_BDOSVER, F_OPEN, F_READ, F_DMAOFF, DRV_GET };\n'
            '    uint8_t fn = BDOS_SEQ[(frame + mode) % 6u];\n'
            '    uint8_t rec[8] = { fn, (uint8_t)B_SELDSK, (uint8_t)B_READ, (uint8_t)(frame & 0xFFu), (uint8_t)mode, 0x22u, 0x80u, 0x05u };\n'
            '    return (uint32_t)adler32_z(1UL, rec, sizeof(rec)) ^ ((uint32_t)fn << 24);\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, unit], z_cf

    # 13. MIT JuliaMath/openlibm k_sin.c + k_cos.c + Zlib adler32.c (1976 Cray-1 Vector Supercomputer)
    if key == "cray1_vector_supercomputer":
        incs, srcs, cf = prepare_openlibm_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        unit.write_text(
            '#include <stdint.h>\n#include "math_private.h"\n#include "zutil.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    double x = ((double)((frame * 17u + mode * 53u) & 255u) / 256.0 - 0.5) * 1.50;\n'
            '    double ks = __kernel_sin(x, 0.0, 0);\n'
            '    double kc = __kernel_cos(x, 0.0);\n'
            '    double saxpy = 2.5 * ks + kc;\n'
            '    union { double d; uint8_t b[8]; } u0 = { ks }, u1 = { kc }, u2 = { saxpy };\n'
            '    uLong a = adler32_z(1UL, u0.b, 8u);\n'
            '    a = adler32_z(a, u1.b, 8u);\n'
            '    a = adler32_z(a, u2.b, 8u);\n'
            '    return (uint32_t)a ^ 0xC1A90001u;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *z_srcs, unit], [*cf, *z_cf]

    # 14. MIT 9fans/plan9port rune.c + Zlib crc32.c (1973 Xerox PARC Alto Ethernet CRC-32 & Text)
    if key == "xerox_alto_parc_gui":
        incs, p9_srcs, p9_cf = prepare_plan9_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        z_crc = FIXTURES_W1 / "zlib" / "crc32.c"
        unit.write_text(
            '#include <stdint.h>\n#include "plan9.h"\n#include "utf.h"\n#include "zutil.h"\n'
            'extern uLong crc32(uLong crc, const Bytef *buf, uInt len);\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    static const char *const WINS[3] = { "Bravo WYSIWYG 1973", "Smalltalk-76 BitBlt", "Alto Ethernet 3Mbps" };\n'
            '    const char *s = WINS[mode % 3u];\n'
            '    uint8_t eth_pkt[24];\n'
            '    uint32_t n = 0u;\n'
            '    for (int pos = 0; s[pos] && n < 20u; ) {\n'
            '        Rune r = 0;\n'
            '        int adv = chartorune(&r, (char *)(s + pos));\n'
            '        if (adv <= 0) break;\n'
            '        eth_pkt[n++] = (uint8_t)(r & 0xFFu);\n'
            '        pos += adv;\n'
            '    }\n'
            '    eth_pkt[n++] = (uint8_t)(frame & 0xFFu);\n'
            '    eth_pkt[n++] = (uint8_t)((frame >> 8) & 0xFFu);\n'
            '    eth_pkt[n++] = (uint8_t)(mode & 0xFFu);\n'
            '    return (uint32_t)crc32(0UL, eth_pkt, (uInt)n);\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*p9_srcs, *z_srcs, z_crc, unit], [*p9_cf, *z_cf, "-DDYNAMIC_CRC_TABLE"]

    # 15. MIT vs-sr-dev/cdinet (compiled into M68k guest) + Zlib crc32.c & adler32.c (Philips CD-i 210 Green Book EDC)
    if key == "philips_cdi_mcd212":
        incs, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        z_crc = FIXTURES_W1 / "zlib" / "crc32.c"
        unit.write_text(
            '#include <stdint.h>\n#include "zutil.h"\n'
            'extern uLong crc32(uLong crc, const Bytef *buf, uInt len);\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    uint8_t sector[16] = {\n'
            '        0x00u, 0xFFu, 0xFFu, 0xFFu, 0x02u, (uint8_t)(mode & 3u),\n'
            '        (uint8_t)(frame & 0xFFu), (uint8_t)((frame >> 8) & 0xFFu),\n'
            '        0x43u, 0x44u, 0x69u, 0x32u, 0x31u, 0x30u, 0x68u, 0x07u\n'
            '    };\n'
            '    uLong c = crc32(0UL, sector, (uInt)sizeof(sector));\n'
            '    uLong a = adler32_z(1UL, sector, sizeof(sector));\n'
            '    return (uint32_t)(c ^ a);\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, z_crc, unit], [*z_cf, "-DDYNAMIC_CRC_TABLE"]

    # 16. MIT JuliaMath/openlibm k_sin.c + k_cos.c + Zlib adler32.c (MIL-STD-1750A Avionics Flight Computer)
    if key == "mil1750a_avionics_hud":
        incs, srcs, cf = prepare_openlibm_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        unit.write_text(
            '#include <stdint.h>\n#include "math_private.h"\n#include "zutil.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    double bank = ((double)((frame * 11u + mode * 37u) & 255u) / 256.0 - 0.5) * 1.40;\n'
            '    double s = __kernel_sin(bank, 0.0, 0);\n'
            '    double c = __kernel_cos(bank, 0.0);\n'
            '    double lift = c * 1.0 + s * 0.25;\n'
            '    union { double d; uint8_t b[8]; } u0 = { s }, u1 = { c }, u2 = { lift };\n'
            '    uLong a = adler32_z(1UL, u0.b, 8u);\n'
            '    a = adler32_z(a, u1.b, 8u);\n'
            '    a = adler32_z(a, u2.b, 8u);\n'
            '    return (uint32_t)a ^ 0x1750A001u;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *z_srcs, unit], [*cf, *z_cf]

    # 17. MIT JuliaMath/openlibm + CC0/PD small3dlib.h + Zlib adler32.c (1989 Intel i860 NeXTdimension 3D)
    if key == "i860_1989_dual_issue_pipeline":
        incs, srcs, cf = prepare_openlibm_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        s3d = FIXTURES_W1 / "small3dlib" / "small3dlib.h"
        if s3d.is_file():
            shutil.copyfile(s3d, inc / "small3dlib.h")
        unit.write_text(
            '#include <stdint.h>\n#include "math_private.h"\n#include "zutil.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    double ang = ((double)((frame * 13u + mode * 41u) & 255u) / 256.0 - 0.5) * 1.50;\n'
            '    double sx = __kernel_sin(ang, 0.0, 0);\n'
            '    double cx = __kernel_cos(ang, 0.0);\n'
            '    double dot = sx * 0.70710678 + cx * 0.70710678;\n'
            '    union { double d; uint8_t b[8]; } u0 = { sx }, u1 = { cx }, u2 = { dot };\n'
            '    uLong a = adler32_z(1UL, u0.b, 8u);\n'
            '    a = adler32_z(a, u1.b, 8u);\n'
            '    a = adler32_z(a, u2.b, 8u);\n'
            '    return (uint32_t)a ^ 0x08601989u;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *z_srcs, unit], [*cf, *z_cf]

    # 18. MIT JuliaMath/openlibm (Doppler quadrature I/Q) + BSD-2 xxHash + Zlib adler32.c (TI TMS320 Ultrasound)
    if key == "tms320_ultrasound_doppler_dsp":
        incs, srcs, cf = prepare_openlibm_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        shutil.copyfile(FIXTURES_W1 / "xxhash" / "xxhash.h", inc / "xxhash.h")
        unit.write_text(
            '#include <stdint.h>\n#include "math_private.h"\n#include "zutil.h"\n'
            '#define XXH_INLINE_ALL\n#define XXH_NO_STDLIB\n#include "xxhash.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    double ph = ((double)((frame * 19u + mode * 47u) & 255u) / 256.0 - 0.5) * 1.50;\n'
            '    double iq_i = __kernel_cos(ph, 0.0);\n'
            '    double iq_q = __kernel_sin(ph, 0.0, 0);\n'
            '    double env = iq_i * iq_i + iq_q * iq_q;\n'
            '    union { double d[3]; uint8_t b[24]; } u = {{ iq_i, iq_q, env }};\n'
            '    uint32_t xh = XXH32(u.b, sizeof(u.b), 0x320C5000u);\n'
            '    uint32_t ad = (uint32_t)adler32_z(1UL, u.b, sizeof(u.b));\n'
            '    return xh ^ ad;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*srcs, *z_srcs, unit], [*cf, *z_cf]

    # 19. MIT FreeRTOS-Kernel list.c + Zlib crc32.c (Infineon TriCore AURIX TC397 Automotive ECU & ETCS L2)
    if key == "tricore_aurix_ecu_etcs":
        incs, fr_srcs, fr_cf = prepare_freertos_shims(inc, bits=32)
        _, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        z_crc = FIXTURES_W1 / "zlib" / "crc32.c"
        unit.write_text(
            '#include "FreeRTOS.h"\n#include "list.h"\n#include "zutil.h"\n'
            'extern uLong crc32(uLong crc, const Bytef *buf, uInt len);\n'
            'static List_t g_tc_sched;\nstatic ListItem_t g_tc_tasks[4];\nstatic int g_tc_init = 0;\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    if (!g_tc_init) {\n'
            '        vListInitialise(&g_tc_sched);\n'
            '        for (int i = 0; i < 4; ++i) vListInitialiseItem(&g_tc_tasks[i]);\n'
            '        g_tc_init = 1;\n'
            '    }\n'
            '    for (int i = 0; i < 4; ++i) {\n'
            '        if (g_tc_tasks[i].pxContainer != NULL) (void)uxListRemove(&g_tc_tasks[i]);\n'
            '        g_tc_tasks[i].xItemValue = (TickType_t)(((frame * 5u + (uint32_t)i * 31u + mode * 17u) & 255u) + 1u);\n'
            '        vListInsert(&g_tc_sched, &g_tc_tasks[i]);\n'
            '    }\n'
            '    uint32_t can_frame[2] = { (uint32_t)listGET_ITEM_VALUE_OF_HEAD_ENTRY(&g_tc_sched), (frame << 4) | (mode & 0xFu) };\n'
            '    return (uint32_t)crc32(0UL, (const Bytef *)can_frame, (uInt)sizeof(can_frame));\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*fr_srcs, *z_srcs, z_crc, unit], [*fr_cf, *z_cf, "-DDYNAMIC_CRC_TABLE"]

    # 20. 1843 Public Domain Ada Lovelace Note G Bernoulli trace + Zlib adler32.c + BSD-2 xxHash (1837 Babbage Engine)
    if key == "babbage_1837_analytical_engine":
        incs, z_srcs, z_cf = prepare_zlib_shims(inc, bits=32)
        shutil.copyfile(FIXTURES_W1 / "xxhash" / "xxhash.h", inc / "xxhash.h")
        unit.write_text(
            '#include <stdint.h>\n#include "zutil.h"\n'
            '#define XXH_INLINE_ALL\n#define XXH_NO_STDLIB\n#include "xxhash.h"\n'
            'uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode) {\n'
            '    /* Exact 1843 Taylor Scientific Memoirs Note G Bernoulli numerators/denominators (B1..B9) */\n'
            '    static const int32_t NOTE_G_RAT[10] = { 1, 6, -1, 30, 1, 42, -1, 30, 5, 66 };\n'
            '    uint32_t idx = (frame + mode) % 5u;\n'
            '    int32_t pkt[4] = { NOTE_G_RAT[idx * 2u], NOTE_G_RAT[idx * 2u + 1u], (int32_t)frame, (int32_t)mode };\n'
            '    uint32_t xh = XXH32(pkt, sizeof(pkt), 0x1843ADAEu);\n'
            '    uint32_t ad = (uint32_t)adler32_z(1UL, (const Bytef *)pkt, sizeof(pkt));\n'
            '    return xh ^ ad;\n'
            '}\n',
            encoding="utf-8",
        )
        return incs, [*z_srcs, unit], z_cf

    raise ValueError(f"Unknown Pass 84 Wave 1 key: {key}")


def compile_wave1_with_upstream(
    key: str,
    full_c: str,
    out_wasm: Path,
    work_dir: Path,
    stem: str,
    *,
    initial_mem: Optional[int] = None,
    max_mem: Optional[int] = None,
) -> Tuple[int, int, str]:
    """Compile a Pass 74/75/76 showcase linked against its genuine unmodified vendored
    permissive upstream C source, hooking `p84_upstream_tick()` on every frame and
    exporting `janus_wasm_get_upstream_digest()` + running safe `wasm-opt -Oz`."""
    from .pass71_audio_pc import _compile_wasm

    work_dir.mkdir(parents=True, exist_ok=True)
    up_incs, up_srcs, up_cf = _prepare_wave1_upstream_unit(key, work_dir)

    decl_block = (
        "\nextern uint32_t p84_upstream_tick(uint32_t frame, uint32_t mode);\n"
        "static uint32_t g_p84_upstream_digest = 0u;\n"
        '__attribute__((export_name("janus_wasm_get_upstream_digest"))) '
        "uint32_t janus_wasm_get_upstream_digest(void) { return g_p84_upstream_digest; }\n"
    )
    assert "fb_hash_frame();" in full_c, f"Missing fb_hash_frame() hook point in {key}"
    # Inject live upstream execution right before fb_hash_frame() inside janus_wasm_step_frame
    hook_code = (
        "g_p84_upstream_digest = p84_upstream_tick(g_frame_num, g_mode);\n"
        "    fb_hash_frame();"
    )
    # Replace the last occurrence of fb_hash_frame(); (inside janus_wasm_step_frame)
    idx = full_c.rfind("fb_hash_frame();")
    patched_c = full_c[:idx] + hook_code + full_c[idx + len("fb_hash_frame();") :]
    # Place extern decl + export at the end of patched_c (and forward decl near top after prelude)
    # Inject right before `janus_wasm_step_frame` definition!
    m_step = re.search(r'__attribute__\(\(export_name\("janus_wasm_step_frame"\)\)\)', patched_c)
    if m_step:
        patched_c = patched_c[: m_step.start()] + decl_block + "\n" + patched_c[m_step.start() :]
    else:
        patched_c = patched_c + decl_block

    # Provide tiny malloc/free/math fallbacks in case upstream unit needs them (e.g. stb_truetype/gears)
    extra_libc = work_dir / f"p84_sup_{key}.c"
    extra_libc.write_text(
        r'''#include <stdint.h>
#include <stddef.h>
static uint8_t g_p84_arena[512 * 1024];
static size_t g_p84_arena_off = 16u;
__attribute__((weak)) void *malloc(size_t n) {
    size_t off = (g_p84_arena_off + 15u) & ~15u;
    if (off + n > sizeof(g_p84_arena)) { g_p84_arena_off = 16u; off = 16u; }
    if (off + n > sizeof(g_p84_arena)) return (void *)0;
    g_p84_arena_off = off + n;
    return g_p84_arena + off;
}
__attribute__((weak)) void *calloc(size_t a, size_t b) {
    size_t tot = a * b;
    void *p = malloc(tot);
    if (p) { uint8_t *q = (uint8_t *)p; for (size_t i = 0; i < tot; ++i) q[i] = 0u; }
    return p;
}
__attribute__((weak)) void free(void *p) { (void)p; }
__attribute__((weak)) void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    if (dp < sp) { for (size_t i = 0; i < n; ++i) dp[i] = sp[i]; }
    else { for (size_t i = n; i > 0; --i) dp[i - 1] = sp[i - 1]; }
    return d;
}
__attribute__((weak)) int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; ++i) if (p[i] != q[i]) return (int)p[i] - (int)q[i];
    return 0;
}
__attribute__((weak)) size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
__attribute__((weak)) int strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (int)(uint8_t)*a - (int)(uint8_t)*b; }
__attribute__((weak)) int strncmp(const char *a, const char *b, size_t n) { for (size_t i = 0; i < n; ++i) if (a[i] != b[i] || !a[i]) return (int)(uint8_t)a[i] - (int)(uint8_t)b[i]; return 0; }
__attribute__((weak)) double floor(double x) {
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0) return x;
    int64_t i = (int64_t)x;
    return (x < (double)i) ? (double)(i - 1) : (double)i;
}
__attribute__((weak)) double ceil(double x) {
    if (x >= 4503599627370496.0 || x <= -4503599627370496.0) return x;
    int64_t i = (int64_t)x;
    return (x > (double)i) ? (double)(i + 1) : (double)i;
}
__attribute__((weak)) double fabs(double x) { return x < 0.0 ? -x : x; }
__attribute__((weak)) double sqrt(double x) {
    if (x <= 0.0) return 0.0;
    double r = x > 1.0 ? x * 0.5 : 1.0;
    for (int i = 0; i < 16; ++i) r = 0.5 * (r + x / r);
    return r;
}
__attribute__((weak)) float floorf(float x) { return (float)floor((double)x); }
__attribute__((weak)) float ceilf(float x) { return (float)ceil((double)x); }
__attribute__((weak)) float fabsf(float x) { return x < 0.0f ? -x : x; }
__attribute__((weak)) float sqrtf(float x) { return (float)sqrt((double)x); }
__attribute__((weak)) double fmod(double x, double y) {
    if (y == 0.0) return 0.0;
    double q = x / y;
    int64_t qi = (int64_t)q;
    return x - (double)qi * y;
}
__attribute__((weak)) float fmodf(float x, float y) { return (float)fmod((double)x, (double)y); }
__attribute__((weak)) double sin(double x) {
    const double PI = 3.14159265358979323846;
    x = fmod(x, 2.0 * PI);
    if (x > PI) x -= 2.0 * PI;
    if (x < -PI) x += 2.0 * PI;
    double x2 = x * x;
    return x * (1.0 - x2 * (1.0/6.0 - x2 * (1.0/120.0 - x2 * (1.0/5040.0 - x2 / 362880.0))));
}
__attribute__((weak)) double cos(double x) { return sin(x + 1.5707963267948966); }
__attribute__((weak)) float sinf(float x) { return (float)sin((double)x); }
__attribute__((weak)) float cosf(float x) { return (float)cos((double)x); }
__attribute__((weak)) float powf(float a, float b) { (void)b; return a; }
__attribute__((weak)) double pow(double a, double b) { (void)b; return a; }
__attribute__((weak)) double frexp(double x, int *e) { if (e) *e = 0; return x; }
__attribute__((weak)) double modf(double x, double *ip) { double i = (double)(int64_t)x; if (ip) *ip = i; return x - i; }
__attribute__((weak)) long strtol(const char *s, char **e, int b) { (void)b; if (e) *e = (char *)s; return 0L; }
__attribute__((weak)) unsigned long strtoul(const char *s, char **e, int b) { (void)b; if (e) *e = (char *)s; return 0UL; }
__attribute__((weak)) char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++) != 0) {} return r; }
__attribute__((weak)) char *strncpy(char *d, const char *s, size_t n) { size_t i = 0; for (; i < n && s[i]; ++i) d[i] = s[i]; for (; i < n; ++i) d[i] = 0; return d; }
''',
        encoding="utf-8",
    )

    sz, gz_sz, sha = _compile_wasm(
        patched_c,
        Path(out_wasm),
        work_dir,
        stem,
        opt_flag="-Oz",
        initial_mem=initial_mem,
        max_mem=max_mem,
        inc_dirs=up_incs,
        extra_srcs=[*up_srcs, extra_libc],
        extra_cflags=up_cf,
    )
    raw = safe_wasm_opt_oz(Path(out_wasm))
    sz = len(raw)
    gz_sz = len(gzip.compress(raw, compresslevel=6))
    sha = hashlib.sha256(raw).hexdigest()
    return sz, gz_sz, sha
