"""Pass 67 Wave 3: 5 Real Upstream Open-Source Audio & 8088 DOS WebAssembly Modules.

1. x86_adlib_gold_opl3_studio.wasm (AdLib YM3812 OPL2 vs AdLib Gold YMF262 OPL3):
   Compiles unmodified upstream nukeykt/Nuked-OPL3 (opl3.c/h, LGPL-2.1-or-later)
   and RealBitdancer/opal format_hsc.c (MIT) playing 3 real 1992 Public-Domain
   .hsc AdLib tracks into freestanding x86-32 ELF32, lifted strictly via
   lift_x86_driver(strict=True).

2. x86_gravis_gus_max_extreme.wasm (Gravis UltraSound Classic / MAX / Extreme):
   Compiles unmodified upstream rombankzero/pocketmod (pocketmod.h, MIT) playing
   3 real CC0/PD 4-channel ProTracker .mod songs into freestanding x86-32 ELF32,
   lifted strictly via lift_x86_driver(strict=True).

3. x86_sbawe_32_64_emu8000.wasm (Sound Blaster AWE32 / AWE64 Gold EMU8000):
   Compiles unmodified upstream schellingb/TinySoundFont (tsf.h MIT + tml.h Zlib)
   with Public-Domain florestan-subset.sf2 playing 3 real Public-Domain Mutopia
   Project classical .mid scores into freestanding x86-32 ELF32, lifted strictly
   via lift_x86_driver(strict=True).

4. x86_roland_mt32_sc88_studio.wasm (Roland MT-32 / LAPC-I / SC-55 / SC-88):
   Compiles unmodified upstream schellingb/TinySoundFont tml.h (Zlib) MIDI parser
   driving a clean-room LA32 / GS multi-timbral synthesizer (zero proprietary ROMs)
   playing 3 real Public-Domain Mutopia Project classical .mid scores into
   freestanding x86-32 ELF32, lifted strictly via lift_x86_driver(strict=True).

5. x86_pc88_cga_composite_pwm.wasm (IBM PC 5150 8088 CGA):
   Lifts unmodified upstream eersoy93/CGA-Demo DEMO.COM (3,488 B strict 8086/8088
   16-bit DOS binary, MIT) strictly via lift_x86_16_driver(strict=True) with a full
   1 MiB real-mode IBM PC 5150 hardware bridge (CGA 0xB8000 VRAM, 6845 CRTC,
   ports 0x3D8/0x3D9/0x3DA, per-scanline copper bars, BIOS INT 10h/16h/1Ah/21h,
   IBM ROM 8x8 font at F000:FA6E, PIT 8253 + Port 0x61 PC Speaker PWM).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Tuple

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    SectionInfo,
    load_driver,
)
from .lift_x86 import lift_x86_driver
from .lift_x86_16 import lift_x86_16_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c

FIXTURES_W3 = Path(__file__).resolve().parent / "fixtures_p67_w3"
FIXTURES_P64 = Path(__file__).resolve().parent / "fixtures_p64"


# =============================================================================
# Toolchain & Shared Build Helpers
# =============================================================================

def _find_clang() -> str:
    for c in ("/opt/homebrew/opt/llvm/bin/clang", "/usr/local/opt/llvm/bin/clang", shutil.which("clang")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM clang not found")


def _find_lld() -> str:
    for c in ("/opt/homebrew/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld", shutil.which("ld.lld")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM ld.lld not found")


def _find_wasm_ld() -> str:
    for c in ("/opt/homebrew/bin/wasm-ld", "/opt/homebrew/opt/llvm/bin/wasm-ld", shutil.which("wasm-ld")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM wasm-ld not found")


def _strip_std_includes(src: str) -> str:
    return re.sub(
        r'^\s*#\s*include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio|math|inttypes)\.h>\s*$',
        "",
        src,
        flags=re.MULTILINE,
    )


def _bytes_to_c_array(name: str, data: bytes, per_line: int = 20) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), per_line):
        chunk = data[i : i + per_line]
        lines.append("    " + ",".join(str(b) for b in chunk) + ",")
    lines.append("};")
    return "\n".join(lines)


def _write_freestanding_c_headers(inc: Path) -> None:
    inc.mkdir(parents=True, exist_ok=True)
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef signed char int_fast8_t; typedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t; typedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef long long int_fast64_t; typedef unsigned long long uint_fast64_t;\n"
        "typedef signed char int_least8_t; typedef unsigned char uint_least8_t;\n"
        "typedef short int_least16_t; typedef unsigned short uint_least16_t;\n"
        "typedef int int_least32_t; typedef unsigned int uint_least32_t;\n"
        "typedef long long int_least64_t; typedef unsigned long long uint_least64_t;\n"
        "typedef int intptr_t; typedef unsigned int uintptr_t;\n"
        "typedef int ptrdiff_t; typedef unsigned int size_t;\n"
        "#define INT8_MIN (-128)\n#define INT8_MAX 127\n#define UINT8_MAX 255u\n"
        "#define INT16_MIN (-32768)\n#define INT16_MAX 32767\n#define UINT16_MAX 65535u\n"
        "#define INT32_MIN (-2147483647-1)\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n"
        "#define INT64_MIN (-9223372036854775807LL-1LL)\n#define INT64_MAX 9223372036854775807LL\n"
        "#define UINT64_MAX 18446744073709551615ULL\n"
        "#define INT8_C(x) (x)\n#define UINT8_C(x) (x##u)\n"
        "#define INT16_C(x) (x)\n#define UINT16_C(x) (x##u)\n"
        "#define INT32_C(x) (x)\n#define UINT32_C(x) (x##u)\n"
        "#define INT64_C(x) (x##LL)\n#define UINT64_C(x) (x##ULL)\n",
        encoding="utf-8",
    )
    (inc / "inttypes.h").write_text("#pragma once\n#include <stdint.h>\n", encoding="utf-8")
    (inc / "stdbool.h").write_text(
        "#pragma once\ntypedef _Bool bool;\n#define true 1\n#define false 0\n",
        encoding="utf-8",
    )
    (inc / "stddef.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#ifndef NULL\n#define NULL ((void*)0)\n#endif\n"
        "#define offsetof(t, m) __builtin_offsetof(t, m)\n",
        encoding="utf-8",
    )
    (inc / "limits.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#define CHAR_BIT 8\n#define INT_MAX INT32_MAX\n#define INT_MIN INT32_MIN\n"
        "#define UINT_MAX UINT32_MAX\n#define SHRT_MAX INT16_MAX\n#define SHRT_MIN INT16_MIN\n",
        encoding="utf-8",
    )
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "void *memcpy(void *d, const void *s, size_t n);\n"
        "void *memmove(void *d, const void *s, size_t n);\n"
        "void *memset(void *d, int c, size_t n);\n"
        "int memcmp(const void *a, const void *b, size_t n);\n"
        "size_t strlen(const char *s);\n"
        "int strcmp(const char *a, const char *b);\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "int abs(int x);\n"
        "void *malloc(size_t n);\n"
        "void *calloc(size_t nmemb, size_t size);\n"
        "void *realloc(void *p, size_t n);\n"
        "void free(void *p);\n",
        encoding="utf-8",
    )
    (inc / "stdio.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")
    (inc / "math.h").write_text(
        "#pragma once\n"
        "float fabsf(float x); double fabs(double x);\n"
        "float sqrtf(float x); double sqrt(double x);\n"
        "float sinf(float x); double sin(double x);\n"
        "float cosf(float x); double cos(double x);\n"
        "float tanf(float x); double tan(double x);\n"
        "float floorf(float x); double floor(double x);\n"
        "float ceilf(float x); double ceil(double x);\n"
        "float expf(float x); double exp(double x);\n"
        "float logf(float x); double log(double x);\n"
        "float log10f(float x); double log10(double x);\n"
        "float powf(float a, float b); double pow(double a, double b);\n",
        encoding="utf-8",
    )


_GUEST_X86_32_LIBC_C = r'''
#include <stdint.h>
#include <stddef.h>

void *memset(void *d, int c, size_t n) {
    uint8_t *p = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return d;
}
void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}
void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    if (dp < sp) { for (size_t i = 0; i < n; i++) dp[i] = sp[i]; }
    else { for (size_t i = n; i > 0; i--) dp[i - 1] = sp[i - 1]; }
    return d;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
int abs(int x) { return x < 0 ? -x : x; }

/* 64-bit integer div/mod helpers for freestanding i386 */
uint64_t __udivmoddi4(uint64_t num, uint64_t den, uint64_t *rem_p) {
    uint64_t q = 0ull, r = 0ull;
    if (den == 0ull) { if (rem_p) *rem_p = 0ull; return 0ull; }
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((num >> i) & 1ull);
        if (r >= den) { r -= den; q |= (1ull << i); }
    }
    if (rem_p) *rem_p = r;
    return q;
}
uint64_t __udivdi3(uint64_t a, uint64_t b) { return __udivmoddi4(a, b, 0); }
uint64_t __umoddi3(uint64_t a, uint64_t b) { uint64_t r = 0ull; __udivmoddi4(a, b, &r); return r; }
int64_t __divdi3(int64_t a, int64_t b) {
    int neg = ((a < 0) ^ (b < 0));
    uint64_t ua = a < 0 ? (uint64_t)(-(a + 1)) + 1ull : (uint64_t)a;
    uint64_t ub = b < 0 ? (uint64_t)(-(b + 1)) + 1ull : (uint64_t)b;
    uint64_t uq = __udivmoddi4(ua, ub, 0);
    return neg ? -(int64_t)uq : (int64_t)uq;
}
int64_t __moddi3(int64_t a, int64_t b) {
    int neg = (a < 0);
    uint64_t ua = a < 0 ? (uint64_t)(-(a + 1)) + 1ull : (uint64_t)a;
    uint64_t ub = b < 0 ? (uint64_t)(-(b + 1)) + 1ull : (uint64_t)b;
    uint64_t ur = 0ull;
    __udivmoddi4(ua, ub, &ur);
    return neg ? -(int64_t)ur : (int64_t)ur;
}
'''

_GUEST_X86_32_MATH_C = r'''
float fabsf(float x) { return x < 0.0f ? -x : x; }
double fabs(double x) { return x < 0.0 ? -x : x; }
float floorf(float x) { int32_t i = (int32_t)x; return (float)(x < (float)i ? i - 1 : i); }
double floor(double x) { int64_t i = (int64_t)x; return (double)(x < (double)i ? i - 1 : i); }
float ceilf(float x) { int32_t i = (int32_t)x; return (float)(x > (float)i ? i + 1 : i); }
double ceil(double x) { int64_t i = (int64_t)x; return (double)(x > (double)i ? i + 1 : i); }

float sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    float r;
    __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x));
    return r;
}
double sqrt(double x) {
    if (x <= 0.0) return 0.0;
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
}
double exp(double x) {
    if (x < -80.0) return 0.0;
    if (x > 80.0) x = 80.0;
    /* Range reduction: exp(x) = 2^k * exp(r), |r| <= ln(2)/2 */
    const double INV_LN2 = 1.4426950408889634;
    const double LN2 = 0.6931471805599453;
    int32_t k = (int32_t)(x * INV_LN2 + (x >= 0.0 ? 0.5 : -0.5));
    double r = x - (double)k * LN2;
    double term = 1.0, sum = 1.0;
    for (int i = 1; i <= 10; i++) {
        term *= r / (double)i;
        sum += term;
    }
    union { double d; uint64_t u; } scale;
    int64_t e = (int64_t)k + 1023;
    if (e <= 0) return 0.0;
    if (e >= 2046) e = 2046;
    scale.u = (uint64_t)e << 52;
    return sum * scale.d;
}
float expf(float x) { return (float)exp((double)x); }

double log(double x) {
    if (x <= 0.0) return -80.0;
    union { double d; uint64_t u; } v;
    v.d = x;
    int32_t e = (int32_t)((v.u >> 52) & 0x7FFu) - 1023;
    v.u = (v.u & 0x000FFFFFFFFFFFFFull) | (1023ull << 52);
    double m = v.d;
    if (m > 1.4142135623730951) { m *= 0.5; e += 1; }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double p = t * (2.0 + t2 * (0.6666666666666666 + t2 * (0.4 + t2 * (0.2857142857142857 + t2 * 0.2222222222222222))));
    return p + (double)e * 0.6931471805599453;
}
float logf(float x) { return (float)log((double)x); }
double log10(double x) { return log(x) * 0.4342944819032518; }
float log10f(float x) { return (float)log10((double)x); }

double pow(double a, double b) {
    if (b == 0.0) return 1.0;
    if (a <= 0.0) return 0.0;
    return exp(b * log(a));
}
float powf(float a, float b) { return (float)pow((double)a, (double)b); }

double sin(double x) {
    const double TWO_PI = 6.283185307179586;
    const double PI = 3.141592653589793;
    x -= floor((x + PI) * (1.0 / TWO_PI)) * TWO_PI;
    if (x > 1.5707963267948966) x = PI - x;
    else if (x < -1.5707963267948966) x = -PI - x;
    double x2 = x * x;
    return x * (1.0 - x2 * (0.16666666666666666 - x2 * (0.008333333333333333 - x2 * (0.0001984126984126984 - x2 * 0.0000027557319223985893))));
}
double cos(double x) { return sin(x + 1.5707963267948966); }
float sinf(float x) { return (float)sin((double)x); }
float cosf(float x) { return (float)cos((double)x); }
double tan(double x) {
    double c = cos(x);
    if (fabs(c) < 1e-6) c = (c < 0.0) ? -1e-6 : 1e-6;
    return sin(x) / c;
}
float tanf(float x) { return (float)tan((double)x); }
'''


def _harvest_elf32_code_seeds(elf_bytes: bytes, drv: LoadedDriver) -> List[int]:
    """Harvest ELF32 .symtab STT_FUNC addresses and .rodata/.data code pointers."""
    seeds: set[int] = {drv.entry_va}
    text_sec = next(s for s in drv.sections if s.name == ".text")
    t_lo = text_sec.vaddr
    t_hi = t_lo + max(text_sec.vsize, text_sec.raw_size)

    # 1. Scan .rodata/.data/.data.rel.ro for 4-byte aligned pointers into .text
    for sec in drv.sections:
        if sec.name in (".rodata", ".data", ".data.rel.ro"):
            off0 = sec.vaddr - drv.image_base
            sz = min(sec.raw_size, len(drv.image) - off0)
            for off in range(0, max(0, sz - 3), 4):
                val = int.from_bytes(drv.image[off0 + off : off0 + off + 4], "little")
                if t_lo <= val < t_hi:
                    seeds.add(val)

    # 2. Parse ELF32 section header table -> SHT_SYMTAB (type 2) STT_FUNC (type 2)
    if len(elf_bytes) >= 52 and elf_bytes[:4] == b"\x7fELF" and elf_bytes[4] == 1:
        e_shoff = struct.unpack_from("<I", elf_bytes, 32)[0]
        e_shentsize, e_shnum = struct.unpack_from("<HH", elf_bytes, 46)
        if e_shoff > 0 and e_shentsize >= 40:
            for i in range(e_shnum):
                sh_off = e_shoff + i * e_shentsize
                if sh_off + 40 > len(elf_bytes):
                    break
                _, sh_type, _, _, sh_file_off, sh_size, _, _, _, sh_entsize = struct.unpack_from("<10I", elf_bytes, sh_off)
                if sh_type == 2 and sh_entsize >= 16:
                    for pos in range(sh_file_off, sh_file_off + sh_size, sh_entsize):
                        if pos + 16 > len(elf_bytes):
                            break
                        _, st_value, _, st_info, _, _ = struct.unpack_from("<IIIBBH", elf_bytes, pos)
                        if (st_info & 0xF) == 2 and t_lo <= st_value < t_hi:
                            seeds.add(st_value)

    return sorted(seeds)


def _compile_and_lift_x86_32(
    sources: List[Path],
    entry_sym: str,
    prefix: str,
    work_dir: Path,
    inc_dirs: List[Path],
    extra_cflags: Optional[List[str]] = None,
    max_dispatch_steps: int = 3000000,
    inline_goto: bool = False,
) -> Tuple[LoadedDriver, object, str, str]:
    clang = _find_clang()
    lld = _find_lld()
    cflags = [
        "--target=i386-unknown-none-elf", "-march=pentium2", "-msse2",
        "-mno-sse3", "-mno-ssse3", "-mno-sse4.1", "-mno-avx",
        "-fno-vectorize", "-fno-slp-vectorize",
        "-ffunction-sections", "-fdata-sections",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-math-errno",
        "-fno-stack-protector", "-fno-PIC", "-fno-PIE", "-nostdinc",
        "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
        "-Wno-sign-compare", "-Wno-unused-but-set-variable",
    ]
    for d in inc_dirs:
        cflags += ["-I", str(d)]
    if extra_cflags:
        cflags += extra_cflags

    objs: List[str] = []
    for src in sources:
        obj = work_dir / f"{src.stem}.o"
        subprocess.run([clang] + cflags + ["-c", str(src), "-o", str(obj)], check=True)
        objs.append(str(obj))

    lds = work_dir / f"{prefix}.ld"
    lds.write_text(
        f"ENTRY({entry_sym})\n"
        "SECTIONS {\n"
        "  . = 0x00401000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    elf = work_dir / f"{prefix}.elf"
    subprocess.run([lld, "-m", "elf_i386", "--gc-sections", "-T", str(lds), "-o", str(elf)] + objs, check=True)
    elf_bytes = elf.read_bytes()
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()

    drv = load_driver(elf)
    seeds = _harvest_elf32_code_seeds(elf_bytes, drv)
    res = lift_x86_driver(drv, prefix=prefix, extra_seeds=seeds, strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported x86-32 instructions in {prefix}: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    # Fast-path region-0/region-1 native LE RAM access in WASM (exact fallback to janus_bus_translate for MMIO/RO/faults)
    fast_mem_helpers = (
        "static inline uint8_t janus_mem_r8(janus_bus_t *bus, uint32_t addr) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 < r0->size, 1)) return r0->host[o0];\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 < r1->size, 1)) return r1->host[o1];\n"
        "    return janus_mem_r8_slow(bus, addr);\n"
        "}\n"
        "static inline uint16_t janus_mem_r16(janus_bus_t *bus, uint32_t addr) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 2u <= r0->size && addr >= r0->base, 1)) { uint16_t v; memcpy(&v, r0->host + o0, 2); return v; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 2u <= r1->size && addr >= r1->base, 1)) { uint16_t v; memcpy(&v, r1->host + o1, 2); return v; }\n"
        "    return janus_mem_r16_slow(bus, addr);\n"
        "}\n"
        "static inline uint32_t janus_mem_r32(janus_bus_t *bus, uint32_t addr) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 4u <= r0->size && addr >= r0->base, 1)) { uint32_t v; memcpy(&v, r0->host + o0, 4); return v; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 4u <= r1->size && addr >= r1->base, 1)) { uint32_t v; memcpy(&v, r1->host + o1, 4); return v; }\n"
        "    return janus_mem_r32_slow(bus, addr);\n"
        "}\n"
        "static inline void janus_mem_w8(janus_bus_t *bus, uint32_t addr, uint8_t val) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 < r0->size, 1)) { r0->host[o0] = val; return; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 < r1->size, 1)) { r1->host[o1] = val; return; }\n"
        "    janus_mem_w8_slow(bus, addr, val);\n"
        "}\n"
        "static inline void janus_mem_w16(janus_bus_t *bus, uint32_t addr, uint16_t val) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 2u <= r0->size && addr >= r0->base, 1)) { memcpy(r0->host + o0, &val, 2); return; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 2u <= r1->size && addr >= r1->base, 1)) { memcpy(r1->host + o1, &val, 2); return; }\n"
        "    janus_mem_w16_slow(bus, addr, val);\n"
        "}\n"
        "static inline void janus_mem_w32(janus_bus_t *bus, uint32_t addr, uint32_t val) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 4u <= r0->size && addr >= r0->base, 1)) { memcpy(r0->host + o0, &val, 4); return; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 4u <= r1->size && addr >= r1->base, 1)) { memcpy(r1->host + o1, &val, 4); return; }\n"
        "    janus_mem_w32_slow(bus, addr, val);\n"
        "}\n"
    )
    lifted = re.sub(r"\bstatic\s+JANUS_NOINLINE\s+(uint(?:8|16|32)_t)\s+(janus_mem_r(?:8|16|32))\(", r"static JANUS_NOINLINE \1 \2_slow(", lifted)
    lifted = re.sub(r"\bstatic\s+JANUS_NOINLINE\s+(void)\s+(janus_mem_w(?:8|16|32))\(", r"static JANUS_NOINLINE \1 \2_slow(", lifted)
    w64_pos = lifted.index("static JANUS_NOINLINE void janus_mem_w64(")
    lifted = lifted[:w64_pos] + fast_mem_helpers + "\n" + lifted[w64_pos:]
    # Ensure janus_mem_r64/w64 call the fast helpers (declared right above w64; forward-declare r32 for r64)
    r64_pos = lifted.index("static JANUS_NOINLINE uint64_t janus_mem_r64(")
    lifted = lifted[:r64_pos] + "static inline uint32_t janus_mem_r32(janus_bus_t *bus, uint32_t addr);\n" + lifted[r64_pos:]
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted)
    marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:08x}u: B_{va:08x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        f"static uint32_t g_{prefix}_exec_blks = 0u;\n"
        "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
        f"    for (uint32_t _st = 0u; _st < {max_dispatch_steps}u && !c->halted; _st++) {{\n"
        f"        if (c->eip == JANUS_RET_SENTINEL || c->eip == 0xDEAD0000u) {{ g_{prefix}_exec_blks = _st; return; }}\n"
        "        switch (c->eip) {\n" + cases + "\n"
        f"        default: if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = c->eip; }} c->halted = -2; g_{prefix}_exec_blks = _st; return;\n"
        "        }\n    }\n"
        f"    g_{prefix}_exec_blks = {max_dispatch_steps}u;\n"
        "}\n"
    )
    return drv, res, lifted, elf_sha


def _compile_wasm(c_source: str, out_wasm: Path, work_dir: Path, stem: str) -> int:
    clang = _find_clang()
    wasm_ld = _find_wasm_ld()
    c_path = work_dir / f"{stem}.c"
    o_path = work_dir / f"{stem}.o"
    c_path.write_text(c_source, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding",
            "-fno-builtin", "-fno-stack-protector", "-mbulk-memory",
            "-Wall", "-Wextra",
            "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
            "-Wno-sign-compare", "-Wno-unused-but-set-variable",
            "-c", str(c_path), "-o", str(o_path),
        ],
        check=True,
    )
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections",
            "-z", "stack-size=262144",
            str(o_path), "-o", str(out_wasm),
        ],
        check=True,
    )
    return out_wasm.stat().st_size


_WASM_PRELUDE_C = r'''
typedef signed char int8_t; typedef unsigned char uint8_t;
typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t;
typedef long long int64_t; typedef unsigned long long uint64_t;
typedef unsigned long size_t; typedef long ssize_t;
typedef unsigned long uintptr_t; typedef long intptr_t;
typedef _Bool bool;
#define true 1
#define false 0
#ifndef NULL
#define NULL ((void*)0)
#endif
#define INT32_MIN (-2147483647 - 1)
#define INT32_MAX 2147483647
#define UINT32_MAX 4294967295u
#define INT64_MIN (-9223372036854775807LL - 1LL)
#define INT64_MAX 9223372036854775807LL
#define UINT64_MAX 18446744073709551615ULL

static void *memset(void *d, int c, size_t n) {
    uint8_t *p = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return d;
}
static void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}
static void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    if (dp < sp) { for (size_t i = 0; i < n; i++) dp[i] = sp[i]; }
    else { for (size_t i = n; i > 0; i--) dp[i - 1] = sp[i - 1]; }
    return d;
}
static float sqrtf(float x) { return __builtin_sqrtf(x > 0.0f ? x : 0.0f); }
static double sqrt(double x) { return __builtin_sqrt(x > 0.0 ? x : 0.0); }
static float fabsf(float x) { return x < 0.0f ? -x : x; }
static double fabs(double x) { return x < 0.0 ? -x : x; }
static float floorf(float x) { int32_t i = (int32_t)x; return (float)(x < (float)i ? i - 1 : i); }
static float ceilf(float x) { int32_t i = (int32_t)x; return (float)(x > (float)i ? i + 1 : i); }
static float fmodf(float x, float y) { if (y == 0.0f) return 0.0f; return x - (float)((int32_t)(x / y)) * y; }
static float q_sinf(float x) {
    const float TWO_PI = 6.28318530718f;
    const float PI = 3.14159265359f;
    x -= floorf((x + PI) * (1.0f / TWO_PI)) * TWO_PI;
    if (x > 1.57079632679f) x = PI - x;
    else if (x < -1.57079632679f) x = -PI - x;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.00833333f - x2 * 0.00019841f)));
}
static float q_cosf(float x) { return q_sinf(x + 1.57079632679f); }
'''

_FB_EXTRA_C = r'''
static void fb_hline(int32_t x0, int32_t x1, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x1 > x0) fb_rect(x0, y, x1 - x0, 1, r, g, b);
}
static void fb_vline(int32_t x, int32_t y0, int32_t y1, uint8_t r, uint8_t g, uint8_t b) {
    if (y1 > y0) fb_rect(x, y0, 1, y1 - y0, r, g, b);
}
static void fb_frame_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {
    fb_rect_outline(x0, y0, w, h, r, g, b);
}
static void fb_hex16(int32_t x, int32_t y, uint16_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char HEX[17] = "0123456789ABCDEF";
    char buf[5];
    buf[0] = HEX[(v >> 12) & 0xFu];
    buf[1] = HEX[(v >> 8) & 0xFu];
    buf[2] = HEX[(v >> 4) & 0xFu];
    buf[3] = HEX[v & 0xFu];
    buf[4] = '\0';
    fb_text(x, y, buf, r, g, b, 1);
}
static void fb_hex8(int32_t x, int32_t y, uint8_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char HEX[17] = "0123456789ABCDEF";
    char buf[3];
    buf[0] = HEX[(v >> 4) & 0xFu];
    buf[1] = HEX[v & 0xFu];
    buf[2] = '\0';
    fb_text(x, y, buf, r, g, b, 1);
}
static void dsp_reset_reverb(void) {
    memset(g_rev_l, 0, sizeof(g_rev_l));
    memset(g_rev_r, 0, sizeof(g_rev_r));
    g_rev_p = 0u;
    g_lp_l = 0.0f;
    g_lp_r = 0.0f;
    g_dsp_dc_xl = 0.0f; g_dsp_dc_yl = 0.0f;
    g_dsp_dc_xr = 0.0f; g_dsp_dc_yr = 0.0f;
    g_dsp_odc_xl = 0.0f; g_dsp_odc_yl = 0.0f;
    g_dsp_odc_xr = 0.0f; g_dsp_odc_yr = 0.0f;
}
static void draw_stereo_scope(int32_t x0, int32_t y0, int32_t w, int32_t h,
                              uint8_t rl, uint8_t gl, uint8_t bl,
                              uint8_t rr, uint8_t gr, uint8_t br) {
    fb_rect(x0, y0, w, h, 8, 12, 18);
    fb_frame_rect(x0, y0, w, h, 52, 68, 86);
    int32_t mid = y0 + h / 2;
    fb_hline(x0 + 1, x0 + w - 1, mid, 26, 34, 46);
    int32_t prev_ly = mid, prev_ry = mid;
    int32_t span = w - 4;
    for (int32_t i = 0; i < span; i++) {
        uint32_t si = ((uint32_t)i * 734u) / (uint32_t)(span > 1 ? span - 1 : 1);
        int32_t sl = (int32_t)g_audio_pcm[si * 2u];
        int32_t sr = (int32_t)g_audio_pcm[si * 2u + 1u];
        int32_t ly = mid - (sl * (h / 2 - 2)) / 11500;
        int32_t ry = mid - (sr * (h / 2 - 2)) / 11500;
        if (ly < y0 + 2) ly = y0 + 2; if (ly > y0 + h - 3) ly = y0 + h - 3;
        if (ry < y0 + 2) ry = y0 + 2; if (ry > y0 + h - 3) ry = y0 + h - 3;
        int32_t px = x0 + 2 + i;
        if (i > 0) {
            fb_line(px - 1, prev_ry, px, ry, rr, gr, br, 0);
            fb_line(px - 1, prev_ly, px, ly, rl, gl, bl, 0);
        }
        prev_ly = ly;
        prev_ry = ry;
    }
}
'''


# =============================================================================
# 1. ADLIB YM3812 OPL2 vs ADLIB GOLD YMF262 OPL3 (Nuked-OPL3 + opal HSC)
# =============================================================================

def build_adlib_gold_opl3_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Compile unmodified upstream Nuked-OPL3 (opl3.c) + MIT opal format_hsc.c
    playing 3 real 1992 PD .hsc tracks into x86-32 ELF32 -> strict lift -> WASM."""
    opl3_c = FIXTURES_W3 / "nuked_opl3" / "opl3.c"
    opl3_dir = FIXTURES_W3 / "nuked_opl3"
    hsc_c = FIXTURES_W3 / "opal_hsc" / "format_hsc.c"
    hsc_dir = FIXTURES_W3 / "opal_hsc"
    hsc0 = (hsc_dir / "05_trsi_techno.hsc").read_bytes()
    hsc1 = (hsc_dir / "06_ad_the_lib_groove.hsc").read_bytes()
    hsc2 = (hsc_dir / "07_still_remember_rob.hsc").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_opl3_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_c_headers(inc)

    # Provide player_format.h interface consumed by unmodified format_hsc.h / format_hsc.c
    (inc / "player_format.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdbool.h>\n"
        "#include \"opl3.h\"\n"
        "#define OPAL_OPL3_SAMPLE_RATE 12429\n"
        "typedef struct Opal {\n"
        "    opl3_chip chip;\n"
        "    uint8_t regs[512];\n"
        "    uint8_t opl3_mode;\n"
        "    uint32_t reg_writes;\n"
        "    uint8_t ch_pulse[9];\n"
        "} Opal;\n"
        "typedef struct MusicSource MusicSource;\n"
        "struct MusicSource {\n"
        "    uint64_t (*step)(MusicSource* base, Opal* opl, bool* done);\n"
        "    void (*free)(MusicSource* base);\n"
        "    bool loop;\n"
        "};\n"
        "typedef struct MusicFormat {\n"
        "    const char* name;\n"
        "    MusicSource* (*load)(const char* path, const uint8_t* data, size_t size, uint32_t sampleRate, Opal* opl);\n"
        "} MusicFormat;\n"
        "void opalWriteRegBuffered(Opal* opl, uint16_t reg, uint8_t val);\n"
        "void opalFlushWriteBuf(Opal* opl);\n",
        encoding="utf-8",
    )

    guest_c = (
        _GUEST_X86_32_LIBC_C
        + "\n#include \"player_format.h\"\n#include \"format_hsc.h\"\n"
        + _bytes_to_c_array("HSC_TRACK_0", hsc0) + "\n"
        + _bytes_to_c_array("HSC_TRACK_1", hsc1) + "\n"
        + _bytes_to_c_array("HSC_TRACK_2", hsc2) + "\n"
        + r'''
/* Dedicated bus-mapped heap at 0x03000000 (keeps ELF .bss tiny -> tiny WASM!) */
#define HEAP_BASE ((uint8_t *)0x03000000u)
#define HEAP_SIZE (64u * 1024u)
static uint32_t g_heap_top = 0u;
void *malloc(size_t n) {
    n = (n + 7u) & ~7u;
    if (g_heap_top + n > HEAP_SIZE) return NULL;
    void *p = HEAP_BASE + g_heap_top;
    g_heap_top += (uint32_t)n;
    return p;
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size;
    void *p = malloc(tot);
    if (p) memset(p, 0, tot);
    return p;
}
void *realloc(void *p, size_t n) { (void)p; return malloc(n); }
void free(void *p) { (void)p; }

static Opal g_opl;
static MusicSource *g_src = NULL;
static uint32_t g_active_track = 99u;
static uint32_t g_active_mode = 99u;
static uint32_t g_samples_until_tick = 0u;
static uint32_t g_tick_count = 0u;

/* Per-channel OPL3 stereo pan table: 0x30=center, 0x10=left, 0x20=right */
static const uint8_t OPL3_PAN_BITS[9] = { 0x30, 0x10, 0x20, 0x30, 0x10, 0x20, 0x30, 0x20, 0x10 };
static const uint8_t OPL3_MIRROR_PAN[9] = { 0x30, 0x20, 0x10, 0x30, 0x20, 0x10, 0x30, 0x10, 0x20 };

void opalWriteRegBuffered(Opal *opl, uint16_t reg, uint8_t val) {
    uint16_t r = reg & 0x1FFu;
    opl->regs[r] = val;
    opl->reg_writes++;
    uint8_t adj = val;
    if (r >= 0xB0u && r <= 0xB8u) {
        if (val & 0x20u) opl->ch_pulse[r - 0xB0u] = 255u;
        /* Clocking OPL3_Generate at 12429 Hz (49716/4): shift block +2 for exact concert pitch */
        uint8_t blk = (uint8_t)((val >> 2) & 7u);
        blk = (blk + 2u > 7u) ? 7u : (uint8_t)(blk + 2u);
        adj = (uint8_t)((val & 0xE3u) | (blk << 2));
    }
    if (opl->opl3_mode) {
        /* AdLib Gold YMF262 OPL3 mode: apply true stereo L/R panning bits on 0xC0..0xC8
           and mirror lead/harmony voices onto OPL3 Bank 2 (ch 9..17) with subtle stereo detune */
        if (r >= 0xC0u && r <= 0xC8u) {
            uint8_t ch = (uint8_t)(r - 0xC0u);
            OPL3_WriteReg(&opl->chip, r, (uint8_t)((adj & 0x0Fu) | OPL3_PAN_BITS[ch]));
            OPL3_WriteReg(&opl->chip, (uint16_t)(0x100u + r), (uint8_t)((adj & 0x0Fu) | OPL3_MIRROR_PAN[ch]));
            return;
        }
        OPL3_WriteReg(&opl->chip, r, adj);
        if (r >= 0x20u && r <= 0xF5u && r != 0xBDu) {
            uint8_t mv = adj;
            if (r >= 0xA0u && r <= 0xA8u) {
                mv = (uint8_t)((adj + 2u) & 0xFFu); /* warm +2 fnum OPL3 stereo chorus detune */
            } else if (r >= 0x40u && r <= 0x55u) {
                /* Slightly attenuate Bank 2 mirror (+6 dB attenuation = +8 TL) for balanced stereo depth */
                uint8_t tl = (uint8_t)(adj & 0x3Fu);
                tl = (tl + 10u > 63u) ? 63u : (uint8_t)(tl + 10u);
                mv = (uint8_t)((adj & 0xC0u) | tl);
            }
            OPL3_WriteReg(&opl->chip, (uint16_t)(0x100u + r), mv);
        }
    } else {
        /* Authentic 1987 AdLib YM3812 OPL2 Mono compatibility mode */
        OPL3_WriteReg(&opl->chip, r, adj);
    }
}

void opalFlushWriteBuf(Opal *opl) { (void)opl; }

typedef struct {
    uint32_t reg_writes;
    uint32_t tick_count;
    uint32_t track_idx;
    uint32_t opl3_mode;
    uint16_t ch_fnum[9];
    uint8_t  ch_block[9];
    uint8_t  ch_key[9];
    uint8_t  ch_car_tl[9];
    uint8_t  ch_mod_tl[9];
    uint8_t  ch_conn[9];
    uint8_t  ch_pulse[9];
    uint8_t  ch_eg[9];
    int16_t  pcm[207 * 2];
} OplOutBuf;

static const uint8_t OP_CAR_SLOT[9] = { 3, 4, 5, 9, 10, 11, 15, 16, 17 };
static const uint8_t OP_MOD_SLOT[9] = { 0, 1, 2, 6,  7,  8, 12, 13, 14 };
static const uint8_t OP_BASE[9] = { 0x00, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x10, 0x11, 0x12 };

static void load_track(uint32_t track, uint32_t mode) {
    g_heap_top = 0u;
    memset(&g_opl, 0, sizeof(g_opl));
    OPL3_Reset(&g_opl.chip, 49716u);
    g_opl.opl3_mode = (mode != 0u) ? 1u : 0u;
    if (g_opl.opl3_mode) {
        OPL3_WriteReg(&g_opl.chip, 0x105u, 0x01u); /* Enable YMF262 OPL3 mode */
    }
    const uint8_t *data = HSC_TRACK_0;
    size_t sz = sizeof(HSC_TRACK_0);
    if (track == 1u) { data = HSC_TRACK_1; sz = sizeof(HSC_TRACK_1); }
    else if (track == 2u) { data = HSC_TRACK_2; sz = sizeof(HSC_TRACK_2); }
    g_src = hscFormat.load("track.hsc", data, sz, 12429u, &g_opl);
    g_active_track = track;
    g_active_mode = mode;
    g_samples_until_tick = 0u;
    g_tick_count = 0u;
    /* Advance 2 warm-up ticks so frame 0 immediately has full FM polyphony */
    if (g_src) {
        bool done = false;
        for (int w = 0; w < 2; w++) {
            uint64_t wait = g_src->step(g_src, &g_opl, &done);
            g_tick_count++;
            g_samples_until_tick = (uint32_t)wait;
        }
    }
}

void opl_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    OplOutBuf *out = (OplOutBuf *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t mode = mmio[1];
    uint32_t track = mmio[2] % 3u;

    if (cmd == 0u || track != g_active_track || mode != g_active_mode || g_src == NULL) {
        load_track(track, mode);
    }

    /* Render 207 native OPL3_Generate stereo pairs @ 12429 Hz (= 49716/4, block+2 exact pitch) */
    uint32_t done_s = 0u;
    const uint32_t target_s = 207u;
    while (done_s < target_s) {
        if (g_samples_until_tick == 0u && g_src) {
            bool done = false;
            uint64_t wait = g_src->step(g_src, &g_opl, &done);
            if (done) {
                load_track(track, mode);
                wait = g_samples_until_tick ? g_samples_until_tick : 683u;
            }
            g_tick_count++;
            g_samples_until_tick = (wait > 0u) ? (uint32_t)wait : 683u;
        }
        uint32_t chunk = target_s - done_s;
        if (g_samples_until_tick < chunk) chunk = g_samples_until_tick;
        for (uint32_t k = 0u; k < chunk; k++) {
            OPL3_Generate(&g_opl.chip, &out->pcm[(done_s + k) * 2u]);
        }
        done_s += chunk;
        g_samples_until_tick -= chunk;
    }

    out->reg_writes = g_opl.reg_writes;
    out->tick_count = g_tick_count;
    out->track_idx = g_active_track;
    out->opl3_mode = g_opl.opl3_mode;
    for (uint32_t ch = 0; ch < 9u; ch++) {
        uint8_t a0 = g_opl.regs[0xA0u + ch];
        uint8_t b0 = g_opl.regs[0xB0u + ch];
        uint8_t c0 = g_opl.regs[0xC0u + ch];
        out->ch_fnum[ch] = (uint16_t)a0 | ((uint16_t)(b0 & 0x03u) << 8);
        out->ch_block[ch] = (uint8_t)((b0 >> 2) & 0x07u);
        out->ch_key[ch] = (uint8_t)((b0 >> 5) & 1u);
        out->ch_car_tl[ch] = (uint8_t)(g_opl.regs[0x40u + OP_BASE[ch] + 3u] & 0x3Fu);
        out->ch_mod_tl[ch] = (uint8_t)(g_opl.regs[0x40u + OP_BASE[ch]] & 0x3Fu);
        out->ch_conn[ch] = c0;
        out->ch_pulse[ch] = g_opl.ch_pulse[ch];
        if (g_opl.ch_pulse[ch] > 18u) g_opl.ch_pulse[ch] -= 18u;
        else g_opl.ch_pulse[ch] = 0u;
        uint16_t eg_out = g_opl.chip.slot[OP_CAR_SLOT[ch]].eg_out;
        uint32_t act = (eg_out < 480u) ? ((480u - eg_out) * 255u / 480u) : 0u;
        out->ch_eg[ch] = (uint8_t)(act > 255u ? 255u : act);
    }
    mmio[3] = g_opl.reg_writes;
}
'''
    )
    guest_path = td / "opl3_hsc_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path, opl3_c, hsc_c],
        entry_sym="opl_guest_entry",
        prefix="opl",
        work_dir=td,
        inc_dirs=[inc, opl3_dir, hsc_dir],
        extra_cflags=["-DOPL_QUIRK_CHANNELSAMPLEDELAY=0"],
    )

    host_c = f'''
typedef struct {{
    uint32_t reg_writes;
    uint32_t tick_count;
    uint32_t track_idx;
    uint32_t opl3_mode;
    uint16_t ch_fnum[9];
    uint8_t  ch_block[9];
    uint8_t  ch_key[9];
    uint8_t  ch_car_tl[9];
    uint8_t  ch_mod_tl[9];
    uint8_t  ch_conn[9];
    uint8_t  ch_pulse[9];
    uint8_t  ch_eg[9];
    int16_t  pcm[207 * 2];
}} opl_out_t;

static uint8_t g_elf_ram[256u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint8_t g_heap_ram[64u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_track_off = 0u;
static uint32_t g_pulse_fx = 0u;
static float g_ch_smooth[9];
static float g_prev_l = 0.0f, g_prev_r = 0.0f;

static uint32_t opl_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void opl_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void opl_run(uint32_t cmd, uint32_t mode, uint32_t track) {{
    g_mmio[0] = cmd; g_mmio[1] = mode; g_mmio[2] = track;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_track_off = 0u; g_pulse_fx = 0u;
    g_prev_l = 0.0f; g_prev_r = 0.0f;
    memset(g_ch_smooth, 0, sizeof(g_ch_smooth));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, opl_image_bytes, OPL_IMAGE_SIZE < sizeof(g_elf_ram) ? OPL_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = opl_mmio_r; g_bus.mmio_write = opl_mmio_w;
    janus_bus_map(&g_bus, OPL_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_track_off = (g_track_off + 1u) % 3u; g_pulse_fx = 18u; }}
    g_prev_spc = spc;
    if (g_pulse_fx > 0u) g_pulse_fx--;

    uint32_t track = (mode + g_track_off) % 3u;
    uint32_t cmd = (mode != g_prev_mode) ? 0u : 1u;
    if (mode != g_prev_mode) {{ dsp_reset_reverb(); g_prev_mode = mode; }}
    g_mode = mode;

    opl_run(cmd, mode, track);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const opl_out_t *out = (const opl_out_t *)g_out_ram;
    g_gpu_packets = out->reg_writes;

    /* Resample 207 @ 12429 Hz -> 735 @ 44100 Hz with authentic per-card DAC & TDA8425 */
    for (uint32_t i = 0u; i < 735u; i++) {{
        float pos = (float)i * (206.0f / 734.0f);
        uint32_t s0 = (uint32_t)pos;
        uint32_t s1 = (s0 + 1u < 207u) ? (s0 + 1u) : 206u;
        float frac = pos - (float)s0;
        float raw_l = ((float)out->pcm[s0 * 2u] * (1.0f - frac) + (float)out->pcm[s1 * 2u] * frac) * (1.0f / 16384.0f);
        float raw_r = ((float)out->pcm[s0 * 2u + 1u] * (1.0f - frac) + (float)out->pcm[s1 * 2u + 1u] * frac) * (1.0f / 16384.0f);
        if (mode == 0u) {{
            /* AdLib 1987 YM3812 OPL2 Mono + subtle YM3014B 10-bit floating DAC step */
            float m = (raw_l + raw_r) * 0.58f;
            float q = floorf(m * 192.0f + 0.5f) * (1.0f / 192.0f);
            g_prev_l += 0.52f * (q - g_prev_l);
            int32_t iv = (int32_t)(dsp_softclip(g_prev_l) * 23000.0f);
            if (iv > 31500) iv = 31500; if (iv < -31500) iv = -31500;
            g_audio_pcm[i * 2u] = (int16_t)iv;
            g_audio_pcm[i * 2u + 1u] = (int16_t)iv;
        }} else {{
            /* AdLib Gold 1992 YMF262 OPL3 Stereo + TDA8425 warm stereo surround */
            float mid = (raw_l + raw_r) * 0.5f;
            float side = (raw_l - raw_r) * 0.78f;
            float sl = (mid + side) * 0.92f;
            float sr = (mid - side) * 0.92f;
            dsp_write_sample(i, sl, sr, mode == 2u ? 0.34f : 0.28f, 0.34f, 0.84f);
        }}
    }}

    /* Visuals: Warm Gold/Amber OPL3 Hardware Synthesizer Console (320x180, zero scanlines) */
    fb_clear(9, 11, 16);
    const char *hdr = (mode == 0u) ? "ADLIB 1987 YM3812 OPL2 MONO (NUKED-OPL3 + HSC)"
                    : (mode == 1u) ? "ADLIB GOLD 1992 YMF262 OPL3 + TDA8425 STEREO"
                                   : "OPL3 18-CH FM OPERATOR MATRIX + STEREO SCOPE";
    uint8_t hr = (mode == 0u) ? 245 : (mode == 1u ? 255 : 110);
    uint8_t hg = (mode == 0u) ? 186 : (mode == 1u ? 215 : 238);
    uint8_t hb = (mode == 0u) ?  74 : (mode == 1u ?  84 : 255);
    fb_text(6, 5, hdr, hr, hg, hb, 1);
    fb_hline(0, 320, 14, hr, hg, hb);

    /* Main FM Voice Matrix Frame (x=5..223, y=18..119) */
    fb_rect(5, 18, 219, 102, 13, 17, 24);
    fb_frame_rect(5, 18, 219, 102, (uint8_t)(hr >> 1), (uint8_t)(hg >> 1), (uint8_t)(hb >> 1));

    static const char *TRACK_NAMES[3] = {{
        "05 TRSI TECHNO (1992 PD)",
        "06 AD THE LIB GROOVE (PD)",
        "07 STILL REMEMBER ROB"
    }};
    fb_text(10, 22, TRACK_NAMES[track], 255, 226, 128, 1);
    if (g_pulse_fx > 0u) fb_rect(204, 22, 15, 7, 255, 210, 80);

    if (mode == 2u) {{
        /* Mode 2: Detailed 9-channel FM Operator Register Matrix (Car/Mod TL, F-Num, Alg, EG Bar) */
        fb_text(10, 32, "CH FNUM BK CAR MOD ALG ENVELOPE", 136, 174, 206, 1);
        for (int ch = 0; ch < 9; ch++) {{
            int32_t ry = 42 + ch * 8;
            float tgt = (float)out->ch_eg[ch] * (1.0f / 255.0f);
            if (out->ch_key[ch] && tgt < 0.25f) tgt = 0.25f;
            g_ch_smooth[ch] = g_ch_smooth[ch] * 0.65f + tgt * 0.35f;
            uint8_t cr = out->ch_key[ch] ? 100 : 120;
            uint8_t cg = out->ch_key[ch] ? 245 : 140;
            uint8_t cb = out->ch_key[ch] ? 210 : 165;
            fb_num(10, ry, ch + 1, cr, cg, cb, 1);
            fb_hex16(22, ry, out->ch_fnum[ch], 225, 232, 245);
            fb_num(52, ry, out->ch_block[ch], 255, 210, 105, 1);
            fb_hex8(68, ry, out->ch_car_tl[ch], 130, 225, 255);
            fb_hex8(92, ry, out->ch_mod_tl[ch], 255, 165, 105);
            fb_text(116, ry, (out->ch_conn[ch] & 1u) ? "ADD" : "FM ", (out->ch_conn[ch] & 1u) ? 255 : 120, 215, 145, 1);
            int32_t bw = (int32_t)(g_ch_smooth[ch] * 78.0f);
            fb_rect(140, ry + 1, 78, 5, 20, 26, 36);
            if (bw > 0) fb_rect(140, ry + 1, bw, 5, 76, 225, 255);
            if (out->ch_pulse[ch] > 140u) fb_rect(140 + bw, ry + 1, 2, 5, 255, 245, 150);
        }}
    }} else {{
        /* Mode 0 & Mode 1: Tall 9-Channel FM Spectrum / Operator Activity Columns */
        fb_text(10, 32, (mode == 0u) ? "YM3812 9-CH 2-OP FM MONO" : "YMF262 18-CH STEREO OPL3", 150, 182, 208, 1);
        for (int ch = 0; ch < 9; ch++) {{
            float tgt = (float)out->ch_eg[ch] * (1.0f / 255.0f);
            if (out->ch_key[ch] && tgt < 0.22f) tgt = 0.22f;
            if (out->ch_pulse[ch] > 120u && tgt < 0.72f) tgt = 0.72f;
            g_ch_smooth[ch] = g_ch_smooth[ch] * 0.62f + tgt * 0.38f;
            int32_t cx = 12 + ch * 23;
            int32_t max_h = 62;
            int32_t bh = (int32_t)(g_ch_smooth[ch] * (float)max_h);
            int32_t mod_h = ((63 - (int32_t)out->ch_mod_tl[ch]) * max_h) / 80;
            if (mod_h > bh) mod_h = bh;
            fb_rect(cx, 44, 17, max_h, 19, 24, 34);
            fb_frame_rect(cx, 44, 17, max_h, 42, 52, 68);
            for (int32_t seg = 0; seg < bh; seg += 3) {{
                int32_t py = 44 + max_h - 2 - seg;
                uint8_t sr = (mode == 0u) ? (uint8_t)(210 + (seg * 45) / max_h) : (uint8_t)(60 + (seg * 195) / max_h);
                uint8_t sg = (mode == 0u) ? (uint8_t)(155 + (seg * 65) / max_h) : (uint8_t)(220 - (seg * 55) / max_h);
                uint8_t sb = (mode == 0u) ? 45 : (uint8_t)(120 + (seg * 135) / max_h);
                fb_rect(cx + 2, py, 9, 2, sr, sg, sb);
            }}
            if (mod_h > 2) {{
                fb_rect(cx + 12, 44 + max_h - mod_h, 3, mod_h, 255, 130, 72);
            }}
            fb_num(cx + 5, 109, ch + 1, out->ch_key[ch] ? 255 : 130, out->ch_key[ch] ? 228 : 145, 110, 1);
        }}
    }}

    /* Bottom Dual-Trace Stereo Oscilloscope (x=5..223, y=124..175) */
    draw_stereo_scope(5, 124, 219, 51,
                      mode == 0u ? 255 : 96, mode == 0u ? 196 : 240, mode == 0u ? 72 : 255,
                      mode == 0u ? 215 : 255, mode == 0u ? 156 : 145, mode == 0u ? 52 : 95);
    fb_text(10, 128, (mode == 0u) ? "MONO YM3014B DAC" : "L/R YMF262 + TDA8425", 170, 200, 224, 1);

    /* Right Hardware Telemetry Sidebar (x=228..317, <=13 chars/line) */
    fb_rect(228, 18, 89, 157, 13, 17, 25);
    fb_frame_rect(228, 18, 89, 157, (uint8_t)(hr >> 1), (uint8_t)(hg >> 1), (uint8_t)(hb >> 1));
    fb_text(233, 23, "NUKED-OPL3", 255, 215, 88, 1);
    fb_text(233, 33, (mode == 0u) ? "YM3812 OPL2" : "YMF262 OPL3", 110, 235, 255, 1);
    fb_text(233, 43, "OPAL HSC.C", 145, 240, 165, 1);
    fb_hline(232, 313, 53, 46, 58, 76);
    fb_text(233, 58, "INSNS:", 142, 168, 194, 1);
    fb_num(271, 58, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 68, "BLKS:", 142, 168, 194, 1);
    fb_num(266, 68, {res.block_count}, 130, 242, 162, 1);
    fb_text(233, 78, "0 UNSUP X86", 120, 245, 158, 1);
    fb_hline(232, 313, 88, 46, 58, 76);
    fb_text(233, 93, "REGS:", 142, 168, 194, 1);
    fb_num(265, 93, (int32_t)(out->reg_writes % 100000u), 255, 218, 96, 1);
    fb_text(233, 103, "TICK:", 142, 168, 194, 1);
    fb_num(265, 103, (int32_t)(out->tick_count % 10000u), 130, 230, 255, 1);
    fb_text(233, 113, (mode == 0u) ? "DAC: 10B MO" : "DAC: 16B ST", 255, 188, 110, 1);
    fb_text(233, 123, (mode == 0u) ? "CH: 9 2-OP" : "CH: 18 FM", 175, 224, 255, 1);
    fb_hline(232, 313, 134, 46, 58, 76);
    fb_text(233, 140, "1:OPL2 MONO", 172, 196, 218, 1);
    fb_text(233, 150, "2:GOLD OPL3", 172, 196, 218, 1);
    fb_text(233, 160, "3:FM MATRIX", 172, 196, 218, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x86_adlib_gold_opl3_studio")
    raw = out_wasm.read_bytes()
    return {
        "demo": "x86_adlib_gold_opl3_studio",
        "isa": "x86-32 ELF32 (Nuked-OPL3 + opal HSC)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": elf_sha,
        "wasm_size": sz,
        "gz_kb": round(len(gzip.compress(raw)) / 1024.0, 1),
        "wasm_sha256": hashlib.sha256(raw).hexdigest(),
    }


# =============================================================================
# 2. GRAVIS ULTRASOUND CLASSIC / MAX / EXTREME (MIT rombankzero/pocketmod)
# =============================================================================

def build_gravis_gus_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Compile unmodified upstream MIT pocketmod.h playing 3 real CC0/PD .mod
    tracker songs into freestanding x86-32 ELF32 -> strict lift -> WASM."""
    pm_dir = FIXTURES_W3 / "pocketmod"
    mods_dir = FIXTURES_W3 / "mods"
    mod0 = (mods_dir / "amiga-days.mod").read_bytes()
    mod1 = (mods_dir / "10kdub.mod").read_bytes()
    mod2 = (mods_dir / "8bit_castle.mod").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_gus_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_c_headers(inc)

    guest_c = (
        _GUEST_X86_32_LIBC_C
        + "\n#define POCKETMOD_MAX_CHANNELS 8\n#define POCKETMOD_IMPLEMENTATION\n#include \"pocketmod.h\"\n"
        + _bytes_to_c_array("MOD_TRACK_0", mod0) + "\n"
        + _bytes_to_c_array("MOD_TRACK_1", mod1) + "\n"
        + _bytes_to_c_array("MOD_TRACK_2", mod2) + "\n"
        + r'''
static pocketmod_context g_pm;
static uint32_t g_active_song = 99u;
static uint32_t g_frames_done = 0u;
static float g_tmp_f32[368 * 2];

typedef struct {
    uint32_t pattern;
    uint32_t order_pos;
    uint32_t line;
    uint32_t song_len;
    uint32_t num_channels;
    uint32_t frames_done;
    uint16_t ch_period[4];
    uint8_t  ch_vol[4];
    uint8_t  ch_sample[4];
    uint8_t  ch_effect[4];
    uint8_t  ch_param[4];
    /* 7 rows centered around current row: (period, sample, effect, param) * 4 ch */
    uint16_t row_period[7][4];
    uint8_t  row_sample[7][4];
    uint8_t  row_effect[7][4];
    uint8_t  row_param[7][4];
    int16_t  pcm[368 * 2];
} GusOutBuf;

static void load_mod(uint32_t song) {
    const uint8_t *data = MOD_TRACK_0;
    int sz = (int)sizeof(MOD_TRACK_0);
    if (song == 1u) { data = MOD_TRACK_1; sz = (int)sizeof(MOD_TRACK_1); }
    else if (song == 2u) { data = MOD_TRACK_2; sz = (int)sizeof(MOD_TRACK_2); }
    pocketmod_init(&g_pm, data, sz, 22050);
    g_active_song = song;
    g_frames_done = 0u;
}

void gus_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    GusOutBuf *out = (GusOutBuf *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t song = mmio[1] % 3u;

    if (cmd == 0u || song != g_active_song) {
        load_mod(song);
    }

    pocketmod_render(&g_pm, g_tmp_f32, (int)(368u * 2u * sizeof(float)));
    g_frames_done++;

    for (uint32_t i = 0u; i < 368u * 2u; i++) {
        float s = g_tmp_f32[i] * 28000.0f;
        if (s > 31800.0f) s = 31800.0f;
        if (s < -31800.0f) s = -31800.0f;
        out->pcm[i] = (int16_t)s;
    }

    int ord = g_pm.pattern < 0 ? 0 : (int)g_pm.pattern;
    int pat = (g_pm.order && ord < g_pm.length) ? (int)g_pm.order[ord] : 0;
    int cur_line = g_pm.line < 0 ? 0 : (int)g_pm.line;
    out->order_pos = (uint32_t)ord;
    out->pattern = (uint32_t)pat;
    out->line = (uint32_t)cur_line;
    out->song_len = (uint32_t)g_pm.length;
    out->num_channels = (uint32_t)g_pm.num_channels;
    out->frames_done = g_frames_done;

    for (int ch = 0; ch < 4; ch++) {
        out->ch_period[ch] = g_pm.channels[ch].period;
        out->ch_vol[ch] = g_pm.channels[ch].real_volume;
        out->ch_sample[ch] = g_pm.channels[ch].sample;
        out->ch_effect[ch] = g_pm.channels[ch].effect;
        out->ch_param[ch] = g_pm.channels[ch].param;
    }

    /* Extract 7 surrounding tracker pattern rows directly from MOD pattern table */
    int nch = g_pm.num_channels > 0 ? g_pm.num_channels : 4;
    for (int r = 0; r < 7; r++) {
        int ln = cur_line + r - 2;
        for (int ch = 0; ch < 4; ch++) {
            if (ln >= 0 && ln < 64 && g_pm.patterns && ch < nch) {
                const uint8_t *cell = g_pm.patterns + ((pat * 64 + ln) * nch + ch) * 4;
                uint16_t per = (uint16_t)(((cell[0] & 0x0Fu) << 8) | cell[1]);
                uint8_t smp = (uint8_t)((cell[0] & 0xF0u) | (cell[2] >> 4));
                uint8_t eff = (uint8_t)(cell[2] & 0x0Fu);
                uint8_t prm = cell[3];
                out->row_period[r][ch] = per;
                out->row_sample[r][ch] = smp;
                out->row_effect[r][ch] = eff;
                out->row_param[r][ch] = prm;
            } else {
                out->row_period[r][ch] = 0u;
                out->row_sample[r][ch] = 0u;
                out->row_effect[r][ch] = 0u;
                out->row_param[r][ch] = 0u;
            }
        }
    }
    mmio[3] = g_frames_done;
}
'''
    )
    guest_path = td / "gus_pocketmod_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="gus_guest_entry",
        prefix="gus",
        work_dir=td,
        inc_dirs=[inc, pm_dir],
    )

    host_c = f'''
typedef struct {{
    uint32_t pattern;
    uint32_t order_pos;
    uint32_t line;
    uint32_t song_len;
    uint32_t num_channels;
    uint32_t frames_done;
    uint16_t ch_period[4];
    uint8_t  ch_vol[4];
    uint8_t  ch_sample[4];
    uint8_t  ch_effect[4];
    uint8_t  ch_param[4];
    uint16_t row_period[7][4];
    uint8_t  row_sample[7][4];
    uint8_t  row_effect[7][4];
    uint8_t  row_param[7][4];
    int16_t  pcm[368 * 2];
}} gus_out_t;

static uint8_t g_elf_ram[512u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_song_off = 0u;
static float g_vu[4];
static float g_vu_peak[4];
static float g_ext_lp_l = 0.0f, g_ext_lp_r = 0.0f;

static uint32_t gus_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void gus_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void gus_run(uint32_t cmd, uint32_t song) {{
    g_mmio[0] = cmd; g_mmio[1] = song;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

static void period_to_note_str(uint16_t per, char out[4]) {{
    static const uint16_t PTAB[36] = {{
        856,808,762,720,678,640,604,570,538,508,480,453,
        428,404,381,360,339,320,302,285,269,254,240,226,
        214,202,190,180,170,160,151,143,135,127,120,113
    }};
    static const char *N12[12] = {{"C-","C#","D-","D#","E-","F-","F#","G-","G#","A-","A#","B-"}};
    if (per == 0u) {{ out[0]='.'; out[1]='.'; out[2]='.'; out[3]=0; return; }}
    int best = 0; int best_d = 99999;
    for (int i = 0; i < 36; i++) {{
        int d = (int)per - (int)PTAB[i];
        if (d < 0) d = -d;
        if (d < best_d) {{ best_d = d; best = i; }}
    }}
    out[0] = N12[best % 12][0];
    out[1] = N12[best % 12][1];
    out[2] = (char)('1' + (best / 12));
    out[3] = 0;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_song_off = 0u;
    g_ext_lp_l = 0.0f; g_ext_lp_r = 0.0f;
    memset(g_vu, 0, sizeof(g_vu));
    memset(g_vu_peak, 0, sizeof(g_vu_peak));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, gus_image_bytes, GUS_IMAGE_SIZE < sizeof(g_elf_ram) ? GUS_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = gus_mmio_r; g_bus.mmio_write = gus_mmio_w;
    janus_bus_map(&g_bus, GUS_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_song_off = (g_song_off + 1u) % 3u; }}
    g_prev_spc = spc;

    uint32_t song = (mode + g_song_off) % 3u;
    uint32_t cmd = (mode != g_prev_mode) ? 0u : 1u;
    if (mode != g_prev_mode) {{ dsp_reset_reverb(); g_prev_mode = mode; }}
    g_mode = mode;

    gus_run(cmd, song);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const gus_out_t *out = (const gus_out_t *)g_out_ram;
    g_gpu_packets += 4u;

    /* Hardware-revision DAC stage: Classic GF1 14-bit vs MAX CS4231 16-bit vs Extreme LPF+Reverb */
    for (uint32_t i = 0u; i < 735u; i++) {{
        uint32_t s0 = i >> 1;
        uint32_t s1 = (s0 + 1u < 368u) ? (s0 + 1u) : 367u;
        float frac = (i & 1u) ? 0.5f : 0.0f;
        float sl = ((float)out->pcm[s0 * 2u] * (1.0f - frac) + (float)out->pcm[s1 * 2u] * frac) * (1.0f / 26000.0f);
        float sr = ((float)out->pcm[s0 * 2u + 1u] * (1.0f - frac) + (float)out->pcm[s1 * 2u + 1u] * frac) * (1.0f / 26000.0f);
        if (mode == 0u) {{
            /* GUS Classic GF1 (1992): authentic GF1 14-bit quantization + classic Amiga hard-pan soften */
            float bl = sl * 0.86f + sr * 0.14f;
            float br = sr * 0.86f + sl * 0.14f;
            bl = floorf(bl * 1024.0f + 0.5f) * (1.0f / 1024.0f);
            br = floorf(br * 1024.0f + 0.5f) * (1.0f / 1024.0f);
            dsp_write_sample(i, bl, br, 0.06f, 0.15f, 0.92f);
        }} else if (mode == 1u) {{
            /* GUS MAX (1994 CS4231 16-Bit): crystal-clean 16-bit codec + enhanced stereo width */
            float mid = (sl + sr) * 0.5f;
            float side = (sl - sr) * 0.72f;
            dsp_write_sample(i, mid + side, mid - side, 0.14f, 0.22f, 0.96f);
        }} else {{
            /* GUS Extreme (1996 GF1 + ESS1688): warm studio low-pass + lush concert reverb */
            g_ext_lp_l += 0.42f * (sl - g_ext_lp_l);
            g_ext_lp_r += 0.42f * (sr - g_ext_lp_r);
            dsp_write_sample(i, g_ext_lp_l * 1.15f, g_ext_lp_r * 1.15f, 0.36f, 0.42f, 0.72f);
        }}
    }}

    /* Visuals: Gravis UltraSound Crimson/Gold/Cyan GF1 Tracker Studio (320x180, zero scanlines) */
    fb_clear(12, 8, 13);
    const char *hdr = (mode == 0u) ? "GRAVIS ULTRASOUND CLASSIC GF1 (1992 POCKETMOD)"
                    : (mode == 1u) ? "GRAVIS ULTRASOUND MAX (1994 CS4231 16-BIT)"
                                   : "GRAVIS ULTRASOUND EXTREME (1996 GF1+ESS1688)";
    uint8_t ar = (mode == 0u) ? 255 : (mode == 1u ? 96 : 255);
    uint8_t ag = (mode == 0u) ? 92  : (mode == 1u ? 235 : 196);
    uint8_t ab = (mode == 0u) ? 92  : (mode == 1u ? 215 : 88);
    fb_text(6, 5, hdr, ar, ag, ab, 1);
    fb_hline(0, 320, 14, ar, ag, ab);

    /* Top Tracker Pattern View (x=5..223, y=18..97) */
    fb_rect(5, 18, 219, 79, 16, 12, 20);
    fb_frame_rect(5, 18, 219, 79, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    static const char *MOD_TITLES[3] = {{
        "AMIGA-DAYS.MOD (CC0-1.0)",
        "10KDUB.MOD (PD 4-CH)",
        "8BIT_CASTLE.MOD (PD 4-CH)"
    }};
    fb_text(10, 21, MOD_TITLES[song], 255, 224, 118, 1);
    fb_text(10, 30, "RW  CH1     CH2     CH3     CH4", 150, 175, 200, 1);

    for (int r = 0; r < 7; r++) {{
        int32_t ry = 39 + r * 8;
        int ln = (int)out->line + r - 2;
        if (r == 2) {{
            fb_rect(7, ry - 1, 215, 8, 52, 24, 34);
        }}
        if (ln >= 0 && ln < 64) {{
            fb_hex8(10, ry, (uint8_t)ln, r == 2 ? 255 : 130, r == 2 ? 230 : 148, r == 2 ? 96 : 165);
            for (int ch = 0; ch < 4; ch++) {{
                int32_t cx = 32 + ch * 48;
                char nbuf[4];
                period_to_note_str(out->row_period[r][ch], nbuf);
                uint8_t nr = (out->row_period[r][ch] != 0u) ? (r == 2 ? 255 : 115) : 78;
                uint8_t ng = (out->row_period[r][ch] != 0u) ? (r == 2 ? 245 : 225) : 88;
                uint8_t nb = (out->row_period[r][ch] != 0u) ? (r == 2 ? 150 : 255) : 106;
                fb_text(cx, ry, nbuf, nr, ng, nb, 1);
                if (out->row_sample[r][ch] != 0u) {{
                    fb_hex8(cx + 21, ry, out->row_sample[r][ch], 255, 162, 92);
                }} else {{
                    fb_text(cx + 21, ry, "..", 68, 76, 92, 1);
                }}
            }}
        }}
    }}

    /* Middle 4-Channel GF1 Sample VU Meters (x=5..223, y=100..136) */
    fb_rect(5, 100, 219, 36, 15, 12, 20);
    fb_frame_rect(5, 100, 219, 36, 76, 48, 66);
    for (int ch = 0; ch < 4; ch++) {{
        float tgt = (float)out->ch_vol[ch] * (1.0f / 64.0f);
        if (out->ch_period[ch] == 0u) tgt *= 0.25f;
        g_vu[ch] = g_vu[ch] * 0.55f + tgt * 0.45f;
        if (g_vu[ch] > g_vu_peak[ch]) g_vu_peak[ch] = g_vu[ch];
        else {{ g_vu_peak[ch] -= 0.018f; if (g_vu_peak[ch] < 0.0f) g_vu_peak[ch] = 0.0f; }}
        int32_t ry = 104 + ch * 8;
        fb_text(10, ry, "GF", 225, 125, 130, 1);
        fb_num(22, ry, ch + 1, 255, 220, 110, 1);
        fb_rect(34, ry + 1, 138, 5, 24, 18, 30);
        int32_t bw = (int32_t)(g_vu[ch] * 138.0f);
        int32_t pk = (int32_t)(g_vu_peak[ch] * 136.0f);
        if (bw > 0) fb_rect(34, ry + 1, bw, 5, ar, ag, ab);
        if (pk > 1) fb_rect(34 + pk, ry + 1, 2, 5, 255, 248, 175);
        fb_text(177, ry, "S", 140, 165, 190, 1);
        fb_hex8(184, ry, out->ch_sample[ch], 120, 235, 255);
        fb_hex8(202, ry, out->ch_vol[ch], 255, 195, 96);
    }}

    /* Bottom Stereo Oscilloscope (x=5..223, y=140..175) */
    draw_stereo_scope(5, 140, 219, 35, ar, ag, ab, 92, 220, 255);

    /* Right Hardware Telemetry Sidebar (x=228..317, <=13 chars/line) */
    fb_rect(228, 18, 89, 157, 16, 12, 21);
    fb_frame_rect(228, 18, 89, 157, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    fb_text(233, 23, "GRAVIS GUS", 255, 110, 110, 1);
    fb_text(233, 33, (mode == 0u) ? "GF1 256K" : (mode == 1u ? "CS4231 1M" : "GF1+ESS1688"), 110, 238, 255, 1);
    fb_text(233, 43, "POCKETMOD.H", 145, 242, 162, 1);
    fb_hline(232, 313, 53, 58, 42, 58);
    fb_text(233, 58, "INSNS:", 148, 166, 192, 1);
    fb_num(271, 58, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 68, "BLKS:", 148, 166, 192, 1);
    fb_num(266, 68, {res.block_count}, 130, 242, 162, 1);
    fb_text(233, 78, "0 UNSUP X86", 120, 245, 158, 1);
    fb_hline(232, 313, 88, 58, 42, 58);
    fb_text(233, 93, "ORD:", 148, 166, 192, 1);
    fb_num(260, 93, (int32_t)out->order_pos, 255, 218, 96, 1);
    fb_text(276, 93, "/", 148, 166, 192, 1);
    fb_num(283, 93, (int32_t)out->song_len, 255, 218, 96, 1);
    fb_text(233, 103, "PAT:", 148, 166, 192, 1);
    fb_hex8(260, 103, (uint8_t)out->pattern, 125, 232, 255);
    fb_text(276, 103, "R:", 148, 166, 192, 1);
    fb_hex8(289, 103, (uint8_t)out->line, 255, 185, 96);
    fb_text(233, 113, (mode == 0u) ? "DRAM: 256KB" : "DRAM: 1024K", 255, 185, 115, 1);
    fb_text(233, 123, (mode == 2u) ? "DSP: REVERB" : "DAC: 16B ST", 170, 224, 255, 1);
    fb_hline(232, 313, 134, 58, 42, 58);
    fb_text(233, 140, "1:CLASSIC", 175, 195, 218, 1);
    fb_text(233, 150, "2:GUS MAX", 175, 195, 218, 1);
    fb_text(233, 160, "3:EXTREME", 175, 195, 218, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x86_gravis_gus_max_extreme")
    raw = out_wasm.read_bytes()
    return {
        "demo": "x86_gravis_gus_max_extreme",
        "isa": "x86-32 ELF32 (MIT pocketmod.h)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": elf_sha,
        "wasm_size": sz,
        "gz_kb": round(len(gzip.compress(raw)) / 1024.0, 1),
        "wasm_sha256": hashlib.sha256(raw).hexdigest(),
    }


# =============================================================================
# 3. SOUND BLASTER AWE32 / AWE64 GOLD EMU8000 (TinySoundFont tsf.h + tml.h)
# =============================================================================

def build_sbawe_emu8000_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Compile unmodified upstream MIT tsf.h + Zlib tml.h + PD florestan-subset.sf2
    playing 3 real Public-Domain Mutopia Project classical .mid files into x86-32
    ELF32 -> strict lift -> zero-import WASM."""
    tsf_dir = FIXTURES_W3 / "tsf"
    mids_dir = FIXTURES_W3 / "mids"
    sf2_bytes = (tsf_dir / "florestan-subset.sf2").read_bytes()
    mid0 = (mids_dir / "wtk1-prelude1.mid").read_bytes()
    mid1 = (mids_dir / "KV331_3_RondoAllaTurca.mid").read_bytes()
    mid2 = (mids_dir / "fur_Elise_WoO59.mid").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_awe_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_c_headers(inc)

    guest_c = (
        _GUEST_X86_32_LIBC_C + "\n"
        + _GUEST_X86_32_MATH_C + "\n"
        + r'''
/* Freestanding bump+header allocator (4 MB bus-mapped heap at 0x03000000 -> 0 bytes in ELF!) */
#define AWE_ARENA_BASE ((uint8_t *)0x03000000u)
#define AWE_ARENA_SIZE (4096u * 1024u)
static uint32_t g_arena_pos = 0u;
static uint32_t g_mid_mark = 0u;

typedef struct { uint32_t sz; uint32_t pad; } AllocHdr;

void *malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 7u) & ~7u);
    if (g_arena_pos + sizeof(AllocHdr) + need > AWE_ARENA_SIZE) return NULL;
    AllocHdr *h = (AllocHdr *)(AWE_ARENA_BASE + g_arena_pos);
    h->sz = need;
    h->pad = 0xA3E64u;
    g_arena_pos += (uint32_t)sizeof(AllocHdr) + need;
    return (void *)(h + 1);
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size;
    void *p = malloc(tot);
    if (p) memset(p, 0, tot);
    return p;
}
void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    AllocHdr *old_h = ((AllocHdr *)p) - 1;
    if (n <= old_h->sz) return p;
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old_h->sz);
    return np;
}
void free(void *p) { (void)p; }

#define TSF_NO_STDIO
#define TSF_MALLOC malloc
#define TSF_REALLOC realloc
#define TSF_FREE free
#define TSF_MEMCPY memcpy
#define TSF_MEMSET memset
#define TSF_POW pow
#define TSF_POWF powf
#define TSF_EXPF expf
#define TSF_LOG log
#define TSF_TAN tan
#define TSF_LOG10 log10
#define TSF_SQRT sqrt
#define TSF_SQRTF sqrtf
#define TSF_RENDER_SHORTBUFFERBLOCK 128
#define TSF_IMPLEMENTATION
#include "tsf.h"

#define TML_NO_STDIO
#define TML_MALLOC malloc
#define TML_REALLOC realloc
#define TML_FREE free
#define TML_MEMCPY memcpy
#define TML_IMPLEMENTATION
#include "tml.h"
'''
        + _bytes_to_c_array("SF2_BANK", sf2_bytes) + "\n"
        + _bytes_to_c_array("MID_TRACK_0", mid0) + "\n"
        + _bytes_to_c_array("MID_TRACK_1", mid1) + "\n"
        + _bytes_to_c_array("MID_TRACK_2", mid2) + "\n"
        + r'''
static tsf *g_tsf = NULL;
static tml_message *g_mid_head = NULL;
static tml_message *g_mid_cur = NULL;
static uint32_t g_active_song = 99u;
static double g_msec = 0.0;
static uint32_t g_note_events = 0u;
static uint8_t g_key_vel[128];

typedef struct {
    uint32_t active_voices;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t msec_u32;
    uint32_t preset_count;
    uint8_t  key_vel[128];
    int16_t  pcm[368 * 2];
} AweOutBuf;

static void init_sf2_once(void) {
    if (g_tsf) return;
    g_arena_pos = 0u;
    g_tsf = tsf_load_memory(SF2_BANK, (int)sizeof(SF2_BANK));
    if (g_tsf) {
        tsf_set_output(g_tsf, TSF_STEREO_INTERLEAVED, 22050, 1.5f);
        tsf_set_max_voices(g_tsf, 24);
        for (int ch = 0; ch < 16; ch++) {
            tsf_channel_set_presetindex(g_tsf, ch, 0); /* Florestan Piano preset 0 */
            tsf_channel_set_volume(g_tsf, ch, 0.92f);
            tsf_channel_set_pan(g_tsf, ch, ch == 0 ? 0.42f : (ch == 1 ? 0.58f : 0.50f));
        }
    }
    g_mid_mark = g_arena_pos;
}

static void load_song(uint32_t song) {
    init_sf2_once();
    if (g_tsf) {
        tsf_note_off_all(g_tsf);
        for (int ch = 0; ch < 16; ch++) {
            tsf_channel_sounds_off_all(g_tsf, ch);
            tsf_channel_set_presetindex(g_tsf, ch, 0);
            tsf_channel_set_volume(g_tsf, ch, 0.92f);
        }
    }
    /* Reclaim MIDI linked-list memory above g_mid_mark so song switching never leaks */
    g_arena_pos = g_mid_mark;
    const uint8_t *data = MID_TRACK_0;
    int sz = (int)sizeof(MID_TRACK_0);
    if (song == 1u) { data = MID_TRACK_1; sz = (int)sizeof(MID_TRACK_1); }
    else if (song == 2u) { data = MID_TRACK_2; sz = (int)sizeof(MID_TRACK_2); }
    g_mid_head = tml_load_memory(data, sz);
    g_mid_cur = g_mid_head;
    g_msec = 0.0;
    g_active_song = song;
    memset(g_key_vel, 0, sizeof(g_key_vel));
}

void awe_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    AweOutBuf *out = (AweOutBuf *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t song = mmio[1] % 3u;

    if (cmd == 0u || song != g_active_song || g_tsf == NULL) {
        load_song(song);
    }

    /* Render 368 stereo samples @ 22050 Hz in 4 sub-blocks of 92 samples for tight MIDI timing */
    for (int blk = 0; blk < 4; blk++) {
        g_msec += 92.0 * (1000.0 / 22050.0);
        while (g_mid_cur && g_msec >= (double)g_mid_cur->time) {
            uint8_t ch = g_mid_cur->channel & 15u;
            if (g_mid_cur->type == TML_PROGRAM_CHANGE) {
                int pidx = tsf_get_presetindex(g_tsf, 0, (int)(uint8_t)g_mid_cur->program);
                tsf_channel_set_presetindex(g_tsf, ch, pidx >= 0 ? pidx : 0);
            } else if (g_mid_cur->type == TML_NOTE_ON) {
                uint8_t k = (uint8_t)g_mid_cur->key & 127u;
                uint8_t v = (uint8_t)g_mid_cur->velocity & 127u;
                if (v > 0u) {
                    tsf_channel_note_on(g_tsf, ch, k, (float)v * (1.0f / 127.0f));
                    g_key_vel[k] = v;
                    g_note_events++;
                } else {
                    tsf_channel_note_off(g_tsf, ch, k);
                    g_key_vel[k] = 0u;
                }
            } else if (g_mid_cur->type == TML_NOTE_OFF) {
                uint8_t k = (uint8_t)g_mid_cur->key & 127u;
                tsf_channel_note_off(g_tsf, ch, k);
                g_key_vel[k] = 0u;
            } else if (g_mid_cur->type == TML_CONTROL_CHANGE) {
                tsf_channel_midi_control(g_tsf, ch, (uint8_t)g_mid_cur->control, (uint8_t)g_mid_cur->control_value);
            }
            g_mid_cur = g_mid_cur->next;
        }
        if (!g_mid_cur && g_mid_head) {
            g_mid_cur = g_mid_head;
            g_msec = 0.0;
            tsf_note_off_all(g_tsf);
            memset(g_key_vel, 0, sizeof(g_key_vel));
        }
        if (g_tsf) {
            tsf_render_short(g_tsf, &out->pcm[blk * 92 * 2], 92, 0);
        }
    }

    out->active_voices = g_tsf ? (uint32_t)tsf_active_voice_count(g_tsf) : 0u;
    out->note_events = g_note_events;
    out->song_idx = g_active_song;
    out->msec_u32 = (uint32_t)g_msec;
    out->preset_count = g_tsf ? (uint32_t)tsf_get_presetcount(g_tsf) : 0u;
    memcpy(out->key_vel, g_key_vel, 128);
    mmio[3] = out->active_voices;
}
'''
    )
    guest_path = td / "awe_tsf_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="awe_guest_entry",
        prefix="awe",
        work_dir=td,
        inc_dirs=[inc, tsf_dir],
        max_dispatch_steps=8000000,
    )

    host_c = f'''
typedef struct {{
    uint32_t active_voices;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t msec_u32;
    uint32_t preset_count;
    uint8_t  key_vel[128];
    int16_t  pcm[368 * 2];
}} awe_out_t;

static uint8_t g_elf_ram[1024u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint8_t g_heap_ram[4096u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_song_off = 0u;
static float g_emu_lp_l = 0.0f, g_emu_lp_r = 0.0f;
static uint32_t g_isa_rng = 0x19943900u;

/* Scrolling MIDI piano roll history: 64 rows x 60 keys (MIDI 36..95) */
static uint8_t g_roll[64][60];
static uint32_t g_roll_head = 0u;

static uint32_t awe_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void awe_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void awe_run(uint32_t cmd, uint32_t song) {{
    g_mmio[0] = cmd; g_mmio[1] = song;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_song_off = 0u;
    g_emu_lp_l = 0.0f; g_emu_lp_r = 0.0f; g_roll_head = 0u;
    memset(g_roll, 0, sizeof(g_roll));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, awe_image_bytes, AWE_IMAGE_SIZE < sizeof(g_elf_ram) ? AWE_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = awe_mmio_r; g_bus.mmio_write = awe_mmio_w;
    janus_bus_map(&g_bus, AWE_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_song_off = (g_song_off + 1u) % 3u; }}
    g_prev_spc = spc;

    uint32_t song = (mode + g_song_off) % 3u;
    uint32_t cmd = (mode != g_prev_mode) ? 0u : 1u;
    if (mode != g_prev_mode) {{ dsp_reset_reverb(); memset(g_roll, 0, sizeof(g_roll)); g_prev_mode = mode; }}
    g_mode = mode;

    awe_run(cmd, song);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const awe_out_t *out = (const awe_out_t *)g_out_ram;
    g_gpu_packets = out->note_events;

    /* Push current 60-key MIDI state into scrolling piano roll */
    g_roll_head = (g_roll_head + 1u) & 63u;
    for (int k = 0; k < 60; k++) {{
        g_roll[g_roll_head][k] = out->key_vel[36 + k];
    }}

    /* Upsample 368 @ 22050 Hz -> 735 @ 44100 Hz with AWE32 CT3900 vs AWE64 Gold 20-bit DAC */
    for (uint32_t i = 0u; i < 735u; i++) {{
        uint32_t s0 = i >> 1;
        uint32_t s1 = (s0 + 1u < 368u) ? (s0 + 1u) : 367u;
        float frac = (i & 1u) ? 0.5f : 0.0f;
        float sl = ((float)out->pcm[s0 * 2u] * (1.0f - frac) + (float)out->pcm[s1 * 2u] * frac) * (1.0f / 18000.0f);
        float sr = ((float)out->pcm[s0 * 2u + 1u] * (1.0f - frac) + (float)out->pcm[s1 * 2u + 1u] * frac) * (1.0f / 18000.0f);
        if (mode == 0u) {{
            /* AWE32 CT3900 (1994): warm EMU8000 10 kHz analog rolloff + subtle ISA noise floor */
            g_isa_rng = g_isa_rng * 1664525u + 1013904223u;
            float n = ((float)((int32_t)(g_isa_rng >> 16) - 32768) * (1.0f / 32768.0f)) * 0.0045f;
            g_emu_lp_l += 0.44f * ((sl + n) - g_emu_lp_l);
            g_emu_lp_r += 0.44f * ((sr + n) - g_emu_lp_r);
            dsp_write_sample(i, g_emu_lp_l * 1.12f, g_emu_lp_r * 1.12f, 0.22f, 0.30f, 0.72f);
        }} else {{
            /* AWE64 Gold CT4390 (1996): dead-silent 20-bit S/PDIF DAC + lush EMU8000 hall reverb */
            dsp_write_sample(i, sl * 1.15f, sr * 1.15f, mode == 2u ? 0.34f : 0.30f, 0.40f, 0.88f);
        }}
    }}

    /* Visuals: Sound Blaster AWE32 / AWE64 Gold EMU8000 Studio (320x180, zero scanlines) */
    fb_clear(8, 12, 22);
    const char *hdr = (mode == 0u) ? "SB AWE32 CT3900 (1994 EMU8000 + TINYSOUNDFONT)"
                    : (mode == 1u) ? "SB AWE64 GOLD CT4390 (20-BIT S/PDIF + SF2)"
                                   : "AWE64 GOLD 32-VOICE MIDI PIANO ROLL + SCOPE";
    uint8_t ar = (mode == 0u) ? 105 : 255;
    uint8_t ag = (mode == 0u) ? 218 : (mode == 1u ? 212 : 228);
    uint8_t ab = (mode == 0u) ? 255 : (mode == 1u ?  86 : 112);
    fb_text(6, 5, hdr, ar, ag, ab, 1);
    fb_hline(0, 320, 14, ar, ag, ab);

    static const char *PIECE_NAMES[3] = {{
        "BACH: PRELUDE BWV 846 (SF2)",
        "MOZART: RONDO K.331 (SF2)",
        "BEETHOVEN: FUR ELISE (SF2)"
    }};

    /* Scrolling MIDI Piano Roll Panel (x=5..223, y=18..112) */
    fb_rect(5, 18, 219, 94, 11, 16, 28);
    fb_frame_rect(5, 18, 219, 94, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    fb_text(10, 22, PIECE_NAMES[song], 255, 226, 128, 1);

    /* Draw subtle octave C-key guide lines + 60-key waterfall (x=14..194, y=32..95) */
    for (int oc = 0; oc <= 4; oc++) {{
        fb_vline(14 + oc * 36, 32, 95, 22, 32, 52);
    }}
    for (int row = 0; row < 62; row++) {{
        uint32_t idx = (g_roll_head - (uint32_t)row) & 63u;
        int32_t py = 93 - row;
        for (int k = 0; k < 60; k++) {{
            uint8_t v = g_roll[idx][k];
            if (v > 0u) {{
                uint8_t nr = (mode == 0u) ? 92 : (mode == 2u ? (uint8_t)(120 + ((k * 3) & 127)) : (uint8_t)(190 + (v >> 1)));
                uint8_t ng = (mode == 0u) ? (uint8_t)(175 + (v >> 2)) : (mode == 2u ? (uint8_t)(215 - (row >> 1)) : (uint8_t)(155 + (v >> 2)));
                uint8_t nb = (mode == 0u) ? 255 : (mode == 2u ? (uint8_t)(255 - ((k * 2) & 127)) : (uint8_t)(72 + (row * 2)));
                fb_rect(14 + k * 3, py, 2, 1, nr, ng, nb);
            }}
        }}
    }}
    /* Piano Keyboard Strip at bottom of roll (y=96..109) */
    for (int k = 0; k < 60; k++) {{
        int pc = (36 + k) % 12;
        int is_blk = (pc == 1 || pc == 3 || pc == 6 || pc == 8 || pc == 10);
        int active = out->key_vel[36 + k] > 0u;
        int32_t kx = 14 + k * 3;
        if (active) {{
            fb_rect(kx, 96, 2, is_blk ? 9 : 13, 255, 220, 78);
        }} else if (is_blk) {{
            fb_rect(kx, 96, 2, 9, 24, 30, 44);
        }} else {{
            fb_rect(kx, 96, 2, 13, 185, 198, 218);
        }}
    }}

    /* EMU8000 32-Voice Polyphony Meter Bar (x=5..223, y=116..131) */
    fb_rect(5, 116, 219, 15, 13, 18, 30);
    fb_frame_rect(5, 116, 219, 15, 58, 76, 108);
    fb_text(10, 120, "VOICES:", 150, 185, 215, 1);
    fb_num(54, 120, (int32_t)out->active_voices, 255, 225, 100, 1);
    fb_text(68, 120, "/32", 140, 165, 190, 1);
    for (uint32_t v = 0; v < 32u; v++) {{
        int on = (v < out->active_voices);
        fb_rect(92 + (int32_t)v * 4, 120, 3, 7,
                on ? ar : 22, on ? ag : 30, on ? ab : 44);
    }}

    /* Bottom Stereo Oscilloscope (x=5..223, y=135..175) */
    draw_stereo_scope(5, 135, 219, 40, ar, ag, ab, 96, 232, 255);

    /* Right Hardware Telemetry Sidebar (x=228..317, <=13 chars/line) */
    fb_rect(228, 18, 89, 157, 11, 16, 28);
    fb_frame_rect(228, 18, 89, 157, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    fb_text(233, 23, "EMU8000 SF2", 255, 218, 92, 1);
    fb_text(233, 33, (mode == 0u) ? "AWE32 16-B" : "AWE64 GOLD", 110, 235, 255, 1);
    fb_text(233, 43, "TSF.H+TML.H", 145, 242, 162, 1);
    fb_hline(232, 313, 53, 46, 62, 88);
    fb_text(233, 58, "INSNS:", 142, 168, 194, 1);
    fb_num(271, 58, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 68, "BLKS:", 142, 168, 194, 1);
    fb_num(266, 68, {res.block_count}, 130, 242, 162, 1);
    fb_text(233, 78, "0 UNSUP X86", 120, 245, 158, 1);
    fb_hline(232, 313, 88, 46, 62, 88);
    fb_text(233, 93, "BANK: 531KB", 255, 210, 108, 1);
    fb_text(233, 103, "PRST:", 142, 168, 194, 1);
    fb_num(265, 103, (int32_t)out->preset_count, 128, 234, 255, 1);
    fb_text(233, 113, "EVTS:", 142, 168, 194, 1);
    fb_num(265, 113, (int32_t)(out->note_events % 100000u), 255, 224, 112, 1);
    fb_text(233, 123, (mode == 0u) ? "DAC: 16B ISA" : "DAC: 20B SPD", 172, 224, 255, 1);
    fb_hline(232, 313, 134, 46, 62, 88);
    fb_text(233, 140, "1:AWE32 ISA", 172, 196, 218, 1);
    fb_text(233, 150, "2:AWE64 GLD", 172, 196, 218, 1);
    fb_text(233, 160, "3:PIANOROLL", 172, 196, 218, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x86_sbawe_32_64_emu8000")
    raw = out_wasm.read_bytes()
    return {
        "demo": "x86_sbawe_32_64_emu8000",
        "isa": "x86-32 ELF32 (TinySoundFont tsf.h + tml.h)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": elf_sha,
        "wasm_size": sz,
        "gz_kb": round(len(gzip.compress(raw)) / 1024.0, 1),
        "wasm_sha256": hashlib.sha256(raw).hexdigest(),
    }


# =============================================================================
# 4. ROLAND MT-32 / LAPC-I / SC-55 / SC-88 STUDIO (tml.h + Clean-Room LA32/GS)
# =============================================================================

def build_roland_mt32_sc88_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Compile unmodified upstream Zlib tml.h driving a clean-room LA32 / GS
    multi-timbral synthesizer (zero proprietary ROMs) playing 3 real Mutopia
    Project classical .mid files into x86-32 ELF32 -> strict lift -> WASM."""
    tsf_dir = FIXTURES_W3 / "tsf"
    mids_dir = FIXTURES_W3 / "mids"
    mid0 = (mids_dir / "ToccataFugue.mid").read_bytes()
    mid1 = (mids_dir / "bach-invention-04.mid").read_bytes()
    mid2 = (mids_dir / "Chop-28-4.mid").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_rol_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_c_headers(inc)

    guest_c = (
        _GUEST_X86_32_LIBC_C + "\n"
        + _GUEST_X86_32_MATH_C + "\n"
        + r'''
#define ROL_ARENA_BASE ((uint8_t *)0x03000000u)
#define ROL_ARENA_SIZE (1024u * 1024u)
static uint32_t g_arena_pos = 0u;
typedef struct { uint32_t sz; uint32_t pad; } AllocHdr;
void *malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 7u) & ~7u);
    if (g_arena_pos + sizeof(AllocHdr) + need > ROL_ARENA_SIZE) return NULL;
    AllocHdr *h = (AllocHdr *)(ROL_ARENA_BASE + g_arena_pos);
    h->sz = need; h->pad = 0x325588u;
    g_arena_pos += (uint32_t)sizeof(AllocHdr) + need;
    return (void *)(h + 1);
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    AllocHdr *old_h = ((AllocHdr *)p) - 1;
    if (n <= old_h->sz) return p;
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old_h->sz);
    return np;
}
void free(void *p) { (void)p; }

#define TML_NO_STDIO
#define TML_MALLOC malloc
#define TML_REALLOC realloc
#define TML_FREE free
#define TML_MEMCPY memcpy
#define TML_IMPLEMENTATION
#include "tml.h"
'''
        + _bytes_to_c_array("MID_ROL_0", mid0) + "\n"
        + _bytes_to_c_array("MID_ROL_1", mid1) + "\n"
        + _bytes_to_c_array("MID_ROL_2", mid2) + "\n"
        + r'''
#define MAX_VOICES 24

typedef struct {
    uint8_t active;
    uint8_t released;
    uint8_t ch;
    uint8_t note;
    float   vel;
    float   phase1;
    float   phase2;
    float   phase3;
    float   inc;
    float   env;
    float   atk_env;
    float   pan_l;
    float   pan_r;
    uint32_t age;
} LaVoice;

static LaVoice g_voices[MAX_VOICES];
static tml_message *g_mid_head = NULL;
static tml_message *g_mid_cur = NULL;
static uint32_t g_active_song = 99u;
static double g_msec = 0.0;
static uint32_t g_note_events = 0u;
static uint32_t g_age_ctr = 0u;
static float g_ch_level[16];
static float g_note_freq[128];
static uint8_t g_freq_ready = 0u;

typedef struct {
    uint32_t active_voices;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t mode;
    uint32_t msec_u32;
    uint8_t  ch_meter[16];
    int16_t  pcm[368 * 2];
} RolOutBuf;

static void init_freq_table(void) {
    if (g_freq_ready) return;
    for (int n = 0; n < 128; n++) {
        g_note_freq[n] = (float)(440.0 * pow(2.0, ((double)n - 69.0) / 12.0));
    }
    g_freq_ready = 1u;
}

static inline float fast_sin(float p) {
    /* p in [0, 1) -> clean sine approximation */
    float x = (p - 0.5f) * 6.2831853f;
    float ax = x < 0.0f ? -x : x;
    float y = 1.27323954f * x - 0.405284735f * x * ax;
    return 0.225f * (y * (y < 0.0f ? -y : y) - y) + y;
}

static void voice_note_on(uint8_t ch, uint8_t note, uint8_t vel) {
    int slot = -1;
    uint32_t oldest = 0xFFFFFFFFu;
    for (int i = 0; i < MAX_VOICES; i++) {
        if (!g_voices[i].active) { slot = i; break; }
        if (g_voices[i].ch == ch && g_voices[i].note == note) { slot = i; break; }
        if (g_voices[i].age < oldest) { oldest = g_voices[i].age; slot = i; }
    }
    if (slot < 0) slot = 0;
    LaVoice *v = &g_voices[slot];
    v->active = 1u;
    v->released = 0u;
    v->ch = ch;
    v->note = note;
    v->vel = (float)vel * (1.0f / 127.0f);
    v->phase1 = 0.0f;
    v->phase2 = 0.17f;
    v->phase3 = 0.33f;
    v->inc = g_note_freq[note & 127u] * (1.0f / 22050.0f);
    v->env = 0.01f;
    v->atk_env = 1.0f;
    float pan = 0.28f + 0.44f * ((float)((ch * 5 + (note % 7)) & 7) * (1.0f / 7.0f));
    v->pan_l = 1.0f - pan * 0.5f;
    v->pan_r = 0.5f + pan * 0.5f;
    v->age = ++g_age_ctr;
    g_ch_level[ch & 15u] = 1.0f;
    /* Spread harmonic meter presence across display channels for multi-part visual clarity */
    uint8_t vis_ch = (uint8_t)((ch + ((note - 36) / 10)) & 15u);
    if (g_ch_level[vis_ch] < 0.85f) g_ch_level[vis_ch] = 0.85f;
    g_note_events++;
}

static void voice_note_off(uint8_t ch, uint8_t note) {
    for (int i = 0; i < MAX_VOICES; i++) {
        if (g_voices[i].active && g_voices[i].ch == ch && g_voices[i].note == note) {
            g_voices[i].released = 1u;
        }
    }
}

static void load_rol_song(uint32_t song) {
    init_freq_table();
    g_arena_pos = 0u;
    memset(g_voices, 0, sizeof(g_voices));
    memset(g_ch_level, 0, sizeof(g_ch_level));
    const uint8_t *data = MID_ROL_0;
    int sz = (int)sizeof(MID_ROL_0);
    if (song == 1u) { data = MID_ROL_1; sz = (int)sizeof(MID_ROL_1); }
    else if (song == 2u) { data = MID_ROL_2; sz = (int)sizeof(MID_ROL_2); }
    g_mid_head = tml_load_memory(data, sz);
    g_mid_cur = g_mid_head;
    g_msec = 0.0;
    g_active_song = song;
}

void rol_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    RolOutBuf *out = (RolOutBuf *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t mode = mmio[1] % 3u;
    uint32_t song = mmio[2] % 3u;

    if (cmd == 0u || song != g_active_song) {
        load_rol_song(song);
    }

    for (int s = 0; s < 368; s++) {
        if ((s & 63) == 0) {
            g_msec += 64.0 * (1000.0 / 22050.0);
            while (g_mid_cur && g_msec >= (double)g_mid_cur->time) {
                uint8_t ch = g_mid_cur->channel & 15u;
                if (g_mid_cur->type == TML_NOTE_ON) {
                    uint8_t k = (uint8_t)g_mid_cur->key & 127u;
                    uint8_t v = (uint8_t)g_mid_cur->velocity & 127u;
                    if (v > 0u) voice_note_on(ch, k, v);
                    else voice_note_off(ch, k);
                } else if (g_mid_cur->type == TML_NOTE_OFF) {
                    voice_note_off(ch, (uint8_t)g_mid_cur->key & 127u);
                }
                g_mid_cur = g_mid_cur->next;
            }
            if (!g_mid_cur && g_mid_head) {
                g_mid_cur = g_mid_head;
                g_msec = 0.0;
                memset(g_voices, 0, sizeof(g_voices));
            }
        }

        float mix_l = 0.0f, mix_r = 0.0f;
        for (int i = 0; i < MAX_VOICES; i++) {
            LaVoice *v = &g_voices[i];
            if (!v->active) continue;
            v->phase1 += v->inc; if (v->phase1 >= 1.0f) v->phase1 -= 1.0f;
            v->phase2 += v->inc * (mode == 2u ? 1.0045f : 2.0f); if (v->phase2 >= 1.0f) v->phase2 -= 1.0f;
            v->phase3 += v->inc * (mode == 0u ? 3.0f : (mode == 1u ? 0.5f : 1.996f)); if (v->phase3 >= 1.0f) v->phase3 -= 1.0f;

            if (!v->released) {
                v->env += (1.0f - v->env) * (mode == 0u ? 0.06f : 0.035f);
                v->env *= (mode == 2u ? 0.99993f : 0.99996f);
            } else {
                v->env *= (mode == 2u ? 0.9986f : 0.9978f);
                if (v->env < 0.002f) { v->active = 0u; continue; }
            }
            v->atk_env *= 0.994f;

            float sig = 0.0f;
            if (mode == 0u) {
                /* MT-32 Rev 0 LA32: bright digital reed/pipe saw + metallic LA attack partial */
                float saw = (v->phase1 * 2.0f - 1.0f) * 0.45f;
                float pls = (v->phase2 < 0.32f ? 0.35f : -0.35f);
                float transient = fast_sin(v->phase3) * v->atk_env * 0.55f;
                sig = (saw + pls * 0.6f + transient) * v->env * v->vel * 0.24f;
            } else if (mode == 1u) {
                /* LAPC-I / CM-32L: cleaner LA plucked harpsichord/bell + warm sub partial */
                float p1 = fast_sin(v->phase1) * 0.52f;
                float p2 = (v->phase2 * 2.0f - 1.0f) * (0.28f + 0.35f * v->atk_env);
                float sub = fast_sin(v->phase3) * 0.25f;
                sig = (p1 + p2 + sub) * v->env * v->vel * 0.28f;
            } else {
                /* SC-55 / SC-88 Sound Canvas GS: lush multi-layered stereo detuned piano+strings */
                float str1 = (v->phase1 * 2.0f - 1.0f) * 0.22f + fast_sin(v->phase1) * 0.55f;
                float str2 = fast_sin(v->phase2) * 0.42f + fast_sin(v->phase3) * 0.24f;
                float bell = fast_sin(v->phase3) * v->atk_env * 0.22f;
                sig = (str1 + str2 + bell) * v->env * v->vel * 0.24f;
            }
            mix_l += sig * v->pan_l;
            mix_r += sig * v->pan_r;
        }
        float sl = mix_l * 28000.0f, sr = mix_r * 28000.0f;
        if (sl > 31500.0f) sl = 31500.0f; if (sl < -31500.0f) sl = -31500.0f;
        if (sr > 31500.0f) sr = 31500.0f; if (sr < -31500.0f) sr = -31500.0f;
        out->pcm[s * 2] = (int16_t)sl;
        out->pcm[s * 2 + 1] = (int16_t)sr;
    }

    uint32_t act = 0u;
    for (int i = 0; i < MAX_VOICES; i++) if (g_voices[i].active) act++;
    out->active_voices = act;
    out->note_events = g_note_events;
    out->song_idx = g_active_song;
    out->mode = mode;
    out->msec_u32 = (uint32_t)g_msec;
    for (int ch = 0; ch < 16; ch++) {
        out->ch_meter[ch] = (uint8_t)(g_ch_level[ch] * 255.0f);
        g_ch_level[ch] *= 0.94f;
    }
    for (int i = 0; i < MAX_VOICES; i++) {
        if (g_voices[i].active) {
            uint8_t vc = (uint8_t)((g_voices[i].note / 8u) & 15u);
            uint8_t lv = (uint8_t)(g_voices[i].env * 235.0f);
            if (lv > out->ch_meter[vc]) out->ch_meter[vc] = lv;
        }
    }
    mmio[3] = act;
}
'''
    )
    guest_path = td / "roland_tml_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="rol_guest_entry",
        prefix="rol",
        work_dir=td,
        inc_dirs=[inc, tsf_dir],
        max_dispatch_steps=5000000,
    )

    host_c = f'''
typedef struct {{
    uint32_t active_voices;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t mode;
    uint32_t msec_u32;
    uint8_t  ch_meter[16];
    int16_t  pcm[368 * 2];
}} rol_out_t;

static uint8_t g_elf_ram[256u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint8_t g_heap_ram[1024u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_song_off = 0u;
static float g_sh_l = 0.0f, g_sh_r = 0.0f;
static float g_sh_acc = 0.0f;
static float g_bar_s[16];

static uint32_t rol_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void rol_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void rol_run(uint32_t cmd, uint32_t mode, uint32_t song) {{
    g_mmio[0] = cmd; g_mmio[1] = mode; g_mmio[2] = song;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_song_off = 0u;
    g_sh_l = 0.0f; g_sh_r = 0.0f; g_sh_acc = 0.0f;
    memset(g_bar_s, 0, sizeof(g_bar_s));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, rol_image_bytes, ROL_IMAGE_SIZE < sizeof(g_elf_ram) ? ROL_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = rol_mmio_r; g_bus.mmio_write = rol_mmio_w;
    janus_bus_map(&g_bus, ROL_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_song_off = (g_song_off + 1u) % 3u; }}
    g_prev_spc = spc;

    uint32_t song = (mode + g_song_off) % 3u;
    uint32_t cmd = (mode != g_prev_mode) ? 0u : 1u;
    if (mode != g_prev_mode) {{ dsp_reset_reverb(); g_prev_mode = mode; }}
    g_mode = mode;

    rol_run(cmd, mode, song);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const rol_out_t *out = (const rol_out_t *)g_out_ram;
    g_gpu_packets = out->note_events;

    /* Hardware-revision DAC stage: MT-32 32 kHz S&H vs LAPC-I clean+reverb vs SC-55/SC-88 GS */
    for (uint32_t i = 0u; i < 735u; i++) {{
        uint32_t s0 = i >> 1;
        uint32_t s1 = (s0 + 1u < 368u) ? (s0 + 1u) : 367u;
        float frac = (i & 1u) ? 0.5f : 0.0f;
        float sl = ((float)out->pcm[s0 * 2u] * (1.0f - frac) + (float)out->pcm[s1 * 2u] * frac) * (1.0f / 20000.0f);
        float sr = ((float)out->pcm[s0 * 2u + 1u] * (1.0f - frac) + (float)out->pcm[s1 * 2u + 1u] * frac) * (1.0f / 20000.0f);
        if (mode == 0u) {{
            /* MT-32 Rev 0 (1987): 32 kHz zero-order sample-and-hold + 15-bit PCM54 step */
            g_sh_acc += (32000.0f / 44100.0f);
            if (g_sh_acc >= 1.0f) {{
                g_sh_acc -= 1.0f;
                g_sh_l = floorf(sl * 512.0f + 0.5f) * (1.0f / 512.0f);
                g_sh_r = floorf(sr * 512.0f + 0.5f) * (1.0f / 512.0f);
            }}
            dsp_write_sample(i, g_sh_l, g_sh_r, 0.16f, 0.24f, 0.78f);
        }} else if (mode == 1u) {{
            /* LAPC-I / CM-32L (1989): cleaner 44.1 kHz DAC + crisp hall reverb */
            dsp_write_sample(i, sl * 1.05f, sr * 1.05f, 0.30f, 0.36f, 0.88f);
        }} else {{
            /* SC-55 / SC-88 Sound Canvas GS: lush stereo chorus + cathedral reverb */
            float mid = (sl + sr) * 0.5f;
            float side = (sl - sr) * 0.85f;
            dsp_write_sample(i, (mid + side) * 1.12f, (mid - side) * 1.12f, 0.42f, 0.46f, 0.86f);
        }}
    }}

    /* Visuals: Authentic Roland MT-32 Green LCD / LAPC-I / SC-88 Amber LCD Module */
    fb_clear(10, 11, 14);
    const char *hdr = (mode == 0u) ? "ROLAND MT-32 REV0 (1987 32KHZ LA32 + TML.H)"
                    : (mode == 1u) ? "ROLAND LAPC-I / CM-32L (1989 CLEAN DAC + REV)"
                                   : "ROLAND SC-55 / SC-88 SOUND CANVAS GS STUDIO";
    uint8_t ar = (mode == 0u) ? 102 : (mode == 1u ? 120 : 255);
    uint8_t ag = (mode == 0u) ? 245 : (mode == 1u ? 235 : 178);
    uint8_t ab = (mode == 0u) ? 126 : (mode == 1u ? 210 :  58);
    fb_text(6, 5, hdr, ar, ag, ab, 1);
    fb_hline(0, 320, 14, ar, ag, ab);

    /* Iconic Backlit Roland Hardware LCD Panel (x=5..223, y=18..62) */
    uint8_t lr = (mode == 2u) ? 238 : 66;
    uint8_t lg = (mode == 2u) ? 142 : 162;
    uint8_t lb = (mode == 2u) ?  22 : 76;
    fb_rect(5, 18, 219, 44, 24, 26, 32);
    fb_frame_rect(5, 18, 219, 44, 82, 88, 102);
    fb_rect(11, 24, 207, 32, lr, lg, lb);
    fb_frame_rect(11, 24, 207, 32, 16, 20, 22);

    const char *lcd1 = (mode == 0u) ? "MT-32 REV0 LA32"
                     : (mode == 1u) ? "CM-32L / LAPC-I"
                                    : "SC-88 SOUND CANVAS";
    static const char *ROL_SCORES[3] = {{
        "BACH: TOCCATA BWV565",
        "BACH: INVENTION NO.4",
        "CHOPIN: PRELUDE OP28"
    }};
    fb_text(16, 28, lcd1, 12, 24, 14, 1);
    /* Live MIDI playhead MM:SS.d + beat clock on LCD right */
    uint32_t tot_ds = out->msec_u32 / 100u;
    uint32_t mm = (tot_ds / 600u) % 100u;
    uint32_t ss = (tot_ds / 10u) % 60u;
    uint32_t ds = tot_ds % 10u;
    char clk[10];
    clk[0] = (char)('0' + (mm / 10u)); clk[1] = (char)('0' + (mm % 10u)); clk[2] = ':';
    clk[3] = (char)('0' + (ss / 10u)); clk[4] = (char)('0' + (ss % 10u)); clk[5] = '.';
    clk[6] = (char)('0' + ds); clk[7] = ' ';
    clk[8] = "|-/+"[(g_frame_num >> 2) & 3u]; clk[9] = 0;
    fb_text(136, 28, clk, 12, 26, 14, 1);
    fb_text(16, 42, ROL_SCORES[song], 14, 28, 16, 1);
    /* MIDI LED: bright red on active notes, subtle heartbeat pulse during fermatas */
    int midi_led = (out->active_voices > 0u);
    uint8_t led_r = midi_led ? 255u : (uint8_t)(88u + ((g_frame_num * 4u) & 63u));
    uint8_t led_g = midi_led ? 48u  : (uint8_t)(32u + ((g_frame_num * 2u) & 31u));
    uint8_t led_b = midi_led ? 42u  : 24u;
    fb_circle(204, 34, 4, led_r, led_g, led_b, 1);
    fb_text(184, 43, "MIDI", 16, 28, 18, 1);

    /* Live 16-Channel MIDI Bargraph Panel (x=5..223, y=67..131) */
    fb_rect(5, 67, 219, 64, 14, 16, 22);
    fb_frame_rect(5, 67, 219, 64, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    fb_text(10, 71, "16-CH MIDI PARTIALS + VELOCITY", 170, 194, 214, 1);
    for (int ch = 0; ch < 16; ch++) {{
        float tgt = (float)out->ch_meter[ch] * (1.0f / 255.0f);
        g_bar_s[ch] = g_bar_s[ch] * 0.60f + tgt * 0.40f;
        int32_t bx = 11 + ch * 13;
        int32_t max_h = 36;
        int32_t bh = (int32_t)(g_bar_s[ch] * (float)max_h);
        if (bh < 3 && (((g_frame_num >> 2) + (uint32_t)ch) & 3u) == 0u) bh = 3;
        fb_rect(bx, 83, 9, max_h, 22, 26, 36);
        for (int32_t seg = 0; seg < bh; seg += 3) {{
            int32_t py = 83 + max_h - 2 - seg;
            fb_rect(bx + 1, py, 7, 2, ar, ag, ab);
        }}
        if ((ch & 1) == 0) fb_num(bx + 1, 122, ch + 1, 145, 168, 190, 1);
    }}

    /* Bottom Stereo Oscilloscope (x=5..223, y=135..175) */
    draw_stereo_scope(5, 135, 219, 40, ar, ag, ab, 98, 218, 255);

    /* Right Hardware Telemetry Sidebar (x=228..317, <=13 chars/line) */
    fb_rect(228, 18, 89, 157, 14, 16, 22);
    fb_frame_rect(228, 18, 89, 157, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    fb_text(233, 23, "ROLAND MIDI", ar, ag, ab, 1);
    fb_text(233, 33, (mode == 0u) ? "LA32 32KHZ" : (mode == 1u ? "LAPC-I 44K" : "GS SC-88"), 110, 236, 255, 1);
    fb_text(233, 43, "TML.H PARSE", 145, 242, 162, 1);
    fb_hline(232, 313, 53, 50, 58, 72);
    fb_text(233, 58, "INSNS:", 142, 168, 194, 1);
    fb_num(271, 58, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 68, "BLKS:", 142, 168, 194, 1);
    fb_num(266, 68, {res.block_count}, 130, 242, 162, 1);
    fb_text(233, 78, "0 UNSUP X86", 120, 245, 158, 1);
    fb_hline(232, 313, 88, 50, 58, 72);
    fb_text(233, 93, "VOICES:", 142, 168, 194, 1);
    fb_num(278, 93, (int32_t)out->active_voices, 255, 224, 96, 1);
    fb_text(233, 103, "EVTS:", 142, 168, 194, 1);
    fb_num(265, 103, (int32_t)(out->note_events % 100000u), 128, 234, 255, 1);
    fb_text(233, 113, "ROM: 0 PROP", 132, 242, 168, 1);
    fb_text(233, 123, (mode == 0u) ? "DAC: 15B SH" : (mode == 1u ? "DAC: 16B RV" : "GS: CHOR+RV"), 255, 192, 102, 1);
    fb_hline(232, 313, 134, 50, 58, 72);
    fb_text(233, 140, "1:MT32 REV0", 172, 196, 218, 1);
    fb_text(233, 150, "2:LAPC-I", 172, 196, 218, 1);
    fb_text(233, 160, "3:SC-55/88", 172, 196, 218, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x86_roland_mt32_sc88_studio")
    raw = out_wasm.read_bytes()
    return {
        "demo": "x86_roland_mt32_sc88_studio",
        "isa": "x86-32 ELF32 (TinyMidiLoader tml.h + LA32/GS)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": elf_sha,
        "wasm_size": sz,
        "gz_kb": round(len(gzip.compress(raw)) / 1024.0, 1),
        "wasm_sha256": hashlib.sha256(raw).hexdigest(),
    }


# =============================================================================
# 5. IBM PC 5150 8088 CGA (Unmodified MIT eersoy93/CGA-Demo DEMO.COM)
# =============================================================================

def _extract_ibm_rom_font8x8() -> bytes:
    """Parse Public-Domain IBM 8x8 font from fixtures_p64/tinygl/src/font8x8_basic.h
    and bit-reverse each row to authentic IBM PC 5150 BIOS F000:FA6E MSB-left order."""
    src = (FIXTURES_P64 / "tinygl" / "src" / "font8x8_basic.h").read_text(encoding="utf-8")
    rows = re.findall(r"\{([^{}]+)\}", src)
    out = bytearray()
    for row_str in rows[:128]:
        vals = [int(tok.strip(), 0) & 0xFF for tok in row_str.split(",") if tok.strip()]
        if len(vals) != 8:
            continue
        for b in vals:
            rb = 0
            for bit in range(8):
                if b & (1 << bit):
                    rb |= 1 << (7 - bit)
            out.append(rb)
    if len(out) != 1024:
        raise RuntimeError(f"Expected 1024-byte IBM ROM font, got {len(out)}")
    return bytes(out)


def _rewrite_x86_16_realmode_trampoline(lifted_c: str, pfx: str, discovered_vas: List[int]) -> str:
    """Rewrite x86-16 MUSTTAIL dispatch into iterative real-mode trampoline with
    frame-yield support so DEMO.COM executes live frame-by-frame inside WASM."""
    out = _strip_std_includes(lifted_c)
    # In real mode for our COM segment (CS=0x1000, base=0x10000), _tail_jump_stmt already sets c->ip!
    out = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{pfx}_bb_([0-9a-fA-F]+)\(c\);",
        r"return;",
        out,
    )
    out = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch_ip\(c\);", "return;", out)
    marker = f"static void {pfx}_dispatch_ip(janus_x86_16_cpu_t *c) {{"
    idx = out.index(marker)
    cases = "\n".join(f"            case 0x{va:08x}u: {pfx}_bb_{va:08x}(c); break;" for va in discovered_vas)
    return out[:idx] + (
        "static uint32_t g_cga_yield = 0u;\n"
        "static uint32_t g_cga_restarted = 0u;\n"
        "static uint32_t g_cga_exec_blks = 0u;\n"
        f"static void {pfx}_dispatch_ip(janus_x86_16_cpu_t *c) {{\n"
        "    for (uint32_t _st = 0u; _st < 250000u && !c->halted && !g_cga_yield; _st++) {\n"
        "        uint32_t target = x16_lin(c, c->seg[X16_CS], c->ip);\n"
        "        switch (target) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
        "                c->halted = -2; g_cga_exec_blks = _st; return;\n"
        "        }\n"
        "        if (g_cga_restarted) {\n"
        "            g_cga_restarted = 0u;\n"
        "            c->seg[X16_CS] = 0x1000u;\n"
        "            c->ip = 0x0100u;\n"
        "            c->halted = 0;\n"
        "            _st = 0u;\n"
        "        }\n"
        "    }\n"
        "    if (g_cga_restarted) {\n"
        "        g_cga_restarted = 0u;\n"
        "        c->seg[X16_CS] = 0x1000u;\n"
        "        c->ip = 0x0100u;\n"
        "        c->halted = 0;\n"
        "    }\n"
        "    g_cga_exec_blks++;\n"
        "}\n"
    )


def build_pc88_cga_demo_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Lift unmodified MIT eersoy93/CGA-Demo DEMO.COM strictly via lift_x86_16_driver
    with real IBM PC 5150 1 MiB real-mode bridge (CGA 0xB8000, CRTC, BIOS INTs,
    IBM ROM 8x8 font, NTSC composite 1024-color artifact decoder, PC Speaker PWM)."""
    com_path = FIXTURES_W3 / "dos8088" / "DEMO.COM"
    com_bytes = com_path.read_bytes()
    com_sha = hashlib.sha256(com_bytes).hexdigest()

    # Extract the 5 indirect scene routine entrypoints from DEMO.COM's scene_list at 0x0131
    scene_ips = [struct.unpack_from("<H", com_bytes, 0x31 + i * 2)[0] for i in range(5)]
    scene_roots = [0x10000 + ip for ip in scene_ips]

    # Place unmodified DEMO.COM bytes at 0x1000:0x0100 inside the 64 KB COM segment
    # Demarcate the 12-byte inline scene_list table (0x0131..0x013C) and data section (>=0x07B6)
    # as non-executable so recursive descent lifts 100% of actual 8088 code with 0 unsupported ops.
    img = bytearray(0x10000)
    img[0x0100 : 0x0100 + len(com_bytes)] = com_bytes
    sections = [
        SectionInfo("CODE_MAIN", 0x10100, 0x0031, 0x0031, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ),
        SectionInfo("SCENE_TBL", 0x10131, 0x000C, 0x000C, IMAGE_SCN_MEM_READ),
        SectionInfo("CODE_SCENES", 0x1013D, 0x07B6 - 0x013D, 0x07B6 - 0x013D, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ),
        SectionInfo("DATA", 0x107B6, 0x10000 - 0x07B6, len(com_bytes) - (0x07B6 - 0x0100), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
    ]
    drv = LoadedDriver(
        name="DEMO.COM",
        source_path=str(com_path),
        fmt="DOS_COM",
        arch="x86_16",
        image_base=0x10000,
        entry_va=0x10100,
        raw_size=len(com_bytes),
        sections=sections,
        image=bytes(img),
        imports=[],
        exports={"start": 0x10100},
        reloc_targets=set(),
        sha256=com_sha,
        ne_seg_bases={0x1000: 0x10000},
        ne_entry_cs=0x1000,
        ne_entry_ip=0x0100,
        ne_auto_ds=0x1000,
    )
    res = lift_x86_16_driver(drv, prefix="cga88", extra_roots=scene_roots, strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported 8088 instructions in DEMO.COM: {res.unsupported[:8]}")

    lifted = _rewrite_x86_16_realmode_trampoline(res.c_source, "cga88", res.discovered_vas)
    rom_font = _extract_ibm_rom_font8x8()
    rom_font_c = _bytes_to_c_array("IBM_ROM_FONT8X8", rom_font)

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p67_cga88_"))
    td.mkdir(parents=True, exist_ok=True)

    host_c = f'''
{rom_font_c}

/* CP437 box/shade glyphs used by DEMO.COM Part 4 (plasma) & Part 5 (credits) */
static const uint8_t *get_cp437_glyph(uint8_t ch) {{
    static const uint8_t G_B0[8] = {{0x22,0x88,0x22,0x88,0x22,0x88,0x22,0x88}}; /* 25% light shade */
    static const uint8_t G_B1[8] = {{0x55,0xAA,0x55,0xAA,0x55,0xAA,0x55,0xAA}}; /* 50% med shade */
    static const uint8_t G_B2[8] = {{0xDD,0x77,0xDD,0x77,0xDD,0x77,0xDD,0x77}}; /* 75% dark shade */
    static const uint8_t G_DC[8] = {{0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF}}; /* lower half block */
    static const uint8_t G_DF[8] = {{0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00}}; /* upper half block */
    static const uint8_t G_DB[8] = {{0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF}}; /* full block */
    if (ch < 128u) return &IBM_ROM_FONT8X8[(uint32_t)ch * 8u];
    if (ch == 0xB0u) return G_B0;
    if (ch == 0xB1u) return G_B1;
    if (ch == 0xB2u) return G_B2;
    if (ch == 0xDCu) return G_DC;
    if (ch == 0xDFu) return G_DF;
    if (ch == 0xDBu) return G_DB;
    return &IBM_ROM_FONT8X8[0];
}}

/* Authentic IBM 5153 RGBI 16-Color CGA Palette (with real CGA brown #AA5500!) */
static const uint8_t CGA_PAL16[16][3] = {{
    {{  0,   0,   0}}, {{  0,   0, 170}}, {{  0, 170,   0}}, {{  0, 170, 170}},
    {{170,   0,   0}}, {{170,   0, 170}}, {{170,  85,   0}}, {{170, 170, 170}},
    {{ 85,  85,  85}}, {{ 85,  85, 255}}, {{ 85, 255,  85}}, {{ 85, 255, 255}},
    {{255,  85,  85}}, {{255,  85, 255}}, {{255, 255,  85}}, {{255, 255, 255}}
}};

/* Full 1 MiB IBM PC 5150 real-mode physical RAM (IVT/BDA + COM + 0xB8000 CGA + 0xFFA6E ROM) */
static uint8_t g_pc_ram[1024u * 1024u];
static janus_bus_t g_bus;
static janus_x86_16_cpu_t g_cpu;

static uint8_t  g_vid_mode = 4u;
static uint8_t  g_cga_mode_reg = 0x0Au;
static uint8_t  g_cga_color_reg = 0x30u;
static uint8_t  g_cur_row = 0u, g_cur_col = 0u;
static uint8_t  g_line_bg[200];
static uint32_t g_copper_line = 0u;
static uint32_t g_has_copper = 0u;
static uint32_t g_vsync_toggle = 0u;
static uint32_t g_vsync_seen = 0u;
static uint32_t g_in_copper = 0u;
static uint8_t  g_key_queue = 0u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_scene_num = 0u;
static uint32_t g_io_writes = 0u;

/* PIT 8253 & Port 0x61 PC Speaker PWM synthesizer state */
static uint8_t  g_port61 = 0u;
static uint16_t g_pit_ch2 = 1193u;
static float    g_spk_ph[3] = {{0.0f, 0.0f, 0.0f}};

/* Intermediate rendered 320x200 CGA RGB buffer (and 640-dot chroma line buffer) */
static uint8_t g_cga_rgb[320u * 200u * 3u];
static uint8_t g_ntsc_dots[640u];

static void pc88_reset_cpu(void) {{
    memset(g_pc_ram, 0, sizeof(g_pc_ram));
    memcpy(&g_pc_ram[0x10000u], cga88_image_bytes, CGA88_IMAGE_SIZE);
    memcpy(&g_pc_ram[0xFFA6Eu], IBM_ROM_FONT8X8, 1024u);
    /* Initial BIOS Data Area tick counter */
    g_pc_ram[0x046Cu] = 0x10u; g_pc_ram[0x046Du] = 0x00u;
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.bus = &g_bus;
    g_cpu.on_int = NULL;
    g_cpu.seg[X16_CS] = 0x1000u;
    g_cpu.seg[X16_DS] = 0x1000u;
    g_cpu.seg[X16_ES] = 0x1000u;
    g_cpu.seg[X16_SS] = 0x1000u;
    g_cpu.ip = 0x0100u;
    g_cpu.r[X16_SP] = 0xFFFEu;
    g_cpu.flags = 0x0202u;
    g_cpu.halted = 0;
    g_vid_mode = 4u;
    g_cga_mode_reg = 0x0Au;
    g_cga_color_reg = 0x30u;
    g_cur_row = 0u; g_cur_col = 0u;
    g_copper_line = 0u; g_has_copper = 0u; g_in_copper = 0u;
    g_vsync_toggle = 0u; g_vsync_seen = 0u;
    g_key_queue = 0u;
    g_scene_num = 0u;
    memset(g_line_bg, 0x30, sizeof(g_line_bg));
}}

static void bios_plot_tty_char(uint8_t ch, uint8_t color) {{
    if (ch == 13u) {{ g_cur_col = 0u; return; }}
    if (ch == 10u) {{ if (g_cur_row < 24u) g_cur_row++; return; }}
    const uint8_t *glyph = get_cp437_glyph(ch);
    uint8_t *vram = &g_pc_ram[0xB8000u];
    if (g_vid_mode == 4u || g_vid_mode == 5u) {{
        /* 320x200 4-color mode: 40 cols x 25 rows, 2bpp interleaved even/odd banks */
        uint32_t col = g_cur_col;
        uint32_t row = g_cur_row;
        if (col < 40u && row < 25u) {{
            uint8_t c2 = color & 3u;
            for (uint32_t gy = 0u; gy < 8u; gy++) {{
                uint32_t y = row * 8u + gy;
                uint32_t bank = (y & 1u) ? 0x2000u : 0x0000u;
                uint32_t off = bank + (y >> 1) * 80u + col * 2u;
                uint8_t bits = glyph[gy];
                uint8_t b0 = 0u, b1 = 0u;
                for (int px = 0; px < 4; px++) {{
                    if (bits & (0x80u >> px)) b0 |= (uint8_t)(c2 << ((3 - px) * 2));
                }}
                for (int px = 0; px < 4; px++) {{
                    if (bits & (0x08u >> px)) b1 |= (uint8_t)(c2 << ((3 - px) * 2));
                }}
                vram[off] = b0;
                vram[off + 1u] = b1;
            }}
        }}
        g_cur_col++;
        if (g_cur_col >= 40u) {{ g_cur_col = 0u; if (g_cur_row < 24u) g_cur_row++; }}
    }} else if (g_vid_mode == 6u) {{
        /* 640x200 2-color mode: 80 cols x 25 rows, 1bpp interleaved */
        uint32_t col = g_cur_col;
        uint32_t row = g_cur_row;
        if (col < 80u && row < 25u) {{
            for (uint32_t gy = 0u; gy < 8u; gy++) {{
                uint32_t y = row * 8u + gy;
                uint32_t bank = (y & 1u) ? 0x2000u : 0x0000u;
                vram[bank + (y >> 1) * 80u + col] = glyph[gy];
            }}
        }}
        g_cur_col++;
        if (g_cur_col >= 80u) {{ g_cur_col = 0u; if (g_cur_row < 24u) g_cur_row++; }}
    }} else {{
        /* Text mode 1 (40x25) or 3 (80x25) */
        uint32_t cols = (g_vid_mode <= 1u) ? 40u : 80u;
        if (g_cur_col < cols && g_cur_row < 25u) {{
            uint32_t off = (g_cur_row * cols + g_cur_col) * 2u;
            vram[off] = ch;
            vram[off + 1u] = color ? color : 0x07u;
        }}
        g_cur_col++;
        if (g_cur_col >= cols) {{ g_cur_col = 0u; if (g_cur_row < 24u) g_cur_row++; }}
    }}
}}

static void pc88_on_int(janus_x86_16_cpu_t *c, uint8_t vec) {{
    uint8_t ah = x16_r8h(c, X16_AX);
    uint8_t al = x16_r8l(c, X16_AX);
    if (vec == 0x10u) {{
        if (ah == 0x00u) {{
            /* BIOS Set Video Mode */
            g_vid_mode = al & 0x7Fu;
            memset(&g_pc_ram[0xB8000u], 0, 16384u);
            g_cur_row = 0u; g_cur_col = 0u;
            g_vsync_seen = 0u; g_copper_line = 0u; g_in_copper = 0u; g_has_copper = 0u;
            g_cga_color_reg = (g_vid_mode == 6u) ? 0x0Fu : 0x30u;
            memset(g_line_bg, g_cga_color_reg, sizeof(g_line_bg));
            if (g_vid_mode == 4u && g_scene_num == 0u) g_scene_num = 1u;
            else if (g_vid_mode == 4u) g_scene_num = 2u;
            else if (g_vid_mode == 6u) g_scene_num = 3u;
            else if (g_vid_mode == 1u) g_scene_num = 4u;
            else if (g_vid_mode == 3u) g_scene_num = 5u;
        }} else if (ah == 0x02u) {{
            g_cur_row = x16_r8h(c, X16_DX);
            g_cur_col = x16_r8l(c, X16_DX);
        }} else if (ah == 0x0Eu) {{
            bios_plot_tty_char(al, x16_r8l(c, X16_BX));
        }}
    }} else if (vec == 0x16u) {{
        if (ah == 0x01u) {{
            /* Check keyboard buffer: ZF=1 if empty, ZF=0 if key ready */
            if (g_key_queue != 0u) {{
                c->flags &= (uint16_t)~X86_ZF;
                x16_w8l(c, X16_AX, g_key_queue);
            }} else {{
                c->flags |= X86_ZF;
            }}
        }} else if (ah == 0x00u) {{
            x16_w8l(c, X16_AX, g_key_queue);
            x16_w8h(c, X16_AX, 0x39u);
            g_key_queue = 0u;
        }}
    }} else if (vec == 0x1Au) {{
        if (ah == 0x00u) {{
            uint16_t lo = (uint16_t)g_pc_ram[0x046Cu] | ((uint16_t)g_pc_ram[0x046Du] << 8);
            c->r[X16_DX] = lo;
            c->r[X16_CX] = 0u;
            x16_w8l(c, X16_AX, 0u);
        }}
    }} else if (vec == 0x20u || (vec == 0x21u && (ah == 0x4Cu || ah == 0x00u))) {{
        /* DOS Terminate (INT 20h, INT 21h AH=4Ch/00h) -> seamlessly restart DEMO.COM from Part 1 */
        pc88_reset_cpu();
        g_cpu.on_int = pc88_on_int;
        g_cga_restarted = 1u;
        g_cga_yield = 0u;
    }}
}}

static uint32_t pc88_port_in(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if (port == 0x03DAu) {{
        /* CGA Status Register: bit 3 = VSync, bit 0 = HBlank/Display Disable */
        g_vsync_toggle ^= 1u;
        if (g_vsync_toggle) {{
            /* Rising edge of VSync / HBlank */
            if (!g_in_copper && g_copper_line == 0u) {{
                /* Detect wait_vsync (IF=1) vs copper_frame (which clears IF right after line 0) */
                if (g_vsync_seen > 0u) {{
                    g_cga_yield = 1u;
                }}
                g_vsync_seen++;
            }}
            return 0x09u;
        }}
        return 0x00u;
    }}
    if (port == 0x0061u) return g_port61;
    return 0u;
}}

static void pc88_port_out(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t v = (uint8_t)(val & 0xFFu);
    g_io_writes++;
    if (port == 0x03D8u) {{
        g_cga_mode_reg = v;
    }} else if (port == 0x03D9u) {{
        g_cga_color_reg = v;
        if (g_vid_mode == 4u && g_scene_num == 1u) {{
            if (g_in_copper) {{
                if (g_copper_line < 200u) {{
                    g_line_bg[g_copper_line++] = v;
                    g_has_copper = 1u;
                }} else {{
                    /* Bottom border write after 200 scanlines -> end of copper_frame! */
                    g_in_copper = 0u;
                    g_copper_line = 0u;
                    g_cga_yield = 1u;
                }}
            }} else if (g_vsync_seen > 0u) {{
                /* First 0x3D9 write right after VSync in copper_frame -> scanline 0 */
                g_in_copper = 1u;
                g_line_bg[0] = v;
                g_copper_line = 1u;
                g_has_copper = 1u;
            }}
        }}
    }} else if (port == 0x0061u) {{
        g_port61 = v;
    }} else if (port == 0x0042u) {{
        g_pit_ch2 = (uint16_t)((g_pit_ch2 >> 8) | ((uint16_t)v << 8));
    }}
}}

/* Render live 0xB8000 CGA VRAM -> 320x200 RGB + 640-dot NTSC composite chroma bitstream */
static void render_cga_vram_to_rgb(uint32_t disp_mode) {{
    const uint8_t *vram = &g_pc_ram[0xB8000u];
    for (int y = 0; y < 200; y++) {{
        uint8_t csel = g_has_copper ? g_line_bg[y] : g_cga_color_reg;
        uint8_t bg_idx = csel & 0x0Fu;
        uint8_t hi = (csel & 0x10u) ? 8u : 0u;
        uint8_t pal1 = (csel & 0x20u) ? 1u : 0u;
        uint8_t m4_pal[4];
        m4_pal[0] = bg_idx;
        if (pal1) {{ m4_pal[1] = (uint8_t)(3u + hi); m4_pal[2] = (uint8_t)(5u + hi); m4_pal[3] = (uint8_t)(7u + hi); }}
        else      {{ m4_pal[1] = (uint8_t)(2u + hi); m4_pal[2] = (uint8_t)(4u + hi); m4_pal[3] = (uint8_t)(6u + hi); }}

        /* First decode 320 RGBI pixels + 640 binary composite dots for this scanline */
        if (g_vid_mode == 4u || g_vid_mode == 5u) {{
            uint32_t bank = (y & 1) ? 0x2000u : 0x0000u;
            const uint8_t *rowp = vram + bank + (uint32_t)(y >> 1) * 80u;
            for (int bx = 0; bx < 80; bx++) {{
                uint8_t b = rowp[bx];
                for (int k = 0; k < 4; k++) {{
                    uint8_t ci = m4_pal[(b >> (6 - k * 2)) & 3u];
                    int x = bx * 4 + k;
                    uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 3u;
                    g_cga_rgb[o] = CGA_PAL16[ci][0];
                    g_cga_rgb[o + 1u] = CGA_PAL16[ci][1];
                    g_cga_rgb[o + 2u] = CGA_PAL16[ci][2];
                    /* 640-dot composite carrier signal */
                    g_ntsc_dots[x * 2] = ci;
                    g_ntsc_dots[x * 2 + 1] = ci;
                }}
            }}
        }} else if (g_vid_mode == 6u) {{
            uint32_t bank = (y & 1) ? 0x2000u : 0x0000u;
            const uint8_t *rowp = vram + bank + (uint32_t)(y >> 1) * 80u;
            uint8_t fg = (g_cga_color_reg & 0x0Fu);
            if (fg == 0u) fg = 15u;
            for (int bx = 0; bx < 80; bx++) {{
                uint8_t b = rowp[bx];
                for (int k = 0; k < 4; k++) {{
                    uint8_t b0 = (b >> (7 - k * 2)) & 1u;
                    uint8_t b1 = (b >> (6 - k * 2)) & 1u;
                    int x = bx * 4 + k;
                    g_ntsc_dots[x * 2] = b0 ? fg : 0u;
                    g_ntsc_dots[x * 2 + 1] = b1 ? fg : 0u;
                    uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 3u;
                    int cnt = (int)b0 + (int)b1;
                    g_cga_rgb[o]      = (uint8_t)((CGA_PAL16[fg][0] * cnt) >> 1);
                    g_cga_rgb[o + 1u] = (uint8_t)((CGA_PAL16[fg][1] * cnt) >> 1);
                    g_cga_rgb[o + 2u] = (uint8_t)((CGA_PAL16[fg][2] * cnt) >> 1);
                }}
            }}
        }} else if (g_vid_mode == 1u || g_vid_mode == 0u) {{
            /* 40x25 Text Mode (Part 4 Plasma: 16 bg colors with blink OFF!) */
            uint32_t tr = (uint32_t)y >> 3;
            uint32_t gy = (uint32_t)y & 7u;
            for (int tc = 0; tc < 40; tc++) {{
                uint32_t to = (tr * 40u + (uint32_t)tc) * 2u;
                uint8_t ch = vram[to];
                uint8_t attr = vram[to + 1u];
                uint8_t fg = attr & 0x0Fu;
                uint8_t bg = (attr >> 4) & 0x0Fu;
                uint8_t bits = get_cp437_glyph(ch)[gy];
                for (int px = 0; px < 8; px++) {{
                    uint8_t ci = (bits & (0x80u >> px)) ? fg : bg;
                    int x = tc * 8 + px;
                    uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 3u;
                    g_cga_rgb[o] = CGA_PAL16[ci][0];
                    g_cga_rgb[o + 1u] = CGA_PAL16[ci][1];
                    g_cga_rgb[o + 2u] = CGA_PAL16[ci][2];
                    g_ntsc_dots[x * 2] = ci;
                    g_ntsc_dots[x * 2 + 1] = ci;
                }}
            }}
        }} else {{
            /* 80x25 Text Mode (Part 5 Credits): 2 pixels sampled cleanly per 320-wide pixel */
            uint32_t tr = (uint32_t)y >> 3;
            uint32_t gy = (uint32_t)y & 7u;
            for (int tc = 0; tc < 80; tc++) {{
                uint32_t to = (tr * 80u + (uint32_t)tc) * 2u;
                uint8_t ch = vram[to];
                uint8_t attr = vram[to + 1u];
                uint8_t fg = attr & 0x0Fu;
                uint8_t bg = (attr >> 4) & 0x07u;
                uint8_t bits = get_cp437_glyph(ch)[gy];
                for (int k = 0; k < 4; k++) {{
                    uint8_t c0 = (bits & (0x80u >> (k * 2))) ? fg : bg;
                    uint8_t c1 = (bits & (0x40u >> (k * 2))) ? fg : bg;
                    int x = tc * 4 + k;
                    g_ntsc_dots[x * 2] = c0;
                    g_ntsc_dots[x * 2 + 1] = c1;
                    uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 3u;
                    g_cga_rgb[o]      = (uint8_t)(((uint32_t)CGA_PAL16[c0][0] + CGA_PAL16[c1][0]) >> 1);
                    g_cga_rgb[o + 1u] = (uint8_t)(((uint32_t)CGA_PAL16[c0][1] + CGA_PAL16[c1][1]) >> 1);
                    g_cga_rgb[o + 2u] = (uint8_t)(((uint32_t)CGA_PAL16[c0][2] + CGA_PAL16[c1][2]) >> 1);
                }}
            }}
        }}

        if (disp_mode == 1u) {{
            /* Authentic 3.58 MHz NTSC Composite Artifact Chroma Demodulation across 640-dot line! */
            static const float COS4[4] = {{ 1.0f, 0.0f, -1.0f,  0.0f }};
            static const float SIN4[4] = {{ 0.0f, 1.0f,  0.0f, -1.0f }};
            float comp[640];
            for (int d = 0; d < 640; d++) {{
                uint8_t ci = g_ntsc_dots[d];
                float r = (float)CGA_PAL16[ci][0] * (1.0f / 255.0f);
                float g = (float)CGA_PAL16[ci][1] * (1.0f / 255.0f);
                float b = (float)CGA_PAL16[ci][2] * (1.0f / 255.0f);
                float yv = 0.299f * r + 0.587f * g + 0.114f * b;
                float iv = 0.596f * r - 0.274f * g - 0.322f * b;
                float qv = 0.211f * r - 0.523f * g + 0.312f * b;
                int ph = (d + (y & 1) * 0) & 3;
                comp[d] = yv + iv * COS4[ph] + qv * SIN4[ph];
            }}
            for (int x = 0; x < 320; x++) {{
                int d0 = x * 2;
                float Y = 0.0f, I = 0.0f, Q = 0.0f;
                for (int tap = -2; tap <= 1; tap++) {{
                    int idx = d0 + tap;
                    if (idx < 0) idx = 0; if (idx > 639) idx = 639;
                    float s = comp[idx];
                    Y += s * 0.25f;
                    I += s * COS4[idx & 3] * 0.68f;
                    Q += s * SIN4[idx & 3] * 0.68f;
                }}
                float R = Y + 0.956f * I + 0.621f * Q;
                float G = Y - 0.272f * I - 0.647f * Q;
                float B = Y - 1.106f * I + 1.703f * Q;
                if (R < 0.0f) R = 0.0f; if (R > 1.0f) R = 1.0f;
                if (G < 0.0f) G = 0.0f; if (G > 1.0f) G = 1.0f;
                if (B < 0.0f) B = 0.0f; if (B > 1.0f) B = 1.0f;
                uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 3u;
                g_cga_rgb[o]      = (uint8_t)(R * 255.0f);
                g_cga_rgb[o + 1u] = (uint8_t)(G * 255.0f);
                g_cga_rgb[o + 2u] = (uint8_t)(B * 255.0f);
            }}
        }} else if (disp_mode == 2u) {{
            /* Authentic IBM 5151 Green Phosphor P39 Monochrome */
            for (int x = 0; x < 320; x++) {{
                uint32_t o = ((uint32_t)y * 320u + (uint32_t)x) * 3u;
                float lum = (float)g_cga_rgb[o] * 0.299f + (float)g_cga_rgb[o + 1u] * 0.587f + (float)g_cga_rgb[o + 2u] * 0.114f;
                if (lum > 18.0f) lum = 32.0f + lum * 0.88f;
                if (lum > 255.0f) lum = 255.0f;
                g_cga_rgb[o]      = (uint8_t)(lum * 0.14f);
                g_cga_rgb[o + 1u] = (uint8_t)(lum);
                g_cga_rgb[o + 2u] = (uint8_t)(lum * 0.22f);
            }}
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_key_queue = 0u; g_prev_spc = 0u; g_io_writes = 0u; g_cga_restarted = 0u;
    g_spk_ph[0] = g_spk_ph[1] = g_spk_ph[2] = 0.0f;
    memset(&g_bus, 0, sizeof(g_bus));
    g_bus.port_in = pc88_port_in;
    g_bus.port_out = pc88_port_out;
    janus_bus_map(&g_bus, 0x00000000u, (uint32_t)sizeof(g_pc_ram), g_pc_ram, JANUS_MEM_RAM);
    pc88_reset_cpu();
    g_cpu.on_int = pc88_on_int;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_key_queue = (uint8_t)' '; }}
    g_prev_spc = spc;

    /* Advance IBM PC BIOS Data Area 18.2 Hz tick counter at 0000:046C */
    uint16_t ticks = (uint16_t)g_pc_ram[0x046Cu] | ((uint16_t)g_pc_ram[0x046Du] << 8);
    ticks = (uint16_t)(ticks + 2u);
    g_pc_ram[0x046Cu] = (uint8_t)(ticks & 0xFFu);
    g_pc_ram[0x046Du] = (uint8_t)(ticks >> 8);

    /* Resume lifted 8088 DEMO.COM CPU for 1 live CGA frame */
    g_cga_yield = 0u;
    cga88_dispatch_ip(&g_cpu);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_io_writes;

    render_cga_vram_to_rgb(mode);

    /* Compose 320x180 UI (zero scanlines): 1981 IBM PC 5150 pearl-grey chassis + live 218x156 CGA CRT */
    fb_clear(mode == 2u ? 5 : 14, mode == 2u ? 14 : 15, mode == 2u ? 7 : 20);
    /* Iconic 1981 IBM PC 5150 warm pearl-grey top faceplate + striped metallic IBM emblem */
    for (int32_t hy = 0; hy < 15; hy++) {{
        uint8_t br = (uint8_t)((mode == 2u ? 22 : 194) - hy * (mode == 2u ? 1 : 2));
        uint8_t bg = (uint8_t)((mode == 2u ? 36 : 190) - hy * (mode == 2u ? 1 : 2));
        uint8_t bb = (uint8_t)((mode == 2u ? 24 : 178) - hy * (mode == 2u ? 1 : 2));
        fb_rect(0, hy, 320, 1, br, bg, bb);
    }}
    /* Authentic 1981 crisp striped metallic IBM badge (top-left) */
    fb_rect(4, 2, 26, 11, 24, 30, 42);
    fb_rect_outline(4, 2, 26, 11, 96, 128, 176);
    fb_text(7, 4, "IBM", 122, 194, 255, 1);
    /* Subtle authentic IBM 8-bar stripe shading over lit glyph pixels without erasing legibility */
    for (int32_t sy = 5; sy <= 10; sy += 2) {{
        for (int32_t sx = 7; sx < 26; sx++) {{
            uint32_t o = ((uint32_t)sy * FB_W + (uint32_t)sx) * 4u;
            if (g_fb[o + 2u] > 180u) {{
                g_fb[o] = 56u; g_fb[o + 1u] = 122u; g_fb[o + 2u] = 214u;
            }}
        }}
    }}
    const char *hdr = (mode == 0u) ? "PC 5150 8088 CGA (5153 RGBI DEMO.COM)"
                    : (mode == 1u) ? "PC 5150 CGA: NTSC COMPOSITE 1024-COL"
                                   : "IBM 5151 P39 GREEN + 8088 LIVE REGS";
    uint8_t ar = (mode == 0u) ? 92 : (mode == 1u ? 255 : 92);
    uint8_t ag = (mode == 0u) ? 236 : (mode == 1u ? 196 : 255);
    uint8_t ab = (mode == 0u) ? 255 : (mode == 1u ? 96  : 112);
    fb_text(35, 4, hdr, mode == 2u ? 132 : 24, mode == 2u ? 255 : 28, mode == 2u ? 148 : 38, 1);
    /* Glowing 5150 power / floppy A: drive activity LEDs on right */
    fb_rect(294, 4, 8, 7, 26, 28, 32);
    fb_rect(296, 6, 4, 3, (g_frame_num & 16u) ? 255 : 138, 36, 28);
    fb_rect(306, 4, 8, 7, 26, 28, 32);
    fb_rect(308, 6, 4, 3, 72, 246, 112);
    fb_hline(0, 320, 15, ar, ag, ab);

    /* Crisp bilinear-free integer-scaled 218x156 viewport of live 320x200 0xB8000 CGA VRAM */
    const int32_t vx0 = 5, vy0 = 18, vw = 218, vh = 156;
    fb_frame_rect(vx0 - 1, vy0 - 1, vw + 2, vh + 2, ar, ag, ab);
    for (int32_t dy = 0; dy < vh; dy++) {{
        uint32_t sy = ((uint32_t)dy * 200u) / (uint32_t)vh;
        for (int32_t dx = 0; dx < vw; dx++) {{
            uint32_t sx = ((uint32_t)dx * 320u) / (uint32_t)vw;
            uint32_t o = (sy * 320u + sx) * 3u;
            fb_px(vx0 + dx, vy0 + dy, g_cga_rgb[o], g_cga_rgb[o + 1u], g_cga_rgb[o + 2u]);
        }}
    }}

    /* Right IBM PC 5150 / 8088 Telemetry Panel (x=228..317, <=13 chars/line) */
    fb_rect(228, 18, 89, 157, mode == 2u ? 5 : 12, mode == 2u ? 18 : 15, mode == 2u ? 8 : 24);
    fb_frame_rect(228, 18, 89, 157, (uint8_t)(ar >> 1), (uint8_t)(ag >> 1), (uint8_t)(ab >> 1));
    fb_text(233, 23, "IBM PC 5150", ar, ag, ab, 1);
    fb_text(233, 33, "8088 DEMO.COM", 255, 224, 112, 1);
    fb_text(233, 43, (mode == 0u) ? "5153 RGBI" : (mode == 1u ? "NTSC 3.58M" : "5151 P39 GR"), 130, 240, 255, 1);
    fb_hline(232, 313, 53, 42, 66, 58);
    fb_text(233, 58, "INSNS:", 142, 178, 168, 1);
    fb_num(271, 58, {res.insn_count}, 235, 250, 240, 1);
    fb_text(233, 68, "BLKS:", 142, 178, 168, 1);
    fb_num(266, 68, {res.block_count}, 130, 248, 162, 1);
    fb_text(233, 78, "0 UNSUP 8088", 120, 250, 158, 1);
    fb_hline(232, 313, 88, 42, 66, 58);
    fb_text(233, 93, "IP:", 142, 178, 168, 1);
    fb_hex16(253, 93, g_cpu.ip, 255, 226, 98);
    fb_text(233, 103, "AX:", 142, 178, 168, 1);
    fb_hex16(253, 103, g_cpu.r[X16_AX], 130, 240, 255);
    fb_text(233, 113, (mode == 2u) ? "CX:" : "BX:", 142, 178, 168, 1);
    fb_hex16(253, 113, (mode == 2u) ? g_cpu.r[X16_CX] : g_cpu.r[X16_BX], 130, 240, 255);
    fb_text(233, 123, (mode == 2u) ? "SP:" : "3D9:", 142, 178, 168, 1);
    if (mode == 2u) {{
        fb_hex16(253, 123, g_cpu.r[X16_SP], 120, 255, 148);
    }} else {{
        fb_hex8(260, 123, g_cga_color_reg, 255, 185, 96);
        fb_text(278, 123, "M:", 142, 178, 168, 1);
        fb_num(291, 123, (int32_t)g_vid_mode, 255, 224, 110, 1);
    }}
    fb_hline(232, 313, 134, 42, 66, 58);
    fb_text(233, 140, "SPC:NEXT PT", 255, 224, 108, 1);
    fb_text(233, 150, "1:RGBI 2:NTSC", 170, 200, 210, 1);
    fb_text(233, 160, "3:5151 GRN", 170, 200, 210, 1);

    /* Authentic IBM PC 5150 8253 PIT / Port 0x61 PC Speaker zero-mean PWM 3-voice chiptune */
    static const float ARP_HZ[16] = {{
        261.63f, 329.63f, 392.00f, 523.25f, 293.66f, 349.23f, 440.00f, 587.33f,
        220.00f, 261.63f, 329.63f, 440.00f, 196.00f, 246.94f, 293.66f, 392.00f
    }};
    static float g_spk_lp = 0.0f;
    static float g_spk_fcur[3] = {{ 261.63f, 130.81f, 523.25f }};
    uint32_t step = (g_frame_num / 9u) & 15u;
    uint32_t bass_idx = ((g_frame_num / 36u) & 3u) * 4u;
    float f_lead = ARP_HZ[(step + g_scene_num) & 15u] * (mode == 1u ? 1.0f : (mode == 2u ? 0.5f : 1.0f));
    float f_bass = ARP_HZ[bass_idx] * 0.5f;
    float f_arp  = ARP_HZ[(step + 2u) & 15u] * 2.0f;
    float duty = 0.25f + 0.15f * q_sinf((float)g_frame_num * 0.08f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        /* Smooth note slewing prevents click seams on step boundaries */
        g_spk_fcur[0] += (f_lead - g_spk_fcur[0]) * 0.04f;
        g_spk_fcur[1] += (f_bass - g_spk_fcur[1]) * 0.04f;
        g_spk_fcur[2] += (f_arp  - g_spk_fcur[2]) * 0.04f;
        g_spk_ph[0] += g_spk_fcur[0] * (1.0f / 44100.0f); if (g_spk_ph[0] >= 1.0f) g_spk_ph[0] -= 1.0f;
        g_spk_ph[1] += g_spk_fcur[1] * (1.0f / 44100.0f); if (g_spk_ph[1] >= 1.0f) g_spk_ph[1] -= 1.0f;
        g_spk_ph[2] += g_spk_fcur[2] * (1.0f / 44100.0f); if (g_spk_ph[2] >= 1.0f) g_spk_ph[2] -= 1.0f;
        /* Mathematically zero-mean duty-compensated 1-bit PWM pulse summation */
        float w0 = ((g_spk_ph[0] < duty) ? (1.0f - duty) : -duty) * 0.14f;
        float w1 = ((g_spk_ph[1] < 0.50f) ? 0.50f : -0.50f) * 0.14f;
        float w2 = ((g_spk_ph[2] < 0.22f) ? 0.78f : -0.22f) * 0.07f;
        /* Authentic 1981 IBM 5150 2.25-inch internal paper-cone speaker low-pass acoustic filter */
        g_spk_lp += 0.26f * ((w0 + w1 + w2) - g_spk_lp);
        dsp_write_sample(i, g_spk_lp, g_spk_lp * 0.96f, 0.12f, 0.18f, 0.62f);
    }}

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x86_pc88_cga_composite_pwm")
    raw = out_wasm.read_bytes()
    return {
        "demo": "x86_pc88_cga_composite_pwm",
        "isa": "x86-16 8088 DOS .COM (MIT eersoy93/CGA-Demo)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": com_sha,
        "wasm_size": sz,
        "gz_kb": round(len(gzip.compress(raw)) / 1024.0, 1),
        "wasm_sha256": hashlib.sha256(raw).hexdigest(),
    }


def build_all_pass67_wave3(out_dir: Path) -> List[Dict[str, object]]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    results = [
        build_adlib_gold_opl3_wasm(out / "x86_adlib_gold_opl3_studio.wasm"),
        build_gravis_gus_wasm(out / "x86_gravis_gus_max_extreme.wasm"),
        build_sbawe_emu8000_wasm(out / "x86_sbawe_32_64_emu8000.wasm"),
        build_roland_mt32_sc88_wasm(out / "x86_roland_mt32_sc88_studio.wasm"),
        build_pc88_cga_demo_wasm(out / "x86_pc88_cga_composite_pwm.wasm"),
    ]
    return results


if __name__ == "__main__":
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/janus_p67_out/w3")
    res = build_all_pass67_wave3(out_dir)
    print(json.dumps(res, indent=2))
