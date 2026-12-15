"""Pass 66: Real unmodified upstream NVIDIA PhysX 5.x (Apache-2.0, physx/LICENSE.md)
3D rigid-body engine with live randomization + Shiny 3dfx Voodoo Glide 2.x FX showcase.

1. NVIDIA PhysX 5.x (x64_physx_rigidbody_3d.wasm):
   Compiles 9 unmodified upstream NVIDIA-Omniverse/PhysX 5.x C++ rigid-body
   narrow-phase contact and PGS solver translation units (GuContactBoxBox.cpp,
   GuContactPlaneBox.cpp, GuContactSphereBox.cpp, GuContactSpherePlane.cpp,
   GuContactSphereSphere.cpp, DyRigidBodyToSolverBody.cpp,
   DyFrictionCorrelation.cpp, DyContactPrep.cpp, DySolverConstraints.cpp) to a
   freestanding x86-64 ELF64 binary and lifts it strictly via lift_x64_driver
   into zero-import WebAssembly. Supports randomized 3D scenarios via
   janus_wasm_set_seed() and Spacebar re-drops across 3 distinct 3D modes.

2. 3dfx Voodoo Glide 2.x Shiny FX Showcase (x86_3dfx_voodoo_glide2x.wasm):
   Compiles a clean-room x86-32 Pentium ELF32 Glide 2.x application issuing
   grGlideInit / grTexFilterMode / grColorCombine / grAlphaBlendFunction /
   grFogMode / grDrawTriangle / grBufferSwap across an SST-1/SST-2 MMIO FIFO
   (0xFA000000), lifted strictly via lift_x86_driver into zero-import WebAssembly.
   Renders bilinear-filtered reflective marble, spherical chrome environment
   mapping, 3 orbiting colored dynamic lights, additive alpha-blended lens flares
   and coronas, exponential hardware depth fog, and a live Software-vs-3dfx
   split-screen comparison mode.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional

from .formats import load_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c

FIXTURES_P66 = Path(__file__).resolve().parent / "fixtures_p66"


def _find_clang() -> str:
    for c in ("/opt/homebrew/opt/llvm/bin/clang", "/usr/local/opt/llvm/bin/clang", shutil.which("clang")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM clang not found")


def _find_clangpp() -> str:
    for c in ("/opt/homebrew/opt/llvm/bin/clang++", "/usr/local/opt/llvm/bin/clang++", shutil.which("clang++")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM clang++ not found")


def _find_lld() -> str:
    for c in ("/opt/homebrew/opt/llvm/bin/ld.lld", "/usr/local/opt/llvm/bin/ld.lld", shutil.which("ld.lld")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM ld.lld not found")


def _find_wasm_ld() -> str:
    for c in ("/opt/homebrew/opt/llvm/bin/wasm-ld", "/usr/local/opt/llvm/bin/wasm-ld", shutil.which("wasm-ld")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM wasm-ld not found")


def _strip_std_includes(src: str) -> str:
    return re.sub(
        r'^\s*#\s*include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio|math)\.h>\s*$',
        "",
        src,
        flags=re.MULTILINE,
    )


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
static float expf_approx(float x) {
    if (x < -12.0f) return 0.0f;
    if (x > 12.0f) x = 12.0f;
    float t = 1.0f + x * 0.0625f;
    t *= t; t *= t; t *= t; t *= t;
    return t;
}
typedef unsigned __int128 u128_t;
__int128 __multi3(__int128 a, __int128 b) {
    uint64_t a0 = (uint64_t)(u128_t)a, a1 = (uint64_t)((u128_t)a >> 64);
    uint64_t b0 = (uint64_t)(u128_t)b, b1 = (uint64_t)((u128_t)b >> 64);
    uint64_t a0l = a0 & 0xFFFFFFFFull, a0h = a0 >> 32;
    uint64_t b0l = b0 & 0xFFFFFFFFull, b0h = b0 >> 32;
    uint64_t p00 = a0l * b0l, p01 = a0l * b0h, p10 = a0h * b0l, p11 = a0h * b0h;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + a0 * b1 + a1 * b0;
    return (__int128)(((u128_t)hi << 64) | (u128_t)lo);
}
'''

_FB_EXTRA_HELPERS_C = r'''
static void fb_hline(int32_t x0, int32_t x1, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x1 > x0) fb_rect(x0, y, x1 - x0, 1, r, g, b);
}
static void fb_vline(int32_t x, int32_t y0, int32_t y1, uint8_t r, uint8_t g, uint8_t b) {
    if (y1 > y0) fb_rect(x, y0, 1, y1 - y0, r, g, b);
}
static void fb_frame_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {
    fb_rect_outline(x0, y0, w, h, r, g, b);
}
static void fb_hex32(int32_t x, int32_t y, uint32_t v, uint8_t r, uint8_t g, uint8_t b, int scale) {
    static const char HEX[17] = "0123456789ABCDEF";
    char buf[9];
    for (int i = 0; i < 8; ++i) buf[i] = HEX[(v >> (28 - i * 4)) & 0xFu];
    buf[8] = '\0';
    fb_text(x, y, buf, r, g, b, scale);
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
'''


def _write_freestanding_cpp_headers(inc: Path) -> None:
    inc.mkdir(parents=True, exist_ok=True)
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef long intptr_t; typedef unsigned long uintptr_t;\n"
        "typedef long ptrdiff_t; typedef unsigned long size_t;\n"
        "#define INT8_MIN (-128)\n#define INT8_MAX 127\n#define UINT8_MAX 255u\n"
        "#define INT16_MIN (-32768)\n#define INT16_MAX 32767\n#define UINT16_MAX 65535u\n"
        "#define INT32_MIN (-2147483647-1)\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n"
        "#define INT64_MIN (-9223372036854775807LL-1)\n#define INT64_MAX 9223372036854775807LL\n"
        "#define UINT64_MAX 18446744073709551615ULL\n",
        encoding="utf-8",
    )
    (inc / "inttypes.h").write_text(
        '#pragma once\n#include <stdint.h>\n#define PRIu64 "llu"\n#define PRId64 "lld"\n#define PRIx64 "llx"\n',
        encoding="utf-8",
    )
    (inc / "stddef.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#ifndef NULL\n#ifdef __cplusplus\n#define NULL nullptr\n#else\n#define NULL ((void*)0)\n#endif\n#endif\n"
        "#define offsetof(t, m) __builtin_offsetof(t, m)\n",
        encoding="utf-8",
    )
    (inc / "float.h").write_text(
        "#pragma once\n"
        "#define FLT_MAX 3.402823466e+38f\n#define FLT_MIN 1.175494351e-38f\n"
        "#define FLT_EPSILON 1.192092896e-07f\n"
        "#define DBL_MAX 1.7976931348623158e+308\n#define DBL_MIN 2.2250738585072014e-308\n",
        encoding="utf-8",
    )
    (inc / "limits.h").write_text(
        "#pragma once\n#include <stdint.h>\n#define CHAR_BIT 8\n#define INT_MAX INT32_MAX\n#define INT_MIN INT32_MIN\n#define UINT_MAX UINT32_MAX\n",
        encoding="utf-8",
    )
    (inc / "math.h").write_text(
        "#pragma once\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "float fabsf(float x); double fabs(double x);\n"
        "float sqrtf(float x); double sqrt(double x);\n"
        "float sinf(float x); double sin(double x);\n"
        "float cosf(float x); double cos(double x);\n"
        "float tanf(float x); double tan(double x);\n"
        "float acosf(float x); double acos(double x);\n"
        "float asinf(float x); double asin(double x);\n"
        "float atanf(float x); double atan(double x);\n"
        "float atan2f(float y, float x); double atan2(double y, double x);\n"
        "float floorf(float x); double floor(double x);\n"
        "float ceilf(float x); double ceil(double x);\n"
        "float powf(float a, float b); double pow(double a, double b);\n"
        "float expf(float x); double exp(double x);\n"
        "float logf(float x); double log(double x);\n"
        "float fmodf(float x, float y); double fmod(double x, double y);\n"
        "#ifdef __cplusplus\n}\n"
        "inline bool _px_isfinite_f(float x) { union { float f; unsigned u; } v; v.f = x; return (v.u & 0x7f800000u) != 0x7f800000u; }\n"
        "inline bool _px_isfinite_d(double x) { union { double d; unsigned long long u; } v; v.d = x; return (v.u & 0x7ff0000000000000ull) != 0x7ff0000000000000ull; }\n"
        "#undef isfinite\n"
        "#define isfinite(x) (sizeof(x)==sizeof(float)?_px_isfinite_f((float)(x)):_px_isfinite_d((double)(x)))\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void *memcpy(void *d, const void *s, size_t n);\n"
        "void *memmove(void *d, const void *s, size_t n);\n"
        "void *memset(void *d, int c, size_t n);\n"
        "int memcmp(const void *a, const void *b, size_t n);\n"
        "size_t strlen(const char *s);\nint strcmp(const char *a, const char *b);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text(
        "#pragma once\n#include <stddef.h>\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "int abs(int x); void *malloc(size_t n); void free(void *p);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdio.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")
    (inc / "stdarg.h").write_text(
        "#pragma once\ntypedef __builtin_va_list va_list;\n"
        "#define va_start(ap, param) __builtin_va_start(ap, param)\n"
        "#define va_end(ap) __builtin_va_end(ap)\n"
        "#define va_arg(ap, type) __builtin_va_arg(ap, type)\n",
        encoding="utf-8",
    )
    (inc / "new").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "inline void* operator new(size_t, void* p) noexcept { return p; }\n"
        "inline void* operator new[](size_t, void* p) noexcept { return p; }\n",
        encoding="utf-8",
    )
    (inc / "cmath").write_text(
        "#pragma once\n#include <math.h>\n"
        "namespace std { using ::fabsf; using ::fabs; using ::sqrtf; using ::sqrt; using ::sinf; using ::cosf; using ::atan2f; using ::acosf; using ::asinf; using ::floorf; using ::ceilf; }\n",
        encoding="utf-8",
    )
    for name, target in (("cstdint", "stdint.h"), ("cstring", "string.h"), ("cstddef", "stddef.h"), ("cfloat", "float.h"), ("climits", "limits.h")):
        (inc / name).write_text(f"#pragma once\n#include <{target}>\n", encoding="utf-8")


# =============================================================================
# 1. REAL UPSTREAM NVIDIA PHYSX 5.x (x64_physx_rigidbody_3d.wasm)
# =============================================================================

_PHYSX_UPSTREAM_CPPS = (
    "source/geomutils/src/contact/GuContactBoxBox.cpp",
    "source/geomutils/src/contact/GuContactPlaneBox.cpp",
    "source/geomutils/src/contact/GuContactSphereBox.cpp",
    "source/geomutils/src/contact/GuContactSpherePlane.cpp",
    "source/geomutils/src/contact/GuContactSphereSphere.cpp",
    "source/lowleveldynamics/src/DyRigidBodyToSolverBody.cpp",
    "source/lowleveldynamics/src/DyFrictionCorrelation.cpp",
    "source/lowleveldynamics/src/DyContactPrep.cpp",
    "source/lowleveldynamics/src/DySolverConstraints.cpp",
)


def build_nvidia_physx5_3d_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Compile unmodified upstream NVIDIA PhysX 5.x C++ rigid-body contact + PGS
    solver into freestanding x86-64 ELF64, lift strictly via lift_x64_driver,
    and package into zero-import WebAssembly with randomized 3D scenes."""
    px = FIXTURES_P66 / "physx"
    if not (px / "LICENSE.md").is_file():
        raise FileNotFoundError(f"Missing PhysX 5.x fixture directory: {px}")

    clangpp = _find_clangpp()
    lld = _find_lld()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p66_physx_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_cpp_headers(inc)

    guest_cpp = r'''
#include <stdint.h>
#include <stddef.h>
#include <math.h>
#include <string.h>
#include <new>

#include "foundation/PxMath.h"
#include "foundation/PxVec3.h"
#include "foundation/PxQuat.h"
#include "foundation/PxTransform.h"
#include "foundation/PxMat33.h"
#include "foundation/PxAtomic.h"
#include "geometry/PxBoxGeometry.h"
#include "geometry/PxSphereGeometry.h"
#include "geometry/PxPlaneGeometry.h"
#include "geomutils/PxContactBuffer.h"
#include "solver/PxSolverDefs.h"

#include "GuContactMethodImpl.h"
#include "DyBodyCoreIntegrator.h"
#include "DyContactPrep.h"
#include "DyCorrelationBuffer.h"
#include "DySolverContext.h"
#include "DySolverConstraintTypes.h"
#include "DyPGS.h"

using namespace physx;
using namespace physx::Dy;
using namespace physx::Gu;

extern "C" {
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
float fabsf(float x) { return x < 0.0f ? -x : x; }
double fabs(double x) { return x < 0.0 ? -x : x; }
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
float floorf(float x) { int32_t i = (int32_t)x; return (float)(x < (float)i ? i - 1 : i); }
float ceilf(float x) { int32_t i = (int32_t)x; return (float)(x > (float)i ? i + 1 : i); }
float sinf(float x) {
    const float TWO_PI = 6.28318530718f;
    const float PI = 3.14159265359f;
    x -= floorf((x + PI) * (1.0f / TWO_PI)) * TWO_PI;
    if (x > 1.57079632679f) x = PI - x;
    else if (x < -1.57079632679f) x = -PI - x;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.00833333f - x2 * 0.00019841f)));
}
float cosf(float x) { return sinf(x + 1.57079632679f); }
void sincosf(float x, float *s, float *c) { *s = sinf(x); *c = cosf(x); }
double sin(double x) { return (double)sinf((float)x); }
double cos(double x) { return (double)cosf((float)x); }
float acosf(float x) {
    if (x < -1.0f) x = -1.0f;
    if (x > 1.0f) x = 1.0f;
    float negate = x < 0.0f ? 1.0f : 0.0f;
    x = fabsf(x);
    float ret = -0.0187293f * x + 0.0742610f;
    ret = ret * x - 0.2121144f;
    ret = ret * x + 1.5707288f;
    ret = ret * sqrtf(1.0f - x);
    ret = ret - 2.0f * negate * ret;
    return negate * 3.14159265f + ret;
}
float asinf(float x) { return 1.57079632679f - acosf(x); }
float atanf(float x) {
    float ax = fabsf(x);
    float a = ax > 1.0f ? 1.0f / ax : ax;
    float a2 = a * a;
    float r = a * (0.9998660f + a2 * (-0.3302995f + a2 * (0.1801410f + a2 * (-0.0851330f + a2 * 0.0208351f))));
    if (ax > 1.0f) r = 1.57079632679f - r;
    return x < 0.0f ? -r : r;
}
float atan2f(float y, float x) {
    if (x > 0.0f) return atanf(y / x);
    if (x < 0.0f) return atanf(y / x) + (y >= 0.0f ? 3.14159265f : -3.14159265f);
    return y > 0.0f ? 1.57079632679f : (y < 0.0f ? -1.57079632679f : 0.0f);
}
void __cxa_pure_virtual() { while (1) {} }
int atexit(void (*)(void)) { return 0; }
int __cxa_atexit(void (*)(void*), void*, void*) { return 0; }
}
void operator delete(void*) noexcept {}
void operator delete(void*, size_t) noexcept {}

namespace physx {
PxI32 PxAtomicAdd(volatile PxI32* val, PxI32 delta) {
    PxI32 v = *val + delta;
    *val = v;
    return v;
}
namespace Dy {
struct SolverExtBody;
void setupFinalizeExtSolverContacts(const PxSolverContactDesc&, const CorrelationBuffer&,
    PxU8*, const SolverExtBody&, const SolverExtBody&, PxReal, PxReal, PxReal, PxReal, PxU8*) {
    // Articulation-only branch; unreachable for RIGID_BODY pairs
    while (1) {}
}
// Forward declarations for upstream DySolverConstraints.cpp / DyRigidBodyToSolverBody.cpp
void copyToSolverBodyData(const PxVec3& linearVelocity, const PxVec3& angularVelocity, PxReal invMass,
    const PxVec3& invInertia, const PxTransform& globalPose, PxReal maxDepenetrationVelocity,
    PxReal maxContactImpulse, PxU32 nodeIndex, PxReal reportThreshold, PxSolverBodyData& data,
    PxU32 lockFlags, PxReal dt, bool gyroscopicForces);
void solveContactBlock(const PxSolverConstraintDesc* PX_RESTRICT desc, const PxU32 constraintCount, SolverContext& cache);
void solveContactConcludeBlock(const PxSolverConstraintDesc* PX_RESTRICT desc, const PxU32 constraintCount, SolverContext& cache);
void solveContact_BStaticBlock(const PxSolverConstraintDesc* PX_RESTRICT desc, const PxU32 constraintCount, SolverContext& cache);
void solveContact_BStaticConcludeBlock(const PxSolverConstraintDesc* PX_RESTRICT desc, const PxU32 constraintCount, SolverContext& cache);
}
}

namespace {

static const uint32_t MAX_BODIES = 22;
static const uint32_t MAX_DESCS = 160;
static const uint32_t MAX_OUT_CONTACTS = 64;

struct PhysXOutBody {
    float px, py, pz;
    float qx, qy, qz, qw;
    float hx, hy, hz;
    uint32_t shape; // 0 = box, 1 = sphere
    uint32_t color;
    float speed;
};

struct PhysXOutContact {
    float x, y, z;
    float nx, ny, nz;
};

struct PhysXOutHeader {
    uint32_t num_bodies;
    uint32_t num_contacts;
    uint32_t num_constraints;
    uint32_t active_seed;
    uint32_t scene_id;
    uint32_t sim_steps;
    float impact_energy;
    uint32_t reserved;
};

struct RigidActor {
    PxTransform pose;
    PxVec3 linVel;
    PxVec3 angVel;
    PxVec3 halfExtents; // box half extents or (r,r,r) for sphere
    PxVec3 invInertia;
    float invMass;
    float restitution;
    uint32_t shape; // 0 = PxBoxGeometry, 1 = PxSphereGeometry
    uint32_t color;
};

struct BumpConstraintAllocator : public PxConstraintAllocator {
    alignas(16) uint8_t cBuf[160 * 1024];
    alignas(16) uint8_t fBuf[32 * 1024];
    uint32_t cOff, fOff;
    void reset() { cOff = 0; fOff = 0; }
    PxU8* reserveConstraintData(const PxU32 byteSize) override {
        uint32_t aligned = (byteSize + 15u) & ~15u;
        if (cOff + aligned > sizeof(cBuf)) return nullptr;
        PxU8* p = cBuf + cOff;
        cOff += aligned;
        return p;
    }
    PxU8* reserveFrictionData(const PxU32 byteSize) override {
        uint32_t aligned = (byteSize + 15u) & ~15u;
        if (fOff + aligned > sizeof(fBuf)) return nullptr;
        PxU8* p = fBuf + fOff;
        fOff += aligned;
        return p;
    }
};

static RigidActor g_actors[MAX_BODIES];
static uint32_t g_num_actors = 0;
static uint32_t g_rng = 0x51A7BEEFu;
static uint32_t g_active_seed = 0x51A7BEEFu;
static uint32_t g_scene_id = 0;
static uint32_t g_sim_steps = 0;
static uint32_t g_last_contacts = 0;
static uint32_t g_last_constraints = 0;
static float g_impact_energy = 0.0f;

alignas(16) static PxSolverBody g_solverBodies[MAX_BODIES + 1];
alignas(16) static PxSolverBodyData g_solverData[MAX_BODIES + 1];
alignas(16) static PxVec3 g_linMot[MAX_BODIES + 1];
alignas(16) static PxVec3 g_angMot[MAX_BODIES + 1];
alignas(16) static PxSolverConstraintDesc g_descs[MAX_DESCS];
static uint8_t g_descTypes[MAX_DESCS];
static PxContactBuffer g_contactBuf;
static CorrelationBuffer g_corrBuf;
alignas(16) static uint8_t g_alloc_storage[sizeof(BumpConstraintAllocator)];
static BumpConstraintAllocator* g_alloc_ptr = nullptr;
static PhysXOutContact g_outContacts[MAX_OUT_CONTACTS];

static uint32_t xorshift32() {
    uint32_t x = g_rng;
    if (x == 0u) x = 0x9E3779B9u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng = x;
    return x;
}

static float randf(float lo, float hi) {
    float u = (float)(xorshift32() & 0xFFFFu) * (1.0f / 65535.0f);
    return lo + (hi - lo) * u;
}

static uint32_t pick_palette(uint32_t idx) {
    static const uint32_t PAL[8] = {
        0x76B900u, // NVIDIA PhysX green
        0x38BDF8u, // electric cyan
        0xF59E0Bu, // amber gold
        0xF43F5Eu, // coral red
        0xA855F7u, // neon violet
        0x10B981u, // emerald
        0xFB923Cu, // tangerine
        0xE2E8F0u  // brushed titanium
    };
    return PAL[idx & 7u];
}

static void add_box(PxVec3 pos, PxQuat q, PxVec3 h, float mass, PxVec3 v, PxVec3 w, float rest, uint32_t col) {
    if (g_num_actors >= MAX_BODIES) return;
    RigidActor& a = g_actors[g_num_actors++];
    a.pose = PxTransform(pos, q.getNormalized());
    a.linVel = v;
    a.angVel = w;
    a.halfExtents = h;
    a.invMass = mass > 0.0f ? (1.0f / mass) : 0.0f;
    if (mass > 0.0f) {
        float sx = 2.0f * h.x, sy = 2.0f * h.y, sz = 2.0f * h.z;
        float ix = (mass / 12.0f) * (sy * sy + sz * sz);
        float iy = (mass / 12.0f) * (sx * sx + sz * sz);
        float iz = (mass / 12.0f) * (sx * sx + sy * sy);
        a.invInertia = PxVec3(1.0f / ix, 1.0f / iy, 1.0f / iz);
    } else {
        a.invInertia = PxVec3(0.0f);
    }
    a.restitution = rest;
    a.shape = 0u;
    a.color = col;
}

static void add_sphere(PxVec3 pos, float r, float mass, PxVec3 v, PxVec3 w, float rest, uint32_t col) {
    if (g_num_actors >= MAX_BODIES) return;
    RigidActor& a = g_actors[g_num_actors++];
    a.pose = PxTransform(pos, PxQuat(PxIdentity));
    a.linVel = v;
    a.angVel = w;
    a.halfExtents = PxVec3(r, r, r);
    a.invMass = mass > 0.0f ? (1.0f / mass) : 0.0f;
    if (mass > 0.0f) {
        float i = 0.4f * mass * r * r;
        a.invInertia = PxVec3(1.0f / i, 1.0f / i, 1.0f / i);
    } else {
        a.invInertia = PxVec3(0.0f);
    }
    a.restitution = rest;
    a.shape = 1u;
    a.color = col;
}

static void build_scene(uint32_t scene_id, uint32_t seed) {
    g_scene_id = scene_id % 3u;
    g_active_seed = seed ? seed : (0x51A7BEEFu ^ (g_scene_id * 0x9E3779B9u));
    g_rng = g_active_seed;
    g_num_actors = 0;
    g_sim_steps = 0;
    g_last_contacts = 0;
    g_last_constraints = 0;
    g_impact_energy = 0.0f;

    uint32_t pal_off = xorshift32() & 7u;

    if (g_scene_id == 0u) {
        // Mode 0: Randomized 3D Tower / Jenga Smash
        uint32_t layers = 4u + (xorshift32() % 2u); // 4 or 5 layers
        float bw = randf(0.46f, 0.56f);
        float bh = randf(0.38f, 0.46f);
        float y = bh;
        for (uint32_t ly = 0; ly < layers; ++ly) {
            uint32_t cols = (ly == layers - 1u) ? 2u : 3u;
            float yaw = (ly & 1u) ? randf(-0.18f, 0.18f) : randf(-0.08f, 0.08f);
            float spacing = bw * 2.08f;
            float x0 = -0.5f * (float)(cols - 1u) * spacing;
            for (uint32_t cx = 0; cx < cols; ++cx) {
                float jx = randf(-0.05f, 0.05f);
                float jz = randf(-0.12f, 0.12f);
                PxQuat q(yaw, PxVec3(0.0f, 1.0f, 0.0f));
                add_box(PxVec3(x0 + (float)cx * spacing + jx, y, jz), q,
                        PxVec3(bw, bh, bw * randf(0.88f, 1.12f)),
                        1.4f, PxVec3(0.0f), PxVec3(0.0f), 0.22f,
                        pick_palette(pal_off + ly + cx));
            }
            y += bh * 2.02f;
        }
        // Heavy randomized PhysX wrecking sphere smashing into the stack
        float ang = randf(-0.45f, 0.45f);
        float side = (xorshift32() & 1u) ? 1.0f : -1.0f;
        float dist = randf(5.4f, 6.4f);
        float sy = randf(1.4f, 2.8f);
        float spd = randf(12.5f, 16.5f);
        PxVec3 sp(side * dist * cosf(ang), sy, dist * sinf(ang));
        PxVec3 dir = (PxVec3(0.0f, sy * 0.72f, 0.0f) - sp).getNormalized();
        add_sphere(sp, randf(0.68f, 0.84f), 9.5f,
                   dir * spd + PxVec3(0.0f, randf(0.8f, 2.0f), 0.0f),
                   PxVec3(randf(-6.0f, 6.0f), randf(-4.0f, 4.0f), randf(-6.0f, 6.0f)),
                   0.52f, 0xF43F5Eu);
        // Optional second high-arc sphere
        add_sphere(PxVec3(-side * randf(3.0f, 4.2f), randf(4.6f, 5.8f), randf(-1.0f, 1.0f)),
                   0.52f, 4.5f,
                   PxVec3(side * randf(5.0f, 7.5f), -1.0f, randf(-1.2f, 1.2f)),
                   PxVec3(0.0f, 3.0f, 0.0f), 0.62f, 0x38BDF8u);
    } else if (g_scene_id == 1u) {
        // Mode 1: Randomized 3D Crate & Chrome Sphere Cascade
        // Central low-pedestal base blocks
        for (uint32_t i = 0; i < 4u; ++i) {
            float a = (float)i * 1.5707963f + randf(-0.2f, 0.2f);
            float r = randf(1.05f, 1.45f);
            add_box(PxVec3(cosf(a) * r, 0.45f, sinf(a) * r),
                    PxQuat(a, PxVec3(0.0f, 1.0f, 0.0f)),
                    PxVec3(0.55f, 0.45f, 0.55f), 2.2f,
                    PxVec3(0.0f), PxVec3(0.0f), 0.30f, pick_palette(pal_off + i));
        }
        // Raining randomized tumbling cubes and bouncing spheres
        for (uint32_t i = 0; i < 14u; ++i) {
            float px = randf(-2.4f, 2.4f);
            float py = 2.0f + (float)i * randf(0.42f, 0.58f);
            float pz = randf(-1.8f, 1.8f);
            PxVec3 vel(randf(-1.8f, 1.8f), randf(-1.5f, 0.5f), randf(-1.6f, 1.6f));
            PxVec3 angv(randf(-5.0f, 5.0f), randf(-5.0f, 5.0f), randf(-5.0f, 5.0f));
            if ((i % 3u) == 0u) {
                add_sphere(PxVec3(px, py, pz), randf(0.38f, 0.54f), 1.8f,
                           vel, angv, 0.68f, pick_palette(pal_off + i + 2u));
            } else {
                PxQuat q(randf(-1.0f, 1.0f), randf(-1.0f, 1.0f), randf(-1.0f, 1.0f), randf(0.3f, 1.0f));
                add_box(PxVec3(px, py, pz), q,
                        PxVec3(randf(0.34f, 0.50f), randf(0.30f, 0.48f), randf(0.34f, 0.50f)),
                        1.3f, vel, angv, 0.32f, pick_palette(pal_off + i));
            }
        }
    } else {
        // Mode 2: Randomized 3D Core Cluster + Off-Center PhysX Blast Impulse
        uint32_t idx = 0;
        for (int gx = -1; gx <= 1; ++gx) {
            for (int gy = 0; gy < 2; ++gy) {
                for (int gz = -1; gz <= 1; ++gz) {
                    if (g_num_actors >= 17u) break;
                    PxVec3 p((float)gx * 0.96f + randf(-0.08f, 0.08f),
                             0.48f + (float)gy * 0.96f + randf(0.0f, 0.06f),
                             (float)gz * 0.96f + randf(-0.08f, 0.08f));
                    PxQuat q(randf(-0.15f, 0.15f), PxVec3(0.0f, 1.0f, 0.0f));
                    if ((idx % 4u) == 2u) {
                        add_sphere(p, 0.46f, 1.6f, PxVec3(0.0f), PxVec3(0.0f), 0.58f, pick_palette(pal_off + idx));
                    } else {
                        add_box(p, q, PxVec3(0.44f, 0.44f, 0.44f), 1.4f, PxVec3(0.0f), PxVec3(0.0f), 0.28f, pick_palette(pal_off + idx));
                    }
                    idx++;
                }
            }
        }
        // Launch a high-speed PhysX sphere into the cluster
        float a = randf(0.0f, 6.283f);
        PxVec3 dir(cosf(a), 0.18f, sinf(a));
        add_sphere(PxVec3(-dir.x * 4.5f, 1.2f, -dir.z * 4.5f), 0.60f, 6.0f,
                   PxVec3(dir.x * 13.0f, 2.5f, dir.z * 13.0f), PxVec3(0.0f, 5.0f, 0.0f), 0.65f, 0xF59E0Bu);
    }
}

static void step_physx_world(float dt) {
    const uint32_t nb = g_num_actors;
    if (nb == 0u) return;

    // Mode 2 triggers a randomized radial PhysX blast impulse on step 14
    if (g_scene_id == 2u && g_sim_steps == 14u) {
        PxVec3 epi(randf(-0.55f, 0.55f), 0.15f, randf(-0.55f, 0.55f));
        for (uint32_t i = 0; i < nb; ++i) {
            PxVec3 d = g_actors[i].pose.p - epi;
            float dist = d.magnitude();
            if (dist < 0.25f) dist = 0.25f;
            PxVec3 dir = d * (1.0f / dist);
            float mag = randf(6.5f, 11.5f) / (0.65f + dist * 0.45f);
            g_actors[i].linVel += PxVec3(dir.x * mag, mag * 1.15f + randf(2.0f, 4.5f), dir.z * mag);
            g_actors[i].angVel += PxVec3(randf(-9.0f, 9.0f), randf(-9.0f, 9.0f), randf(-9.0f, 9.0f));
        }
    }

    const float invDt = 1.0f / dt;
    const PxVec3 gravity(0.0f, -15.5f, 0.0f);

    // 1. Upstream NVIDIA PhysX Dy::bodyCoreComputeUnconstrainedVelocity + Dy::copyToSolverBodyData
    memset(g_solverBodies, 0, sizeof(PxSolverBody) * (nb + 1u));
    memset(g_linMot, 0, sizeof(PxVec3) * (nb + 1u));
    memset(g_angMot, 0, sizeof(PxVec3) * (nb + 1u));

    for (uint32_t i = 0; i < nb; ++i) {
        RigidActor& a = g_actors[i];
        PxVec3 lv = a.linVel;
        PxVec3 av = a.angVel;
        Dy::bodyCoreComputeUnconstrainedVelocity(
            gravity, dt, 0.06f, 0.08f, 1.0f,
            400.0f, 144.0f, lv, av, false);
        Dy::copyToSolverBodyData(
            lv, av, a.invMass, a.invInertia, a.pose,
            -12.0f, PX_MAX_F32, PX_INVALID_NODE, PX_MAX_F32,
            g_solverData[i], 0u, dt, false);
    }

    // Static ground plane solver body at index nb (normal +Y => rotate +X by +90 deg around Z)
    const PxTransform planePose(PxVec3(0.0f, 0.0f, 0.0f), PxQuat(0.0f, 0.0f, 0.70710678f, 0.70710678f));
    const PxTransform32 planePose32(planePose);
    const PxPlaneGeometry planeGeom;
    Dy::copyToSolverBodyData(
        PxVec3(0.0f), PxVec3(0.0f), 0.0f, PxVec3(0.0f), planePose,
        -PX_MAX_F32, PX_MAX_F32, PX_INVALID_NODE, PX_MAX_F32,
        g_solverData[nb], 0u, 0.0f, false);

    // 2. Upstream NVIDIA PhysX Gu::contact* Narrow Phase + Dy::createFinalizeSolverContacts
    if (!g_alloc_ptr) g_alloc_ptr = new (g_alloc_storage) BumpConstraintAllocator();
    BumpConstraintAllocator& g_alloc = *g_alloc_ptr;
    g_alloc.reset();
    uint32_t numDescs = 0u;
    uint32_t outContactCnt = 0u;
    uint32_t totalRawContacts = 0u;
    const Gu::NarrowPhaseParams npParams(0.02f, 0.01f, 1.0f);
    Gu::Cache dummyCache;
    memset(&dummyCache, 0, sizeof(dummyCache));

    auto push_constraint = [&](uint32_t idx0, uint32_t idx1, bool isStatic1, const PxTransform& tf0, const PxTransform& tf1, float rest) {
        if (g_contactBuf.count == 0u || numDescs >= MAX_DESCS) return;
        for (uint32_t k = 0; k < g_contactBuf.count; ++k) {
            PxContactPoint& pt = g_contactBuf.contacts[k];
            pt.staticFriction = 0.58f;
            pt.dynamicFriction = 0.44f;
            pt.restitution = rest;
            pt.maxImpulse = PX_MAX_F32;
            pt.materialFlags = 0u;
            pt.targetVel = PxVec3(0.0f);
            totalRawContacts++;
            if (outContactCnt < MAX_OUT_CONTACTS) {
                g_outContacts[outContactCnt].x = pt.point.x;
                g_outContacts[outContactCnt].y = pt.point.y;
                g_outContacts[outContactCnt].z = pt.point.z;
                g_outContacts[outContactCnt].nx = pt.normal.x;
                g_outContacts[outContactCnt].ny = pt.normal.y;
                g_outContacts[outContactCnt].nz = pt.normal.z;
                outContactCnt++;
            }
        }
        PxSolverConstraintDesc& scd = g_descs[numDescs];
        memset(&scd, 0, sizeof(scd));
        scd.bodyA = &g_solverBodies[idx0];
        scd.bodyB = &g_solverBodies[idx1];
        scd.bodyADataIndex = idx0;
        scd.bodyBDataIndex = idx1;
        scd.linkIndexA = PxSolverConstraintDesc::RIGID_BODY;
        scd.linkIndexB = PxSolverConstraintDesc::RIGID_BODY;

        PxSolverContactDesc cd;
        memset((void*)&cd, 0, sizeof(cd));
        cd.invMassScales.linear0 = 1.0f;
        cd.invMassScales.angular0 = 1.0f;
        cd.invMassScales.linear1 = isStatic1 ? 0.0f : 1.0f;
        cd.invMassScales.angular1 = isStatic1 ? 0.0f : 1.0f;
        cd.desc = &scd;
        cd.body0 = &g_solverBodies[idx0];
        cd.body1 = &g_solverBodies[idx1];
        cd.data0 = &g_solverData[idx0];
        cd.data1 = &g_solverData[idx1];
        cd.bodyFrame0 = tf0;
        cd.bodyFrame1 = tf1;
        cd.bodyState0 = PxSolverContactDesc::eDYNAMIC_BODY;
        cd.bodyState1 = isStatic1 ? PxSolverContactDesc::eSTATIC_BODY : PxSolverContactDesc::eDYNAMIC_BODY;
        cd.contacts = g_contactBuf.contacts;
        cd.numContacts = g_contactBuf.count;
        cd.restDistance = 0.0f;
        cd.maxCCDSeparation = PX_MAX_F32;
        cd.offsetSlop = 0.0f;
        cd.disableStrongFriction = true;

        g_corrBuf.contactPatchCount = 0u;
        g_corrBuf.frictionPatchCount = 0u;
        Dy::createFinalizeSolverContacts(
            cd, g_corrBuf, invDt, dt, -1.6f, 0.04f, 0.025f, 0.2f, g_alloc);
        if (scd.constraint) {
            g_descTypes[numDescs] = *scd.constraint;
            numDescs++;
        }
    };

    // Dynamic vs Static Ground Plane
    for (uint32_t i = 0; i < nb; ++i) {
        RigidActor& a = g_actors[i];
        const PxTransform32 tfA(a.pose);
        g_contactBuf.reset();
        if (a.shape == 0u) {
            const PxBoxGeometry boxG(a.halfExtents);
            if (Gu::contactPlaneBox(planeGeom, boxG, planePose32, tfA, npParams, dummyCache, g_contactBuf, nullptr)) {
                for (uint32_t k = 0; k < g_contactBuf.count; ++k)
                    g_contactBuf.contacts[k].normal = -g_contactBuf.contacts[k].normal;
                push_constraint(i, nb, true, a.pose, planePose, a.restitution);
            }
        } else {
            const PxSphereGeometry sphG(a.halfExtents.x);
            if (Gu::contactSpherePlane(sphG, planeGeom, tfA, planePose32, npParams, dummyCache, g_contactBuf, nullptr)) {
                push_constraint(i, nb, true, a.pose, planePose, a.restitution);
            }
        }
    }

    // Dynamic vs Dynamic pairs (with fast bounding-sphere broadphase cull)
    for (uint32_t i = 0; i < nb; ++i) {
        RigidActor& a = g_actors[i];
        float rA = a.shape == 0u ? a.halfExtents.magnitude() : a.halfExtents.x;
        const PxTransform32 tfA(a.pose);
        for (uint32_t j = i + 1u; j < nb; ++j) {
            RigidActor& b = g_actors[j];
            float rB = b.shape == 0u ? b.halfExtents.magnitude() : b.halfExtents.x;
            float rSum = rA + rB + 0.05f;
            if ((a.pose.p - b.pose.p).magnitudeSquared() > rSum * rSum) continue;

            const PxTransform32 tfB(b.pose);
            g_contactBuf.reset();
            bool hit = false;
            bool swapPair = false;
            if (a.shape == 0u && b.shape == 0u) {
                const PxBoxGeometry gA(a.halfExtents), gB(b.halfExtents);
                hit = Gu::contactBoxBox(gA, gB, tfA, tfB, npParams, dummyCache, g_contactBuf, nullptr);
            } else if (a.shape == 1u && b.shape == 1u) {
                const PxSphereGeometry gA(a.halfExtents.x), gB(b.halfExtents.x);
                hit = Gu::contactSphereSphere(gA, gB, tfA, tfB, npParams, dummyCache, g_contactBuf, nullptr);
            } else if (a.shape == 1u && b.shape == 0u) {
                const PxSphereGeometry gA(a.halfExtents.x);
                const PxBoxGeometry gB(b.halfExtents);
                hit = Gu::contactSphereBox(gA, gB, tfA, tfB, npParams, dummyCache, g_contactBuf, nullptr);
            } else {
                const PxSphereGeometry gB(b.halfExtents.x);
                const PxBoxGeometry gA(a.halfExtents);
                hit = Gu::contactSphereBox(gB, gA, tfB, tfA, npParams, dummyCache, g_contactBuf, nullptr);
                swapPair = true;
            }
            if (hit) {
                float rest = a.restitution > b.restitution ? a.restitution : b.restitution;
                if (swapPair) push_constraint(j, i, false, b.pose, a.pose, rest);
                else push_constraint(i, j, false, a.pose, b.pose, rest);
            }
        }
    }

    // 3. Upstream NVIDIA PhysX PGS Iterative Constraint Solver (4 Position + 2 Velocity Iterations)
    Dy::SolverContext sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.solverBodyArray = g_solverData;
    sctx.mThresholdStreamLength = 0xFFFFFFFu;
    sctx.writeBackIteration = false;

    auto run_pgs_pass = [&](bool doFric, bool conclude) {
        sctx.doFriction = doFric;
        for (uint32_t d = 0; d < numDescs; ++d) {
            if (g_descTypes[d] == DY_SC_TYPE_STATIC_CONTACT) {
                if (conclude) Dy::solveContact_BStaticConcludeBlock(&g_descs[d], 1u, sctx);
                else Dy::solveContact_BStaticBlock(&g_descs[d], 1u, sctx);
            } else {
                if (conclude) Dy::solveContactConcludeBlock(&g_descs[d], 1u, sctx);
                else Dy::solveContactBlock(&g_descs[d], 1u, sctx);
            }
        }
    };

    run_pgs_pass(false, false);
    run_pgs_pass(true, false);
    run_pgs_pass(true, false);
    run_pgs_pass(true, true);

    for (uint32_t i = 0; i < nb; ++i) {
        g_linMot[i] = g_solverBodies[i].linearVelocity;
        g_angMot[i] = g_solverBodies[i].angularState;
    }

    run_pgs_pass(true, false);
    run_pgs_pass(true, false);

    // 4. Upstream NVIDIA PhysX Dy::integrateCore (closed-form quaternion pose integrator)
    float energy = 0.0f;
    for (uint32_t i = 0; i < nb; ++i) {
        Dy::integrateCore(g_linMot[i], g_angMot[i], g_solverBodies[i], g_solverData[i], dt, 0u);
        g_actors[i].pose = g_solverData[i].body2World;
        g_actors[i].linVel = g_solverData[i].linearVelocity + g_solverBodies[i].linearVelocity;
        g_actors[i].angVel = g_solverData[i].angularVelocity + g_solverData[i].sqrtInvInertia * g_solverBodies[i].angularState;
        // Soft arena containment walls so scattered bodies stay nicely in view
        if (g_actors[i].pose.p.x > 6.5f) { g_actors[i].pose.p.x = 6.5f; if (g_actors[i].linVel.x > 0.0f) g_actors[i].linVel.x *= -0.55f; }
        if (g_actors[i].pose.p.x < -6.5f) { g_actors[i].pose.p.x = -6.5f; if (g_actors[i].linVel.x < 0.0f) g_actors[i].linVel.x *= -0.55f; }
        if (g_actors[i].pose.p.z > 6.5f) { g_actors[i].pose.p.z = 6.5f; if (g_actors[i].linVel.z > 0.0f) g_actors[i].linVel.z *= -0.55f; }
        if (g_actors[i].pose.p.z < -6.5f) { g_actors[i].pose.p.z = -6.5f; if (g_actors[i].linVel.z < 0.0f) g_actors[i].linVel.z *= -0.55f; }
        energy += g_actors[i].linVel.magnitudeSquared();
    }

    g_last_contacts = outContactCnt;
    g_last_constraints = numDescs;
    g_impact_energy = (float)totalRawContacts * 0.25f + energy * 0.015f;
    g_sim_steps++;
}

static void export_state() {
    volatile uint8_t* out = (volatile uint8_t*)0x02000000ull;
    PhysXOutHeader hdr;
    hdr.num_bodies = g_num_actors;
    hdr.num_contacts = g_last_contacts;
    hdr.num_constraints = g_last_constraints;
    hdr.active_seed = g_active_seed;
    hdr.scene_id = g_scene_id;
    hdr.sim_steps = g_sim_steps;
    hdr.impact_energy = g_impact_energy;
    hdr.reserved = 0u;
    memcpy((void*)out, &hdr, sizeof(hdr));

    PhysXOutBody* ob = (PhysXOutBody*)(void*)(out + 64u);
    for (uint32_t i = 0; i < g_num_actors; ++i) {
        const RigidActor& a = g_actors[i];
        ob[i].px = a.pose.p.x;
        ob[i].py = a.pose.p.y;
        ob[i].pz = a.pose.p.z;
        ob[i].qx = a.pose.q.x;
        ob[i].qy = a.pose.q.y;
        ob[i].qz = a.pose.q.z;
        ob[i].qw = a.pose.q.w;
        ob[i].hx = a.halfExtents.x;
        ob[i].hy = a.halfExtents.y;
        ob[i].hz = a.halfExtents.z;
        ob[i].shape = a.shape;
        ob[i].color = a.color;
        ob[i].speed = a.linVel.magnitude();
    }
    PhysXOutContact* oc = (PhysXOutContact*)(void*)(out + 64u + MAX_BODIES * sizeof(PhysXOutBody));
    if (g_last_contacts > 0u) {
        memcpy((void*)oc, g_outContacts, g_last_contacts * sizeof(PhysXOutContact));
    }
}

} // anonymous namespace

extern "C" void physx_entry(void) {
    volatile uint32_t* mmio = (volatile uint32_t*)0xE0000000ull;
    uint32_t cmd = mmio[0];
    uint32_t arg1 = mmio[1];
    uint32_t arg2 = mmio[2];
    if (cmd == 0u) {
        build_scene(arg1, arg2);
        // Step 2 warm-up substeps so frame 0 already shows active contact manifolds
        step_physx_world(1.0f / 120.0f);
        step_physx_world(1.0f / 120.0f);
    } else if (cmd == 1u) {
        step_physx_world(1.0f / 90.0f);
        step_physx_world(1.0f / 90.0f);
    }
    export_state();
    mmio[3] = g_last_contacts;
}
'''

    guest_path = td / "physx5_guest.cpp"
    guest_path.write_text(guest_cpp, encoding="utf-8")

    cflags = [
        "--target=x86_64-unknown-linux-gnu", "-march=x86-64", "-msse2",
        "-mno-sse3", "-mno-ssse3", "-mno-sse4.1", "-mno-avx",
        "-fno-vectorize", "-fno-slp-vectorize",
        "-ffunction-sections", "-fdata-sections",
        "-O2", "-fno-builtin", "-fno-math-errno", "-fno-use-cxa-atexit",
        "-fno-exceptions", "-fno-rtti", "-fno-stack-protector",
        "-fno-threadsafe-statics", "-fno-PIC", "-fno-PIE",
        "-nostdinc", "-nostdinc++", "-std=c++14",
        "-Wno-invalid-offsetof", "-DNDEBUG", "-DPX_PHYSX_STATIC_LIB", "-DPX_SIMD_DISABLED=1",
        "-I", str(inc),
        "-I", str(px / "include"),
        "-I", str(px / "source/foundation/include"),
        "-I", str(px / "source/common/include"),
        "-I", str(px / "source/common/src"),
        "-I", str(px / "source/geomutils/include"),
        "-I", str(px / "source/geomutils/src"),
        "-I", str(px / "source/geomutils/src/contact"),
        "-I", str(px / "source/geomutils/src/common"),
        "-I", str(px / "source/lowlevel/api/include"),
        "-I", str(px / "source/lowlevel/software/include"),
        "-I", str(px / "source/lowlevel/common/include"),
        "-I", str(px / "source/lowlevel/common/include/collision"),
        "-I", str(px / "source/lowlevel/common/include/pipeline"),
        "-I", str(px / "source/lowlevel/common/include/utils"),
        "-I", str(px / "source/lowleveldynamics/include"),
        "-I", str(px / "source/lowleveldynamics/src"),
        "-I", str(px / "source/lowleveldynamics/shared"),
    ]

    src_list = [guest_path] + [px / rel for rel in _PHYSX_UPSTREAM_CPPS]
    objs: List[str] = []
    for src in src_list:
        obj = td / f"{src.stem}.o"
        subprocess.run([clangpp] + cflags + ["-c", str(src), "-o", str(obj)], check=True)
        objs.append(str(obj))

    lds = td / "physx5.ld"
    lds.write_text(
        "ENTRY(physx_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00401000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    elf = td / "physx5.elf"
    subprocess.run(
        [lld, "-m", "elf_x86_64", "--gc-sections", "-T", str(lds), "-o", str(elf)] + objs,
        check=True,
    )
    elf_bytes = elf.read_bytes()
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()

    drv = load_driver(elf)
    # Harvest vtable function pointers (BumpConstraintAllocator::reserveConstraintData / reserveFrictionData)
    extra_roots: List[int] = [drv.entry_va]
    text_sec = next(s for s in drv.sections if s.name == ".text")
    t_lo = text_sec.vaddr
    t_hi = t_lo + max(text_sec.vsize, text_sec.raw_size)
    for sec in drv.sections:
        if sec.name in (".rodata", ".data", ".data.rel.ro"):
            off0 = sec.vaddr - drv.image_base
            sz = min(sec.raw_size, len(drv.image) - off0)
            for off in range(0, max(0, sz - 7), 8):
                val = int.from_bytes(drv.image[off0 + off : off0 + off + 8], "little")
                if t_lo <= val < t_hi:
                    extra_roots.append(val)

    res = lift_x64_driver(drv, prefix="phx", strict=True, embed_image=True, extra_seeds=extra_roots)
    if res.unsupported:
        raise RuntimeError(f"Unsupported x86-64 instructions in NVIDIA PhysX 5.x: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);", r"c->rip = 0x\1ull; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+phx_dispatch\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void phx_dispatch(janus_x64_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:016x}ull: B64_{va:016x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static uint32_t g_last_exec_blks = 0u;\n"
        "static void phx_dispatch(janus_x64_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 2500000u && !c->halted; _st++) {\n"
        "        if (c->rip == JANUS_X64_RET_SENTINEL || c->rip == 0xDEAD0000ull) { g_last_exec_blks = _st; return; }\n"
        "        switch (c->rip) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->fault_count++; c->halted = -2; g_last_exec_blks = _st; return;\n"
        "        }\n    }\n    g_last_exec_blks = 2500000u;\n}\n"
    )

    host_c = f'''
typedef struct {{
    uint32_t num_bodies, num_contacts, num_constraints, active_seed;
    uint32_t scene_id, sim_steps;
    float impact_energy;
    uint32_t reserved;
}} phx_hdr_t;

typedef struct {{
    float px, py, pz;
    float qx, qy, qz, qw;
    float hx, hy, hz;
    uint32_t shape;
    uint32_t color;
    float speed;
}} phx_body_t;

typedef struct {{
    float x, y, z;
    float nx, ny, nz;
}} phx_contact_t;

static uint8_t g_elf_ram[2048u * 1024u];
static uint8_t g_stk_ram[128u * 1024u];
static uint8_t g_out_ram[32u * 1024u];
static janus_x64_bus_t g_bus;
static janus_x64_cpu_t g_cpu;
static uint32_t g_mmio[4];

static uint32_t g_prev_scene = 99u;
static uint32_t g_scene_tick = 0u;
static uint32_t g_prev_act = 0u;
static uint32_t g_seed_base = 0x51A7BEEFu;
static uint32_t g_seed_seq = 0u;
static uint32_t g_reseed_pending = 0u;
static float g_zbuf[224u * 164u];
static float g_ph[2] = {{0.0f, 0.0f}};
static float g_hit_env = 0.0f;

static uint32_t next_random_seed(uint32_t scene) {{
    g_seed_seq++;
    uint32_t x = g_seed_base ^ (g_seed_seq * 0x9E3779B9u) ^ (scene * 0x85EBCA6Bu);
    x ^= x >> 16; x *= 0x7FEB352Du; x ^= x >> 15; x *= 0x846CA68Bu; x ^= x >> 16;
    return x ? x : 0xCAFEBABEu;
}}

static uint64_t phx_mmio_r(janus_x64_bus_t *b, uint64_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (uint32_t)((a - 0xE0000000ull) >> 2);
    return (idx < 4u) ? (uint64_t)g_mmio[idx] : 0ull;
}}
static void phx_mmio_w(janus_x64_bus_t *b, uint64_t a, uint64_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (uint32_t)((a - 0xE0000000ull) >> 2);
    if (idx < 4u) g_mmio[idx] = (uint32_t)v;
}}

static void phx_run(uint32_t cmd, uint32_t arg1, uint32_t arg2) {{
    g_mmio[0] = cmd; g_mmio[1] = arg1; g_mmio[2] = arg2;
    g_cpu.r[X64_RSP] = 0x0101F000ull;
    janus_x64_mem_w64(&g_bus, g_cpu.r[X64_RSP], 0xDEAD0000ull);
    g_cpu.rip = 0x{drv.entry_va:016x}ull;
    g_cpu.halted = 0;
    phx_dispatch(&g_cpu);
}}

// 3D viewport: x in [5..223], y in [18..173] (219x156)
#define VP_X0 5
#define VP_Y0 18
#define VP_W 219
#define VP_H 156

static float g_cx, g_cy, g_cz;
static float g_rx, g_ry, g_rz;
static float g_ux, g_uy, g_uz;
static float g_fx, g_fy, g_fz;

static void setup_cam(void) {{
    float dist = 10.4f;
    float cy = q_cosf(g_cam_yaw), sy = q_sinf(g_cam_yaw);
    float cp = q_cosf(g_cam_pitch), sp = q_sinf(g_cam_pitch);
    g_cx = dist * cp * sy;
    g_cy = 2.0f + dist * sp;
    g_cz = dist * cp * cy;
    float tx = 0.0f, ty = 1.65f, tz = 0.0f;
    float dx = tx - g_cx, dy = ty - g_cy, dz = tz - g_cz;
    float il = 1.0f / sqrtf(dx*dx + dy*dy + dz*dz + 1e-6f);
    g_fx = dx * il; g_fy = dy * il; g_fz = dz * il;
    // right = normalize(cross(fwd, (0,1,0)))
    float rx = -g_fz, ry = 0.0f, rz = g_fx;
    float rl = 1.0f / sqrtf(rx*rx + rz*rz + 1e-6f);
    g_rx = rx * rl; g_ry = 0.0f; g_rz = rz * rl;
    // up = cross(right, fwd)
    g_ux = g_ry * g_fz - g_rz * g_fy;
    g_uy = g_rz * g_fx - g_rx * g_fz;
    g_uz = g_rx * g_fy - g_ry * g_fx;
}}

static int project_pt(float wx, float wy, float wz, float *sx, float *sy, float *sz) {{
    float vx = wx - g_cx, vy = wy - g_cy, vz = wz - g_cz;
    float cz = vx * g_fx + vy * g_fy + vz * g_fz;
    if (cz < 0.45f) return 0;
    float cx = vx * g_rx + vy * g_ry + vz * g_rz;
    float cy = vx * g_ux + vy * g_uy + vz * g_uz;
    float f = 192.0f / cz;
    *sx = (float)VP_X0 + (float)VP_W * 0.5f + cx * f;
    *sy = (float)VP_Y0 + (float)VP_H * 0.5f - cy * f;
    *sz = cz;
    return 1;
}}

static void zbuf_tri(float x0, float y0, float z0, float x1, float y1, float z1, float x2, float y2, float z2,
                     uint8_t r, uint8_t g, uint8_t b) {{
    float area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (fabsf(area) < 0.25f) return;
    float invA = 1.0f / area;
    int32_t minx = (int32_t)floorf(x0 < x1 ? (x0 < x2 ? x0 : x2) : (x1 < x2 ? x1 : x2));
    int32_t maxx = (int32_t)ceilf(x0 > x1 ? (x0 > x2 ? x0 : x2) : (x1 > x2 ? x1 : x2));
    int32_t miny = (int32_t)floorf(y0 < y1 ? (y0 < y2 ? y0 : y2) : (y1 < y2 ? y1 : y2));
    int32_t maxy = (int32_t)ceilf(y0 > y1 ? (y0 > y2 ? y0 : y2) : (y1 > y2 ? y1 : y2));
    if (minx < VP_X0) minx = VP_X0;
    if (maxx > VP_X0 + VP_W - 1) maxx = VP_X0 + VP_W - 1;
    if (miny < VP_Y0) miny = VP_Y0;
    if (maxy > VP_Y0 + VP_H - 1) maxy = VP_Y0 + VP_H - 1;
    for (int32_t y = miny; y <= maxy; ++y) {{
        float py = (float)y + 0.5f;
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        for (int32_t x = minx; x <= maxx; ++x) {{
            float px = (float)x + 0.5f;
            float b2 = ((x1 - x0) * (py - y0) - (y1 - y0) * (px - x0)) * invA;
            float b0 = ((x2 - x1) * (py - y1) - (y2 - y1) * (px - x1)) * invA;
            float b1 = 1.0f - b0 - b2;
            if (b0 >= 0.0f && b1 >= 0.0f && b2 >= 0.0f) {{
                float z = b0 * z0 + b1 * z1 + b2 * z2;
                uint32_t zi = row + (uint32_t)(x - VP_X0);
                if (z < g_zbuf[zi]) {{
                    g_zbuf[zi] = z;
                    fb_px(x, y, r, g, b);
                }}
            }}
        }}
    }}
}}

static void draw_physx_floor_and_sky(void) {{
    for (int32_t y = VP_Y0; y < VP_Y0 + VP_H; ++y) {{
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        float sy = ((float)(VP_Y0 + VP_H * 0.5f) - ((float)y + 0.5f)) / 192.0f;
        for (int32_t x = VP_X0; x < VP_X0 + VP_W; ++x) {{
            float sx = (((float)x + 0.5f) - (float)(VP_X0 + VP_W * 0.5f)) / 192.0f;
            float dx = g_fx + sx * g_rx + sy * g_ux;
            float dy = g_fy + sx * g_ry + sy * g_uy;
            float dz = g_fz + sx * g_rz + sy * g_uz;
            if (dy < -0.002f) {{
                float t = -g_cy / dy;
                if (t > 0.45f && t < 38.0f) {{
                    float wx = g_cx + dx * t;
                    float wz = g_cz + dz * t;
                    /* Pass 81: Analytic anisotropic checker + antialiased grid lines (zero horizon moire) */
                    float du = t * 0.009f;
                    float dv = t * 0.016f;
                    float chk = fb_aniso_checker(wx * 0.45f, wz * 0.45f, du, dv);
                    float fog = expf_approx(-t * 0.055f);
                    float fx_line = fabsf(wx * 0.9f - floorf(wx * 0.9f + 0.5f));
                    float fz_line = fabsf(wz * 0.9f - floorf(wz * 0.9f + 0.5f));
                    float gw = 0.032f + t * 0.002f;
                    float gx_a = (fx_line < gw) ? (1.0f - fx_line / gw) : 0.0f;
                    float gz_a = (fz_line < gw) ? (1.0f - fz_line / gw) : 0.0f;
                    float ga = (gx_a > gz_a ? gx_a : gz_a) * (t < 18.0f ? (1.0f - t * 0.052f) : 0.0f);
                    float baseR = 22.0f + 12.0f * chk + 18.0f * ga;
                    float baseG = 30.0f + 14.0f * chk + 32.0f * ga;
                    float baseB = 40.0f + 16.0f * chk + 12.0f * ga;
                    float r = 12.0f + (baseR - 12.0f) * fog;
                    float g = 18.0f + (baseG - 18.0f) * fog;
                    float b = 28.0f + (baseB - 28.0f) * fog;
                    g_zbuf[row + (uint32_t)(x - VP_X0)] = t;
                    fb_px(x, y, (uint8_t)r, (uint8_t)g, (uint8_t)b);
                    continue;
                }}
            }}
            float tsky = (float)(y - VP_Y0) / (float)VP_H;
            uint8_t sr = (uint8_t)(8 + (int32_t)(tsky * 16.0f));
            uint8_t sg = (uint8_t)(14 + (int32_t)(tsky * 22.0f));
            uint8_t sb = (uint8_t)(26 + (int32_t)(tsky * 28.0f));
            g_zbuf[row + (uint32_t)(x - VP_X0)] = 999.0f;
            fb_px(x, y, sr, sg, sb);
        }}
    }}
}}

static void draw_shadow_disc(float wx, float wz, float rad, float height) {{
    float atten = 1.0f / (1.0f + height * 0.35f);
    float sc = rad * (1.0f + height * 0.08f);
    float cx, cy, cz;
    if (!project_pt(wx, 0.01f, wz, &cx, &cy, &cz)) return;
    float pr = sc * 175.0f / cz;
    int32_t rx = (int32_t)pr;
    int32_t ry = (int32_t)(pr * 0.52f);
    if (rx < 2) rx = 2; if (ry < 1) ry = 1;
    if (rx > 34) rx = 34; if (ry > 18) ry = 18;
    int32_t icx = (int32_t)cx, icy = (int32_t)cy;
    for (int32_t dy = -ry; dy <= ry; ++dy) {{
        int32_t py = icy + dy;
        if (py < VP_Y0 || py >= VP_Y0 + VP_H) continue;
        float ny = (float)dy / (float)ry;
        for (int32_t dx = -rx; dx <= rx; ++dx) {{
            int32_t px = icx + dx;
            if (px < VP_X0 || px >= VP_X0 + VP_W) continue;
            float nx = (float)dx / (float)rx;
            float d2 = nx*nx + ny*ny;
            if (d2 < 1.0f) {{
                uint32_t off = ((uint32_t)py * 320u + (uint32_t)px) * 4u;
                float k = 1.0f - (1.0f - d2) * 0.52f * atten;
                g_fb[off + 0u] = (uint8_t)((float)g_fb[off + 0u] * k);
                g_fb[off + 1u] = (uint8_t)((float)g_fb[off + 1u] * k);
                g_fb[off + 2u] = (uint8_t)((float)g_fb[off + 2u] * k);
            }}
        }}
    }}
}}

static void draw_physx_box(const phx_body_t *b) {{
    // Build 3x3 rotation matrix from PhysX quaternion (qx,qy,qz,qw)
    float x = b->qx, y = b->qy, z = b->qz, w = b->qw;
    float m00 = 1.0f - 2.0f*(y*y + z*z), m01 = 2.0f*(x*y - z*w), m02 = 2.0f*(x*z + y*w);
    float m10 = 2.0f*(x*y + z*w), m11 = 1.0f - 2.0f*(x*x + z*z), m12 = 2.0f*(y*z - x*w);
    float m20 = 2.0f*(x*z - y*w), m21 = 2.0f*(y*z + x*w), m22 = 1.0f - 2.0f*(x*x + y*y);

    float sx[8], sy[8], sz[8];
    for (int i = 0; i < 8; ++i) {{
        float lx = (i & 1) ? b->hx : -b->hx;
        float ly = (i & 2) ? b->hy : -b->hy;
        float lz = (i & 4) ? b->hz : -b->hz;
        float wx = b->px + m00*lx + m01*ly + m02*lz;
        float wy = b->py + m10*lx + m11*ly + m12*lz;
        float wz = b->pz + m20*lx + m21*ly + m22*lz;
        if (!project_pt(wx, wy, wz, &sx[i], &sy[i], &sz[i])) return;
    }}

    static const uint8_t FACES[6][4] = {{
        {{0, 2, 3, 1}}, {{4, 5, 7, 6}},
        {{0, 1, 5, 4}}, {{2, 6, 7, 3}},
        {{0, 4, 6, 2}}, {{1, 3, 7, 5}}
    }};
    static const float FN[6][3] = {{
        {{ 0, 0,-1}}, {{ 0, 0, 1}},
        {{ 0,-1, 0}}, {{ 0, 1, 0}},
        {{-1, 0, 0}}, {{ 1, 0, 0}}
    }};
    float br = (float)((b->color >> 16) & 0xFFu);
    float bg = (float)((b->color >> 8) & 0xFFu);
    float bb = (float)(b->color & 0xFFu);
    float lx = 0.56f, ly = 0.72f, lz = 0.41f;

    for (int f = 0; f < 6; ++f) {{
        float nx = m00*FN[f][0] + m01*FN[f][1] + m02*FN[f][2];
        float ny = m10*FN[f][0] + m11*FN[f][1] + m12*FN[f][2];
        float nz = m20*FN[f][0] + m21*FN[f][1] + m22*FN[f][2];
        int i0 = FACES[f][0], i1 = FACES[f][1], i2 = FACES[f][2], i3 = FACES[f][3];
        // Backface cull in view space
        float vdx = b->px - g_cx, vdy = b->py - g_cy, vdz = b->pz - g_cz;
        if (nx * vdx + ny * vdy + nz * vdz > 0.35f) continue;
        float ndl = nx*lx + ny*ly + nz*lz;
        if (ndl < 0.0f) ndl = 0.0f;
        float rim = (ny > 0.0f) ? (0.18f * ny) : 0.0f;
        float lit = 0.30f + 0.72f * ndl + rim;
        uint8_t cr = (uint8_t)(br * lit > 255.0f ? 255.0f : br * lit);
        uint8_t cg = (uint8_t)(bg * lit > 255.0f ? 255.0f : bg * lit);
        uint8_t cb = (uint8_t)(bb * lit > 255.0f ? 255.0f : bb * lit);
        zbuf_tri(sx[i0], sy[i0], sz[i0], sx[i1], sy[i1], sz[i1], sx[i2], sy[i2], sz[i2], cr, cg, cb);
        zbuf_tri(sx[i0], sy[i0], sz[i0], sx[i2], sy[i2], sz[i2], sx[i3], sy[i3], sz[i3], cr, cg, cb);
    }}
}}

static void draw_physx_sphere(const phx_body_t *b) {{
    float cx, cy, cz;
    if (!project_pt(b->px, b->py, b->pz, &cx, &cy, &cz)) return;
    float pr = b->hx * 192.0f / cz;
    int32_t ir = (int32_t)ceilf(pr);
    if (ir < 2) ir = 2;
    if (ir > 44) ir = 44;
    int32_t icx = (int32_t)cx, icy = (int32_t)cy;
    float br = (float)((b->color >> 16) & 0xFFu);
    float bg = (float)((b->color >> 8) & 0xFFu);
    float bb = (float)(b->color & 0xFFu);
    for (int32_t dy = -ir; dy <= ir; ++dy) {{
        int32_t py = icy + dy;
        if (py < VP_Y0 || py >= VP_Y0 + VP_H) continue;
        float ny = -(float)dy / pr;
        uint32_t row = (uint32_t)(py - VP_Y0) * VP_W;
        for (int32_t dx = -ir; dx <= ir; ++dx) {{
            int32_t px = icx + dx;
            if (px < VP_X0 || px >= VP_X0 + VP_W) continue;
            float nx = (float)dx / pr;
            float r2 = nx*nx + ny*ny;
            if (r2 > 1.0f) continue;
            float nz = sqrtf(1.0f - r2);
            float z = cz - nz * b->hx;
            uint32_t zi = row + (uint32_t)(px - VP_X0);
            if (z < g_zbuf[zi]) {{
                g_zbuf[zi] = z;
                float ndl = nx * 0.48f + ny * 0.62f + nz * 0.62f;
                if (ndl < 0.0f) ndl = 0.0f;
                float hx = 0.28f, hy = 0.38f, hz = 0.88f;
                float ndh = nx*hx + ny*hy + nz*hz;
                if (ndh < 0.0f) ndh = 0.0f;
                float spec = ndh*ndh; spec = spec*spec; spec = spec*spec; spec = spec*spec;
                float fres = (1.0f - nz) * (1.0f - nz);
                float r = br * (0.26f + 0.78f * ndl) + 215.0f * spec + 40.0f * fres;
                float g = bg * (0.26f + 0.78f * ndl) + 225.0f * spec + 65.0f * fres;
                float bl = bb * (0.26f + 0.78f * ndl) + 240.0f * spec + 90.0f * fres;
                fb_px(px, py, (uint8_t)(r > 255.0f ? 255.0f : r),
                              (uint8_t)(g > 255.0f ? 255.0f : g),
                              (uint8_t)(bl > 255.0f ? 255.0f : bl));
            }}
        }}
    }}
}}

static uint8_t g_aa_rgb[VP_W * VP_H * 3u];

/* Post-rasterization depth-discontinuity silhouette antialiasing:
 * Smooths only outer 3D silhouette edges (|dz| > 0.35) while keeping coplanar
 * shared quad diagonals 100% solid with zero dark interior cracks. */
static void apply_physx_silhouette_aa(void) {{
    for (int32_t y = 0; y < VP_H; ++y) {{
        const uint8_t *src = g_fb + ((uint32_t)(y + VP_Y0) * 320u + (uint32_t)VP_X0) * 4u;
        uint8_t *dst = g_aa_rgb + (uint32_t)y * VP_W * 3u;
        for (int32_t x = 0; x < VP_W; ++x) {{
            dst[0] = src[0]; dst[1] = src[1]; dst[2] = src[2];
            src += 4; dst += 3;
        }}
    }}
    for (int32_t y = 1; y < VP_H - 1; ++y) {{
        uint32_t row = (uint32_t)y * VP_W;
        for (int32_t x = 1; x < VP_W - 1; ++x) {{
            uint32_t zi = row + (uint32_t)x;
            float z0 = g_zbuf[zi];
            uint32_t sr = 0u, sg = 0u, sb = 0u, cnt = 0u;
            const uint32_t nb_idx[4] = {{ zi - 1u, zi + 1u, zi - VP_W, zi + VP_W }};
            for (int k = 0; k < 4; ++k) {{
                uint32_t ni = nb_idx[k];
                float dz = z0 - g_zbuf[ni];
                if (dz > 0.35f || dz < -0.35f) {{
                    uint32_t no = ni * 3u;
                    sr += g_aa_rgb[no]; sg += g_aa_rgb[no + 1u]; sb += g_aa_rgb[no + 2u];
                    cnt++;
                }}
            }}
            if (cnt > 0u) {{
                uint32_t co = zi * 3u;
                uint32_t ar = sr / cnt, ag = sg / cnt, ab = sb / cnt;
                uint8_t r = (uint8_t)(((uint32_t)g_aa_rgb[co] * 172u + ar * 84u) >> 8);
                uint8_t g = (uint8_t)(((uint32_t)g_aa_rgb[co + 1u] * 172u + ag * 84u) >> 8);
                uint8_t b = (uint8_t)(((uint32_t)g_aa_rgb[co + 2u] * 172u + ab * 84u) >> 8);
                fb_px(VP_X0 + x, VP_Y0 + y, r, g, b);
            }}
        }}
    }}
}}

__attribute__((export_name("janus_wasm_set_seed"))) void janus_wasm_set_seed(uint32_t seed) {{
    if (seed != 0u) {{
        g_seed_base = seed;
        g_reseed_pending = 1u;
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_scene = 99u; g_scene_tick = 0u; g_prev_act = 0u; g_seed_seq = 0u; g_reseed_pending = 0u;
    g_cam_yaw = 0.52f; g_cam_pitch = 0.34f; g_hit_env = 0.0f;
    g_ph[0] = 0.0f; g_ph[1] = 0.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, phx_image_bytes, PHX_IMAGE_SIZE < sizeof(g_elf_ram) ? PHX_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = phx_mmio_r; g_bus.mmio_write = phx_mmio_w;
    janus_x64_bus_map(&g_bus, PHX_IMAGE_BASE, (uint64_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&g_bus, 0x01000000ull, (uint64_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&g_bus, 0x02000000ull, (uint64_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&g_bus, 0xE0000000ull, 0x1000ull, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t scene = (input_mask >> 5) & 7u;
    if (scene > 2u) scene = 0u;
    g_mode = scene;
    uint32_t act = (input_mask & 16u) != 0u;
    uint32_t act_edge = (act && !g_prev_act) ? 1u : 0u;
    g_prev_act = act;

    if (input_mask & 1u) g_cam_yaw -= 0.045f;
    if (input_mask & 2u) g_cam_yaw += 0.045f;
    if (input_mask & 4u) {{ g_cam_pitch += 0.025f; if (g_cam_pitch > 0.85f) g_cam_pitch = 0.85f; }}
    if (input_mask & 8u) {{ g_cam_pitch -= 0.025f; if (g_cam_pitch < 0.12f) g_cam_pitch = 0.12f; }}
    g_cam_yaw += 0.0055f;

    if (scene != g_prev_scene || act_edge || g_reseed_pending || g_scene_tick >= 270u) {{
        g_prev_scene = scene;
        g_scene_tick = 0u;
        g_reseed_pending = 0u;
        uint32_t seed = next_random_seed(scene);
        phx_run(0u, scene, seed);
        g_hit_env = 0.85f;
    }} else {{
        phx_run(1u, scene, 0u);
    }}
    g_scene_tick++;
    g_frame_num++;
    g_faults = (uint32_t)g_bus.fault_count;
    g_traps = (uint32_t)g_bus.trap_count;
    g_gpu_packets += g_last_exec_blks;

    const phx_hdr_t *hdr = (const phx_hdr_t *)(const void *)g_out_ram;
    const phx_body_t *bodies = (const phx_body_t *)(const void *)(g_out_ram + 64u);
    const phx_contact_t *cts = (const phx_contact_t *)(const void *)(g_out_ram + 64u + 22u * sizeof(phx_body_t));

    fb_clear(9, 13, 21);
    const char *title = (scene == 0u) ? "NVIDIA PHYSX 5.X (X86-64): RANDOM 3D TOWER SMASH"
                      : (scene == 1u) ? "NVIDIA PHYSX 5.X (X86-64): RANDOM 3D CRATE RAIN"
                                      : "NVIDIA PHYSX 5.X (X86-64): RANDOM 3D BLAST SHOCK";
    fb_text(6, 5, title, 165, 240, 120, 1);
    fb_hline(0, 320, 14, 118, 185, 0);

    setup_cam();
    draw_physx_floor_and_sky();

    // Projected drop shadows on y=0 plane
    uint32_t nb = hdr->num_bodies;
    if (nb > 22u) nb = 22u;
    for (uint32_t i = 0; i < nb; ++i) {{
        float rad = bodies[i].shape == 0u ? (bodies[i].hx * 1.35f) : (bodies[i].hx * 1.15f);
        draw_shadow_disc(bodies[i].px, bodies[i].pz, rad, bodies[i].py > 0.0f ? bodies[i].py : 0.0f);
    }}
    for (uint32_t i = 0; i < nb; ++i) {{
        if (bodies[i].shape == 0u) draw_physx_box(&bodies[i]);
        else draw_physx_sphere(&bodies[i]);
    }}
    apply_physx_silhouette_aa();

    // Draw live PhysX contact manifold points + normal indicators
    uint32_t nc = hdr->num_contacts;
    if (nc > 64u) nc = 64u;
    for (uint32_t k = 0; k < nc; ++k) {{
        float sx, sy, sz;
        if (project_pt(cts[k].x, cts[k].y, cts[k].z, &sx, &sy, &sz)) {{
            int32_t ix = (int32_t)sx, iy = (int32_t)sy;
            if (ix >= VP_X0 + 1 && ix < VP_X0 + VP_W - 1 && iy >= VP_Y0 + 1 && iy < VP_Y0 + VP_H - 1) {{
                fb_rect(ix - 1, iy - 1, 3, 3, 255, 224, 64);
                float ex, ey, ez;
                if (project_pt(cts[k].x + cts[k].nx * 0.42f, cts[k].y + cts[k].ny * 0.42f, cts[k].z + cts[k].nz * 0.42f, &ex, &ey, &ez)) {{
                    int32_t iex = (int32_t)ex, iey = (int32_t)ey;
                    if (iex >= VP_X0 && iex < VP_X0 + VP_W && iey >= VP_Y0 && iey < VP_Y0 + VP_H)
                        fb_line_aa((float)ix, (float)iy, (float)iex, (float)iey, 255, 130, 40, 0);
                }}
            }}
        }}
    }}
    fb_frame_rect(VP_X0 - 1, VP_Y0 - 1, VP_W + 2, VP_H + 2, 118, 185, 0);

    // Right-hand telemetry panel (x = 229..316)
    fb_rect(228, 17, 89, 158, 13, 19, 30);
    fb_frame_rect(228, 17, 89, 158, 72, 112, 48);
    fb_text(232, 22, "PHYSX 5.X", 150, 238, 75, 1);
    fb_text(232, 32, "APACHE-2.0", 170, 215, 245, 1);
    fb_text(232, 42, "X86-64 ELF", 230, 210, 110, 1);
    fb_text(232, 53, "INSNS:", 140, 165, 190, 1);
    fb_num(268, 53, {res.insn_count}u, 225, 240, 255, 1);
    fb_text(232, 63, "BLKS:", 140, 165, 190, 1);
    fb_num(264, 63, {res.block_count}u, 150, 238, 115, 1);
    fb_text(232, 73, "0 UNSUP", 120, 245, 155, 1);
    fb_text(232, 86, "SEED:", 140, 165, 190, 1);
    fb_hex32(264, 86, hdr->active_seed, 255, 218, 96, 1);
    fb_text(232, 97, "BODIES:", 140, 165, 190, 1);
    fb_num(276, 97, nb, 220, 240, 255, 1);
    fb_text(232, 108, "CTCTS:", 140, 165, 190, 1);
    fb_num(270, 108, nc, 255, 218, 96, 1);
    fb_text(232, 119, "CNSTR:", 140, 165, 190, 1);
    fb_num(270, 119, hdr->num_constraints, 120, 225, 255, 1);
    fb_text(232, 130, "PGS: 4+2", 150, 238, 115, 1);
    fb_text(232, 144, "ARW:ORBIT", 160, 185, 205, 1);
    fb_text(232, 154, "SPC:RAND!", 255, 220, 105, 1);
    fb_text(232, 164, "1-3:SCENE", 160, 185, 205, 1);

    // Subtle collision-driven studio impact synth (44.1 kHz stereo, click-free slewed envelope & pitch)
    static float g_px_f2 = 220.245f;
    float target_env = hdr->impact_energy * 0.045f;
    if (target_env > 0.65f) target_env = 0.65f;
    float base_f = (scene == 0u) ? 146.83f : ((scene == 1u) ? 196.0f : 110.0f);
    float f2_tgt = base_f * (1.5f + (float)(nc & 7u) * 0.08f);
    for (uint32_t i = 0; i < 735u; ++i) {{
        g_px_f2 += (f2_tgt - g_px_f2) * 0.015f;
        if (target_env > g_hit_env) g_hit_env += (target_env - g_hit_env) * 0.018f;
        else g_hit_env *= 0.9992f;
        g_ph[0] += base_f * (6.2831853f / 44100.0f);
        g_ph[1] += g_px_f2 * (6.2831853f / 44100.0f);
        if (g_ph[0] > 6.2831853f) g_ph[0] -= 6.2831853f;
        if (g_ph[1] > 6.2831853f) g_ph[1] -= 6.2831853f;
        float s0 = q_sinf(g_ph[0]) * (0.045f + g_hit_env * 0.16f);
        float s1 = q_sinf(g_ph[1]) * (0.025f + g_hit_env * 0.11f);
        float l = s0 + s1 * 0.6f, r = s0 * 0.85f + s1;
        dsp_write_sample(i, l, r, 0.28f, 0.25f, 0.85f);
    }}
    fb_hash_frame();
    return 1;
}}
'''

    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_HELPERS_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x64_physx_rigidbody_3d")
    sha = hashlib.sha256(out_wasm.read_bytes()).hexdigest()
    return {
        "demo": "x64_physx_rigidbody_3d",
        "isa": "x86-64 ELF64 (NVIDIA PhysX 5.x)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": elf_sha,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# =============================================================================
# 2. SHINY 3DFX VOODOO GLIDE 2.x FX SHOWCASE (x86_3dfx_voodoo_glide2x.wasm)
# =============================================================================

def build_3dfx_shiny_glide_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, object]:
    """Compile a clean-room x86-32 Pentium ELF32 3dfx Glide 2.x application calling
    grGlideInit / grTexFilterMode / grColorCombine / grAlphaBlendFunction /
    grFogMode / grDrawTriangle / grBufferSwap across an SST-1/SST-2 MMIO FIFO,
    lift strictly via lift_x86_driver, and render gleaming bilinear-filtered
    reflective marble, spherical chrome-gold environment mapping, 3 orbiting
    colored dynamic lights, additive lens flares, exponential hardware depth fog,
    and live Software vs 3dfx split-screen comparison."""
    clang = _find_clang()
    lld = _find_lld()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p66_glide_"))
    td.mkdir(parents=True, exist_ok=True)

    guest_c = r'''
#include <stdint.h>

/* Authentic 3dfx Glide 2.x API constants & SST-1/SST-2 MMIO FIFO (0xFA000000) */
#define GR_TEXTUREFILTER_POINT_SAMPLED 0u
#define GR_TEXTUREFILTER_BILINEAR      1u
#define GR_BLEND_ONE                   1u
#define GR_BLEND_SRC_ALPHA             4u
#define GR_FOG_DISABLE                 0u
#define GR_FOG_WITH_TABLE              1u

#define GLIDE_CMD_INIT      0x10u
#define GLIDE_CMD_TEX_CFG   0x11u
#define GLIDE_CMD_COMBINE   0x12u
#define GLIDE_CMD_BLEND     0x13u
#define GLIDE_CMD_FOG       0x14u
#define GLIDE_CMD_LIGHT     0x15u
#define GLIDE_CMD_CAMERA    0x16u
#define GLIDE_CMD_TRI       0x17u
#define GLIDE_CMD_FLARE     0x18u
#define GLIDE_CMD_SWAP      0x1Fu

static volatile uint32_t *const SST_FIFO = (volatile uint32_t *)0xFA000000u;
static volatile uint32_t *const SST_IN   = (volatile uint32_t *)0xFA000100u;

static inline uint32_t f2u(float f) {
    union { float f; uint32_t u; } v;
    v.f = f;
    return v.u;
}
static inline void fifo_u32(uint32_t v) { SST_FIFO[0] = v; }
static inline void fifo_f32(float v) { SST_FIFO[0] = f2u(v); }

static float g_floorf(float x) { int32_t i = (int32_t)x; return (float)(x < (float)i ? i - 1 : i); }
static float g_sinf(float x) {
    const float TWO_PI = 6.28318530718f;
    const float PI = 3.14159265359f;
    x -= g_floorf((x + PI) * (1.0f / TWO_PI)) * TWO_PI;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.00833333f - x2 * 0.00019841f)));
}
static float g_cosf(float x) { return g_sinf(x + 1.57079632679f); }
static float g_sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    float r = x > 1.0f ? x * 0.5f : 1.0f;
    for (int i = 0; i < 6; ++i) r = 0.5f * (r + x / r);
    return r;
}

typedef struct {
    float x, y, z;
    float nx, ny, nz;
    float u, v;
} GrVertex3D;

static void grGlideInit(void) {
    fifo_u32(GLIDE_CMD_INIT);
    fifo_u32(0x3DF2u);
}

static void grTexFilterMode(uint32_t tmu, uint32_t minF, uint32_t magF) {
    fifo_u32(GLIDE_CMD_TEX_CFG);
    fifo_u32((tmu << 16) | (minF << 8) | magF);
}

static void grColorCombine(uint32_t envMap, uint32_t specMode) {
    fifo_u32(GLIDE_CMD_COMBINE);
    fifo_u32((envMap << 8) | specMode);
}

static void grAlphaBlendFunction(uint32_t srcF, uint32_t dstF) {
    fifo_u32(GLIDE_CMD_BLEND);
    fifo_u32((srcF << 8) | dstF);
}

static void grFogMode(uint32_t mode, float density, uint32_t fogRgb) {
    fifo_u32(GLIDE_CMD_FOG);
    fifo_u32(mode);
    fifo_f32(density);
    fifo_u32(fogRgb);
}

static void grSetLight(uint32_t idx, float x, float y, float z, uint32_t rgb) {
    fifo_u32(GLIDE_CMD_LIGHT);
    fifo_u32(idx);
    fifo_f32(x); fifo_f32(y); fifo_f32(z);
    fifo_u32(rgb);
}

static void grSetCamera(float cx, float cy, float cz, float yaw, float pitch) {
    fifo_u32(GLIDE_CMD_CAMERA);
    fifo_f32(cx); fifo_f32(cy); fifo_f32(cz);
    fifo_f32(yaw); fifo_f32(pitch);
}

static void grDrawTriangle(uint32_t matId, const GrVertex3D *a, const GrVertex3D *b, const GrVertex3D *c) {
    fifo_u32(GLIDE_CMD_TRI);
    fifo_u32(matId);
    const GrVertex3D *vs[3] = {a, b, c};
    for (int i = 0; i < 3; ++i) {
        fifo_f32(vs[i]->x); fifo_f32(vs[i]->y); fifo_f32(vs[i]->z);
        fifo_f32(vs[i]->nx); fifo_f32(vs[i]->ny); fifo_f32(vs[i]->nz);
        fifo_f32(vs[i]->u); fifo_f32(vs[i]->v);
    }
}

static void grDrawLensFlare(float wx, float wy, float wz, float radius, uint32_t rgb) {
    fifo_u32(GLIDE_CMD_FLARE);
    fifo_f32(wx); fifo_f32(wy); fifo_f32(wz);
    fifo_f32(radius);
    fifo_u32(rgb);
}

static void grBufferSwap(uint32_t mode, uint32_t triCount) {
    fifo_u32(GLIDE_CMD_SWAP);
    fifo_u32(mode);
    fifo_u32(triCount);
}

static void rot_xyz(float x, float y, float z, float ca, float sa, float cb, float sb,
                    float *ox, float *oy, float *oz) {
    float x1 = x * ca - z * sa;
    float z1 = x * sa + z * ca;
    float y2 = y * cb - z1 * sb;
    float z2 = y * sb + z1 * cb;
    *ox = x1; *oy = y2; *oz = z2;
}

static uint32_t g_tick = 0u;
static float g_yaw_off = 0.0f;
static float g_pitch_off = 0.0f;
static uint32_t g_flare_boost = 0u;

void glide2x_frame_entry(void) {
    uint32_t inp = SST_IN[0];
    uint32_t mode = (inp >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    if (inp & 1u) g_yaw_off -= 0.05f;
    if (inp & 2u) g_yaw_off += 0.05f;
    if (inp & 4u) { g_pitch_off += 0.025f; if (g_pitch_off > 0.35f) g_pitch_off = 0.35f; }
    if (inp & 8u) { g_pitch_off -= 0.025f; if (g_pitch_off < -0.18f) g_pitch_off = -0.18f; }
    if (inp & 16u) g_flare_boost = 24u;
    if (g_flare_boost > 0u) g_flare_boost--;

    float t = (float)g_tick * 0.026f;
    g_tick++;

    grGlideInit();
    grTexFilterMode(0u, GR_TEXTUREFILTER_BILINEAR, GR_TEXTUREFILTER_BILINEAR);
    grTexFilterMode(1u, GR_TEXTUREFILTER_BILINEAR, GR_TEXTUREFILTER_BILINEAR);
    grColorCombine(1u, 1u);
    grAlphaBlendFunction(GR_BLEND_ONE, GR_BLEND_ONE);

    if (mode == 2u) {
        // Voodoo 1 16-bit warm golden amber cathedral fog
        grFogMode(GR_FOG_WITH_TABLE, 0.062f, 0x26160Bu);
    } else {
        // Voodoo 2 SLI twilight sapphire-violet cathedral fog
        grFogMode(GR_FOG_WITH_TABLE, 0.055f, 0x0E1228u);
    }

    float camYaw = t * 0.38f + g_yaw_off;
    float camPitch = 0.29f + 0.04f * g_sinf(t * 0.7f) + g_pitch_off;
    float camDist = 6.55f;
    float cx = camDist * g_cosf(camPitch) * g_sinf(camYaw);
    float cy = 1.75f + camDist * g_sinf(camPitch);
    float cz = camDist * g_cosf(camPitch) * g_cosf(camYaw);
    grSetCamera(cx, cy, cz, camYaw, camPitch);

    // 3 orbiting colored 3dfx dynamic point lights + additive lens flares
    float l0x = 2.65f * g_cosf(t * 1.15f), l0y = 1.85f + 0.45f * g_sinf(t * 1.9f), l0z = 2.65f * g_sinf(t * 1.15f);
    float l1x = 2.65f * g_cosf(t * 1.15f + 2.094f), l1y = 1.75f + 0.45f * g_cosf(t * 1.6f), l1z = 2.65f * g_sinf(t * 1.15f + 2.094f);
    float l2x = 2.65f * g_cosf(t * 1.15f + 4.188f), l2y = 2.05f + 0.35f * g_sinf(t * 2.2f), l2z = 2.65f * g_sinf(t * 1.15f + 4.188f);
    grSetLight(0u, l0x, l0y, l0z, 0xFF4868u); // Ruby flare
    grSetLight(1u, l1x, l1y, l1z, 0x30F0FFu); // Cyan Glide plasma
    grSetLight(2u, l2x, l2y, l2z, 0xFFD248u); // Golden sun orb

    uint32_t triCount = 0u;

    // 1. Shiny environment-mapped Chrome-Gold 3dfx Torus (18 x 10 = 360 smooth triangles)
    const int NU = 18;
    const int NV = 10;
    const float R = 1.28f;
    const float r = 0.42f;
    float ca = g_cosf(t * 0.95f), sa = g_sinf(t * 0.95f);
    float cb = g_cosf(t * 0.62f + 0.45f), sb = g_sinf(t * 0.62f + 0.45f);
    float hoverY = 2.02f + 0.14f * g_sinf(t * 1.5f);

    for (int iu = 0; iu < NU; ++iu) {
        float u0 = (float)iu * (6.2831853f / (float)NU);
        float u1 = (float)(iu + 1) * (6.2831853f / (float)NU);
        float cu0 = g_cosf(u0), su0 = g_sinf(u0);
        float cu1 = g_cosf(u1), su1 = g_sinf(u1);
        for (int iv = 0; iv < NV; ++iv) {
            float v0 = (float)iv * (6.2831853f / (float)NV);
            float v1 = (float)(iv + 1) * (6.2831853f / (float)NV);
            float cv0 = g_cosf(v0), sv0 = g_sinf(v0);
            float cv1 = g_cosf(v1), sv1 = g_sinf(v1);

            float uv_u[4] = {(float)iu / (float)NU, (float)(iu + 1) / (float)NU, (float)(iu + 1) / (float)NU, (float)iu / (float)NU};
            float uv_v[4] = {(float)iv / (float)NV, (float)iv / (float)NV, (float)(iv + 1) / (float)NV, (float)(iv + 1) / (float)NV};
            float cus[4] = {cu0, cu1, cu1, cu0}, sus[4] = {su0, su1, su1, su0};
            float cvs[4] = {cv0, cv0, cv1, cv1}, svs[4] = {sv0, sv0, sv1, sv1};
            GrVertex3D q[4];
            for (int k = 0; k < 4; ++k) {
                float rr = R + r * cvs[k];
                float lx = rr * cus[k], ly = r * svs[k], lz = rr * sus[k];
                float lnx = cvs[k] * cus[k], lny = svs[k], lnz = cvs[k] * sus[k];
                float wx, wy, wz, wnx, wny, wnz;
                rot_xyz(lx, ly, lz, ca, sa, cb, sb, &wx, &wy, &wz);
                rot_xyz(lnx, lny, lnz, ca, sa, cb, sb, &wnx, &wny, &wnz);
                q[k].x = wx; q[k].y = wy + hoverY; q[k].z = wz;
                q[k].nx = wnx; q[k].ny = wny; q[k].nz = wnz;
                q[k].u = uv_u[k] * 4.0f; q[k].v = uv_v[k] * 2.0f;
            }
            grDrawTriangle(1u, &q[0], &q[1], &q[2]);
            grDrawTriangle(1u, &q[0], &q[2], &q[3]);
            triCount += 2u;
        }
    }

    // 2. Central gleaming faceted Sapphire Crystal Octahedron (8 triangles, matId = 2)
    {
        float ca2 = g_cosf(-t * 1.4f), sa2 = g_sinf(-t * 1.4f);
        float s = 0.56f;
        float top[3] = {0.0f, hoverY + s * 1.35f, 0.0f};
        float bot[3] = {0.0f, hoverY - s * 1.35f, 0.0f};
        float eq[4][3];
        for (int i = 0; i < 4; ++i) {
            float a = (float)i * 1.5707963f;
            float rx = s * g_cosf(a), rz = s * g_sinf(a);
            eq[i][0] = rx * ca2 - rz * sa2;
            eq[i][1] = hoverY;
            eq[i][2] = rx * sa2 + rz * ca2;
        }
        for (int i = 0; i < 4; ++i) {
            int j = (i + 1) & 3;
            float mx = (eq[i][0] + eq[j][0]) * 0.5f;
            float mz = (eq[i][2] + eq[j][2]) * 0.5f;
            float il = 1.0f / g_sqrtf(mx*mx + 0.36f + mz*mz);
            GrVertex3D va = {top[0], top[1], top[2], mx*il, 0.6f*il, mz*il, 0.5f, 0.0f};
            GrVertex3D vb = {eq[i][0], eq[i][1], eq[i][2], mx*il, 0.6f*il, mz*il, 0.0f, 1.0f};
            GrVertex3D vc = {eq[j][0], eq[j][1], eq[j][2], mx*il, 0.6f*il, mz*il, 1.0f, 1.0f};
            grDrawTriangle(2u, &va, &vb, &vc);
            GrVertex3D vd = {bot[0], bot[1], bot[2], mx*il, -0.6f*il, mz*il, 0.5f, 1.0f};
            vb.ny = -0.6f*il; vc.ny = -0.6f*il;
            grDrawTriangle(2u, &vd, &vc, &vb);
            triCount += 2u;
        }
    }

    // 3. Four bilinear-textured cathedral marble pillars (matId = 3)
    const float pxOff[4] = {-3.6f, 3.6f, -3.6f, 3.6f};
    const float pzOff[4] = {-3.6f, -3.6f, 3.6f, 3.6f};
    const float pw = 0.42f, ph = 4.6f;
    for (int p = 0; p < 4; ++p) {
        float ox = pxOff[p], oz = pzOff[p];
        static const float S[4][4] = {
            {-1, -1,  1, -1}, { 1, -1,  1,  1},
            { 1,  1, -1,  1}, {-1,  1, -1, -1}
        };
        static const float N[4][2] = {{0,-1},{1,0},{0,1},{-1,0}};
        for (int f = 0; f < 4; ++f) {
            GrVertex3D q[4] = {
                {ox + S[f][0]*pw, 0.0f, oz + S[f][1]*pw, N[f][0], 0.0f, N[f][1], 0.0f, 0.0f},
                {ox + S[f][2]*pw, 0.0f, oz + S[f][3]*pw, N[f][0], 0.0f, N[f][1], 1.0f, 0.0f},
                {ox + S[f][2]*pw, ph,   oz + S[f][3]*pw, N[f][0], 0.0f, N[f][1], 1.0f, 3.0f},
                {ox + S[f][0]*pw, ph,   oz + S[f][1]*pw, N[f][0], 0.0f, N[f][1], 0.0f, 3.0f}
            };
            grDrawTriangle(3u, &q[0], &q[1], &q[2]);
            grDrawTriangle(3u, &q[0], &q[2], &q[3]);
            triCount += 2u;
        }
    }

    // 4. Additive 3dfx Lens Flares & Plasma Coronas
    float fScale = g_flare_boost > 0u ? 1.45f : 1.0f;
    grDrawLensFlare(l0x, l0y, l0z, 0.72f * fScale, 0xFF4868u);
    grDrawLensFlare(l1x, l1y, l1z, 0.72f * fScale, 0x30F0FFu);
    grDrawLensFlare(l2x, l2y, l2z, 0.78f * fScale, 0xFFD248u);
    grDrawLensFlare(0.0f, hoverY, 0.0f, 0.64f * fScale, 0x80C8FFu);

    grBufferSwap(mode, triCount);
}
'''

    guest_path = td / "glide2x_shiny_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")
    obj = td / "glide2x_shiny_guest.o"
    subprocess.run(
        [
            clang, "--target=i386-unknown-none-elf", "-march=pentium2", "-msse2",
            "-mno-sse3", "-mno-ssse3", "-mno-sse4.1", "-mno-avx",
            "-fno-vectorize", "-fno-slp-vectorize", "-O2", "-ffreestanding",
            "-fno-builtin", "-fno-stack-protector", "-fno-PIC", "-fno-PIE",
            "-c", str(guest_path), "-o", str(obj),
        ],
        check=True,
    )
    lds = td / "glide.ld"
    lds.write_text(
        "ENTRY(glide2x_frame_entry)\n"
        "SECTIONS { . = 0x00401000; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n",
        encoding="utf-8",
    )
    elf = td / "glide2x_shiny.elf"
    subprocess.run([lld, "-m", "elf_i386", "-T", str(lds), "-o", str(elf), str(obj)], check=True)
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()

    drv = load_driver(elf)
    res = lift_x86_driver(drv, prefix="vdx", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported x86-32 instructions in 3dfx Glide guest: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted)
    marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:08x}u: B_{va:08x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static uint32_t g_vdx_exec_blks = 0u;\n"
        "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 1500000u && !c->halted; _st++) {\n"
        "        if (c->eip == JANUS_RET_SENTINEL || c->eip == 0xDEAD0000u) { g_vdx_exec_blks = _st; return; }\n"
        "        switch (c->eip) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->trap_count++; c->halted = -2; g_vdx_exec_blks = _st; return;\n"
        "        }\n    }\n    g_vdx_exec_blks = 1500000u;\n}\n"
    )

    host_c = f'''
#define VP_X0 5
#define VP_Y0 18
#define VP_W 219
#define VP_H 156

static uint8_t g_elf_ram[256u * 1024u];
static uint8_t g_stk_ram[32u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_sst_in = 0u;
static uint32_t g_fifo[24576u];
static uint32_t g_fifo_len = 0u;

static float g_zbuf[VP_W * VP_H];
static uint8_t g_marble_tex[64u * 64u * 3u];
static uint8_t g_env_tex[64u * 64u * 3u];
static uint8_t g_pillar_tex[64u * 64u * 3u];

typedef struct {{ float x, y, z, r, g, b; }} glide_light_t;
typedef struct {{ float x, y, z, rad, r, g, b; }} glide_flare_t;
static glide_light_t g_lights[3];
static glide_flare_t g_flares[8];
static uint32_t g_num_flares = 0u;
static float g_cam_x, g_cam_y, g_cam_z;
static float g_rx, g_ry, g_rz, g_ux, g_uy, g_uz, g_fx, g_fy, g_fz;
static float g_fog_dens = 0.055f;
static float g_fog_r = 14.0f, g_fog_g = 18.0f, g_fog_b = 40.0f;
static uint32_t g_tex_bilinear = 1u;
static uint32_t g_env_enable = 1u;
static uint32_t g_flare_add = 1u;
static uint32_t g_fog_enable = 1u;
static uint32_t g_glide_tris = 0u;
static float g_ph[3] = {{0.0f, 0.0f, 0.0f}};

static inline float u2f(uint32_t u) {{
    union {{ uint32_t u; float f; }} v;
    v.u = u;
    return v.f;
}}

static uint32_t sst_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a == 0xFA000100u) return g_sst_in;
    return 0u;
}}
static void sst_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    if (a == 0xFA000000u && g_fifo_len < 24576u) {{
        g_fifo[g_fifo_len++] = v;
    }}
}}

static void gen_glide_textures(void) {{
    // 1. Rich veined emerald/cobalt & ivory checkered cathedral marble texture (64x64)
    for (int y = 0; y < 64; ++y) {{
        for (int x = 0; x < 64; ++x) {{
            int tile = ((x >> 5) + (y >> 5)) & 1;
            float fx = (float)x * 0.098174f, fy = (float)y * 0.098174f;
            float vein = q_sinf(fx * 3.0f + fy * 2.0f + 1.4f * q_sinf(fx * 2.0f - fy * 3.0f));
            float v2 = fabsf(vein);
            int border = ((x & 31) == 0 || (y & 31) == 0);
            float r, g, b;
            if (tile) {{
                r = 165.0f + 55.0f * v2;
                g = 178.0f + 52.0f * v2;
                b = 200.0f + 46.0f * v2;
            }} else {{
                r = 26.0f + 30.0f * v2;
                g = 42.0f + 46.0f * v2;
                b = 76.0f + 58.0f * v2;
            }}
            if (border) {{ r = 215.0f; g = 180.0f; b = 95.0f; }}
            uint32_t o = ((uint32_t)y * 64u + (uint32_t)x) * 3u;
            g_marble_tex[o + 0u] = (uint8_t)(r > 255.0f ? 255.0f : r);
            g_marble_tex[o + 1u] = (uint8_t)(g > 255.0f ? 255.0f : g);
            g_marble_tex[o + 2u] = (uint8_t)(b > 255.0f ? 255.0f : b);
        }}
    }}
    // 2. High-Contrast Liquid Chrome-Gold Cathedral Spherical Environment Map (64x64)
    for (int y = 0; y < 64; ++y) {{
        float ny = ((float)y / 63.0f) * 2.0f - 1.0f;
        for (int x = 0; x < 64; ++x) {{
            float nx = ((float)x / 63.0f) * 2.0f - 1.0f;
            float d2 = nx * nx + ny * ny;
            float r, g, b;
            // Crisp dark-sapphire upper dome -> gleaming metallic horizon -> deep bronze reflection
            float hz = expf_approx(-fabsf(ny + 0.04f) * 9.5f);
            if (ny < -0.04f) {{
                float sky = -ny;
                float rib = q_cosf(nx * 6.5f) * q_cosf(ny * 5.0f);
                if (rib < 0.0f) rib = 0.0f;
                r = 26.0f + 54.0f * (1.0f - sky) + 85.0f * rib + 225.0f * hz;
                g = 48.0f + 82.0f * (1.0f - sky) + 95.0f * rib + 205.0f * hz;
                b = 112.0f + 98.0f * (1.0f - sky * 0.5f) + 115.0f * rib + 150.0f * hz;
            }} else {{
                float flr = expf_approx(-ny * 4.0f);
                r = 22.0f + 125.0f * flr + 220.0f * hz;
                g = 18.0f + 96.0f * flr + 182.0f * hz;
                b = 32.0f + 46.0f * flr + 110.0f * hz;
            }}
            // Razor-sharp studio reflection softboxes for unmistakable liquid chrome shine
            float s1 = expf_approx(-((nx + 0.34f)*(nx + 0.34f) * 28.0f + (ny + 0.42f)*(ny + 0.42f) * 42.0f));
            float s2 = expf_approx(-((nx - 0.36f)*(nx - 0.36f) * 32.0f + (ny + 0.24f)*(ny + 0.24f) * 32.0f));
            float s3 = expf_approx(-((nx)*(nx) * 8.0f + (ny + 0.65f)*(ny + 0.65f) * 60.0f));
            r += 255.0f * s1 + 115.0f * s2 + 210.0f * s3;
            g += 250.0f * s1 + 235.0f * s2 + 235.0f * s3;
            b += 240.0f * s1 + 255.0f * s2 + 255.0f * s3;
            if (d2 > 1.05f) {{ r *= 0.82f; g *= 0.82f; b *= 0.82f; }}
            uint32_t o = ((uint32_t)y * 64u + (uint32_t)x) * 3u;
            g_env_tex[o + 0u] = (uint8_t)(r > 255.0f ? 255.0f : r);
            g_env_tex[o + 1u] = (uint8_t)(g > 255.0f ? 255.0f : g);
            g_env_tex[o + 2u] = (uint8_t)(b > 255.0f ? 255.0f : b);
        }}
    }}
    // 3. Fluted cathedral gold-trimmed stone pillar texture (64x64)
    for (int y = 0; y < 64; ++y) {{
        for (int x = 0; x < 64; ++x) {{
            float flute = 0.72f + 0.28f * q_sinf((float)x * 0.785398f);
            int band = (y < 6 || y > 57 || (y >= 29 && y <= 33));
            float r = band ? 208.0f * flute : 108.0f * flute;
            float g = band ? 172.0f * flute : 118.0f * flute;
            float b = band ? 92.0f * flute : 148.0f * flute;
            uint32_t o = ((uint32_t)y * 64u + (uint32_t)x) * 3u;
            g_pillar_tex[o + 0u] = (uint8_t)r;
            g_pillar_tex[o + 1u] = (uint8_t)g;
            g_pillar_tex[o + 2u] = (uint8_t)b;
        }}
    }}
}}

static void sample_tex(const uint8_t *tex, float u, float v, int bilinear, float *ro, float *go, float *bo) {{
    u = u - floorf(u);
    v = v - floorf(v);
    float fx = u * 64.0f;
    float fy = v * 64.0f;
    if (!bilinear) {{
        // Deliberately chunky 16x16 unfiltered software-renderer look for Software-vs-3dfx split
        int ix = ((int)fx) & 60;
        int iy = ((int)fy) & 60;
        uint32_t o = ((uint32_t)iy * 64u + (uint32_t)ix) * 3u;
        *ro = (float)tex[o + 0u]; *go = (float)tex[o + 1u]; *bo = (float)tex[o + 2u];
        return;
    }}
    int x0 = ((int)floorf(fx)) & 63;
    int y0 = ((int)floorf(fy)) & 63;
    int x1 = (x0 + 1) & 63;
    int y1 = (y0 + 1) & 63;
    float tx = fx - floorf(fx);
    float ty = fy - floorf(fy);
    float w00 = (1.0f - tx) * (1.0f - ty);
    float w10 = tx * (1.0f - ty);
    float w01 = (1.0f - tx) * ty;
    float w11 = tx * ty;
    uint32_t o00 = ((uint32_t)y0 * 64u + (uint32_t)x0) * 3u;
    uint32_t o10 = ((uint32_t)y0 * 64u + (uint32_t)x1) * 3u;
    uint32_t o01 = ((uint32_t)y1 * 64u + (uint32_t)x0) * 3u;
    uint32_t o11 = ((uint32_t)y1 * 64u + (uint32_t)x1) * 3u;
    *ro = w00*tex[o00] + w10*tex[o10] + w01*tex[o01] + w11*tex[o11];
    *go = w00*tex[o00+1] + w10*tex[o10+1] + w01*tex[o01+1] + w11*tex[o11+1];
    *bo = w00*tex[o00+2] + w10*tex[o10+2] + w01*tex[o01+2] + w11*tex[o11+2];
}}

static void setup_glide_cam(float cx, float cy, float cz) {{
    g_cam_x = cx; g_cam_y = cy; g_cam_z = cz;
    float dx = -cx, dy = 1.65f - cy, dz = -cz;
    float il = 1.0f / sqrtf(dx*dx + dy*dy + dz*dz + 1e-6f);
    g_fx = dx * il; g_fy = dy * il; g_fz = dz * il;
    float rx = -g_fz, rz = g_fx;
    float rl = 1.0f / sqrtf(rx*rx + rz*rz + 1e-6f);
    g_rx = rx * rl; g_ry = 0.0f; g_rz = rz * rl;
    g_ux = g_ry * g_fz - g_rz * g_fy;
    g_uy = g_rz * g_fx - g_rx * g_fz;
    g_uz = g_rx * g_fy - g_ry * g_fx;
}}

static int project_glide(float wx, float wy, float wz, float *sx, float *sy, float *sz) {{
    float vx = wx - g_cam_x, vy = wy - g_cam_y, vz = wz - g_cam_z;
    float cz = vx * g_fx + vy * g_fy + vz * g_fz;
    if (cz < 0.45f) return 0;
    float cx = vx * g_rx + vy * g_ry + vz * g_rz;
    float cy = vx * g_ux + vy * g_uy + vz * g_uz;
    float f = 198.0f / cz;
    *sx = (float)VP_X0 + (float)VP_W * 0.5f + cx * f;
    *sy = (float)VP_Y0 + (float)VP_H * 0.5f - cy * f;
    *sz = cz;
    return 1;
}}

static void render_cathedral_backdrop_and_mirror_floor(uint32_t mode, int32_t splitX) {{
    for (int32_t y = VP_Y0; y < VP_Y0 + VP_H; ++y) {{
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        float sy = ((float)(VP_Y0 + VP_H * 0.5f) - ((float)y + 0.5f)) / 198.0f;
        for (int32_t x = VP_X0; x < VP_X0 + VP_W; ++x) {{
            int isSw = (mode == 1u && x < splitX);
            float sx = (((float)x + 0.5f) - (float)(VP_X0 + VP_W * 0.5f)) / 198.0f;
            float dx = g_fx + sx * g_rx + sy * g_ux;
            float dy = g_fy + sx * g_ry + sy * g_uy;
            float dz = g_fz + sx * g_rz + sy * g_uz;
            if (dy < -0.002f) {{
                float t = -g_cam_y / dy;
                if (t > 0.45f && t < 44.0f) {{
                    float wx = g_cam_x + dx * t;
                    float wz = g_cam_z + dz * t;
                    float tr, tg, tb;
                    sample_tex(g_marble_tex, wx * 0.36f, wz * 0.36f, (!isSw) && (g_tex_bilinear != 0u), &tr, &tg, &tb);
                    float lr = 0.28f, lg = 0.30f, lb = 0.36f;
                    if (!isSw) {{
                        // 3dfx dynamic colored point lights + specular floor gleam
                        float vl = 1.0f / sqrtf(dx*dx + dy*dy + dz*dz + 1e-6f);
                        float vdx = -dx * vl, vdy = -dy * vl, vdz = -dz * vl;
                        for (int li = 0; li < 3; ++li) {{
                            float ldx = g_lights[li].x - wx;
                            float ldy = g_lights[li].y;
                            float ldz = g_lights[li].z - wz;
                            float d2 = ldx*ldx + ldy*ldy + ldz*ldz + 0.65f;
                            float att = 3.6f / d2;
                            lr += g_lights[li].r * att;
                            lg += g_lights[li].g * att;
                            lb += g_lights[li].b * att;
                            // Mirror specular highlight of orbiting glowing orbs on polished marble
                            float il = 1.0f / sqrtf(d2);
                            float hx = ldx * il + vdx, hy = ldy * il + vdy, hz = ldz * il + vdz;
                            float hl = 1.0f / sqrtf(hx*hx + hy*hy + hz*hz + 1e-6f);
                            float ndh = hy * hl;
                            if (ndh > 0.0f) {{
                                float sp = ndh * ndh; sp *= sp; sp *= sp; sp *= sp;
                                float sp2 = sp * sp * 1.45f;
                                lr += g_lights[li].r * sp2;
                                lg += g_lights[li].g * sp2;
                                lb += g_lights[li].b * sp2;
                            }}
                        }}
                        // Central golden reflected glow from floating Chrome-Gold torus
                        float rc2 = wx*wx + wz*wz;
                        float glow = expf_approx(-rc2 * 0.28f);
                        lr += 0.55f * glow; lg += 0.46f * glow; lb += 0.38f * glow;
                        float fog = g_fog_enable ? expf_approx(-t * g_fog_dens) : 1.0f;
                        float r = g_fog_r + (tr * lr - g_fog_r) * fog;
                        float g = g_fog_g + (tg * lg - g_fog_g) * fog;
                        float b = g_fog_b + (tb * lb - g_fog_b) * fog;
                        g_zbuf[row + (uint32_t)(x - VP_X0)] = t;
                        fb_px(x, y, (uint8_t)(r > 255.0f ? 255.0f : r),
                                    (uint8_t)(g > 255.0f ? 255.0f : g),
                                    (uint8_t)(b > 255.0f ? 255.0f : b));
                    }} else {{
                        // Flat dull unfiltered 8-bit quantized software rasterizer (left half)
                        uint8_t qr = (uint8_t)(((int)(tr * 0.52f)) & 0xE0);
                        uint8_t qg = (uint8_t)(((int)(tg * 0.52f)) & 0xE0);
                        uint8_t qb = (uint8_t)(((int)(tb * 0.52f)) & 0xE0);
                        g_zbuf[row + (uint32_t)(x - VP_X0)] = t;
                        fb_px(x, y, qr, qg, qb);
                    }}
                    continue;
                }}
            }}
            // Cathedral stained-glass twilight vault backdrop
            float tsky = (float)(y - VP_Y0) / (float)VP_H;
            float r, g, b;
            if (isSw) {{
                r = 16.0f; g = 16.0f; b = 24.0f;
            }} else if (mode == 2u) {{
                // Warm Voodoo 1 amber-violet horizon
                r = 22.0f + 56.0f * tsky * tsky;
                g = 14.0f + 30.0f * tsky * tsky;
                b = 34.0f + 18.0f * (1.0f - tsky);
            }} else {{
                // Lush Voodoo 2 SLI twilight indigo with glowing cathedral horizon
                float arch = q_cosf(sx * 10.0f) * (1.0f - tsky);
                if (arch < 0.0f) arch = 0.0f;
                r = 10.0f + 26.0f * tsky + 22.0f * arch;
                g = 14.0f + 24.0f * tsky + 30.0f * arch;
                b = 34.0f + 46.0f * tsky + 52.0f * arch;
            }}
            g_zbuf[row + (uint32_t)(x - VP_X0)] = 999.0f;
            fb_px(x, y, (uint8_t)(r > 255.0f ? 255.0f : r),
                        (uint8_t)(g > 255.0f ? 255.0f : g),
                        (uint8_t)(b > 255.0f ? 255.0f : b));
        }}
    }}
}}

static void raster_glide_tri(uint32_t matId, const float v[3][8], int isReflect, uint32_t mode, int32_t splitX) {{
    float sx[3], sy[3], sz[3], invZ[3];
    for (int i = 0; i < 3; ++i) {{
        float wy = isReflect ? (-v[i][1]) : v[i][1];
        if (!project_glide(v[i][0], wy, v[i][2], &sx[i], &sy[i], &sz[i])) return;
        invZ[i] = 1.0f / sz[i];
    }}
    float area = (sx[1] - sx[0]) * (sy[2] - sy[0]) - (sy[1] - sy[0]) * (sx[2] - sx[0]);
    if (isReflect) {{ if (area > -0.2f) return; }}
    else {{ if (area < 0.2f) return; }}
    float invA = 1.0f / area;

    int32_t minx = (int32_t)floorf(sx[0] < sx[1] ? (sx[0] < sx[2] ? sx[0] : sx[2]) : (sx[1] < sx[2] ? sx[1] : sx[2]));
    int32_t maxx = (int32_t)ceilf(sx[0] > sx[1] ? (sx[0] > sx[2] ? sx[0] : sx[2]) : (sx[1] > sx[2] ? sx[1] : sx[2]));
    int32_t miny = (int32_t)floorf(sy[0] < sy[1] ? (sy[0] < sy[2] ? sy[0] : sy[2]) : (sy[1] < sy[2] ? sy[1] : sy[2]));
    int32_t maxy = (int32_t)ceilf(sy[0] > sy[1] ? (sy[0] > sy[2] ? sy[0] : sy[2]) : (sy[1] > sy[2] ? sy[1] : sy[2]));
    if (minx < VP_X0) minx = VP_X0;
    if (maxx > VP_X0 + VP_W - 1) maxx = VP_X0 + VP_W - 1;
    if (miny < VP_Y0) miny = VP_Y0;
    if (maxy > VP_Y0 + VP_H - 1) maxy = VP_Y0 + VP_H - 1;

    for (int32_t y = miny; y <= maxy; ++y) {{
        float py = (float)y + 0.5f;
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        for (int32_t x = minx; x <= maxx; ++x) {{
            int isSw = (mode == 1u && x < splitX);
            if (isReflect && isSw) continue; // Software renderer has zero floor reflections!
            float px = (float)x + 0.5f;
            float b2 = ((sx[1] - sx[0]) * (py - sy[0]) - (sy[1] - sy[0]) * (px - sx[0])) * invA;
            float b0 = ((sx[2] - sx[1]) * (py - sy[1]) - (sy[2] - sy[1]) * (px - sx[1])) * invA;
            float b1 = 1.0f - b0 - b2;
            if (b0 < 0.0f || b1 < 0.0f || b2 < 0.0f) continue;

            float iz = b0 * invZ[0] + b1 * invZ[1] + b2 * invZ[2];
            float z = 1.0f / iz;
            uint32_t zi = row + (uint32_t)(x - VP_X0);

            if (!isReflect) {{
                if (z >= g_zbuf[zi]) continue;
                g_zbuf[zi] = z;
            }} else {{
                // Only blend planar reflection where floor pixels exist (zbuf < 45)
                if (g_zbuf[zi] > 45.0f || z < g_zbuf[zi]) continue;
            }}

            float nx = b0 * v[0][3] + b1 * v[1][3] + b2 * v[2][3];
            float ny = (b0 * v[0][4] + b1 * v[1][4] + b2 * v[2][4]) * (isReflect ? -1.0f : 1.0f);
            float nz = b0 * v[0][5] + b1 * v[1][5] + b2 * v[2][5];
            float nl = 1.0f / sqrtf(nx*nx + ny*ny + nz*nz + 1e-6f);
            nx *= nl; ny *= nl; nz *= nl;

            float r = 0.0f, g = 0.0f, b = 0.0f;
            if (isSw) {{
                // Flat dull unfiltered 8-bit software look
                float ndl = nx * 0.45f + ny * 0.7f + nz * 0.45f;
                if (ndl < 0.0f) ndl = 0.0f;
                if (matId == 1u) {{ r = 135.0f * (0.3f + 0.6f*ndl); g = 115.0f * (0.3f + 0.6f*ndl); b = 70.0f * (0.3f + 0.6f*ndl); }}
                else if (matId == 2u) {{ r = 45.0f; g = 110.0f * (0.4f + 0.5f*ndl); b = 175.0f * (0.4f + 0.5f*ndl); }}
                else {{
                    float u = (b0*v[0][6]*invZ[0] + b1*v[1][6]*invZ[1] + b2*v[2][6]*invZ[2]) * z;
                    float vv = (b0*v[0][7]*invZ[0] + b1*v[1][7]*invZ[1] + b2*v[2][7]*invZ[2]) * z;
                    sample_tex(g_pillar_tex, u, vv, 0, &r, &g, &b);
                    r *= 0.55f; g *= 0.55f; b *= 0.55f;
                }}
                fb_px(x, y, (uint8_t)(((int)r) & 0xE0), (uint8_t)(((int)g) & 0xE0), (uint8_t)(((int)b) & 0xE0));
                continue;
            }}

            // 3dfx Voodoo Shiny Glide shading!
            float vnx = nx * g_rx + ny * g_ry + nz * g_rz;
            float vny = nx * g_ux + ny * g_uy + nz * g_uz;
            float vnz = -(nx * g_fx + ny * g_fy + nz * g_fz);
            if (vnz < 0.0f) vnz = 0.0f;

            if (matId == 1u) {{
                // Chrome-Gold Spherical Environment Map (dual-TMU Glide signature!)
                float er = 175.0f, eg = 148.0f, eb = 98.0f;
                if (g_env_enable)
                    sample_tex(g_env_tex, vnx * 0.48f + 0.5f, -vny * 0.48f + 0.5f, g_tex_bilinear != 0u, &er, &eg, &eb);
                // Add dynamic 3-light colored specular gleam on chrome
                float wx = b0*v[0][0] + b1*v[1][0] + b2*v[2][0];
                float wy = b0*v[0][1] + b1*v[1][1] + b2*v[2][1];
                float wz = b0*v[0][2] + b1*v[1][2] + b2*v[2][2];
                float spR = 0.0f, spG = 0.0f, spB = 0.0f;
                for (int li = 0; li < 3; ++li) {{
                    float ldx = g_lights[li].x - wx, ldy = g_lights[li].y - wy, ldz = g_lights[li].z - wz;
                    float il = 1.0f / sqrtf(ldx*ldx + ldy*ldy + ldz*ldz + 0.25f);
                    float ndl = (ldx*nx + ldy*ny + ldz*nz) * il;
                    if (ndl > 0.0f) {{
                        float sp = ndl * ndl; sp *= sp; sp *= sp;
                        spR += g_lights[li].r * (0.28f * ndl + 0.85f * sp);
                        spG += g_lights[li].g * (0.28f * ndl + 0.85f * sp);
                        spB += g_lights[li].b * (0.28f * ndl + 0.85f * sp);
                    }}
                }}
                float fres = (1.0f - vnz) * (1.0f - vnz);
                r = er * 1.05f + 220.0f * spR + 70.0f * fres;
                g = eg * 0.94f + 215.0f * spG + 55.0f * fres;
                b = eb * 0.72f + 235.0f * spB + 95.0f * fres;
            }} else if (matId == 2u) {{
                // Gleaming Sapphire Crystal Core with bright internal refraction + env gleam
                float er, eg, eb;
                sample_tex(g_env_tex, vnx * 0.45f + 0.5f, -vny * 0.45f + 0.5f, 1, &er, &eg, &eb);
                float fres = 1.0f - vnz;
                r = 35.0f + er * 0.35f + 130.0f * fres * fres;
                g = 145.0f + eg * 0.55f + 110.0f * fres;
                b = 235.0f + eb * 0.45f;
            }} else {{
                // Bilinear-filtered fluted marble pillar with 3 dynamic colored point lights
                float u = (b0*v[0][6]*invZ[0] + b1*v[1][6]*invZ[1] + b2*v[2][6]*invZ[2]) * z;
                float vv = (b0*v[0][7]*invZ[0] + b1*v[1][7]*invZ[1] + b2*v[2][7]*invZ[2]) * z;
                float tr, tg, tb;
                sample_tex(g_pillar_tex, u, vv, g_tex_bilinear != 0u, &tr, &tg, &tb);
                float wx = b0*v[0][0] + b1*v[1][0] + b2*v[2][0];
                float wy = b0*v[0][1] + b1*v[1][1] + b2*v[2][1];
                float wz = b0*v[0][2] + b1*v[1][2] + b2*v[2][2];
                float lr = 0.32f, lg = 0.34f, lb = 0.42f;
                for (int li = 0; li < 3; ++li) {{
                    float ldx = g_lights[li].x - wx, ldy = g_lights[li].y - wy, ldz = g_lights[li].z - wz;
                    float d2 = ldx*ldx + ldy*ldy + ldz*ldz + 0.8f;
                    float il = 1.0f / sqrtf(d2);
                    float ndl = (ldx*nx + ldy*ny + ldz*nz) * il;
                    if (ndl > 0.0f) {{
                        float att = 5.2f * ndl / d2;
                        lr += g_lights[li].r * att;
                        lg += g_lights[li].g * att;
                        lb += g_lights[li].b * att;
                    }}
                }}
                r = tr * lr; g = tg * lg; b = tb * lb;
            }}

            float fog = g_fog_enable ? expf_approx(-z * g_fog_dens) : 1.0f;
            r = g_fog_r + (r - g_fog_r) * fog;
            g = g_fog_g + (g - g_fog_g) * fog;
            b = g_fog_b + (b - g_fog_b) * fog;
            if (r > 255.0f) r = 255.0f;
            if (g > 255.0f) g = 255.0f;
            if (b > 255.0f) b = 255.0f;

            if (isReflect) {{
                // 38% glossy mirror reflection blended onto marble floor!
                uint32_t off = ((uint32_t)y * 320u + (uint32_t)x) * 4u;
                float nr = (float)g_fb[off + 0u] * 0.62f + r * 0.42f;
                float ng = (float)g_fb[off + 1u] * 0.62f + g * 0.42f;
                float nb = (float)g_fb[off + 2u] * 0.62f + b * 0.42f;
                fb_px(x, y, (uint8_t)(nr > 255.0f ? 255.0f : nr),
                            (uint8_t)(ng > 255.0f ? 255.0f : ng),
                            (uint8_t)(nb > 255.0f ? 255.0f : nb));
            }} else {{
                fb_px(x, y, (uint8_t)r, (uint8_t)g, (uint8_t)b);
            }}
        }}
    }}
}}

static void draw_additive_flare(const glide_flare_t *fl, uint32_t mode, int32_t splitX) {{
    float sx, sy, sz;
    if (!project_glide(fl->x, fl->y, fl->z, &sx, &sy, &sz)) return;
    int32_t icx = (int32_t)sx, icy = (int32_t)sy;
    if (icx >= VP_X0 && icx < VP_X0 + VP_W && icy >= VP_Y0 && icy < VP_Y0 + VP_H) {{
        // Depth-check flare center against geometry
        if (sz > g_zbuf[(uint32_t)(icy - VP_Y0) * VP_W + (uint32_t)(icx - VP_X0)] + 0.55f) return;
    }}
    float pr = fl->rad * 165.0f / sz;
    int32_t ir = (int32_t)ceilf(pr);
    if (ir < 6) ir = 6;
    if (ir > 42) ir = 42;
    for (int32_t dy = -ir; dy <= ir; ++dy) {{
        int32_t py = icy + dy;
        if (py < VP_Y0 || py >= VP_Y0 + VP_H) continue;
        float ny = (float)dy / pr;
        for (int32_t dx = -ir; dx <= ir; ++dx) {{
            int32_t px = icx + dx;
            if (px < VP_X0 || px >= VP_X0 + VP_W) continue;
            if (mode == 1u && px < splitX) continue; // No additive flares in Software half!
            float nx = (float)dx / pr;
            float r2 = nx * nx + ny * ny;
            if (r2 > 1.0f) continue;
            // Bright white-hot core + colored corona + horizontal/vertical anamorphic 3dfx flare rays
            float core = expf_approx(-r2 * 14.0f);
            float halo = (1.0f - r2) * (1.0f - r2) * 0.62f;
            float streak = expf_approx(-fabsf(ny) * 14.0f - fabsf(nx) * 2.2f) * 0.55f
                         + expf_approx(-fabsf(nx) * 14.0f - fabsf(ny) * 2.2f) * 0.30f;
            float addR = 255.0f * core + fl->r * 255.0f * (halo + streak);
            float addG = 255.0f * core + fl->g * 255.0f * (halo + streak);
            float addB = 255.0f * core + fl->b * 255.0f * (halo + streak);
            uint32_t off = ((uint32_t)py * 320u + (uint32_t)px) * 4u;
            float nr = (float)g_fb[off + 0u] + addR;
            float ng = (float)g_fb[off + 1u] + addG;
            float nb = (float)g_fb[off + 2u] + addB;
            fb_px(px, py, (uint8_t)(nr > 255.0f ? 255.0f : nr),
                        (uint8_t)(ng > 255.0f ? 255.0f : ng),
                        (uint8_t)(nb > 255.0f ? 255.0f : nb));
        }}
    }}
}}

static void apply_voodoo1_bayer16_dither(void) {{
    static const int8_t BAYER[4][4] = {{
        {{ 0,  8,  2, 10}}, {{12,  4, 14,  6}},
        {{ 3, 11,  1,  9}}, {{15,  7, 13,  5}}
    }};
    for (int32_t y = VP_Y0; y < VP_Y0 + VP_H; ++y) {{
        for (int32_t x = VP_X0; x < VP_X0 + VP_W; ++x) {{
            uint32_t off = ((uint32_t)y * 320u + (uint32_t)x) * 4u;
            int32_t d = (int32_t)BAYER[y & 3][x & 3] - 8;
            int32_t r = (int32_t)g_fb[off + 0u] + (d >> 1);
            int32_t g = (int32_t)g_fb[off + 1u] + (d >> 2);
            int32_t b = (int32_t)g_fb[off + 2u] + (d >> 1);
            if (r < 0) r = 0; if (r > 255) r = 255;
            if (g < 0) g = 0; if (g > 255) g = 255;
            if (b < 0) b = 0; if (b > 255) b = 255;
            g_fb[off + 0u] = (uint8_t)((r & 0xF8) | (r >> 5));
            g_fb[off + 1u] = (uint8_t)((g & 0xFC) | (g >> 6));
            g_fb[off + 2u] = (uint8_t)((b & 0xF8) | (b >> 5));
        }}
    }}
}}

static void replay_glide_fifo(uint32_t mode) {{
    // Pass 1: parse Glide state registers, camera, lights, fog, and flares first
    g_num_flares = 0u;
    g_glide_tris = 0u;
    g_tex_bilinear = 1u;
    g_env_enable = 1u;
    g_flare_add = 1u;
    g_fog_enable = 1u;
    uint32_t i = 0u;
    while (i < g_fifo_len) {{
        uint32_t cmd = g_fifo[i++];
        if (cmd == 0x10u) {{ i += 1u; }}
        else if (cmd == 0x11u) {{
            uint32_t cfg = g_fifo[i++];
            g_tex_bilinear = ((cfg & 0xFFu) != 0u || ((cfg >> 8) & 0xFFu) != 0u) ? 1u : 0u;
        }} else if (cmd == 0x12u) {{
            uint32_t comb = g_fifo[i++];
            g_env_enable = ((comb >> 8) & 0xFFu) != 0u ? 1u : 0u;
        }} else if (cmd == 0x13u) {{
            uint32_t bld = g_fifo[i++];
            g_flare_add = (bld != 0u) ? 1u : 0u;
        }} else if (cmd == 0x14u) {{
            g_fog_enable = (g_fifo[i++] != 0u) ? 1u : 0u;
            g_fog_dens = u2f(g_fifo[i++]);
            uint32_t rgb = g_fifo[i++];
            g_fog_r = (float)((rgb >> 16) & 0xFFu);
            g_fog_g = (float)((rgb >> 8) & 0xFFu);
            g_fog_b = (float)(rgb & 0xFFu);
        }} else if (cmd == 0x15u) {{
            uint32_t li = g_fifo[i++];
            float lx = u2f(g_fifo[i++]), ly = u2f(g_fifo[i++]), lz = u2f(g_fifo[i++]);
            uint32_t rgb = g_fifo[i++];
            if (li < 3u) {{
                g_lights[li].x = lx; g_lights[li].y = ly; g_lights[li].z = lz;
                g_lights[li].r = (float)((rgb >> 16) & 0xFFu) * (1.0f / 255.0f);
                g_lights[li].g = (float)((rgb >> 8) & 0xFFu) * (1.0f / 255.0f);
                g_lights[li].b = (float)(rgb & 0xFFu) * (1.0f / 255.0f);
            }}
        }} else if (cmd == 0x16u) {{
            float cx = u2f(g_fifo[i++]), cy = u2f(g_fifo[i++]), cz = u2f(g_fifo[i++]);
            i += 2u;
            setup_glide_cam(cx, cy, cz);
        }} else if (cmd == 0x17u) {{
            i += 25u;
        }} else if (cmd == 0x18u) {{
            float fx = u2f(g_fifo[i++]), fy = u2f(g_fifo[i++]), fz = u2f(g_fifo[i++]), fr = u2f(g_fifo[i++]);
            uint32_t rgb = g_fifo[i++];
            if (g_num_flares < 8u) {{
                g_flares[g_num_flares].x = fx; g_flares[g_num_flares].y = fy; g_flares[g_num_flares].z = fz;
                g_flares[g_num_flares].rad = fr;
                g_flares[g_num_flares].r = (float)((rgb >> 16) & 0xFFu) * (1.0f / 255.0f);
                g_flares[g_num_flares].g = (float)((rgb >> 8) & 0xFFu) * (1.0f / 255.0f);
                g_flares[g_num_flares].b = (float)(rgb & 0xFFu) * (1.0f / 255.0f);
                g_num_flares++;
            }}
        }} else if (cmd == 0x1Fu) {{
            i += 1u;
            g_glide_tris = g_fifo[i++];
        }} else break;
    }}

    int32_t splitX = VP_X0 + VP_W / 2;
    render_cathedral_backdrop_and_mirror_floor(mode, splitX);

    // Pass 2: Planar mirror reflections of torus & crystal on marble floor, then real 3D geometry
    for (int pass = 0; pass < 2; ++pass) {{
        int isReflect = (pass == 0);
        i = 0u;
        while (i < g_fifo_len) {{
            uint32_t cmd = g_fifo[i++];
            if (cmd == 0x10u || cmd == 0x11u || cmd == 0x12u || cmd == 0x13u) i += 1u;
            else if (cmd == 0x14u) i += 3u;
            else if (cmd == 0x15u || cmd == 0x16u || cmd == 0x18u) i += 5u;
            else if (cmd == 0x1Fu) i += 2u;
            else if (cmd == 0x17u) {{
                uint32_t matId = g_fifo[i++];
                float v[3][8];
                for (int k = 0; k < 3; ++k)
                    for (int c = 0; c < 8; ++c) v[k][c] = u2f(g_fifo[i++]);
                if (!isReflect || matId != 3u)
                    raster_glide_tri(matId, v, isReflect, mode, splitX);
            }} else break;
        }}
    }}

    // Pass 3: Additive 3dfx lens flares & glowing plasma coronas (governed by grAlphaBlendFunction)
    if (g_flare_add) {{
        for (uint32_t f = 0; f < g_num_flares; ++f) {{
            draw_additive_flare(&g_flares[f], mode, splitX);
        }}
    }}

    if (mode == 2u) {{
        apply_voodoo1_bayer16_dither();
    }} else if (mode == 1u) {{
        fb_vline(splitX, VP_Y0, VP_Y0 + VP_H, 255, 224, 90);
        fb_rect(VP_X0 + 3, VP_Y0 + 3, 52, 11, 18, 18, 24);
        fb_text(VP_X0 + 6, VP_Y0 + 5, "SW RAST", 210, 210, 210, 1);
        fb_rect(splitX + 4, VP_Y0 + 3, 66, 11, 12, 24, 42);
        fb_text(splitX + 7, VP_Y0 + 5, "3DFX GLIDE", 96, 235, 255, 1);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memcpy(g_elf_ram, vdx_image_bytes, VDX_IMAGE_SIZE < sizeof(g_elf_ram) ? VDX_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = sst_mmio_r; g_bus.mmio_write = sst_mmio_w;
    janus_bus_map(&g_bus, VDX_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xFA000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    gen_glide_textures();
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    g_sst_in = input_mask;
    g_fifo_len = 0u;

    g_cpu.r[X86_ESP] = 0x01007F00u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);

    g_frame_num++;
    g_faults = (uint32_t)g_bus.fault_count;
    g_traps = (uint32_t)g_bus.trap_count;
    g_gpu_packets += g_glide_tris;

    fb_clear(8, 10, 20);
    const char *title = (mode == 0u) ? "3DFX VOODOO 2 SLI (GLIDE 2.X): SHINY CHROME + FLARES"
                      : (mode == 1u) ? "3DFX GLIDE 2.X: SOFTWARE RAST VS VOODOO SPLIT"
                                     : "3DFX VOODOO 1 SST-1 (1996): 16-BIT BAYER GLIDE";
    fb_text(6, 5, title, 255, 212, 92, 1);
    fb_hline(0, 320, 14, 232, 142, 42);

    replay_glide_fifo(mode);
    fb_frame_rect(VP_X0 - 1, VP_Y0 - 1, VP_W + 2, VP_H + 2, 232, 142, 42);

    // Right-hand telemetry panel
    fb_rect(228, 17, 89, 158, 12, 16, 28);
    fb_frame_rect(228, 17, 89, 158, 150, 92, 34);
    fb_text(232, 22, "3DFX GLIDE", 255, 200, 72, 1);
    fb_text(232, 32, (mode == 2u) ? "SST-1 16B" : "SST-2 SLI", 110, 230, 255, 1);
    fb_text(232, 42, "X86-32 ELF", 230, 210, 110, 1);
    fb_text(232, 53, "INSNS:", 140, 165, 190, 1);
    fb_num(268, 53, {res.insn_count}u, 225, 240, 255, 1);
    fb_text(232, 63, "BLKS:", 140, 165, 190, 1);
    fb_num(264, 63, {res.block_count}u, 130, 240, 150, 1);
    fb_text(232, 73, "0 UNSUP", 120, 245, 155, 1);
    fb_text(232, 86, "TRIS:", 140, 165, 190, 1);
    fb_num(264, 86, g_glide_tris, 255, 218, 96, 1);
    fb_text(232, 97, "TMU: BILIN", 110, 230, 255, 1);
    fb_text(232, 108, "ENV: CHRM", 255, 200, 95, 1);
    fb_text(232, 119, "FLARE: ADD", 255, 125, 150, 1);
    fb_text(232, 130, (mode == 2u) ? "DITH: 4X4" : "FOG: EXP", 170, 220, 255, 1);
    fb_text(232, 144, "ARW:ORBIT", 160, 185, 205, 1);
    fb_text(232, 154, "SPC:FLARE", 255, 220, 105, 1);
    fb_text(232, 164, "1-3:CARD", 160, 185, 205, 1);

    // Lush 1998 Unreal-style cathedral pad chord (44.1 kHz stereo)
    static const float CHORDS[3][3] = {{
        {{220.0f, 277.18f, 329.63f}},
        {{196.0f, 246.94f, 293.66f}},
        {{174.61f, 220.0f, 261.63f}}
    }};
    uint32_t ci = (g_frame_num / 140u) % 3u;
    float boost = (input_mask & 16u) ? 1.45f : 1.0f;
    for (uint32_t i = 0; i < 735u; ++i) {{
        float mixL = 0.0f, mixR = 0.0f;
        for (int v = 0; v < 3; ++v) {{
            g_ph[v] += CHORDS[ci][v] * (6.2831853f / 44100.0f);
            if (g_ph[v] > 6.2831853f) g_ph[v] -= 6.2831853f;
            float s = q_sinf(g_ph[v]) * 0.055f + q_sinf(g_ph[v] * 2.0f) * 0.018f;
            mixL += s * (v == 0 ? 1.0f : (v == 1 ? 0.65f : 0.85f));
            mixR += s * (v == 0 ? 0.85f : (v == 1 ? 1.0f : 0.65f));
        }}
        dsp_write_sample(i, mixL * boost, mixR * boost, 0.42f, 0.36f, 0.90f);
    }}
    fb_hash_frame();
    return 1;
}}
'''

    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _FB_EXTRA_HELPERS_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz = _compile_wasm(full_c, out_wasm, td, "x86_3dfx_voodoo_glide2x")
    sha = hashlib.sha256(out_wasm.read_bytes()).hexdigest()
    return {
        "demo": "x86_3dfx_voodoo_glide2x",
        "isa": "x86-32 Pentium ELF32 (3dfx Glide 2.x)",
        "insns": res.insn_count,
        "blocks": res.block_count,
        "elf_sha256": elf_sha,
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


def build_all_pass66(out_dir: Path) -> List[Dict[str, object]]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        build_nvidia_physx5_3d_wasm(out / "x64_physx_rigidbody_3d.wasm"),
        build_3dfx_shiny_glide_wasm(out / "x86_3dfx_voodoo_glide2x.wasm"),
    ]
